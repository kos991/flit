mod feiorg;
mod geo;
mod host;
mod proxy;
mod routing;
pub(crate) mod sysapi;
mod tls;
mod view;
mod webui;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Multipart, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{any, delete, get, post, put},
};
use reqwest::{Client, Method};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

const UPSTREAM: &str = "http://127.0.0.1:9527";
const PROJECTION_STATS: &str = "http://127.0.0.1:9526/stats";
const SESSION_DURATION: Duration = Duration::from_secs(8 * 60 * 60);

#[derive(Clone)]
struct Panel {
    client: Client,
    stream_client: Client,
    sessions: Arc<Mutex<HashMap<Uuid, Session>>>,
    https: bool,
    sys: sysapi::SysState,
}

#[derive(Clone)]
struct Session {
    token: String,
    csrf: Uuid,
    expires: Instant,
}

pub async fn serve(listen: Option<&str>) -> Result<()> {
    let acceptor = tls::credentials()?;
    let default_listen = if acceptor.is_some() { "0.0.0.0:443" } else { "0.0.0.0:80" };
    let address: SocketAddr = listen.unwrap_or(default_listen).parse().context("invalid panel listen address")?;
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(90))
        .build()?;
    let stream_client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .build()?;
    let panel = Panel {
        client,
        stream_client,
        sessions: Arc::default(),
        https: acceptor.is_some(),
        sys: sysapi::SysState::new(),
    };
    let router = router(panel);
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .with_context(|| format!("cannot listen on {address}"))?;
    if let Some(acceptor) = acceptor {
        println!("Flit panel listening on HTTPS {}", listener.local_addr()?);
        let https = axum::serve(tls::HttpsListener::new(listener, acceptor), router);
        if listen.is_none() {
            let health = tokio::net::TcpListener::bind("127.0.0.1:80").await
                .context("bind Flit panel loopback readiness")?;
            let readiness = Router::new().route("/login", get(|| async { StatusCode::OK }));
            tokio::select! {
                result = https => result?,
                result = axum::serve(health, readiness) => result?,
            }
        } else {
            https.await?;
        }
    } else {
        println!("Flit panel listening on HTTP {}", listener.local_addr()?);
        axum::serve(listener, router).await?;
    }
    Ok(())
}

impl Panel {
    async fn request(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        payload: Option<Value>,
    ) -> Result<Value, StatusCode> {
        let mut request = self.client.request(method, format!("{UPSTREAM}{path}"));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(payload) = payload {
            request = request.json(&payload);
        }
        Self::response_json(request).await
    }

    async fn response_json(request: reqwest::RequestBuilder) -> Result<Value, StatusCode> {
        let response = request.send().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
        let status = response.status();
        if !status.is_success() {
            return Err(status);
        }
        response.json().await.map_err(|_| StatusCode::BAD_GATEWAY)
    }

    fn session(&self, headers: &HeaderMap) -> Option<Session> {
        let id = session_id(headers)?;
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, session| session.expires > Instant::now());
        sessions.get(&id).cloned()
    }
}

fn session_id(headers: &HeaderMap) -> Option<Uuid> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|cookie| cookie.trim().split_once('='))
        .find_map(|(key, value)| {
            (key == "flit_session")
                .then(|| value.parse().ok())
                .flatten()
        })
}

fn same_origin(headers: &HeaderMap) -> bool {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok());
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    match (origin, host) {
        (Some(origin), Some(host)) => origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .is_some_and(|authority| authority.eq_ignore_ascii_case(host)),
        _ => false,
    }
}

fn redirect_with_cookie(location: &'static str, cookie: String) -> Response {
    let mut response = Redirect::to(location).into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
struct Login {
    username: String,
    password: String,
}

async fn login(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Form(form): Form<Login>,
) -> Response {
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let result = panel
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({
                "username": form.username,
                "password": form.password,
            })),
        )
        .await;
    let body = match result {
        Ok(body) => body,
        Err(StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST) => {
            return (
                StatusCode::UNAUTHORIZED,
                view::login(Some("用户名或密码错误")),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::BAD_GATEWAY,
                view::login(Some("暂时无法连接转发核心")),
            )
                .into_response();
        }
    };
    let Some(token) = body["token"].as_str().filter(|token| !token.is_empty()) else {
        return (
            StatusCode::BAD_GATEWAY,
            view::login(Some("转发核心未返回会话令牌")),
        )
            .into_response();
    };
    let id = Uuid::new_v4();
    let mut sessions = panel.sessions.lock().unwrap();
    sessions.retain(|_, session| session.expires > Instant::now());
    if let Some(previous) = session_id(&headers) {
        sessions.remove(&previous);
    }
    if sessions.len() >= 512 {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    sessions.insert(
        id,
        Session {
            token: token.to_owned(),
            csrf: Uuid::new_v4(),
            expires: Instant::now() + SESSION_DURATION,
        },
    );
    let secure = if panel.https || headers
        .get(header::ORIGIN)
        .is_some_and(|origin| origin.as_bytes().starts_with(b"https://"))
    {
        "; Secure"
    } else {
        ""
    };
    redirect_with_cookie(
        view::Page::Overview.href(),
        format!(
            "flit_session={id}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{secure}",
            SESSION_DURATION.as_secs()
        ),
    )
}

#[derive(Deserialize)]
struct Action {
    csrf: Uuid,
    #[serde(default)]
    value: String,
    #[serde(default)]
    link: String,
    #[serde(default)]
    mac: String,
    #[serde(default)]
    src_ip: String,
    #[serde(default)]
    service: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    network: String,
}

async fn logout(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Form(form): Form<Action>,
) -> Response {
    let Some(session) = panel.session(&headers) else {
        return Redirect::to("/ssr/login").into_response();
    };
    if !same_origin(&headers) || form.csrf != session.csrf {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(id) = session_id(&headers) {
        panel.sessions.lock().unwrap().remove(&id);
    }
    let _ = panel.request(Method::POST, "/api/v1/auth/logout", Some(&session.token), None).await;
    redirect_with_cookie(
        "/ssr/login",
        "flit_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0".into(),
    )
}

async fn page(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let Some(page) = view::Page::parse(&name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(session) = panel.session(&headers) else {
        return Redirect::to("/ssr/login").into_response();
    };
    let data = panel
        .request(Method::GET, page.endpoint(), Some(&session.token), None)
        .await;
    let data = match (page, data) {
        (view::Page::Overview, Ok(mut runtime)) => {
            let (outbounds, nodes, conns, flows, lan) = tokio::join!(
                panel.request(
                    Method::GET,
                    "/api/v1/runtime/outbounds",
                    Some(&session.token),
                    None,
                ),
                panel.request(Method::GET, "/api/v1/nodes", Some(&session.token), None),
                panel.request(
                    Method::GET,
                    "/api/v1/connections?limit=200",
                    Some(&session.token),
                    None,
                ),
                panel.request(
                    Method::GET,
                    "/api/v1/flows?limit=60",
                    Some(&session.token),
                    None,
                ),
                host::lan_devices(),
            );
            if let Ok(outbounds) = outbounds {
                runtime["outbounds"] = outbounds["outbounds"].clone();
            }
            if let Ok(nodes) = nodes {
                runtime["nodes"] = nodes["nodes"].clone();
            }
            if let Ok(conns) = conns {
                runtime["connections"] = conns["connections"].clone();
            }
            if let Ok(flows) = flows {
                runtime["flows"] = flows["flows"].clone();
            }
            runtime["lan_devices"] = lan;
            Ok(runtime)
        }
        (view::Page::Nodes, Ok(mut nodes)) => {
            let (groups, runtime, outbounds, providers) = tokio::join!(
                panel.request(Method::GET, "/api/v1/groups", Some(&session.token), None),
                panel.request(Method::GET, "/api/v1/runtime", Some(&session.token), None),
                panel.request(
                    Method::GET,
                    "/api/v1/runtime/outbounds",
                    Some(&session.token),
                    None,
                ),
                panel.request(Method::GET, "/api/v1/providers", Some(&session.token), None),
            );
            if let Ok(groups) = groups {
                nodes["groups"] = groups["groups"].clone();
            }
            if let Ok(runtime) = runtime {
                nodes["runtime"] = runtime;
            }
            if let Ok(outbounds) = outbounds {
                nodes["outbounds"] = outbounds["outbounds"].clone();
            }
            if let Ok(providers) = providers {
                nodes["providers"] = providers["providers"].clone();
            }
            Ok(nodes)
        }
        (view::Page::Rules, Ok(mut rules)) => {
            let (conns, groups, cfg, runtime, lan) = tokio::join!(
                panel.request(
                    Method::GET,
                    "/api/v1/connections?limit=200",
                    Some(&session.token),
                    None,
                ),
                panel.request(Method::GET, "/api/v1/groups", Some(&session.token), None),
                panel.request(Method::GET, "/api/v1/config", Some(&session.token), None),
                panel.request(Method::GET, "/api/v1/runtime", Some(&session.token), None),
                host::lan_devices(),
            );
            if let Ok(conns) = conns {
                rules["connections"] = conns["connections"].clone();
            }
            if let Ok(groups) = groups {
                rules["groups"] = groups["groups"].clone();
            }
            if let Ok(runtime) = runtime {
                rules["mode"] = runtime["mode"].clone();
            }
            rules["lan_devices"] = lan;
            if let Ok(cfg) = cfg
                && let Some((path, _, content)) = find_routing_source(&cfg)
            {
                let dev_rules: Vec<Value> = routing::list_device_rules(content)
                    .into_iter()
                    .map(|r| {
                        json!({
                            "mac": r.mac,
                            "service": r.service,
                            "target": r.target,
                            "expression": r.expression,
                        })
                    })
                    .collect();
                rules["device_rules"] = Value::Array(dev_rules);
                rules["routing_source"] = json!(path);
            }
            Ok(rules)
        }
        (view::Page::Connections, Ok(mut conns)) => {
            if let Ok(flows) = panel
                .request(
                    Method::GET,
                    "/api/v1/flows?limit=60",
                    Some(&session.token),
                    None,
                )
                .await
            {
                conns["flows"] = flows["flows"].clone();
            }
            Ok(conns)
        }
        (view::Page::Dns, Ok(_)) => Panel::response_json(panel.client.get(PROJECTION_STATS)).await,
        (view::Page::DnsConfig, Ok(_)) => {
            host::dns_json(&panel.client, Method::GET, "/api/config", None).await
        }
        (view::Page::DnsAudit, Ok(_)) => {
            host::dns_json(
                &panel.client,
                Method::GET,
                "/api/plugins/recorder/records?limit=100",
                None,
            )
            .await
        }
        (view::Page::DnsCache, Ok(_)) => {
            host::dns_json(
                &panel.client,
                Method::GET,
                "/api/plugins/main_cache/entries?limit=100",
                None,
            )
            .await
        }
        (view::Page::Network, Ok(management)) => host::network().await.map(|mut live| {
            live["management"] = management;
            live
        }),
        (view::Page::Logs, Ok(_)) => host::logs().await,
        (view::Page::Settings, Ok(runtime)) => {
            let (diag, nodes, proj) = tokio::join!(
                host::diagnostics(),
                panel.request(Method::GET, "/api/v1/nodes", Some(&session.token), None),
                Panel::response_json(panel.client.get(PROJECTION_STATS)),
            );
            let mut body = diag.unwrap_or_else(|_| {
                json!({
                    "kernel": "—",
                    "panel_version": env!("CARGO_PKG_VERSION"),
                    "units": [],
                })
            });
            body["runtime"] = runtime;
            if let Ok(nodes) = nodes {
                body["nodes"] = nodes["nodes"].clone();
            }
            if let Ok(proj) = proj {
                body["projection"] = proj;
            }
            Ok(body)
        }
        (_, data) => data,
    };
    match data {
        Ok(data) => view::draw(page, session.csrf, &data).into_response(),
        Err(StatusCode::UNAUTHORIZED) => Redirect::to("/ssr/login").into_response(),
        Err(status) => (status, view::failure(page, session.csrf, status)).into_response(),
    }
}

#[derive(Deserialize)]
struct NetworkEdit {
    csrf: Uuid,
    action: String,
    #[serde(default)]
    interface: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    id: String,
}

async fn change_network(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Form(form): Form<NetworkEdit>,
) -> Response {
    let Some(session) = panel.session(&headers) else {
        return Redirect::to("/ssr/login").into_response();
    };
    if !same_origin(&headers) || form.csrf != session.csrf {
        return StatusCode::FORBIDDEN.into_response();
    }
    let payload = json!({
        "action": form.action, "interface": form.interface, "address": form.address,
        "gateway": form.gateway, "id": form.id,
    });
    let result = panel
        .request(
            Method::POST,
            "/api/v1/network",
            Some(&session.token),
            Some(payload),
        )
        .await;
    match result {
        Ok(result) if form.action == "preview" => {
            view::details(view::Page::Network, session.csrf, "IPv4 配置预览", &result)
        }
        Ok(_) => Redirect::to(view::Page::Network.href()).into_response(),
        Err(status) => (
            status,
            view::failure(view::Page::Network, session.csrf, status),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct DnsEdit {
    csrf: Uuid,
    version: String,
    content: String,
}

async fn save_dns_config(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Form(form): Form<DnsEdit>,
) -> Response {
    let Some(session) = panel.session(&headers) else {
        return Redirect::to("/ssr/login").into_response();
    };
    if !same_origin(&headers) || form.csrf != session.csrf {
        return StatusCode::FORBIDDEN.into_response();
    }
    let page = view::Page::DnsConfig;
    if let Err(status) = panel
        .request(Method::GET, "/api/v1/runtime", Some(&session.token), None)
        .await
    {
        return (status, view::failure(page, session.csrf, status)).into_response();
    }
    match host::save_dns_config(&panel.client, &form.version, &form.content).await {
        Ok(result) if result["ok"] == true => view::details(
            page,
            session.csrf,
            "OxiDNS 配置已保存，待重载后生效",
            &result,
        ),
        result => {
            let status = result.err().unwrap_or(StatusCode::BAD_GATEWAY);
            (
                status,
                view::dns_editor(session.csrf, &form.version, &form.content, Some(status)),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
struct ConfigEdit {
    csrf: Uuid,
    path: String,
    revision: String,
    content: String,
    #[serde(default)]
    apply: String,
}

async fn save_config(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Form(form): Form<ConfigEdit>,
) -> Response {
    let Some(session) = panel.session(&headers) else {
        return Redirect::to("/ssr/login").into_response();
    };
    if !same_origin(&headers) || form.csrf != session.csrf {
        return StatusCode::FORBIDDEN.into_response();
    }
    let page = view::Page::Config;
    let payload = json!({"path": form.path, "revision": form.revision, "content": form.content});
    let apply_now = form.apply == "true";
    let url = if apply_now {
        format!("{UPSTREAM}/api/v1/config/source?apply=true")
    } else {
        format!("{UPSTREAM}/api/v1/config/source")
    };
    let response = panel
        .client
        .put(url)
        .bearer_auth(&session.token)
        .json(&payload)
        .send()
        .await;
    let Ok(response) = response else {
        return (
            StatusCode::BAD_GATEWAY,
            view::failure(page, session.csrf, StatusCode::BAD_GATEWAY),
        )
            .into_response();
    };
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED {
        return Redirect::to("/ssr/login").into_response();
    }
    let body: Value = response.json().await.unwrap_or_default();
    if status.is_success() && body["state"] == "reloaded" {
        return view::details(page, session.csrf, "配置已保存并热重载生效", &body);
    }
    if status.is_success() && body["state"] == "saved_pending_restart" {
        return view::details(page, session.csrf, "配置已保存，待热重载或重启后加载", &body);
    }
    let status = if status.is_success() {
        StatusCode::BAD_GATEWAY
    } else {
        status
    };
    (
        status,
        view::config_error(session.csrf, &payload, &body, status),
    )
        .into_response()
}

async fn backup_config(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let Some(session) = panel.session(&headers) else {
        return Redirect::to("/ssr/login").into_response();
    };
    let result = panel
        .request(Method::GET, "/api/v1/config", Some(&session.token), None)
        .await;
    match result {
        Ok(data) if data["sources"].is_array() => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=flit-config-backup.json",
                ),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            serde_json::to_string_pretty(
                &json!({"format": "flit-config-v1", "sources": data["sources"]}),
            )
            .unwrap(),
        )
            .into_response(),
        Err(StatusCode::UNAUTHORIZED) => Redirect::to("/ssr/login").into_response(),
        Err(status) => (
            status,
            view::failure(view::Page::Config, session.csrf, status),
        )
            .into_response(),
        Ok(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

async fn restore_config(
    State(panel): State<Panel>,
    headers: HeaderMap,
    mut fields: Multipart,
) -> Response {
    let Some(session) = panel.session(&headers) else {
        return Redirect::to("/ssr/login").into_response();
    };
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let input = async {
        let mut csrf = None;
        let mut revision = None;
        let mut backup = None;
        while let Some(field) = fields
            .next_field()
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?
        {
            match field.name() {
                Some("csrf") if csrf.is_none() => {
                    csrf = field
                        .text()
                        .await
                        .ok()
                        .and_then(|value| value.parse::<Uuid>().ok());
                }
                Some("revision") if revision.is_none() => revision = field.text().await.ok(),
                Some("backup") if backup.is_none() => {
                    let bytes = field.bytes().await.map_err(|_| StatusCode::BAD_REQUEST)?;
                    backup = serde_json::from_slice::<Value>(&bytes).ok();
                }
                _ => return Err(StatusCode::BAD_REQUEST),
            }
        }
        if csrf != Some(session.csrf) {
            return Err(StatusCode::FORBIDDEN);
        }
        let (Some(revision), Some(backup)) = (revision, backup) else {
            return Err(StatusCode::BAD_REQUEST);
        };
        Ok(json!({"revision": revision, "backup": backup}))
    }
    .await;
    let page = view::Page::Config;
    let body = match input {
        Ok(body) => body,
        Err(status) => return (status, view::failure(page, session.csrf, status)).into_response(),
    };
    match panel
        .request(
            Method::PUT,
            "/api/v1/config/restore",
            Some(&session.token),
            Some(body),
        )
        .await
    {
        Ok(body) if body["state"] == "reloaded" => {
            view::details(page, session.csrf, "备份已恢复并热重载生效", &body)
        }
        Ok(body) if body["state"] == "saved_pending_restart" => {
            view::details(page, session.csrf, "备份已恢复，待热重载或重启后加载", &body)
        }
        Err(StatusCode::UNAUTHORIZED) => Redirect::to("/ssr/login").into_response(),
        result => {
            let status = result.err().unwrap_or(StatusCode::BAD_GATEWAY);
            (status, view::failure(page, session.csrf, status)).into_response()
        }
    }
}

async fn action(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Form(form): Form<Action>,
) -> Response {
    let Some(session) = panel.session(&headers) else {
        return Redirect::to("/ssr/login").into_response();
    };
    if !same_origin(&headers) || form.csrf != session.csrf {
        return StatusCode::FORBIDDEN.into_response();
    }
    if matches!(name.as_str(), "dns-reload" | "dns-flush") {
        let page = if form.target == "settings" {
            view::Page::Settings
        } else {
            view::Page::Dns
        };
        if let Err(status) = panel
            .request(Method::GET, "/api/v1/runtime", Some(&session.token), None)
            .await
        {
            return (status, view::failure(page, session.csrf, status)).into_response();
        }
        return match host::dns_action(&panel.client, name == "dns-reload").await {
            Ok(()) => Redirect::to(page.href()).into_response(),
            Err(status) => (status, view::failure(page, session.csrf, status)).into_response(),
        };
    }
    if matches!(
        name.as_str(),
        "node-add"
            | "node-delete"
            | "provider-add"
            | "provider-delete"
            | "provider-refresh"
            | "config-apply"
            | "config-restart"
    ) {
        return config_action(&panel, &session, &name, &form).await;
    }
    if matches!(name.as_str(), "device-rule-set" | "device-rule-delete") {
        return device_rule_action(&panel, &session, name == "device-rule-set", &form).await;
    }
    if name == "connection-flush" {
        let query = if form.value == "all" {
            "all=true".to_string()
        } else if let Ok(ip) = form.src_ip.trim().parse::<std::net::IpAddr>() {
            format!("src={ip}")
        } else if let Some(mac) = routing::normalize_mac(&form.mac) {
            format!("mac={}", mac.replace(':', "%3A"))
        } else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let page = match form.target.as_str() {
            "rules" => view::Page::Rules,
            "overview" => view::Page::Overview,
            "settings" => view::Page::Settings,
            _ => view::Page::Connections,
        };
        return match panel
            .request(
                Method::DELETE,
                &format!("/api/v1/connections?{query}"),
                Some(&session.token),
                None,
            )
            .await
        {
            Ok(_) => Redirect::to(page.href()).into_response(),
            Err(StatusCode::UNAUTHORIZED) => Redirect::to("/ssr/login").into_response(),
            Err(status) => (status, view::failure(page, session.csrf, status)).into_response(),
        };
    }
    if name == "connection-close" {
        let Ok(id) = form.value.parse::<Uuid>() else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let page = view::Page::Connections;
        return match panel
            .request(
                Method::DELETE,
                &format!("/api/v1/connections/{id}"),
                Some(&session.token),
                None,
            )
            .await
        {
            Ok(_) | Err(StatusCode::NOT_FOUND) => Redirect::to(page.href()).into_response(),
            Err(status) => (status, view::failure(page, session.csrf, status)).into_response(),
        };
    }
    let (method, path, payload, page) = match name.as_str() {
        "suspend" => (
            Method::POST,
            "/api/v1/operations/suspend",
            None,
            if form.target == "settings" {
                view::Page::Settings
            } else {
                view::Page::Overview
            },
        ),
        "resume" => (
            Method::POST,
            "/api/v1/operations/resume",
            None,
            if form.target == "settings" {
                view::Page::Settings
            } else {
                view::Page::Overview
            },
        ),
        "mode" if matches!(form.value.as_str(), "rule" | "direct" | "global") => (
            Method::PUT,
            "/api/v1/x-flit/runtime/mode",
            Some(json!({"mode": form.value})),
            view::Page::Rules,
        ),
        "select" if !form.value.is_empty() => (
            Method::PUT,
            "/api/v1/groups/Proxy/selection",
            Some(json!({"member_id": form.value})),
            if form.target == "overview" {
                view::Page::Overview
            } else {
                view::Page::Nodes
            },
        ),
        "auto" => (
            Method::DELETE,
            "/api/v1/groups/Proxy/selection",
            None,
            if form.target == "overview" {
                view::Page::Overview
            } else {
                view::Page::Nodes
            },
        ),
        "probe" if !form.value.is_empty() => (
            Method::POST,
            "/api/v1/probes",
            Some(json!({"kind": "tcp_connect", "target": {"node_id": form.value}})),
            view::Page::Nodes,
        ),
        "trace" if valid_route_target(form.value.trim()) => {
            let target = form.value.trim();
            let mut body = if target.parse::<std::net::IpAddr>().is_ok() {
                json!({"ip": target})
            } else {
                json!({"domain": target})
            };
            if let Some(mac) = routing::normalize_mac(&form.mac) {
                body["mac"] = json!(mac);
            }
            if form.network.eq_ignore_ascii_case("udp") {
                body["network"] = json!("udp");
            }
            (
                Method::POST,
                "/api/v1/routing/trace",
                Some(body),
                view::Page::Rules,
            )
        }
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    match panel
        .request(method, path, Some(&session.token), payload)
        .await
    {
        Ok(body) if name == "probe" => {
            view::details(page, session.csrf, "节点探测", &body).into_response()
        }
        Ok(body) if name == "trace" => view::details(page, session.csrf, "路由追踪", &body),
        Ok(body) if body.get("path").and_then(Value::as_str) == Some(path) => (
            StatusCode::NOT_IMPLEMENTED,
            view::failure(page, session.csrf, StatusCode::NOT_IMPLEMENTED),
        )
            .into_response(),
        Ok(_) => Redirect::to(page.href()).into_response(),
        Err(StatusCode::UNAUTHORIZED) => Redirect::to("/ssr/login").into_response(),
        Err(status) => (status, view::failure(page, session.csrf, status)).into_response(),
    }
}

async fn config_action(panel: &Panel, session: &Session, name: &str, form: &Action) -> Response {
    let (method, path, payload, page) = match name {
        "node-add" if !form.value.trim().is_empty() && !form.link.trim().is_empty() => (
            Method::POST,
            "/api/v1/nodes".to_owned(),
            Some(json!({"name": form.value.trim(), "link": form.link.trim()})),
            view::Page::Nodes,
        ),
        "node-delete" => {
            let Ok(id) = form.value.parse::<Uuid>() else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            (
                Method::DELETE,
                format!("/api/v1/nodes/{id}"),
                None,
                view::Page::Nodes,
            )
        }
        "provider-add" if !form.value.trim().is_empty() && !form.link.trim().is_empty() => (
            Method::POST,
            "/api/v1/providers".to_owned(),
            Some(json!({"name": form.value.trim(), "url": form.link.trim()})),
            view::Page::Providers,
        ),
        "provider-delete" | "provider-refresh" => {
            let Ok(id) = form.value.parse::<Uuid>() else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            if name == "provider-refresh" {
                (
                    Method::POST,
                    format!("/api/v1/providers/{id}/refresh"),
                    None,
                    view::Page::Providers,
                )
            } else {
                (
                    Method::DELETE,
                    format!("/api/v1/providers/{id}"),
                    None,
                    view::Page::Providers,
                )
            }
        }
        "config-apply" => (
            Method::POST,
            "/api/v1/operations/reload".to_owned(),
            None,
            view::Page::Config,
        ),
        "config-restart" => (
            Method::POST,
            "/api/v1/operations/reload?restart=true".to_owned(),
            None,
            view::Page::Config,
        ),
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let data = panel
        .request(method, &path, Some(&session.token), payload)
        .await;
    match data {
        Ok(body) if body["state"] == "reloaded" => {
            view::details(page, session.csrf, "配置已热重载生效（未中断现有服务）", &body)
        }
        Ok(body) if body["state"] == "saved_pending_restart" => {
            view::details(page, session.csrf, "已保存，待热重载或重启后加载", &body)
        }
        Ok(body) if body["state"] == "validated_without_cache" => {
            view::details(page, session.csrf, "订阅可用，当前配置禁用缓存", &body)
        }
        Ok(body) if body["state"] == "restart_queued" => view::details(
            page,
            session.csrf,
            "已提交重启，稍后重新登录确认配置",
            &body,
        ),
        Err(StatusCode::UNAUTHORIZED) => Redirect::to("/ssr/login").into_response(),
        result => {
            let status = result.err().unwrap_or(StatusCode::BAD_GATEWAY);
            (status, view::failure(page, session.csrf, status)).into_response()
        }
    }
}

fn find_routing_source(cfg: &Value) -> Option<(&str, &str, &str)> {
    let sources = cfg["sources"].as_array()?;
    let pick = sources
        .iter()
        .find(|s| {
            s["path"]
                .as_str()
                .is_some_and(|p| p.ends_with("30-routing.dae"))
        })
        .or_else(|| {
            sources.iter().find(|s| {
                s["content"]
                    .as_str()
                    .is_some_and(|c| c.contains("routing") && c.contains('{'))
            })
        })?;
    Some((
        pick["path"].as_str()?,
        pick["revision"].as_str()?,
        pick["content"].as_str()?,
    ))
}

async fn device_rule_action(
    panel: &Panel,
    session: &Session,
    is_set: bool,
    form: &Action,
) -> Response {
    let page = view::Page::Rules;
    let Some(mac) = routing::normalize_mac(&form.mac) else {
        return (
            StatusCode::BAD_REQUEST,
            view::failure_message(page, session.csrf, "设备 MAC 地址格式无效（例如 aa:bb:cc:dd:ee:ff）。"),
        )
            .into_response();
    };
    let service = form.service.trim();
    if service.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let cfg = match panel
        .request(Method::GET, "/api/v1/config", Some(&session.token), None)
        .await
    {
        Ok(cfg) => cfg,
        Err(StatusCode::UNAUTHORIZED) => return Redirect::to("/ssr/login").into_response(),
        Err(status) => return (status, view::failure(page, session.csrf, status)).into_response(),
    };
    let Some((path, revision, content)) = find_routing_source(&cfg) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            view::failure_message(page, session.csrf, "未找到包含 routing 代码块的配置文件。"),
        )
            .into_response();
    };
    let updated = if is_set {
        routing::upsert_device_rule(content, &mac, service, &form.target)
    } else {
        routing::remove_device_rule(content, &mac, service)
    };
    let updated = match updated {
        Ok(text) => text,
        Err(message) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                view::failure_message(page, session.csrf, message),
            )
                .into_response();
        }
    };
    let payload = json!({
        "path": path,
        "revision": revision,
        "content": updated,
    });
    match panel
        .request(
            Method::PUT,
            "/api/v1/config/source?apply=true",
            Some(&session.token),
            Some(payload),
        )
        .await
    {
        Ok(_) => {
            let mac_q = format!("/api/v1/connections?mac={}", mac.replace(':', "%3A"));
            let _ = panel
                .request(Method::DELETE, &mac_q, Some(&session.token), None)
                .await;
            if let Ok(ip) = form.src_ip.trim().parse::<std::net::IpAddr>() {
                let ip_q = format!("/api/v1/connections?src={ip}");
                let _ = panel
                    .request(Method::DELETE, &ip_q, Some(&session.token), None)
                    .await;
            }
            Redirect::to(page.href()).into_response()
        }
        Err(StatusCode::UNAUTHORIZED) => Redirect::to("/ssr/login").into_response(),
        Err(status) => (status, view::failure(page, session.csrf, status)).into_response(),
    }
}

fn valid_route_target(value: &str) -> bool {
    value.parse::<std::net::IpAddr>().is_ok()
        || (!value.is_empty()
            && value.len() <= 253
            && value.trim_end_matches('.').split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }))
}

async fn stylesheet() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("panel/style.css"),
    )
}

async fn feiorg_stylesheet() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], feiorg::STYLES)
}

fn router(panel: Panel) -> Router {
    let protected_sys = Router::new()
        .route("/sys/metrics", get(sysapi::metrics))
        .route("/sys/doctor", get(sysapi::doctor::get_doctor))
        .route("/sys/interfaces", get(sysapi::doctor::get_interfaces))
        .route("/sys/kernel", get(sysapi::kernel::get_status))
        .route("/sys/kernel/upgrade", post(sysapi::kernel::post_upgrade))
        .route("/sys/kernel/upgrade/status", get(sysapi::kernel::get_upgrade_status))
        .route("/sys/jobs/stream", get(sysapi::jobs_stream))
        .route("/sys/tune", get(sysapi::tune::get_status))
        .route("/sys/tune/probe", post(sysapi::tune::post_probe))
        .route("/sys/tune/apply", post(sysapi::tune::post_apply))
        .route("/sys/tune/rollback", post(sysapi::tune::post_rollback))
        .route("/sys/tune/extras", post(sysapi::tune::post_extras))
        .route("/sys/updater/check", get(sysapi::updater_check))
        .route("/sys/updater/manifest", post(sysapi::updater_save_manifest))
        .route(
            "/sys/updater/upload",
            post(sysapi::updater_upload).layer(DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
        .route("/sys/updater/upgrade", post(sysapi::updater_upgrade))
        .route("/sys/backup/export", post(sysapi::backup_export))
        .route(
            "/sys/backup/import",
            post(sysapi::backup_import).layer(DefaultBodyLimit::max(48 * 1024 * 1024)),
        )
        .route("/sys/factory-reset", post(sysapi::factory_reset))
        .route("/sys/components", get(sysapi::get_components))
        .route("/sys/components/toggle", post(sysapi::toggle_component))
        .route("/sys/components/repair", post(sysapi::repair_component))
        .route("/sys/dualcore/sync-nodes", post(sysapi::sync_dualcore_nodes))
        .route("/sys/geodata/tags", get(sysapi::geodata_tags))
        .route("/sys/explain", post(sysapi::explain_route))
        .route("/sys/trace/devices", get(sysapi::trace_devices))
        .route("/sys/trace/devices/alias", put(sysapi::save_device_alias))
        .route("/sys/trace/geo", get(sysapi::trace_geo))
        .route("/sys/trace/wan", get(sysapi::trace_wan))
        .route("/sys/trace/route", get(sysapi::trace::get_route))
        .route("/sys/trace/target", get(sysapi::trace::get_target))
        .route("/sys/trace/run", get(sysapi::trace::get_run))
        .route("/sys/dns-engine", get(sysapi::dns::status))
        .route("/sys/dns-engine/audit", get(sysapi::dns_engine_audit))
        .route(
            "/sys/dns-engine/rules",
            get(sysapi::dns_engine_rules_get).post(sysapi::dns_engine_rules_post),
        )
        .route("/sys/dns-engine/flush", post(sysapi::dns_engine_flush))
        .route("/sys/dns-engine/warmup", post(sysapi::dns::warmup))
        .route("/sys/dns-engine/update-cn-ip", post(sysapi::dns::update_cn_ip))
        .route("/sys/dns-engine/learned/clear", post(sysapi::dns::clear_learned))
        .route("/sys/dns-engine/enable", post(sysapi::dns::enable))
        .route("/sys/dns-engine/disable", post(sysapi::dns::disable))
        .route("/sys/dns-engine/config", post(sysapi::dns::update_config))
        .route(
            "/sys/dns-engine/adblock-subscriptions",
            post(sysapi::dns::save_adblock_subscriptions),
        )
        .route(
            "/sys/dns-engine/adblock-subscriptions/refresh",
            post(sysapi::dns::refresh_adblock_subscriptions),
        )
        .route("/sys/network", get(sysapi::network_status))
        .route("/sys/network/apply", post(sysapi::network_apply))
        .route("/sys/network/rollback", post(sysapi::network_rollback))
        .route("/sys/logs", get(sysapi::system_logs))
        .route(
            "/sys/service/status",
            get(sysapi::service_status).post(sysapi::service_status),
        )
        .route("/sys/service/{action}", post(sysapi::service_action))
        .route("/sys/backup", get(sysapi::dns::backup_archive))
        .route("/sys/netbird", get(sysapi::netbird::get_status))
        .route("/sys/netbird/install", post(sysapi::netbird::post_install))
        .route("/sys/netbird/up", post(sysapi::netbird::post_up))
        .route("/sys/netbird/down", post(sysapi::netbird::post_down))
        .route("/sys/netbird/config", post(sysapi::netbird::post_config))
        .route("/sys/subscription/fetch", post(sysapi::dns::subscription_fetch))
        .route("/sys/protection", get(sysapi::protection_get).put(sysapi::protection_put))
        .route("/sys/protection/disarm", post(sysapi::protection_disarm))
        .route(
            "/sys/dns/overrides",
            get(sysapi::dns_overrides_get).post(sysapi::dns_overrides_post),
        )
        .route("/sys/dns/overrides/{domain}", delete(sysapi::dns_overrides_delete))
        .route("/sys/dns/degradations", get(sysapi::dns_degradations_get))
        .route("/sys/diagnostics/egress", get(sysapi::egress_diagnostics_get))
        .route(
            "/sys/diagnostics/egress/evaluate",
            post(sysapi::egress_diagnostics_evaluate),
        )
        .route("/sys/qdisc", get(sysapi::qdisc_get).post(sysapi::qdisc_apply))
        .route(
            "/sys/topology",
            get(sysapi::topology_get).post(sysapi::topology_apply),
        )
        .route("/sys/topology/confirm", post(sysapi::topology_confirm))
        .route_layer(axum::middleware::from_fn_with_state(
            panel.clone(),
            sysapi::require_auth_middleware,
        ));

    Router::new()
        // Authentic FeiOrg Vue SPA hosted directly from Rust binary
        .route("/", get(webui::index))
        .route("/index.html", get(webui::index))
        .route("/ui", get(|| async { Redirect::permanent("/ui/") }))
        .route("/ui/", get(webui::index))
        .route("/login", get(webui::index))
        .route("/overview", get(webui::index))
        .route("/nodes", get(webui::index))
        .route("/rules", get(webui::index))
        .route("/settings", get(webui::index))
        .route("/dns", get(webui::index))
        .route("/assets/{name}", get(webui::asset))
        .route("/ui/assets/{name}", get(webui::asset))
        .route("/icons/{name}", get(webui::icon))
        .route("/ui/icons/{name}", get(webui::icon))
        // Transparent /api & /api/v1/* reverse proxy to flit-core (with live SSE)
        .route("/api", any(proxy::forward_api))
        .route("/api/", any(proxy::forward_api))
        .route("/api/{*rest}", any(proxy::forward_api))
        // Public health/readiness + dual-auth network confirm + public GET / auth POST ui-meta
        .route("/sys/health", get(sysapi::health))
        .route("/sys/updater/healthz", get(sysapi::updater_healthz))
        .route("/sys/trace/healthz", get(sysapi::trace_healthz))
        .route(
            "/sys/updater/ui-meta",
            get(sysapi::get_ui_meta).post(sysapi::save_ui_meta),
        )
        .route(
            "/sys/network/confirm",
            post(sysapi::network_confirm).layer(DefaultBodyLimit::max(4096)),
        )
        .merge(protected_sys)
        // Emergency zero-JS SSR fallback routes under /ssr/*
        .route(
            "/ssr/login",
            get(|| async { view::login(None) })
                .post(login)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/logout",
            post(logout).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/config/save",
            post(save_config).layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route("/config/backup", get(backup_config))
        .route(
            "/network/change",
            post(change_network).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/dns/config/save",
            post(save_dns_config).layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route(
            "/config/restore",
            post(restore_config).layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route("/style.css", get(stylesheet))
        .route("/panel/feiorg.css", get(feiorg_stylesheet))
        .route("/panel/map.svg", get(geo::image))
        .route("/appearance", post(feiorg::change_appearance).layer(DefaultBodyLimit::max(1024)))
        .route(
            "/action/{name}",
            post(action).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/ssr/{page}", get(page))
        .layer(axum::middleware::from_fn(feiorg::appearance))
        .with_state(panel)
}

fn html(body: String) -> impl IntoResponse {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
            (header::REFERRER_POLICY, "same-origin"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(body),
    )
}

#[cfg(test)]
mod router_tests {
    use super::*;

    #[tokio::test]
    async fn health_is_public_and_migrated_sys_routes_enforce_auth_without_404_or_501() {
        let client = Client::builder().no_proxy().build().unwrap();
        let panel = Panel {
            client: client.clone(),
            stream_client: client.clone(),
            sessions: Arc::default(),
            https: false,
            sys: sysapi::SysState::new(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router(panel)).await;
        });

        let base = format!("http://{addr}");
        for public_path in [
            "/sys/health",
            "/sys/updater/healthz",
            "/sys/updater/ui-meta",
            "/sys/trace/healthz",
        ] {
            let resp = client.get(format!("{base}{public_path}")).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "GET {public_path}");
        }

        let get_routes = [
            "/sys/doctor",
            "/sys/interfaces",
            "/sys/kernel",
            "/sys/kernel/upgrade/status",
            "/sys/jobs/stream",
            "/sys/tune",
            "/sys/dns-engine",
            "/sys/dns-engine/rules",
            "/sys/service/status",
            "/sys/netbird",
            "/sys/trace/target?node_id=test",
            "/sys/trace/route?node_id=test",
            "/sys/backup",
            "/sys/protection",
            "/sys/dns/overrides",
            "/sys/dns/degradations",
            "/sys/diagnostics/egress",
            "/sys/qdisc",
            "/sys/topology",
        ];
        for path in get_routes {
            let resp = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "GET {path}");
        }

        let post_routes = [
            "/sys/kernel/upgrade",
            "/sys/tune/probe",
            "/sys/tune/apply",
            "/sys/updater/ui-meta",
            "/sys/updater/manifest",
            "/sys/updater/upload",
            "/sys/updater/upgrade",
            "/sys/backup/export",
            "/sys/backup/import",
            "/sys/factory-reset",
            "/sys/service/status",
            "/sys/service/start",
            "/sys/service/stop",
            "/sys/components/toggle",
            "/sys/dns-engine/warmup",
            "/sys/dns-engine/update-cn-ip",
            "/sys/dns-engine/learned/clear",
            "/sys/dns-engine/enable",
            "/sys/dns-engine/disable",
            "/sys/dns-engine/config",
            "/sys/dns-engine/adblock-subscriptions",
            "/sys/dns-engine/adblock-subscriptions/refresh",
            "/sys/network/confirm",
            "/sys/netbird/install",
            "/sys/netbird/up",
            "/sys/netbird/down",
            "/sys/netbird/config",
            "/sys/subscription/fetch",
            "/sys/protection/disarm",
            "/sys/dns/overrides",
            "/sys/diagnostics/egress/evaluate",
            "/sys/qdisc",
            "/sys/topology",
            "/sys/topology/confirm",
        ];
        for path in post_routes {
            let resp = client.post(format!("{base}{path}")).json(&json!({})).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "POST {path}");
            let bad = client
                .post(format!("{base}{path}"))
                .header(header::CONTENT_TYPE, "text/plain")
                .body("{malformed")
                .send()
                .await
                .unwrap();
            assert_eq!(bad.status(), StatusCode::UNAUTHORIZED, "POST malformed {path}");
        }

        let oversized_ui_meta = client
            .post(format!("{base}/sys/updater/ui-meta"))
            .header(header::CONTENT_TYPE, "text/plain")
            .body(vec![b'x'; 8192])
            .send()
            .await
            .unwrap();
        assert_eq!(oversized_ui_meta.status(), StatusCode::UNAUTHORIZED);

        server.abort();
    }
}
