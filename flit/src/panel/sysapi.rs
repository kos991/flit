mod managed;
pub(crate) mod admin;
mod app_fp;
mod audit;
mod components;
mod device_fp;
pub(super) mod dns;
pub(super) mod doctor;
pub(crate) mod engine;
pub(super) mod explain;
mod jobs_sse;
pub(super) mod kernel;
pub(super) mod netbird;
mod network;
pub(super) mod trace;
mod trace_devices;
pub(crate) mod tune;
mod updater;

pub(super) use audit::{
    dns_engine_audit, dns_engine_flush, dns_engine_rules_get, dns_engine_rules_post,
    read_dns_text, rollback_dns_rules, stage_dns_rule,
};
pub(super) use components::{
    count_non_empty_lines, get_components, repair_component, sync_dualcore_nodes, toggle_component,
};
pub(super) use explain::explain_route;
pub(super) use jobs_sse::jobs_stream;
pub(super) use network::{network_apply, network_confirm, network_rollback, network_status};
pub(super) use trace_devices::{
    save_device_alias, trace_devices, trace_geo, trace_healthz, trace_wan,
};
pub(crate) use updater::{is_newer_version, manifest_base_url, validate_manifest_url};
pub(super) use updater::{
    backup_export, backup_import, factory_reset, read_configured_manifest_url,
    read_configured_manifest_url_sync, updater_check, updater_healthz, updater_save_manifest,
    updater_upgrade, updater_upload,
};

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    extract::{Path as AxumPath, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::process::Command;

use super::{PROJECTION_STATS, Panel, host};

const UI_META_PATH: &str = "/var/lib/flit-panel/ui-meta.json";
const ALIAS_PATH: &str = "/var/lib/flit-panel/device-aliases.json";
const ADGUARD_CUSTOM_PATH: &str = "/etc/flit/oxidns/adguard_custom.txt";
const CUSTOM_ALLOW_PATH: &str = "/etc/flit/oxidns/custom_allow.txt";
const LEARNED_CN_PATH: &str = "/etc/flit/oxidns/learned_cn.txt";
const CN_IP_PATH: &str = "/etc/flit/oxidns/cn_ip.txt";
const QUERIES_DB_PATH: &str = "/var/lib/flit/oxidns/queries.db";
const GEOSITE_DAT_PATH: &str = "/var/lib/flit/geosite.dat";

type GeositeTagsCacheEntry = (
    String,
    u64,
    Option<SystemTime>,
    Vec<flit_config::app_catalog::GeositeTagInfo>,
);

#[cfg(target_os = "linux")]
pub(super) const CONTROL_APPLY_RPC_TIMEOUT: Duration =
    crate::daemon::control::CONTROL_APPLY_RPC_TIMEOUT;
#[cfg(not(target_os = "linux"))]
pub(super) const CONTROL_APPLY_RPC_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub(super) struct SysState {
    console_title: Arc<Mutex<String>>,
    aliases: Arc<Mutex<HashMap<String, String>>>,
    wan_cache: Arc<Mutex<Option<(Instant, Value)>>>,
    geo_cache: Arc<Mutex<HashMap<String, (Instant, Value)>>>,
    device_probe_cache: Arc<Mutex<Option<(Instant, device_fp::LanProbeSnapshot)>>>,
    device_probe_refreshing: Arc<std::sync::atomic::AtomicBool>,
    trace_dns_cache: Arc<Mutex<Option<(Instant, Vec<Value>)>>>,
    dns_rules_lock: Arc<tokio::sync::Mutex<()>>,
    adblock_enabled: Arc<Mutex<bool>>,
    ip_selector_enabled: Arc<Mutex<bool>>,
    trace_slots: Arc<tokio::sync::Semaphore>,
    route_cache: Arc<Mutex<HashMap<String, (Instant, Value)>>>,
    geosite_tags_cache: Arc<Mutex<Option<GeositeTagsCacheEntry>>>,
}

impl Default for SysState {
    fn default() -> Self {
        Self::new()
    }
}

impl SysState {
    pub(super) fn new() -> Self {
        let title = std::fs::read_to_string(UI_META_PATH)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v["console_title"].as_str().map(str::to_string))
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("FLIT_PANEL_TITLE")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "FeiOrg".to_string());

        let aliases: HashMap<String, String> = std::fs::read_to_string(ALIAS_PATH)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let prefs = dns::load_prefs();

        Self {
            console_title: Arc::new(Mutex::new(title)),
            aliases: Arc::new(Mutex::new(aliases)),
            wan_cache: Arc::default(),
            geo_cache: Arc::default(),
            device_probe_cache: Arc::default(),
            device_probe_refreshing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            trace_dns_cache: Arc::default(),
            dns_rules_lock: Arc::default(),
            adblock_enabled: Arc::new(Mutex::new(prefs.adblock_enabled)),
            ip_selector_enabled: Arc::new(Mutex::new(prefs.ip_selector_enabled)),
            trace_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            route_cache: Arc::default(),
            geosite_tags_cache: Arc::default(),
        }
    }
}

fn json_resp(status: StatusCode, body: Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body.to_string(),
    )
        .into_response()
}

fn err_resp(status: StatusCode, code: &str, message: &str) -> Response {
    json_resp(
        status,
        json!({ "error": { "code": code, "message": message } }),
    )
}

pub(super) fn is_supervisor_conflict(msg: &str) -> bool {
    msg.contains("already running")
}

pub(super) async fn supervisor_call_at_with_timeout(
    sock: &Path,
    method: &'static str,
    params: Value,
    timeout: Duration,
) -> Result<Value, (StatusCode, String)> {
    let sock_buf = sock.to_path_buf();
    match tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call_with_timeout(&sock_buf, method, params, timeout)
    })
    .await
    {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(e)) => {
            let msg = format!("{e:#}");
            let status = if is_supervisor_conflict(&msg) {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_GATEWAY
            };
            Err((status, msg))
        }
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

pub(super) async fn supervisor_call_at(
    sock: &Path,
    method: &'static str,
    params: Value,
) -> Result<Value, (StatusCode, String)> {
    supervisor_call_at_with_timeout(sock, method, params, Duration::from_secs(30)).await
}

pub(super) async fn supervisor_call_with_timeout(
    method: &'static str,
    params: Value,
    timeout: Duration,
) -> Result<Value, (StatusCode, String)> {
    if !flit_config::supervisor::is_available() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "守护进程控制通道不可用".to_owned(),
        ));
    }
    let sock = flit_config::supervisor::socket_path();
    supervisor_call_at_with_timeout(&sock, method, params, timeout).await
}

pub(super) async fn supervisor_call(
    method: &'static str,
    params: Value,
) -> Result<Value, (StatusCode, String)> {
    supervisor_call_with_timeout(method, params, Duration::from_secs(30)).await
}


pub(super) async fn supervisor_control_apply(params: Value) -> Result<Value, (StatusCode, String)> {
    if !flit_config::supervisor::is_available() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "守护进程控制通道不可用".to_owned(),
        ));
    }
    let sock = flit_config::supervisor::socket_path();
    let outcome = supervisor_call_at_with_timeout(
        &sock,
        "control.apply",
        params,
        CONTROL_APPLY_RPC_TIMEOUT,
    )
    .await?;
    if outcome["rolled_back"] == true || outcome["status"].as_str() != Some("last_good") {
        let msg = outcome["error"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("配置事务校验或健康门禁失败，已回滚")
            .to_owned();
        return Err((StatusCode::UNPROCESSABLE_ENTITY, msg));
    }
    Ok(outcome)
}

pub(super) async fn submit_and_wait_job_at(
    sock: &Path,
    kind: &'static str,
    payload: Value,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let submit_timeout = timeout
        .max(Duration::from_millis(200))
        .min(Duration::from_secs(30));
    let submitted = supervisor_call_at_with_timeout(
        sock,
        "job.submit",
        json!({ "kind": kind, "payload": payload }),
        submit_timeout,
    )
    .await
    .map_err(|(st, msg)| {
        let code = if st == StatusCode::CONFLICT {
            "job_conflict"
        } else {
            "job_submit_failed"
        };
        (st, code, msg)
    })?;
    let Some(job_id) = submitted["id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "job_submit_failed",
            "守护进程未返回任务 ID".to_owned(),
        ));
    };

    const MAX_CONSECUTIVE_POLL_ERRORS: u32 = 3;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut since_event_id: i64 = 0;
    let mut consecutive_errors: u32 = 0;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err((
                StatusCode::GATEWAY_TIMEOUT,
                "job_timeout",
                format!("后台任务 {job_id} 执行超时，请稍后刷新查看结果"),
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        let rpc_timeout = remaining
            .max(Duration::from_millis(200))
            .min(Duration::from_secs(30));
        let resp = match supervisor_call_at_with_timeout(
            sock,
            "job.get",
            json!({ "job_id": job_id, "since_event_id": since_event_id }),
            rpc_timeout,
        )
        .await
        {
            Ok(val) => {
                consecutive_errors = 0;
                val
            }
            Err((st, msg)) => {
                consecutive_errors += 1;
                let now_after = tokio::time::Instant::now();
                if consecutive_errors >= MAX_CONSECUTIVE_POLL_ERRORS || now_after >= deadline {
                    return Err((st, "job_poll_failed", msg));
                }
                let sleep_for = poll_interval.min(deadline.saturating_duration_since(now_after));
                if !sleep_for.is_zero() {
                    tokio::time::sleep(sleep_for).await;
                }
                continue;
            }
        };
        if let Some(events) = resp["events"].as_array()
            && let Some(last_id) = events.last().and_then(|e| e["id"].as_i64())
        {
            since_event_id = since_event_id.max(last_id);
        }
        let job = &resp["job"];
        match job["state"].as_str().unwrap_or("") {
            "succeeded" => return Ok(job.clone()),
            "failed" => {
                let err = job["error"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("后台任务执行失败")
                    .to_owned();
                return Err((StatusCode::BAD_GATEWAY, "job_failed", err));
            }
            "cancelled" => {
                return Err((
                    StatusCode::CONFLICT,
                    "job_cancelled",
                    "后台任务已取消".to_owned(),
                ));
            }
            _ => {}
        }
        let now_after = tokio::time::Instant::now();
        if now_after >= deadline {
            return Err((
                StatusCode::GATEWAY_TIMEOUT,
                "job_timeout",
                format!("后台任务 {job_id} 执行超时，请稍后刷新查看结果"),
            ));
        }
        let sleep_for = poll_interval.min(deadline.saturating_duration_since(now_after));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }
}

pub(super) async fn submit_and_wait_job(
    kind: &'static str,
    payload: Value,
    timeout: Duration,
) -> Result<Value, (StatusCode, &'static str, String)> {
    if !flit_config::supervisor::is_available() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用".to_owned(),
        ));
    }
    let sock = flit_config::supervisor::socket_path();
    submit_and_wait_job_at(&sock, kind, payload, timeout, Duration::from_millis(200)).await
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then(|| token.to_owned())
}

tokio::task_local! {
    static VERIFIED_TOKEN: String;
}

async fn verify_bearer(panel: &Panel, headers: &HeaderMap) -> Result<String, Response> {
    let Some(token) = extract_bearer(headers) else {
        return Err(err_resp(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing bearer token",
        ));
    };
    match panel
        .request(Method::GET, "/api/v1/version", Some(&token), None)
        .await
    {
        Ok(_) => Ok(token),
        Err(StatusCode::UNAUTHORIZED) => Err(err_resp(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid or expired bearer token",
        )),
        Err(_) => Err(err_resp(
            StatusCode::BAD_GATEWAY,
            "upstream_unreachable",
            "无法验证转发核心会话",
        )),
    }
}

async fn require_auth(panel: &Panel, headers: &HeaderMap) -> Result<String, Response> {
    if let Ok(token) = VERIFIED_TOKEN.try_with(Clone::clone) {
        return Ok(token);
    }
    verify_bearer(panel, headers).await
}

pub(super) async fn require_auth_middleware(
    State(panel): State<Panel>,
    request: Request,
    next: Next,
) -> Response {
    match verify_bearer(&panel, request.headers()).await {
        Ok(token) => VERIFIED_TOKEN.scope(token, next.run(request)).await,
        Err(resp) => resp,
    }
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.is_empty() || ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn iso_from_unix(secs: u64) -> String {
    // Simple civil UTC timestamp without extra crates.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    iso_from_unix(secs)
}

// ---------------------------------------------------------------------------
// Health, Updater, UI Meta
// ---------------------------------------------------------------------------

pub(super) async fn health() -> Response {
    json_resp(
        StatusCode::OK,
        json!({
            "status": "ok",
            "engine": "flit-panel",
            "version": env!("CARGO_PKG_VERSION"),
        }),
    )
}

pub(super) async fn get_ui_meta(State(panel): State<Panel>) -> Response {
    let title = panel.sys.console_title.lock().unwrap().clone();
    json_resp(
        StatusCode::OK,
        json!({
            "console_title": title,
            "engine": "flit-panel",
        }),
    )
}

#[derive(Deserialize)]
pub(super) struct UiMetaPost {
    console_title: String,
}

pub(super) async fn save_ui_meta(
    State(panel): State<Panel>,
    request: Request,
) -> Response {
    if let Err(resp) = require_auth(&panel, request.headers()).await {
        return resp;
    }
    let is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .map(str::trim)
                .is_some_and(|m| m.eq_ignore_ascii_case("application/json"))
        });
    if !is_json {
        return err_resp(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "请求头 Content-Type 必须是 application/json",
        );
    }
    let Ok(body) = axum::body::to_bytes(request.into_body(), 4096).await else {
        return err_resp(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", "请求体过大");
    };
    let Ok(body) = serde_json::from_slice::<UiMetaPost>(&body) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid_json", "请求体必须是合法 JSON");
    };
    let clean: String = body
        .console_title
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    let title = if clean.is_empty() {
        "FeiOrg".to_string()
    } else {
        clean
    };
    let mut current=panel.sys.console_title.lock().unwrap();
    let payload = json!({ "console_title": title });
    if let Some(parent) = Path::new(UI_META_PATH).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if stage_dns_rule(Path::new(UI_META_PATH),payload.to_string().as_bytes()).is_err(){
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR,"ui_write_failed","保存面板标题失败");
    }
    *current=title;
    json_resp(StatusCode::OK, payload)
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct LogsQuery {
    source: Option<String>,
    lines: Option<usize>,
}

fn normalize_log_source(raw: &str) -> (&'static str, &'static str) {
    match raw.trim() {
        "flit-core" | "core7" | "honk-core" | "flit-core.service" => {
            ("flit-core", "flit-core.service")
        }
        "oxidns" | "honk-oxidns" | "flit-oxidns" | "flit-oxidns.service" => {
            ("oxidns", "flit-oxidns.service")
        }
        "flit-panel" | "honkd" | "flit-panel.service" => ("flit-panel", "flit-panel.service"),
        "flitd" | "flitd.service" | "all" => ("flitd", "flitd.service"),
        _ => ("flit-core", "flit-core.service"),
    }
}

pub(super) async fn system_logs(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let raw_src = q.source.unwrap_or_else(|| "flit-core".to_string());
    let (canonical, legacy_unit) = normalize_log_source(&raw_src);
    let count = q.lines.unwrap_or(150).clamp(1, 500);

    if flit_config::supervisor::is_available() {
        let sock = flit_config::supervisor::socket_path();
        let src_send = canonical.to_owned();
        let rpc_res = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock,
                "service.logs",
                json!({ "source": src_send, "lines": count }),
            )
        })
        .await;
        let lines: Vec<String> = match rpc_res {
            Ok(Ok(val)) => {
                let rows: Vec<String> = val["lines"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                if rows.is_empty() {
                    vec![format!("{canonical} 暂无日志")]
                } else {
                    rows
                }
            }
            Ok(Err(e)) => vec![format!("读取 {canonical} 日志失败: {e}")],
            Err(e) => vec![format!("读取 {canonical} 日志失败: {e}")],
        };
        return json_resp(
            StatusCode::OK,
            json!({
                "source": canonical,
                "lines": lines,
                "count": lines.len(),
                "log_file": format!("flitd.service ({canonical})"),
            }),
        );
    }

    let lines_arg = format!("--lines={count}");
    let unit_arg = format!("--unit={legacy_unit}");
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("journalctl")
            .args(["--no-pager", "--output=short-iso", &lines_arg, &unit_arg])
            .kill_on_drop(true)
            .output(),
    )
    .await;
    let lines: Vec<String> = match out {
        Ok(Ok(res)) if res.status.success() => String::from_utf8_lossy(&res.stdout)
            .lines()
            .map(str::to_string)
            .collect(),
        _ => vec![format!("journalctl 不可用或 {legacy_unit} 暂无日志")],
    };
    json_resp(
        StatusCode::OK,
        json!({
            "source": raw_src,
            "lines": lines,
            "count": lines.len(),
            "log_file": legacy_unit,
        }),
    )
}

async fn query_service_status(panel: &Panel, token: &str) -> Response {
    let rt = panel.request(Method::GET, "/api/v1/runtime", Some(token), None).await;
    let svc = doctor::service_summary("flit-core.service");
    let svc = if svc.available || svc.active {
        svc
    } else {
        let legacy = doctor::service_summary("core7.service");
        if legacy.available || legacy.active { legacy } else { svc }
    };
    let (active, sub_state, state_label) = match &rt {
        Ok(v) if v["running"].as_bool() == Some(true) && v["state"].as_str() != Some("suspended") => {
            (true, "running", "active")
        }
        Ok(v) if v["state"].as_str() == Some("suspended") => (false, "suspended", "suspended"),
        _ if svc.active => (true, "running", "active"),
        _ => (false, svc.sub_state.as_str(), if svc.active_state.is_empty() { "inactive" } else { svc.active_state.as_str() }),
    };
    json_resp(
        StatusCode::OK,
        json!({
            "ok": active,
            "active": active,
            "status": state_label,
            "sub_state": sub_state,
            "unit": svc.unit,
            "runtime_reachable": rt.is_ok(),
        }),
    )
}

pub(super) async fn service_status(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    query_service_status(&panel, &token).await
}

pub(super) async fn service_action(
    State(panel): State<Panel>,
    headers: HeaderMap,
    AxumPath(action): AxumPath<String>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    match action.as_str() {
        "reload" => match panel
            .request(
                Method::POST,
                "/api/v1/operations/reload",
                Some(&token),
                Some(json!({})),
            )
            .await
        {
            Ok(v) => json_resp(StatusCode::OK, v),
            Err(st) => err_resp(st, "reload_failed", "热重载失败"),
        },
        "restart" => match panel
            .request(
                Method::POST,
                "/api/v1/operations/reload?restart=true",
                Some(&token),
                Some(json!({})),
            )
            .await
        {
            Ok(v) => json_resp(StatusCode::OK, v),
            Err(st) => err_resp(st, "restart_failed", "重启提交失败"),
        },
        "start" => match panel
            .request(
                Method::POST,
                "/api/v1/operations/resume",
                Some(&token),
                Some(json!({})),
            )
            .await
        {
            Ok(v) => json_resp(StatusCode::OK, v),
            Err(st) => err_resp(st, "start_failed", "启动服务失败"),
        },
        "stop" => match panel
            .request(
                Method::POST,
                "/api/v1/operations/suspend",
                Some(&token),
                Some(json!({})),
            )
            .await
        {
            Ok(v) => json_resp(StatusCode::OK, v),
            Err(st) => err_resp(st, "stop_failed", "停止服务失败"),
        },
        "status" => query_service_status(&panel, &token).await,
        _ => err_resp(StatusCode::BAD_REQUEST, "invalid_action", "不支持的服务操作"),
    }
}

pub(super) async fn metrics(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let cores = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let (l1, l5, l15) = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| {
            let mut p = s.split_whitespace();
            let a = p.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
            let b = p.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
            let c = p.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
            (a, b, c)
        })
        .unwrap_or((0.0, 0.0, 0.0));
    let (mem_total, mem_avail, swap_total, swap_free) = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .map(|s| {
            let mut mt = 0u64;
            let mut ma = 0u64;
            let mut st = 0u64;
            let mut sf = 0u64;
            for line in s.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && let Some(kb) = v.split_whitespace().next().and_then(|n| n.parse::<u64>().ok())
                {
                    let bytes = kb * 1024;
                    match k.trim() {
                        "MemTotal" => mt = bytes,
                        "MemAvailable" => ma = bytes,
                        "SwapTotal" => st = bytes,
                        "SwapFree" => sf = bytes,
                        _ => {}
                    }
                }
            }
            (mt, ma, st, sf)
        })
        .unwrap_or((0, 0, 0, 0));
    let mem_used = mem_total.saturating_sub(mem_avail);
    let used_pct = if mem_total > 0 {
        ((mem_used as f64) * 1000.0 / (mem_total as f64)).round() / 10.0
    } else {
        0.0
    };
    let uptime_sec = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0);
    let model = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("model name").then(|| v.trim().to_string())
            })
        })
        .unwrap_or_default();
    let usage_pct = (((l1 / (cores as f64)) * 100.0).min(100.0) * 10.0).round() / 10.0;

    json_resp(
        StatusCode::OK,
        json!({
            "status": "ok",
            "available": mem_total > 0 || uptime_sec > 0,
            "engine": "flit-panel",
            "timestamp": iso_now(),
            "uptime_sec": uptime_sec,
            "cpu": {
                "usage_pct": usage_pct,
                "cores": cores,
                "load1": l1,
                "load5": l5,
                "load15": l15,
                "model": model,
            },
            "memory": {
                "total_bytes": mem_total,
                "used_bytes": mem_used,
                "available_bytes": mem_avail,
                "used_pct": used_pct,
                "swap_total_bytes": swap_total,
                "swap_used_bytes": swap_total.saturating_sub(swap_free),
            },
        }),
    )
}

async fn forward_core_json(
    panel: &Panel,
    headers: &HeaderMap,
    method: Method,
    path: &str,
    payload: Option<Value>,
) -> Response {
    let token = match require_auth(panel, headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    match panel.request(method, path, Some(&token), payload).await {
        Ok(val) => json_resp(StatusCode::OK, val),
        Err(st) => err_resp(st, "core_request_failed", "flit-core 控制面请求失败"),
    }
}

pub(super) async fn protection_get(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    match panel.request(Method::GET, "/api/v1/protection", Some(&token), None).await {
        Ok(val) => json_resp(StatusCode::OK, val),
        Err(_) => {
            let path = crate::protection::policy_path();
            match crate::protection::load_policy_at(&path) {
                Ok(disk) => json_resp(
                    StatusCode::OK,
                    json!({
                        "policy": disk,
                        "live": null,
                        "core_reachable": false,
                    }),
                ),
                Err(err) => err_resp(StatusCode::SERVICE_UNAVAILABLE, "protection_unavailable", &format!("{err:#}")),
            }
        }
    }
}

pub(super) async fn protection_put(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(payload): Json<crate::protection::ProtectionPolicy>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    if let Err(err) = crate::protection::validate_policy(&payload) {
        return err_resp(StatusCode::UNPROCESSABLE_ENTITY, "invalid_protection_policy", &format!("{err:#}"));
    }
    let body = serde_json::to_value(&payload).unwrap_or_else(|_| json!({}));
    match panel
        .request(Method::PUT, "/api/v1/protection", Some(&token), Some(body))
        .await
    {
        Ok(val) => json_resp(StatusCode::OK, val),
        Err(st) => err_resp(st, "protection_apply_failed", "应用 Fail-Closed 保护策略失败"),
    }
}

pub(super) async fn protection_disarm(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let disk_res = crate::protection::disarm_policy_at(&crate::protection::policy_path());
    match panel
        .request(Method::POST, "/api/v1/protection/disarm", Some(&token), Some(json!({})))
        .await
    {
        Ok(val) => json_resp(StatusCode::OK, val),
        Err(st) => match disk_res {
            Ok(policy) => {
                let unpinned = crate::protection::remove_tcx_pin_at(
                    &crate::protection::tcx_pin_path(),
                )
                .unwrap_or(false);
                json_resp(
                    StatusCode::OK,
                    json!({
                        "ok": true,
                        "disk_disarmed": true,
                        "unpinned_tcx_link": unpinned,
                        "core_reachable": false,
                        "policy": policy,
                    }),
                )
            }
            Err(_) => err_resp(st, "protection_disarm_failed", "解除保护策略失败"),
        },
    }
}

pub(super) async fn dns_overrides_get(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    forward_core_json(&panel, &headers, Method::GET, "/api/v1/dns/overrides", None).await
}

pub(super) async fn dns_overrides_post(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    forward_core_json(&panel, &headers, Method::POST, "/api/v1/dns/overrides", Some(payload)).await
}

pub(super) async fn dns_overrides_delete(
    State(panel): State<Panel>,
    headers: HeaderMap,
    AxumPath(domain): AxumPath<String>,
) -> Response {
    let domain = domain.trim().trim_start_matches('/').to_string();
    if domain.is_empty() || domain.contains('/') || domain.contains("..") {
        return err_resp(StatusCode::BAD_REQUEST, "invalid_domain", "无效的域名参数");
    }
    forward_core_json(
        &panel,
        &headers,
        Method::DELETE,
        &format!("/api/v1/dns/overrides/{domain}"),
        None,
    )
    .await
}

pub(super) async fn dns_degradations_get(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    forward_core_json(&panel, &headers, Method::GET, "/api/v1/dns/degradations", None).await
}

pub(super) async fn egress_diagnostics_get(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    forward_core_json(&panel, &headers, Method::GET, "/api/v1/diagnostics/egress", None).await
}

pub(super) async fn egress_diagnostics_evaluate(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    forward_core_json(
        &panel,
        &headers,
        Method::POST,
        "/api/v1/diagnostics/egress/evaluate",
        Some(payload),
    )
    .await
}

pub(super) async fn qdisc_get(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&panel, &headers).await {
        return r;
    }
    match supervisor_call("qdisc.get", json!({})).await {
        Ok(val) => json_resp(StatusCode::OK, val),
        Err((st, msg)) => err_resp(st, "qdisc_get_failed", &msg),
    }
}

pub(super) async fn qdisc_apply(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if let Err(r) = require_auth(&panel, &headers).await {
        return r;
    }
    match supervisor_call_with_timeout("qdisc.apply", payload, Duration::from_secs(25)).await {
        Ok(val) => json_resp(StatusCode::OK, val),
        Err((st, msg)) => err_resp(st, "qdisc_apply_failed", &msg),
    }
}

pub(super) async fn topology_get(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&panel, &headers).await {
        return r;
    }
    match supervisor_call("topology.get", json!({})).await {
        Ok(val) => json_resp(StatusCode::OK, val),
        Err((st, msg)) => err_resp(st, "topology_get_failed", &msg),
    }
}

pub(super) async fn topology_apply(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if let Err(r) = require_auth(&panel, &headers).await {
        return r;
    }
    match supervisor_call("topology.apply", payload).await {
        Ok(val) => json_resp(StatusCode::OK, val),
        Err((st, msg)) => err_resp(st, "topology_apply_failed", &msg),
    }
}

pub(super) async fn topology_confirm(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if let Err(r) = require_auth(&panel, &headers).await {
        return r;
    }
    match supervisor_call("topology.confirm", payload).await {
        Ok(val) => json_resp(StatusCode::OK, val),
        Err((st, msg)) => err_resp(st, "topology_confirm_failed", &msg),
    }
}

fn resolve_geosite_path() -> std::path::PathBuf {
    std::env::var("FLIT_GEOSITE_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(GEOSITE_DAT_PATH))
}

fn load_cached_geosite_tags(
    cache: &Mutex<Option<GeositeTagsCacheEntry>>,
    path: &Path,
) -> Vec<flit_config::app_catalog::GeositeTagInfo> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Vec::new();
    };
    let path_key = path.to_string_lossy().into_owned();
    let len = meta.len();
    let mtime = meta.modified().ok();
    if let Ok(guard) = cache.lock()
        && let Some((c_path, c_len, c_mtime, c_tags)) = guard.as_ref()
        && *c_path == path_key
        && *c_len == len
        && *c_mtime == mtime
    {
        return c_tags.clone();
    }
    let Ok(tags) = flit_config::app_catalog::list_geosite_tags(path) else {
        return Vec::new();
    };
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((path_key, len, mtime, tags.clone()));
    }
    tags
}

pub(super) async fn geodata_tags(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&panel, &headers).await {
        return r;
    }
    let path = resolve_geosite_path();
    let cache = Arc::clone(&panel.sys.geosite_tags_cache);
    let tags = tokio::task::spawn_blocking(move || load_cached_geosite_tags(&cache, &path))
        .await
        .unwrap_or_default();
    json_resp(
        StatusCode::OK,
        json!({ "total": tags.len(), "tags": tags }),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    #[test]
    fn geodata_tags_cache_reads_file_and_degrades_gracefully_when_missing() {
        let cache = Mutex::new(None);
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.dat");
        assert!(super::load_cached_geosite_tags(&cache, &missing).is_empty());

        // Minimal protobuf GeoSiteList with one tag "oracle" containing 1 domain
        let mut dom = Vec::new();
        dom.push((2u8 << 3) | 2);
        dom.push(10);
        dom.extend_from_slice(b"oracle.com");
        let mut entry = Vec::new();
        entry.push((1u8 << 3) | 2);
        entry.push(6);
        entry.extend_from_slice(b"ORACLE");
        entry.push((2u8 << 3) | 2);
        entry.push(dom.len() as u8);
        entry.extend_from_slice(&dom);
        let mut root = Vec::new();
        root.push((1u8 << 3) | 2);
        root.push(entry.len() as u8);
        root.extend_from_slice(&entry);

        let file = dir.path().join("geosite.dat");
        std::fs::write(&file, &root).unwrap();
        let first = super::load_cached_geosite_tags(&cache, &file);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].tag, "oracle");
        assert_eq!(first[0].count, 1);

        // Cache hit returns identical payload
        let second = super::load_cached_geosite_tags(&cache, &file);
        assert_eq!(second, first);
    }

    #[test]
    fn normalize_log_source_maps_canonical_and_legacy_names() {
        assert_eq!(super::normalize_log_source("flit-core"), ("flit-core", "flit-core.service"));
        assert_eq!(super::normalize_log_source("core7"), ("flit-core", "flit-core.service"));
        assert_eq!(super::normalize_log_source("honk-core"), ("flit-core", "flit-core.service"));
        assert_eq!(super::normalize_log_source("oxidns"), ("oxidns", "flit-oxidns.service"));
        assert_eq!(super::normalize_log_source("honk-oxidns"), ("oxidns", "flit-oxidns.service"));
        assert_eq!(super::normalize_log_source("flit-panel"), ("flit-panel", "flit-panel.service"));
        assert_eq!(super::normalize_log_source("honkd"), ("flit-panel", "flit-panel.service"));
        assert_eq!(super::normalize_log_source("flitd"), ("flitd", "flitd.service"));
        assert_eq!(super::normalize_log_source("unknown"), ("flit-core", "flit-core.service"));
    }
}
