mod managed;
pub(crate) mod admin;
mod app_fp;
mod device_fp;
mod engine;
pub(super) mod dns;
pub(super) mod doctor;
pub(super) mod explain;
pub(super) mod kernel;
pub(super) mod netbird;
pub(super) mod trace;
pub(crate) mod tune;

pub(super) use explain::explain_route;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Path as AxumPath, Query, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use futures_core::Stream;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::process::Command;
use tokio::sync::mpsc;
use uuid::Uuid;
use std::io::{self, Write};

use super::{PROJECTION_STATS, Panel, host, routing};

const UI_META_PATH: &str = "/var/lib/flit-panel/ui-meta.json";
const ALIAS_PATH: &str = "/var/lib/flit-panel/device-aliases.json";
const ADGUARD_CUSTOM_PATH: &str = "/etc/flit/oxidns/adguard_custom.txt";
const CUSTOM_ALLOW_PATH: &str = "/etc/flit/oxidns/custom_allow.txt";
const LEARNED_CN_PATH: &str = "/etc/flit/oxidns/learned_cn.txt";
const CN_IP_PATH: &str = "/etc/flit/oxidns/cn_ip.txt";
const QUERIES_DB_PATH: &str = "/var/lib/flit/oxidns/queries.db";

#[derive(Clone)]
struct PendingNetworkConfirm {
    nonce: String,
    id: String,
    token: String,
    expires_at: SystemTime,
}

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
    pending_network_confirm: Arc<Mutex<Option<PendingNetworkConfirm>>>,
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
            pending_network_confirm: Arc::default(),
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

pub(super) async fn supervisor_call(
    method: &'static str,
    params: Value,
) -> Result<Value, (StatusCode, String)> {
    if !flit_config::supervisor::is_available() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "守护进程控制通道不可用".to_owned(),
        ));
    }
    let sock = flit_config::supervisor::socket_path();
    supervisor_call_at(&sock, method, params).await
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

struct JobSseStream {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl Stream for JobSseStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

fn format_sse_frame(id: Option<i64>, event: &str, data: &Value) -> Bytes {
    let mut out = String::new();
    if let Some(id) = id {
        out.push_str(&format!("id: {id}\n"));
    }
    out.push_str(&format!("event: {event}\ndata: {data}\n\n"));
    Bytes::from(out)
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct JobsStreamQuery {
    job_id: Option<String>,
    since_event_id: Option<i64>,
    limit: Option<usize>,
}

fn job_fingerprint(job: &Value) -> (String, u8, String) {
    (
        job["state"].as_str().unwrap_or("").to_owned(),
        job["progress"].as_u64().unwrap_or(0).min(100) as u8,
        job["updated_at"].as_str().unwrap_or("").to_owned(),
    )
}

async fn poll_jobs_sse_step(
    sock: &Path,
    filter_job_id: Option<&str>,
    initial_cursor: i64,
    limit: usize,
    cursors: &mut HashMap<String, i64>,
    last_states: &mut HashMap<String, (String, u8, String)>,
    tx: &mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> bool {
    if tx.is_closed() {
        return false;
    }

    if let Some(job_id) = filter_job_id {
        let cursor = cursors.get(job_id).copied().unwrap_or(initial_cursor);
        let resp = match supervisor_call_at(
            sock,
            "job.get",
            json!({ "job_id": job_id, "since_event_id": cursor }),
        )
        .await
        {
            Ok(val) => val,
            Err((_, msg)) => {
                return tx
                    .send(Ok(format_sse_frame(None, "error", &json!({ "error": msg }))))
                    .await
                    .is_ok();
            }
        };
        let job = &resp["job"];
        let fp = job_fingerprint(job);
        let state_changed = last_states.get(job_id) != Some(&fp);
        if state_changed
            && tx
                .send(Ok(format_sse_frame(None, "job", job)))
                .await
                .is_err()
        {
            return false;
        }
        let mut next_cursor = cursor;
        if let Some(events) = resp["events"].as_array() {
            for ev in events {
                let ev_id = ev["id"].as_i64();
                if let Some(id) = ev_id {
                    if id <= cursor {
                        continue;
                    }
                    next_cursor = next_cursor.max(id);
                }
                if tx
                    .send(Ok(format_sse_frame(ev_id, "job_event", ev)))
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
        cursors.insert(job_id.to_owned(), next_cursor);
        if state_changed {
            last_states.insert(job_id.to_owned(), fp);
        }
        return true;
    }

    let list_resp = match supervisor_call_at(sock, "job.list", json!({ "limit": limit })).await {
        Ok(val) => val,
        Err((_, msg)) => {
            return tx
                .send(Ok(format_sse_frame(None, "error", &json!({ "error": msg }))))
                .await
                .is_ok();
        }
    };
    let Some(jobs) = list_resp["jobs"].as_array() else {
        return true;
    };
    let mut seen_ids = HashSet::with_capacity(jobs.len());
    for job in jobs {
        let Some(id) = job["id"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        seen_ids.insert(id.to_owned());
        let fp = job_fingerprint(job);
        let state_changed = last_states.get(id) != Some(&fp);
        let is_active = matches!(fp.0.as_str(), "queued" | "running");
        if !(state_changed || is_active) {
            continue;
        }
        if tx.is_closed() {
            return false;
        }
        let cursor = cursors.get(id).copied().unwrap_or(initial_cursor);
        let Ok(detail) = supervisor_call_at(
            sock,
            "job.get",
            json!({ "job_id": id, "since_event_id": cursor }),
        )
        .await
        else {
            // Keep prior last_states/cursors intact so the next tick retries and delivers missed events.
            continue;
        };
        if state_changed
            && tx
                .send(Ok(format_sse_frame(None, "job", job)))
                .await
                .is_err()
        {
            return false;
        }
        let mut next_cursor = cursor;
        if let Some(events) = detail["events"].as_array() {
            for ev in events {
                let ev_id = ev["id"].as_i64();
                if let Some(eid) = ev_id {
                    if eid <= cursor {
                        continue;
                    }
                    next_cursor = next_cursor.max(eid);
                }
                if tx
                    .send(Ok(format_sse_frame(ev_id, "job_event", ev)))
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
        cursors.insert(id.to_owned(), next_cursor);
        last_states.insert(id.to_owned(), fp);
    }
    cursors.retain(|k, _| seen_ids.contains(k));
    last_states.retain(|k, _| seen_ids.contains(k));
    true
}

pub(super) async fn jobs_stream(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(query): Query<JobsStreamQuery>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let filter_job_id = query
        .job_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let initial_cursor = query
        .since_event_id
        .or_else(|| {
            headers
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<i64>().ok())
        })
        .unwrap_or(0)
        .max(0);
    let limit = query.limit.unwrap_or(20).clamp(1, 100);
    let sock = flit_config::supervisor::socket_path();

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    tokio::spawn(async move {
        let mut cursors = HashMap::new();
        let mut last_states = HashMap::new();
        loop {
            if !poll_jobs_sse_step(
                &sock,
                filter_job_id.as_deref(),
                initial_cursor,
                limit,
                &mut cursors,
                &mut last_states,
                &tx,
            )
            .await
            {
                break;
            }
            tokio::select! {
                _ = tx.closed() => break,
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
        }
    });

    let mut out_headers = HeaderMap::new();
    out_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    out_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    out_headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    (
        StatusCode::OK,
        out_headers,
        Body::from_stream(JobSseStream { rx }),
    )
        .into_response()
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

fn normalize_network_pending(raw: &Value, now_secs: u64) -> Option<Value> {
    if raw.is_null() {
        return None;
    }
    let id = raw["id"].as_str()?;
    let iface = raw["interface"].as_str().unwrap_or("");
    let prev_addr = raw["previous"]["address"]
        .as_str()
        .or_else(|| raw["previous_address"].as_str())
        .unwrap_or("");
    let prev_gw = raw["previous"]["gateway"]
        .as_str()
        .or_else(|| raw["previous_gateway"].as_str())
        .unwrap_or("");
    let app_addr = raw["applied"]["address"]
        .as_str()
        .or_else(|| raw["address"].as_str())
        .unwrap_or("");
    let app_gw = raw["applied"]["gateway"]
        .as_str()
        .or_else(|| raw["gateway"].as_str())
        .unwrap_or("");

    let (deadline_iso, remaining_sec) = match raw["deadline"].as_u64() {
        Some(ts) => (iso_from_unix(ts), ts.saturating_sub(now_secs)),
        None => match raw["deadline"].as_str() {
            Some(s) if !s.is_empty() => (
                s.to_string(),
                raw["remaining_sec"].as_u64().unwrap_or(120),
            ),
            _ => {
                let ts = now_secs.saturating_add(120);
                (iso_from_unix(ts), 120)
            }
        },
    };

    Some(json!({
        "id": id,
        "interface": iface,
        "previous": {
            "address": prev_addr,
            "gateway": prev_gw,
        },
        "applied": {
            "address": app_addr,
            "gateway": app_gw,
        },
        "address": app_addr,
        "gateway": app_gw,
        "previous_address": prev_addr,
        "previous_gateway": prev_gw,
        "deadline": deadline_iso,
        "remaining_sec": remaining_sec,
    }))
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

pub(super) async fn updater_healthz() -> Response {
    json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "engine": "flit-panel",
            "managed_by_bundle": true,
        }),
    )
}

pub(super) fn current_deb_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    }
}

pub(crate) fn validate_manifest_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("更新源 URL 长度超限或包含非法字符");
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err("HTTPS 更新源主机名无效");
        }
        let host = authority.split(':').next().unwrap_or("");
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>()
            && (ip.is_link_local() || ip.is_unspecified())
        {
            return Err("禁止使用链路本地或未指定地址作为更新源");
        }
        return Ok(trimmed.to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') || authority.is_empty() {
            return Err("HTTP 更新源主机名无效");
        }
        let host = authority.split(':').next().unwrap_or("");
        let Ok(ip) = host.parse::<std::net::Ipv4Addr>() else {
            return Err("HTTP 仅允许局域网 IPv4 地址，公网请使用 HTTPS");
        };
        if ip.is_link_local() || ip.is_unspecified() {
            return Err("禁止使用链路本地或未指定地址作为更新源");
        }
        if ip.is_private() || ip.is_loopback() {
            return Ok(trimmed.to_owned());
        }
        return Err("HTTP 仅允许局域网私网或回环地址，公网请使用 HTTPS");
    }
    Err("更新源仅支持 https:// 或局域网 http://")
}

fn split_pre_and_rev(rest: &str, allow_bare_rev: bool) -> (String, u64) {
    if rest.is_empty() {
        return (String::new(), 0);
    }
    if allow_bare_rev {
        if let Ok(rev) = rest.parse::<u64>() {
            return (String::new(), rev);
        }
    }
    if let Some((left, right)) = rest.rsplit_once('-') {
        if let Ok(rev) = right.parse::<u64>() {
            return (left.to_owned(), rev);
        }
    }
    (rest.to_owned(), 0)
}

fn parse_simple_semver(raw: &str) -> Option<(u64, u64, u64, String, u64)> {
    let s = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let (core, pre, rev) = if let Some((c, rest)) = s.split_once('~') {
        let (p, r) = split_pre_and_rev(rest, false);
        (c, p, r)
    } else if let Some((c, rest)) = s.split_once('-') {
        let (p, r) = split_pre_and_rev(rest, true);
        (c, p, r)
    } else {
        (s, String::new(), 0)
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre, rev))
}

pub(super) fn is_newer_version(latest: &str, current: &str) -> bool {
    let (Some((la, lb, lc, lp, lrev)), Some((ca, cb, cc, cp, crev))) =
        (parse_simple_semver(latest), parse_simple_semver(current))
    else {
        return false;
    };
    if (la, lb, lc) != (ca, cb, cc) {
        return (la, lb, lc) > (ca, cb, cc);
    }
    match (lp.is_empty(), cp.is_empty()) {
        (true, false) => return true,
        (false, true) => return false,
        (true, true) => {}
        (false, false) => {
            let lparts: Vec<&str> = lp.split('.').collect();
            let cparts: Vec<&str> = cp.split('.').collect();
            for i in 0..lparts.len().max(cparts.len()) {
                match (lparts.get(i), cparts.get(i)) {
                    (None, Some(_)) => return false,
                    (Some(_), None) => return true,
                    (Some(l), Some(c)) if l != c => {
                        return match (l.parse::<u64>(), c.parse::<u64>()) {
                            (Ok(ln), Ok(cn)) => ln > cn,
                            (Ok(_), Err(_)) => false,
                            (Err(_), Ok(_)) => true,
                            _ => l > c,
                        };
                    }
                    _ => {}
                }
            }
        }
    }
    lrev > crev
}

pub(crate) fn manifest_base_url(manifest_url: &str) -> Option<String> {
    let valid = validate_manifest_url(manifest_url).ok()?;
    if valid.is_empty() {
        return None;
    }
    let scheme_end = valid.find("://")? + 3;
    let slash = valid[scheme_end..].rfind('/')?;
    Some(valid[..scheme_end + slash].trim_end_matches('/').to_owned())
}

pub(super) fn extract_manifest_url_from_extras(v: &Value) -> String {
    match v.get("manifest_url") {
        Some(val) => val.as_str().unwrap_or("").trim().to_owned(),
        None => crate::setup::DEFAULT_MANIFEST_URL.to_owned(),
    }
}

pub(super) fn read_configured_manifest_url_sync() -> String {
    if !flit_config::supervisor::is_available() {
        return String::new();
    }
    let sock = flit_config::supervisor::socket_path();
    flit_config::supervisor::call(&sock, "host.extras", json!({}))
        .ok()
        .map(|v| extract_manifest_url_from_extras(&v))
        .unwrap_or_default()
}

pub(super) async fn read_configured_manifest_url() -> String {
    if !flit_config::supervisor::is_available() {
        return String::new();
    }
    let sock = flit_config::supervisor::socket_path();
    tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(&sock, "host.extras", json!({}))
    })
    .await
    .ok()
    .and_then(|r| r.ok())
    .map(|v| extract_manifest_url_from_extras(&v))
    .unwrap_or_default()
}

pub(super) async fn fetch_manifest_json(client: &reqwest::Client) -> Option<(String, Value)> {
    let manifest_url = read_configured_manifest_url().await;
    let valid = validate_manifest_url(&manifest_url).ok()?;
    if valid.is_empty() {
        return None;
    }
    let resp = client
        .get(&valid)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<Value>().await.ok()?;
    Some((valid, body))
}

pub(super) async fn updater_save_manifest(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let raw = body["manifest_url"].as_str().unwrap_or("");
    let url = match validate_manifest_url(raw) {
        Ok(u) => u,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, "invalid_manifest_url", msg),
    };
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let sock = flit_config::supervisor::socket_path();
    let url_send = url.clone();
    match tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(&sock, "host.extras", json!({ "manifest_url": url_send }))
    })
    .await
    {
        Ok(Ok(_)) => json_resp(StatusCode::OK, json!({ "ok": true, "manifest_url": url })),
        Ok(Err(e)) => err_resp(StatusCode::BAD_GATEWAY, "manifest_save_failed", &format!("{e:#}")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "join_error", &e.to_string()),
    }
}

pub(super) async fn updater_upload(
    State(panel): State<Panel>,
    headers: HeaderMap,
    mut fields: axum::extract::Multipart,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let upload_dir = Path::new(crate::upgrade::UPLOAD_DIR);
    if let Err(e) = std::fs::create_dir_all(upload_dir) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "upload_dir_error",
            &e.to_string(),
        );
    }

    let mut saved: Option<(std::path::PathBuf, String)> = None;
    while let Ok(Some(mut field)) = fields.next_field().await {
        let name = field.name().unwrap_or("");
        if !matches!(name, "package" | "file" | "deb") {
            continue;
        }
        let dest = upload_dir.join(format!("{}.deb", Uuid::new_v4()));
        let mut file = match std::fs::File::create(&dest) {
            Ok(f) => f,
            Err(e) => {
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "upload_write_failed",
                    &e.to_string(),
                );
            }
        };
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut head = Vec::with_capacity(8);
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    total += chunk.len() as u64;
                    if total > 128 * 1024 * 1024 {
                        let _ = std::fs::remove_file(&dest);
                        return err_resp(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "package_too_large",
                            "安装包超过 128MB 限制",
                        );
                    }
                    if head.len() < 8 {
                        let need = 8 - head.len();
                        head.extend_from_slice(&chunk[..chunk.len().min(need)]);
                    }
                    hasher.update(&chunk);
                    if let Err(e) = file.write_all(&chunk) {
                        let _ = std::fs::remove_file(&dest);
                        return err_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "upload_write_failed",
                            &e.to_string(),
                        );
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = std::fs::remove_file(&dest);
                    return err_resp(StatusCode::BAD_REQUEST, "upload_stream_error", "读取上传流失败");
                }
            }
        }
        if let Err(e) = file.flush().and_then(|()| file.sync_all()) {
            let _ = std::fs::remove_file(&dest);
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "upload_sync_failed",
                &e.to_string(),
            );
        }
        if head.as_slice() != b"!<arch>\n" {
            let _ = std::fs::remove_file(&dest);
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_deb",
                "上传的文件不是有效的 Debian (.deb) 安装包",
            );
        }
        let sha = format!("{:x}", hasher.finalize());
        saved = Some((dest, sha));
        break;
    }

    let Some((deb_path, sha256)) = saved else {
        return err_resp(StatusCode::BAD_REQUEST, "missing_package", "未找到 package 文件字段");
    };
    let sock = flit_config::supervisor::socket_path();
    let deb_str = deb_path.to_string_lossy().to_string();
    let sha_send = sha256.clone();
    match tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(
            &sock,
            "system.upgrade_apply",
            json!({ "deb_path": deb_str, "sha256": sha_send }),
        )
    })
    .await
    {
        Ok(Ok(res)) => json_resp(
            StatusCode::ACCEPTED,
            json!({
                "status": "queued",
                "sha256": sha256,
                "unit": res["unit"].as_str().unwrap_or("flit-upgrade-worker"),
            }),
        ),
        Ok(Err(e)) => {
            let _ = std::fs::remove_file(&deb_path);
            err_resp(StatusCode::BAD_GATEWAY, "upgrade_queue_failed", &format!("{e:#}"))
        }
        Err(e) => {
            let _ = std::fs::remove_file(&deb_path);
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, "join_error", &e.to_string())
        }
    }
}

pub(super) async fn updater_upgrade(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let state = match supervisor_call("control.state", json!({})).await {
        Ok(v) => v,
        Err((st, msg)) => {
            let code = if st == StatusCode::SERVICE_UNAVAILABLE {
                "supervisor_unavailable"
            } else {
                "upgrade_state_failed"
            };
            return err_resp(st, code, &msg);
        }
    };
    let raw_manifest = state["defaults"]["manifest_url"]
        .as_str()
        .unwrap_or("")
        .trim();
    if raw_manifest.is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "manifest_not_configured",
            "尚未配置更新源 URL，请先配置 release.json 地址或上传本地 .deb 安装包",
        );
    }
    let Ok(manifest_url) = validate_manifest_url(raw_manifest) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_manifest_url",
            "配置的更新源 URL 无效",
        );
    };
    let job = match supervisor_call(
        "job.submit",
        json!({
            "kind": "firmware.upgrade",
            "payload": { "manifest_url": manifest_url },
        }),
    )
    .await
    {
        Ok(v) => v,
        Err((st, msg)) => {
            let code = if st == StatusCode::CONFLICT {
                "upgrade_busy"
            } else if st == StatusCode::SERVICE_UNAVAILABLE {
                "supervisor_unavailable"
            } else {
                "upgrade_queue_failed"
            };
            return err_resp(st, code, &msg);
        }
    };
    json_resp(
        StatusCode::ACCEPTED,
        json!({
            "status": "queued",
            "job_id": job["id"],
            "version": job["result"]["target_version"],
            "sha256": job["result"]["deb_sha256"].as_str().unwrap_or(""),
            "unit": "flit-upgrade-worker",
        }),
    )
}

async fn current_installed_version() -> String {
    tokio::task::spawn_blocking(|| {
        std::process::Command::new("dpkg-query")
            .args(["-W", "-f=${Version}", "flit-gateway"])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .filter(|s| !s.is_empty())
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned())
}

pub(super) async fn updater_check(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let ver = current_installed_version().await;
    let arch = current_deb_arch();
    let manifest_url = read_configured_manifest_url().await;
    let can_rollback = Path::new(crate::upgrade::PREVIOUS).is_file();

    if manifest_url.is_empty() {
        return json_resp(
            StatusCode::OK,
            json!({
                "managed_by_bundle": true,
                "core_checked": false,
                "current": ver,
                "latest": null,
                "has_update": false,
                "arch": arch,
                "manifest_url": "",
                "can_rollback": can_rollback,
                "geodata": { "checked": false, "has_update": false },
            }),
        );
    }

    let manifest_res = panel
        .client
        .get(&manifest_url)
        .timeout(Duration::from_secs(10))
        .send()
        .await;
    match manifest_res {
        Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
            Ok(manifest) => {
                let latest = manifest["version"].as_str().map(str::to_owned);
                let has_update = latest
                    .as_deref()
                    .is_some_and(|l| is_newer_version(l, &ver));
                let arch_entry = &manifest["arch"][arch];
                json_resp(
                    StatusCode::OK,
                    json!({
                        "managed_by_bundle": true,
                        "core_checked": true,
                        "current": ver,
                        "latest": latest,
                        "has_update": has_update,
                        "published_at": manifest["published_at"],
                        "arch": arch,
                        "manifest_url": manifest_url,
                        "deb_url": arch_entry["deb_url"],
                        "deb_sha256": arch_entry["deb_sha256"],
                        "can_rollback": can_rollback,
                        "geodata": { "checked": false, "has_update": false },
                    }),
                )
            }
            Err(_) => json_resp(
                StatusCode::OK,
                json!({
                    "managed_by_bundle": true,
                    "core_checked": false,
                    "current": ver,
                    "latest": null,
                    "has_update": false,
                    "arch": arch,
                    "manifest_url": manifest_url,
                    "can_rollback": can_rollback,
                    "error_message": "更新清单 JSON 格式无效",
                    "geodata": { "checked": false, "has_update": false },
                }),
            ),
        },
        _ => json_resp(
            StatusCode::OK,
            json!({
                "managed_by_bundle": true,
                "core_checked": false,
                "current": ver,
                "latest": null,
                "has_update": false,
                "arch": arch,
                "manifest_url": manifest_url,
                "can_rollback": can_rollback,
                "error_message": "无法连接更新源地址",
                "geodata": { "checked": false, "has_update": false },
            }),
        ),
    }
}

pub(super) async fn backup_export(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let passphrase = body["passphrase"].as_str().unwrap_or("").to_owned();
    if passphrase.len() < 6 {
        return err_resp(StatusCode::BAD_REQUEST, "weak_passphrase", "备份口令至少 6 位");
    }
    let include_admin_db = body["include_admin_db"].as_bool().unwrap_or(false);
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let sock = flit_config::supervisor::socket_path();
    let res = tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(
            &sock,
            "system.backup_export",
            json!({ "passphrase": passphrase, "include_admin_db": include_admin_db }),
        )
    })
    .await;
    match res {
        Ok(Ok(val)) => {
            let Some(b64) = val["backup_b64"].as_str() else {
                return err_resp(StatusCode::BAD_GATEWAY, "empty_backup", "未返回备份数据");
            };
            let Ok(bytes) = flit_config::backup::decode_b64(b64) else {
                return err_resp(StatusCode::BAD_GATEWAY, "corrupt_backup", "备份编码无效");
            };
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_static("attachment; filename=\"flit-backup.flitbak\""),
                    ),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                    (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
                ],
                bytes,
            )
                .into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_GATEWAY, "backup_export_failed", &format!("{e:#}")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "join_error", &e.to_string()),
    }
}

pub(super) async fn backup_import(
    State(panel): State<Panel>,
    headers: HeaderMap,
    mut fields: axum::extract::Multipart,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let mut passphrase = String::new();
    let mut backup_bytes: Option<Vec<u8>> = None;
    while let Ok(Some(field)) = fields.next_field().await {
        match field.name() {
            Some("passphrase") => {
                if let Ok(t) = field.text().await {
                    passphrase = t;
                }
            }
            Some("backup") | Some("file") => {
                if let Ok(b) = field.bytes().await {
                    backup_bytes = Some(b.to_vec());
                }
            }
            _ => {}
        }
    }
    if passphrase.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "missing_passphrase", "请输入备份解密口令");
    }
    let Some(bytes) = backup_bytes else {
        return err_resp(StatusCode::BAD_REQUEST, "missing_backup", "请上传 .flitbak 备份文件");
    };
    let b64 = flit_config::backup::encode_b64(&bytes);
    let sock = flit_config::supervisor::socket_path();
    match tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(
            &sock,
            "system.backup_import",
            json!({ "passphrase": passphrase, "backup_b64": b64 }),
        )
    })
    .await
    {
        Ok(Ok(outcome)) => json_resp(StatusCode::OK, json!({ "ok": true, "outcome": outcome })),
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, "backup_import_failed", &format!("{e:#}")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "join_error", &e.to_string()),
    }
}

pub(super) async fn factory_reset(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if body["confirm"].as_str() != Some("RESET") {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "confirmation_required",
            "请输入 RESET 确认恢复出厂设置",
        );
    }
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let sock = flit_config::supervisor::socket_path();
    match tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(&sock, "system.factory_reset", json!({ "confirm": true }))
    })
    .await
    {
        Ok(Ok(res)) => json_resp(StatusCode::OK, res),
        Ok(Err(e)) => err_resp(StatusCode::BAD_GATEWAY, "factory_reset_failed", &format!("{e:#}")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "join_error", &e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Components, Toggles & Repair (Settings.vue + Overview.vue)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct PromMetrics {
    has_data: bool,
    server_requests: u64,
    server_latency_count: u64,
    server_latency_sum_ms: f64,
    cache_lookups: u64,
    cache_hits: u64,
    cache_entries: u64,
    cache_lazy_refreshes: u64,
    forward_cn: u64,
    forward_remote: u64,
    fallback_primary: u64,
    fallback_secondary: u64,
    adblock_hits: u64,
    nodata_hits: u64,
    ip_selector_selected: u64,
    ip_selector_cache_entries: u64,
    ip_selector_probe_count: u64,
    ip_selector_probe_sum_ms: f64,
    projection_dispatches: u64,
}

fn prom_label<'a>(labels: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = labels;
    while let Some(pos) = rest.find(key) {
        let before_ok = pos == 0 || matches!(rest.as_bytes()[pos - 1], b',' | b' ');
        let after = &rest[pos + key.len()..];
        if before_ok && let Some(quoted) = after.strip_prefix("=\"")
            && let Some(end) = quoted.find('"')
        {
            return Some(&quoted[..end]);
        }
        rest = &rest[pos + key.len()..];
    }
    None
}

fn parse_oxidns_prom_metrics(text: &str) -> PromMetrics {
    let mut out = PromMetrics::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (head, val_str) = if let Some(brace) = line.find('{') {
            let Some(end_brace) = line[brace..].find('}') else {
                continue;
            };
            let abs_end = brace + end_brace;
            let name = line[..brace].trim();
            let labels = &line[brace + 1..abs_end];
            let val = line[abs_end + 1..].trim();
            ((name, labels), val)
        } else {
            let mut parts = line.split_whitespace();
            let Some(name) = parts.next() else { continue };
            let Some(val) = parts.next() else { continue };
            ((name, ""), val)
        };
        let Ok(val_f) = val_str.parse::<f64>() else {
            continue;
        };
        if !val_f.is_finite() || val_f < 0.0 {
            continue;
        }
        out.has_data = true;
        let val_u = val_f.round() as u64;
        let (name, labels) = head;
        let plugin = prom_label(labels, "plugin_tag").unwrap_or("");
        match name {
            "server_request_total" => out.server_requests = out.server_requests.saturating_add(val_u),
            "server_latency_count" => out.server_latency_count = out.server_latency_count.saturating_add(val_u),
            "server_latency_sum_ms" => out.server_latency_sum_ms += val_f,
            "cache_lookup_total" if plugin == "main_cache" => {
                out.cache_lookups = out.cache_lookups.saturating_add(val_u);
            }
            "cache_hit_total" if plugin == "main_cache" => {
                out.cache_hits = out.cache_hits.saturating_add(val_u);
            }
            "cache_entry_count" if plugin == "main_cache" => {
                out.cache_entries = out.cache_entries.saturating_add(val_u);
            }
            "cache_lazy_refresh_total"
                if plugin == "main_cache" && prom_label(labels, "result") == Some("success") =>
            {
                out.cache_lazy_refreshes = out.cache_lazy_refreshes.saturating_add(val_u);
            }
            "forward_query_total" if plugin == "forward_cn" => {
                out.forward_cn = out.forward_cn.saturating_add(val_u);
            }
            "forward_query_total" if plugin == "forward_remote" => {
                out.forward_remote = out.forward_remote.saturating_add(val_u);
            }
            "fallback_primary_total" if plugin == "fallback_cn" => {
                out.fallback_primary = out.fallback_primary.saturating_add(val_u);
            }
            "fallback_secondary_total" if plugin == "fallback_cn" => {
                out.fallback_secondary = out.fallback_secondary.saturating_add(val_u);
            }
            "blackhole_block_total" if plugin == "block_ads" => {
                out.adblock_hits = out.adblock_hits.saturating_add(val_u);
            }
            "blackhole_block_total" if plugin == "block_nodata" => {
                out.nodata_hits = out.nodata_hits.saturating_add(val_u);
            }
            "ip_selector_selected_total" if plugin == "cn_ip_selector" => {
                out.ip_selector_selected = out.ip_selector_selected.saturating_add(val_u);
            }
            "ip_selector_cache_entries" if plugin == "cn_ip_selector" => {
                out.ip_selector_cache_entries = out.ip_selector_cache_entries.saturating_add(val_u);
            }
            "ip_selector_probe_latency_count" => {
                out.ip_selector_probe_count = out.ip_selector_probe_count.saturating_add(val_u);
            }
            "ip_selector_probe_latency_sum_ms" => {
                out.ip_selector_probe_sum_ms += val_f;
            }
            "http_request_dispatch_total" if plugin == "push_honk_projection" => {
                out.projection_dispatches = out.projection_dispatches.saturating_add(val_u);
            }
            _ => {}
        }
    }
    out
}

async fn fetch_oxidns_prom_metrics(client: &reqwest::Client) -> PromMetrics {
    let Ok(resp) = client
        .get("http://127.0.0.1:9099/api/metrics")
        .timeout(Duration::from_secs(3))
        .send()
        .await
    else {
        return PromMetrics::default();
    };
    if !resp.status().is_success() {
        return PromMetrics::default();
    }
    match resp.text().await {
        Ok(body) => parse_oxidns_prom_metrics(&body),
        Err(_) => PromMetrics::default(),
    }
}

async fn collect_components(panel: &Panel, token: &str) -> Value {
    let core7_stats_fut = async {
        let Ok(resp) = panel
            .client
            .get("http://127.0.0.1:19529/stats")
            .timeout(Duration::from_millis(300))
            .send()
            .await
        else {
            return None;
        };
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<Value>().await.ok()
    };
    let (runtime_res, nodes_res, proj_res, diag_res, dns_audit_res, dns_config, prom, core7_stats, extras_res) = tokio::join!(
        panel.request(Method::GET, "/api/v1/runtime", Some(token), None),
        panel.request(Method::GET, "/api/v1/nodes", Some(token), None),
        Panel::response_json(panel.client.get(PROJECTION_STATS)),
        host::diagnostics(),
        host::dns_json(
            &panel.client,
            Method::GET,
            "/api/plugins/recorder/records?limit=100",
            None
        ),
        host::dns_json(&panel.client, Method::GET, "/api/config", None),
        fetch_oxidns_prom_metrics(&panel.client),
        core7_stats_fut,
        tokio::task::spawn_blocking(|| tune::collect_stack_extras(false)),
    );

    let rt = runtime_res.unwrap_or_else(|_| json!({}));
    let nodes_val = nodes_res.unwrap_or_else(|_| json!({"nodes": []}));
    let proj = proj_res.unwrap_or_else(|_| json!({}));
    let diag = diag_res.unwrap_or_else(|_| json!({"kernel": "unknown", "units": []}));
    let dns_records_arr = dns_audit_res
        .ok()
        .and_then(|v| v["records"].as_array().cloned())
        .unwrap_or_default();
    let extras = extras_res.unwrap_or_else(|_| tune::collect_stack_extras(false));
    let adblock_subs = dns::load_adblock_subs();
    let sub_enabled = adblock_subs.iter().filter(|s| s.enabled).count();
    let sub_rules: usize = adblock_subs.iter().filter(|s| s.enabled).map(|s| s.rule_count).sum();
    let adguard_custom_count = count_non_empty_lines(ADGUARD_CUSTOM_PATH);
    let learned_cn_count = count_non_empty_lines(LEARNED_CN_PATH);

    build_components_snapshot(
        &rt,
        &nodes_val,
        &proj,
        &diag,
        &dns_records_arr,
        dns_config.ok().as_ref(),
        extras.quic_reject_rule,
        extras.cake_active,
        sub_enabled,
        sub_rules,
        adguard_custom_count,
        &prom,
        learned_cn_count,
        core7_stats.as_ref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_components_snapshot(
    rt: &Value,
    nodes_val: &Value,
    proj: &Value,
    diag: &Value,
    dns_records_arr: &[Value],
    dns_config: Option<&Value>,
    quic_reject_rule: bool,
    cake_active: bool,
    sub_enabled: usize,
    sub_rules: usize,
    adguard_custom_count: usize,
    prom: &PromMetrics,
    learned_cn_count: usize,
    core7_stats: Option<&Value>,
) -> Value {
    let running = rt["running"].as_bool().unwrap_or(false)
        && rt["state"].as_str() != Some("suspended");
    let arena = &rt["core7_arena"];
    let active_node = rt["active_node"].as_str().unwrap_or("").to_string();
    let active_conns = rt["active_connections"].as_u64().unwrap_or(0);
    let total_conns = rt["total_connections"].as_u64().unwrap_or(0);
    let tx_bytes = rt["upload_bytes"].as_u64().unwrap_or(0);
    let rx_bytes = rt["download_bytes"].as_u64().unwrap_or(0);
    let rss_mb = (rt["rss_bytes"].as_u64().unwrap_or(0) as f64) / 1_048_576.0;

    let direct_cnt = arena["cgroup_direct_bypasses"].as_u64().unwrap_or(0);
    let proxy_cnt = arena["cgroup_proxy_redirects"].as_u64().unwrap_or(0);
    let lan_marks = arena["lan_tproxy_marks"].as_u64().unwrap_or(0);
    let cn_lpm_hits = arena["cn_lpm_hits"].as_u64().unwrap_or(0);
    let proj_hits = arena["proj_hits"].as_u64().unwrap_or(0);
    let dns_l1_hits = proj["dns_l1_hits"]
        .as_u64()
        .unwrap_or_else(|| arena["dns_l1_hits"].as_u64().unwrap_or(0));
    let dns_l1_misses = proj["dns_l1_misses"].as_u64().unwrap_or(0);
    let netkit_active = arena["netkit_active"].as_bool() == Some(true);
    let netkit_l1 = if netkit_active {
        arena["netkit_dns_l1_replies"].as_u64().unwrap_or(0)
    } else {
        0
    };
    let sk_lookup = arena["sk_lookup_assigns"].as_u64().unwrap_or(0);
    let proj_records = proj["records"].as_u64().unwrap_or(0);
    let proj_injected = proj["injected_ips"].as_u64().unwrap_or(proj_records);
    let proj_requests = proj["requests"]
        .as_u64()
        .filter(|&v| v > 0)
        .unwrap_or(prom.projection_dispatches);
    let proj_errors = proj["errors"].as_u64().unwrap_or(0);

    let nodes_arr = nodes_val["nodes"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let mut protos: BTreeSet<String> = BTreeSet::new();
    let mut domains: Vec<String> = Vec::new();
    for n in nodes_arr {
        if let Some(p) = n["protocol"].as_str().filter(|s| !s.is_empty()) {
            protos.insert(p.to_ascii_lowercase());
        }
        if let Some(h) = n["host"].as_str().filter(|s| !s.is_empty()) {
            domains.push(h.to_string());
        }
    }

    let query_total = if prom.has_data && prom.server_requests > 0 {
        prom.server_requests.saturating_add(dns_l1_hits)
    } else {
        dns_l1_hits
            .saturating_add(dns_l1_misses)
            .max(dns_records_arr.len() as u64)
    };
    let hit_rate = if prom.has_data && prom.cache_lookups.saturating_add(dns_l1_hits) > 0 {
        let total = prom.cache_lookups.saturating_add(dns_l1_hits) as f64;
        ((prom.cache_hits.saturating_add(dns_l1_hits) as f64) * 100.0 / total).min(100.0)
    } else if query_total > 0 {
        ((dns_l1_hits as f64) * 100.0 / (query_total as f64)).min(100.0)
    } else {
        0.0
    };

    let kernel_rel = diag["kernel"]
        .as_str()
        .filter(|s| !s.is_empty() && *s != "—")
        .unwrap_or("unknown")
        .to_string();
    let tier = if kernel_rel.starts_with("7.") {
        "enhanced_7x"
    } else if kernel_rel.starts_with("6.12") {
        "baseline_6_12_lts"
    } else if kernel_rel == "unknown" {
        "unknown"
    } else {
        "enhanced_6_13_plus"
    };

    let dns_running = dns_config.is_some();
    let actual = dns_config.and_then(|v| engine::form(v["content"].as_str()?)).unwrap_or(Value::Null);
    let adblock_on = actual["adblock_enabled"] == true;
    let ip_sel_on = actual["ip_selector_enabled"] == true;
    let core_status = if running { "ok" } else { "warn" };
    let core_summary = if rss_mb > 0.1 {
        format!("flit-core 运行中 · {rss_mb:.1} MB")
    } else if running {
        "flit-core 运行中".to_string()
    } else {
        "已暂停直通".to_string()
    };

    let btf_available = diag
        .get("btf_available")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| std::path::Path::new("/sys/kernel/btf/vmlinux").exists());
    let avg_latency_ms = if prom.server_latency_count > 0 {
        Some(((prom.server_latency_sum_ms / (prom.server_latency_count as f64)) * 100.0).round() / 100.0)
    } else {
        proj.get("avg_latency_ms").and_then(Value::as_f64)
    };
    let main_entries = if prom.has_data {
        prom.cache_entries
    } else {
        proj_records
    };
    let cn_guard_checks = if prom.fallback_primary > 0 {
        prom.fallback_primary
    } else {
        prom.forward_cn
    };
    let ip_selector_avg_probe_ms = if prom.ip_selector_probe_count > 0 {
        ((prom.ip_selector_probe_sum_ms / (prom.ip_selector_probe_count as f64)) * 10.0).round()
            / 10.0
    } else {
        0.0
    };
    let exit_bypass_guard = rt
        .get("exit_bypass_guard")
        .cloned()
        .filter(|v| !v.is_null())
        .unwrap_or(Value::Null);
    let quadrant_health_lease = rt
        .get("quadrant_health_lease")
        .cloned()
        .filter(|v| !v.is_null())
        .unwrap_or(Value::Null);

    let components = vec![
        json!({
            "id": "honk-core",
            "name": "Flit eBPF 核心 (flit-core)",
            "status": core_status,
            "summary": core_summary,
            "detail": format!("主出口 {active_node} · 活跃 {active_conns} 连接"),
            "repair_action": "restart_honk",
        }),
        json!({
            "id": "honk-oxidns",
            "name": "OxiDNS 前置引擎",
            "status": if dns_running { "ok" } else { "warn" },
            "summary": format!("监听 :53 · 投影 {proj_records} 条"),
            "detail": format!("L1 命中 {dns_l1_hits}"),
            "repair_action": "restart_oxidns",
        }),
        json!({
            "id": "ebpf-projection",
            "name": "eBPF 零拷贝投影桥",
            "status": if proj_errors == 0 { "ok" } else { "warn" },
            "summary": format!("{proj_records} 域 · 命中 {proj_hits}"),
            "detail": format!("错误 {proj_errors}"),
            "repair_action": "sync_dualcore",
        }),
        json!({
            "id": "rules-data",
            "name": "GeoIP / GeoSite 规则库",
            "status": "ok",
            "summary": "防污染与 CN-IP 分流生效",
            "detail": "零 nftables 双栈 TCX",
        }),
    ];
    let healthy_count = components
        .iter()
        .filter(|c| c["status"].as_str() == Some("ok"))
        .count();
    let overall = if healthy_count == components.len() {
        "ok"
    } else {
        "warn"
    };

    let c7s = core7_stats.unwrap_or(&Value::Null);
    let quic_icmp_rejects = c7s["quic_icmp_rejects"].as_u64().unwrap_or(0);
    let nf_quic_drops = c7s["nf_quic_drops"].as_u64().unwrap_or(0);
    let quic_reject_total = quic_icmp_rejects.saturating_add(nf_quic_drops);
    let egress_qos_hi_pkts = c7s["egress_qos_hi_pkts"].as_u64().unwrap_or(0);
    let sockmap_redirect_pkts = c7s["sockmap_redirect_pkts"]
        .as_u64()
        .or_else(|| arena["sockmap_redirect_pkts"].as_u64())
        .unwrap_or(0);
    let sockmap_redirect_bytes = c7s["sockmap_redirect_bytes"]
        .as_u64()
        .or_else(|| arena["sockmap_redirect_bytes"].as_u64())
        .unwrap_or(0);
    let uring_regular_sends = c7s["uring_regular_sends"].as_u64().unwrap_or(0);
    let uring_zc_sends = c7s["uring_zc_sends"].as_u64().unwrap_or(0);
    let uring_zc_tx_bytes = c7s["uring_zc_tx_bytes"].as_u64().unwrap_or(0);
    let carrier_degraded_evictions = c7s["carrier_degraded_evictions"].as_u64().unwrap_or(0);
    let feature_flags = c7s["feature_flags"].as_u64().unwrap_or(0);
    let ebpf_datapath_flags = c7s["ebpf_datapath_flags"].as_u64().unwrap_or(0);

    let warm_pool = rt.get("warm_pool").cloned().unwrap_or(Value::Null);
    let core7 = json!({
        "active": running,
        "active_node": active_node,
        "datapath_ready": running,
        "tx_bytes": tx_bytes,
        "rx_bytes": rx_bytes,
        "active_conns": active_conns,
        "total_conns": total_conns,
        "warm_pool": warm_pool,
        "cgroup_direct_bypasses": direct_cnt,
        "cgroup_proxy_redirects": proxy_cnt,
        "cn_lpm_hits": cn_lpm_hits,
        "proj_hits": proj_hits,
        "dns_l1_hits": dns_l1_hits,
        "netkit_dns_l1_replies": netkit_l1,
        "lan_tproxy_marks": lan_marks,
        "sk_lookup_assigns": sk_lookup,
        "quic_icmp_rejects": quic_icmp_rejects,
        "nf_quic_drops": nf_quic_drops,
        "egress_qos_hi_pkts": egress_qos_hi_pkts,
        "sockmap_redirect_pkts": sockmap_redirect_pkts,
        "sockmap_redirect_bytes": sockmap_redirect_bytes,
        "uring_regular_sends": uring_regular_sends,
        "uring_zc_sends": uring_zc_sends,
        "uring_zc_tx_bytes": uring_zc_tx_bytes,
        "carrier_degraded_evictions": carrier_degraded_evictions,
        "feature_flags": feature_flags,
        "ebpf_datapath_flags": ebpf_datapath_flags,
        "udp_datapath": rt.get("udp_datapath").cloned().unwrap_or(Value::Null),
        "qos_datapath": rt.get("qos_datapath").cloned().unwrap_or(Value::Null),
    });

    json!({
        "overall": overall,
        "healthy_count": healthy_count,
        "active_count": components.len(),
        "total_count": components.len(),
        "checked_at": iso_now(),
        "components": components,
        "toggles": {
            "oxidns_enabled": dns_running,
            "adblock_enabled": adblock_on,
            "cn_ip_guard": actual["cn_ip_guard"] == true,
            "ip_selector_enabled": ip_sel_on,
            "learn_domain_enabled": actual["learn_domain_enabled"] == true,
            "block_aaaa_https": actual["block_aaaa_https"] == true,
            "cn_ip_auto_update": actual["cn_ip_auto_update"] == true,
            "quic_reject_enabled": quic_reject_rule,
            "kernel_net_enabled": cake_active,
        },
        "nodes": {
            "total": nodes_arr.len(),
            "domains": domains,
            "udp443_hosts": [],
            "mux_nodes": 0,
            "protocols": protos.into_iter().collect::<Vec<_>>(),
        },
        "autopilot": {
            "enabled": true,
            "mode": "autonomous",
            "state": overall,
            "level": overall,
            "summary": format!("Flit {} 自治托管", env!("CARGO_PKG_VERSION")),
        },
        "dual_core": {
            "enabled": dns_running && proj_errors == 0,
            "learned_cn_count": learned_cn_count,
            "adblock_sub_enabled": sub_enabled,
            "adblock_sub_rules": sub_rules,
            "adguard_custom_count": adguard_custom_count,
            "projection_bridge": {
                "active_ips": proj_records,
                "injected_ips": proj_injected,
                "requests": proj_requests,
                "errors": proj_errors,
                "uds": proj.get("uds").cloned().unwrap_or(Value::Null),
            },
        },
        "metrics": {
            "query_total": query_total,
            "total_lookups": query_total,
            "hit_rate_pct": (hit_rate * 10.0).round() / 10.0,
            "avg_latency_ms": avg_latency_ms,
            "main_entries": main_entries,
            "forward_cn_queries": prom.forward_cn,
            "forward_remote_queries": prom.forward_remote,
            "cn_guard_checks": cn_guard_checks,
            "cn_guard_rescues": prom.fallback_secondary,
            "adblock_hits": prom.adblock_hits,
            "cache_lazy_refreshes": prom.cache_lazy_refreshes,
            "ip_selector_selected": prom.ip_selector_selected,
            "ip_selector_avg_probe_ms": ip_selector_avg_probe_ms,
            "ip_selector_cache_entries": prom.ip_selector_cache_entries,
        },
        "kernel_profile": {
            "release": kernel_rel,
            "arch": std::env::consts::ARCH,
            "tier": tier,
            "btf_available": btf_available,
            "exit_bypass_guard": exit_bypass_guard,
            "quadrant_health_lease": quadrant_health_lease,
            "recommend_xanmod_7x": false,
        },
        "core7": core7,
        "quadrant_health": rt.get("quadrant_health").cloned().unwrap_or(Value::Null),
        "nft_counters": {
            "quic_reject_packets": quic_reject_total,
            "quic_reject_bytes": 0,
            "dns_redirect_packets": 0,
            "dns_redirect_bytes": 0,
        },
    })
}


fn count_non_empty_lines(path: &str) -> usize {
    read_dns_text(path)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .count()
}

pub(super) async fn get_components(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    json_resp(StatusCode::OK, collect_components(&panel, &token).await)
}

#[derive(Deserialize)]
pub(super) struct ToggleReq {
    feature: String,
    enabled: bool,
}

pub(super) async fn toggle_component(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<ToggleReq>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let msg = match req.feature.trim() {
        "oxidns" => {
            let response = if req.enabled {
                dns::enable(State(panel.clone()), headers, None).await
            } else {
                dns::disable(State(panel.clone()), headers).await
            };
            if !response.status().is_success() { return response; }
            "已更新 DNS 服务状态"
        }
        feature @ ("cn_ip_guard" | "learn_domain" | "block_aaaa_https" | "cn_ip_auto_update" | "query_recorder") => {
            let key = match feature {
                "learn_domain" => "learn_domain_enabled",
                "query_recorder" => "query_recorder_enabled",
                other => other,
            };
            if let Err(st) = engine::update(&panel, &json!({(key): req.enabled})).await {
                return err_resp(st, "toggle_failed", "DNS 组件切换失败");
            }
            "已更新 DNS 组件"
        }
        "quic_reject" => {
            if let Err(e) = admin::request(&panel, &token, json!({"action":"extras","quic_reject":req.enabled})).await {
                return err_resp(StatusCode::CONFLICT,"toggle_failed",&e);
            }
            "已更新转发流量 QUIC 规则"
        }
        "kernel_net" => {
            if let Err(e) = admin::request(&panel, &token, json!({"action":"kernel_net","enabled":req.enabled})).await {
                return err_resp(StatusCode::CONFLICT,"toggle_failed",&e);
            }
            "已更新内核调优与 CAKE"
        }
        "proxy_engine" | "proxy" => {
            let endpoint = if req.enabled {
                "/api/v1/operations/resume"
            } else {
                "/api/v1/operations/suspend"
            };
            if let Err(st) = panel
                .request(Method::POST, endpoint, Some(&token), Some(json!({})))
                .await
            {
                return err_resp(st, "toggle_failed", "切换代理数据面失败");
            }
            if req.enabled {
                "已恢复 Flit 透明代理数据面"
            } else {
                "已暂停透明代理（流量直通放行）"
            }
        }
        "adblock" => {
            if let Err(st)=engine::update(&panel,&json!({"adblock_enabled":req.enabled})).await {return err_resp(st,"toggle_failed","DNS 组件切换失败");}
            *panel.sys.adblock_enabled.lock().unwrap() = req.enabled;
            let prefs = dns::DnsPrefs {
                adblock_enabled: req.enabled,
                ip_selector_enabled: *panel.sys.ip_selector_enabled.lock().unwrap(),
            };
            dns::save_prefs(&prefs);
            if req.enabled {
                "已开启 OxiDNS 广告拦截"
            } else {
                "已关闭 OxiDNS 广告拦截"
            }
        }
        "ip_selector" => {
            if let Err(st)=engine::update(&panel,&json!({"ip_selector_enabled":req.enabled})).await {return err_resp(st,"toggle_failed","DNS 组件切换失败");}
            *panel.sys.ip_selector_enabled.lock().unwrap() = req.enabled;
            let prefs = dns::DnsPrefs {
                adblock_enabled: *panel.sys.adblock_enabled.lock().unwrap(),
                ip_selector_enabled: req.enabled,
            };
            dns::save_prefs(&prefs);
            if req.enabled {
                "已开启国内 CDN 边缘优选"
            } else {
                "已关闭国内 CDN 边缘优选"
            }
        }
        _ => return err_resp(StatusCode::BAD_REQUEST,"unknown_component","未知组件"),
    };
    let components = collect_components(&panel, &token).await;
    json_resp(
        StatusCode::OK,
        json!({ "ok": true, "message": msg, "components": components }),
    )
}

#[derive(Deserialize)]
pub(super) struct RepairReq {
    id: String,
}

pub(super) async fn repair_component(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<RepairReq>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let msg = match req.id.trim() {
        "restart_honk" | "honk-core" => {
            if let Err(st) = panel
                .request(
                    Method::POST,
                    "/api/v1/operations/reload?restart=true",
                    Some(&token),
                    Some(json!({})),
                )
                .await
            {
                return err_resp(st, "repair_failed", "重启 flit-core 失败");
            }
            "已提交 flit-core 重启请求"
        }
        "restart_oxidns" | "honk-oxidns" => {
            if let Err(st) = host::dns_action(&panel.client, true).await {
                return err_resp(st, "repair_failed", "重载 OxiDNS 失败");
            }
            "已触发 OxiDNS 配置重载"
        }
        _ => {
            if let Err(st) = panel
                .request(
                    Method::POST,
                    "/api/v1/operations/reload",
                    Some(&token),
                    Some(json!({})),
                )
                .await
            {
                return err_resp(st, "repair_failed", "热重载双核路由规则失败");
            }
            "已热重载双核路由规则"
        }
    };
    let components = collect_components(&panel, &token).await;
    json_resp(
        StatusCode::OK,
        json!({ "ok": true, "message": msg, "components": components }),
    )
}

pub(super) async fn sync_dualcore_nodes(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    match submit_and_wait_job("nodes.sync_dualcore", json!({}), Duration::from_secs(20)).await {
        Ok(job) => {
            let body = if job["result"].is_object() {
                job["result"].clone()
            } else {
                json!({ "ok": true, "summary": "已同步双核节点配置" })
            };
            json_resp(StatusCode::OK, body)
        }
        Err((st, _, msg)) => err_resp(st, "sync_failed", &format!("同步双核节点配置失败: {msg}")),
    }
}

// ---------------------------------------------------------------------------
// Trace: Devices, Aliases, Node Geo, Gateway WAN, Route
// ---------------------------------------------------------------------------

pub(super) async fn trace_healthz() -> Response {
    let has_nt = find_nexttrace().is_some();
    json_resp(StatusCode::OK, json!({ "ok": true, "nexttrace": has_nt }))
}

fn find_nexttrace() -> Option<&'static str> {
    for p in [
        "/usr/lib/flit/nexttrace",
        "/var/lib/flit/tools/nexttrace",
        "/var/lib/honk/tools/nexttrace",
        "/usr/local/bin/nexttrace",
        "/usr/bin/nexttrace",
    ] {
        if Path::new(p).exists() {
            return Some(p);
        }
    }
    None
}

fn filter_dns_records_for_ips(records: &[Value], lan_ips: &HashSet<String>) -> Vec<Value> {
    if lan_ips.is_empty() {
        return Vec::new();
    }
    records
        .iter()
        .filter(|r| {
            r["client_ip"]
                .as_str()
                .map(|ip| ip.trim().to_ascii_lowercase())
                .is_some_and(|ip| lan_ips.contains(&ip))
        })
        .cloned()
        .collect()
}

struct ProbeRefreshGuard(Arc<std::sync::atomic::AtomicBool>);

impl Drop for ProbeRefreshGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

pub(super) async fn trace_devices(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let force_refresh = matches!(
        q.get("refresh").map(String::as_str),
        Some("1" | "true" | "yes")
    );
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    const ACTIVE_WINDOW_MS: i64 = 5 * 60 * 1000;

    let ((default_gw_opt, exclude_ips, lan_prefixes), lan_val, conns_res) = tokio::join!(
        host::host_network_context(),
        host::lan_devices(),
        panel.request(
            Method::GET,
            "/api/v1/connections?limit=300&include_recent=1",
            Some(&token),
            None
        ),
    );

    let mut by_key: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut neigh_keys: HashSet<String> = HashSet::new();
    let mut neigh_mac_by_ip: HashMap<String, String> = HashMap::new();
    for entry in lan_val.as_array().into_iter().flatten() {
        let ip = entry["ip"].as_str().unwrap_or("").trim().to_string();
        if exclude_ips.contains(&ip) {
            continue;
        }
        let mac = entry["mac"]
            .as_str()
            .and_then(routing::normalize_mac)
            .unwrap_or_default();
        if app_fp::is_lan_client_ip(&ip) && !mac.is_empty() {
            neigh_mac_by_ip.insert(ip.to_ascii_lowercase(), mac.clone());
            neigh_keys.insert(mac.clone());
            by_key.insert(mac.clone(), (ip, mac));
        }
    }
    let mut active_conn_counts: HashMap<String, usize> = HashMap::new();
    let mut recent_conn_ts_ms: HashMap<String, i64> = HashMap::new();
    let mut all_conns: Vec<Value> = Vec::new();
    if let Ok(conns) = conns_res.as_ref() {
        for c in conns["connections"].as_array().into_iter().flatten() {
            let ip = c["src_ip"].as_str().unwrap_or("").trim().to_string();
            if !app_fp::is_lan_client_ip(&ip) || exclude_ips.contains(&ip) {
                continue;
            }
            all_conns.push(c.clone());
            let mac = c["mac"]
                .as_str()
                .and_then(routing::normalize_mac)
                .unwrap_or_default();
            let ip_low = ip.to_ascii_lowercase();
            let map_key = if !mac.is_empty() {
                mac.clone()
            } else {
                ip_low.clone()
            };
            *active_conn_counts.entry(map_key.clone()).or_insert(0) += 1;
            by_key.entry(map_key).or_insert((ip, mac));
        }
        for c in conns["recent"].as_array().into_iter().flatten() {
            let ip = c["src_ip"].as_str().unwrap_or("").trim().to_string();
            if !app_fp::is_lan_client_ip(&ip) || exclude_ips.contains(&ip) {
                continue;
            }
            all_conns.push(c.clone());
            let mac = c["mac"]
                .as_str()
                .and_then(routing::normalize_mac)
                .unwrap_or_default();
            let ip_low = ip.to_ascii_lowercase();
            let map_key = if !mac.is_empty() {
                mac.clone()
            } else {
                ip_low.clone()
            };
            let ts_ms = c["closed_at_unix"]
                .as_i64()
                .or_else(|| c["last_seen_unix"].as_i64())
                .map(|s| s.saturating_mul(1000))
                .or_else(|| {
                    c["opened_at_unix"].as_i64().map(|s| {
                        s.saturating_mul(1000)
                            .saturating_add(c["duration_ms"].as_i64().unwrap_or(0))
                    })
                })
                .or_else(|| c["closed_at_ms"].as_i64())
                .or_else(|| c["last_seen_ms"].as_i64())
                .unwrap_or(0);
            if ts_ms > 0 {
                let entry = recent_conn_ts_ms.entry(map_key.clone()).or_insert(0);
                if ts_ms > *entry {
                    *entry = ts_ms;
                }
                if now_ms.saturating_sub(ts_ms) <= ACTIVE_WINDOW_MS {
                    by_key.entry(map_key).or_insert((ip, mac));
                }
            }
        }
    }

    let mut lan_ips: BTreeSet<String> = BTreeSet::new();
    for (_, (ip, _)) in &by_key {
        if app_fp::is_lan_client_ip(ip) {
            lan_ips.insert(ip.clone());
        }
    }
    let lan_ip_vec: Vec<String> = lan_ips.into_iter().take(24).collect();
    let lan_ip_set: HashSet<String> = lan_ip_vec
        .iter()
        .map(|ip| ip.trim().to_ascii_lowercase())
        .collect();

    const PROBE_TTL: Duration = Duration::from_secs(120);
    const DNS_CACHE_TTL: Duration = Duration::from_secs(3);

    let (cached_probe_snap, probe_is_fresh) = panel
        .sys
        .device_probe_cache
        .lock()
        .ok()
        .and_then(|guard| {
            guard
                .as_ref()
                .map(|(ts, snap)| (snap.clone(), ts.elapsed() < PROBE_TTL))
        })
        .map_or((None, false), |(snap, fresh)| (Some(snap), fresh));

    let cached_dns_rows = if !force_refresh {
        panel
            .sys
            .trace_dns_cache
            .lock()
            .ok()
            .and_then(|guard| {
                guard
                    .as_ref()
                    .filter(|(ts, _)| ts.elapsed() < DNS_CACHE_TTL)
                    .map(|(_, rows)| rows.clone())
            })
    } else {
        None
    };

    let dns_prefixes = lan_prefixes.clone();
    let dns_fut = async {
        if let Some(rows) = cached_dns_rows {
            rows
        } else {
            let paths = build_recorder_query_paths("", "", &dns_prefixes);
            let fetched = fetch_merged_recorder_records(&panel.client, &paths, false).await;
            if let Ok(mut guard) = panel.sys.trace_dns_cache.lock() {
                *guard = Some((Instant::now(), fetched.clone()));
            }
            fetched
        }
    };

    let probe_fut = async {
        let need_bg_refresh = cached_probe_snap.is_some() && (force_refresh || !probe_is_fresh);
        if let Some(snap) = cached_probe_snap {
            if need_bg_refresh
                && panel
                    .sys
                    .device_probe_refreshing
                    .compare_exchange(
                        false,
                        true,
                        std::sync::atomic::Ordering::AcqRel,
                        std::sync::atomic::Ordering::Acquire,
                    )
                    .is_ok()
            {
                let ips = lan_ip_vec.clone();
                let cache = Arc::clone(&panel.sys.device_probe_cache);
                let flag = Arc::clone(&panel.sys.device_probe_refreshing);
                tokio::spawn(async move {
                    let _guard = ProbeRefreshGuard(flag);
                    let fresh = device_fp::probe_lan_snapshot(&ips).await;
                    if let Ok(mut guard) = cache.lock() {
                        *guard = Some((Instant::now(), fresh));
                    }
                });
            }
            snap
        } else if panel
            .sys
            .device_probe_refreshing
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            let ips = lan_ip_vec.clone();
            let cache = Arc::clone(&panel.sys.device_probe_cache);
            let flag = Arc::clone(&panel.sys.device_probe_refreshing);
            let handle = tokio::spawn(async move {
                let _guard = ProbeRefreshGuard(flag);
                let fresh = device_fp::probe_lan_snapshot(&ips).await;
                if let Ok(mut guard) = cache.lock() {
                    *guard = Some((Instant::now(), fresh.clone()));
                }
                fresh
            });
            match tokio::time::timeout(Duration::from_millis(300), handle).await {
                Ok(Ok(snap)) => snap,
                _ => device_fp::LanProbeSnapshot::default(),
            }
        } else {
            device_fp::LanProbeSnapshot::default()
        }
    };

    let (raw_dns_records, probe_snap) = tokio::join!(dns_fut, probe_fut);
    let mut recent_dns_by_ip: HashMap<String, usize> = HashMap::new();
    let mut dns_lan_ip_set = lan_ip_set;
    for rec in &raw_dns_records {
        let cip = rec["client_ip"]
            .as_str()
            .or_else(|| rec["client"].as_str())
            .unwrap_or("")
            .trim();
        if !app_fp::is_lan_client_ip(cip) || exclude_ips.contains(cip) {
            continue;
        }
        let ts_ms = recorder_row_ts_ms(rec);
        if ts_ms > 0 && now_ms.saturating_sub(ts_ms) <= ACTIVE_WINDOW_MS {
            let ip_low = cip.to_ascii_lowercase();
            *recent_dns_by_ip.entry(ip_low.clone()).or_insert(0) += 1;
            if !by_key.values().any(|(existing_ip, _)| existing_ip.eq_ignore_ascii_case(cip)) {
                by_key.entry(ip_low.clone()).or_insert((cip.to_string(), String::new()));
            }
            dns_lan_ip_set.insert(ip_low);
        }
    }
    let dns_records = filter_dns_records_for_ips(&raw_dns_records, &dns_lan_ip_set);
    let mut macs_by_ip: HashMap<String, BTreeSet<String>> = HashMap::new();
    for (_, (ip, mac)) in &by_key {
        if !mac.is_empty() && !ip.is_empty() {
            macs_by_ip
                .entry(ip.to_ascii_lowercase())
                .or_default()
                .insert(mac.clone());
        }
    }
    let conflicting_ips: HashSet<String> = macs_by_ip
        .iter()
        .filter(|(_, macs)| macs.len() > 1)
        .map(|(ip, _)| ip.clone())
        .collect();
    let ip_to_unique_mac: HashMap<String, String> = macs_by_ip
        .into_iter()
        .filter_map(|(ip, macs)| {
            if macs.len() == 1 {
                macs.into_iter().next().map(|m| (ip, m))
            } else {
                None
            }
        })
        .collect();
    let app_reports = app_fp::aggregate_device_apps(
        &all_conns,
        &dns_records,
        &ip_to_unique_mac,
        &conflicting_ips,
    );
    let dns_behavior = device_fp::analyze_dns_behavior(&dns_records);
    let mac_conn_behavior = device_fp::analyze_conn_domains_by_mac(&all_conns);

    let aliases = panel.sys.aliases.lock().unwrap().clone();
    let mut devices = Vec::with_capacity(by_key.len());
    for (map_key, (ip, mac)) in by_key {
        if exclude_ips.contains(&ip) {
            continue;
        }
        let ip_low = ip.to_ascii_lowercase();
        let ip_conflict = conflicting_ips.contains(&ip_low);
        let active_conns = (!mac.is_empty())
            .then(|| active_conn_counts.get(&mac))
            .flatten()
            .or_else(|| (!ip_conflict).then(|| active_conn_counts.get(&ip_low)).flatten())
            .copied()
            .unwrap_or(0);
        let recent_ts = (!mac.is_empty())
            .then(|| recent_conn_ts_ms.get(&mac))
            .flatten()
            .or_else(|| (!ip_conflict).then(|| recent_conn_ts_ms.get(&ip_low)).flatten())
            .copied()
            .unwrap_or(0);
        let has_recent_conn = recent_ts > 0 && now_ms.saturating_sub(recent_ts) <= ACTIVE_WINDOW_MS;
        let recent_dns = if ip_conflict {
            0
        } else {
            recent_dns_by_ip.get(&ip_low).copied().unwrap_or(0)
        };
        let via_gateway = active_conns > 0 || has_recent_conn || recent_dns > 0;
        let in_neigh = neigh_keys.contains(&map_key);
        if !in_neigh && !via_gateway {
            continue;
        }
        let owns_ip_probe =
            !ip_conflict || neigh_mac_by_ip.get(&ip_low).is_some_and(|m| m == &mac);
        let alias = aliases
            .get(&mac)
            .or_else(|| aliases.get(&ip))
            .cloned()
            .unwrap_or_default();
        let is_gateway = default_gw_opt.as_deref() == Some(ip.as_str())
            || (!probe_snap.default_gw.is_empty() && ip == probe_snap.default_gw);
        let dns_profile = if ip_conflict {
            mac_conn_behavior.get(&mac)
        } else {
            dns_behavior
                .get(&ip)
                .filter(|d| d.score > 0)
                .or_else(|| mac_conn_behavior.get(&mac))
        };
        let mut fp = device_fp::fuse_device_fingerprint(device_fp::FingerprintInputs {
            ip: &ip,
            mac: &mac,
            alias: &alias,
            is_gateway: is_gateway && owns_ip_probe,
            service_hint: owns_ip_probe
                .then(|| probe_snap.service_by_ip.get(&ip))
                .flatten(),
            mdns: owns_ip_probe
                .then(|| probe_snap.mdns_by_ip.get(&ip))
                .flatten(),
            netbios: owns_ip_probe
                .then(|| probe_snap.netbios_by_ip.get(&ip).map(String::as_str))
                .flatten(),
            dns: dns_profile,
        });
        if ip_conflict {
            fp.evidence = if fp.evidence.is_empty() {
                "IP 冲突（同 IP 存在多个 MAC）".to_string()
            } else {
                format!("IP 冲突（同 IP 存在多个 MAC） · {}", fp.evidence)
            };
        }
        let report = if !mac.is_empty() {
            app_reports
                .get(&mac)
                .or_else(|| (!ip_conflict).then(|| app_reports.get(&ip_low)).flatten())
        } else if !ip_conflict {
            app_reports.get(&ip_low)
        } else {
            None
        };
        let apps = report.map(|r| r.apps.as_slice()).unwrap_or(&[]);
        let l7_protos = report.map(|r| r.l7_protos.as_slice()).unwrap_or(&[]);
        let ja4_count = report.map(|r| r.ja4_count).unwrap_or(0);
        devices.push(json!({
            "ip": ip,
            "mac": mac,
            "alias": alias,
            "brand": fp.brand,
            "vendor": fp.vendor,
            "model": fp.model,
            "os": fp.os,
            "device_type": fp.device_type,
            "hostname": fp.hostname,
            "display_name": fp.display_name,
            "random_mac": fp.random_mac,
            "ip_conflict": ip_conflict,
            "confidence": fp.confidence,
            "evidence": fp.evidence,
            "sources": fp.sources,
            "apps": apps,
            "l7_protos": l7_protos,
            "ja4_count": ja4_count,
            "online": via_gateway,
            "via_gateway": via_gateway,
            "active_conns": active_conns,
            "arp_only": !via_gateway,
            "recent_dns_hits": recent_dns,
        }));
    }

    json_resp(StatusCode::OK, json!({ "devices": devices }))
}

#[derive(Deserialize)]
pub(super) struct AliasReq {
    #[serde(default)]
    key: String,
    #[serde(default)]
    mac: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    alias: String,
}

pub(super) async fn save_device_alias(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<AliasReq>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let key = routing::normalize_mac(&req.mac)
        .or_else(|| {
            let k = req.key.trim();
            (!k.is_empty()).then(|| k.to_ascii_lowercase())
        })
        .or_else(|| {
            let ip = req.ip.trim();
            (!ip.is_empty()).then(|| ip.to_string())
        });
    let Some(key) = key else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid_key", "missing mac or ip");
    };
    let clean: String = req
        .alias
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect();
    let mut current=panel.sys.aliases.lock().unwrap();
    let snapshot = {
        let mut map = current.clone();
        if clean.is_empty() {
            map.remove(&key);
        } else {
            map.insert(key.clone(), clean.clone());
        }
        map.clone()
    };
    if let Some(parent) = Path::new(ALIAS_PATH).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if stage_dns_rule(Path::new(ALIAS_PATH),json!(snapshot).to_string().as_bytes()).is_err(){
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR,"alias_write_failed","保存设备别名失败");
    }
    *current=snapshot;
    json_resp(StatusCode::OK, json!({ "ok": true, "key": key, "alias": clean }))
}

struct GeoSpec {
    keywords: &'static [&'static str],
    country: &'static str,
    prov: &'static str,
    city: &'static str,
    region: &'static str,
    flag: &'static str,
    lat: f64,
    lon: f64,
}

const GEO_SPECS: &[GeoSpec] = &[
    GeoSpec { keywords: &["hkg", "hk", "hongkong", "hong kong", "cao", "香港", "葵涌"], country: "中国香港", prov: "香港", city: "香港", region: "香港", flag: "HK", lat: 22.3193, lon: 114.1694 },
    GeoSpec { keywords: &["tpe", "tw", "taiwan", "taipei", "台湾", "台北", "彰化", "高雄"], country: "中国台湾", prov: "台湾", city: "台北", region: "台湾 · 台北", flag: "TW", lat: 25.0330, lon: 121.5654 },
    GeoSpec { keywords: &["nrt", "tyo", "jp", "tokyo", "japan", "东京", "日本"], country: "日本", prov: "东京", city: "东京", region: "日本 · 东京", flag: "JP", lat: 35.6762, lon: 139.6503 },
    GeoSpec { keywords: &["kix", "osaka", "大阪"], country: "日本", prov: "大阪", city: "大阪", region: "日本 · 大阪", flag: "JP", lat: 34.6937, lon: 135.5023 },
    GeoSpec { keywords: &["sin", "sg", "singapore", "新加坡", "狮城"], country: "新加坡", prov: "新加坡", city: "新加坡", region: "新加坡", flag: "SG", lat: 1.3521, lon: 103.8198 },
    GeoSpec { keywords: &["icn", "kr", "seoul", "korea", "首尔", "韩国"], country: "韩国", prov: "首尔", city: "首尔", region: "韩国 · 首尔", flag: "KR", lat: 37.5665, lon: 126.9780 },
    GeoSpec { keywords: &["sjc", "san jose", "圣何塞", "硅谷"], country: "美国", prov: "加利福尼亚", city: "圣何塞", region: "美国 · 圣何塞", flag: "US", lat: 37.3382, lon: -121.8863 },
    GeoSpec { keywords: &["sfo", "san francisco", "旧金山"], country: "美国", prov: "加利福尼亚", city: "旧金山", region: "美国 · 旧金山", flag: "US", lat: 37.7749, lon: -122.4194 },
    GeoSpec { keywords: &["sea", "seattle", "西雅图"], country: "美国", prov: "华盛顿", city: "西雅图", region: "美国 · 西雅图", flag: "US", lat: 47.6062, lon: -122.3321 },
    GeoSpec { keywords: &["jfk", "ewr", "ny", "new york", "纽约"], country: "美国", prov: "纽约", city: "纽约", region: "美国 · 纽约", flag: "US", lat: 40.7128, lon: -74.0060 },
    GeoSpec { keywords: &["fra", "de", "frankfurt", "germany", "法兰克福", "德国"], country: "德国", prov: "黑森", city: "法兰克福", region: "德国 · 法兰克福", flag: "DE", lat: 50.1109, lon: 8.6821 },
    GeoSpec { keywords: &["ams", "nl", "amsterdam", "阿姆斯特丹", "荷兰"], country: "荷兰", prov: "北荷兰", city: "阿姆斯特丹", region: "荷兰 · 阿姆斯特丹", flag: "NL", lat: 52.3676, lon: 4.9041 },
    GeoSpec { keywords: &["lhr", "uk", "gb", "london", "伦敦", "英国"], country: "英国", prov: "英格兰", city: "伦敦", region: "英国 · 伦敦", flag: "GB", lat: 51.5072, lon: -0.1276 },
    GeoSpec { keywords: &["cdg", "fr", "paris", "巴黎", "法国"], country: "法国", prov: "法兰西岛", city: "巴黎", region: "法国 · 巴黎", flag: "FR", lat: 48.8566, lon: 2.3522 },
    GeoSpec { keywords: &["syd", "au", "sydney", "悉尼", "澳大利亚"], country: "澳大利亚", prov: "新南威尔士", city: "悉尼", region: "澳大利亚 · 悉尼", flag: "AU", lat: -33.8688, lon: 151.2093 },
    GeoSpec { keywords: &["yvr", "yyz", "ca", "canada", "温哥华", "多伦多", "加拿大"], country: "加拿大", prov: "不列颠哥伦比亚", city: "温哥华", region: "加拿大 · 温哥华", flag: "CA", lat: 49.2827, lon: -123.1207 },
    GeoSpec { keywords: &["lax", "la", "los angeles", "洛杉矶", "dmit", "bwg", "us", "usa", "美"], country: "美国", prov: "加利福尼亚", city: "洛杉矶", region: "美国 · 洛杉矶", flag: "US", lat: 34.0522, lon: -118.2437 },
];

fn match_geo(name: &str, host: &str) -> &'static GeoSpec {
    let hay = format!("{} {}", name.to_ascii_lowercase(), host.to_ascii_lowercase());
    let tokens: Vec<&str> = hay
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    for spec in GEO_SPECS {
        if spec.keywords.iter().any(|&kw| {
            if kw.len() <= 2 && kw.is_ascii() {
                tokens.contains(&kw)
            } else {
                hay.contains(kw)
            }
        }) {
            return spec;
        }
    }
    &GEO_SPECS[GEO_SPECS.len() - 1]
}

fn infer_geo_flag(country: &str, prov: &str, city: &str) -> &'static str {
    let hay = format!("{country} {prov} {city}").to_ascii_lowercase();
    if hay.contains("香港") || hay.contains("hong kong") {
        return "HK";
    }
    if hay.contains("台湾") || hay.contains("taiwan") {
        return "TW";
    }
    if hay.contains("澳门") || hay.contains("macau") {
        return "MO";
    }
    if hay.contains("中国") || hay.contains("china") {
        return "CN";
    }
    if hay.contains("日本") || hay.contains("japan") {
        return "JP";
    }
    if hay.contains("新加坡") || hay.contains("singapore") {
        return "SG";
    }
    if hay.contains("韩国") || hay.contains("korea") {
        return "KR";
    }
    if hay.contains("德国") || hay.contains("germany") {
        return "DE";
    }
    if hay.contains("荷兰") || hay.contains("netherlands") {
        return "NL";
    }
    if hay.contains("英国") || hay.contains("united kingdom") {
        return "GB";
    }
    if hay.contains("法国") || hay.contains("france") {
        return "FR";
    }
    if hay.contains("加拿大") || hay.contains("canada") {
        return "CA";
    }
    if hay.contains("澳大利亚") || hay.contains("australia") {
        return "AU";
    }
    "US"
}

fn infer_geo_coords(flag: &str, prov: &str, city: &str) -> (f64, f64, u8) {
    let place = format!("{prov} {city}").to_ascii_lowercase();
    for (kw, lat, lon, z) in [
        ("洛杉矶", 34.0522, -118.2437, 10u8),
        ("los angeles", 34.0522, -118.2437, 10),
        ("圣何塞", 37.3382, -121.8863, 10),
        ("san jose", 37.3382, -121.8863, 10),
        ("旧金山", 37.7749, -122.4194, 10),
        ("西雅图", 47.6062, -122.3321, 10),
        ("纽约", 40.7128, -74.0060, 10),
        ("香港", 22.3193, 114.1694, 11),
        ("台北", 25.0330, 121.5654, 11),
        ("新加坡", 1.3521, 103.8198, 11),
        ("东京", 35.6762, 139.6503, 10),
        ("大阪", 34.6937, 135.5023, 10),
        ("首尔", 37.5665, 126.9780, 10),
        ("法兰克福", 50.1109, 8.6821, 10),
        ("阿姆斯特丹", 52.3676, 4.9041, 10),
        ("伦敦", 51.5072, -0.1276, 10),
        ("温哥华", 49.2827, -123.1207, 10),
        ("多伦多", 43.6532, -79.3832, 10),
    ] {
        if place.contains(kw) {
            return (lat, lon, z);
        }
    }
    match flag {
        "HK" => (22.3193, 114.1694, 11),
        "TW" => (25.0330, 121.5654, 11),
        "SG" => (1.3521, 103.8198, 11),
        "JP" => (35.6762, 139.6503, 10),
        "KR" => (37.5665, 126.9780, 10),
        "DE" => (50.1109, 8.6821, 10),
        "NL" => (52.3676, 4.9041, 10),
        "GB" => (51.5072, -0.1276, 10),
        "FR" => (48.8566, 2.3522, 10),
        "CA" => (43.6532, -79.3832, 10),
        "AU" => (-33.8688, 151.2093, 10),
        "CN" => (31.2304, 121.4737, 10),
        _ => (37.7749, -122.4194, 10),
    }
}

fn parse_nali_line(line: &str) -> Option<(String, Value)> {
    let trimmed = line.trim();
    let lb = trimmed.find('[')?;
    let rb = trimmed[lb..].find(']')? + lb;
    let ip_str = trimmed[..lb].trim();
    if ip_str.parse::<std::net::Ipv4Addr>().is_err() {
        return None;
    }
    let mut tokens: Vec<&str> = trimmed[lb + 1..rb]
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    let mut asn = None;
    if let Some(first) = tokens.first()
        && first.len() > 2
        && first[..2].eq_ignore_ascii_case("AS")
        && first[2..].bytes().all(|b| b.is_ascii_digit())
    {
        asn = Some(first.to_ascii_uppercase());
        tokens.remove(0);
    }
    let mut owner = None;
    if tokens.len() >= 2 {
        let last = *tokens.last().unwrap();
        if last.contains('.')
            || last.bytes().filter(|b| b.is_ascii_alphabetic()).count() >= 2
            || last.contains("公司")
            || last.contains("电信")
            || last.contains("联通")
            || last.contains("移动")
        {
            owner = Some(last.to_string());
            tokens.pop();
        }
    }
    let mut country = tokens.first().copied().unwrap_or("").to_string();
    let mut prov = tokens.get(1).copied().unwrap_or("").to_string();
    let mut city = tokens.get(2).copied().unwrap_or("").to_string();
    if country == "中国" && matches!(prov.as_str(), "香港" | "台湾" | "澳门") {
        country = format!("中国{prov}");
        prov = city;
        city = String::new();
    }
    let flag = infer_geo_flag(&country, &prov, &city);
    let (lat, lon, z) = infer_geo_coords(flag, &prov, &city);
    let place = if !city.is_empty() {
        city.as_str()
    } else {
        prov.as_str()
    };
    let mut parts = Vec::new();
    if !country.is_empty() {
        parts.push(country.as_str());
    }
    if !place.is_empty() && place != country && !country.contains(place) {
        parts.push(place);
    }
    let region = if !parts.is_empty() {
        parts.join(" · ")
    } else {
        owner.clone().unwrap_or_else(|| ip_str.to_string())
    };
    Some((
        ip_str.to_string(),
        json!({
            "ip": ip_str,
            "as": asn,
            "country": (!country.is_empty()).then_some(country),
            "prov": (!prov.is_empty()).then_some(prov),
            "city": (!city.is_empty()).then_some(city),
            "owner": owner,
            "region": region,
            "flag": flag,
            "kind": "datacenter",
            "lat": lat,
            "lon": lon,
            "z": z,
            "source": "nexttrace",
        }),
    ))
}

async fn lookup_node_geo_via_nali(ips: &[String]) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    if ips.is_empty() {
        return out;
    }
    let Some(bin) = find_nexttrace() else {
        return out;
    };
    let mut cmd = Command::new(bin);
    cmd.args(["--nali", "--no-color", "-g", "cn"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    if Path::new("/var/lib/flit-panel").is_dir() {
        cmd.current_dir("/var/lib/flit-panel")
            .env("HOME", "/var/lib/flit-panel");
    }
    let Ok(mut child) = cmd.spawn() else {
        return out;
    };
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let payload = format!("{}\n", ips.join("\n"));
        let _ = stdin.write_all(payload.as_bytes()).await;
    }
    let Ok(Ok(res)) = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output()).await
    else {
        return out;
    };
    let text = String::from_utf8_lossy(&res.stdout);
    for line in text.lines() {
        if let Some((ip, info)) = parse_nali_line(line) {
            out.insert(ip, info);
        }
    }
    out
}

pub(super) async fn trace_geo(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(q): Query<RefreshQuery>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let force = matches!(q.refresh.as_deref(), Some("1" | "true" | "yes"));
    let nodes_val = panel
        .request(Method::GET, "/api/v1/nodes", Some(&token), None)
        .await
        .unwrap_or_else(|_| json!({"nodes": []}));

    let mut items: Vec<(String, String, String, Option<String>)> = Vec::new();
    let mut resolved_ips: Vec<String> = Vec::new();
    for n in nodes_val["nodes"].as_array().into_iter().flatten() {
        let proto = n["protocol"].as_str().unwrap_or("");
        if proto.eq_ignore_ascii_case("direct") || proto.eq_ignore_ascii_case("block") {
            continue;
        }
        let Some(id) = n["id"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        let name = n["name"].as_str().unwrap_or("").to_string();
        let host = n["host"].as_str().unwrap_or("").trim().to_string();
        if host.is_empty() {
            continue;
        }
        let ip = if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
            Some(v4.to_string())
        } else if let Ok(Ok(mut addrs)) = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::lookup_host((host.as_str(), 443)),
        )
        .await
        {
            addrs.find_map(|sa| match sa.ip() {
                std::net::IpAddr::V4(v4) => Some(v4.to_string()),
                _ => None,
            })
        } else {
            None
        };
        if let Some(ref ip_s) = ip
            && !resolved_ips.contains(ip_s)
        {
            resolved_ips.push(ip_s.clone());
        }
        items.push((id.to_string(), name, host, ip));
    }

    let mut geo_by_ip: HashMap<String, Value> = HashMap::new();
    let mut missing: Vec<String> = Vec::new();
    {
        let cache = panel.sys.geo_cache.lock().unwrap();
        for ip in &resolved_ips {
            if !force
                && let Some((ts, val)) = cache.get(ip)
                && ts.elapsed() < Duration::from_secs(1800)
            {
                geo_by_ip.insert(ip.clone(), val.clone());
            } else {
                missing.push(ip.clone());
            }
        }
    }
    if !missing.is_empty() {
        let fetched = lookup_node_geo_via_nali(&missing).await;
        if !fetched.is_empty() {
            let mut cache = panel.sys.geo_cache.lock().unwrap();
            let now = Instant::now();
            for (ip, val) in fetched {
                cache.insert(ip.clone(), (now, val.clone()));
                geo_by_ip.insert(ip, val);
            }
        }
    }

    let mut map = serde_json::Map::new();
    for (id, name, host, ip) in items {
        let mut entry = if let Some(info) = ip.as_ref().and_then(|s| geo_by_ip.get(s)) {
            info.clone()
        } else {
            let spec = match_geo(&name, &host);
            json!({
                "ip": ip.unwrap_or_else(|| host.clone()),
                "as": null,
                "country": spec.country,
                "prov": spec.prov,
                "city": spec.city,
                "owner": null,
                "region": spec.region,
                "flag": spec.flag,
                "kind": "datacenter",
                "lat": spec.lat,
                "lon": spec.lon,
                "z": 5,
                "source": "flit-geo",
            })
        };
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("name".to_string(), json!(name));
            obj.insert("host".to_string(), json!(host));
        }
        map.insert(id, entry);
    }
    json_resp(StatusCode::OK, json!({ "nodes": map }))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct RefreshQuery {
    refresh: Option<String>,
}

pub(super) async fn trace_wan(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(q): Query<RefreshQuery>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let force = matches!(q.refresh.as_deref(), Some("1" | "true" | "yes"));
    if !force {
        let guard = panel.sys.wan_cache.lock().unwrap();
        if let Some((ts, val)) = guard.as_ref()
            && ts.elapsed() < Duration::from_secs(600)
        {
            return json_resp(StatusCode::OK, json!({ "gateway": val }));
        }
    }

    let mut gateway = json!({
        "ip": "",
        "country": "中国",
        "prov": "上海",
        "city": "上海",
        "owner": "本地网关",
        "region": "中国 · 上海",
        "flag": "CN",
        "kind": "wan",
        "lat": 31.2304,
        "lon": 121.4737,
        "z": 5,
        "source": "fallback",
    });

    if let Ok(resp) = panel
        .client
        .get("https://myip.ipip.net/json")
        .header(header::USER_AGENT, "flit-panel/1.0")
        .timeout(Duration::from_millis(2500))
        .send()
        .await
        && resp.status().is_success()
        && let Ok(payload) = resp.json::<Value>().await
        && let Some(ip) = payload["data"]["ip"].as_str().filter(|s| !s.is_empty())
    {
        let loc = payload["data"]["location"].as_array();
        let at = |i: usize| -> String {
            loc.and_then(|a| a.get(i))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let country = at(0);
        let prov = at(1).trim_end_matches('省').trim_end_matches('市').to_string();
        let city = at(2).trim_end_matches('市').to_string();
        let isp = at(4);
        let region = if !city.is_empty() && city != prov {
            format!("{country} · {prov} · {city}")
        } else if !prov.is_empty() {
            format!("{country} · {prov}")
        } else {
            "中国 · 上海".to_string()
        };
        gateway = json!({
            "ip": ip,
            "country": if country.is_empty() { "中国" } else { &country },
            "prov": prov,
            "city": if city.is_empty() { if prov.is_empty() { "上海" } else { &prov } } else { &city },
            "owner": if isp.is_empty() { "宽带" } else { &isp },
            "region": region,
            "flag": "CN",
            "kind": "wan",
            "lat": 31.2304,
            "lon": 121.4737,
            "z": 5,
            "source": "ipip",
        });
    }

    *panel.sys.wan_cache.lock().unwrap() = Some((Instant::now(), gateway.clone()));
    json_resp(StatusCode::OK, json!({ "gateway": gateway }))
}

// ---------------------------------------------------------------------------
// DNS Engine Audit & Rules (/sys/dns-engine/*)
// ---------------------------------------------------------------------------

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct AuditQuery {
    limit: Option<usize>,
    q: Option<String>,
    status: Option<String>,
    client_ip: Option<String>,
    hours: Option<u32>,
    include_local: Option<bool>,
}

fn oxidns_vault_rel(path: &Path) -> Option<String> {
    let rest = path
        .strip_prefix("/etc/flit/oxidns")
        .or_else(|_| path.strip_prefix("/run/flit/runtime/oxidns"))
        .ok()?;
    let name = rest.to_str()?;
    if name.is_empty() || name.contains('/') || !name.ends_with(".txt") {
        return None;
    }
    Some(format!("oxidns/{name}"))
}

pub(super) fn read_dns_text(path: &str) -> String {
    if flit_config::supervisor::is_available()
        && let Some(rel) = oxidns_vault_rel(Path::new(path))
    {
        let sock = flit_config::supervisor::socket_path();
        if let Ok(val) = flit_config::supervisor::call(&sock, "vault.read_file", json!({ "path": rel }))
            && let Some(text) = val["content"].as_str()
        {
            return text.to_owned();
        }
    }
    std::fs::read_to_string(path).unwrap_or_default()
}

fn load_cn_cidrs(path: &str) -> Vec<(u32, u32)> {
    let raw = read_dns_text(path);
    if raw.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in raw.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let Some((ip_s, pfx_s)) = s.split_once('/') else {
            continue;
        };
        let (Ok(ip), Ok(pfx)) = (
            ip_s.parse::<std::net::Ipv4Addr>(),
            pfx_s.parse::<u32>(),
        ) else {
            continue;
        };
        if pfx > 32 {
            continue;
        }
        let mask = if pfx == 0 {
            0
        } else {
            u32::MAX.checked_shl(32 - pfx).unwrap_or(0)
        };
        out.push((u32::from(ip) & mask, mask));
    }
    out
}

fn is_cn_or_private_ip(ans: &str, cn_cidrs: &[(u32, u32)]) -> bool {
    let Ok(ip) = ans.trim().parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    if ip.is_private() || ip.is_loopback() || ip.is_link_local() {
        return true;
    }
    let addr = u32::from(ip);
    cn_cidrs.iter().any(|&(net, mask)| (addr & mask) == net)
}

fn read_non_empty_lines(path: &str) -> Vec<String> {
    read_dns_text(path)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .map(str::to_string)
        .collect()
}

fn summarize_recorder_rows(
    raw_records: &[Value],
    query: &AuditQuery,
    cn_cidrs: &[(u32, u32)],
    now_ms: i64,
    db_size_bytes: u64,
) -> Value {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let hours = query.hours.unwrap_or(24).clamp(1, 168);
    let cutoff_ms = now_ms.saturating_sub(i64::from(hours) * 3_600_000);
    let needle = query.q.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let client_filter = query.client_ip.as_deref().unwrap_or("").trim().to_string();
    let status_filter = query
        .status
        .as_deref()
        .unwrap_or("all")
        .trim()
        .to_ascii_lowercase();

    let mut records = Vec::new();
    let mut cache_hits = 0u64;
    let mut blocked = 0u64;
    let mut nodata = 0u64;
    let mut cn_cnt = 0u64;
    let mut remote_cnt = 0u64;
    let mut error_cnt = 0u64;
    let mut elapsed_sum = 0i64;
    let mut parsed_total = 0u64;
    let mut clients: HashMap<String, u64> = HashMap::new();
    let mut domain_counts: HashMap<String, u64> = HashMap::new();
    let mut blocked_counts: HashMap<String, u64> = HashMap::new();
    let mut ip_selected_counts: HashMap<String, u64> = HashMap::new();

    let in_window = |ts_ms: i64| -> bool {
        if ts_ms <= 0 {
            return true;
        }
        let after_cutoff = cutoff_ms <= 0 || ts_ms >= cutoff_ms;
        let not_future = now_ms <= 0 || ts_ms <= now_ms + 60_000;
        after_cutoff && not_future
    };
    let hide_local_probes =
        client_filter.is_empty() && needle.is_empty() && query.include_local != Some(true);

    for (idx, r) in raw_records.iter().enumerate() {
        let ts_ms = r["created_at_ms"]
            .as_i64()
            .or_else(|| r["ts_ms"].as_i64())
            .or_else(|| r["timestamp_ms"].as_i64())
            .unwrap_or(0);
        if !in_window(ts_ms) {
            continue;
        }
        let first_q = r["questions_json"]
            .as_array()
            .and_then(|a| a.first());
        let domain_raw = r["domain"]
            .as_str()
            .or_else(|| r["qname"].as_str())
            .or_else(|| first_q.and_then(|q| q["name"].as_str()))
            .unwrap_or("");
        let domain = domain_raw.trim_end_matches('.').to_string();
        let qtype = first_q
            .and_then(|q| q["qtype"].as_str())
            .or_else(|| r["qtype"].as_str())
            .unwrap_or("A")
            .to_string();
        let client_ip = r["client_ip"]
            .as_str()
            .or_else(|| r["client"].as_str())
            .unwrap_or("")
            .to_string();
        let rcode = r["rcode"].as_str().unwrap_or("No Error").to_string();
        let err_str = r["error"].as_str().unwrap_or("").trim().to_string();
        let elapsed_ms = r["elapsed_ms"].as_i64().unwrap_or(0);
        let answers: Vec<String> = r["answers_json"]
            .as_array()
            .or_else(|| r["answers"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|item| {
                item.as_str()
                    .or_else(|| item["payload_text"].as_str())
                    .or_else(|| item["payload"]["ip"].as_str())
                    .map(|s| s.trim_end_matches('.').to_string())
            })
            .filter(|s| !s.is_empty())
            .collect();

        let act_hint = r["action"]
            .as_str()
            .or_else(|| r["tag"].as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let rcode_u = rcode.to_ascii_uppercase();
        let action = if !err_str.is_empty()
            || rcode_u.contains("SERVFAIL")
            || rcode_u.contains("REFUSED")
            || rcode_u.contains("FORMERR")
        {
            "error"
        } else if act_hint.contains("block")
            || act_hint.contains("reject")
            || act_hint.contains("ad")
            || (answers.is_empty()
                && elapsed_ms <= 2
                && (rcode_u.contains("NXDOMAIN")
                    || rcode_u.contains("NAME ERROR")
                    || rcode_u.contains("NON-EXISTENT")))
        {
            "adblock"
        } else if act_hint.contains("nodata")
            || (matches!(qtype.as_str(), "AAAA" | "HTTPS" | "SVCB")
                && answers.is_empty()
                && elapsed_ms <= 2)
        {
            "nodata"
        } else if act_hint.contains("cache") || (!answers.is_empty() && elapsed_ms <= 2) {
            "cache"
        } else if act_hint.contains("cn")
            || act_hint.contains("local")
            || answers.iter().any(|a| is_cn_or_private_ip(a, cn_cidrs))
        {
            "cn"
        } else {
            "remote"
        };

        if hide_local_probes && (client_ip == "127.0.0.1" || client_ip == "::1") && action != "adblock" {
            continue;
        }
        let ip_selected = action == "cn" && qtype == "A" && !answers.is_empty();

        parsed_total += 1;
        elapsed_sum += elapsed_ms.max(0);
        match action {
            "error" => error_cnt += 1,
            "adblock" => {
                blocked += 1;
                if !domain.is_empty() {
                    *blocked_counts.entry(domain.clone()).or_insert(0) += 1;
                }
            }
            "nodata" => nodata += 1,
            "cache" => cache_hits += 1,
            "cn" => {
                cn_cnt += 1;
                if ip_selected && !domain.is_empty() {
                    *ip_selected_counts.entry(domain.clone()).or_insert(0) += 1;
                }
            }
            _ => remote_cnt += 1,
        }
        if !client_ip.is_empty() {
            *clients.entry(client_ip.clone()).or_insert(0) += 1;
        }
        if !domain.is_empty() {
            *domain_counts.entry(domain.clone()).or_insert(0) += 1;
        }

        if !needle.is_empty()
            && !domain.to_ascii_lowercase().contains(&needle)
            && !client_ip.to_ascii_lowercase().contains(&needle)
        {
            continue;
        }
        if !client_filter.is_empty() && client_ip != client_filter {
            continue;
        }
        if status_filter != "all" {
            let matched = match status_filter.as_str() {
                "blocked" => action == "adblock",
                "ip_selector" => ip_selected,
                other => action == other,
            };
            if !matched {
                continue;
            }
        }
        if records.len() < limit {
            records.push(json!({
                "id": r["id"].as_i64().unwrap_or(idx as i64 + 1),
                "ts_ms": ts_ms,
                "client_ip": client_ip,
                "domain": domain,
                "qtype": qtype,
                "rcode": rcode,
                "action": action,
                "ip_selected": ip_selected,
                "elapsed_ms": elapsed_ms,
                "answers": answers,
                "error": (!err_str.is_empty()).then_some(err_str),
            }));
        }
    }

    let top_list = |map: HashMap<String, u64>| -> Vec<Value> {
        let mut pairs: Vec<(String, u64)> = map.into_iter().collect();
        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        pairs
            .into_iter()
            .take(8)
            .map(|(name, count)| json!({ "name": name, "count": count }))
            .collect()
    };

    json!({
        "available": true,
        "db_path": if db_size_bytes > 0 { QUERIES_DB_PATH } else { "oxidns-live" },
        "db_size_bytes": db_size_bytes,
        "summary": {
            "window_hours": hours,
            "total_queries": parsed_total,
            "adblock_count": blocked,
            "nodata_count": nodata,
            "cache_hit_count": cache_hits,
            "cn_count": cn_cnt,
            "remote_count": remote_cnt,
            "error_count": error_cnt,
            "block_rate_pct": if parsed_total > 0 { (blocked as f64) * 100.0 / (parsed_total as f64) } else { 0.0 },
            "cache_rate_pct": if parsed_total > 0 { (cache_hits as f64) * 100.0 / (parsed_total as f64) } else { 0.0 },
            "avg_elapsed_ms": if parsed_total > 0 { ((elapsed_sum as f64) / (parsed_total as f64) * 10.0).round() / 10.0 } else { 0.0 },
            "unique_clients": clients.len(),
            "unique_domains": domain_counts.len(),
            "top_domains": top_list(domain_counts),
            "top_blocked": top_list(blocked_counts),
            "top_ip_selected": top_list(ip_selected_counts),
            "top_clients": top_list(clients),
        },
        "records": records,
    })
}

fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn looks_like_ip_or_prefix(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    s.contains('.')
        && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && s.split('.').filter(|p| !p.is_empty()).all(|p| p.parse::<u8>().is_ok())
}

fn recorder_row_ts_ms(r: &Value) -> i64 {
    r["created_at_ms"]
        .as_i64()
        .or_else(|| r["ts_ms"].as_i64())
        .or_else(|| r["timestamp_ms"].as_i64())
        .unwrap_or(0)
}

fn build_recorder_query_paths(
    explicit_client: &str,
    q_trimmed: &str,
    lan_prefixes: &[String],
) -> Vec<String> {
    if !explicit_client.is_empty() {
        let mut path = format!(
            "/api/plugins/recorder/records?limit=500&client_ip={}",
            encode_query_component(explicit_client)
        );
        if !q_trimmed.is_empty() && q_trimmed != explicit_client {
            path.push_str(&format!("&qname={}", encode_query_component(q_trimmed)));
        }
        return vec![path];
    }
    if !q_trimmed.is_empty() {
        if looks_like_ip_or_prefix(q_trimmed) {
            return vec![format!(
                "/api/plugins/recorder/records?limit=500&client_ip={}",
                encode_query_component(q_trimmed)
            )];
        }
        return vec![format!(
            "/api/plugins/recorder/records?limit=500&qname={}",
            encode_query_component(q_trimmed)
        )];
    }
    if lan_prefixes.is_empty() {
        return vec!["/api/plugins/recorder/records?limit=500".to_string()];
    }
    lan_prefixes
        .iter()
        .map(|p| {
            format!(
                "/api/plugins/recorder/records?limit=500&client_ip={}",
                encode_query_component(p)
            )
        })
        .collect()
}

async fn fetch_merged_recorder_records(
    client: &reqwest::Client,
    paths: &[String],
    fallback_unfiltered: bool,
) -> Vec<Value> {
    let mut merged: Vec<Value> = Vec::new();
    let mut seen_ids: HashSet<i64> = HashSet::new();
    for path in paths {
        if let Ok(val) = host::dns_json(client, Method::GET, path, None).await
            && let Some(arr) = val["records"].as_array()
        {
            for r in arr {
                if let Some(id) = r["id"].as_i64() {
                    if !seen_ids.insert(id) {
                        continue;
                    }
                }
                merged.push(r.clone());
            }
        }
    }
    if merged.is_empty()
        && fallback_unfiltered
        && !paths.iter().any(|p| p == "/api/plugins/recorder/records?limit=500")
        && let Ok(val) = host::dns_json(
            client,
            Method::GET,
            "/api/plugins/recorder/records?limit=500",
            None,
        )
        .await
        && let Some(arr) = val["records"].as_array()
    {
        merged.extend(arr.iter().cloned());
    }
    merged.sort_by(|a, b| recorder_row_ts_ms(b).cmp(&recorder_row_ts_ms(a)));
    merged
}

pub(super) async fn dns_engine_audit(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let explicit_client = query.client_ip.as_deref().unwrap_or("").trim();
    let q_trimmed = query.q.as_deref().unwrap_or("").trim();
    let paths = if explicit_client.is_empty() && q_trimmed.is_empty() {
        let (_, _, lan_prefixes) = host::host_network_context().await;
        build_recorder_query_paths("", "", &lan_prefixes)
    } else {
        build_recorder_query_paths(explicit_client, q_trimmed, &[])
    };
    let raw_records = fetch_merged_recorder_records(
        &panel.client,
        &paths,
        explicit_client.is_empty() && q_trimmed.is_empty(),
    )
    .await;
    let cn_cidrs = load_cn_cidrs(CN_IP_PATH);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let db_size_bytes = std::fs::metadata(QUERIES_DB_PATH)
        .map(|m| m.len())
        .unwrap_or(0);
    json_resp(
        StatusCode::OK,
        summarize_recorder_rows(&raw_records, &query, &cn_cidrs, now_ms, db_size_bytes),
    )
}

fn dns_rules_payload() -> Value {
    let adguard = read_dns_text(ADGUARD_CUSTOM_PATH);
    let allow = read_dns_text(CUSTOM_ALLOW_PATH);
    let learned_cn = read_non_empty_lines(LEARNED_CN_PATH);
    json!({
        "adguard_custom": adguard,
        "custom_allow": allow,
        "adguard_custom_count": count_non_empty_lines(ADGUARD_CUSTOM_PATH),
        "custom_allow_count": count_non_empty_lines(CUSTOM_ALLOW_PATH),
        "learned_cn": learned_cn,
        "subscriptions": dns::load_adblock_subs(),
    })
}

pub(super) async fn dns_engine_rules_get(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    json_resp(StatusCode::OK, dns_rules_payload())
}

#[derive(Deserialize)]
pub(super) struct DnsRulesPost {
    adguard_custom: Option<String>,
    custom_allow: Option<String>,
}

pub(super) async fn dns_engine_rules_post(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<DnsRulesPost>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let _guard = panel.sys.dns_rules_lock.lock().await;
    let changes = [
        (Path::new(ADGUARD_CUSTOM_PATH), req.adguard_custom),
        (Path::new(CUSTOM_ALLOW_PATH), req.custom_allow),
    ];
    let mut applied = Vec::new();
    for (path, content) in changes {
        let Some(content) = content else { continue };
        match stage_dns_rule(path, content.as_bytes()) {
            Ok(previous) => applied.push((path, previous)),
            Err(error) => {
                eprintln!("DNS rule write failed: {error}");
                return if rollback_dns_rules(applied) {
                    err_resp(StatusCode::SERVICE_UNAVAILABLE, "write_failed", "规则保存失败")
                } else {
                    err_resp(StatusCode::SERVICE_UNAVAILABLE, "rollback_failed", "规则保存失败，恢复原规则失败")
                };
            }
        }
    }
    match host::dns_action(&panel.client, true).await {
        Ok(()) => {
            let mut body = dns_rules_payload();
            if let Some(obj) = body.as_object_mut() {
                obj.insert("ok".to_string(), json!(true));
                obj.insert("reloaded".to_string(), json!(true));
            }
            json_resp(StatusCode::OK, body)
        }
        Err(status) => {
            let restored = rollback_dns_rules(applied);
            if restored && host::dns_action(&panel.client, true).await.is_ok() {
                err_resp(status, "reload_failed", "DNS 重载失败，已恢复原规则")
            } else {
                err_resp(StatusCode::SERVICE_UNAVAILABLE, "rollback_failed", "DNS 重载失败，无法确认原规则已恢复")
            }
        }
    }
}

fn stage_dns_rule(path: &Path, content: &[u8]) -> io::Result<Option<Vec<u8>>> {
    if flit_config::supervisor::is_available()
        && let Some(rel) = oxidns_vault_rel(path)
    {
        let sock = flit_config::supervisor::socket_path();
        let prev = flit_config::supervisor::call(&sock, "vault.read_file", json!({ "path": rel }))
            .ok()
            .and_then(|v| {
                (v["exists"] == true)
                    .then(|| v["content"].as_str().map(|s| s.as_bytes().to_vec()))
                    .flatten()
            });
        let text = std::str::from_utf8(content)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        flit_config::supervisor::call(
            &sock,
            "vault.write_file",
            json!({ "path": rel, "content": text }),
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        return Ok(prev);
    }
    let previous = match std::fs::read(path) {
        Ok(content) => Some(content),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let parent = path.parent().expect("DNS rule path has a parent");
    std::fs::create_dir_all(parent)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = std::fs::metadata(path)
            .map(|meta| meta.permissions())
            .unwrap_or_else(|_| std::fs::Permissions::from_mode(0o644));
        staged.as_file().set_permissions(permissions)?;
    }
    staged.write_all(content)?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    Ok(previous)
}

fn rollback_dns_rules(applied: Vec<(&Path, Option<Vec<u8>>)>) -> bool {
    let mut restored = true;
    for (path, previous) in applied.into_iter().rev() {
        let result = match previous {
            Some(content) => stage_dns_rule(path, &content).map(|_| ()),
            None => std::fs::remove_file(path),
        };
        if let Err(error) = result {
            eprintln!("DNS rule rollback failed: {error}");
            restored = false;
        }
    }
    restored
}

pub(super) async fn dns_engine_flush(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    match host::dns_action(&panel.client, false).await {
        Ok(()) => json_resp(StatusCode::OK, json!({ "ok": true, "flushed": ["main_cache"] })),
        Err(status) => err_resp(status, "flush_failed", "DNS 缓存清理失败"),
    }
}

// ---------------------------------------------------------------------------
// Network, Logs, Service, Metrics
// ---------------------------------------------------------------------------

pub(super) async fn network_status(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let (mgmt_res, live_res) = tokio::join!(
        panel.request(Method::GET, "/api/v1/network", Some(&token), None),
        host::network(),
    );
    let mgmt = match mgmt_res {
        Ok(v) => v,
        Err(st) => return err_resp(st, "network_status_failed", "读取网络管理状态失败"),
    };
    let live = live_res.unwrap_or_else(|_| json!({}));

    let mut iface = String::new();
    let mut runtime_gw = String::new();
    if let Some(route) = live["default_routes"].as_array().and_then(|a| a.first()) {
        iface = route["dev"].as_str().unwrap_or("").to_string();
        runtime_gw = route["gateway"].as_str().unwrap_or("").to_string();
    }
    let mut runtime_addr = String::new();
    for entry in live["interfaces"].as_array().into_iter().flatten() {
        let name = entry["ifname"].as_str().unwrap_or("");
        if !iface.is_empty() && name != iface {
            continue;
        }
        if name == "lo" {
            continue;
        }
        for ai in entry["addr_info"].as_array().into_iter().flatten() {
            if ai["family"].as_str() == Some("inet")
                && let (Some(local), Some(prefix)) = (ai["local"].as_str(), ai["prefixlen"].as_u64())
            {
                if iface.is_empty() {
                    iface = name.to_string();
                }
                runtime_addr = format!("{local}/{prefix}");
                break;
            }
        }
        if !runtime_addr.is_empty() {
            break;
        }
    }

    let supported = mgmt["ifupdown"].as_bool().unwrap_or(false);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let pending = mgmt
        .get("pending")
        .and_then(|v| normalize_network_pending(v, now_secs));

    json_resp(
        StatusCode::OK,
        json!({
            "backend": if supported { "ifupdown" } else { "readonly" },
            "supported": supported,
            "reason": if supported { "" } else { "当前主机网络后端仅支持只读展示" },
            "interface": iface,
            "method": if supported { "static" } else { "dhcp" },
            "address": runtime_addr,
            "gateway": runtime_gw,
            "dns": ["127.0.0.1"],
            "runtime_address": runtime_addr,
            "runtime_gateway": runtime_gw,
            "pending": pending,
        }),
    )
}

#[derive(Deserialize)]
pub(super) struct NetworkApplyReq {
    #[serde(default)]
    interface: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct NetworkConfirmReq {
    nonce: String,
}

pub(super) async fn network_apply(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<NetworkApplyReq>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let action = if req.dry_run { "preview" } else { "apply" };
    match panel
        .request(
            Method::POST,
            "/api/v1/network",
            Some(&token),
            Some(json!({
                "action": action,
                "interface": req.interface,
                "address": req.address,
                "gateway": req.gateway,
            })),
        )
        .await
    {
        Ok(body) => {
            if req.dry_run {
                return json_resp(StatusCode::OK, body);
            }
            let now = SystemTime::now();
            let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            let pending_raw = if body["id"].is_string() {
                &body
            } else {
                &body["pending"]
            };
            let Some(pending) = normalize_network_pending(pending_raw, now_secs) else {
                return json_resp(StatusCode::OK, body);
            };
            let id = pending["id"].as_str().unwrap_or("").to_string();
            let ttl = pending["remaining_sec"].as_u64().unwrap_or(120).max(5);
            let nonce = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            *panel.sys.pending_network_confirm.lock().unwrap() = Some(PendingNetworkConfirm {
                nonce: nonce.clone(),
                id,
                token,
                expires_at: now + Duration::from_secs(ttl),
            });
            json_resp(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "interface": pending["interface"],
                    "address": pending["applied"]["address"],
                    "gateway": pending["applied"]["gateway"],
                    "pending": pending,
                    "confirm_nonce": nonce,
                    "rollback_after_sec": ttl,
                }),
            )
        }
        Err(st) => err_resp(st, "network_apply_failed", "网络配置应用失败"),
    }
}

fn take_matching_network_nonce(
    slot: &Mutex<Option<PendingNetworkConfirm>>,
    supplied: &str,
    now: SystemTime,
) -> Option<PendingNetworkConfirm> {
    let mut guard = slot.lock().unwrap();
    let stored = guard.as_ref()?;
    if now > stored.expires_at {
        *guard = None;
        return None;
    }
    if !ct_eq(supplied, &stored.nonce) {
        return None;
    }
    guard.take()
}

fn clear_network_confirm_if_id(slot: &Mutex<Option<PendingNetworkConfirm>>, id: &str) {
    let mut guard = slot.lock().unwrap();
    if guard.as_ref().is_some_and(|entry| entry.id == id) {
        *guard = None;
    }
}

pub(super) async fn network_confirm(
    State(panel): State<Panel>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut matched_nonce = false;
    let (token, known_id) = if headers.contains_key(header::AUTHORIZATION) {
        match require_auth(&panel, &headers).await {
            Ok(t) => (t, None),
            Err(r) => return r,
        }
    } else {
        let Ok(req) = serde_json::from_slice::<NetworkConfirmReq>(&body) else {
            return err_resp(StatusCode::UNAUTHORIZED, "unauthorized", "missing bearer token or confirm nonce");
        };
        let supplied = req.nonce.trim();
        let Some(taken) = take_matching_network_nonce(
            &panel.sys.pending_network_confirm,
            supplied,
            SystemTime::now(),
        ) else {
            return err_resp(StatusCode::UNAUTHORIZED, "unauthorized", "invalid or expired confirm nonce");
        };
        matched_nonce = true;
        (taken.token, Some(taken.id))
    };

    let id = if let Some(id) = known_id {
        id
    } else {
        let status = match panel
            .request(Method::GET, "/api/v1/network", Some(&token), None)
            .await
        {
            Ok(v) => v,
            Err(st) => return err_resp(st, "network_status_failed", "查询网络变更状态失败"),
        };
        let Some(id) = status["pending"]["id"].as_str() else {
            return err_resp(StatusCode::CONFLICT, "no_pending", "当前无待确认的网络变更");
        };
        id.to_string()
    };

    match panel
        .request(
            Method::POST,
            "/api/v1/network",
            Some(&token),
            Some(json!({ "action": "confirm", "id": id })),
        )
        .await
    {
        Ok(res) => match res["state"].as_str() {
            Some("confirmed") => {
                clear_network_confirm_if_id(&panel.sys.pending_network_confirm, &id);
                json_resp(
                    StatusCode::OK,
                    json!({ "ok": true, "state": "confirmed", "via_nonce": matched_nonce }),
                )
            }
            Some("idle") => {
                clear_network_confirm_if_id(&panel.sys.pending_network_confirm, &id);
                err_resp(StatusCode::CONFLICT, "no_pending", "当前无待确认的网络变更")
            }
            _ => err_resp(
                StatusCode::BAD_GATEWAY,
                "network_confirm_failed",
                "确认网络变更返回异常状态",
            ),
        },
        Err(st) => err_resp(st, "network_confirm_failed", "确认网络变更失败"),
    }
}

pub(super) async fn network_rollback(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let status = match panel
        .request(Method::GET, "/api/v1/network", Some(&token), None)
        .await
    {
        Ok(v) => v,
        Err(st) => return err_resp(st, "network_status_failed", "查询网络变更状态失败"),
    };
    let Some(id) = status["pending"]["id"].as_str() else {
        return err_resp(StatusCode::CONFLICT, "no_pending", "当前无待回退的网络变更");
    };
    match panel
        .request(
            Method::POST,
            "/api/v1/network",
            Some(&token),
            Some(json!({ "action": "rollback", "id": id })),
        )
        .await
    {
        Ok(res) => match res["state"].as_str() {
            Some("rolled_back") => {
                clear_network_confirm_if_id(&panel.sys.pending_network_confirm, id);
                json_resp(StatusCode::OK, json!({ "ok": true, "state": "rolled_back" }))
            }
            Some("idle") => {
                clear_network_confirm_if_id(&panel.sys.pending_network_confirm, id);
                err_resp(StatusCode::CONFLICT, "no_pending", "当前无待回退的网络变更")
            }
            _ => err_resp(
                StatusCode::BAD_GATEWAY,
                "network_rollback_failed",
                "回退网络变更返回异常状态",
            ),
        },
        Err(st) => err_resp(st, "network_rollback_failed", "回退网络变更失败"),
    }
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

#[cfg(test)]
mod dns_rule_tests {
    use super::{rollback_dns_rules, stage_dns_rule};

    #[test]
    fn restores_previous_dns_rules_and_removes_new_files() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("adguard");
        let new = dir.path().join("allow");
        std::fs::write(&old, b"previous").unwrap();
        let old_state = stage_dns_rule(&old, b"changed").unwrap();
        let new_state = stage_dns_rule(&new, b"new").unwrap();
        assert!(rollback_dns_rules(vec![(&old, old_state), (&new, new_state)]));
        assert_eq!(std::fs::read(old).unwrap(), b"previous");
        assert!(!new.exists());
    }

    #[test]
    fn normalizes_network_pending_contract_and_ct_eq() {
        use super::{ct_eq, normalize_network_pending};
        use serde_json::json;

        assert!(ct_eq("abc123", "abc123"));
        assert!(!ct_eq("abc123", "abc124"));
        assert!(!ct_eq("", ""));

        let raw = json!({
            "id": "job-42",
            "interface": "eth0",
            "address": "192.168.10.2/24",
            "gateway": "192.168.10.1",
            "previous_address": "192.168.0.142/24",
            "previous_gateway": "192.168.0.1",
            "deadline": 1_800_000_120u64,
        });
        let norm = normalize_network_pending(&raw, 1_800_000_000u64).unwrap();
        assert_eq!(norm["previous"]["address"], "192.168.0.142/24");
        assert_eq!(norm["previous"]["gateway"], "192.168.0.1");
        assert_eq!(norm["applied"]["address"], "192.168.10.2/24");
        assert_eq!(norm["applied"]["gateway"], "192.168.10.1");
        assert_eq!(norm["remaining_sec"], 120);
        assert!(norm["deadline"].as_str().unwrap().ends_with('Z'));
    }

    #[test]
    fn takes_network_nonce_atomically_and_clears_only_matching_id() {
        use super::{
            PendingNetworkConfirm, clear_network_confirm_if_id, take_matching_network_nonce,
        };
        use std::{
            sync::Mutex,
            time::{Duration, SystemTime},
        };

        let now = SystemTime::now();
        let slot = Mutex::new(Some(PendingNetworkConfirm {
            nonce: "secret-nonce-1".into(),
            id: "job-1".into(),
            token: "tok-1".into(),
            expires_at: now + Duration::from_secs(60),
        }));

        // Wrong nonce does not consume or erase the valid pending entry.
        assert!(take_matching_network_nonce(&slot, "wrong", now).is_none());
        assert!(slot.lock().unwrap().is_some());

        // Matching nonce consumes atomically; concurrent/second caller sees None.
        let taken = take_matching_network_nonce(&slot, "secret-nonce-1", now).unwrap();
        assert_eq!(taken.id, "job-1");
        assert!(take_matching_network_nonce(&slot, "secret-nonce-1", now).is_none());

        // clear_network_confirm_if_id ignores mismatched IDs and clears matching ID.
        *slot.lock().unwrap() = Some(PendingNetworkConfirm {
            nonce: "secret-nonce-2".into(),
            id: "job-2".into(),
            token: "tok-2".into(),
            expires_at: now + Duration::from_secs(60),
        });
        clear_network_confirm_if_id(&slot, "job-1");
        assert!(slot.lock().unwrap().is_some());
        clear_network_confirm_if_id(&slot, "job-2");
        assert!(slot.lock().unwrap().is_none());

        // Expired entry is cleared and rejected.
        *slot.lock().unwrap() = Some(PendingNetworkConfirm {
            nonce: "secret-nonce-3".into(),
            id: "job-3".into(),
            token: "tok-3".into(),
            expires_at: now - Duration::from_secs(1),
        });
        assert!(take_matching_network_nonce(&slot, "secret-nonce-3", now).is_none());
        assert!(slot.lock().unwrap().is_none());
    }

    #[test]
    fn no_fake_metrics_in_sysapi() {
        let prom = super::PromMetrics::default();
        let snap = super::build_components_snapshot(
            &serde_json::json!({}),
            &serde_json::json!({"nodes": []}),
            &serde_json::json!({}),
            &serde_json::json!({}),
            &[],
            None,
            false,
            false,
            0,
            0,
            0,
            &prom,
            0,
            None,
        );
        assert!(snap["metrics"]["avg_latency_ms"].is_null());
        assert_eq!(snap["kernel_profile"]["release"], "unknown");
        assert_eq!(snap["kernel_profile"]["tier"], "unknown");
        assert!(snap["kernel_profile"]["exit_bypass_guard"].is_null());
        assert!(snap["kernel_profile"]["quadrant_health_lease"].is_null());
        assert_eq!(snap["core7"]["active"], false);
        assert!(snap["core7"]["udp_datapath"].is_null());
        assert!(snap["core7"]["qos_datapath"].is_null());
        assert!(snap["quadrant_health"].is_null());
        assert!(snap["dual_core"]["projection_bridge"]["uds"].is_null());
        assert_eq!(snap["dual_core"]["enabled"], false);
    }

    #[test]
    fn parses_oxidns_prom_metrics_accurately() {
        let raw = r#"
# HELP blackhole_block_total Total black_hole intercepted responses.
blackhole_block_total{plugin_tag="block_ads"} 86
blackhole_block_total{plugin_tag="block_nodata"} 546
ip_selector_selected_total{plugin_tag="cn_ip_selector",source="probe"} 163
ip_selector_selected_total{plugin_tag="cn_ip_selector",source="cache"} 6358
ip_selector_probe_latency_count{plugin_tag="cn_ip_selector",method="tcp:443"} 1030
ip_selector_probe_latency_sum_ms{plugin_tag="cn_ip_selector",method="tcp:443"} 12054
ip_selector_cache_entries{plugin_tag="cn_ip_selector"} 491
forward_query_total{plugin_tag="forward_cn"} 7802
forward_query_total{plugin_tag="forward_remote"} 541
cache_lookup_total{plugin_tag="main_cache"} 8584
cache_hit_total{plugin_tag="main_cache",kind="fresh"} 267
cache_hit_total{plugin_tag="main_cache",kind="stale"} 7504
cache_lazy_refresh_total{plugin_tag="main_cache",result="success"} 7500
cache_entry_count{plugin_tag="main_cache"} 789
http_request_dispatch_total{plugin_tag="push_honk_projection"} 8584
fallback_primary_total{plugin_tag="fallback_cn"} 7802
fallback_secondary_total{plugin_tag="fallback_cn"} 30
server_request_total{plugin_tag="udp_main",protocol="udp"} 9216
server_latency_count{plugin_tag="udp_main",protocol="udp"} 9216
server_latency_sum_ms{plugin_tag="udp_main",protocol="udp"} 47637
"#;
        let prom = super::parse_oxidns_prom_metrics(raw);
        assert!(prom.has_data);
        assert_eq!(prom.forward_cn, 7802);
        assert_eq!(prom.forward_remote, 541);
        assert_eq!(prom.fallback_primary, 7802);
        assert_eq!(prom.fallback_secondary, 30);
        assert_eq!(prom.adblock_hits, 86);
        assert_eq!(prom.cache_hits, 7771);
        assert_eq!(prom.cache_lazy_refreshes, 7500);
        assert_eq!(prom.ip_selector_selected, 6521);

        let snap = super::build_components_snapshot(
            &serde_json::json!({
                "running": true,
                "active_node": "bwg_vless",
                "core7_arena": {
                    "cn_lpm_hits": 256078,
                    "lan_tproxy_marks": 163618,
                    "dns_l1_hits": 211,
                    "netkit_dns_l1_replies": 211,
                    "netkit_active": false,
                    "proj_hits": 139236
                }
            }),
            &serde_json::json!({"nodes": []}),
            &serde_json::json!({"dns_l1_hits": 211, "dns_l1_misses": 8430, "records": 444, "injected_ips": 9960, "requests": 8511, "errors": 0}),
            &serde_json::json!({"kernel": "7.3.3-x64v3-xanmod1"}),
            &[],
            None,
            true,
            true,
            0,
            0,
            0,
            &prom,
            12,
            None,
        );
        assert_eq!(snap["core7"]["netkit_dns_l1_replies"], 0);
        assert_eq!(snap["metrics"]["forward_cn_queries"], 7802);
        assert_eq!(snap["metrics"]["forward_remote_queries"], 541);
        assert_eq!(snap["metrics"]["cn_guard_checks"], 7802);
        assert_eq!(snap["metrics"]["cn_guard_rescues"], 30);
        assert_eq!(snap["metrics"]["cache_lazy_refreshes"], 7500);
        assert_eq!(snap["metrics"]["main_entries"], 789);
        assert_eq!(snap["dual_core"]["learned_cn_count"], 12);
        assert_eq!(snap["dual_core"]["projection_bridge"]["active_ips"], 444);
        assert_eq!(snap["dual_core"]["projection_bridge"]["requests"], 8511);
    }

    #[test]
    fn nali_and_fallback_geo_do_not_misclassify_cao_as_canada() {
        assert_eq!(super::match_geo("cao_vless", "cao.wwa.im").flag, "HK");
        let (ip, info) = super::parse_nali_line("8.217.180.226 [AS45102, 中国, 香港, 阿里云]").unwrap();
        assert_eq!(ip, "8.217.180.226");
        assert_eq!(info["flag"], "HK");
        assert_eq!(info["as"], "AS45102");
        assert_eq!(info["country"], "中国香港");
    }

    #[test]
    fn dns_audit_normalizes_oxidns_recorder_fields() {
        let rows = vec![
            serde_json::json!({
                "id": 10,
                "created_at_ms": 1_800_000_000_000i64,
                "elapsed_ms": 18,
                "client_ip": "192.168.0.10",
                "rcode": "No Error",
                "questions_json": [{"name": "www.baidu.com.", "qtype": "A"}],
                "answers_json": [{"rr_type": "A", "payload_text": "180.101.51.73"}]
            }),
            serde_json::json!({
                "id": 11,
                "created_at_ms": 1_800_000_001_000i64,
                "elapsed_ms": 0,
                "client_ip": "192.168.0.10",
                "rcode": "No Error",
                "questions_json": [{"name": "www.google.com.", "qtype": "AAAA"}],
                "answers_json": []
            }),
        ];
        let cn = [(u32::from(std::net::Ipv4Addr::new(180, 101, 0, 0)), 0xffff_0000u32)];
        let res = super::summarize_recorder_rows(&rows, &super::AuditQuery::default(), &cn, 1_800_000_002_000, 4096);
        assert_eq!(res["records"][0]["domain"], "www.baidu.com");
        assert_eq!(res["records"][0]["action"], "cn");
        assert_eq!(res["records"][0]["answers"][0], "180.101.51.73");
        assert_eq!(res["records"][1]["action"], "nodata");
        assert_eq!(res["summary"]["nodata_count"], 1);
        assert_eq!(res["summary"]["cn_count"], 1);
        assert_eq!(res["summary"]["top_ip_selected"][0]["name"], "www.baidu.com");
    }

    #[test]
    fn dns_audit_filters_probes_supports_ip_selector_and_non_existent_adblock() {
        let now_ms = 1_800_000_100_000i64;
        let rows = vec![
            // Future bogus row from clock skew must be skipped.
            serde_json::json!({
                "id": 99,
                "created_at_ms": now_ms + 3_600_000,
                "elapsed_ms": 0,
                "client_ip": "127.0.0.1",
                "rcode": "No Error",
                "questions_json": [{"name": "www.google.com.", "qtype": "A"}],
                "answers_json": [{"rr_type": "A", "payload_text": "142.251.1.1"}]
            }),
            // Localhost probe cache hit should be hidden when LAN clients exist.
            serde_json::json!({
                "id": 12,
                "created_at_ms": now_ms - 1_000,
                "elapsed_ms": 0,
                "client_ip": "127.0.0.1",
                "rcode": "No Error",
                "questions_json": [{"name": "captive.apple.com.", "qtype": "A"}],
                "answers_json": [{"rr_type": "A", "payload_text": "17.253.1.1"}]
            }),
            // OxiDNS adblock NXDOMAIN uses "Non-Existent Domain" and must count even from 127.0.0.1.
            serde_json::json!({
                "id": 13,
                "created_at_ms": now_ms - 2_000,
                "elapsed_ms": 0,
                "client_ip": "127.0.0.1",
                "rcode": "Non-Existent Domain",
                "questions_json": [{"name": "ad.doubleclick.net.", "qtype": "A"}],
                "answers_json": []
            }),
            // LAN client CN query triggers ip_selector status & top_ip_selected.
            serde_json::json!({
                "id": 14,
                "created_at_ms": now_ms - 3_000,
                "elapsed_ms": 14,
                "client_ip": "192.168.0.28",
                "rcode": "No Error",
                "questions_json": [{"name": "www.bilibili.com.", "qtype": "A"}],
                "answers_json": [{"rr_type": "A", "payload_text": "180.101.51.73"}]
            }),
        ];
        let cn = [(u32::from(std::net::Ipv4Addr::new(180, 101, 0, 0)), 0xffff_0000u32)];
        let all = super::summarize_recorder_rows(&rows, &super::AuditQuery::default(), &cn, now_ms, 4096);
        assert_eq!(all["summary"]["total_queries"], 2);
        assert_eq!(all["summary"]["adblock_count"], 1);
        assert_eq!(all["summary"]["cn_count"], 1);
        assert_eq!(all["summary"]["top_blocked"][0]["name"], "ad.doubleclick.net");
        assert_eq!(all["summary"]["top_ip_selected"][0]["name"], "www.bilibili.com");

        let ip_sel_q = super::AuditQuery {
            status: Some("ip_selector".to_string()),
            ..Default::default()
        };
        let ip_sel = super::summarize_recorder_rows(&rows, &ip_sel_q, &cn, now_ms, 4096);
        assert_eq!(ip_sel["records"].as_array().unwrap().len(), 1);
        assert_eq!(ip_sel["records"][0]["domain"], "www.bilibili.com");
        assert_eq!(ip_sel["records"][0]["ip_selected"], true);
    }

    #[test]
    fn validates_manifest_url_and_semver() {
        assert_eq!(super::validate_manifest_url("").unwrap(), "");
        assert!(super::validate_manifest_url("https://relay.example.com/flit/release.json").is_ok());
        assert!(super::validate_manifest_url("http://192.168.0.111/flit/release.json").is_ok());
        assert!(super::validate_manifest_url("http://10.0.0.5:8080/release.json").is_ok());
        assert!(super::validate_manifest_url("http://evil.example.com/release.json").is_err());
        assert!(super::validate_manifest_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(super::validate_manifest_url("https://169.254.169.254/release.json").is_err());
        assert!(super::validate_manifest_url("http://0.0.0.0/release.json").is_err());
        assert!(super::validate_manifest_url("file:///etc/passwd").is_err());
        assert!(super::validate_manifest_url("https://user:pass@relay.example.com/r.json").is_err());

        assert!(super::is_newer_version("0.2.0", "0.1.0-alpha.2"));
        assert!(super::is_newer_version("v0.1.0-alpha.10", "0.1.0-alpha.2"));
        assert!(!super::is_newer_version("0.1.0-alpha.2", "0.1.0-alpha.2"));
        assert!(!super::is_newer_version("0.1.0-alpha.1", "0.1.0"));
        assert!(super::is_newer_version("0.1.0~alpha.2-48", "0.1.0~alpha.2-47"));
        assert!(!super::is_newer_version("0.1.0~alpha.2-47", "0.1.0~alpha.2-47"));
        assert!(!super::is_newer_version("0.1.0~alpha.2-47", "0.1.0~alpha.2-48"));
        assert!(super::is_newer_version("0.1.0~alpha.2-48", "0.1.0-alpha.2"));
        assert!(super::is_newer_version("0.1.0-48", "0.1.0~alpha.2-47"));
        assert!(super::is_newer_version("0.1.0-2", "0.1.0-1"));
    }

    #[test]
    fn extract_manifest_url_from_extras_handles_missing_and_empty() {
        let missing = serde_json::json!({"cake": true});
        assert_eq!(
            super::extract_manifest_url_from_extras(&missing),
            crate::setup::DEFAULT_MANIFEST_URL
        );

        let disabled = serde_json::json!({"manifest_url": ""});
        assert_eq!(super::extract_manifest_url_from_extras(&disabled), "");

        let custom = serde_json::json!({"manifest_url": " https://example.com/release.json "});
        assert_eq!(
            super::extract_manifest_url_from_extras(&custom),
            "https://example.com/release.json"
        );
    }

    #[test]
    fn filter_dns_records_for_ips_keeps_only_matching_lan_clients() {
        let rows = vec![
            serde_json::json!({"id": 1, "client_ip": "192.168.0.10", "domain": "a.com"}),
            serde_json::json!({"id": 2, "client_ip": "127.0.0.1", "domain": "local"}),
            serde_json::json!({"id": 3, "client_ip": "192.168.0.28", "domain": "b.com"}),
            serde_json::json!({"id": 4, "client_ip": "192.168.0.10 ", "domain": "c.com"}),
        ];
        let mut set = std::collections::HashSet::new();
        set.insert("192.168.0.10".to_string());
        set.insert("192.168.0.28".to_string());
        let out = super::filter_dns_records_for_ips(&rows, &set);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0]["id"], 1);
        assert_eq!(out[1]["id"], 3);
        assert_eq!(out[2]["id"], 4);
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

    #[test]
    fn build_components_snapshot_wires_live_core7_stats() {
        let prom = super::PromMetrics::default();
        let stats = serde_json::json!({
            "quic_icmp_rejects": 21649,
            "nf_quic_drops": 7,
            "egress_qos_hi_pkts": 1312243,
            "sockmap_redirect_pkts": 193,
            "sockmap_redirect_bytes": 112659,
            "uring_regular_sends": 408633,
            "uring_zc_sends": 12,
            "uring_zc_tx_bytes": 65536,
            "carrier_degraded_evictions": 3,
            "feature_flags": 15,
            "ebpf_datapath_flags": 63
        });
        let snap = super::build_components_snapshot(
            &serde_json::json!({"running": true}),
            &serde_json::json!({"nodes": []}),
            &serde_json::json!({}),
            &serde_json::json!({"kernel": "7.3.3-x64v3-xanmod1"}),
            &[],
            None,
            true,
            true,
            0,
            0,
            0,
            &prom,
            0,
            Some(&stats),
        );
        assert_eq!(snap["nft_counters"]["quic_reject_packets"], 21656);
        assert_eq!(snap["core7"]["quic_icmp_rejects"], 21649);
        assert_eq!(snap["core7"]["nf_quic_drops"], 7);
        assert_eq!(snap["core7"]["egress_qos_hi_pkts"], 1312243);
        assert_eq!(snap["core7"]["sockmap_redirect_pkts"], 193);
        assert_eq!(snap["core7"]["uring_regular_sends"], 408633);
        assert_eq!(snap["core7"]["uring_zc_sends"], 12);
        assert_eq!(snap["core7"]["feature_flags"], 15);
        assert_eq!(snap["core7"]["ebpf_datapath_flags"], 63);
    }

    #[test]
    fn build_recorder_query_paths_forwards_qname_client_ip_and_lan_prefixes() {
        let p_dom = super::build_recorder_query_paths("", "taobao", &["192.168.0.".into()]);
        assert_eq!(p_dom, vec!["/api/plugins/recorder/records?limit=500&qname=taobao"]);

        let p_ip = super::build_recorder_query_paths("", "192.168.0.28", &["192.168.0.".into()]);
        assert_eq!(
            p_ip,
            vec!["/api/plugins/recorder/records?limit=500&client_ip=192.168.0.28"]
        );

        let p_both = super::build_recorder_query_paths("192.168.0.28", "taobao", &[]);
        assert_eq!(
            p_both,
            vec!["/api/plugins/recorder/records?limit=500&client_ip=192.168.0.28&qname=taobao"]
        );

        let p_def = super::build_recorder_query_paths("", "", &["192.168.0.".into()]);
        assert_eq!(
            p_def,
            vec!["/api/plugins/recorder/records?limit=500&client_ip=192.168.0."]
        );
    }

    #[test]
    fn dns_audit_hides_local_probes_even_when_only_local_rows_exist() {
        let now_ms = 1_800_000_100_000i64;
        let rows = vec![
            serde_json::json!({
                "id": 1,
                "created_at_ms": now_ms - 1_000,
                "elapsed_ms": 0,
                "client_ip": "127.0.0.1",
                "rcode": "No Error",
                "questions_json": [{"name": "www.baidu.com.", "qtype": "A"}],
                "answers_json": [{"rr_type": "A", "payload_text": "180.101.51.73"}]
            }),
        ];
        let def = super::summarize_recorder_rows(&rows, &super::AuditQuery::default(), &[], now_ms, 0);
        assert_eq!(def["records"].as_array().unwrap().len(), 0);
        assert_eq!(def["summary"]["total_queries"], 0);

        let inc = super::summarize_recorder_rows(
            &rows,
            &super::AuditQuery {
                include_local: Some(true),
                ..Default::default()
            },
            &[],
            now_ms,
            0,
        );
        assert_eq!(inc["records"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn submit_and_wait_job_polls_cursor_and_maps_terminal_states() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let seen_cursors = Arc::new(Mutex::new(Vec::<i64>::new()));
        let seen_cursors_srv = Arc::clone(&seen_cursors);

        let srv = tokio::spawn(async move {
            let mut poll = 0usize;
            for _ in 0..6 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.submit" => {
                        let kind = req["params"]["kind"].as_str().unwrap();
                        if kind == "conflict.test" {
                            serde_json::json!({ "ok": false, "error": "job already running for kind" })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": { "id": "j-1", "kind": kind, "state": "queued", "progress": 0 }
                            })
                        }
                    }
                    "job.get" => {
                        poll += 1;
                        let since = req["params"]["since_event_id"].as_i64().unwrap();
                        seen_cursors_srv.lock().unwrap().push(since);
                        if poll == 1 {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "running", "progress": 50 },
                                    "events": [{ "id": 1, "message": "working", "progress": 50 }]
                                }
                            })
                        } else if poll == 2 {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "succeeded", "progress": 100, "result": { "ok": true, "entry_count": 123 } },
                                    "events": [{ "id": 2, "message": "done", "progress": 100 }]
                                }
                            })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "failed", "progress": 100, "error": "boom" },
                                    "events": []
                                }
                            })
                        }
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let ok = super::submit_and_wait_job_at(
            &sock,
            "dns.update_cn_ip",
            serde_json::json!({}),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert_eq!(ok["result"]["entry_count"], 123);
        assert_eq!(*seen_cursors.lock().unwrap(), vec![0, 1]);

        let (st, code, msg) = super::submit_and_wait_job_at(
            &sock,
            "dns.update_cn_ip",
            serde_json::json!({}),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert_eq!(st, axum::http::StatusCode::BAD_GATEWAY);
        assert_eq!(code, "job_failed");
        assert_eq!(msg, "boom");

        let (st, code, _) = super::submit_and_wait_job_at(
            &sock,
            "conflict.test",
            serde_json::json!({}),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert_eq!(st, axum::http::StatusCode::CONFLICT);
        assert_eq!(code, "job_conflict");

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn jobs_sse_poller_streams_cursor_deltas_and_stops_on_disconnect() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let get_calls = Arc::new(Mutex::new(Vec::<i64>::new()));
        let get_calls_srv = Arc::clone(&get_calls);

        let srv = tokio::spawn(async move {
            let mut list_n = 0usize;
            for _ in 0..5 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.list" => {
                        list_n += 1;
                        if list_n == 1 {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "jobs": [{ "id": "j-1", "kind": "dns.update_cn_ip", "state": "running", "progress": 20, "updated_at": "t1" }]
                                }
                            })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "jobs": [{ "id": "j-1", "kind": "dns.update_cn_ip", "state": "succeeded", "progress": 100, "updated_at": "t2" }]
                                }
                            })
                        }
                    }
                    "job.get" => {
                        let since = req["params"]["since_event_id"].as_i64().unwrap();
                        get_calls_srv.lock().unwrap().push(since);
                        if since == 0 {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "running", "progress": 20, "updated_at": "t1" },
                                    "events": [{ "id": 1, "message": "started", "progress": 20 }]
                                }
                            })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-1", "state": "succeeded", "progress": 100, "updated_at": "t2" },
                                    "events": [{ "id": 2, "message": "completed", "progress": 100 }]
                                }
                            })
                        }
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut cursors = std::collections::HashMap::new();
        let mut last_states = std::collections::HashMap::new();

        // Poll 1: running job + event 1.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        // Poll 2: transitioned to succeeded + event 2.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        // Poll 3: unchanged succeeded -> only job.list, zero extra job.get.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);

        let mut frames = Vec::new();
        while let Ok(Ok(chunk)) = rx.try_recv() {
            frames.push(String::from_utf8(chunk.to_vec()).unwrap());
        }
        assert_eq!(frames.len(), 4);
        assert!(frames[0].starts_with("event: job\n"));
        assert!(frames[1].starts_with("id: 1\nevent: job_event\n"));
        assert!(frames[2].starts_with("event: job\n"));
        assert!(frames[3].starts_with("id: 2\nevent: job_event\n"));
        assert_eq!(*get_calls.lock().unwrap(), vec![0, 1]);

        // Disconnecting receiver stops polling cleanly without hitting supervisor.sock.
        drop(rx);
        assert!(!super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn jobs_sse_poller_list_mode_honors_initial_cursor() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let seen_since = Arc::new(Mutex::new(Vec::<i64>::new()));
        let seen_since_srv = Arc::clone(&seen_since);

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.list" => serde_json::json!({
                        "ok": true,
                        "result": {
                            "jobs": [{ "id": "j-hist", "kind": "dns.update_cn_ip", "state": "succeeded", "progress": 100, "updated_at": "t1" }]
                        }
                    }),
                    "job.get" => {
                        let since = req["params"]["since_event_id"].as_i64().unwrap();
                        seen_since_srv.lock().unwrap().push(since);
                        serde_json::json!({
                            "ok": true,
                            "result": {
                                "job": { "id": "j-hist", "state": "succeeded", "progress": 100, "updated_at": "t1" },
                                "events": [
                                    { "id": 4, "message": "old-4", "progress": 40 },
                                    { "id": 5, "message": "old-5", "progress": 50 },
                                    { "id": 6, "message": "new-6", "progress": 100 }
                                ]
                            }
                        })
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut cursors = std::collections::HashMap::new();
        let mut last_states = std::collections::HashMap::new();
        assert!(super::poll_jobs_sse_step(&sock, None, 5, 20, &mut cursors, &mut last_states, &tx).await);

        let mut frames = Vec::new();
        while let Ok(Ok(chunk)) = rx.try_recv() {
            frames.push(String::from_utf8(chunk.to_vec()).unwrap());
        }
        assert_eq!(*seen_since.lock().unwrap(), vec![5]);
        assert_eq!(frames.len(), 2);
        assert!(frames[0].starts_with("event: job\n"));
        assert!(frames[1].starts_with("id: 6\nevent: job_event\n"));
        assert_eq!(cursors.get("j-hist").copied(), Some(6));

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn submit_and_wait_job_retries_transient_poll_error_and_succeeds() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            let mut get_n = 0usize;
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.submit" => serde_json::json!({
                        "ok": true,
                        "result": { "id": "j-retry", "kind": "dns.update_cn_ip", "state": "queued", "progress": 0 }
                    }),
                    "job.get" => {
                        get_n += 1;
                        if get_n == 1 {
                            serde_json::json!({ "ok": false, "error": "transient supervisor hiccup" })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-retry", "state": "succeeded", "progress": 100, "result": { "ok": true } },
                                    "events": []
                                }
                            })
                        }
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let ok = super::submit_and_wait_job_at(
            &sock,
            "dns.update_cn_ip",
            serde_json::json!({}),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert_eq!(ok["id"], "j-retry");
        assert_eq!(ok["result"]["ok"], true);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn jobs_sse_poller_does_not_drop_events_when_job_get_fails() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let get_calls = Arc::new(Mutex::new(0usize));
        let get_calls_srv = Arc::clone(&get_calls);

        let srv = tokio::spawn(async move {
            for _ in 0..5 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let resp = match req["method"].as_str().unwrap() {
                    "job.list" => serde_json::json!({
                        "ok": true,
                        "result": {
                            "jobs": [{ "id": "j-term", "kind": "dns.refresh_adblock", "state": "succeeded", "progress": 100, "updated_at": "t9" }]
                        }
                    }),
                    "job.get" => {
                        let mut n = get_calls_srv.lock().unwrap();
                        *n += 1;
                        if *n == 1 {
                            serde_json::json!({ "ok": false, "error": "transient get error" })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "result": {
                                    "job": { "id": "j-term", "state": "succeeded", "progress": 100, "updated_at": "t9" },
                                    "events": [{ "id": 10, "message": "completed", "progress": 100 }]
                                }
                            })
                        }
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unexpected" }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                w.write_all(&out).await.unwrap();
            }
        });

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut cursors = std::collections::HashMap::new();
        let mut last_states = std::collections::HashMap::new();

        // Tick 1: job.get fails -> no frames emitted and state/cursor untouched.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        assert!(rx.try_recv().is_err());
        assert!(!last_states.contains_key("j-term"));
        assert!(!cursors.contains_key("j-term"));

        // Tick 2: retries job.get -> delivers job + terminal event 10.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        let mut frames = Vec::new();
        while let Ok(Ok(chunk)) = rx.try_recv() {
            frames.push(String::from_utf8(chunk.to_vec()).unwrap());
        }
        assert_eq!(frames.len(), 2);
        assert!(frames[0].starts_with("event: job\n"));
        assert!(frames[1].starts_with("id: 10\nevent: job_event\n"));
        assert_eq!(cursors.get("j-term").copied(), Some(10));

        // Tick 3: state unchanged and already delivered -> zero extra job.get.
        assert!(super::poll_jobs_sse_step(&sock, None, 0, 20, &mut cursors, &mut last_states, &tx).await);
        assert_eq!(*get_calls.lock().unwrap(), 2);

        srv.await.unwrap();
    }
}
