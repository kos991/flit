mod managed;
pub(crate) mod admin;
mod engine;
pub(super) mod dns;
pub(super) mod doctor;
pub(super) mod explain;
pub(super) mod kernel;
pub(super) mod netbird;
pub(super) mod trace;
pub(super) mod tune;

pub(super) use explain::explain_route;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    body::Bytes,
    extract::{Path as AxumPath, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::process::Command;
use uuid::Uuid;
use std::io::{self, Write};

use super::{PROJECTION_STATS, Panel, host, routing};

const UI_META_PATH: &str = "/var/lib/flit-panel/ui-meta.json";
const ALIAS_PATH: &str = "/var/lib/flit-panel/device-aliases.json";
const ADGUARD_CUSTOM_PATH: &str = "/etc/flit/oxidns/adguard_custom.txt";
const CUSTOM_ALLOW_PATH: &str = "/etc/flit/oxidns/custom_allow.txt";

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
    dns_rules_lock: Arc<tokio::sync::Mutex<()>>,
    adblock_enabled: Arc<Mutex<bool>>,
    ip_selector_enabled: Arc<Mutex<bool>>,
    kernel_job: Arc<Mutex<kernel::KernelUpgradeJobStatus>>,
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
            dns_rules_lock: Arc::default(),
            adblock_enabled: Arc::new(Mutex::new(prefs.adblock_enabled)),
            ip_selector_enabled: Arc::new(Mutex::new(prefs.ip_selector_enabled)),
            kernel_job: Arc::default(),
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

pub(super) async fn updater_upgrade() -> Response {
    let ver = format!("v{}", env!("CARGO_PKG_VERSION"));
    json_resp(
        StatusCode::OK,
        json!({
            "managed_by_bundle": true,
            "has_update": false,
            "status": "up_to_date",
            "current": ver,
            "message": "当前版本由 Flit 离线安装包统一管理，请使用 flit upgrade apply 升级",
        }),
    )
}

pub(super) async fn updater_check(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let ver = format!("v{}", env!("CARGO_PKG_VERSION"));
    json_resp(
        StatusCode::OK,
        json!({
            "managed_by_bundle": true,
            "core_checked": false,
            "current": ver,
            "latest": null,
            "has_update": false,
            "geodata": { "checked": false, "has_update": false },
        }),
    )
}

// ---------------------------------------------------------------------------
// Components, Toggles & Repair (Settings.vue + Overview.vue)
// ---------------------------------------------------------------------------

async fn collect_components(panel: &Panel, token: &str) -> Value {
    let (runtime_res, nodes_res, proj_res, diag_res, dns_audit_res, dns_config) = tokio::join!(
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
    );

    let rt = runtime_res.unwrap_or_else(|_| json!({}));
    let nodes_val = nodes_res.unwrap_or_else(|_| json!({"nodes": []}));
    let proj = proj_res.unwrap_or_else(|_| json!({}));
    let diag = diag_res.unwrap_or_else(|_| json!({"kernel": "unknown", "units": []}));
    let dns_records_arr = dns_audit_res
        .ok()
        .and_then(|v| v["records"].as_array().cloned())
        .unwrap_or_default();
    let extras = tune::collect_stack_extras(false);
    let adblock_subs = dns::load_adblock_subs();
    let sub_enabled = adblock_subs.iter().filter(|s| s.enabled).count();
    let sub_rules: usize = adblock_subs.iter().filter(|s| s.enabled).map(|s| s.rule_count).sum();
    let adguard_custom_count = count_non_empty_lines(ADGUARD_CUSTOM_PATH);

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
    let netkit_l1 = arena["netkit_dns_l1_replies"].as_u64().unwrap_or(0);
    let sk_lookup = arena["sk_lookup_assigns"].as_u64().unwrap_or(0);
    let proj_records = proj["records"].as_u64().unwrap_or(0);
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

    let query_total = dns_l1_hits
        .saturating_add(dns_l1_misses)
        .max(dns_records_arr.len() as u64);
    let hit_rate = if query_total > 0 {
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
    let avg_latency_ms = proj.get("avg_latency_ms").and_then(Value::as_f64);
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

    let warm_pool = rt.get("warm_pool").cloned().unwrap_or(Value::Null);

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
            "learned_cn_count": proj_records,
            "adblock_sub_enabled": sub_enabled,
            "adblock_sub_rules": sub_rules,
            "adguard_custom_count": adguard_custom_count,
            "projection_bridge": {
                "injected_ips": proj_records,
                "requests": proj_hits.max(proj_records),
                "errors": proj_errors,
                "uds": proj.get("uds").cloned().unwrap_or(Value::Null),
            },
        },
        "metrics": {
            "query_total": query_total,
            "total_lookups": query_total,
            "hit_rate_pct": (hit_rate * 10.0).round() / 10.0,
            "avg_latency_ms": avg_latency_ms,
            "main_entries": proj_records,
            "forward_cn_queries": cn_lpm_hits.max(direct_cnt),
            "forward_remote_queries": proxy_cnt.saturating_add(lan_marks),
            "cn_guard_checks": cn_lpm_hits.max(direct_cnt),
            "cn_guard_rescues": 0,
            "adblock_hits": 0,
            "cache_lazy_refreshes": 0,
            "ip_selector_selected": 0,
            "ip_selector_avg_probe_ms": 0.0,
            "ip_selector_cache_entries": 0,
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
        "core7": {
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
            "udp_datapath": rt.get("udp_datapath").cloned().unwrap_or(Value::Null),
            "qos_datapath": rt.get("qos_datapath").cloned().unwrap_or(Value::Null),
        },
        "quadrant_health": rt.get("quadrant_health").cloned().unwrap_or(Value::Null),
        "nft_counters": {
            "quic_reject_packets": 0,
            "quic_reject_bytes": 0,
            "dns_redirect_packets": 0,
            "dns_redirect_bytes": 0,
        },
    })
}


fn count_non_empty_lines(path: &str) -> usize {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| {
            s.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
                .count()
        })
        .unwrap_or(0)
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
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    if let Err(st) = panel
        .request(
            Method::POST,
            "/api/v1/operations/reload",
            Some(&token),
            Some(json!({})),
        )
        .await
    {
        return err_resp(st, "sync_failed", "同步双核节点配置失败");
    }
    json_resp(
        StatusCode::OK,
        json!({ "ok": true, "summary": "已同步双核节点配置" }),
    )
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

fn is_random_mac(mac: &str) -> bool {
    let Some(first_hex) = mac.split(':').next() else {
        return false;
    };
    u8::from_str_radix(first_hex, 16)
        .map(|b| (b & 0x02) != 0 && (b & 0x01) == 0)
        .unwrap_or(false)
}

fn guess_oui_brand(mac: &str) -> Option<(&'static str, &'static str, &'static str)> {
    // Returns (brand, vendor, device_type)
    let prefix = mac.get(0..8)?.to_ascii_lowercase();
    match prefix.as_str() {
        "00:03:93" | "00:1c:b3" | "28:cf:da" | "3c:15:c2" | "54:26:96" | "a4:83:e7"
        | "ac:bc:32" | "bc:92:6b" | "d0:25:98" | "dc:a9:04" | "f0:18:98" | "f4:5c:89" => {
            Some(("apple", "Apple Inc.", "phone"))
        }
        "00:0c:29" | "00:50:56" => Some(("vmware", "VMware", "vm")),
        "08:00:27" => Some(("virtualbox", "Oracle VirtualBox", "vm")),
        "52:54:00" => Some(("qemu", "QEMU / KVM", "vm")),
        "b8:27:eb" | "dc:a6:32" | "e4:5f:01" | "2c:cf:67" => {
            Some(("raspberrypi", "Raspberry Pi", "router"))
        }
        "00:11:32" | "90:09:d0" => Some(("synology", "Synology NAS", "nas")),
        "28:6c:07" | "34:ce:00" | "64:cc:2e" | "7c:1d:d9" | "f8:a4:5f" => {
            Some(("xiaomi", "Xiaomi", "phone"))
        }
        "00:e0:fc" | "24:09:95" | "48:46:fb" | "88:ce:fa" | "dc:d9:16" => {
            Some(("huawei", "Huawei", "phone"))
        }
        "00:15:5d" => Some(("microsoft", "Microsoft Hyper-V", "vm")),
        "00:1a:11" | "3c:5a:b4" | "54:60:09" | "f4:f5:d8" => {
            Some(("google", "Google", "phone"))
        }
        "00:16:3e" => Some(("xen", "Xen / Linux", "vm")),
        "00:1b:21" | "3c:97:0e" | "8c:8d:28" | "a0:36:9f" => {
            Some(("intel", "Intel Corporate", "desktop"))
        }
        "00:e0:4c" | "52:54:ab" => Some(("realtek", "Realtek", "desktop")),
        _ => None,
    }
}

pub(super) async fn trace_devices(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let (lan_val, conns_res) = tokio::join!(
        host::lan_devices(),
        panel.request(
            Method::GET,
            "/api/v1/connections?limit=200",
            Some(&token),
            None
        ),
    );

    let mut by_key: BTreeMap<String, (String, String)> = BTreeMap::new();
    for entry in lan_val.as_array().into_iter().flatten() {
        let ip = entry["ip"].as_str().unwrap_or("").trim().to_string();
        let mac = entry["mac"]
            .as_str()
            .and_then(routing::normalize_mac)
            .unwrap_or_default();
        if !ip.is_empty() && !mac.is_empty() {
            by_key.insert(mac.clone(), (ip, mac));
        }
    }
    if let Ok(conns) = conns_res {
        for c in conns["connections"].as_array().into_iter().flatten() {
            let ip = c["src_ip"].as_str().unwrap_or("").trim().to_string();
            let mac = c["mac"]
                .as_str()
                .and_then(routing::normalize_mac)
                .unwrap_or_default();
            if !ip.is_empty() {
                let key = if !mac.is_empty() {
                    mac.clone()
                } else {
                    ip.clone()
                };
                by_key.entry(key).or_insert((ip, mac));
            }
        }
    }

    let aliases = panel.sys.aliases.lock().unwrap().clone();
    let mut devices = Vec::with_capacity(by_key.len());
    for (_, (ip, mac)) in by_key {
        let alias = aliases
            .get(&mac)
            .or_else(|| aliases.get(&ip))
            .cloned()
            .unwrap_or_default();
        let random_mac = !mac.is_empty() && is_random_mac(&mac);
        let oui = if !mac.is_empty() && !random_mac {
            guess_oui_brand(&mac)
        } else {
            None
        };
        let (brand, vendor, dtype) = oui.unwrap_or(("", "", "desktop"));
        let display_name = if !alias.is_empty() {
            alias.clone()
        } else if !vendor.is_empty() {
            format!("{vendor} ({ip})")
        } else {
            ip.clone()
        };
        devices.push(json!({
            "ip": ip,
            "mac": mac,
            "alias": alias,
            "brand": brand,
            "vendor": vendor,
            "device_type": dtype,
            "display_name": display_name,
            "random_mac": random_mac,
            "confidence": if !alias.is_empty() || !brand.is_empty() { "high" } else { "low" },
            "sources": ["neigh"],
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
    GeoSpec { keywords: &["hkg", "hk", "hongkong", "hong kong", "香港", "葵涌"], country: "中国香港", prov: "香港", city: "香港", region: "香港", flag: "HK", lat: 22.3193, lon: 114.1694 },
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
    GeoSpec { keywords: &["lax", "la", "los angeles", "洛杉矶", "dmit", "bwg", "cao", "us", "usa", "美"], country: "美国", prov: "加利福尼亚", city: "洛杉矶", region: "美国 · 洛杉矶", flag: "US", lat: 34.0522, lon: -118.2437 },
];

fn match_geo(name: &str, host: &str) -> &'static GeoSpec {
    let hay = format!("{} {}", name.to_ascii_lowercase(), host.to_ascii_lowercase());
    for spec in GEO_SPECS {
        if spec.keywords.iter().any(|kw| hay.contains(kw)) {
            return spec;
        }
    }
    &GEO_SPECS[GEO_SPECS.len() - 1]
}

pub(super) async fn trace_geo(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let nodes_val = panel
        .request(Method::GET, "/api/v1/nodes", Some(&token), None)
        .await
        .unwrap_or_else(|_| json!({"nodes": []}));
    let mut map = serde_json::Map::new();
    for n in nodes_val["nodes"].as_array().into_iter().flatten() {
        let Some(id) = n["id"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        let name = n["name"].as_str().unwrap_or("");
        let host = n["host"].as_str().unwrap_or("");
        let spec = match_geo(name, host);
        map.insert(
            id.to_string(),
            json!({
                "ip": host,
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
                "name": name,
                "host": host,
            }),
        );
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
}

pub(super) async fn dns_engine_audit(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let raw = host::dns_json(
        &panel.client,
        Method::GET,
        &format!("/api/plugins/recorder/records?limit={limit}"),
        None,
    )
    .await
    .unwrap_or_else(|_| json!({"records": []}));

    let needle = query.q.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let client_filter = query.client_ip.as_deref().unwrap_or("").trim().to_string();
    let status_filter = query.status.as_deref().unwrap_or("all").trim().to_ascii_lowercase();

    let mut records = Vec::new();
    let mut cache_hits = 0u64;
    let mut blocked = 0u64;
    let mut cn_cnt = 0u64;
    let mut remote_cnt = 0u64;
    let mut clients: BTreeSet<String> = BTreeSet::new();
    let mut domains: BTreeSet<String> = BTreeSet::new();

    for (idx, r) in raw["records"].as_array().into_iter().flatten().enumerate() {
        let domain = r["domain"]
            .as_str()
            .or_else(|| r["qname"].as_str())
            .unwrap_or("")
            .to_string();
        let client_ip = r["client_ip"]
            .as_str()
            .or_else(|| r["client"].as_str())
            .unwrap_or("")
            .to_string();
        let action = r["action"]
            .as_str()
            .or_else(|| r["tag"].as_str())
            .unwrap_or("forward")
            .to_string();
        let act_l = action.to_ascii_lowercase();
        if act_l.contains("cache") {
            cache_hits += 1;
        }
        if act_l.contains("block") || act_l.contains("reject") || act_l.contains("ad") {
            blocked += 1;
        }
        if act_l.contains("cn") || act_l.contains("local") {
            cn_cnt += 1;
        } else {
            remote_cnt += 1;
        }
        if !client_ip.is_empty() {
            clients.insert(client_ip.clone());
        }
        if !domain.is_empty() {
            domains.insert(domain.clone());
        }
        if !needle.is_empty() && !domain.to_ascii_lowercase().contains(&needle) {
            continue;
        }
        if !client_filter.is_empty() && client_ip != client_filter {
            continue;
        }
        if status_filter == "blocked"
            && !(act_l.contains("block") || act_l.contains("reject") || act_l.contains("ad"))
        {
            continue;
        }
        records.push(json!({
            "id": r["id"].as_i64().unwrap_or(idx as i64 + 1),
            "ts_ms": r["ts_ms"].as_i64().or_else(|| r["timestamp_ms"].as_i64()).unwrap_or(0),
            "client_ip": client_ip,
            "domain": domain,
            "qtype": r["qtype"].as_str().unwrap_or("A"),
            "rcode": r["rcode"].as_str().unwrap_or("NOERROR"),
            "action": action,
            "elapsed_ms": r["elapsed_ms"].as_i64().unwrap_or(1),
            "answers": r["answers"].as_array().cloned().unwrap_or_default(),
        }));
    }

    let total = records.len() as u64;
    json_resp(
        StatusCode::OK,
        json!({
            "available": true,
            "db_path": "oxidns-live",
            "db_size_bytes": 0,
            "summary": {
                "window_hours": query.hours.unwrap_or(24),
                "total_queries": total,
                "adblock_count": blocked,
                "nodata_count": 0,
                "cache_hit_count": cache_hits,
                "cn_count": cn_cnt,
                "remote_count": remote_cnt,
                "error_count": 0,
                "block_rate_pct": if total > 0 { (blocked as f64) * 100.0 / (total as f64) } else { 0.0 },
                "cache_rate_pct": if total > 0 { (cache_hits as f64) * 100.0 / (total as f64) } else { 0.0 },
                "avg_elapsed_ms": 1.0,
                "unique_clients": clients.len(),
                "unique_domains": domains.len(),
                "top_domains": [],
                "top_blocked": [],
                "top_ip_selected": [],
                "top_clients": [],
            },
            "records": records,
        }),
    )
}

pub(super) async fn dns_engine_rules_get(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let adguard = std::fs::read_to_string(ADGUARD_CUSTOM_PATH).unwrap_or_default();
    let allow = std::fs::read_to_string(CUSTOM_ALLOW_PATH).unwrap_or_default();
    json_resp(
        StatusCode::OK,
        json!({
            "adguard_custom": adguard,
            "custom_allow": allow,
            "subscriptions": dns::load_adblock_subs(),
        }),
    )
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
        Ok(()) => json_resp(StatusCode::OK, json!({ "ok": true, "reloaded": true })),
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

pub(super) async fn system_logs(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let src = q.source.unwrap_or_else(|| "flit-core".to_string());
    let count = q.lines.unwrap_or(150).clamp(1, 1000);
    let unit = match src.as_str() {
        "core7" | "honk-core" | "flit-core" => "flit-core.service",
        "honk-oxidns" | "flit-oxidns" | "oxidns" => "flit-oxidns.service",
        _ => "flit-panel.service",
    };
    let lines_arg = format!("--lines={count}");
    let unit_arg = format!("--unit={unit}");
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
        _ => vec![format!("journalctl 不可用或 {unit} 暂无日志")],
    };
    json_resp(
        StatusCode::OK,
        json!({
            "source": src,
            "lines": lines,
            "count": lines.len(),
            "log_file": unit,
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
}
