use std::path::Path;
use std::process::Command;
use std::time::Duration;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Panel, err_resp, json_resp, require_auth};

const NETBIRD_CFG_PATH: &str = "/var/lib/flit-panel/netbird.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct NetbirdConfig {
    pub management_url: String,
    pub admin_url: String,
    pub hostname: String,
    pub disable_dns: bool,
    #[serde(alias = "auto_routing_bypass")]
    pub routing_bypass: bool,
    pub setup_key_configured: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(super) struct NetbirdPeer {
    pub name: String,
    pub fqdn: String,
    pub ip: String,
    pub connected: bool,
    pub connection_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct NetbirdStatus {
    pub installed: bool,
    pub connected: bool,
    pub service_active: bool,
    pub bundle_has_netbird: bool,
    pub version: String,
    pub wt0_ip: String,
    pub management_url: String,
    pub peers_connected: usize,
    pub peers_total: usize,
    pub peers: Vec<NetbirdPeer>,
    pub config: NetbirdConfig,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
}

fn find_netbird() -> Option<String> {
    for candidate in ["/usr/bin/netbird", "/usr/local/bin/netbird"] {
        if Path::new(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    None
}

fn load_saved_config() -> NetbirdConfig {
    std::fs::read_to_string(NETBIRD_CFG_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(NetbirdConfig {
            disable_dns: true,
            routing_bypass: true,
            ..Default::default()
        })
}

fn save_config(cfg: &NetbirdConfig) -> std::io::Result<()> {
    if let Some(parent) = Path::new(NETBIRD_CFG_PATH).parent() {
        std::fs::create_dir_all(parent)?;
    }
    let raw = serde_json::to_string_pretty(cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    super::stage_dns_rule(Path::new(NETBIRD_CFG_PATH), raw.as_bytes()).map(|_| ())
}

fn parse_latency_ms(val: &Value) -> Option<u64> {
    if let Some(ns) = val.as_u64() {
        return (ns > 0).then(|| (ns / 1_000_000).max(1));
    }
    let s = val.as_str()?.trim();
    if s.is_empty() || s == "-" || s == "0s" || s == "0ms" {
        return None;
    }
    if let Some(num) = s.strip_suffix("ms") {
        let f: f64 = num.trim().parse().ok()?;
        return (f > 0.0).then(|| f.round().max(1.0) as u64);
    }
    if let Some(num) = s.strip_suffix("µs").or_else(|| s.strip_suffix("us")) {
        let f: f64 = num.trim().parse().ok()?;
        return (f > 0.0).then_some(1);
    }
    if let Some(num) = s.strip_suffix("ns") {
        let f: f64 = num.trim().parse().ok()?;
        return (f > 0.0).then_some(1);
    }
    if let Some(num) = s.strip_suffix('s') {
        let f: f64 = num.trim().parse().ok()?;
        return (f > 0.0).then(|| (f * 1000.0).round().max(1.0) as u64);
    }
    None
}

pub(super) fn parse_status_json(
    raw: &[u8],
) -> (bool, String, usize, usize, String, Vec<NetbirdPeer>) {
    let Ok(val) = serde_json::from_slice::<Value>(raw) else {
        return (false, String::new(), 0, 0, String::new(), Vec::new());
    };
    let wt0_ip = val["netbirdIp"]
        .as_str()
        .or_else(|| val["fqdn"].as_str())
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    let mgmt_state = val["management"]["connected"].as_bool().unwrap_or(false);
    let signal_state = val["signal"]["connected"].as_bool().unwrap_or(false);
    let connected = mgmt_state || signal_state || !wt0_ip.is_empty();
    let mgmt_url = val["management"]["url"].as_str().unwrap_or("").to_string();
    let raw_peers = val["peers"]["details"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut parsed_peers: Vec<NetbirdPeer> = raw_peers
        .iter()
        .map(|p| {
            let fqdn = p["fqdn"].as_str().unwrap_or("").trim().to_string();
            let ip = p["netbirdIp"]
                .as_str()
                .unwrap_or("")
                .split('/')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let name = fqdn
                .split('.')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(&ip)
                .to_string();
            let peer_conn = p["status"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("connected"));
            let conn_type = p["connectionType"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    if !peer_conn {
                        "离线".to_string()
                    } else if p["direct"].as_bool() == Some(true) {
                        "P2P".to_string()
                    } else if p["direct"].as_bool() == Some(false) {
                        "Relayed".to_string()
                    } else {
                        "P2P".to_string()
                    }
                });
            let latency_ms = if peer_conn {
                parse_latency_ms(&p["latency"])
            } else {
                None
            };
            NetbirdPeer {
                name,
                fqdn,
                ip,
                connected: peer_conn,
                connection_type: conn_type,
                latency_ms,
            }
        })
        .collect();
    parsed_peers.sort_by(|a, b| b.connected.cmp(&a.connected).then_with(|| a.name.cmp(&b.name)));
    let total = val["peers"]["total"]
        .as_u64()
        .unwrap_or(raw_peers.len() as u64) as usize;
    let online = val["peers"]["connected"]
        .as_u64()
        .unwrap_or_else(|| parsed_peers.iter().filter(|p| p.connected).count() as u64)
        as usize;
    (connected, wt0_ip, online, total, mgmt_url, parsed_peers)
}

pub(super) fn collect_status() -> NetbirdStatus {
    let saved = load_saved_config();
    let bin = find_netbird();
    let installed = bin.is_some();
    let service_active = Command::new("systemctl")
        .args(["is-active", "netbird.service"])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "active");

    let mut version = String::new();
    let mut connected = false;
    let mut wt0_ip = String::new();
    let mut peers_connected = 0;
    let mut peers_total = 0;
    let mut peers = Vec::new();
    let mut mgmt_url = saved.management_url.clone();

    if let Some(ref exe) = bin {
        if let Ok(ver) = Command::new(exe).arg("version").output()
            && ver.status.success()
        {
            version = String::from_utf8_lossy(&ver.stdout).trim().to_string();
        }
        if let Ok(st) = Command::new(exe).args(["status", "--json"]).output()
            && st.status.success()
        {
            let parsed = parse_status_json(&st.stdout);
            connected = parsed.0;
            wt0_ip = parsed.1;
            peers_connected = parsed.2;
            peers_total = parsed.3;
            if !parsed.4.is_empty() {
                mgmt_url = parsed.4;
            }
            peers = parsed.5;
        }
    }

    NetbirdStatus {
        installed,
        connected,
        service_active,
        bundle_has_netbird: false,
        version,
        wt0_ip,
        management_url: mgmt_url,
        peers_connected,
        peers_total,
        peers,
        config: saved,
        message: String::new(),
    }
}

pub(in crate::panel) async fn get_status(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let st = tokio::task::spawn_blocking(collect_status)
        .await
        .unwrap_or_else(|_| collect_status());
    json_resp(
        StatusCode::OK,
        serde_json::to_value(st).unwrap_or_default(),
    )
}

pub(in crate::panel) async fn post_install(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    match super::submit_and_wait_job("netbird.install", json!({}), Duration::from_secs(110)).await {
        Ok(job) => {
            let mut st = tokio::task::spawn_blocking(collect_status)
                .await
                .unwrap_or_else(|_| collect_status());
            if job["result"]["already_installed"] == true {
                st.message = "NetBird 客户端已安装".to_string();
            }
            json_resp(StatusCode::OK, json!(st))
        }
        Err((st, _, msg)) => {
            let status = if matches!(
                st,
                StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
            ) {
                st
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            err_resp(status, "netbird_install_failed", &msg)
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct NetbirdUpReq {
    management_url: String,
    admin_url: String,
    setup_key: String,
    hostname: String,
    disable_dns: Option<bool>,
    #[serde(alias = "auto_routing_bypass")]
    routing_bypass: Option<bool>,
}

fn validate_hostname_opt(raw: &str) -> Result<String, String> {
    let h = raw.trim();
    if h.is_empty() {
        return Ok(String::new());
    }
    if h.len() > 63
        || h.starts_with('-')
        || h.ends_with('-')
        || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("节点名称仅支持字母、数字与连字符（1–63 位，不能以连字符开头或结尾）".to_string());
    }
    Ok(h.to_string())
}

fn validate_url_opt(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(String::new());
    }
    let parsed = reqwest::Url::parse(t).map_err(|e| format!("管理端地址格式错误: {e}"))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str().is_none()
    {
        return Err("管理端地址仅支持 https://".to_string());
    }
    Ok(parsed.to_string().trim_end_matches('/').to_string())
}

pub(in crate::panel) async fn post_up(
    State(panel): State<Panel>,
    headers: HeaderMap,
    req: Option<Json<NetbirdUpReq>>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let Some(_) = find_netbird() else {
        return err_resp(
            StatusCode::PRECONDITION_FAILED,
            "netbird_not_installed",
            "未检测到 netbird 客户端",
        );
    };
    let body = req.map(|j| j.0).unwrap_or_default();
    let mut cfg = load_saved_config();
    if !body.management_url.trim().is_empty() {
        match validate_url_opt(&body.management_url) {
            Ok(u) => cfg.management_url = u,
            Err(m) => return err_resp(StatusCode::BAD_REQUEST, "invalid_netbird_config", &m),
        }
    }
    if !body.admin_url.trim().is_empty() {
        match validate_url_opt(&body.admin_url) {
            Ok(u) => cfg.admin_url = u,
            Err(m) => return err_resp(StatusCode::BAD_REQUEST, "invalid_netbird_config", &m),
        }
    }
    if let Some(d) = body.disable_dns {
        cfg.disable_dns = d;
    }
    if let Some(rb) = body.routing_bypass {
        cfg.routing_bypass = rb;
    }
    match validate_hostname_opt(&body.hostname) {
        Ok(h) => cfg.hostname = h,
        Err(m) => return err_resp(StatusCode::BAD_REQUEST, "invalid_netbird_config", &m),
    }
    if !body.setup_key.trim().is_empty() {
        cfg.setup_key_configured = true;
    }
    let op = json!({
        "action": "up",
        "management_url": cfg.management_url,
        "admin_url": cfg.admin_url,
        "setup_key": body.setup_key.trim(),
        "hostname": cfg.hostname,
        "disable_dns": cfg.disable_dns,
    });
    if let Err((st, _, msg)) =
        super::submit_and_wait_job("netbird.connect", op, Duration::from_secs(25)).await
    {
        let status = if matches!(
            st,
            StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
        ) {
            st
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        return err_resp(status, "netbird_up_failed", &msg);
    }
    if let Err(e) = save_config(&cfg) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "netbird_save_failed",
            &e.to_string(),
        );
    }
    let st = tokio::task::spawn_blocking(collect_status)
        .await
        .unwrap_or_else(|_| collect_status());
    json_resp(StatusCode::OK, json!(st))
}
pub(in crate::panel) async fn post_down(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_auth(&panel, &headers).await {
        return r;
    }
    match super::submit_and_wait_job(
        "netbird.connect",
        json!({ "action": "down" }),
        Duration::from_secs(15),
    )
    .await
    {
        Ok(_) => {
            let st = tokio::task::spawn_blocking(collect_status)
                .await
                .unwrap_or_else(|_| collect_status());
            json_resp(StatusCode::OK, json!(st))
        }
        Err((st, _, msg)) => {
            let status = if matches!(
                st,
                StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
            ) {
                st
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            err_resp(status, "netbird_down_failed", &msg)
        }
    }
}

pub(in crate::panel) async fn post_config(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<NetbirdConfig>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let mut cfg = req;
    match validate_url_opt(&cfg.management_url) {
        Ok(u) => cfg.management_url = u,
        Err(m) => return err_resp(StatusCode::BAD_REQUEST, "invalid_netbird_config", &m),
    }
    match validate_url_opt(&cfg.admin_url) {
        Ok(u) => cfg.admin_url = u,
        Err(m) => return err_resp(StatusCode::BAD_REQUEST, "invalid_netbird_config", &m),
    }
    match validate_hostname_opt(&cfg.hostname) {
        Ok(h) => cfg.hostname = h,
        Err(m) => return err_resp(StatusCode::BAD_REQUEST, "invalid_netbird_config", &m),
    }
    if let Err(err) = save_config(&cfg) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "netbird_config_failed",
            &err.to_string(),
        );
    }
    json_resp(
        StatusCode::OK,
        serde_json::to_value(collect_status()).unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_netbird_status_json_payload() {
        let sample = br#"{
          "netbirdIp": "100.64.0.12/16",
          "management": {"connected": true, "url": "https://nb.example.com"},
          "signal": {"connected": true},
          "peers": {
            "total": 3,
            "connected": 2,
            "details": [
              {"fqdn": "macbook.netbird.selfhosted", "netbirdIp": "100.64.0.15/16", "status": "Connected", "connectionType": "P2P", "latency": "16.4ms"},
              {"fqdn": "vps.netbird.selfhosted", "netbirdIp": "100.64.0.20", "status": "Connected", "direct": false, "latency": 42000000},
              {"fqdn": "nas.netbird.selfhosted", "netbirdIp": "100.64.0.30", "status": "Disconnected", "latency": "0s"}
            ]
          }
        }"#;
        let (conn, ip, online, total, url, peers) = parse_status_json(sample);
        assert!(conn);
        assert_eq!(ip, "100.64.0.12");
        assert_eq!(online, 2);
        assert_eq!(total, 3);
        assert_eq!(url, "https://nb.example.com");
        assert_eq!(peers.len(), 3);
        assert_eq!(peers[0].name, "macbook");
        assert_eq!(peers[0].ip, "100.64.0.15");
        assert!(peers[0].connected);
        assert_eq!(peers[0].connection_type, "P2P");
        assert_eq!(peers[0].latency_ms, Some(16));
        assert_eq!(peers[1].name, "vps");
        assert_eq!(peers[1].connection_type, "Relayed");
        assert_eq!(peers[1].latency_ms, Some(42));
        assert_eq!(peers[2].name, "nas");
        assert!(!peers[2].connected);
        assert_eq!(peers[2].latency_ms, None);
    }

    #[test]
    fn validates_netbird_hostname_opt() {
        assert_eq!(validate_hostname_opt("").unwrap(), "");
        assert_eq!(validate_hostname_opt("flit-gw-01").unwrap(), "flit-gw-01");
        assert!(validate_hostname_opt("-bad").is_err());
        assert!(validate_hostname_opt("bad-").is_err());
        assert!(validate_hostname_opt("bad_name").is_err());
        assert!(validate_hostname_opt("a".repeat(64).as_str()).is_err());
    }
}
