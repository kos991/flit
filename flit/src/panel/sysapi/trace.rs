use std::net::IpAddr;
use std::time::{Duration, Instant};

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::process::Command;

use super::{Panel, err_resp, host, iso_now, json_resp, require_auth};

const ROUTE_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const DEFAULT_MAX_HOPS: u8 = 15;
const MAX_HOPS_LIMIT: u8 = 30;
const TRACE_TIMEOUT: Duration = Duration::from_secs(75);

#[derive(Debug, Clone, Serialize)]
pub(super) struct TraceHop {
    pub hop: u32,
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_masked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(rename = "as", skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prov: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct StopInfo {
    pub hop: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct TraceResult {
    pub target: String,
    pub mode: String,
    pub port: Option<u16>,
    pub hops: Vec<TraceHop>,
    pub stop: StopInfo,
    pub map: Option<String>,
}

pub(super) fn valid_trace_target(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t.len() > 253 {
        return false;
    }
    if let Ok(ip) = t.parse::<IpAddr>() {
        return ip.is_ipv4() && !t.contains(':');
    }
    if t.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    t.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

pub(super) fn parse_nexttrace_raw(raw: &str) -> (Vec<TraceHop>, Option<String>) {
    let mut hops = Vec::new();
    let mut map_url = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(url) = trimmed.strip_prefix("MapTrace URL:") {
            let u = url.trim();
            if !u.is_empty() {
                map_url = Some(u.to_string());
            }
            continue;
        }
        if !trimmed.contains('|') {
            continue;
        }
        let mut parts: Vec<&str> = trimmed.split('|').collect();
        while parts.len() < 12 {
            parts.push("");
        }
        let Ok(hop_num) = parts[0].trim().parse::<u32>() else {
            continue;
        };
        let ip_raw = parts[1].trim();
        if ip_raw.is_empty() || ip_raw == "*" {
            hops.push(TraceHop {
                hop: hop_num,
                ip: None,
                ip_masked: None,
                hostname: None,
                rtt_ms: None,
                asn: None,
                country: None,
                prov: None,
                city: None,
                owner: None,
                lat: None,
                lon: None,
            });
            continue;
        }
        let parsed_ip = ip_raw.parse::<IpAddr>().ok();
        let rtt_ms = parts[3]
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| (v * 100.0).round() / 100.0);
        let lat = parts[10].trim().parse::<f64>().ok().filter(|v| v.is_finite() && *v != 0.0);
        let lon = parts[11].trim().parse::<f64>().ok().filter(|v| v.is_finite() && *v != 0.0);
        hops.push(TraceHop {
            hop: hop_num,
            ip: parsed_ip.map(|ip| ip.to_string()),
            ip_masked: Some(parsed_ip.is_none()),
            hostname: non_empty(parts[2]),
            rtt_ms,
            asn: non_empty(parts[4]),
            country: non_empty(parts[5]),
            prov: non_empty(parts[6]),
            city: non_empty(parts[7]),
            owner: non_empty(parts[9]),
            lat,
            lon,
        });
    }
    (hops, map_url)
}

async fn resolve_node_target(panel: &Panel, token: &str, node_id: &str) -> Result<String, StatusCode> {
    let nodes = panel
        .request(Method::GET, "/api/v1/nodes", Some(token), None)
        .await?;
    let host = nodes["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|n| n["id"].as_str() == Some(node_id) || n["name"].as_str() == Some(node_id))
        .and_then(|n| n["host"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    Ok(host)
}

async fn execute_nexttrace(
    panel: &Panel,
    target: &str,
    mode: &str,
    port: Option<u16>,
    max_hops: u8,
) -> Result<TraceResult, (StatusCode, &'static str, String)> {
    let Some(bin) = super::trace_devices::find_nexttrace() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "nexttrace_unavailable",
            "未安装 nexttrace 工具".to_string(),
        ));
    };
    let Ok(_permit) = panel.sys.trace_slots.clone().try_acquire_owned() else {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "trace_busy",
            "诊断服务繁忙，请稍后重试".to_string(),
        ));
    };

    let mut args = vec!["-4".to_string()];
    match mode {
        "tcp" => args.push("-T".to_string()),
        "udp" => args.push("-U".to_string()),
        _ => {}
    }
    if let Some(p) = port {
        args.push("-p".to_string());
        args.push(p.to_string());
    }
    args.extend([
        "-m".to_string(),
        max_hops.to_string(),
        "-q".to_string(),
        "1".to_string(),
        "--raw".to_string(),
        "--show-ips".to_string(),
        target.to_string(),
    ]);

    let mut cmd = Command::new(bin);
    cmd.args(&args).kill_on_drop(true);
    if std::path::Path::new("/var/lib/flit-panel").is_dir() {
        cmd.current_dir("/var/lib/flit-panel")
            .env("HOME", "/var/lib/flit-panel");
    }
    let fut = cmd.output();
    let out = tokio::time::timeout(TRACE_TIMEOUT, fut)
        .await
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "trace_timeout", "路由追踪超过 75 秒".to_string()))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "trace_failed", e.to_string()))?;

    let raw = String::from_utf8_lossy(&out.stdout);
    let (hops, map) = parse_nexttrace_raw(&raw);
    if hops.is_empty() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "trace_failed",
            if stderr.is_empty() { "nexttrace 未返回跳数".to_string() } else { stderr },
        ));
    }
    let last_hop = hops.last().map(|h| h.hop).unwrap_or(0);
    let reached = hops.iter().any(|h| h.ip.as_deref() == Some(target));
    let reason = if reached {
        "destination_reached"
    } else if !out.status.success() {
        "process_failed"
    } else if last_hop >= u32::from(max_hops) {
        "max_hops"
    } else {
        "unknown"
    }
    .to_string();

    Ok(TraceResult {
        target: target.to_string(),
        mode: mode.to_string(),
        port,
        hops,
        stop: StopInfo { hop: last_hop, reason },
        map,
    })
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct TargetQuery {
    node_id: String,
}

pub(in crate::panel) async fn get_target(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(q): Query<TargetQuery>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let node_id = q.node_id.trim();
    if node_id.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "node_id_required", "missing node_id");
    }
    match resolve_node_target(&panel, &token, node_id).await {
        Ok(target) => json_resp(
            StatusCode::OK,
            json!({ "target": (!target.is_empty()).then_some(target) }),
        ),
        Err(st) => err_resp(st, "target_lookup_failed", "查询节点地址失败"),
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct RunQuery {
    target: String,
    mode: String,
    port: Option<u16>,
    hops: Option<u8>,
}

pub(in crate::panel) async fn get_run(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(q): Query<RunQuery>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let target = q.target.trim();
    if !valid_trace_target(target) {
        return err_resp(StatusCode::BAD_REQUEST, "invalid_target", "请输入合法的 IPv4 地址或主机名");
    }
    let mode = match q.mode.trim().to_ascii_lowercase().as_str() {
        "" | "icmp" => "icmp",
        "tcp" => "tcp",
        "udp" => "udp",
        _ => return err_resp(StatusCode::BAD_REQUEST, "invalid_mode", "不支持的追踪协议模式"),
    };
    let port = if matches!(mode, "tcp" | "udp") {
        let Some(p) = q.port else {
            return err_resp(StatusCode::BAD_REQUEST, "port_required", "TCP/UDP 模式需要端口号");
        };
        if !matches!(p, 53 | 80 | 443 | 8080 | 8443 | 20086) && p < 1024 {
            return err_resp(StatusCode::BAD_REQUEST, "invalid_trace_options", "端口不在允许范围内");
        }
        Some(p)
    } else {
        None
    };
    let max_hops = q.hops.unwrap_or(DEFAULT_MAX_HOPS).clamp(1, MAX_HOPS_LIMIT);
    match execute_nexttrace(&panel, target, mode, port, max_hops).await {
        Ok(res) => json_resp(StatusCode::OK, serde_json::to_value(res).unwrap_or_default()),
        Err((st, code, msg)) => err_resp(st, code, &msg),
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct RouteQuery {
    node_id: String,
    refresh: String,
}

pub(in crate::panel) async fn get_route(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Query(q): Query<RouteQuery>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let node_id = q.node_id.trim();
    if node_id.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "node_id_required", "missing node_id");
    }
    let force = matches!(q.refresh.as_str(), "1" | "true" | "yes");
    if !force {
        let guard = panel.sys.route_cache.lock().unwrap();
        if let Some((ts, cached_val)) = guard.get(node_id)
            && ts.elapsed() < ROUTE_CACHE_TTL
        {
            let mut body = cached_val.clone();
            body["cached"] = json!(true);
            return json_resp(StatusCode::OK, body);
        }
    }

    let target = match resolve_node_target(&panel, &token, node_id).await {
        Ok(t) if valid_trace_target(&t) => t,
        Ok(_) => return err_resp(StatusCode::NOT_FOUND, "target_not_found", "节点缺少可追踪的目标地址"),
        Err(st) => return err_resp(st, "target_lookup_failed", "查询节点地址失败"),
    };

    if host::dns_json(&panel.client, Method::GET, "/api/readyz", None)
        .await
        .is_err()
    {
        // Non-blocking: route trace still works directly against host IP/domain.
    }

    match execute_nexttrace(&panel, &target, "icmp", None, DEFAULT_MAX_HOPS).await {
        Ok(tr) => {
            let payload = json!({
                "node_id": node_id,
                "target": target,
                "mode": "icmp",
                "probed_at": iso_now(),
                "cached": false,
                "trace": tr,
            });
            panel
                .sys
                .route_cache
                .lock()
                .unwrap()
                .insert(node_id.to_string(), (Instant::now(), payload.clone()));
            json_resp(StatusCode::OK, payload)
        }
        Err((StatusCode::SERVICE_UNAVAILABLE, "nexttrace_unavailable", _)) => json_resp(
            StatusCode::OK,
            json!({
                "node_id": node_id,
                "target": target,
                "mode": "icmp",
                "probed_at": iso_now(),
                "cached": false,
                "trace": {
                    "target": target,
                    "mode": "icmp",
                    "port": null,
                    "hops": [],
                    "stop": { "hop": 0, "reason": "nexttrace_unavailable" },
                    "map": null,
                }
            }),
        ),
        Err((st, code, msg)) => err_resp(st, code, &msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nexttrace_raw_output_with_timeout_hops() {
        let raw = "\
1|192.0.2.254|gw.example|0.82|||||||0|0
2|*|||||||||0|0
3|1.1.1.1|one.one.one.one|14.52|AS13335|美国|加利福尼亚|洛杉矶||Cloudflare|34.0522|-118.2437
MapTrace URL: https://api.nxtrace.org/trace/123
";
        let (hops, map) = parse_nexttrace_raw(raw);
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].ip.as_deref(), Some("192.0.2.254"));
        assert!(hops[1].ip.is_none());
        assert_eq!(hops[2].asn.as_deref(), Some("AS13335"));
        assert_eq!(map.as_deref(), Some("https://api.nxtrace.org/trace/123"));
        assert!(valid_trace_target("1.1.1.1"));
        assert!(valid_trace_target("bwg.example.com"));
        assert!(!valid_trace_target("2001:db8::1"));
    }
}
