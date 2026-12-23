use std::net::IpAddr;
use std::time::Duration;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use reqwest::{Method, Url};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Panel, err_resp, host, iso_now, json_resp, require_auth};
use crate::panel::routing;

const RECORDER: &str = "/api/plugins/recorder/records";
const PROJECTION: &str = "http://127.0.0.1:9526/lookup";

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct ExplainReq {
    target: String,
    network: String,
    port: Option<u16>,
    dst_ip: Option<IpAddr>,
    src_ip: String,
    mac: String,
    pname: String,
}

fn parse_target(raw: &str) -> Option<(String, Option<u16>)> {
    if raw.len() > 2048 {
        return None;
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some((ip.to_string(), None));
    }
    let url = if raw.contains("://") {
        Url::parse(raw).ok()?
    } else {
        Url::parse(&format!("https://{raw}")).ok()?
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let host = url.host_str()?.trim_end_matches('.');
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if host.parse::<IpAddr>().is_err()
        && (host.is_empty()
            || host.len() > 253
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || !label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            }))
    {
        return None;
    }
    Some((host.to_ascii_lowercase(), url.port_or_known_default()))
}

pub(in crate::panel) async fn explain_route(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<ExplainReq>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(token) => token,
        Err(response) => return response,
    };
    let Some((target, url_port)) = parse_target(req.target.trim()) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "请输入有效域名、IP 或 HTTP(S) URL",
        );
    };
    let network = match req.network.to_ascii_lowercase().as_str() {
        "" | "tcp" => "tcp",
        "udp" => "udp",
        _ => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_network",
                "协议应为 TCP 或 UDP",
            );
        }
    };
    let port = req
        .port
        .filter(|port| *port > 0)
        .or(url_port.filter(|port| *port > 0))
        .unwrap_or(443);
    let src_ip = match req.src_ip.trim() {
        "" => None,
        ip => match ip.parse::<IpAddr>() {
            Ok(ip) => Some(ip.to_string()),
            Err(_) => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_src_ip",
                    "设备 IP 格式错误",
                );
            }
        },
    };
    let mac = routing::normalize_mac(&req.mac);
    if !req.mac.trim().is_empty() && mac.is_none() {
        return err_resp(StatusCode::BAD_REQUEST, "invalid_mac", "设备 MAC 格式错误");
    }
    let target_ip = target.parse::<IpAddr>().ok();
    if target_ip
        .zip(req.dst_ip)
        .is_some_and(|(target, dst)| target != dst)
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "conflicting_dst_ip",
            "目标地址与指定 IP 不一致",
        );
    }
    let dst_ip = target_ip.or(req.dst_ip).map(|ip| ip.to_string());
    let domain = target_ip.is_none().then_some(target.as_str());
    let trace_input = json!({
        "network": network, "dst_port": port,
        "dst_ip": dst_ip, "domain": domain, "src_ip": src_ip, "mac": mac,
        "pname": req.pname.trim(),
    });
    let mut lookup_url = PROJECTION.to_owned();
    // These values are canonical IP or validated ASCII DNS labels.
    if let Some(domain) = domain {
        lookup_url.push_str(&format!("?domain={domain}"));
    }
    if let Some(ip) = dst_ip.as_deref() {
        lookup_url.push(if domain.is_some() { '&' } else { '?' });
        lookup_url.push_str(&format!("ip={ip}"));
    }
    let mut flow_url =
        Url::parse("http://localhost/api/v1/flows").expect("fixed relative endpoint");
    {
        let mut query = flow_url.query_pairs_mut();
        query
            .append_pair("limit", "10")
            .append_pair("network", network)
            .append_pair("dst_port", &port.to_string());
        for (name, value) in [
            ("domain", domain),
            ("dst_ip", dst_ip.as_deref()),
            ("src_ip", src_ip.as_deref()),
            ("mac", mac.as_deref()),
        ] {
            if let Some(value) = value {
                query.append_pair(name, value);
            }
        }
    }
    let flow_path = format!("/api/v1/flows?{}", flow_url.query().unwrap_or_default());
    let (trace, projection, dns, flows, cake) = tokio::join!(
        panel.request(
            Method::POST,
            "/api/v1/routing/trace",
            Some(&token),
            Some(json!({ "input": trace_input }))
        ),
        Panel::response_json(panel.client.get(lookup_url).timeout(Duration::from_secs(3))),
        dns_evidence(&panel, domain, src_ip.as_deref()),
        panel.request(Method::GET, &flow_path, Some(&token), None),
        host::cake_snapshot(),
    );
    let projection = match projection {
        Ok(mut value) if value["found"].is_boolean() => {
            value["reachable"] = json!(true);
            value
        }
        _ => json!({ "reachable": false, "error": "投影查询不可用" }),
    };
    let flows = match flows {
        Ok(value) if value["flows"].is_array() => {
            let records: Vec<_> = value["flows"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|flow| {
                    flow["network"] == network
                        && flow["dst_port"].as_u64() == Some(u64::from(port))
                        && domain.is_none_or(|domain| {
                            flow["domain"]
                                .as_str()
                                .is_some_and(|name| name.eq_ignore_ascii_case(domain))
                        })
                        && dst_ip
                            .as_deref()
                            .is_none_or(|ip| flow["dst_ip"].as_str() == Some(ip))
                        && src_ip
                            .as_deref()
                            .is_none_or(|ip| flow["src_ip"].as_str() == Some(ip))
                        && mac.as_deref().is_none_or(|mac| {
                            flow["mac"]
                                .as_str()
                                .is_some_and(|value| value.eq_ignore_ascii_case(mac))
                        })
                        && (req.pname.trim().is_empty()
                            || flow["process"].as_str() == Some(req.pname.trim()))
                })
                .collect();
            json!({ "available": true, "records": records })
        }
        _ => json!({ "available": false, "records": [], "error": "连接观测不可用" }),
    };
    let matched_flow_tin = flows["records"]
        .as_array()
        .and_then(|rows| extract_flow_tin(rows));
    let cake = match cake {
        Ok(qdiscs) => {
            #[cfg(target_os = "linux")]
            let tin_summaries = crate::qos::parse_cake_qdisc_stats(&qdiscs);
            #[cfg(not(target_os = "linux"))]
            let tin_summaries: Vec<Value> = Vec::new();
            json!({
                "available": true,
                "scope": "qdisc",
                "qdiscs": qdiscs,
                "tin_summaries": tin_summaries,
                "flow_tin": matched_flow_tin,
            })
        }
        Err(_) => json!({
            "available": false,
            "scope": "qdisc",
            "qdiscs": [],
            "tin_summaries": [],
            "flow_tin": matched_flow_tin,
        }),
    };
    json_resp(
        StatusCode::OK,
        json!({
            "observed_at": iso_now(),
            "query": { "raw": req.target.trim(), "domain": domain, "ip": dst_ip, "network": network,
                "port": port, "src_ip": src_ip, "mac": mac, "pname": req.pname.trim(), "is_domain": domain.is_some() },
            "dns": dns, "projection": projection, "routing": route_evidence(trace, dst_ip.as_deref()),
            "flows": flows, "cake": cake,
        }),
    )
}

fn extract_flow_tin(records: &[Value]) -> Option<String> {
    for row in records {
        if let Some(tin) = row["cake_tin"].as_str().filter(|s| !s.is_empty()) {
            return Some(tin.to_string());
        }
        if let Some(cls) = row["qos_class"].as_str() {
            let mapped = match cls {
                "voice" => "Voice",
                "video" => "Video",
                "bulk" => "Bulk",
                "best_effort" => "Best Effort",
                _ => continue,
            };
            return Some(mapped.to_string());
        }
    }
    None
}

fn route_evidence(trace: Result<Value, StatusCode>, dst_ip: Option<&str>) -> Value {
    if let Ok(value) = trace
        && let (Some(outbound), Some(rule)) = (value["outbound"].as_str(), value["rule"].as_str())
    {
        let kind = value["outbound_kind"].as_str().unwrap_or_else(|| {
            match outbound.to_ascii_lowercase().as_str() {
                "direct" => "direct",
                "block" | "reject" | "reject_rst" | "reject_icmp" | "reject(rst)"
                | "reject(icmp)" => "block",
                _ => "proxy",
            }
        });
        return json!({
            "reachable": true, "evidence": "static", "destination_address_supplied": dst_ip.is_some(),
            "decision": kind, "outbound": outbound, "outbound_kind": kind, "dst_ip": dst_ip,
            "mark": value["mark"],
            "matched_rule": { "expression": rule, "outbound": outbound },
            "outbound_group": (kind == "proxy").then(|| json!({
                "name": outbound, "selected_node": value["selected_node"], "selected_protocol": value["selected_protocol"],
            })),
        });
    }
    json!({ "reachable": false, "error": "转发核心路由推演不可用" })
}

async fn dns_evidence(panel: &Panel, domain: Option<&str>, src_ip: Option<&str>) -> Value {
    let Some(domain) = domain else {
        return json!({ "engine": "oxidns", "status": "not_applicable", "note": "IP 查询没有指定 DNS 问题名" });
    };
    let mut url = Url::parse("http://localhost/").expect("fixed query encoder");
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("qname", domain)
            .append_pair("limit", "32");
        if let Some(ip) = src_ip {
            query.append_pair("client_ip", ip);
        }
    }
    let path = format!("{RECORDER}?{}", url.query().unwrap_or_default());
    let result = host::dns_json(&panel.client, Method::GET, &path, None).await;
    let Ok(records) = result else {
        return json!({ "engine": "oxidns", "status": "unavailable", "note": "OxiDNS 查询记录接口不可用" });
    };
    let Some(records) = records["records"].as_array() else {
        return json!({ "engine": "oxidns", "status": "unavailable", "note": "OxiDNS 未返回可识别的记录列表" });
    };
    let Some(row) = records
        .iter()
        .find(|row| dns_row_matches(row, domain, src_ip))
    else {
        return json!({ "engine": "oxidns", "status": "not_observed", "note": "OxiDNS 记录中没有匹配样本，内核应答可能没有经过该记录器" });
    };
    let detail = match row["id"].as_i64().filter(|id| *id > 0) {
        Some(id) => host::dns_json(
            &panel.client,
            Method::GET,
            &format!("{RECORDER}/{id}"),
            None,
        )
        .await
        .ok(),
        None => None,
    };
    summarize_dns(row, detail.as_ref().map(|value| &value["record"]))
}

fn dns_row_matches(row: &Value, domain: &str, src_ip: Option<&str>) -> bool {
    let matches = |name: &str| name.trim_end_matches('.').eq_ignore_ascii_case(domain);
    src_ip.is_none_or(|ip| row["client_ip"].as_str().or(row["client"].as_str()) == Some(ip))
        && (row["domain"]
            .as_str()
            .or(row["qname"].as_str())
            .is_some_and(matches)
            || row["questions_json"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|q| q["name"].as_str().is_some_and(matches)))
}

fn summarize_dns(row: &Value, detail: Option<&Value>) -> Value {
    let record = detail.filter(|d| d.is_object()).unwrap_or(row);
    let fields = record
        .get("record")
        .filter(|v| v.is_object())
        .unwrap_or(record);
    let field = |key: &str| fields.get(key).or_else(|| row.get(key));
    let ips: std::collections::BTreeSet<_> = [field("answers_json"), field("answers")]
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|rr| {
            if rr.is_string() || matches!(rr["rr_type"].as_str(), Some("A" | "AAAA")) {
                rr.as_str()
                    .or(rr["payload_text"].as_str())?
                    .parse::<IpAddr>()
                    .ok()
            } else {
                None
            }
        })
        .collect();
    let steps = record["steps"].as_array();
    let upstream_tag = field("upstream_tag").and_then(Value::as_str);
    let upstream = field("upstream").and_then(Value::as_str).and_then(|value| {
        // Avoid returning resolver userinfo, query tokens, paths or fragments.
        if let Ok(url) = Url::parse(value) {
            let host = url.host_str()?;
            return Some(match url.port() {
                Some(port) => format!("{}://{host}:{port}", url.scheme()),
                None => format!("{}://{host}", url.scheme()),
            });
        }
        value
            .parse::<IpAddr>()
            .ok()
            .map(|ip| ip.to_string())
            .or_else(|| {
                value
                    .parse::<std::net::SocketAddr>()
                    .ok()
                    .map(|addr| addr.to_string())
            })
    });
    let note = if upstream.is_some() {
        "OxiDNS 最近匹配记录的上游地址"
    } else if steps.is_some_and(|steps| !steps.is_empty()) {
        "OxiDNS 已记录执行步骤，记录未提供获胜的物理上游地址"
    } else {
        "OxiDNS 已记录查询，当前记录未提供上游地址或执行步骤"
    };
    json!({
        "engine": "oxidns", "status": "observed", "record_id": row["id"], "note": note,
        "upstream": upstream, "upstream_group": upstream_tag,
        "pipeline_stage": steps.and_then(|steps| steps.first()).and_then(|step| step["sequence_tag"].as_str()),
        "steps": steps, "client_ip": field("client_ip").or_else(|| field("client")),
        "timestamp_ms": field("created_at_ms").or_else(|| field("ts_ms")).or_else(|| field("timestamp_ms")),
        "latency_ms": field("elapsed_ms"), "rcode": field("rcode"), "resolved_ips": ips,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ipv6_urls_and_preserves_ports() {
        assert_eq!(
            parse_target("2001:db8::28"),
            Some(("2001:db8::28".into(), None))
        );
        assert_eq!(
            parse_target("http://[2001:db8::28]:8080/a"),
            Some(("2001:db8::28".into(), Some(8080)))
        );
        assert_eq!(
            parse_target("https://Example.ORG./a"),
            Some(("example.org".into(), Some(443)))
        );
        assert_eq!(parse_target("https://user:pass@example.org"), None);
    }

    #[test]
    fn recorder_keeps_exact_device_and_domain_and_reports_only_evidence() {
        let row = json!({"id": 7, "created_at_ms": 12345, "client_ip": "192.0.2.28",
            "questions_json": [{"name": "IMG.example.org.", "qtype": "AAAA"}], "elapsed_ms": 0,
            "answers_json": [{"rr_type": "AAAA", "payload_text": "2001:db8::2"}]});
        assert!(dns_row_matches(
            &row,
            "img.example.org",
            Some("192.0.2.28")
        ));
        assert!(!dns_row_matches(&row, "example.org", None));
        assert!(!dns_row_matches(
            &row,
            "img.example.org",
            Some("192.0.2.29")
        ));
        let detail = json!({"record": row, "steps": [{"sequence_tag": "remote", "tag": "forward", "kind": "exec", "outcome": "next"}]});
        let result = summarize_dns(&row, Some(&detail));
        assert_eq!(result["latency_ms"], 0);
        assert_eq!(result["resolved_ips"], json!(["2001:db8::2"]));
        assert_eq!(result["pipeline_stage"], "remote");
        assert!(result["upstream"].is_null());
        assert!(result["upstream_group"].is_null());
    }

    #[test]
    fn route_failure_does_not_invent_proxy_or_healthy_node() {
        let result = route_evidence(Err(StatusCode::BAD_GATEWAY), None);
        assert_eq!(result["reachable"], false);
        assert!(result.get("outbound").is_none());
        let result = route_evidence(
            Ok(json!({"rule": "fallback", "outbound": "Proxy", "selected_node": "bwg"})),
            None,
        );
        assert_eq!(result["outbound_group"]["selected_node"], "bwg");
        assert!(result["outbound_group"].get("alive").is_none());
    }

    #[test]
    fn extract_flow_tin_uses_live_classification_and_stays_null_without_it() {
        assert_eq!(extract_flow_tin(&[]), None);
        assert_eq!(extract_flow_tin(&[json!({"network": "tcp"})]), None);
        assert_eq!(
            extract_flow_tin(&[json!({"cake_tin": "Voice", "qos_class": "voice"})]),
            Some("Voice".to_string())
        );
        assert_eq!(
            extract_flow_tin(&[json!({"qos_class": "bulk"})]),
            Some("Bulk".to_string())
        );
    }
}
