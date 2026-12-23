use std::{
    collections::{HashMap, HashSet},
    io::{self, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    ADGUARD_CUSTOM_PATH, CN_IP_PATH, CUSTOM_ALLOW_PATH, LEARNED_CN_PATH, Panel, QUERIES_DB_PATH,
    components::count_non_empty_lines, dns, err_resp, host, json_resp, require_auth,
    supervisor_control_apply,
};

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct AuditQuery {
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

pub(in crate::panel) fn read_dns_text(path: &str) -> String {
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

pub(super) fn recorder_row_ts_ms(r: &Value) -> i64 {
    r["created_at_ms"]
        .as_i64()
        .or_else(|| r["ts_ms"].as_i64())
        .or_else(|| r["timestamp_ms"].as_i64())
        .unwrap_or(0)
}

pub(super) fn build_recorder_query_paths(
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

pub(super) async fn fetch_merged_recorder_records(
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

pub(in crate::panel) async fn dns_engine_audit(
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

pub(in crate::panel) async fn dns_engine_rules_get(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    json_resp(StatusCode::OK, dns_rules_payload())
}

#[derive(Deserialize)]
pub(in crate::panel) struct DnsRulesPost {
    adguard_custom: Option<String>,
    custom_allow: Option<String>,
}

pub(in crate::panel) async fn dns_engine_rules_post(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<DnsRulesPost>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let _guard = panel.sys.dns_rules_lock.lock().await;
    if flit_config::supervisor::is_available() {
        let mut files = serde_json::Map::new();
        for (path, content) in [
            (Path::new(ADGUARD_CUSTOM_PATH), req.adguard_custom),
            (Path::new(CUSTOM_ALLOW_PATH), req.custom_allow),
        ] {
            let Some(content) = content else { continue };
            if let Some(rel) = oxidns_vault_rel(path) {
                files.insert(rel, Value::String(content));
            }
        }
        let apply_res = if files.is_empty() {
            host::dns_action(&panel.client, true)
                .await
                .map_err(|st| (st, "DNS 重载失败".to_owned()))
        } else {
            supervisor_control_apply(json!({
                "source": "panel.dns_rules",
                "files": Value::Object(files),
                "reload_core": false,
                "reload_oxidns": true,
            }))
            .await
            .map(|_| ())
        };
        return match apply_res {
            Ok(()) => {
                let mut body = dns_rules_payload();
                if let Some(obj) = body.as_object_mut() {
                    obj.insert("ok".to_string(), json!(true));
                    obj.insert("reloaded".to_string(), json!(true));
                }
                json_resp(StatusCode::OK, body)
            }
            Err((status, msg)) => err_resp(status, "reload_failed", &msg),
        };
    }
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

pub(in crate::panel) fn stage_dns_rule(path: &Path, content: &[u8]) -> io::Result<Option<Vec<u8>>> {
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

pub(in crate::panel) fn rollback_dns_rules(applied: Vec<(&Path, Option<Vec<u8>>)>) -> bool {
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

pub(in crate::panel) async fn dns_engine_flush(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    match host::dns_action(&panel.client, false).await {
        Ok(()) => json_resp(StatusCode::OK, json!({ "ok": true, "flushed": ["main_cache"] })),
        Err(status) => err_resp(status, "flush_failed", "DNS 缓存清理失败"),
    }
}

#[cfg(test)]
mod tests {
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
}
