use std::{collections::BTreeSet, time::Duration};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    ADGUARD_CUSTOM_PATH, LEARNED_CN_PATH, PROJECTION_STATS, Panel, admin, dns, engine, err_resp,
    host, iso_now, json_resp, read_dns_text, require_auth, submit_and_wait_job, tune,
};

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


pub(in crate::panel) fn count_non_empty_lines(path: &str) -> usize {
    read_dns_text(path)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .count()
}

pub(in crate::panel) async fn get_components(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    json_resp(StatusCode::OK, collect_components(&panel, &token).await)
}

#[derive(Deserialize)]
pub(in crate::panel) struct ToggleReq {
    feature: String,
    enabled: bool,
}

pub(in crate::panel) async fn toggle_component(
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
pub(in crate::panel) struct RepairReq {
    id: String,
}

pub(in crate::panel) async fn repair_component(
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

pub(in crate::panel) async fn sync_dualcore_nodes(State(panel): State<Panel>, headers: HeaderMap) -> Response {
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

#[cfg(test)]
mod tests {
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
}
