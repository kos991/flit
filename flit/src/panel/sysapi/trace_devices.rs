use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::process::Command;

use super::{
    ALIAS_PATH, Panel, app_fp,
    audit::{build_recorder_query_paths, fetch_merged_recorder_records, recorder_row_ts_ms},
    device_fp, err_resp, host, json_resp, require_auth, stage_dns_rule,
};
use crate::panel::routing;

pub(in crate::panel) async fn trace_healthz() -> Response {
    let has_nt = find_nexttrace().is_some();
    json_resp(StatusCode::OK, json!({ "ok": true, "nexttrace": has_nt }))
}

pub(super) fn find_nexttrace() -> Option<&'static str> {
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

pub(in crate::panel) async fn trace_devices(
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

    let ((default_gw_opt, exclude_ips, lan_prefixes), lan_val, conns_res, traffic_res) = tokio::join!(
        host::host_network_context(),
        host::lan_devices(),
        panel.request(
            Method::GET,
            "/api/v1/connections?limit=300&include_recent=1",
            Some(&token),
            None
        ),
        panel.request(Method::GET, "/api/v1/devices/traffic", Some(&token), None),
    );
    let mut traffic_by_ip: HashMap<String, (u64, u64)> = HashMap::new();
    let mut traffic_by_mac: HashMap<String, (u64, u64)> = HashMap::new();
    if let Ok(tval) = traffic_res.as_ref() {
        for item in tval["devices"].as_array().into_iter().flatten() {
            let up = item["upload_bytes"].as_u64().unwrap_or(0);
            let down = item["download_bytes"].as_u64().unwrap_or(0);
            if let Some(ip) = item["ip"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let entry = traffic_by_ip.entry(ip.to_ascii_lowercase()).or_insert((0, 0));
                entry.0 = entry.0.max(up);
                entry.1 = entry.1.max(down);
            }
            if let Some(mac) = item["mac"].as_str().and_then(routing::normalize_mac) {
                let entry = traffic_by_mac.entry(mac).or_insert((0, 0));
                entry.0 = entry.0.max(up);
                entry.1 = entry.1.max(down);
            }
        }
    }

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
    const DNS_CACHE_TTL: Duration = Duration::from_millis(1500);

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
        let (up_bytes, down_bytes) = {
            let by_m = (!mac.is_empty()).then(|| traffic_by_mac.get(&mac)).flatten().copied();
            let by_i = (!ip_conflict).then(|| traffic_by_ip.get(&ip_low)).flatten().copied();
            match (by_m, by_i) {
                (Some(a), Some(b)) => (a.0.max(b.0), a.1.max(b.1)),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => (0, 0),
            }
        };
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
            "upload_bytes": up_bytes,
            "download_bytes": down_bytes,
        }));
    }

    json_resp(
        StatusCode::OK,
        json!({ "timestamp_ms": now_ms, "devices": devices }),
    )
}

#[derive(Deserialize)]
pub(in crate::panel) struct AliasReq {
    #[serde(default)]
    key: String,
    #[serde(default)]
    mac: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    alias: String,
}

pub(in crate::panel) async fn save_device_alias(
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

pub(in crate::panel) async fn trace_geo(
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
pub(in crate::panel) struct RefreshQuery {
    refresh: Option<String>,
}

pub(in crate::panel) async fn trace_wan(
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

#[cfg(test)]
mod tests {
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
}
