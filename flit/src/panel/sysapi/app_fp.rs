//! Per-device application traffic fingerprint aggregation combining `flit-core`
//! active/recent connections (SNI + JA4 + L7 DPI + IP CIDR) and OxiDNS query
//! audit logs (including eBPF direct-bypassed domestic apps).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use flit_config::app_catalog::AppMatch;
use serde::Serialize;
use serde_json::Value;

#[derive(Clone, Debug, Default, Serialize)]
pub(super) struct DeviceAppEntry {
    pub(super) app_id: String,
    pub(super) app_name: String,
    pub(super) category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) service_key: Option<String>,
    pub(super) active_conns: u64,
    pub(super) conns: u64,
    pub(super) upload_bytes: u64,
    pub(super) download_bytes: u64,
    pub(super) bytes: u64,
    pub(super) dns_hits: u64,
    pub(super) last_seen_ms: i64,
    pub(super) outbound: String,
    pub(super) protocols: Vec<String>,
    pub(super) ja4_samples: Vec<String>,
    pub(super) sample_domains: Vec<String>,
    pub(super) sources: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct DeviceAppReport {
    pub(super) apps: Vec<DeviceAppEntry>,
    pub(super) l7_protos: Vec<String>,
    pub(super) ja4_count: usize,
}

/// Returns `true` only for valid LAN client IPs, excluding loopback, unspecified,
/// multicast, and link-local addresses.
pub(super) fn is_lan_client_ip(ip: &str) -> bool {
    let trimmed = ip.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(addr) = trimmed.parse::<IpAddr>() else {
        return false;
    };
    match addr.to_canonical() {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_link_local()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && ((v6.segments()[0] & 0xffc0) != 0xfe80)
        }
    }
}

pub(super) fn service_key_for_app_id(app_id: &str) -> Option<&'static str> {
    flit_config::app_catalog::service_key_for_app_id(app_id)
}

pub(super) fn classify_domain(domain: &str) -> Option<AppMatch> {
    flit_config::app_catalog::classify_domain(domain)
}

#[derive(Default)]
struct AppAcc {
    app_id: String,
    app_name: String,
    category: String,
    service_key: Option<String>,
    active_conns: u64,
    conns: u64,
    upload_bytes: u64,
    download_bytes: u64,
    bytes: u64,
    dns_hits: u64,
    last_seen_ms: i64,
    has_proxy: bool,
    has_direct: bool,
    protocols: BTreeSet<String>,
    ja4_samples: Vec<String>,
    sample_domains: Vec<String>,
    sources: BTreeSet<String>,
}

#[derive(Default)]
struct DeviceAcc {
    apps: HashMap<String, AppAcc>,
    l7_protos: BTreeSet<String>,
    ja4_set: BTreeSet<String>,
}

fn push_unique_capped(list: &mut Vec<String>, value: &str, cap: usize) {
    let clean = value.trim();
    if clean.is_empty() || list.len() >= cap || list.iter().any(|v| v == clean) {
        return;
    }
    list.push(clean.to_string());
}

fn normalize_ip_key(ip: &str) -> Option<String> {
    let trimmed = ip.trim();
    if !is_lan_client_ip(trimmed) {
        return None;
    }
    Some(
        trimmed
            .parse::<IpAddr>()
            .map(|a| a.to_canonical().to_string())
            .unwrap_or_else(|_| trimmed.to_ascii_lowercase()),
    )
}

pub(super) fn aggregate_device_apps(
    conns: &[Value],
    dns_records: &[Value],
    ip_to_unique_mac: &HashMap<String, String>,
    conflicting_ips: &HashSet<String>,
) -> HashMap<String, DeviceAppReport> {
    let mut by_device: HashMap<String, DeviceAcc> = HashMap::new();
    let mut seen_conn_ids: HashSet<String> = HashSet::new();

    for c in conns {
        let conn_id = c["id"].as_str().unwrap_or("").trim();
        if !conn_id.is_empty() && !seen_conn_ids.insert(conn_id.to_string()) {
            continue;
        }
        let Some(ip) = c["src_ip"].as_str().and_then(normalize_ip_key) else {
            continue;
        };
        let mac = c["mac"]
            .as_str()
            .and_then(crate::panel::routing::normalize_mac);
        let key = if let Some(m) = mac {
            m
        } else if conflicting_ips.contains(&ip) {
            continue;
        } else if let Some(unique_mac) = ip_to_unique_mac.get(&ip) {
            unique_mac.clone()
        } else {
            ip
        };
        let dev = by_device.entry(key).or_default();

        let l7 = c["l7_proto"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_uppercase());
        if let Some(ref proto) = l7 {
            dev.l7_protos.insert(proto.clone());
        }
        let ja4 = c["ja4"].as_str().map(str::trim).filter(|s| !s.is_empty());
        if let Some(j) = ja4 {
            dev.ja4_set.insert(j.to_string());
        }

        let dom = c["domain"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let app_meta = if let Some(id) = c["app_id"].as_str().filter(|s| !s.is_empty()) {
            let name = c["app_name"].as_str().filter(|s| !s.is_empty()).unwrap_or(id);
            let cat = c["app_category"].as_str().filter(|s| !s.is_empty()).unwrap_or("app");
            Some((
                id.to_string(),
                name.to_string(),
                cat.to_string(),
                service_key_for_app_id(id).map(str::to_string),
            ))
        } else if let Some(d) = dom.and_then(classify_domain) {
            Some((
                d.app_id.to_string(),
                d.app_name.to_string(),
                d.category.to_string(),
                d.service_key.map(str::to_string),
            ))
        } else {
            None
        };

        let Some((app_id, app_name, category, service_key)) = app_meta else {
            continue;
        };

        let acc = dev.apps.entry(app_id.clone()).or_insert_with(|| AppAcc {
            app_id,
            app_name,
            category,
            service_key,
            ..Default::default()
        });
        acc.conns += 1;
        if c["state"].as_str().unwrap_or("active").eq_ignore_ascii_case("active") {
            acc.active_conns += 1;
        }
        let conn_ts_ms = c["closed_at_unix"]
            .as_i64()
            .or_else(|| c["last_seen_unix"].as_i64())
            .map(|s| s.saturating_mul(1000))
            .or_else(|| {
                c["opened_at_unix"].as_i64().map(|s| {
                    s.saturating_mul(1000)
                        .saturating_add(c["duration_ms"].as_i64().unwrap_or(0).max(0))
                })
            })
            .or_else(|| c["closed_at_ms"].as_i64())
            .or_else(|| c["last_seen_ms"].as_i64())
            .unwrap_or(0);
        if conn_ts_ms > acc.last_seen_ms {
            acc.last_seen_ms = conn_ts_ms;
        }
        let up = c["upload_bytes"].as_u64().unwrap_or(0);
        let down = c["download_bytes"].as_u64().unwrap_or(0);
        acc.upload_bytes = acc.upload_bytes.saturating_add(up);
        acc.download_bytes = acc.download_bytes.saturating_add(down);
        acc.bytes = acc.bytes.saturating_add(up.saturating_add(down));

        let outbound = c["outbound"].as_str().unwrap_or("");
        if outbound.eq_ignore_ascii_case("direct") {
            acc.has_direct = true;
        } else if !outbound.is_empty()
            && !outbound.eq_ignore_ascii_case("block")
            && !outbound.to_ascii_lowercase().starts_with("reject")
        {
            acc.has_proxy = true;
        }

        if let Some(proto) = l7 {
            acc.protocols.insert(proto);
        }
        if let Some(j) = ja4 {
            push_unique_capped(&mut acc.ja4_samples, j, 2);
            acc.sources.insert("ja4".to_string());
        }
        if let Some(d) = dom {
            push_unique_capped(&mut acc.sample_domains, d, 3);
        }
        if let Some(ev) = c["app_evidence"].as_str().filter(|s| !s.is_empty()) {
            for part in ev.split('+') {
                let p = part.trim();
                if !p.is_empty() {
                    acc.sources.insert(p.to_string());
                }
            }
        } else if dom.is_some() {
            acc.sources.insert("sni".to_string());
        }
    }

    for rec in dns_records {
        let Some(ip) = rec["client_ip"].as_str().and_then(normalize_ip_key) else {
            continue;
        };
        if conflicting_ips.contains(&ip) {
            continue;
        }
        let first_q_name = rec["questions_json"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|q| q["name"].as_str());
        let Some(dom) = rec["domain"]
            .as_str()
            .or_else(|| rec["qname"].as_str())
            .or(first_q_name)
            .map(|s| s.trim().trim_end_matches('.'))
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(m) = classify_domain(dom) else {
            continue;
        };
        let key = ip_to_unique_mac.get(&ip).cloned().unwrap_or(ip);
        let dev = by_device.entry(key).or_default();
        let acc = dev
            .apps
            .entry(m.app_id.to_string())
            .or_insert_with(|| AppAcc {
                app_id: m.app_id.to_string(),
                app_name: m.app_name.to_string(),
                category: m.category.to_string(),
                service_key: m.service_key.map(str::to_string),
                ..Default::default()
            });
        acc.dns_hits += 1;
        let rec_ts_ms = rec["created_at_ms"]
            .as_i64()
            .or_else(|| rec["ts_ms"].as_i64())
            .or_else(|| rec["timestamp_ms"].as_i64())
            .unwrap_or(0);
        if rec_ts_ms > acc.last_seen_ms {
            acc.last_seen_ms = rec_ts_ms;
        }
        acc.protocols.insert("DNS".to_string());
        acc.sources.insert("dns".to_string());
        push_unique_capped(&mut acc.sample_domains, dom, 3);
    }

    let mut out = HashMap::with_capacity(by_device.len());
    for (key, dev) in by_device {
        let mut apps: Vec<DeviceAppEntry> = dev
            .apps
            .into_values()
            .map(|a| {
                let outbound = match (a.has_proxy, a.has_direct) {
                    (true, true) => "mixed",
                    (true, false) => "proxy",
                    (false, true) => "direct",
                    (false, false) => "dns_only",
                }
                .to_string();
                DeviceAppEntry {
                    app_id: a.app_id,
                    app_name: a.app_name,
                    category: a.category,
                    service_key: a.service_key,
                    active_conns: a.active_conns,
                    conns: a.conns,
                    upload_bytes: a.upload_bytes,
                    download_bytes: a.download_bytes,
                    bytes: a.bytes,
                    dns_hits: a.dns_hits,
                    last_seen_ms: a.last_seen_ms,
                    outbound,
                    protocols: a.protocols.into_iter().collect(),
                    ja4_samples: a.ja4_samples,
                    sample_domains: a.sample_domains,
                    sources: a.sources.into_iter().collect(),
                }
            })
            .collect();

        apps.sort_by(|a, b| {
            (b.active_conns > 0)
                .cmp(&(a.active_conns > 0))
                .then_with(|| (b.conns > 0).cmp(&(a.conns > 0)))
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                .then_with(|| b.bytes.cmp(&a.bytes))
                .then_with(|| b.dns_hits.cmp(&a.dns_hits))
                .then_with(|| a.app_id.cmp(&b.app_id))
        });
        apps.truncate(24);

        out.insert(
            key,
            DeviceAppReport {
                apps,
                l7_protos: dev.l7_protos.into_iter().collect(),
                ja4_count: dev.ja4_set.len(),
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn excludes_loopback_and_link_local_ips() {
        assert!(!is_lan_client_ip("127.0.0.1"));
        assert!(!is_lan_client_ip("::1"));
        assert!(!is_lan_client_ip("0.0.0.0"));
        assert!(!is_lan_client_ip("169.254.1.2"));
        assert!(!is_lan_client_ip("fe80::1"));
        assert!(!is_lan_client_ip(""));
        assert!(is_lan_client_ip("192.168.0.28"));
        assert!(is_lan_client_ip("fd00::28"));
    }

    #[test]
    fn aggregates_conns_ja4_dpi_and_dns_per_device_and_sorts_top_12() {
        let conns = vec![
            json!({
                "src_ip": "127.0.0.1",
                "app_id": "youtube",
                "app_name": "YouTube",
                "upload_bytes": 1000,
                "download_bytes": 5000,
            }),
            json!({
                "src_ip": "192.168.0.28",
                "domain": "rr1.googlevideo.com",
                "outbound": "Proxy",
                "upload_bytes": 2000,
                "download_bytes": 80000,
                "l7_proto": "tls",
                "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                "app_id": "youtube",
                "app_name": "YouTube",
                "app_category": "media",
                "app_evidence": "sni+ja4",
            }),
            json!({
                "src_ip": "192.168.0.28",
                "outbound": "Proxy",
                "upload_bytes": 500,
                "download_bytes": 1500,
                "l7_proto": "mtproto",
                "app_id": "telegram",
                "app_name": "Telegram",
                "app_category": "social",
                "app_evidence": "ip_cidr",
            }),
        ];
        let mut dns = vec![
            json!({ "client_ip": "192.168.0.28", "domain": "api.weixin.qq.com" }),
            json!({ "client_ip": "192.168.0.28", "domain": "szshort.weixin.qq.com" }),
            json!({ "client_ip": "192.168.0.28", "domain": "www.youtube.com" }),
            json!({ "client_ip": "127.0.0.1", "domain": "www.baidu.com" }),
        ];
        // Add 24 distinct apps in DNS (plus youtube/telegram/wechat = 27 total) to test top-24 candidate cap
        for dom in [
            "netflix.com",
            "spotify.com",
            "tiktok.com",
            "chatgpt.com",
            "claude.ai",
            "x.com",
            "discord.com",
            "github.com",
            "bilibili.com",
            "douyin.com",
            "fqnovel.com",
            "taobao.com",
            "jd.com",
            "baidu.com",
            "xiaohongshu.com",
            "zhihu.com",
            "kuaishou.com",
            "feishu.cn",
            "meituan.com",
            "pinduoduo.com",
            "iqiyi.com",
            "music.163.com",
            "notion.so",
            "figma.com",
        ] {
            dns.push(json!({ "client_ip": "192.168.0.28", "domain": dom }));
        }

        let map = aggregate_device_apps(&conns, &dns, &HashMap::new(), &HashSet::new());
        assert!(!map.contains_key("127.0.0.1"));
        let dev = &map["192.168.0.28"];
        assert_eq!(dev.apps.len(), 24);
        assert_eq!(dev.ja4_count, 1);
        assert!(dev.l7_protos.contains(&"TLS".to_string()));
        assert!(dev.l7_protos.contains(&"MTPROTO".to_string()));

        // Active connections sort ahead of dns-only apps, ordered by bytes desc
        assert_eq!(dev.apps[0].app_id, "youtube");
        assert_eq!(dev.apps[0].bytes, 82000);
        assert_eq!(dev.apps[0].dns_hits, 1);
        assert_eq!(dev.apps[0].outbound, "proxy");
        assert_eq!(dev.apps[0].ja4_samples, vec!["t13d1516h2_8daaf6152771_e5627efa2ab1"]);
        assert_eq!(dev.apps[1].app_id, "telegram");
        assert_eq!(dev.apps[1].outbound, "proxy");
        // Domestic eBPF direct-bypassed app appears via DNS hits
        let wechat = dev.apps.iter().find(|a| a.app_id == "wechat").unwrap();
        assert_eq!(wechat.dns_hits, 2);
        assert_eq!(wechat.outbound, "dns_only");
    }

    #[test]
    fn parses_oxidns_questions_json_and_deduplicates_active_and_recent_conns() {
        let conns = vec![
            json!({
                "id": "conn-1",
                "state": "active",
                "src_ip": "192.168.0.28",
                "app_id": "youtube",
                "app_name": "YouTube",
                "outbound": "Proxy",
                "upload_bytes": 1000,
                "download_bytes": 4000,
                "opened_at_unix": 1797231000,
            }),
            json!({
                "id": "conn-1",
                "state": "closed",
                "src_ip": "192.168.0.28",
                "app_id": "youtube",
                "app_name": "YouTube",
                "outbound": "Proxy",
                "upload_bytes": 1000,
                "download_bytes": 4000,
                "opened_at_unix": 1797231000,
            }),
            json!({
                "id": "conn-2",
                "state": "closed",
                "src_ip": "192.168.0.28",
                "app_id": "openai",
                "app_name": "ChatGPT",
                "outbound": "Proxy",
                "upload_bytes": 500,
                "download_bytes": 1500,
                "opened_at_unix": 1797231005,
            }),
        ];
        let dns = vec![json!({
            "client_ip": "192.168.0.28",
            "created_at_ms": 1797231800000_i64,
            "questions_json": [{ "name": "mask.apple-dns.net.", "qtype": "HTTPS", "qclass": "IN" }]
        })];

        let map = aggregate_device_apps(&conns, &dns, &HashMap::new(), &HashSet::new());
        let dev = &map["192.168.0.28"];
        assert_eq!(dev.apps[0].app_id, "youtube");
        assert_eq!(dev.apps[0].conns, 1);
        assert_eq!(dev.apps[0].active_conns, 1);
        assert_eq!(dev.apps[0].bytes, 5000);
        assert_eq!(dev.apps[1].app_id, "openai");
        assert_eq!(dev.apps[1].active_conns, 0);
        assert_eq!(dev.apps[1].conns, 1);
        let apple = dev.apps.iter().find(|a| a.app_id == "apple").unwrap();
        assert_eq!(apple.dns_hits, 1);
        assert_eq!(apple.last_seen_ms, 1797231800000_i64);
        assert_eq!(apple.sample_domains, vec!["mask.apple-dns.net"]);
    }

    #[test]
    fn isolates_apps_by_mac_when_two_devices_share_one_ip() {
        let conns = vec![
            json!({
                "id": "firetv-1",
                "state": "active",
                "src_ip": "192.168.0.222",
                "mac": "A0:D2:B1:BC:73:42",
                "app_id": "youtube",
                "app_name": "YouTube",
                "outbound": "Proxy",
                "upload_bytes": 1_000_000,
                "download_bytes": 99_000_000,
            }),
            json!({
                "id": "ambiguous-no-mac",
                "state": "active",
                "src_ip": "192.168.0.222",
                "app_id": "netflix",
                "app_name": "Netflix",
                "outbound": "Proxy",
                "upload_bytes": 500,
                "download_bytes": 5000,
            }),
        ];
        let dns = vec![json!({
            "client_ip": "192.168.0.222",
            "domain": "www.youtube.com"
        })];
        let conflicting = HashSet::from(["192.168.0.222".to_string()]);
        let map = aggregate_device_apps(&conns, &dns, &HashMap::new(), &conflicting);

        let firetv = map.get("a0:d2:b1:bc:73:42").expect("firetv apps keyed by MAC");
        assert_eq!(firetv.apps.len(), 1);
        assert_eq!(firetv.apps[0].app_id, "youtube");
        assert_eq!(firetv.apps[0].bytes, 100_000_000);
        assert_eq!(firetv.apps[0].dns_hits, 0);

        assert!(!map.contains_key("6c:92:bf:13:d5:b9"));
        assert!(!map.contains_key("192.168.0.222"));
    }

    #[test]
    fn last_seen_ms_includes_duration_ms_for_long_lived_connections() {
        let conns = vec![json!({
            "id": "long-1",
            "state": "active",
            "src_ip": "192.168.0.28",
            "app_id": "x",
            "app_name": "X",
            "outbound": "Proxy",
            "upload_bytes": 1024,
            "download_bytes": 4096,
            "opened_at_unix": 1797231000,
            "duration_ms": 600_000,
        })];
        let map = aggregate_device_apps(&conns, &[], &HashMap::new(), &HashSet::new());
        let dev = &map["192.168.0.28"];
        assert_eq!(dev.apps[0].app_id, "x");
        assert_eq!(dev.apps[0].last_seen_ms, 1797231000_i64 * 1000 + 600_000);
    }
}
