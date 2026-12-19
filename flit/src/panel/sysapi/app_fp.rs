//! Per-device application traffic fingerprint aggregation combining `flit-core`
//! active/recent connections (SNI + JA4 + L7 DPI + IP CIDR) and OxiDNS query
//! audit logs (including eBPF direct-bypassed domestic apps).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use serde::Serialize;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AppMatch {
    pub(super) app_id: &'static str,
    pub(super) app_name: &'static str,
    pub(super) category: &'static str,
    pub(super) service_key: Option<&'static str>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub(super) struct DeviceAppEntry {
    pub(super) app_id: String,
    pub(super) app_name: String,
    pub(super) category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) service_key: Option<String>,
    pub(super) active_conns: u64,
    pub(super) conns: u64,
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

#[inline]
fn host_matches(host: &str, suffix: &str) -> bool {
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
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
    match app_id {
        "youtube" => Some("youtube"),
        "netflix" => Some("netflix"),
        "disney" => Some("disney"),
        "spotify" => Some("spotify"),
        "tiktok" => Some("tiktok"),
        "bahamut" => Some("bahamut"),
        "hbo" => Some("hbo"),
        "viu" => Some("viu"),
        "tvb" => Some("tvb"),
        "now" => Some("now"),
        "openai" => Some("openai"),
        "claude" => Some("claude"),
        "gemini" => Some("gemini"),
        "xai" => Some("xai"),
        "perplexity" => Some("perplexity"),
        "cursor" => Some("cursor"),
        "telegram" => Some("telegram"),
        "x" => Some("x"),
        "discord" => Some("discord"),
        "whatsapp" => Some("whatsapp"),
        "instagram" => Some("instagram"),
        "facebook" => Some("facebook"),
        "reddit" => Some("reddit"),
        "line" => Some("line"),
        "github" => Some("github"),
        "google" => Some("google"),
        "docker" => Some("docker"),
        "huggingface" => Some("huggingface"),
        _ => None,
    }
}

pub(super) fn classify_domain(domain: &str) -> Option<AppMatch> {
    let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    const RULES: &[(&[&str], &str, &str, &str, Option<&str>)] = &[
        // Media (10)
        (
            &["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "yt3.ggpht.com"],
            "youtube",
            "YouTube",
            "media",
            Some("youtube"),
        ),
        (
            &["netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com"],
            "netflix",
            "Netflix",
            "media",
            Some("netflix"),
        ),
        (
            &["disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com"],
            "disney",
            "Disney+",
            "media",
            Some("disney"),
        ),
        (
            &["spotify.com", "scdn.co", "spotifycdn.com"],
            "spotify",
            "Spotify",
            "media",
            Some("spotify"),
        ),
        (
            &["tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly", "byteoversea.com"],
            "tiktok",
            "TikTok",
            "media",
            Some("tiktok"),
        ),
        (
            &["gamer.com.tw", "bahamut.com.tw", "hinet.net"],
            "bahamut",
            "巴哈姆特动画疯",
            "media",
            Some("bahamut"),
        ),
        (
            &["hbo.com", "max.com", "hbomax.com", "hbomaxcdn.com"],
            "hbo",
            "HBO / Max",
            "media",
            Some("hbo"),
        ),
        (&["viu.com", "viu.tv"], "viu", "Viu", "media", Some("viu")),
        (&["tvb.com", "mytvsuper.com"], "tvb", "TVB", "media", Some("tvb")),
        (&["now.com", "nowe.com"], "now", "Now TV", "media", Some("now")),
        // AI (6)
        (
            &["openai.com", "chatgpt.com", "oaiusercontent.com", "oaistatic.com"],
            "openai",
            "ChatGPT",
            "ai",
            Some("openai"),
        ),
        (&["anthropic.com", "claude.ai"], "claude", "Claude", "ai", Some("claude")),
        (
            &["gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "deepmind.google"],
            "gemini",
            "Gemini",
            "ai",
            Some("gemini"),
        ),
        (&["x.ai", "grok.com"], "xai", "Grok", "ai", Some("xai")),
        (&["perplexity.ai", "pplx.ai"], "perplexity", "Perplexity", "ai", Some("perplexity")),
        (&["cursor.sh", "cursor.com", "anysphere.co"], "cursor", "Cursor", "ai", Some("cursor")),
        // Social (8)
        (
            &["telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe", "tg.dev"],
            "telegram",
            "Telegram",
            "social",
            Some("telegram"),
        ),
        (&["x.com", "twitter.com", "twimg.com", "t.co"], "x", "X", "social", Some("x")),
        (
            &["discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media"],
            "discord",
            "Discord",
            "social",
            Some("discord"),
        ),
        (&["whatsapp.com", "whatsapp.net", "wa.me"], "whatsapp", "WhatsApp", "social", Some("whatsapp")),
        (&["instagram.com", "cdninstagram.com"], "instagram", "Instagram", "social", Some("instagram")),
        (
            &["facebook.com", "fbcdn.net", "fb.com", "fbsbx.com", "messenger.com"],
            "facebook",
            "Facebook",
            "social",
            Some("facebook"),
        ),
        (
            &["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"],
            "reddit",
            "Reddit",
            "social",
            Some("reddit"),
        ),
        (&["line.me", "line-scdn.net", "line-apps.com"], "line", "LINE", "social", Some("line")),
        // Dev (4)
        (
            &["github.com", "githubusercontent.com", "githubassets.com", "github.io"],
            "github",
            "GitHub",
            "dev",
            Some("github"),
        ),
        (&["docker.com", "docker.io", "dockerhub.com"], "docker", "Docker", "dev", Some("docker")),
        (&["huggingface.co", "hf.co"], "huggingface", "Hugging Face", "dev", Some("huggingface")),
        // Domestic Apps
        (
            &["weixin.qq.com", "wechat.com", "wx.qq.com", "servicewechat.com", "tenpay.com"],
            "wechat",
            "微信",
            "cn_app",
            None,
        ),
        (
            &["douyin.com", "douyinvod.com", "douyinpic.com", "amemv.com", "snssdk.com"],
            "douyin",
            "抖音",
            "cn_app",
            None,
        ),
        (
            &["bilibili.com", "bilivideo.com", "hdslb.com", "biliapi.net", "b23.tv"],
            "bilibili",
            "B站",
            "cn_app",
            None,
        ),
        (&["qq.com", "qpic.cn", "gtimg.cn"], "qq", "QQ", "cn_app", None),
        (
            &["taobao.com", "tmall.com", "alicdn.com", "alipay.com", "tbcdn.cn"],
            "taobao",
            "淘宝",
            "cn_app",
            None,
        ),
        (&["jd.com", "360buyimg.com", "jd.hk"], "jd", "京东", "cn_app", None),
        (&["iqiyi.com", "iqiyipic.com", "qiyi.com"], "iqiyi", "爱奇艺", "cn_app", None),
        (&["music.163.com", "126.net", "163.com"], "netease", "网易云", "cn_app", None),
        (&["baidu.com", "bdstatic.com", "baidupcs.com"], "baidu", "百度", "cn_app", None),
        // Gaming & Ecosystem
        (
            &["steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "valvesoftware.com"],
            "steam",
            "Steam",
            "game",
            None,
        ),
        (
            &["playstation.com", "playstation.net", "sonyentertainmentnetwork.com"],
            "playstation",
            "PlayStation",
            "game",
            None,
        ),
        (&["nintendo.com", "nintendo.net", "nintendo.co.jp"], "nintendo", "Nintendo", "game", None),
        (&["xbox.com", "xboxlive.com"], "xbox", "Xbox", "game", None),
        (
            &["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googledrive.com", "android.com"],
            "google",
            "Google",
            "dev",
            Some("google"),
        ),
        (
            &["apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "apple-dns.net"],
            "apple",
            "Apple",
            "system",
            None,
        ),
        (
            &["microsoft.com", "live.com", "msn.com", "windowsupdate.com", "office.com", "azure.com", "msedge.net"],
            "microsoft",
            "Microsoft",
            "system",
            None,
        ),
        (
            &["cloudflare.com", "cloudflareinsights.com", "1.1.1.1"],
            "cloudflare",
            "Cloudflare",
            "infra",
            None,
        ),
    ];

    for (suffixes, id, name, category, service_key) in RULES {
        if suffixes.iter().any(|s| host_matches(&host, s)) {
            return Some(AppMatch {
                app_id: id,
                app_name: name,
                category,
                service_key: *service_key,
            });
        }
    }
    None
}

#[derive(Default)]
struct AppAcc {
    app_id: String,
    app_name: String,
    category: String,
    service_key: Option<String>,
    active_conns: u64,
    conns: u64,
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
        let conn_ts_ms = c["opened_at_unix"]
            .as_i64()
            .unwrap_or(0)
            .saturating_mul(1000);
        if conn_ts_ms > acc.last_seen_ms {
            acc.last_seen_ms = conn_ts_ms;
        }
        acc.bytes += c["upload_bytes"].as_u64().unwrap_or(0)
            + c["download_bytes"].as_u64().unwrap_or(0);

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
                .then_with(|| b.bytes.cmp(&a.bytes))
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                .then_with(|| b.dns_hits.cmp(&a.dns_hits))
                .then_with(|| a.app_id.cmp(&b.app_id))
        });
        apps.truncate(12);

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
        // Add 13 distinct apps in DNS to test top-12 truncation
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
            "taobao.com",
            "jd.com",
            "baidu.com",
        ] {
            dns.push(json!({ "client_ip": "192.168.0.28", "domain": dom }));
        }

        let map = aggregate_device_apps(&conns, &dns, &HashMap::new(), &HashSet::new());
        assert!(!map.contains_key("127.0.0.1"));
        let dev = &map["192.168.0.28"];
        assert_eq!(dev.apps.len(), 12);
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
}
