use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use flate2::{Compression, write::GzEncoder};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tar::Builder;
use tokio::net::UdpSocket;

use super::{
    ADGUARD_CUSTOM_PATH, CUSTOM_ALLOW_PATH, PROJECTION_STATS, Panel, err_resp, host, iso_now,
    json_resp, require_auth, rollback_dns_rules, stage_dns_rule,
};

const ADBLOCK_SUBS_STATE_PATH: &str = "/var/lib/flit-panel/adblock-subs.json";
const WARMUP_PATH: &str = "/var/lib/flit-panel/dns-warmup.json";
const PREF_STATE_PATH: &str = "/var/lib/flit-panel/dns-prefs.json";
pub(super) const ADBLOCK_COMPILED_PATH: &str = "/etc/flit/oxidns/adguard_subs.txt";
const MAX_SUB_FETCH_BYTES: usize = 10 * 1024 * 1024;
const MAX_ADBLOCK_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn runtime_oxidns_dir_for(supervisor_active: bool) -> &'static str {
    if supervisor_active {
        "/run/flit/runtime/oxidns"
    } else {
        "/etc/flit/oxidns"
    }
}

pub(super) fn runtime_oxidns_dir() -> &'static str {
    runtime_oxidns_dir_for(flit_config::supervisor::is_available())
}

pub(super) fn runtime_oxidns_file(filename: &str) -> String {
    format!("{}/{filename}", runtime_oxidns_dir())
}

const CN_TOP_DOMAINS: &[&str] = &[
    "www.baidu.com",
    "www.qq.com",
    "www.taobao.com",
    "www.jd.com",
    "www.bilibili.com",
    "www.zhihu.com",
    "www.163.com",
    "www.weibo.com",
];

const GLOBAL_TOP_DOMAINS: &[&str] = &[
    "www.google.com",
    "www.youtube.com",
    "i.ytimg.com",
    "github.com",
    "api.github.com",
    "www.cloudflare.com",
    "x.com",
    "apple.com",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct AdblockSub {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub rule_count: usize,
    pub updated_at: String,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct DnsPrefs {
    pub adblock_enabled: bool,
    pub ip_selector_enabled: bool,
}

impl Default for DnsPrefs {
    fn default() -> Self {
        Self {
            adblock_enabled: true,
            ip_selector_enabled: false,
        }
    }
}

pub(super) fn load_prefs() -> DnsPrefs {
    std::fs::read_to_string(PREF_STATE_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub(super) fn save_prefs(prefs: &DnsPrefs) {
    if let Some(parent) = Path::new(PREF_STATE_PATH).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(raw) = serde_json::to_string_pretty(prefs) {
        let _ = std::fs::write(PREF_STATE_PATH, raw);
    }
}

fn default_adblock_subs(base_url: Option<&str>) -> Vec<AdblockSub> {
    let awavenue_url = if let Some(base) = base_url {
        let base = base.trim_end_matches('/');
        format!("{base}/rules/awavenue_ads.txt")
    } else {
        "https://gcore.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/AWAvenue-Ads-Rule.txt"
            .to_owned()
    };
    vec![
        AdblockSub {
            id: "awavenue_ads".to_owned(),
            name: "秋风广告规则 (AWAvenue)".to_owned(),
            url: awavenue_url,
            enabled: true,
            rule_count: 0,
            updated_at: String::new(),
            last_error: String::new(),
        },
        AdblockSub {
            id: "hagezi_multi_pro".to_owned(),
            name: "HaGeZi Multi Pro".to_owned(),
            url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt"
                .to_owned(),
            enabled: true,
            rule_count: 0,
            updated_at: String::new(),
            last_error: String::new(),
        },
        AdblockSub {
            id: "anti_ad_pcdn".to_owned(),
            name: "anti-AD PCDN 专项规则".to_owned(),
            url: "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/discretion/pcdn.txt"
                .to_owned(),
            enabled: true,
            rule_count: 0,
            updated_at: String::new(),
            last_error: String::new(),
        },
    ]
}

fn load_adblock_subs_from(path: &Path, base_url: Option<&str>) -> Vec<AdblockSub> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => default_adblock_subs(base_url),
        Err(_) => Vec::new(),
    }
}

pub(super) fn load_adblock_subs() -> Vec<AdblockSub> {
    let configured = super::read_configured_manifest_url_sync();
    let effective = if configured.trim().is_empty() {
        crate::setup::DEFAULT_MANIFEST_URL
    } else {
        configured.as_str()
    };
    let base = super::manifest_base_url(effective);
    load_adblock_subs_from(Path::new(ADBLOCK_SUBS_STATE_PATH), base.as_deref())
}

fn save_adblock_subs(subs: &[AdblockSub]) -> std::io::Result<()> {
    if let Some(parent) = Path::new(ADBLOCK_SUBS_STATE_PATH).parent() {
        std::fs::create_dir_all(parent)?;
    }
    let raw = serde_json::to_string_pretty(subs)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    stage_dns_rule(Path::new(ADBLOCK_SUBS_STATE_PATH), raw.as_bytes()).map(|_| ())
}

fn oxidns_dir() -> PathBuf {
    PathBuf::from(runtime_oxidns_dir())
}

fn cn_ip_file_path() -> PathBuf {
    if flit_config::supervisor::is_available() {
        let sock = flit_config::supervisor::socket_path();
        for name in ["cn_ip.txt", "chnroutes.txt", "cn-ip.txt"] {
            if let Ok(val) = flit_config::supervisor::call(
                &sock,
                "vault.read_file",
                json!({ "path": format!("oxidns/{name}") }),
            ) && val["exists"] == true
            {
                return PathBuf::from(format!("/run/flit/runtime/oxidns/{name}"));
            }
        }
        return PathBuf::from("/run/flit/runtime/oxidns/cn_ip.txt");
    }
    let dir = PathBuf::from("/etc/flit/oxidns");
    for name in ["cn_ip.txt", "chnroutes.txt", "cn-ip.txt"] {
        let p = dir.join(name);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("/etc/flit/oxidns/cn_ip.txt")
}

fn count_valid_cidrs(path: &Path) -> usize {
    let raw = if flit_config::supervisor::is_available() {
        super::read_dns_text(&path.to_string_lossy())
    } else {
        std::fs::read_to_string(path).unwrap_or_default()
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && l.contains('/'))
        .count()
}

fn active_dns_service_state() -> (&'static str, bool) {
    if flit_config::supervisor::is_available() {
        let sock = flit_config::supervisor::socket_path();
        let active = flit_config::supervisor::call(&sock, "service.status", json!({}))
            .ok()
            .is_some_and(|st| st["oxidns"]["active"] == true);
        return ("flitd.service", active);
    }
    for unit in ["flit-oxidns.service"] {
        if let Ok(out) = Command::new("systemctl").args(["is-active", unit]).output()
            && String::from_utf8_lossy(&out.stdout).trim() == "active"
        {
            return (unit, true);
        }
    }
    ("flit-oxidns.service", false)
}

pub(in crate::panel) async fn status(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let (proj_res, ready_res, current) = tokio::join!(
        Panel::response_json(panel.client.get(PROJECTION_STATS)),
        host::dns_json(&panel.client, Method::GET, "/api/readyz", None),
        host::dns_json(&panel.client, Method::GET, "/api/config", None),
    );
    let proj = proj_res.unwrap_or_else(|_| json!({}));
    let api_ready = ready_res.is_ok();
    let (unit, svc_active) = active_dns_service_state();
    let installed = Path::new("/usr/lib/flit/oxidns").is_file()
        || Path::new("/usr/local/bin/oxidns").is_file()
        || api_ready;
    let running = api_ready || svc_active;
    let cn_path = cn_ip_file_path();
    let cn_count = count_valid_cidrs(&cn_path);
    let subs = load_adblock_subs();
    let sub_enabled = subs.iter().filter(|s| s.enabled).count();
    let sub_rules: usize = subs
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.rule_count)
        .sum();

    let mut config = current
        .ok()
        .and_then(|v| super::engine::form(v["content"].as_str()?));
    if let Some(cfg) = config.as_mut() {
        let saved = warmup_defaults();
        cfg["warmup_packs"] = json!(saved.packs);
        cfg["custom_warmup_domains"] = json!(saved.custom_domains);
        cfg["adblock_subscriptions"] = json!(subs);
    }
    json_resp(
        StatusCode::OK,
        json!({
            "installed": installed,
            "config": config,
            "adblock_subscriptions":subs,
            "enabled": running,
            "running": running,
            "service_unit": unit,
            "service_active": svc_active || api_ready,
            "engine": "oxidns",
            "listen": ":53",
            "records": proj["records"].as_u64().unwrap_or(0),
            "cn_ip": {
                "path": cn_path.display().to_string(),
                "entry_count": cn_count,
            },
            "adblock": {
                "custom_count": super::count_non_empty_lines(ADGUARD_CUSTOM_PATH),
                "allow_count": super::count_non_empty_lines(CUSTOM_ALLOW_PATH),
                "subscriptions_enabled": sub_enabled,
                "subscription_rules": sub_rules,
            },
        }),
    )
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct DnsEnableReq {
    content: Option<String>,
    base_version: Option<String>,
}

pub(in crate::panel) async fn enable(
    State(panel): State<Panel>,
    headers: HeaderMap,
    req: Option<Json<DnsEnableReq>>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let edit = match req.map(|Json(r)| (r.content, r.base_version)) {
        Some((Some(content), Some(version))) => {
            Some(json!({"content":content,"base_version":version}))
        }
        None | Some((None, None)) => None,
        _ => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_dns_engine_config",
                "缺少配置或版本号",
            );
        }
    };
    let guard = panel.sys.dns_rules_lock.lock().await;
    let supervisor_managed = flit_config::supervisor::is_available();
    let was_active = active_dns_service_state().1;
    if supervisor_managed {
        if !was_active {
            let sock = flit_config::supervisor::socket_path();
            let rpc_res = tokio::task::spawn_blocking(move || {
                flit_config::supervisor::call(
                    &sock,
                    "service.restart",
                    json!({ "component": "oxidns" }),
                )
            })
            .await;
            match rpc_res {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    return err_resp(
                        StatusCode::BAD_GATEWAY,
                        "dns_engine_enable_failed",
                        &format!("无法通知 flitd 启动 OxiDNS: {e:#}"),
                    );
                }
                Err(e) => {
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "dns_engine_enable_failed",
                        &e.to_string(),
                    );
                }
            }
        }
    } else {
        let out = tokio::process::Command::new("systemctl")
            .args(["start", "flit-oxidns.service"])
            .output()
            .await;
        let Ok(res) = out else {
            return err_resp(
                StatusCode::BAD_GATEWAY,
                "systemctl_failed",
                "无法执行 systemctl",
            );
        };
        if !res.status.success() {
            let err = String::from_utf8_lossy(&res.stderr).trim().to_string();
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "dns_engine_enable_failed",
                if err.is_empty() {
                    "无法启动 flit-oxidns.service"
                } else {
                    &err
                },
            );
        }
    }
    // systemd Type=simple / flitd spawn returns before the HTTP control socket is ready.
    let ready = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if host::dns_json(&panel.client, Method::GET, "/api/config", None)
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    })
    .await;
    let result = match (ready, edit) {
        (Err(_), _) => Err(StatusCode::GATEWAY_TIMEOUT),
        (Ok(()), Some(body)) => super::engine::update_locked(&panel, &body).await,
        (Ok(()), None) => Ok(()),
    };
    if let Err(st) = result {
        if !was_active && !supervisor_managed {
            let _ = tokio::process::Command::new("systemctl")
                .args(["stop", "flit-oxidns.service"])
                .output()
                .await;
        }
        return err_resp(st, "reload_failed", "DNS 服务未就绪或配置应用失败");
    }
    drop(guard);
    status(State(panel), headers).await
}

pub(in crate::panel) async fn disable(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::CONFLICT,
            "managed_by_flitd",
            "L1 黑盒模式下 OxiDNS 由 flitd 统一托管，不支持单独停用",
        );
    }
    let _guard = panel.sys.dns_rules_lock.lock().await;
    let out = tokio::process::Command::new("systemctl")
        .args(["stop", "flit-oxidns.service"])
        .output()
        .await;
    let Ok(res) = out else {
        return err_resp(
            StatusCode::BAD_GATEWAY,
            "systemctl_failed",
            "无法执行 systemctl",
        );
    };
    if !res.status.success() {
        let err = String::from_utf8_lossy(&res.stderr).trim().to_string();
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "dns_engine_disable_failed",
            if err.is_empty() {
                "无法停止 flit-oxidns.service"
            } else {
                &err
            },
        );
    }
    drop(_guard);
    status(State(panel), headers).await
}

pub(in crate::panel) async fn update_config(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let guard = panel.sys.dns_rules_lock.lock().await;
    let saved = if body.get("warmup_packs").is_some() || body.get("custom_warmup_domains").is_some()
    {
        let mut values = json!(warmup_defaults());
        for (input, key) in [
            ("warmup_packs", "packs"),
            ("custom_warmup_domains", "custom_domains"),
        ] {
            if let Some(value) = body.get(input) {
                values[key] = value.clone();
            }
        }
        let Ok(prefs) = serde_json::from_value::<WarmupReq>(values) else {
            return err_resp(StatusCode::BAD_REQUEST, "warmup_invalid", "无效预热配置");
        };
        if prefs.custom_domains.len() > 200
            || prefs
                .custom_domains
                .iter()
                .any(|d| build_dns_a_query(1, d).is_none())
        {
            return err_resp(StatusCode::BAD_REQUEST, "warmup_invalid", "请检查预热域名");
        }
        Some(prefs)
    } else {
        None
    };
    let path = Path::new(WARMUP_PATH);
    let prior = match saved
        .map(|prefs| stage_dns_rule(path, json!(prefs).to_string().as_bytes()))
        .transpose()
    {
        Ok(prior) => prior,
        Err(_) => {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "warmup_write_failed",
                "预热选项保存失败",
            );
        }
    };
    let only_prefs = prior.is_some()
        && body.as_object().is_some_and(|m| {
            m.keys()
                .all(|key| matches!(key.as_str(), "warmup_packs" | "custom_warmup_domains"))
        });
    if !only_prefs && let Err(st) = super::engine::update_locked(&panel, &body).await {
        if let Some(previous) = prior
            && !super::rollback_dns_rules(vec![(path, previous)])
        {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "warmup_restore_failed",
                "预热选项回退失败",
            );
        }
        return err_resp(
            st,
            "dns_engine_config_failed",
            "OxiDNS 配置校验、写入或重载失败",
        );
    }
    drop(guard);
    status(State(panel), headers).await
}

pub(super) fn build_dns_a_query(id: u16, domain: &str) -> Option<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(pkt)
}

async fn warmup_single_domain(server: SocketAddr, id: u16, domain: &str) -> bool {
    let Some(pkt) = build_dns_a_query(id, domain) else {
        return false;
    };
    let Ok(sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await
    else {
        return false;
    };
    if sock.connect(server).await.is_err() || sock.send(&pkt).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    matches!(
        tokio::time::timeout(Duration::from_millis(1500), sock.recv(&mut buf)).await,
        Ok(Ok(n)) if n >= 12 && buf[0..2] == id.to_be_bytes() && buf[2]&128 != 0 && buf[3]&15 == 0 && buf[6..8] != [0,0]
    )
}

fn warmup_defaults() -> WarmupReq {
    std::fs::read(WARMUP_PATH)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct WarmupReq {
    packs: Vec<String>,
    custom_domains: Vec<String>,
}

pub(in crate::panel) async fn warmup(
    State(panel): State<Panel>,
    headers: HeaderMap,
    req: Option<Json<WarmupReq>>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let body = req.map(|j| j.0).unwrap_or_default();
    let body = if body.packs.is_empty() && body.custom_domains.is_empty() {
        warmup_defaults()
    } else {
        body
    };
    let mut domains: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let packs = if body.packs.is_empty() && body.custom_domains.is_empty() {
        vec!["cn_top".to_string(), "global_top".to_string()]
    } else {
        body.packs
    };
    for pack in &packs {
        let list: &[&str] = match pack.as_str() {
            "youtube" => &["www.youtube.com", "i.ytimg.com"],
            "google" => &["www.google.com", "www.gstatic.com"],
            "github" => &["github.com", "raw.githubusercontent.com"],
            "ai" => &["chatgpt.com", "claude.ai"],
            "social" => &["x.com", "www.instagram.com"],
            "cn" | "cn_top" => CN_TOP_DOMAINS,
            "global" | "global_top" => GLOBAL_TOP_DOMAINS,
            _ => &[],
        };
        for &d in list {
            if seen.insert(d.to_string()) {
                domains.push(d.to_string());
            }
        }
    }
    for d in body.custom_domains {
        let clean = d.trim().to_ascii_lowercase();
        if !clean.is_empty() && seen.insert(clean.clone()) && domains.len() < 200 {
            domains.push(clean);
        }
    }

    let t0 = Instant::now();
    let server: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let mut handles = Vec::with_capacity(domains.len());
    for (idx, domain) in domains.iter().enumerate() {
        let dom = domain.clone();
        let qid = 0x4100u16.wrapping_add(idx as u16);
        handles.push(tokio::spawn(async move {
            (dom.clone(), warmup_single_domain(server, qid, &dom).await)
        }));
    }
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    for h in handles {
        if matches!(h.await, Ok((_, true))) {
            succeeded += 1;
        } else {
            failed += 1;
        }
    }
    json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "total": domains.len(),
            "succeeded": succeeded,
            "failed": failed,
            "duration_ms":t0.elapsed().as_millis() as u64,
            "elapsed_ms": t0.elapsed().as_millis() as u64,
        }),
    )
}

pub(in crate::panel) async fn update_cn_ip(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let _guard = panel.sys.dns_rules_lock.lock().await;
    match super::submit_and_wait_job("dns.update_cn_ip", json!({}), Duration::from_secs(40)).await {
        Ok(job) => json_resp(StatusCode::OK, job["result"].clone()),
        Err((st, _, msg)) => {
            let code = if msg.contains("checksum or CIDR validation failed") {
                "cnip_invalid"
            } else {
                "cnip_fetch_failed"
            };
            err_resp(st, code, &msg)
        }
    }
}

fn validate_cn(bytes: &[u8], checksum: &[u8]) -> Option<(usize, String)> {
    use sha2::{Digest, Sha256};
    let digest = format!("{:x}", Sha256::digest(bytes));
    if !std::str::from_utf8(checksum)
        .ok()?
        .split_whitespace()
        .next()?
        .eq_ignore_ascii_case(&digest)
    {
        return None;
    }
    let mut count = 0;
    for line in std::str::from_utf8(bytes)
        .ok()?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (ip, bits) = line.split_once('/')?;
        ip.parse::<Ipv4Addr>().ok()?;
        if !(1..=32).contains(&bits.parse::<u8>().ok()?) {
            return None;
        }
        count += 1;
    }
    (count >= 100).then_some((count, digest))
}

async fn download(client: &reqwest::Client, url: &str, limit: usize) -> Result<Vec<u8>, String> {
    let mut response = client
        .get(url)
        .timeout(Duration::from_secs(45))
        .send()
        .await
        .map_err(|e| format!("下载失败: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("读取失败: {e}"))?
    {
        if bytes.len() + chunk.len() > limit {
            return Err(format!("文件超过 {} MiB 上限", limit / (1024 * 1024)));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn apply_rules(panel: &Panel, paths: &[PathBuf], bytes: &[u8]) -> Result<(), Response> {
    let mut undo = vec![];
    for p in paths {
        match stage_dns_rule(p, bytes) {
            Ok(old) => undo.push((p.as_path(), old)),
            Err(_) => {
                rollback_dns_rules(undo);
                return Err(err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "write_failed",
                    "无法写入规则",
                ));
            }
        }
    }
    if let Err(st) = host::dns_action(&panel.client, true).await {
        let ok = rollback_dns_rules(undo) && host::dns_action(&panel.client, true).await.is_ok();
        return Err(err_resp(
            st,
            "reload_failed",
            if ok {
                "已恢复原规则"
            } else {
                "回退失败，需人工检查"
            },
        ));
    }
    Ok(())
}

pub(in crate::panel) async fn clear_learned(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let _guard = panel.sys.dns_rules_lock.lock().await;
    if flit_config::supervisor::is_available() {
        let sock = flit_config::supervisor::socket_path();
        let mut files = serde_json::Map::new();
        let mut cleared_files = Vec::new();
        for name in [
            "learned_cn.txt",
            "auto_cn.txt",
            "cn_learned.txt",
            "learned_domain.txt",
        ] {
            let rel = format!("oxidns/{name}");
            let sock_r = sock.clone();
            let rel_r = rel.clone();
            let exists = tokio::task::spawn_blocking(move || {
                flit_config::supervisor::call(
                    &sock_r,
                    "vault.read_file",
                    json!({ "path": rel_r }),
                )
            })
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some_and(|v| v["exists"] == true);
            if exists {
                files.insert(rel, json!(""));
                cleared_files.push(PathBuf::from(format!("/run/flit/runtime/oxidns/{name}")));
            }
        }
        if !files.is_empty()
            && let Err((st, msg)) = super::supervisor_control_apply(json!({
                "source": "panel.dns_clear_learned",
                "files": Value::Object(files),
                "reload_core": false,
                "reload_oxidns": true,
            }))
            .await
        {
            return err_resp(st, "reload_failed", &msg);
        }
        return json_resp(
            StatusCode::OK,
            json!({"ok":true,"cleared_files":cleared_files,"reloaded":!cleared_files.is_empty()}),
        );
    }
    let mut files = vec![];
    for name in [
        "learned_cn.txt",
        "auto_cn.txt",
        "cn_learned.txt",
        "learned_domain.txt",
    ] {
        let p = oxidns_dir().join(name);
        if p.is_file() {
            files.push(p);
        }
    }
    if !files.is_empty()
        && let Err(resp) = apply_rules(&panel, &files, b"").await
    {
        return resp;
    }
    json_resp(
        StatusCode::OK,
        json!({"ok":true,"cleared_files":files,"reloaded":!files.is_empty()}),
    )
}

fn normalize_sub_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("订阅地址格式无效: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err("仅支持 http:// 或 https:// 订阅地址".to_string());
    }
    Ok(parsed.to_string())
}

fn is_bare_domain_rule(line: &str) -> bool {
    if line.is_empty() || line.len() > 253 || !line.contains('.') {
        return false;
    }
    if line.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    line.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub(super) fn sanitize_adblock_rules(body: &str) -> String {
    let mut out = String::new();
    for line in body.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('!') || t.starts_with('#') || t.starts_with('[') {
            continue;
        }
        if t.len() <= 512 && !t.chars().any(char::is_control) {
            if is_bare_domain_rule(t) {
                out.push_str("||");
                out.push_str(t);
                out.push_str("^\n");
            } else {
                out.push_str(t);
                out.push('\n');
            }
        }
    }
    out
}

async fn refresh_and_compile_subs(
    panel: &Panel,
    subs: &mut [AdblockSub],
    fetch_remote: bool,
) -> Result<(), String> {
    let mut combined = String::new();
    for sub in subs.iter_mut() {
        if !sub.enabled {
            continue;
        }
        if fetch_remote {
            let data = download(&panel.client, &sub.url, MAX_ADBLOCK_BYTES).await?;
            let cleaned =
                sanitize_adblock_rules(std::str::from_utf8(&data).map_err(|_| "订阅编码错误")?);
            if cleaned.trim().is_empty() {
                return Err("订阅内容无有效规则".into());
            }
            if combined.len() + cleaned.len() > MAX_ADBLOCK_BYTES {
                return Err(format!(
                    "去广告规则合并后超过 {} MiB 上限",
                    MAX_ADBLOCK_BYTES / (1024 * 1024)
                ));
            }
            sub.rule_count = cleaned.lines().count();
            sub.updated_at = iso_now();
            sub.last_error.clear();
            combined.push_str(&cleaned);
            combined.push('\n');
        }
    }
    if fetch_remote {
        if flit_config::supervisor::is_available() {
            let state = Path::new(ADBLOCK_SUBS_STATE_PATH);
            let old = match std::fs::read(state) {
                Ok(data) => Some(data),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.to_string()),
            };
            if let Err(e) = save_adblock_subs(subs) {
                return Err(e.to_string());
            }
            let mut files = serde_json::Map::new();
            files.insert("oxidns/adguard_subs.txt".to_owned(), Value::String(combined));
            if let Ok(cfg) = host::dns_json(&panel.client, Method::GET, "/api/config", None).await
                && let Some(orig) = cfg["content"].as_str()
                && let Some(patched) = super::engine::bind_subscription_rules_yaml(
                    orig,
                    &runtime_oxidns_file("adguard_subs.txt"),
                )
                && patched != orig
            {
                files.insert("oxidns.yaml".to_owned(), Value::String(patched));
            }
            if let Err((st, msg)) = super::supervisor_control_apply(json!({
                "source": "panel.adblock_subs",
                "files": Value::Object(files),
                "reload_core": false,
                "reload_oxidns": true,
            }))
            .await
            {
                let restored = rollback_dns_rules(vec![(state, old)]);
                return Err(format!(
                    "去广告规则加载失败 (HTTP {st}: {msg}), 恢复原状态: {restored}"
                ));
            }
            return Ok(());
        }
        let target = Path::new(ADBLOCK_COMPILED_PATH);
        let prev = stage_dns_rule(target, combined.as_bytes())
            .map_err(|e| format!("写入去广告规则文件失败: {e}"))?;
        let state = Path::new(ADBLOCK_SUBS_STATE_PATH);
        let old = match std::fs::read(state) {
            Ok(data) => Some(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                rollback_dns_rules(vec![(target, prev)]);
                return Err(e.to_string());
            }
        };
        if let Err(e) = save_adblock_subs(subs) {
            rollback_dns_rules(vec![(target, prev)]);
            return Err(e.to_string());
        }
        if let Err(st) =
            super::engine::update_locked(panel, &json!({"bind_subscription_rules":true})).await
        {
            let restored = rollback_dns_rules(vec![(target, prev), (state, old)])
                && host::dns_action(&panel.client, true).await.is_ok();
            return Err(format!(
                "去广告规则加载失败 (HTTP {st}), 恢复原状态: {restored}"
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub(in crate::panel) struct AdblockSubsReq {
    subscriptions: Vec<AdblockSub>,
}

pub(in crate::panel) async fn save_adblock_subscriptions(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<AdblockSubsReq>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let _guard = panel.sys.dns_rules_lock.lock().await;
    let existing = load_adblock_subs();
    let mut normalized = Vec::with_capacity(req.subscriptions.len());
    for mut s in req.subscriptions {
        match normalize_sub_url(&s.url) {
            Ok(u) => s.url = u,
            Err(msg) => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_adblock_subscriptions",
                    &msg,
                );
            }
        }
        if s.id.trim().is_empty() {
            s.id = format!("sub_{}", normalized.len() + 1);
        }
        if let Some(prev) = existing.iter().find(|e| e.id == s.id && e.url == s.url) {
            if s.rule_count == 0 {
                s.rule_count = prev.rule_count;
            }
            if s.updated_at.is_empty() {
                s.updated_at = prev.updated_at.clone();
            }
        }
        normalized.push(s);
    }

    if let Err(msg) = refresh_and_compile_subs(&panel, &mut normalized, true).await {
        return err_resp(
            StatusCode::BAD_GATEWAY,
            "adblock_subscriptions_failed",
            &msg,
        );
    }
    json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "subscriptions": normalized,
            "message": "OxiDNS 去广告订阅已保存并完成重载",
        }),
    )
}

fn ensure_adblock_subs_seeded_at(path: &Path, base_url: Option<&str>) -> std::io::Result<bool> {
    if path.try_exists()? {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let defaults = default_adblock_subs(base_url);
    let raw = serde_json::to_string_pretty(&defaults)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    stage_dns_rule(path, raw.as_bytes()).map(|_| true)
}

fn normalize_adblock_refresh_response(raw: &Value) -> Value {
    let mut out = raw.clone();
    if let Some(obj) = out.as_object_mut() {
        obj.entry("ok").or_insert(json!(true));
        obj.entry("subscriptions").or_insert_with(|| json!([]));
        let replace_msg = obj
            .get("message")
            .and_then(Value::as_str)
            .is_none_or(|m| m.trim().is_empty() || m == "no adblock subscriptions configured");
        if replace_msg {
            obj.insert(
                "message".to_owned(),
                json!("OxiDNS 已完成规则拉取与热重载"),
            );
        }
        out
    } else {
        json!({
            "ok": true,
            "subscriptions": [],
            "message": "OxiDNS 已完成规则拉取与热重载",
        })
    }
}

pub(in crate::panel) async fn refresh_adblock_subscriptions(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let _guard = panel.sys.dns_rules_lock.lock().await;
    let configured = super::read_configured_manifest_url().await;
    let effective = if configured.trim().is_empty() {
        crate::setup::DEFAULT_MANIFEST_URL
    } else {
        configured.as_str()
    };
    let base = super::manifest_base_url(effective);
    if let Err(e) =
        ensure_adblock_subs_seeded_at(Path::new(ADBLOCK_SUBS_STATE_PATH), base.as_deref())
    {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "adblock_subscriptions_seed_failed",
            &e.to_string(),
        );
    }
    match super::submit_and_wait_job("dns.refresh_adblock", json!({}), Duration::from_secs(110))
        .await
    {
        Ok(job) => json_resp(StatusCode::OK, normalize_adblock_refresh_response(&job["result"])),
        Err((st, _, msg)) => err_resp(st, "adblock_subscriptions_refresh_failed", &msg),
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct SubFetchReq {
    url: String,
    ua: String,
    hwid: String,
    timeout_sec: Option<u64>,
}

pub(in crate::panel) async fn subscription_fetch(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<SubFetchReq>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let url = match normalize_sub_url(&req.url) {
        Ok(u) => u,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, "invalid_url", &msg),
    };
    let timeout_secs = req.timeout_sec.unwrap_or(15).clamp(1, 30);
    let ua = if req.ua.trim().is_empty() {
        "mihomo/1.19.9"
    } else {
        req.ua.trim()
    };
    let mut builder = panel
        .client
        .get(&url)
        .header(header::USER_AGENT, ua)
        .timeout(Duration::from_secs(timeout_secs));
    if !req.hwid.trim().is_empty() {
        builder = builder.header("X-HWID", req.hwid.trim());
    }
    let mut resp = match builder.send().await {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, "fetch_failed", &e.to_string()),
    };
    let status_code = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let hdr = |name: &str| -> String {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let mut hdrs = json!({
        "subscription_userinfo": hdr("subscription-userinfo"),
    });
    if let Some(obj) = hdrs.as_object_mut() {
        for (k, h) in [
            ("profile_update_interval", "profile-update-interval"),
            ("content_disposition", "content-disposition"),
            ("profile_web_page_url", "profile-web-page-url"),
        ] {
            let v = hdr(h);
            if !v.is_empty() {
                obj.insert(k.to_string(), json!(v));
            }
        }
    }
    let mut bytes = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) if bytes.len() + chunk.len() <= MAX_SUB_FETCH_BYTES => {
                bytes.extend_from_slice(&chunk)
            }
            Ok(Some(_)) => {
                return err_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body_too_large",
                    "subscription body exceeds 10 MiB limit",
                );
            }
            Ok(None) => break,
            Err(_) => return err_resp(StatusCode::BAD_GATEWAY, "read_failed", "订阅读取失败"),
        }
    }
    let body = String::from_utf8_lossy(&bytes).into_owned();
    json_resp(
        StatusCode::OK,
        json!({
            "status_code": status_code,
            "content_type": content_type,
            "headers": hdrs,
            "body": body,
            "bytes": bytes.len(),
        }),
    )
}

pub(in crate::panel) async fn backup_archive(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let (cfg_res, dns_res) = tokio::join!(
        panel.request(Method::GET, "/api/v1/config", Some(&token), None),
        host::dns_json(&panel.client, Method::GET, "/api/config", None),
    );
    let (Ok(config), Ok(dns)) = (cfg_res, dns_res) else {
        return err_resp(
            StatusCode::BAD_GATEWAY,
            "backup_failed",
            "无法读取核心或 DNS 配置",
        );
    };
    let Some(content) = dns["content"].as_str() else {
        return err_resp(StatusCode::BAD_GATEWAY, "backup_failed", "缺少 DNS 配置");
    };
    let result = (|| -> std::io::Result<Vec<u8>> {
        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = Builder::new(enc);
        tar.follow_symlinks(false);
        let manifest = json!({"format":"flit-backup-v1","exported_at":iso_now(),"config":config,"dns_config":content});
        let raw = serde_json::to_vec_pretty(&manifest)?;
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(raw.len() as u64);
        hdr.set_mode(0o600);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "manifest.json", raw.as_slice())?;
        if flit_config::supervisor::is_available() {
            for name in [
                "adguard_custom.txt",
                "custom_allow.txt",
                "learned_cn.txt",
                "cn_ip.txt",
                "adguard_subs.txt",
                "geosite_cn.txt",
            ] {
                let text = super::read_dns_text(&format!("/run/flit/runtime/oxidns/{name}"));
                if !text.is_empty() {
                    let bytes = text.as_bytes();
                    let mut fh = tar::Header::new_gnu();
                    fh.set_size(bytes.len() as u64);
                    fh.set_mode(0o600);
                    fh.set_cksum();
                    tar.append_data(&mut fh, format!("dns-rules/{name}"), bytes)?;
                }
            }
            if Path::new("/var/lib/flit-panel").try_exists()? {
                tar.append_dir_all("panel", "/var/lib/flit-panel")?;
            }
        } else {
            for (prefix, path) in [
                ("dns-rules", "/etc/flit/oxidns"),
                ("panel", "/var/lib/flit-panel"),
            ] {
                if Path::new(path).try_exists()? {
                    tar.append_dir_all(prefix, path)?;
                }
            }
        }
        tar.into_inner()?.finish()
    })();
    let Ok(bytes) = result else {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup_failed",
            "生成备份失败",
        );
    };
    let filename = format!("flit-backup-{}.tar.gz", iso_now().replace([':', '-'], ""));
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/gzip"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
                    .unwrap_or_else(|_| {
                        HeaderValue::from_static("attachment; filename=\"flit-backup.tar.gz\"")
                    }),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        bytes,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_damaged_cn_lists() {
        use sha2::{Digest, Sha256};
        let raw = (0..100)
            .map(|i| format!("10.{i}.0.0/16\n"))
            .collect::<String>();
        let sha = format!("{:x}", Sha256::digest(raw.as_bytes()));
        assert_eq!(validate_cn(raw.as_bytes(), sha.as_bytes()).unwrap().0, 100);
        assert!(validate_cn(b"bad", sha.as_bytes()).is_none());
    }

    #[test]
    fn builds_valid_rfc1035_dns_a_query_and_sanitizes_adblock() {
        let pkt = build_dns_a_query(0x1234, "www.google.com.").unwrap();
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
        assert!(pkt.len() > 16);
        assert!(build_dns_a_query(1, "").is_none());

        let cleaned = sanitize_adblock_rules(
            "! comment\n||ads.example.com^\n# hash\n@@||ok.example.com^\nbsccdn.net\n127.0.0.1\n",
        );
        assert_eq!(
            cleaned,
            "||ads.example.com^\n@@||ok.example.com^\n||bsccdn.net^\n127.0.0.1\n"
        );
    }

    #[test]
    fn validates_subscription_urls_and_rejects_bad_schemes() {
        assert!(normalize_sub_url("https://example.com/sub.txt").is_ok());
        assert!(normalize_sub_url("file:///etc/passwd").is_err());
        assert!(normalize_sub_url("not a url").is_err());
    }

    #[test]
    fn resolves_oxidns_dir_for_supervisor_and_legacy_modes() {
        assert_eq!(runtime_oxidns_dir_for(true), "/run/flit/runtime/oxidns");
        assert_eq!(runtime_oxidns_dir_for(false), "/etc/flit/oxidns");
    }

    #[test]
    fn seeds_default_adblock_subs_only_when_state_file_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("adblock-subs.json");
        let defaults = load_adblock_subs_from(&path, Some("https://resh.jinfei.org:9998"));
        assert_eq!(defaults.len(), 3);
        assert_eq!(
            defaults[0].url,
            "https://resh.jinfei.org:9998/rules/awavenue_ads.txt"
        );
        assert_eq!(defaults[1].id, "hagezi_multi_pro");
        assert_eq!(
            defaults[1].url,
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt"
        );
        assert_eq!(defaults[2].id, "anti_ad_pcdn");
        assert_eq!(
            defaults[2].url,
            "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/discretion/pcdn.txt"
        );
        assert!(!DnsPrefs::default().ip_selector_enabled);
        std::fs::write(&path, "[]").unwrap();
        assert!(load_adblock_subs_from(&path, Some("https://resh.jinfei.org:9998")).is_empty());
    }

    #[test]
    fn ensure_adblock_subs_seeded_preserves_existing_and_normalizes_response() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("adblock-subs.json");
        assert!(
            ensure_adblock_subs_seeded_at(&path, Some("https://resh.jinfei.org:9998")).unwrap()
        );
        let seeded: Vec<AdblockSub> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(seeded.len(), 3);
        assert_eq!(
            seeded[0].url,
            "https://resh.jinfei.org:9998/rules/awavenue_ads.txt"
        );
        assert!(
            !ensure_adblock_subs_seeded_at(&path, Some("https://resh.jinfei.org:9998")).unwrap()
        );

        std::fs::write(&path, "[]").unwrap();
        assert!(
            !ensure_adblock_subs_seeded_at(&path, Some("https://resh.jinfei.org:9998")).unwrap()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[]");

        let normalized = normalize_adblock_refresh_response(&json!({
            "ok": true,
            "subscriptions": [],
            "message": "no adblock subscriptions configured"
        }));
        assert_eq!(normalized["ok"], true);
        assert_eq!(normalized["subscriptions"], json!([]));
        assert_eq!(normalized["message"], "OxiDNS 已完成规则拉取与热重载");

        let kept = normalize_adblock_refresh_response(&json!({
            "ok": true,
            "subscriptions": [{ "id": "a" }],
            "rule_bytes": 42
        }));
        assert_eq!(kept["rule_bytes"], 42);
        assert_eq!(kept["subscriptions"].as_array().unwrap().len(), 1);
        assert_eq!(kept["message"], "OxiDNS 已完成规则拉取与热重载");
    }
}
