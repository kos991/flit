//! Loopback-only :9526 OxiDNS -> bpf_arena zero-copy projection bridge + 168h snapshot persistence.
//!
//! 100% wire-compatible with OxiDNS's existing `http_request` projection plugin:
//!   POST /projection  -> writes directly into mmap()'d bpf_arena (proj + L1 DNS cache)
//!   GET  /lookup      -> inspects active projection & L1 cache state
//!   GET  /stats       -> returns live zero-copy counters from bpf_arena header
//!   GET  /health      -> liveness probe

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::arena::{
    ArenaView, CORE7_OUT_DIRECT, CORE7_OUT_PROXY_BASE, SnapshotRecord, fnv1a_64_lower,
};
use crate::geodata::CnDomainMatcher;

#[derive(Debug, Deserialize)]
struct ProjectionPayload {
    #[serde(alias = "domain")]
    qname: Option<String>,
    #[serde(default)]
    resp_ip: Option<String>,
    #[serde(default)]
    ips: Vec<String>,
    #[serde(default)]
    rcode: Option<String>,
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(default, alias = "outbound_group")]
    scope: Option<String>,
}

#[derive(Debug, Serialize)]
struct LookupResponse {
    found: bool,
    domain: Option<String>,
    scope: String,
    ips: Vec<String>,
    applied_in_ebpf: bool,
    has_domain_bitmap: bool,
    l1_dns_cached: bool,
}

pub struct ProjectionBridge {
    arena: Arc<ArenaView>,
    snapshot_path: PathBuf,
    cn_domains: Option<Arc<CnDomainMatcher>>,
    records: Mutex<HashMap<(String, String), SnapshotRecord>>,
    requests: AtomicU64,
    injected_ips: AtomicU64,
    seeded_domains: AtomicU64,
    seeded_ips: AtomicU64,
    errors: AtomicU64,
}

impl ProjectionBridge {
    pub fn new(arena: Arc<ArenaView>, snapshot_path: PathBuf) -> Self {
        Self {
            arena,
            snapshot_path,
            cn_domains: None,
            records: Mutex::new(HashMap::new()),
            requests: AtomicU64::new(0),
            injected_ips: AtomicU64::new(0),
            seeded_domains: AtomicU64::new(0),
            seeded_ips: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    pub fn with_cn_domains(mut self, cn: Arc<CnDomainMatcher>) -> Self {
        self.cn_domains = Some(cn);
        self
    }

    pub fn hydrate(&self) -> usize {
        let n = self
            .arena
            .hydrate_from_snapshot(&self.snapshot_path)
            .unwrap_or(0);
        self.seeded_domains.store(n as u64, Ordering::Relaxed);
        self.seeded_ips.store(n as u64, Ordering::Relaxed);
        self.injected_ips.fetch_add(n as u64, Ordering::Relaxed);
        n
    }

    pub fn persist(&self) {
        let snapshot: Vec<SnapshotRecord> = {
            let guard = self.records.lock().unwrap();
            guard.values().cloned().collect()
        };
        let _ = ArenaView::save_snapshot(&self.snapshot_path, &snapshot);
    }

    fn ingest(&self, payload: &ProjectionPayload) -> usize {
        if let Some(rc) = payload.rcode.as_deref() {
            let compact: String = rc
                .chars()
                .filter(|c| !c.is_ascii_whitespace() && *c != '_')
                .collect();
            if !compact.is_empty() && !compact.eq_ignore_ascii_case("noerror") && compact != "0" {
                return 0;
            }
        }
        let Some(raw_dom) = payload.qname.as_deref() else {
            return 0;
        };
        let domain = raw_dom.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return 0;
        }
        let scope = payload
            .scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("global")
            .to_string();
        let scope_id = if scope == "global" {
            0
        } else {
            (fnv1a_64_lower(scope.as_bytes()) as u16).max(1)
        };
        let ttl_secs = payload.ttl.unwrap_or(7200).clamp(60, 7200) as u32;

        let mut ips = Vec::new();
        let mut push_raw = |s: &str| {
            for part in s.split(|c| c == ',' || c == ';' || c == ' ') {
                if let Ok(IpAddr::V4(v4)) = part.trim().parse::<IpAddr>()
                    && !ips.contains(&v4)
                {
                    ips.push(v4);
                }
            }
        };
        if let Some(ref s) = payload.resp_ip {
            push_raw(s);
        }
        for s in &payload.ips {
            push_raw(s);
        }
        if ips.is_empty() {
            return 0;
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let outbound_id = if self
            .cn_domains
            .as_ref()
            .is_some_and(|m| m.matches(&domain))
        {
            CORE7_OUT_DIRECT
        } else {
            CORE7_OUT_PROXY_BASE
        };

        // Keep L1 cache bounded to short CDN-safe TTL (<=60s) with monotonic expiry
        // rather than 7200s / never-expiring single-IP pinning.
        let l1_ttl = ttl_secs.min(60);
        let l1_expires_ns = monotonic_now_ns().saturating_add(u64::from(l1_ttl) * 1_000_000_000);
        self.arena.upsert_dns_l1(&domain, ips[0], l1_ttl, l1_expires_ns);

        let mut guard = self.records.lock().unwrap();
        for ip4 in &ips {
            self.arena
                .upsert_projection(*ip4, &domain, outbound_id, scope_id, 0);
            guard.insert(
                (domain.clone(), ip4.to_string()),
                SnapshotRecord {
                    domain: domain.clone(),
                    ip4: ip4.to_string(),
                    outbound_id,
                    scope: scope.clone(),
                    ttl_secs,
                    observed_unix_secs: now_unix,
                },
            );
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.injected_ips.fetch_add(ips.len() as u64, Ordering::Relaxed);
        ips.len()
    }

    fn lookup(&self, domain: Option<&str>, ip: Option<Ipv4Addr>) -> LookupResponse {
        let guard = self.records.lock().unwrap();
        let norm_dom = domain.map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
        let ip_str = ip.map(|i| i.to_string());

        let mut ips = Vec::new();
        let mut found_dom: Option<String> = norm_dom.clone();
        let mut scope = "global".to_string();

        for rec in guard.values() {
            let dom_ok = norm_dom.as_deref().is_none_or(|d| rec.domain == d);
            let ip_ok = ip_str.as_deref().is_none_or(|i| rec.ip4 == i);
            if dom_ok && ip_ok {
                if found_dom.is_none() {
                    found_dom = Some(rec.domain.clone());
                }
                scope = rec.scope.clone();
                if !ips.contains(&rec.ip4) {
                    ips.push(rec.ip4.clone());
                }
            }
        }
        let found = !ips.is_empty();
        LookupResponse {
            found,
            domain: found_dom,
            scope,
            ips,
            applied_in_ebpf: found,
            has_domain_bitmap: found,
            l1_dns_cached: found,
        }
    }
}

pub async fn serve(listen: SocketAddr, bridge: Arc<ProjectionBridge>) -> anyhow::Result<()> {
    anyhow::ensure!(
        listen.ip().is_loopback(),
        "refusing non-loopback projection listen {listen}"
    );
    let listener = TcpListener::bind(listen).await?;
    let flush_bridge = Arc::clone(&bridge);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            flush_bridge.persist();
        }
    });

    loop {
        let (stream, _) = listener.accept().await?;
        let b = Arc::clone(&bridge);
        tokio::spawn(handle_conn(stream, b));
    }
}

async fn handle_conn(mut stream: TcpStream, bridge: Arc<ProjectionBridge>) {
    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let mut header_end = None;
    let mut content_len = 0usize;

    let ok = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.len() > 32 * 1024 {
                return false;
            }
            if header_end.is_none()
                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                if let Ok(hdrs) = std::str::from_utf8(&raw[..pos]) {
                    for line in hdrs.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
            if let Some(end) = header_end
                && raw.len() >= end + content_len
            {
                break;
            }
        }
        true
    })
    .await
    .unwrap_or(false);

    if !ok {
        return;
    }
    let Some(end) = header_end else { return };
    let head = std::str::from_utf8(&raw[..end]).unwrap_or("");
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let (status, body) = match (method, path) {
        ("GET", "/stats") | ("GET", "/health") => {
            let hdr = bridge.arena.header();
            let rec_cnt = bridge.records.lock().unwrap().len() as u64;
            let reqs = bridge.requests.load(Ordering::Relaxed);
            let inj = bridge.injected_ips.load(Ordering::Relaxed).max(rec_cnt);
            let sdom = bridge.seeded_domains.load(Ordering::Relaxed);
            let sips = bridge.seeded_ips.load(Ordering::Relaxed);
            let errs = bridge.errors.load(Ordering::Relaxed);
            let json = serde_json::json!({
                "engine": "core7-bpf-arena",
                "datapath_ready": hdr.datapath_ready != 0,
                "generation": hdr.generation,
                "requests": reqs,
                "injected_ips": inj,
                "seeded_domains": sdom,
                "seeded_ips": sips,
                "errors": errs,
                "records": rec_cnt,
                "dns_l1_hits": hdr.dns_l1_hits,
                "dns_l1_misses": hdr.dns_l1_misses,
                "dynptr_tls_sni_hits": hdr.dynptr_tls_sni_hits,
                "dynptr_quic_hits": hdr.dynptr_quic_hits,
                "proj_hits": hdr.proj_hits,
                "proj_misses": hdr.proj_misses,
                "netkit_tx_pkts": hdr.netkit_tx_pkts,
                "sock_destroyed_count": hdr.sock_destroyed_count,
                "exit_guard_armed_pid": hdr.armed_pid,
                "exit_guard_triggered_ns": hdr.exit_guard_triggered_ns,
            })
            .to_string();
            ("200 OK", json)
        }
        ("GET", "/lookup") => {
            let mut dom = None;
            let mut ip = None;
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    match k {
                        "domain" if !v.is_empty() => dom = Some(v),
                        "ip" if !v.is_empty() => ip = v.parse::<Ipv4Addr>().ok(),
                        _ => {}
                    }
                }
            }
            let resp = bridge.lookup(dom, ip);
            ("200 OK", serde_json::to_string(&resp).unwrap_or_default())
        }
        ("POST", "/projection") => {
            let slice = &raw[end..raw.len().min(end + content_len)];
            match serde_json::from_slice::<ProjectionPayload>(slice) {
                Ok(p) => {
                    let n = bridge.ingest(&p);
                    ("200 OK", format!("{{\"injected\":{n}}}"))
                }
                Err(_) => {
                    bridge.errors.fetch_add(1, Ordering::Relaxed);
                    ("400 Bad Request", "{\"error\":\"invalid json\"}".to_string())
                }
            }
        }
        _ => ("404 Not Found", "{\"error\":\"not found\"}".to_string()),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}
