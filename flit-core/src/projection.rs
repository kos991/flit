//! Loopback-only :9526 OxiDNS -> bpf_arena zero-copy projection bridge + 168h snapshot persistence.
//!
//! 100% wire-compatible with OxiDNS's existing `http_request` projection plugin:
//!   POST /projection  -> writes directly into mmap()'d bpf_arena (proj + L1 DNS cache)
//!   GET  /lookup      -> inspects active projection & L1 cache state
//!   GET  /stats       -> returns live zero-copy counters from bpf_arena header
//!   GET  /health      -> liveness probe

// Re-exports are the M1 / Codex integration surface; the binary crate itself
// only exercises them through tests until M1 wires the UDS transport.
#![allow(unused_imports)]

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
    ArenaView, CORE7_OUT_DIRECT, CORE7_OUT_PROXY_BASE, DomainRegistrySnapshot, SnapshotRecord,
};
use crate::contracts::ProjectionEventV2;
use crate::geodata::CnDomainMatcher;

pub mod event;
pub mod sink;

pub use event::{
    AppliedAnswer, CachedAnswer, EventOutcome, EventStats, IgnoreReason, Invalidation,
    InvalidateReason, ProducerCursor, ProjectionEventEngine, RcodeClass, StaleReason,
    classify_rcode, normalize_qname,
};
pub use sink::{ArenaL1Sink, ArenaViewL1Sink, NoopL1Sink};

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
    owners: Vec<String>,
    remaining_ttl_secs: Option<u64>,
    kernel_entries: Vec<serde_json::Value>,
    l1_dns: Option<serde_json::Value>,
}

type DnsAssociations = HashMap<(String, String), SnapshotRecord>;

pub struct ProjectionBridge {
    arena: Arc<ArenaView>,
    snapshot_path: PathBuf,
    cn_domains: Option<Arc<CnDomainMatcher>>,
    on_overseas_projection: Option<Arc<dyn Fn() + Send + Sync>>,
    records: Mutex<HashMap<IpAddr, DnsAssociations>>,
    events: Arc<ProjectionEventEngine>,
    requests: AtomicU64,
    injected_ips: AtomicU64,
    seeded_domains: AtomicU64,
    seeded_ips: AtomicU64,
    errors: AtomicU64,
}

impl ProjectionBridge {
    pub fn new(arena: Arc<ArenaView>, snapshot_path: PathBuf) -> Self {
        let events = Arc::new(ProjectionEventEngine::new(Arc::new(ArenaViewL1Sink::new(
            Arc::clone(&arena),
        ))));
        Self {
            arena,
            snapshot_path,
            cn_domains: None,
            on_overseas_projection: None,
            records: Mutex::new(HashMap::new()),
            events,
            requests: AtomicU64::new(0),
            injected_ips: AtomicU64::new(0),
            seeded_domains: AtomicU64::new(0),
            seeded_ips: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    /// Swap the active L1 invalidation adapter (M1 seqlock integration point).
    #[allow(dead_code)]
    pub fn with_l1_sink(mut self, sink: Arc<dyn ArenaL1Sink>) -> Self {
        self.events = Arc::new(ProjectionEventEngine::new(sink));
        self
    }

    /// Shared `ProjectionEventV2` engine for UDS/binary transports.
    #[allow(dead_code)]
    pub fn event_engine(&self) -> Arc<ProjectionEventEngine> {
        Arc::clone(&self.events)
    }

    /// Apply one `ProjectionEventV2` and mirror it into the legacy
    /// IP -> domain registry so `/lookup` and the 168h snapshot keep working.
    pub fn apply_event(&self, event: &ProjectionEventV2) -> EventOutcome {
        let outcome = self.events.apply(event);
        match &outcome {
            EventOutcome::Applied(applied) => {
                self.project_applied(applied);
            }
            EventOutcome::Invalidated(invalidation) => {
                let mut guard = self.records.lock().unwrap();
                if invalidation.flush_all {
                    guard.clear();
                } else if let Some(qname) = &invalidation.qname {
                    for associations in guard.values_mut() {
                        associations.retain(|(domain, _), _| domain != qname);
                    }
                    guard.retain(|_, associations| !associations.is_empty());
                }
            }
            EventOutcome::Stale { .. } | EventOutcome::Ignored { .. } => {}
        }
        outcome
    }

    fn project_applied(&self, applied: &AppliedAnswer) {
        let outbound_id = self.outbound_for(&applied.qname);
        let now_unix = unix_now();
        let ttl_secs = applied.remaining_ttl.min(7200);
        let mut guard = self.records.lock().unwrap();
        for ip in &applied.rrset {
            let associations = guard.entry(*ip).or_default();
            associations.retain(|_, record| remaining_ttl(record, now_unix) > 0);
            associations.insert(
                (applied.qname.clone(), applied.scope_id.clone()),
                SnapshotRecord {
                    domain: applied.qname.clone(),
                    ip4: ip.to_string(),
                    outbound_id,
                    scope: applied.scope_id.clone(),
                    ttl_secs,
                    observed_unix_secs: now_unix,
                },
            );
            if let IpAddr::V4(ip4) = ip {
                self.publish(*ip4, associations, now_unix);
            }
        }
        // The in-kernel L1 fast cache is A-record only; keep the first IPv4
        // with the same short CDN-safe TTL ceiling as the legacy ingest path.
        if applied.scope_id == "global"
            && let Some(IpAddr::V4(ip4)) = applied.rrset.iter().find(|ip| ip.is_ipv4())
        {
            let l1_ttl = ttl_secs.min(60);
            let expires = monotonic_now_ns().saturating_add(u64::from(l1_ttl) * 1_000_000_000);
            self.arena.upsert_dns_l1(&applied.qname, *ip4, l1_ttl, expires);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.injected_ips.fetch_add(applied.rrset.len() as u64, Ordering::Relaxed);
        if outbound_id == CORE7_OUT_PROXY_BASE
            && applied.scope_id == "global"
            && let Some(cb) = &self.on_overseas_projection
        {
            cb();
        }
    }

    pub fn with_cn_domains(mut self, cn: Arc<CnDomainMatcher>) -> Self {
        self.cn_domains = Some(cn);
        self
    }

    pub fn with_on_overseas_projection<F>(mut self, callback: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.on_overseas_projection = Some(Arc::new(callback));
        self
    }

    pub fn hydrate(&self) -> usize {
        let now = unix_now();
        let mut n = 0;
        if let Ok(raw) = std::fs::read(&self.snapshot_path)
            && let Ok(snap) = serde_json::from_slice::<DomainRegistrySnapshot>(&raw)
        {
            let mut records = self.records.lock().unwrap();
            for mut rec in snap.records {
                if remaining_ttl(&rec, now) > 0 && let Ok(ip) = rec.ip4.parse() {
                    rec.outbound_id = self.outbound_for(&rec.domain);
                    records.entry(ip).or_default().insert((rec.domain.clone(), rec.scope.clone()), rec);
                    n += 1;
                }
            }
            for (ip, associations) in records.iter() {
                if let IpAddr::V4(ip) = ip {
                    self.publish(*ip, associations, now);
                }
            }
        }
        self.seeded_domains.store(n as u64, Ordering::Relaxed);
        self.seeded_ips.store(n as u64, Ordering::Relaxed);
        self.injected_ips.fetch_add(n as u64, Ordering::Relaxed);
        n
    }

    pub fn lookup_domain_by_ip(&self, ip: IpAddr) -> Option<String> {
        let records = self.records.lock().unwrap();
        unique_domain(records.get(&ip)?.values(), unix_now()).map(str::to_owned)
    }

    fn publish(&self, ip: Ipv4Addr, associations: &DnsAssociations, now: u64) {
        let live = || associations.values().filter(|rec| remaining_ttl(rec, now) > 0);
        let ttl = live().map(|rec| remaining_ttl(rec, now)).min().unwrap_or(0);
        let domain = unique_domain(live(), now);
        let direct = domain.is_some()
            && live().all(|rec| rec.scope == "global" && rec.outbound_id == CORE7_OUT_DIRECT);
        let action = if direct { CORE7_OUT_DIRECT } else { CORE7_OUT_PROXY_BASE };
        let expires = monotonic_now_ns().saturating_add(ttl * 1_000_000_000);
        self.arena.upsert_projection(ip, domain.unwrap_or_default(), action, 0, expires);
    }

    fn outbound_for(&self, domain: &str) -> u16 {
        if self.cn_domains.as_ref().is_some_and(|matcher| matcher.matches(domain)) {
            CORE7_OUT_DIRECT
        } else {
            CORE7_OUT_PROXY_BASE
        }
    }

    pub fn persist(&self) {
        let snapshot: Vec<SnapshotRecord> = {
            let mut records = self.records.lock().unwrap();
            let now = unix_now();
            records.retain(|_, associations| {
                associations.retain(|_, record| remaining_ttl(record, now) > 0);
                !associations.is_empty()
            });
            records.values().flat_map(|associations| associations.values().cloned()).collect()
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
        let ttl_secs = payload.ttl.unwrap_or(60).min(7200) as u32;
        if ttl_secs == 0 {
            return 0;
        }

        let mut ips = Vec::new();
        let mut push_raw = |s: &str| {
            for part in s.split(|c| c == ',' || c == ';' || c == ' ') {
                if let Ok(ip) = part.trim().parse::<IpAddr>()
                    && !ips.contains(&ip)
                {
                    ips.push(ip);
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

        let now_unix = unix_now();

        let outbound_id = self.outbound_for(&domain);

        // Keep L1 cache bounded to short CDN-safe TTL (<=60s) with monotonic expiry
        // rather than 7200s / never-expiring single-IP pinning.
        let l1_ttl = ttl_secs.min(60);
        let l1_expires_ns = monotonic_now_ns().saturating_add(u64::from(l1_ttl) * 1_000_000_000);
        if let [IpAddr::V4(ip)] = ips.as_slice() && scope == "global" {
            self.arena.upsert_dns_l1(&domain, *ip, l1_ttl, l1_expires_ns);
        }

        let mut guard = self.records.lock().unwrap();
        for ip in &ips {
            let associations = guard.entry(*ip).or_default();
            associations.retain(|_, record| remaining_ttl(record, now_unix) > 0);
            associations.insert(
                (domain.clone(), scope.clone()),
                SnapshotRecord {
                    domain: domain.clone(),
                    ip4: ip.to_string(),
                    outbound_id,
                    scope: scope.clone(),
                    ttl_secs,
                    observed_unix_secs: now_unix,
                },
            );
            if let IpAddr::V4(ip) = ip {
                self.publish(*ip, associations, now_unix);
            }
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.injected_ips.fetch_add(ips.len() as u64, Ordering::Relaxed);
        if outbound_id == CORE7_OUT_PROXY_BASE
            && scope == "global"
            && let Some(cb) = &self.on_overseas_projection
        {
            cb();
        }
        ips.len()
    }

    fn lookup(&self, domain: Option<&str>, ip: Option<IpAddr>) -> LookupResponse {
        let guard = self.records.lock().unwrap();
        let norm_dom = domain.map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
        let now = unix_now();
        let mut ips = std::collections::BTreeSet::new();
        let mut owners = std::collections::BTreeSet::new();
        let mut scopes = std::collections::BTreeSet::new();
        let mut ttl = None::<u64>;
        for (addr, associations) in guard.iter().filter(|(addr, _)| ip.is_none_or(|ip| ip == **addr)) {
            for rec in associations.values() {
                let remaining = remaining_ttl(rec, now);
                if remaining > 0 && norm_dom.as_ref().is_none_or(|d| rec.domain == *d) {
                    ips.insert(*addr);
                    owners.insert(rec.domain.clone());
                    scopes.insert(rec.scope.clone());
                    ttl = Some(ttl.map_or(remaining, |ttl| ttl.min(remaining)));
                }
            }
        }
        let found_dom = norm_dom.or_else(|| {
            (owners.len() == 1).then(|| owners.first().unwrap().clone())
        });
        let now_ns = monotonic_now_ns();
        let header = self.arena.header();
        let kernel_entries: Vec<_> = ips.iter().copied().chain(ip).collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter_map(|addr| {
                let IpAddr::V4(addr) = addr else { return None };
                let entry = self.arena.live_projection(addr, now_ns)?;
                let domain_matches = found_dom.as_ref().map(|domain| {
                    crate::arena::fnv1a_64_lower(domain.as_bytes()) == entry.domain_hash
                });
                Some(serde_json::json!({
                    "ip": addr,
                    "outbound_id": entry.outbound_id,
                    "hit_count": entry.hit_count,
                    "domain_matches": domain_matches,
                    "eligible_for_direct": header.datapath_ready != 0
                        && header.userspace_policy == 0 && entry.outbound_id == CORE7_OUT_DIRECT
                        && domain_matches != Some(false),
                }))
            })
            .collect();
        let l1_dns = found_dom.as_deref().and_then(|domain| {
            let entry = self.arena.live_dns_l1(domain, now_ns)?;
            let addr = Ipv4Addr::from(entry.ip4_be.to_ne_bytes());
            if ip.is_some_and(|wanted| wanted != IpAddr::V4(addr)) {
                return None;
            }
            Some(serde_json::json!({
                "ip": addr,
                "hits": entry.hits,
                "remaining_ttl_secs": (entry.expires_ns != 0)
                    .then(|| entry.expires_ns.saturating_sub(now_ns).div_ceil(1_000_000_000)),
            }))
        });
        let found = !ips.is_empty();
        LookupResponse {
            found,
            domain: found_dom,
            scope: if scopes.len() > 1 { "mixed".to_string() }
                else { scopes.into_iter().next().unwrap_or_default() },
            ips: ips.into_iter().map(|ip| ip.to_string()).collect(),
            applied_in_ebpf: kernel_entries.iter().any(|entry| entry["eligible_for_direct"] == true),
            has_domain_bitmap: false,
            l1_dns_cached: l1_dns.is_some(),
            owners: owners.into_iter().collect(),
            remaining_ttl_secs: ttl,
            kernel_entries,
            l1_dns,
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn remaining_ttl(record: &SnapshotRecord, now: u64) -> u64 {
    now.checked_sub(record.observed_unix_secs).map_or(0, |elapsed| {
        u64::from(record.ttl_secs.min(7200)).saturating_sub(elapsed)
    })
}

fn unique_domain<'a>(records: impl Iterator<Item = &'a SnapshotRecord>, now: u64) -> Option<&'a str> {
    let mut live = records.filter(|rec| remaining_ttl(rec, now) > 0);
    let domain = live.next()?.domain.as_str();
    live.all(|rec| rec.domain == domain).then_some(domain)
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
            let v2 = bridge.events.stats();
            let json = serde_json::json!({
                "engine": "flit-core",
                "datapath_ready": hdr.datapath_ready != 0,
                "generation": hdr.generation,
                "requests": reqs,
                "injected_ips": inj,
                "seeded_domains": sdom,
                "seeded_ips": sips,
                "errors": errs,
                "records": rec_cnt,
                "projection_v2": {
                    "accepted": v2.accepted,
                    "applied": v2.applied,
                    "invalidated": v2.invalidated,
                    "stale": v2.stale,
                    "ignored": v2.ignored,
                    "duplicate_sequences": v2.duplicate_sequences,
                    "out_of_order_sequences": v2.out_of_order_sequences,
                    "older_epoch_events": v2.older_epoch_events,
                    "generation_flushes": v2.generation_flushes,
                    "l1_invalidations": v2.l1_invalidations,
                    "l1_flush_sweeps": v2.l1_flush_sweeps,
                },
                "dns_l1_hits": hdr.dns_l1_hits,
                "dns_l1_misses": hdr.dns_l1_misses,
                "dynptr_tls_sni_hits": hdr.dynptr_tls_sni_hits,
                "dynptr_quic_hits": hdr.dynptr_quic_hits,
                "tls_sni_kernel_uses": hdr.tls_sni_kernel_uses,
                "sk_lookup_assigns": hdr.sk_lookup_assigns,
                "gateway_sk_lookup": hdr.gateway_sk_lookup != 0,
                "proj_hits": hdr.proj_hits,
                "proj_misses": hdr.proj_misses,
                "cn_lpm_hits": hdr.cn_lpm_hits,
                "userspace_policy": hdr.userspace_policy,
                "netkit_tx_pkts": hdr.netkit_tx_pkts,
                "netkit_dns_l1_replies": hdr.netkit_dns_l1_replies,
                "sockmap_redirect_pkts": hdr.sockmap_redirect_pkts,
                "sockmap_redirect_bytes": hdr.sockmap_redirect_bytes,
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
                        "ip" if !v.is_empty() => ip = v.parse::<IpAddr>().ok(),
                        _ => {}
                    }
                }
            }
            if dom.is_none() && ip.is_none() {
                ("400 Bad Request", r#"{"error":"domain or ip required"}"#.into())
            } else {
                let resp = bridge.lookup(dom, ip);
                ("200 OK", serde_json::to_string(&resp).unwrap_or_default())
            }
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
        ("POST", "/projection/v2") => {
            let slice = &raw[end..raw.len().min(end + content_len)];
            match serde_json::from_slice::<ProjectionEventV2>(slice) {
                Ok(event) => {
                    let outcome = bridge.apply_event(&event);
                    (
                        "200 OK",
                        serde_json::to_string(&outcome)
                            .unwrap_or_else(|_| "{\"outcome\":\"applied\"}".to_string()),
                    )
                }
                Err(_) => {
                    bridge.errors.fetch_add(1, Ordering::Relaxed);
                    (
                        "400 Bad Request",
                        "{\"error\":\"invalid projection event\"}".to_string(),
                    )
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

pub(crate) fn monotonic_now_ns() -> u64 {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_oxidns_payload_is_still_wire_compatible() {
        // Shape emitted by OxiDNS' `http_request` projection plugin.
        let full = serde_json::json!({
            "domain": "www.baidu.com",
            "outbound_group": "G_cn",
            "resp_ip": "180.101.51.73",
            "ips": ["180.101.51.74", "2408:8000::1"],
            "rcode": "NOERROR",
            "ttl": 120
        });
        let payload: ProjectionPayload =
            serde_json::from_value(full).expect("legacy payload must deserialize");
        assert_eq!(payload.qname.as_deref(), Some("www.baidu.com"));
        assert_eq!(payload.scope.as_deref(), Some("G_cn"));
        assert_eq!(payload.resp_ip.as_deref(), Some("180.101.51.73"));
        assert_eq!(payload.ips.len(), 2);
        assert_eq!(payload.rcode.as_deref(), Some("NOERROR"));
        assert_eq!(payload.ttl, Some(120));

        // Minimal historical payload with only the two required-ish fields.
        let minimal = serde_json::json!({"domain": "a.example.cn", "resp_ip": "203.0.113.9"});
        let payload: ProjectionPayload =
            serde_json::from_value(minimal).expect("minimal legacy payload must deserialize");
        assert_eq!(payload.qname.as_deref(), Some("a.example.cn"));
        assert!(payload.scope.is_none());
        assert!(payload.ttl.is_none());
        assert!(payload.ips.is_empty());

        // `qname` is accepted as an alias next to the legacy `domain` spelling.
        let aliased = serde_json::json!({"qname": "b.example.cn", "ips": ["203.0.113.10"]});
        let payload: ProjectionPayload =
            serde_json::from_value(aliased).expect("qname alias must deserialize");
        assert_eq!(payload.qname.as_deref(), Some("b.example.cn"));
    }

    #[test]
    fn projection_event_v2_json_parses_with_contract_contract() {
        let raw = serde_json::json!({
            "version": 2,
            "producer_id": "oxidns-main",
            "epoch": 4,
            "sequence": 9,
            "operation": "upsert",
            "qname": "www.example.cn",
            "qtype": 1,
            "scope_id": "global",
            "policy_generation": 17,
            "rrset": ["203.0.113.1", "203.0.113.2"],
            "rcode": "NOERROR",
            "remaining_ttl": 60,
            "dnssec_state": "secure",
            "upstream_id": "dot-cn"
        });
        let event: ProjectionEventV2 =
            serde_json::from_value(raw).expect("ProjectionEventV2 must deserialize");
        assert_eq!(event.operation, crate::contracts::ProjectionOp::Upsert);
        assert_eq!(event.rrset.len(), 2);
        assert_eq!(event.policy_generation, 17);
    }

    #[test]
    fn event_outcome_is_json_serialisable_for_the_http_surface() {
        let engine = ProjectionEventEngine::with_noop_sink();
        let event = ProjectionEventV2 {
            version: 2,
            producer_id: "oxidns-main".to_string(),
            epoch: 1,
            sequence: 1,
            operation: crate::contracts::ProjectionOp::Upsert,
            qname: "www.example.cn".to_string(),
            qtype: 1,
            scope_id: "global".to_string(),
            policy_generation: 1,
            rrset: vec!["203.0.113.7".parse().unwrap()],
            rcode: "NOERROR".to_string(),
            remaining_ttl: 30,
            dnssec_state: crate::contracts::DnssecState::Insecure,
            upstream_id: None,
        };
        let outcome = engine.apply(&event);
        let json = serde_json::to_value(&outcome).expect("outcome serialises");
        assert_eq!(json["outcome"], "applied");
        assert_eq!(json["qname"], "www.example.cn");
    }

    #[test]
    fn m1_projection_v2_invalidation_clears_seqlock_arena_l1() {
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (_layout_keep, view) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut init = layout.assume_init();
            init.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            init.hdr.version = 4;
            let raw: *mut crate::arena::Core7ArenaLayout = &mut *init;
            let view = Arc::new(crate::arena::ArenaView::from_raw(raw).unwrap());
            (init, view)
        };
        assert!(view.upsert_dns_l1("www.m1test.cn", "203.0.113.11".parse().unwrap(), 60, 1_000));
        assert!(view.live_dns_l1("www.m1test.cn", 500).is_some());

        let sink: Arc<dyn crate::projection::sink::ArenaL1Sink> =
            Arc::new(crate::projection::sink::ArenaViewL1Sink::new(Arc::clone(&view)));
        let engine = ProjectionEventEngine::new(sink);
        let ev = ProjectionEventV2 {
            version: 2,
            producer_id: "oxidns-main".to_string(),
            epoch: 1,
            sequence: 1,
            operation: crate::contracts::ProjectionOp::Invalidate,
            qname: "WWW.M1TEST.CN.".to_string(),
            qtype: 1,
            scope_id: "global".to_string(),
            policy_generation: 1,
            rrset: vec![],
            rcode: "NOERROR".to_string(),
            remaining_ttl: 0,
            dnssec_state: crate::contracts::DnssecState::Unknown,
            upstream_id: None,
        };
        let outcome = engine.apply(&ev);
        assert_eq!(serde_json::to_value(&outcome).unwrap()["outcome"], "invalidated");
        assert!(view.live_dns_l1("www.m1test.cn", 500).is_none());
    }
}
