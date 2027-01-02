//! Loopback-only :9526 OxiDNS -> bpf_arena zero-copy projection bridge + 168h snapshot persistence.
//!
//! 100% wire-compatible with OxiDNS's existing `http_request` projection plugin:
//!   POST /projection  -> writes directly into mmap()'d bpf_arena (proj + L1 DNS cache)
//!   GET  /lookup      -> inspects active projection & L1 cache state
//!   GET  /stats       -> returns live zero-copy counters from bpf_arena header
//!   GET  /health      -> liveness probe

// Re-exports are the M1/M2 integration surface; the binary crate itself only
// exercises most of them through tests until `main.rs` wires the UDS listener.
#![allow(unused_imports)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::arena::{
    ArenaView, CORE7_OUT_DIRECT, CORE7_OUT_PROXY_BASE, DomainRegistrySnapshot, SnapshotRecord,
};
use crate::contracts::{
    DegradationEvent, DnsOverrideEntry, LocalDomainPolicy, ProjectionEventV2,
};
use crate::geodata::{CnDomainMatcher, Ipv4Cidr};

pub mod event;
pub mod overrides;
pub mod sink;
pub mod uds;
pub mod wire;

pub use event::{
    AppliedAnswer, CachedAnswer, EventOutcome, EventStats, IgnoreReason, Invalidation,
    InvalidateReason, ProducerCursor, ProjectionEventEngine, RcodeClass, StaleReason,
    classify_rcode, normalize_qname,
};
pub use overrides::{
    DEGRADATION_LOG_CAPACITY, DegradationLog, LocalDomainGuard, NoSilentDowngradeGuard,
    TempOverrideRegistry,
};
pub use sink::{ArenaL1Sink, ArenaViewL1Sink, NoopL1Sink};
pub use uds::{serve_uds, serve_uds_listener};
pub use wire::{
    DecodedFrame, FRAME_FLAG_ACK, FRAME_FLAG_BATCH, FRAME_HEADER_LEN, FrameHeader,
    MAX_FRAME_PAYLOAD, WireError, crc32_ieee, decode_event, decode_events, decode_frame,
    encode_event, encode_event_frame, encode_events, encode_events_frame, encode_payload,
};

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

/// Upper bound for in-kernel eBPF L1 DNS A-record cache TTL so backgrounded
/// mobile apps stay warm beyond 60s without pinning stale CDN records for hours.
const L1_DNS_MAX_TTL_SECS: u32 = 300;

/// Conversion from a measured duration to integer microseconds.
///
/// `Instant` granularity on the platforms Flit targets can round a sub-microsecond
/// operation down to `0`; clamping to `1` keeps "samples observed but average
/// rounds to zero" from masquerading as "no samples at all" in `/stats`.
fn elapsed_us(elapsed: Duration) -> u64 {
    elapsed.as_micros().clamp(1, u128::from(u64::MAX)) as u64
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// Real projection work latency accumulated by [`ProjectionBridge`].
///
/// There is deliberately no stored `avg` field: averages are derived from the
/// integer microsecond sum and sample count on read, and are `None` until at
/// least one real observation exists.  This is what lets `/stats` emit JSON
/// `null` instead of a fabricated `0.0` at boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProjectionLatencyStats {
    pub apply_samples: u64,
    pub apply_total_us: u64,
    pub lookup_samples: u64,
    pub lookup_total_us: u64,
    pub uds_frames_ok: u64,
    pub uds_frames_err: u64,
    pub uds_events_applied: u64,
    pub uds_apply_samples: u64,
    pub uds_apply_total_us: u64,
}

impl ProjectionLatencyStats {
    /// Mean event-apply + lookup handling time in milliseconds.
    pub fn avg_latency_ms(&self) -> Option<f64> {
        let samples = self.apply_samples + self.lookup_samples;
        (samples > 0).then(|| {
            let total_us = self.apply_total_us + self.lookup_total_us;
            total_us as f64 / samples as f64 / 1000.0
        })
    }

    /// Mean per-event apply time observed on the UDS transport, microseconds.
    pub fn avg_apply_us(&self) -> Option<f64> {
        (self.uds_apply_samples > 0).then(|| {
            self.uds_apply_total_us as f64 / self.uds_apply_samples as f64
        })
    }
}

fn is_cn_or_private_ip(ip: IpAddr, cidrs: &[Ipv4Cidr]) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
            {
                return true;
            }
            let addr = u32::from(v4);
            cidrs.iter().any(|c| {
                let mask = if c.prefix == 0 {
                    0
                } else if c.prefix >= 32 {
                    !0u32
                } else {
                    !0u32 << (32 - c.prefix)
                };
                (addr & mask) == (u32::from(c.ip) & mask)
            })
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

pub struct ProjectionBridge {
    arena: Arc<ArenaView>,
    snapshot_path: PathBuf,
    cn_domains: Option<Arc<CnDomainMatcher>>,
    cn_cidrs: Option<Arc<Vec<Ipv4Cidr>>>,
    on_overseas_projection: Option<Arc<dyn Fn() + Send + Sync>>,
    records: RwLock<HashMap<IpAddr, DnsAssociations>>,
    events: Arc<ProjectionEventEngine>,
    overrides: Mutex<TempOverrideRegistry>,
    guard: Mutex<NoSilentDowngradeGuard>,
    requests: AtomicU64,
    injected_ips: AtomicU64,
    seeded_domains: AtomicU64,
    seeded_ips: AtomicU64,
    errors: AtomicU64,
    apply_latency_samples: AtomicU64,
    apply_latency_us: AtomicU64,
    lookup_latency_samples: AtomicU64,
    lookup_latency_us: AtomicU64,
    uds_frames_ok: AtomicU64,
    uds_frames_err: AtomicU64,
    uds_events_applied: AtomicU64,
    uds_apply_samples: AtomicU64,
    uds_apply_us: AtomicU64,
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
            cn_cidrs: None,
            on_overseas_projection: None,
            records: RwLock::new(HashMap::new()),
            events,
            overrides: Mutex::new(TempOverrideRegistry::new()),
            guard: Mutex::new(NoSilentDowngradeGuard::new(LocalDomainPolicy::default())),
            requests: AtomicU64::new(0),
            injected_ips: AtomicU64::new(0),
            seeded_domains: AtomicU64::new(0),
            seeded_ips: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            apply_latency_samples: AtomicU64::new(0),
            apply_latency_us: AtomicU64::new(0),
            lookup_latency_samples: AtomicU64::new(0),
            lookup_latency_us: AtomicU64::new(0),
            uds_frames_ok: AtomicU64::new(0),
            uds_frames_err: AtomicU64::new(0),
            uds_events_applied: AtomicU64::new(0),
            uds_apply_samples: AtomicU64::new(0),
            uds_apply_us: AtomicU64::new(0),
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
    ///
    /// The event is first screened by [`NoSilentDowngradeGuard`]: local-only
    /// names sent to an upstream resolver and (for strict scopes) DNSSEC-bogus,
    /// plaintext/downgraded or failed upstream answers are refused, audited in
    /// the bounded degradation log and their L1 pin is revoked instead of being
    /// applied silently.
    pub fn apply_event(&self, event: &ProjectionEventV2) -> EventOutcome {
        let started = Instant::now();
        let blocked = {
            let mut guard = self.guard.lock().unwrap();
            guard.validate_event(event).err()
        };
        if let Some(degradation) = blocked {
            let qname = normalize_qname(&event.qname);
            self.events.invalidate_cached_domain(&qname);
            self.errors.fetch_add(1, Ordering::Relaxed);
            self.record_apply_latency(started.elapsed());
            let _ = degradation;
            return EventOutcome::Ignored {
                qname,
                reason: IgnoreReason::DegradationBlocked,
            };
        }

        let outcome = self.events.apply(event);
        match &outcome {
            EventOutcome::Applied(applied) => {
                self.project_applied(applied);
            }
            EventOutcome::Invalidated(invalidation) => {
                let mut guard = self.records.write().unwrap();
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
        self.record_apply_latency(started.elapsed());
        outcome
    }

    /// Active temporary DNS override for `domain`, if any (evicts on read).
    fn active_override(&self, domain: &str) -> Option<DnsOverrideEntry> {
        self.overrides
            .lock()
            .unwrap()
            .resolve(domain, Instant::now())
    }

    /// Install a temporary DNS answer override (Numa semantics) and pin the
    /// in-kernel L1 A-record to its first IPv4.
    pub fn add_override(
        &self,
        domain: &str,
        ips: Vec<IpAddr>,
        ttl_secs: u32,
        reason: String,
    ) -> anyhow::Result<DnsOverrideEntry> {
        let now_mono = Instant::now();
        let now_unix = unix_now();
        let entry = self.overrides.lock().unwrap().upsert(
            domain,
            ips,
            ttl_secs,
            reason,
            now_mono,
            now_unix,
        )?;
        // Keep the existing CDN-safe L1 ceiling while the registry observes the
        // full requested TTL (so a long override is not silently shortened).
        let l1_ttl = entry.ttl_secs.min(L1_DNS_MAX_TTL_SECS);
        if let Some(IpAddr::V4(ip4)) = entry.ips.iter().find(|ip| ip.is_ipv4()) {
            let expires = monotonic_now_ns().saturating_add(u64::from(l1_ttl) * 1_000_000_000);
            self.arena.upsert_dns_l1(&entry.domain, *ip4, l1_ttl, expires);
        } else {
            // IPv6-only override cannot live in the A-record L1 slot; make sure
            // a pin from a previous override does not linger.
            self.arena.invalidate_l1_dns(&entry.domain);
        }
        Ok(entry)
    }

    /// Remove a temporary override and revoke its L1 pin.
    pub fn remove_override(&self, domain: &str) -> bool {
        let removed = self.overrides.lock().unwrap().remove(domain);
        self.arena.invalidate_l1_dns(domain);
        removed
    }

    /// Currently live overrides ordered by domain.
    pub fn list_overrides(&self) -> Vec<DnsOverrideEntry> {
        self.overrides
            .lock()
            .unwrap()
            .list_active(Instant::now())
    }

    /// Evict expired overrides and revoke their L1 pins.
    pub fn evict_expired_overrides(&self) -> Vec<String> {
        let expired = self
            .overrides
            .lock()
            .unwrap()
            .evict_expired(Instant::now());
        for domain in &expired {
            self.arena.invalidate_l1_dns(domain);
        }
        expired
    }

    /// Bounded audit log of blocked downgrades / local-domain leaks.
    pub fn list_degradations(&self) -> Vec<DegradationEvent> {
        self.guard.lock().unwrap().degradations()
    }

    /// Replace the strict-DNS scope set (per-device `strict_dns`).
    pub fn set_strict_dns_scopes<I: IntoIterator<Item = String>>(&self, scopes: I) {
        self.guard.lock().unwrap().set_strict_scopes(scopes);
    }

    /// Replace the local-domain isolation policy.
    pub fn set_local_domain_policy(&self, policy: LocalDomainPolicy) {
        self.guard.lock().unwrap().set_local_policy(policy);
    }

    /// Accumulate the real per-event apply latency for one observation.
    fn record_apply_latency(&self, elapsed: Duration) {
        self.apply_latency_us
            .fetch_add(elapsed_us(elapsed), Ordering::Relaxed);
        self.apply_latency_samples.fetch_add(1, Ordering::Relaxed);
    }

    fn record_lookup_latency(&self, elapsed: Duration) {
        self.lookup_latency_us
            .fetch_add(elapsed_us(elapsed), Ordering::Relaxed);
        self.lookup_latency_samples.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot of all real latency/transport counters (no fabricated values).
    pub fn latency_stats(&self) -> ProjectionLatencyStats {
        ProjectionLatencyStats {
            apply_samples: self.apply_latency_samples.load(Ordering::Relaxed),
            apply_total_us: self.apply_latency_us.load(Ordering::Relaxed),
            lookup_samples: self.lookup_latency_samples.load(Ordering::Relaxed),
            lookup_total_us: self.lookup_latency_us.load(Ordering::Relaxed),
            uds_frames_ok: self.uds_frames_ok.load(Ordering::Relaxed),
            uds_frames_err: self.uds_frames_err.load(Ordering::Relaxed),
            uds_events_applied: self.uds_events_applied.load(Ordering::Relaxed),
            uds_apply_samples: self.uds_apply_samples.load(Ordering::Relaxed),
            uds_apply_total_us: self.uds_apply_us.load(Ordering::Relaxed),
        }
    }

    /// Record one decoded UDS frame outcome (`true` = ok, `false` = protocol error).
    pub(crate) fn record_uds_frame(&self, ok: bool) {
        if ok {
            self.uds_frames_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.uds_frames_err.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record one UDS event application: latency plus applied/not-applied split.
    pub(crate) fn record_uds_apply(&self, elapsed: Duration, applied: bool) {
        self.uds_apply_us
            .fetch_add(elapsed_us(elapsed), Ordering::Relaxed);
        self.uds_apply_samples.fetch_add(1, Ordering::Relaxed);
        if applied {
            self.uds_events_applied.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The complete `/stats` document.
    ///
    /// `avg_latency_ms` and `uds.avg_apply_us` are `null` until a real sample
    /// exists, so `flit/src/panel/sysapi.rs` never renders a fabricated `0.0`.
    pub fn stats_json(&self) -> serde_json::Value {
        let hdr = self.arena.header();
        let rec_cnt = self.records.read().unwrap().len() as u64;
        let reqs = self.requests.load(Ordering::Relaxed);
        let inj = self.injected_ips.load(Ordering::Relaxed).max(rec_cnt);
        let sdom = self.seeded_domains.load(Ordering::Relaxed);
        let sips = self.seeded_ips.load(Ordering::Relaxed);
        let errs = self.errors.load(Ordering::Relaxed);
        let v2 = self.events.stats();
        let latency = self.latency_stats();
        let override_count = self.overrides.lock().unwrap().len();
        let degradation_count = self.guard.lock().unwrap().degradation_count();
        let avg_latency_ms = latency.avg_latency_ms().map(round3);
        let avg_apply_us = latency.avg_apply_us().map(round3);
        serde_json::json!({
            "engine": "flit-core",
            "datapath_ready": hdr.datapath_ready != 0,
            "generation": hdr.generation,
            "requests": reqs,
            "injected_ips": inj,
            "seeded_domains": sdom,
            "seeded_ips": sips,
            "errors": errs,
            "records": rec_cnt,
            // Real measured mean of event-apply + lookup handling, or null.
            "avg_latency_ms": avg_latency_ms,
            "uds": {
                "frames_ok": latency.uds_frames_ok,
                "frames_err": latency.uds_frames_err,
                "events_applied": latency.uds_events_applied,
                "avg_apply_us": avg_apply_us,
            },
            "dns_overrides": {
                "active": override_count,
            },
            "degradations": {
                "count": degradation_count,
            },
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
    }

    fn project_applied(&self, applied: &AppliedAnswer) {
        let now_unix = unix_now();
        let ttl_secs = applied.remaining_ttl.min(7200);
        // A live temporary override owns the L1 slot: a random upstream answer
        // must not silently unpin an operator/Numa override.
        let pinned = self.active_override(&applied.qname).is_some();
        let mut any_overseas = false;
        let mut guard = self.records.write().unwrap();
        for ip in &applied.rrset {
            let outbound_id = self.outbound_for(&applied.qname, *ip);
            any_overseas |= outbound_id == CORE7_OUT_PROXY_BASE;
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
        if !pinned
            && applied.scope_id == "global"
            && let Some(IpAddr::V4(ip4)) = applied.rrset.iter().find(|ip| ip.is_ipv4())
        {
            let l1_ttl = ttl_secs.min(L1_DNS_MAX_TTL_SECS);
            let expires = monotonic_now_ns().saturating_add(u64::from(l1_ttl) * 1_000_000_000);
            self.arena.upsert_dns_l1(&applied.qname, *ip4, l1_ttl, expires);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.injected_ips.fetch_add(applied.rrset.len() as u64, Ordering::Relaxed);
        if any_overseas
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

    pub fn with_cn_cidrs(mut self, cidrs: Arc<Vec<Ipv4Cidr>>) -> Self {
        self.cn_cidrs = Some(cidrs);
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
            let mut records = self.records.write().unwrap();
            for mut rec in snap.records {
                if remaining_ttl(&rec, now) > 0 && let Ok(ip) = rec.ip4.parse() {
                    rec.outbound_id = self.outbound_for(&rec.domain, ip);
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
        let records = self.records.read().unwrap();
        unique_domain(records.get(&ip)?.values(), unix_now()).map(str::to_owned)
    }

    fn publish(&self, ip: Ipv4Addr, associations: &DnsAssociations, now: u64) {
        let live = || associations.values().filter(|rec| remaining_ttl(rec, now) > 0);
        let ttl = live().map(|rec| remaining_ttl(rec, now)).min().unwrap_or(0);
        let domain = unique_domain(live(), now);
        let direct = live().next().is_some()
            && live().all(|rec| rec.scope == "global" && rec.outbound_id == CORE7_OUT_DIRECT);
        let action = if direct { CORE7_OUT_DIRECT } else { CORE7_OUT_PROXY_BASE };
        let expires = monotonic_now_ns().saturating_add(ttl * 1_000_000_000);
        self.arena.upsert_projection(ip, domain.unwrap_or_default(), action, 0, expires);
    }

    fn outbound_for(&self, domain: &str, ip: IpAddr) -> u16 {
        if let Some(cidrs) = self.cn_cidrs.as_deref() {
            return if is_cn_or_private_ip(ip, cidrs) {
                CORE7_OUT_DIRECT
            } else {
                CORE7_OUT_PROXY_BASE
            };
        }
        if self.cn_domains.as_ref().is_some_and(|matcher| matcher.matches(domain)) {
            CORE7_OUT_DIRECT
        } else {
            CORE7_OUT_PROXY_BASE
        }
    }

    fn snapshot_records_for_persist(&self) -> Vec<SnapshotRecord> {
        let now = unix_now();
        let (snapshot, has_expired) = {
            let records = self.records.read().unwrap();
            let mut has_expired = false;
            let mut out = Vec::new();
            for associations in records.values() {
                for record in associations.values() {
                    if remaining_ttl(record, now) > 0 {
                        out.push(record.clone());
                    } else {
                        has_expired = true;
                    }
                }
            }
            (out, has_expired)
        };
        if has_expired {
            let mut records = self.records.write().unwrap();
            records.retain(|_, associations| {
                associations.retain(|_, record| remaining_ttl(record, now) > 0);
                !associations.is_empty()
            });
        }
        snapshot
    }

    pub fn persist(&self) {
        let snapshot = self.snapshot_records_for_persist();
        let _ = ArenaView::save_snapshot(&self.snapshot_path, &snapshot);
    }

    pub async fn persist_async(&self) {
        let snapshot = self.snapshot_records_for_persist();
        let path = self.snapshot_path.clone();
        let _ = tokio::task::spawn_blocking(move || ArenaView::save_snapshot(&path, &snapshot)).await;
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

        // Keep L1 cache bounded to short CDN-safe TTL (<=300s) with monotonic expiry
        // rather than 7200s / never-expiring single-IP pinning.
        let l1_ttl = ttl_secs.min(L1_DNS_MAX_TTL_SECS);
        let l1_expires_ns = monotonic_now_ns().saturating_add(u64::from(l1_ttl) * 1_000_000_000);
        if scope == "global"
            && let Some(IpAddr::V4(ip)) = ips.iter().find(|ip| ip.is_ipv4())
        {
            self.arena.upsert_dns_l1(&domain, *ip, l1_ttl, l1_expires_ns);
        }

        let mut any_overseas = false;
        let mut guard = self.records.write().unwrap();
        for ip in &ips {
            let outbound_id = self.outbound_for(&domain, *ip);
            any_overseas |= outbound_id == CORE7_OUT_PROXY_BASE;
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
        if any_overseas
            && scope == "global"
            && let Some(cb) = &self.on_overseas_projection
        {
            cb();
        }
        ips.len()
    }

    fn lookup(&self, domain: Option<&str>, ip: Option<IpAddr>) -> LookupResponse {
        let started = Instant::now();
        let guard = self.records.read().unwrap();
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
        let response = LookupResponse {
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
        };
        self.record_lookup_latency(started.elapsed());
        response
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
    serve_listener(listener, bridge).await
}

/// Serve an already-bound loopback `TcpListener`.
///
/// Kept separate from [`serve`] so the M2 integration tests can bind
/// `127.0.0.1:0` and compare the HTTP `:9526` main path against the UDS path.
pub async fn serve_listener(
    listener: TcpListener,
    bridge: Arc<ProjectionBridge>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        listener.local_addr()?.ip().is_loopback(),
        "refusing non-loopback projection listener"
    );
    let flush_bridge = Arc::clone(&bridge);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            flush_bridge.persist_async().await;
        }
    });

    let mut last_warn = None;
    loop {
        let (stream, _) = crate::accept_tcp_resilient(&listener, ":9526 projection", &mut last_warn).await?;
        let b = Arc::clone(&bridge);
        tokio::spawn(handle_conn(stream, b));
    }
}

async fn handle_conn(mut stream: TcpStream, bridge: Arc<ProjectionBridge>) {
    let _ = stream.set_nodelay(true);
    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    const MAX_KEEP_ALIVE_REQS: usize = 256;
    const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
    const REQ_TIMEOUT: Duration = Duration::from_secs(2);

    for req_idx in 0..MAX_KEEP_ALIVE_REQS {
        if raw.is_empty() {
            let idle = if req_idx == 0 { REQ_TIMEOUT } else { IDLE_TIMEOUT };
            match tokio::time::timeout(idle, stream.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
            }
        }

        let mut header_end = None;
        let mut content_len = 0usize;
        let mut conn_close = false;
        let mut conn_keep_alive = false;

        let ok = tokio::time::timeout(REQ_TIMEOUT, async {
            loop {
                if raw.len() > 32 * 1024 {
                    return false;
                }
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    if let Ok(hdrs) = std::str::from_utf8(&raw[..pos]) {
                        for line in hdrs.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                let k = k.trim();
                                let v = v.trim();
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.parse().unwrap_or(0);
                                } else if k.eq_ignore_ascii_case("connection") {
                                    if v.eq_ignore_ascii_case("close") {
                                        conn_close = true;
                                    } else if v.eq_ignore_ascii_case("keep-alive") {
                                        conn_keep_alive = true;
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end
                    && raw.len() >= end + content_len
                {
                    return true;
                }
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return false;
                }
                raw.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .unwrap_or(false);

        if !ok {
            return;
        }
        let Some(end) = header_end else { return };
        let req_total = end + content_len;
        let head = std::str::from_utf8(&raw[..end]).unwrap_or("");
        let mut parts = head.lines().next().unwrap_or("").split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let version = parts.next().unwrap_or("HTTP/1.1");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));

        let (status, body) = match (method, path) {
            ("GET", "/stats") | ("GET", "/health") => {
                ("200 OK", bridge.stats_json().to_string())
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
                let slice = &raw[end..raw.len().min(req_total)];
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
                let slice = &raw[end..raw.len().min(req_total)];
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

        let keep_alive = req_idx + 1 < MAX_KEEP_ALIVE_REQS
            && ((version.eq_ignore_ascii_case("HTTP/1.1") && !conn_close)
                || (version.eq_ignore_ascii_case("HTTP/1.0") && conn_keep_alive));
        let conn_hdr = if keep_alive {
            "Connection: keep-alive\r\nKeep-Alive: timeout=30, max=256"
        } else {
            "Connection: close"
        };
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{conn_hdr}\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        raw.drain(..raw.len().min(req_total));
        if !keep_alive {
            return;
        }
    }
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
pub(crate) mod test_support {
    use super::*;

    /// A real [`ProjectionBridge`] backed by a heap-allocated zero-copy arena
    /// fixture, so tests can exercise the exact production wiring
    /// (`ProjectionBridge` -> `ProjectionEventEngine` -> `ArenaViewL1Sink` ->
    /// seqlock Arena) without a kernel `bpf_arena` mapping.
    pub(crate) struct TestBridge {
        pub(crate) bridge: Arc<ProjectionBridge>,
        pub(crate) view: Arc<ArenaView>,
        /// Keeps the arena allocation alive for `view`.
        _layout: Box<crate::arena::Core7ArenaLayout>,
    }

    impl TestBridge {
        pub(crate) fn new() -> Self {
            // Keep the large, all-integer layout off the test thread stack.
            let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
            let (layout, view) = unsafe {
                layout.as_mut_ptr().write_bytes(0, 1);
                let mut layout = layout.assume_init();
                layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
                layout.hdr.version = 4;
                let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
                (layout, view)
            };
            let bridge = Arc::new(ProjectionBridge::new(
                Arc::clone(&view),
                PathBuf::from("/nonexistent/flit-projection-test.snapshot"),
            ));
            Self {
                bridge,
                view,
                _layout: layout,
            }
        }
    }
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

    #[test]
    fn stats_latency_is_null_until_real_work_then_positive() {
        let test = super::test_support::TestBridge::new();
        let stats = test.bridge.stats_json();
        assert!(
            stats["avg_latency_ms"].is_null(),
            "no samples must be null, got {stats}"
        );
        assert!(stats["uds"]["avg_apply_us"].is_null());
        assert_eq!(stats["uds"]["frames_ok"], 0);
        assert_eq!(stats["uds"]["frames_err"], 0);
        assert_eq!(stats["uds"]["events_applied"], 0);

        let event = ProjectionEventV2 {
            version: 2,
            producer_id: "oxidns-main".to_string(),
            epoch: 1,
            sequence: 1,
            operation: crate::contracts::ProjectionOp::Upsert,
            qname: "www.latency.cn".to_string(),
            qtype: 1,
            scope_id: "global".to_string(),
            policy_generation: 1,
            rrset: vec!["203.0.113.50".parse().unwrap()],
            rcode: "NOERROR".to_string(),
            remaining_ttl: 60,
            dnssec_state: crate::contracts::DnssecState::Secure,
            upstream_id: None,
        };
        assert!(matches!(
            test.bridge.apply_event(&event),
            EventOutcome::Applied(_)
        ));
        let stats = test.bridge.stats_json();
        let avg = stats["avg_latency_ms"]
            .as_f64()
            .unwrap_or_else(|| panic!("sample must be numeric, got {stats}"));
        assert!(avg.is_finite() && avg > 0.0, "avg_latency_ms={avg}");

        // Lookup handling is measured too.
        let before = test.bridge.latency_stats().lookup_samples;
        let _ = test.bridge.lookup(Some("www.latency.cn"), None);
        assert_eq!(test.bridge.latency_stats().lookup_samples, before + 1);

        // UDS counters only move through the real UDS recording hooks.
        test.bridge.record_uds_frame(true);
        test.bridge.record_uds_apply(Duration::from_micros(42), true);
        let stats = test.bridge.stats_json();
        assert_eq!(stats["uds"]["frames_ok"], 1);
        assert_eq!(stats["uds"]["frames_err"], 0);
        assert_eq!(stats["uds"]["events_applied"], 1);
        assert_eq!(stats["uds"]["avg_apply_us"].as_f64().unwrap(), 42.0);
    }

    fn v2_event(
        sequence: u64,
        scope: &str,
        qname: &str,
        ips: Vec<IpAddr>,
        upstream: Option<&str>,
    ) -> ProjectionEventV2 {
        ProjectionEventV2 {
            version: 2,
            producer_id: "oxidns-main".to_string(),
            epoch: 1,
            sequence,
            operation: crate::contracts::ProjectionOp::Upsert,
            qname: qname.to_string(),
            qtype: 1,
            scope_id: scope.to_string(),
            policy_generation: 1,
            rrset: ips,
            rcode: "NOERROR".to_string(),
            remaining_ttl: 60,
            dnssec_state: crate::contracts::DnssecState::Secure,
            upstream_id: upstream.map(str::to_string),
        }
    }

    fn l1_ip(view: &ArenaView, domain: &str) -> Option<Ipv4Addr> {
        view.live_dns_l1(domain, monotonic_now_ns())
            .map(|entry| Ipv4Addr::from(entry.ip4_be.to_ne_bytes()))
    }

    #[test]
    fn bridge_override_pins_l1_and_survives_projection_events() {
        let test = super::test_support::TestBridge::new();
        let pinned = Ipv4Addr::new(203, 0, 113, 70);
        let entry = test
            .bridge
            .add_override(
                "PIN.Example.",
                vec![IpAddr::V4(pinned)],
                60,
                "operator pin".to_string(),
            )
            .expect("override");
        assert_eq!(entry.domain, "pin.example");
        assert_eq!(l1_ip(&test.view, "pin.example"), Some(pinned));
        assert_eq!(test.bridge.list_overrides().len(), 1);
        assert_eq!(test.bridge.stats_json()["dns_overrides"]["active"], 1);

        // A regular projection answer must not unpin the override.
        let event = v2_event(
            1,
            "global",
            "pin.example",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 71))],
            Some("dot-cn"),
        );
        assert!(matches!(
            test.bridge.apply_event(&event),
            EventOutcome::Applied(_)
        ));
        assert_eq!(l1_ip(&test.view, "pin.example"), Some(pinned));

        assert!(test.bridge.remove_override("pin.example"));
        assert_eq!(l1_ip(&test.view, "pin.example"), None);
        assert!(test.bridge.list_overrides().is_empty());
        assert!(!test.bridge.remove_override("pin.example"));
    }

    #[test]
    fn bridge_override_expiry_invalidates_a_stale_l1_pin() {
        let test = super::test_support::TestBridge::new();
        let ip = Ipv4Addr::new(203, 0, 113, 72);
        test.bridge
            .add_override(
                "short.example",
                vec![IpAddr::V4(ip)],
                1,
                "one second".to_string(),
            )
            .expect("override");
        // Simulate a long-lived L1 pin that outlives the override registry TTL.
        let long_expiry = monotonic_now_ns() + 60_000_000_000;
        assert!(test.view.upsert_dns_l1("short.example", ip, 60, long_expiry));

        std::thread::sleep(Duration::from_millis(1_100));
        let expired = test.bridge.evict_expired_overrides();
        assert_eq!(expired, vec!["short.example".to_string()]);
        assert_eq!(l1_ip(&test.view, "short.example"), None);
        assert!(test.bridge.list_overrides().is_empty());
    }

    #[test]
    fn bridge_strict_scope_blocks_downgrade_and_invalidates_l1() {
        let test = super::test_support::TestBridge::new();
        test.bridge
            .set_strict_dns_scopes(vec!["strict-workstation".to_string()]);

        let good = v2_event(
            1,
            "global",
            "strict.example",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 73))],
            Some("dot-cn"),
        );
        assert!(matches!(
            test.bridge.apply_event(&good),
            EventOutcome::Applied(_)
        ));
        assert!(l1_ip(&test.view, "strict.example").is_some());

        let mut downgraded = v2_event(
            2,
            "strict-workstation",
            "strict.example",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 74))],
            Some("udp://1.1.1.1"),
        );
        downgraded.rcode = "NOERROR".to_string();
        let outcome = test.bridge.apply_event(&downgraded);
        assert_eq!(
            outcome,
            EventOutcome::Ignored {
                qname: "strict.example".to_string(),
                reason: IgnoreReason::DegradationBlocked,
            }
        );
        assert!(l1_ip(&test.view, "strict.example").is_none());
        assert!(test.bridge.event_engine().domain("strict.example").is_none());

        let events = test.bridge.list_degradations();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].kind,
            crate::contracts::DegradationKind::SilentDowngradeBlocked
        );
        assert!(events[0].blocked);
        assert_eq!(events[0].scope_id, "strict-workstation");
        assert_eq!(test.bridge.stats_json()["degradations"]["count"], 1);

        let mut bogus = v2_event(
            3,
            "strict-workstation",
            "bogus.example",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 75))],
            Some("dot-cn"),
        );
        bogus.dnssec_state = crate::contracts::DnssecState::Bogus;
        assert!(matches!(
            test.bridge.apply_event(&bogus),
            EventOutcome::Ignored { .. }
        ));
        assert_eq!(
            test.bridge.list_degradations().last().unwrap().kind,
            crate::contracts::DegradationKind::DnssecBogusBlocked
        );

        let mut servfail = v2_event(
            4,
            "strict-workstation",
            "fail.example",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 76))],
            Some("dot-cn"),
        );
        servfail.rcode = "SERVFAIL".to_string();
        assert!(matches!(
            test.bridge.apply_event(&servfail),
            EventOutcome::Ignored { .. }
        ));
        assert_eq!(
            test.bridge.list_degradations().last().unwrap().kind,
            crate::contracts::DegradationKind::UpstreamFailure
        );
    }

    #[test]
    fn bridge_blocks_local_domain_upstream_but_allows_local_resolution() {
        let test = super::test_support::TestBridge::new();
        test.bridge
            .set_local_domain_policy(LocalDomainPolicy::default());

        let leak = v2_event(
            1,
            "global",
            "NAS.LAN.",
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
            Some("dot-cn"),
        );
        assert_eq!(
            test.bridge.apply_event(&leak),
            EventOutcome::Ignored {
                qname: "nas.lan".to_string(),
                reason: IgnoreReason::DegradationBlocked,
            }
        );
        let degradation = test.bridge.list_degradations().pop().unwrap();
        assert_eq!(
            degradation.kind,
            crate::contracts::DegradationKind::LocalDomainLeakBlocked
        );
        assert!(!test.bridge.event_engine().domains().iter().any(|row| row.qname == "nas.lan"));

        // Local resolution (no upstream) is allowed and cached normally.
        let local_ok = v2_event(
            2,
            "global",
            "router.flit",
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
            None,
        );
        assert!(matches!(
            test.bridge.apply_event(&local_ok),
            EventOutcome::Applied(_)
        ));
        assert_eq!(test.bridge.list_degradations().len(), 1);
    }

    #[test]
    fn bridge_with_cn_cidrs_routes_by_resolved_ip_instead_of_geosite_cn() {
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (layout, view) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = 4;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        let mut matcher = CnDomainMatcher::default();
        matcher.add_exact("www.gstatic.com");
        let cidrs = Arc::new(vec![Ipv4Cidr {
            ip: Ipv4Addr::new(180, 163, 0, 0),
            prefix: 16,
        }]);
        let bridge = ProjectionBridge::new(
            Arc::clone(&view),
            PathBuf::from("/nonexistent/flit-cn-cidr-test.snapshot"),
        )
        .with_cn_domains(Arc::new(matcher))
        .with_cn_cidrs(cidrs);

        let overseas_ip = Ipv4Addr::new(142, 251, 150, 120);
        let cn_ip = Ipv4Addr::new(180, 163, 151, 34);
        assert_eq!(
            bridge.ingest(&ProjectionPayload {
                qname: Some("www.gstatic.com".to_string()),
                resp_ip: Some(overseas_ip.to_string()),
                ips: Vec::new(),
                rcode: Some("NOERROR".to_string()),
                ttl: Some(60),
                scope: Some("global".to_string()),
            }),
            1
        );
        assert_eq!(
            bridge.ingest(&ProjectionPayload {
                qname: Some("www.gstatic.com".to_string()),
                resp_ip: Some(cn_ip.to_string()),
                ips: Vec::new(),
                rcode: Some("NOERROR".to_string()),
                ttl: Some(60),
                scope: Some("global".to_string()),
            }),
            1
        );

        let now_ns = monotonic_now_ns();
        assert_eq!(
            view.live_projection(overseas_ip, now_ns).unwrap().outbound_id,
            CORE7_OUT_PROXY_BASE
        );
        assert_eq!(
            view.live_projection(cn_ip, now_ns).unwrap().outbound_id,
            CORE7_OUT_DIRECT
        );
        drop(layout);
    }

    #[tokio::test]
    async fn persist_async_writes_valid_snapshot_off_tokio_worker() {
        let dir = tempfile::tempdir().unwrap();
        let snap_path = dir.path().join("projection.snapshot");
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (layout, view) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = 4;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        let bridge = Arc::new(ProjectionBridge::new(Arc::clone(&view), snap_path.clone()));
        assert_eq!(
            bridge.ingest(&ProjectionPayload {
                qname: Some("www.baidu.com".to_string()),
                resp_ip: Some("180.101.49.44".to_string()),
                ips: Vec::new(),
                rcode: Some("NOERROR".to_string()),
                ttl: Some(300),
                scope: Some("global".to_string()),
            }),
            1
        );
        bridge.persist_async().await;
        assert!(snap_path.exists(), "snapshot file must be written by persist_async");

        let bridge2 = ProjectionBridge::new(Arc::clone(&view), snap_path);
        assert_eq!(bridge2.hydrate(), 1);
        assert_eq!(
            bridge2.lookup_domain_by_ip(IpAddr::V4(Ipv4Addr::new(180, 101, 49, 44))).as_deref(),
            Some("www.baidu.com")
        );
        drop(layout);
    }

    #[test]
    fn ingest_populates_dns_l1_for_multi_ip_cdn_rrset() {
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (layout, view) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = 4;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        let bridge = ProjectionBridge::new(
            Arc::clone(&view),
            PathBuf::from("/nonexistent/flit-dns-l1-multi-ip.snapshot"),
        );
        assert_eq!(
            bridge.ingest(&ProjectionPayload {
                qname: Some("www.google.com".to_string()),
                resp_ip: None,
                ips: vec![
                    "142.250.190.4".to_string(),
                    "142.250.190.36".to_string(),
                    "2404:6800:4005:80b::2004".to_string(),
                ],
                rcode: Some("NOERROR".to_string()),
                ttl: Some(300),
                scope: Some("global".to_string()),
            }),
            3
        );
        assert_eq!(
            l1_ip(&view, "www.google.com"),
            Some(Ipv4Addr::new(142, 250, 190, 4))
        );
        drop(layout);
    }

    #[test]
    fn l1_dns_ttl_caps_at_300_seconds() {
        let test = super::test_support::TestBridge::new();
        assert_eq!(
            test.bridge.ingest(&ProjectionPayload {
                qname: Some("ttl180.example.cn".to_string()),
                resp_ip: Some("203.0.113.180".to_string()),
                ips: Vec::new(),
                rcode: Some("NOERROR".to_string()),
                ttl: Some(180),
                scope: Some("global".to_string()),
            }),
            1
        );
        let now_ns = monotonic_now_ns();
        let e180 = test.view.live_dns_l1("ttl180.example.cn", now_ns).unwrap();
        let rem180 = e180.expires_ns.saturating_sub(now_ns) / 1_000_000_000;
        assert!((170..=180).contains(&rem180), "rem180={rem180}");

        assert_eq!(
            test.bridge.ingest(&ProjectionPayload {
                qname: Some("ttl7200.example.cn".to_string()),
                resp_ip: Some("203.0.113.200".to_string()),
                ips: Vec::new(),
                rcode: Some("NOERROR".to_string()),
                ttl: Some(7200),
                scope: Some("global".to_string()),
            }),
            1
        );
        let now_ns = monotonic_now_ns();
        let e7200 = test.view.live_dns_l1("ttl7200.example.cn", now_ns).unwrap();
        let rem7200 = e7200.expires_ns.saturating_sub(now_ns) / 1_000_000_000;
        assert!((290..=300).contains(&rem7200), "rem7200={rem7200}");
    }

    #[test]
    fn publish_keeps_direct_when_multiple_cn_domains_share_ip_and_proxies_on_mixed() {
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (layout, view) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = 4;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        let mut matcher = CnDomainMatcher::default();
        matcher.add_exact("a.example.cn");
        matcher.add_exact("b.example.cn");
        let bridge = ProjectionBridge::new(
            Arc::clone(&view),
            PathBuf::from("/nonexistent/flit-multi-direct.snapshot"),
        )
        .with_cn_domains(Arc::new(matcher));

        let shared_ip = Ipv4Addr::new(180, 163, 10, 20);
        for dom in ["a.example.cn", "b.example.cn"] {
            assert_eq!(
                bridge.ingest(&ProjectionPayload {
                    qname: Some(dom.to_string()),
                    resp_ip: Some(shared_ip.to_string()),
                    ips: Vec::new(),
                    rcode: Some("NOERROR".to_string()),
                    ttl: Some(120),
                    scope: Some("global".to_string()),
                }),
                1
            );
        }
        assert_eq!(
            view.live_projection(shared_ip, monotonic_now_ns())
                .unwrap()
                .outbound_id,
            CORE7_OUT_DIRECT
        );

        assert_eq!(
            bridge.ingest(&ProjectionPayload {
                qname: Some("overseas.example.com".to_string()),
                resp_ip: Some(shared_ip.to_string()),
                ips: Vec::new(),
                rcode: Some("NOERROR".to_string()),
                ttl: Some(120),
                scope: Some("global".to_string()),
            }),
            1
        );
        assert_eq!(
            view.live_projection(shared_ip, monotonic_now_ns())
                .unwrap()
                .outbound_id,
            CORE7_OUT_PROXY_BASE
        );
        drop(layout);
    }

    #[tokio::test]
    async fn http_projection_supports_keep_alive_across_multiple_requests() {
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (layout, view) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = 4;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        let bridge = Arc::new(ProjectionBridge::new(
            Arc::clone(&view),
            PathBuf::from("/nonexistent/flit-keepalive.snapshot"),
        ));
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let srv = tokio::spawn(serve_listener(lis, Arc::clone(&bridge)));

        let mut sock = TcpStream::connect(addr).await.unwrap();
        for (i, ip) in ["1.1.1.1", "8.8.8.8", "9.9.9.9"].into_iter().enumerate() {
            let body = format!(
                "{{\"qname\":\"host{i}.example\",\"resp_ip\":\"{ip}\",\"rcode\":\"NOERROR\",\"ttl\":60}}"
            );
            let req = format!(
                "POST /projection HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(req.as_bytes()).await.unwrap();
            let mut resp = vec![0u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut resp))
                .await
                .expect("keep-alive response must arrive promptly")
                .unwrap();
            let text = std::str::from_utf8(&resp[..n]).unwrap();
            assert!(text.starts_with("HTTP/1.1 200 OK"), "req {i} failed: {text}");
            assert!(
                text.to_ascii_lowercase().contains("connection: keep-alive"),
                "req {i} must return Connection: keep-alive: {text}"
            );
            assert!(text.contains("{\"injected\":1}"), "req {i} body: {text}");
        }
        assert_eq!(bridge.requests.load(Ordering::Relaxed), 3);
        srv.abort();
        drop(layout);
    }
}
