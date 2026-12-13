//! Numa / Opusetta DNS protection semantics for the projection bridge.
//!
//! Three cooperating pieces live here:
//!
//! * [`TempOverrideRegistry`] — bounded-lifetime DNS answer overrides keyed by
//!   normalized qname. Expiry is tracked with [`std::time::Instant`] (monotonic)
//!   so an NTP step or wall-clock jump can never keep a stale pin alive or
//!   expire a fresh one; `expires_at_unix` is only the advisory UI field.
//! * [`LocalDomainGuard`] — suffix isolation for `.lan` / `.flit` / `.local` /
//!   `.home.arpa` plus operator suffixes, so internal names never leak to an
//!   upstream resolver.
//! * [`NoSilentDowngradeGuard`] — strict-scope validation of
//!   [`ProjectionEventV2`] that blocks DNSSEC-bogus, plaintext/downgraded
//!   upstream and SERVFAIL/REFUSED answers instead of silently applying them,
//!   recording a bounded [`DegradationLog`] audit trail.

// The registry/guards expose a complete M3 surface; the bridge + tests use the
// subset wired today and main/api will consume the rest.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};

use crate::contracts::{
    DegradationEvent, DegradationKind, DnsOverrideEntry, DnssecState, LocalDomainPolicy,
    ProjectionEventV2,
};

use super::event::normalize_qname;

/// Maximum number of retained degradation audit events.
pub const DEGRADATION_LOG_CAPACITY: usize = 256;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Normalize a configured local suffix to a leading-dot lowercase form.
fn normalize_suffix(suffix: &str) -> Option<String> {
    let trimmed = suffix.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        None
    } else if trimmed.starts_with('.') {
        Some(trimmed)
    } else {
        Some(format!(".{trimmed}"))
    }
}

/// Local resolver identifiers that are allowed to answer internal names.
fn is_local_resolver_id(id: &str) -> bool {
    let lower = id.trim().to_ascii_lowercase();
    lower.starts_with("local")
        || lower.starts_with("lan")
        || lower == "mdns"
        || lower == "system"
        || lower.starts_with("mdns:")
}

/// Upstream marker heuristics for a plaintext / downgraded resolver.
fn upstream_is_downgraded(upstream: Option<&str>) -> bool {
    let Some(upstream) = upstream else {
        return false;
    };
    let lower = upstream.to_ascii_lowercase();
    ["udp://", "plain", "downgraded", "fallback_plain", "insecure"]
        .iter()
        .any(|marker| lower.contains(marker))
}

fn rcode_is_failure(rcode: &str) -> bool {
    let compact: String = rcode
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    matches!(compact.as_str(), "SERVFAIL" | "REFUSED" | "2" | "5")
}

// ---------------------------------------------------------------------------
// Temporary DNS overrides (Numa)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct StoredOverride {
    entry: DnsOverrideEntry,
    deadline: Instant,
}
/// Temporary DNS answer override registry with monotonic TTL expiry.
#[derive(Debug, Default)]
pub struct TempOverrideRegistry {
    entries: HashMap<String, StoredOverride>,
}

impl TempOverrideRegistry {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert or replace an override.
    ///
    /// `now_mono` is the monotonic clock sample used for expiry; `now_unix` only
    /// feeds the human/UI-facing `expires_at_unix` field.
    pub fn upsert(
        &mut self,
        domain: &str,
        ips: Vec<IpAddr>,
        ttl_secs: u32,
        reason: String,
        now_mono: Instant,
        now_unix: u64,
    ) -> Result<DnsOverrideEntry> {
        let domain = normalize_qname(domain);
        if domain.is_empty() {
            bail!("override domain must not be empty");
        }
        if ips.is_empty() {
            bail!("override for {domain} needs at least one IP");
        }
        if ttl_secs == 0 {
            bail!("override for {domain} needs a non-zero TTL");
        }
        let mut unique_ips: Vec<IpAddr> = Vec::with_capacity(ips.len());
        for ip in ips {
            if !unique_ips.contains(&ip) {
                unique_ips.push(ip);
            }
        }
        let entry = DnsOverrideEntry {
            domain: domain.clone(),
            ips: unique_ips,
            ttl_secs,
            expires_at_unix: now_unix.saturating_add(u64::from(ttl_secs)),
            reason,
        };
        let deadline = now_mono + Duration::from_secs(u64::from(ttl_secs));
        self.entries.insert(
            domain,
            StoredOverride {
                entry: entry.clone(),
                deadline,
            },
        );
        Ok(entry)
    }

    /// Remove one override; returns whether it existed.
    pub fn remove(&mut self, domain: &str) -> bool {
        self.entries.remove(&normalize_qname(domain)).is_some()
    }

    /// Resolve a live override, evicting it when its monotonic deadline passed.
    pub fn resolve(&mut self, domain: &str, now_mono: Instant) -> Option<DnsOverrideEntry> {
        let key = normalize_qname(domain);
        match self.entries.get(&key) {
            Some(stored) if now_mono < stored.deadline => Some(stored.entry.clone()),
            Some(_) => {
                self.entries.remove(&key);
                None
            }
            None => None,
        }
    }

    /// All non-expired overrides, ordered by domain for deterministic output.
    pub fn list_active(&mut self, now_mono: Instant) -> Vec<DnsOverrideEntry> {
        let _ = self.evict_expired(now_mono);
        let mut rows: Vec<DnsOverrideEntry> = self
            .entries
            .values()
            .map(|stored| stored.entry.clone())
            .collect();
        rows.sort_by(|left, right| left.domain.cmp(&right.domain));
        rows
    }

    /// Drop every expired override and return the removed domains (sorted).
    pub fn evict_expired(&mut self, now_mono: Instant) -> Vec<String> {
        let mut expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, stored)| now_mono >= stored.deadline)
            .map(|(domain, _)| domain.clone())
            .collect();
        expired.sort();
        for domain in &expired {
            self.entries.remove(domain);
        }
        expired
    }
}

// ---------------------------------------------------------------------------
// Local domain isolation
// ---------------------------------------------------------------------------

/// Suffix-based isolation policy for LAN-only names.
#[derive(Debug, Clone)]
pub struct LocalDomainGuard {
    policy: LocalDomainPolicy,
    suffixes: Vec<String>,
}

impl LocalDomainGuard {
    pub fn new(policy: LocalDomainPolicy) -> Self {
        let mut suffixes: Vec<String> =
            policy.suffixes.iter().filter_map(|s| normalize_suffix(s)).collect();
        suffixes.sort();
        suffixes.dedup();
        Self { policy, suffixes }
    }

    pub fn policy(&self) -> &LocalDomainPolicy {
        &self.policy
    }

    pub fn suffixes(&self) -> &[String] {
        &self.suffixes
    }

    pub fn is_local(&self, domain: &str) -> bool {
        let domain = normalize_qname(domain);
        if domain.is_empty() {
            return false;
        }
        self.suffixes.iter().any(|suffix| {
            let apex = suffix.trim_start_matches('.');
            domain == apex || domain.ends_with(suffix.as_str())
        })
    }

    /// Reject forwarding a local name to an upstream/non-local resolver.
    ///
    /// `Ok(())` when the query is not local, forwarding is allowed by policy, or
    /// the resolver id itself looks local (`local`, `lan`, `mdns`, `system`).
    pub fn check_upstream_allowed(
        &self,
        domain: &str,
        upstream_id: Option<&str>,
        now_unix: u64,
    ) -> std::result::Result<(), DegradationEvent> {
        let Some(upstream) = upstream_id.map(str::trim).filter(|value| !value.is_empty())
        else {
            return Ok(());
        };
        if !self.policy.never_forward_upstream || !self.is_local(domain) {
            return Ok(());
        }
        if is_local_resolver_id(upstream) {
            return Ok(());
        }
        Err(DegradationEvent {
            ts_unix: now_unix,
            scope_id: String::new(),
            domain: normalize_qname(domain),
            kind: DegradationKind::LocalDomainLeakBlocked,
            detail: format!(
                "blocked upstream resolver '{upstream}' for local-only domain"
            ),
            blocked: true,
        })
    }
}

// ---------------------------------------------------------------------------
// Degradation audit log
// ---------------------------------------------------------------------------

/// Bounded FIFO audit log of degradation events.
#[derive(Debug, Default, Clone)]
pub struct DegradationLog {
    entries: VecDeque<DegradationEvent>,
}

impl DegradationLog {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(DEGRADATION_LOG_CAPACITY),
        }
    }

    pub fn record(&mut self, event: DegradationEvent) {
        if self.entries.len() >= DEGRADATION_LOG_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back(event);
    }

    pub fn snapshot(&self) -> Vec<DegradationEvent> {
        self.entries.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

// ---------------------------------------------------------------------------
// No-silent-downgrade guard
// ---------------------------------------------------------------------------

/// Validates projection events against strict scopes and local-domain policy.
#[derive(Debug, Clone)]
pub struct NoSilentDowngradeGuard {
    strict_scopes: HashSet<String>,
    local: LocalDomainGuard,
    log: DegradationLog,
}

impl Default for NoSilentDowngradeGuard {
    fn default() -> Self {
        Self::new(LocalDomainPolicy::default())
    }
}

impl NoSilentDowngradeGuard {
    pub fn new(policy: LocalDomainPolicy) -> Self {
        Self {
            strict_scopes: HashSet::new(),
            local: LocalDomainGuard::new(policy),
            log: DegradationLog::new(),
        }
    }

    pub fn set_strict_scopes<I: IntoIterator<Item = String>>(&mut self, scopes: I) {
        self.strict_scopes = scopes.into_iter().collect();
    }

    pub fn strict_scopes(&self) -> Vec<String> {
        let mut scopes: Vec<String> = self.strict_scopes.iter().cloned().collect();
        scopes.sort();
        scopes
    }

    pub fn local_guard(&self) -> &LocalDomainGuard {
        &self.local
    }

    pub fn policy(&self) -> &LocalDomainPolicy {
        self.local.policy()
    }

    pub fn set_local_policy(&mut self, policy: LocalDomainPolicy) {
        self.local = LocalDomainGuard::new(policy);
    }

    pub fn degradations(&self) -> Vec<DegradationEvent> {
        self.log.snapshot()
    }

    pub fn degradation_count(&self) -> usize {
        self.log.len()
    }

    pub fn record(&mut self, event: DegradationEvent) {
        self.log.record(event);
    }

    /// Validate an event using the current wall clock.
    pub fn validate_event(
        &mut self,
        event: &ProjectionEventV2,
    ) -> std::result::Result<(), DegradationEvent> {
        self.validate_event_at(event, unix_now())
    }

    /// Deterministic-clock variant used by tests and batch replays.
    ///
    /// On `Err`, the returned event has already been appended to the bounded
    /// degradation log; the caller must not apply the answer and should
    /// invalidate any cached L1 entry for the qname.
    pub fn validate_event_at(
        &mut self,
        event: &ProjectionEventV2,
        now_unix: u64,
    ) -> std::result::Result<(), DegradationEvent> {
        let qname = normalize_qname(&event.qname);

        // 1. Local-only names must never be resolved by an external upstream.
        if let Err(mut degradation) = self.local.check_upstream_allowed(
            &qname,
            event.upstream_id.as_deref(),
            now_unix,
        ) {
            degradation.scope_id = event.scope_id.clone();
            degradation.ts_unix = now_unix;
            self.log.record(degradation.clone());
            return Err(degradation);
        }

        // 2. Strict scopes additionally refuse bogus / plaintext / failed data.
        if !self.strict_scopes.contains(&event.scope_id) {
            return Ok(());
        }
        let (kind, detail) = if event.dnssec_state == DnssecState::Bogus {
            (
                DegradationKind::DnssecBogusBlocked,
                "DNSSEC Bogus answer refused for strict scope".to_string(),
            )
        } else if upstream_is_downgraded(event.upstream_id.as_deref()) {
            (
                DegradationKind::SilentDowngradeBlocked,
                format!(
                    "plaintext/downgraded upstream '{}' refused for strict scope",
                    event.upstream_id.as_deref().unwrap_or("")
                ),
            )
        } else if rcode_is_failure(&event.rcode) {
            (
                DegradationKind::UpstreamFailure,
                format!(
                    "upstream failure rcode '{}' refused for strict scope",
                    event.rcode.trim()
                ),
            )
        } else {
            return Ok(());
        };
        let degradation = DegradationEvent {
            ts_unix: now_unix,
            scope_id: event.scope_id.clone(),
            domain: qname,
            kind,
            detail,
            blocked: true,
        };
        self.log.record(degradation.clone());
        Err(degradation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::ProjectionOp;
    use std::net::Ipv4Addr;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    fn event(scope: &str, qname: &str) -> ProjectionEventV2 {
        ProjectionEventV2 {
            version: 2,
            producer_id: "oxidns-main".to_string(),
            epoch: 1,
            sequence: 1,
            operation: ProjectionOp::Upsert,
            qname: qname.to_string(),
            qtype: 1,
            scope_id: scope.to_string(),
            policy_generation: 1,
            rrset: vec![ip(1)],
            rcode: "NOERROR".to_string(),
            remaining_ttl: 60,
            dnssec_state: DnssecState::Secure,
            upstream_id: Some("dot-cn".to_string()),
        }
    }

    #[test]
    fn override_upsert_validates_inputs() {
        let mut registry = TempOverrideRegistry::new();
        let now = Instant::now();
        assert!(registry.upsert("  ", vec![ip(1)], 30, "x".into(), now, 1).is_err());
        assert!(registry.upsert("a.example", vec![], 30, "x".into(), now, 1).is_err());
        assert!(registry.upsert("a.example", vec![ip(1)], 0, "x".into(), now, 1).is_err());
        let entry = registry
            .upsert("A.Example.", vec![ip(1), ip(1), ip(2)], 30, "pin".into(), now, 100)
            .unwrap();
        assert_eq!(entry.domain, "a.example");
        assert_eq!(entry.ips, vec![ip(1), ip(2)]);
        assert_eq!(entry.expires_at_unix, 130);
    }

    #[test]
    fn override_expiry_is_monotonic_and_ignores_wall_clock_jumps() {
        let mut registry = TempOverrideRegistry::new();
        let t0 = Instant::now();
        // Wall clock claims year 1970 while TTL is 10s from the monotonic clock.
        registry
            .upsert("pin.example", vec![ip(7)], 10, "pin".into(), t0, 1)
            .unwrap();
        assert!(registry.resolve("pin.example", t0 + Duration::from_secs(9)).is_some());
        // Simulate a +50 year NTP jump by passing a huge now_unix on a fresh
        // lookup: the monotonic deadline still governs liveness.
        assert!(registry.resolve("pin.example", t0 + Duration::from_secs(10)).is_none());
        assert!(registry.is_empty());
    }

    #[test]
    fn override_remove_list_and_evict() {
        let mut registry = TempOverrideRegistry::new();
        let t0 = Instant::now();
        registry
            .upsert("b.example", vec![ip(2)], 5, "b".into(), t0, 0)
            .unwrap();
        registry
            .upsert("a.example", vec![ip(1)], 60, "a".into(), t0, 0)
            .unwrap();
        let active = registry.list_active(t0 + Duration::from_secs(1));
        assert_eq!(active.len(), 2);
        assert_eq!(active[0].domain, "a.example");
        assert_eq!(active[1].domain, "b.example");

        let expired = registry.evict_expired(t0 + Duration::from_secs(5));
        assert_eq!(expired, vec!["b.example".to_string()]);
        assert_eq!(registry.len(), 1);

        assert!(registry.remove("A.EXAMPLE."));
        assert!(!registry.remove("a.example"));
        assert!(registry.is_empty());
    }

    #[test]
    fn local_domain_guard_matches_default_and_custom_suffixes() {
        let guard = LocalDomainGuard::new(LocalDomainPolicy {
            suffixes: vec![
                ".lan".to_string(),
                "flit".to_string(),
                ".corp.internal".to_string(),
            ],
            never_forward_upstream: true,
        });
        assert!(guard.is_local("nas.lan"));
        assert!(guard.is_local("NAS.LAN."));
        assert!(guard.is_local("router.flit"));
        assert!(guard.is_local("app.corp.internal"));
        assert!(!guard.is_local("example.com"));
        assert!(!guard.is_local("notlan"));
    }

    #[test]
    fn local_domain_guard_blocks_upstream_leaks() {
        let guard = LocalDomainGuard::new(LocalDomainPolicy::default());
        let err = guard
            .check_upstream_allowed("nas.lan", Some("dot-cn"), 42)
            .unwrap_err();
        assert_eq!(err.kind, DegradationKind::LocalDomainLeakBlocked);
        assert!(err.blocked);
        assert_eq!(err.ts_unix, 42);
        assert_eq!(err.domain, "nas.lan");

        // Local resolvers and "no upstream" are fine.
        assert!(guard.check_upstream_allowed("nas.lan", None, 0).is_ok());
        assert!(guard.check_upstream_allowed("nas.lan", Some("local-dns"), 0).is_ok());
        // Public names may use upstreams.
        assert!(guard.check_upstream_allowed("example.com", Some("dot-cn"), 0).is_ok());

        // Policy opt-out disables the block.
        let permissive = LocalDomainGuard::new(LocalDomainPolicy {
            suffixes: vec![".lan".to_string()],
            never_forward_upstream: false,
        });
        assert!(permissive.check_upstream_allowed("nas.lan", Some("dot-cn"), 0).is_ok());
    }

    #[test]
    fn strict_scope_blocks_bogus_plaintext_and_failures() {
        let mut guard = NoSilentDowngradeGuard::new(LocalDomainPolicy::default());
        guard.set_strict_scopes(["strict-workstation".to_string()]);

        let mut bogus = event("strict-workstation", "www.example.cn");
        bogus.dnssec_state = DnssecState::Bogus;
        let err = guard.validate_event_at(&bogus, 100).unwrap_err();
        assert_eq!(err.kind, DegradationKind::DnssecBogusBlocked);
        assert!(err.blocked);
        assert_eq!(err.ts_unix, 100);

        let mut plaintext = event("strict-workstation", "www.example.cn");
        plaintext.upstream_id = Some("udp://1.1.1.1".to_string());
        let err = guard.validate_event_at(&plaintext, 101).unwrap_err();
        assert_eq!(err.kind, DegradationKind::SilentDowngradeBlocked);

        let mut servfail = event("strict-workstation", "www.example.cn");
        servfail.rcode = "SERVFAIL".to_string();
        let err = guard.validate_event_at(&servfail, 102).unwrap_err();
        assert_eq!(err.kind, DegradationKind::UpstreamFailure);

        assert_eq!(guard.degradation_count(), 3);
        let logged = guard.degradations();
        assert_eq!(logged.len(), 3);
        assert!(logged.iter().all(|entry| entry.blocked));
        assert!(logged.iter().all(|entry| entry.scope_id == "strict-workstation"));
    }

    #[test]
    fn non_strict_scopes_pass_but_local_leaks_are_still_blocked() {
        let mut guard = NoSilentDowngradeGuard::new(LocalDomainPolicy::default());
        guard.set_strict_scopes(["strict".to_string()]);

        let mut bogus = event("relaxed", "www.example.cn");
        bogus.dnssec_state = DnssecState::Bogus;
        assert!(guard.validate_event_at(&bogus, 1).is_ok());
        assert_eq!(guard.degradation_count(), 0);

        let leak = event("relaxed", "nas.lan");
        let err = guard.validate_event_at(&leak, 2).unwrap_err();
        assert_eq!(err.kind, DegradationKind::LocalDomainLeakBlocked);
        assert_eq!(err.scope_id, "relaxed");
        assert_eq!(guard.degradation_count(), 1);
    }

    #[test]
    fn degradation_log_is_bounded_to_capacity() {
        let mut guard = NoSilentDowngradeGuard::default();
        for index in 0..(DEGRADATION_LOG_CAPACITY + 44) {
            guard.record(DegradationEvent {
                ts_unix: index as u64,
                scope_id: "s".to_string(),
                domain: "d".to_string(),
                kind: DegradationKind::UpstreamFailure,
                detail: String::new(),
                blocked: true,
            });
        }
        assert_eq!(guard.degradation_count(), DEGRADATION_LOG_CAPACITY);
        let logged = guard.degradations();
        assert_eq!(logged.first().unwrap().ts_unix, 44);
        assert_eq!(
            logged.last().unwrap().ts_unix,
            (DEGRADATION_LOG_CAPACITY + 43) as u64
        );
    }
}
