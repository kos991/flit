//! Multi-source egress hygiene evaluation and shared diagnostics cache.
//!
//! The report is deliberately conservative: provider disagreement marks the
//! result as degraded, and `auto_ban_allowed` is a hard `false` invariant.  A
//! single provider — even one reporting `risk_score = 100` — can never trigger
//! an automatic block; only human/panel review can act on such evidence.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::contracts::{
    DualStackStatus, EgressHygieneReport, EgressSourceEvidence,
};

use super::dns_leak::{DnsProbeObservation, evaluate_dns_leak};
use super::dualstack::{EgressEndpoint, evaluate_dual_stack};

/// Cache lifetime of the shared diagnostics report.
pub const DIAGNOSTICS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Aggregate evidence fed into one egress-hygiene evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressHygieneInput {
    /// Independent geo-intelligence providers (`>= 2` enables cross-checking).
    pub sources: Vec<EgressSourceEvidence>,
    pub ipv4: Option<EgressEndpoint>,
    pub ipv6: Option<EgressEndpoint>,
    /// Expected proxy `(asn, country)`.
    pub expected_proxy_asn_or_country: Option<(String, String)>,
    pub dns_observations: Vec<DnsProbeObservation>,
    pub expected_dns_countries: Vec<String>,
    pub local_isp_asns: Vec<String>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn canonical_asn(value: &str) -> String {
    let trimmed = value.trim();
    let without_prefix = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .unwrap_or(trimmed);
    without_prefix.trim().to_ascii_uppercase()
}

fn canonical_country(value: &str) -> String {
    value.trim().to_ascii_uppercase()
}

fn canonical_isp(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn collect_distinct<'a>(values: impl Iterator<Item = &'a str>, canonical: fn(&str) -> String) -> BTreeSet<String> {
    values
        .map(canonical)
        .filter(|value| !value.is_empty())
        .collect()
}

fn cross_check_sources(sources: &[EgressSourceEvidence]) -> (bool, Vec<String>) {
    if sources.is_empty() {
        return (false, vec!["no egress source evidence".to_string()]);
    }
    if sources.len() < 2 {
        return (
            false,
            vec!["only one egress source; multi-source cross-check unavailable".to_string()],
        );
    }
    let asns = collect_distinct(
        sources.iter().filter_map(|source| source.asn.as_deref()),
        canonical_asn,
    );
    let countries = collect_distinct(
        sources.iter().filter_map(|source| source.country.as_deref()),
        canonical_country,
    );
    let isps = collect_distinct(
        sources.iter().filter_map(|source| source.isp.as_deref()),
        canonical_isp,
    );
    let mut fields = Vec::new();
    if asns.len() > 1 {
        fields.push(format!(
            "asn {{{}}}",
            asns.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if countries.len() > 1 {
        fields.push(format!(
            "country {{{}}}",
            countries.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if isps.len() > 1 {
        fields.push(format!(
            "isp {{{}}}",
            isps.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if fields.is_empty() {
        (
            false,
            vec![format!(
                "{} egress sources agree on asn/country/isp",
                sources.len()
            )],
        )
    } else {
        (
            true,
            vec![format!(
                "multi-source disagreement on {}; egress result degraded (auto-ban remains disabled)",
                fields.join(", ")
            )],
        )
    }
}

/// Evaluate one full egress-hygiene report.
///
/// `auto_ban_allowed` is always `false`: the contract forbids single-provider
/// or single-signal automatic bans, regardless of `risk_score`.
pub fn evaluate_egress_hygiene(
    input: &EgressHygieneInput,
    checked_at_unix: u64,
) -> EgressHygieneReport {
    let expected = input
        .expected_proxy_asn_or_country
        .as_ref()
        .map(|(asn, country)| (asn.as_str(), country.as_str()));
    let (dual_stack, dual_notes) =
        evaluate_dual_stack(input.ipv4.as_ref(), input.ipv6.as_ref(), expected);
    let (dns_leak_detected, dns_notes) = evaluate_dns_leak(
        &input.dns_observations,
        &input.expected_dns_countries,
        &input.local_isp_asns,
    );
    let (conflict_degraded, conflict_notes) = cross_check_sources(&input.sources);

    let mut notes = Vec::new();
    notes.extend(dual_notes.into_iter().map(|note| format!("dual_stack: {note}")));
    notes.extend(dns_notes.into_iter().map(|note| format!("dns_leak: {note}")));
    notes.extend(conflict_notes);

    if let Some(score) = input
        .sources
        .iter()
        .filter_map(|source| source.risk_score)
        .max()
        && score >= 80
    {
        notes.push(format!(
            "observed risk score {score} on at least one source; automatic banning stays disabled by contract"
        ));
    }

    EgressHygieneReport {
        checked_at_unix,
        dual_stack,
        ipv4_exit: input.ipv4.as_ref().map(|endpoint| endpoint.ip),
        ipv6_exit: input.ipv6.as_ref().map(|endpoint| endpoint.ip),
        dns_leak_detected,
        sources: input.sources.clone(),
        conflict_degraded,
        // HARD INVARIANT: never allow automatic bans from diagnostics evidence.
        auto_ban_allowed: false,
        notes,
    }
}

#[derive(Debug, Clone)]
struct CachedReport {
    stored_at: Instant,
    report: EgressHygieneReport,
}

/// Process-wide diagnostics engine with a short-lived latest-report cache.
#[derive(Debug, Clone)]
pub struct SharedDiagnosticsEngine {
    cache: Arc<Mutex<Option<CachedReport>>>,
    cache_ttl: Duration,
}

impl Default for SharedDiagnosticsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedDiagnosticsEngine {
    pub fn new() -> Self {
        Self::with_cache_ttl(DIAGNOSTICS_CACHE_TTL)
    }

    pub fn with_cache_ttl(cache_ttl: Duration) -> Self {
        Self {
            cache: Arc::new(Mutex::new(None)),
            cache_ttl,
        }
    }

    pub fn cache_ttl(&self) -> Duration {
        self.cache_ttl
    }

    /// Latest still-fresh report, or `None` when nothing was evaluated yet or
    /// the cached report is older than the configured TTL.
    pub fn latest_report(&self) -> Option<EgressHygieneReport> {
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let cached = cache.as_ref()?;
        (cached.stored_at.elapsed() <= self.cache_ttl).then(|| cached.report.clone())
    }

    /// Evaluate the given evidence and replace the cached report.
    pub fn evaluate_and_cache(&self, input: &EgressHygieneInput) -> EgressHygieneReport {
        let report = evaluate_egress_hygiene(input, unix_now());
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        *cache = Some(CachedReport {
            stored_at: Instant::now(),
            report: report.clone(),
        });
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn v4(asn: &str, country: &str) -> EgressEndpoint {
        EgressEndpoint {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            asn: Some(asn.to_string()),
            country: Some(country.to_string()),
            isp: Some("ProxyNet".to_string()),
        }
    }

    fn v6(asn: &str, country: &str) -> EgressEndpoint {
        EgressEndpoint {
            ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20)),
            asn: Some(asn.to_string()),
            country: Some(country.to_string()),
            isp: Some("LastMile".to_string()),
        }
    }

    fn evidence(source: &str, asn: &str, country: &str, isp: &str, risk: Option<u8>) -> EgressSourceEvidence {
        EgressSourceEvidence {
            source: source.to_string(),
            ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))),
            asn: Some(asn.to_string()),
            country: Some(country.to_string()),
            isp: Some(isp.to_string()),
            risk_score: risk,
        }
    }

    fn conflicting_input() -> EgressHygieneInput {
        EgressHygieneInput {
            sources: vec![
                evidence("ipinfo", "AS13335", "US", "Cloudflare", Some(5)),
                evidence("ipapi", "AS4134", "CN", "ChinaNet", Some(100)),
            ],
            ipv4: Some(v4("AS13335", "US")),
            ipv6: Some(v6("AS4134", "CN")),
            expected_proxy_asn_or_country: Some(("AS13335".to_string(), "US".to_string())),
            dns_observations: vec![DnsProbeObservation {
                resolver_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
                resolver_asn: Some("AS4134".to_string()),
                resolver_country: Some("CN".to_string()),
                encrypted: false,
                expected_upstream: false,
            }],
            expected_dns_countries: vec!["US".to_string()],
            local_isp_asns: vec!["AS4134".to_string()],
        }
    }

    #[test]
    fn multi_source_conflict_degrades_and_never_auto_bans() {
        let report = evaluate_egress_hygiene(&conflicting_input(), 1_797_149_000);
        assert_eq!(report.checked_at_unix, 1_797_149_000);
        assert_eq!(report.dual_stack, DualStackStatus::Ipv6Leak);
        assert_eq!(report.dns_leak_detected, Some(true));
        assert!(report.conflict_degraded);
        assert!(report.notes.iter().any(|note| note.contains("disagreement")));
        assert!(
            report.notes.iter().any(|note| note.contains("risk score 100")),
            "notes: {:?}",
            report.notes
        );
        // HARD INVARIANT even with risk_score == 100 and conflict evidence.
        assert!(!report.auto_ban_allowed);
        assert_eq!(report.sources.len(), 2);
    }

    #[test]
    fn single_source_high_risk_is_reported_but_cannot_auto_ban() {
        let input = EgressHygieneInput {
            sources: vec![evidence("solo", "AS13335", "US", "Cloudflare", Some(100))],
            ipv4: Some(v4("AS13335", "US")),
            ipv6: None,
            ..Default::default()
        };
        let report = evaluate_egress_hygiene(&input, 10);
        assert!(!report.conflict_degraded);
        assert!(!report.auto_ban_allowed);
        assert_eq!(report.dual_stack, DualStackStatus::Ipv4Only);
        assert_eq!(report.dns_leak_detected, None);
        assert!(report.notes.iter().any(|note| note.contains("cross-check unavailable")));
    }

    #[test]
    fn agreeing_sources_are_not_degraded() {
        let input = EgressHygieneInput {
            sources: vec![
                evidence("a", "AS13335", "US", "Cloudflare", Some(1)),
                evidence("b", "as13335", "us", "cloudflare", None),
            ],
            ..Default::default()
        };
        let report = evaluate_egress_hygiene(&input, 11);
        assert!(!report.conflict_degraded);
        assert!(!report.auto_ban_allowed);
        assert!(report.notes.iter().any(|note| note.contains("agree")));
    }

    #[test]
    fn empty_evidence_is_unknown_not_clean() {
        let report = evaluate_egress_hygiene(&EgressHygieneInput::default(), 12);
        assert_eq!(report.dual_stack, DualStackStatus::Unknown);
        assert_eq!(report.dns_leak_detected, None);
        assert!(!report.conflict_degraded);
        assert!(!report.auto_ban_allowed);
        assert!(report.notes.iter().any(|note| note.contains("no egress source")));
    }

    #[test]
    fn shared_engine_caches_and_expires_reports() {
        let engine = SharedDiagnosticsEngine::new();
        assert_eq!(engine.cache_ttl(), DIAGNOSTICS_CACHE_TTL);
        assert!(engine.latest_report().is_none());

        let report = engine.evaluate_and_cache(&conflicting_input());
        assert!(report.checked_at_unix > 1_700_000_000);
        let cached = engine.latest_report().expect("fresh report");
        assert_eq!(cached, report);

        let short = SharedDiagnosticsEngine::with_cache_ttl(Duration::from_millis(0));
        short.evaluate_and_cache(&conflicting_input());
        std::thread::sleep(Duration::from_millis(2));
        assert!(short.latest_report().is_none());
    }
}
