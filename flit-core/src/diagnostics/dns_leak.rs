//! DNS leak probe evaluation (Opusetta semantics).
//!
//! The evaluator is evidence-first: with no probe observation it returns
//! `None` rather than pretending the absence of evidence is a clean result.
//! A `Some(false)` claim therefore means "observations exist and none leak".

use std::net::IpAddr;

/// One observed DNS resolver contact from a probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsProbeObservation {
    pub resolver_ip: IpAddr,
    pub resolver_asn: Option<String>,
    pub resolver_country: Option<String>,
    /// Whether the resolver hop is encrypted (DoH/DoT/DoQ).
    pub encrypted: bool,
    /// Whether this resolver is one of the configured/expected upstreams.
    pub expected_upstream: bool,
}

fn asn_matches(observed: Option<&str>, candidates: &[String]) -> bool {
    let Some(observed) = observed else {
        return false;
    };
    let observed = observed.trim();
    candidates.iter().any(|candidate| {
        let candidate = candidate.trim();
        !candidate.is_empty() && candidate.eq_ignore_ascii_case(observed)
    })
}

fn country_expected(observed: Option<&str>, expected: &[String]) -> bool {
    if expected.is_empty() {
        return true;
    }
    let Some(observed) = observed else {
        return false;
    };
    expected
        .iter()
        .any(|country| country.trim().eq_ignore_ascii_case(observed.trim()))
}

/// Detect DNS leaks across a batch of probe observations.
///
/// Returns `(None, notes)` only when `observations` is empty.  Otherwise the
/// boolean says whether any observation leaked: plaintext transport, an
/// unexpected/unconfigured upstream, a resolver owned by the local ISP, or a
/// resolver country outside the expected set all count as leak evidence.
pub fn evaluate_dns_leak(
    observations: &[DnsProbeObservation],
    expected_countries: &[String],
    local_isp_asns: &[String],
) -> (Option<bool>, Vec<String>) {
    if observations.is_empty() {
        return (
            None,
            vec!["no DNS probe observations; leak state unknown".to_string()],
        );
    }

    let mut notes = Vec::new();
    let mut leaked = false;
    for observation in observations {
        let local_isp = asn_matches(observation.resolver_asn.as_deref(), local_isp_asns);
        let wrong_country =
            !country_expected(observation.resolver_country.as_deref(), expected_countries);
        let suspicious_plaintext = !observation.encrypted;
        let unexpected = !observation.expected_upstream;

        if local_isp || wrong_country || suspicious_plaintext || unexpected {
            leaked = true;
            let mut reasons = Vec::new();
            if suspicious_plaintext {
                reasons.push("plaintext");
            }
            if unexpected {
                reasons.push("unexpected upstream");
            }
            if local_isp {
                reasons.push("local ISP resolver");
            }
            if wrong_country {
                reasons.push("unexpected resolver country");
            }
            notes.push(format!(
                "DNS resolver {} leaked ({})",
                observation.resolver_ip,
                reasons.join(", ")
            ));
        } else {
            notes.push(format!(
                "DNS resolver {} is encrypted and expected",
                observation.resolver_ip
            ));
        }
    }
    (Some(leaked), notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn observation(asn: &str, country: &str, encrypted: bool, expected: bool) -> DnsProbeObservation {
        DnsProbeObservation {
            resolver_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
            resolver_asn: Some(asn.to_string()),
            resolver_country: Some(country.to_string()),
            encrypted,
            expected_upstream: expected,
        }
    }

    #[test]
    fn empty_observations_report_unknown_not_clean() {
        let (leaked, notes) = evaluate_dns_leak(&[], &["US".to_string()], &["AS4134".to_string()]);
        assert_eq!(leaked, None);
        assert!(notes.iter().any(|note| note.contains("unknown")));
    }

    #[test]
    fn encrypted_expected_resolver_is_not_a_leak() {
        let observations = vec![observation("AS13335", "US", true, true)];
        let (leaked, _) = evaluate_dns_leak(
            &observations,
            &["US".to_string()],
            &["AS4134".to_string()],
        );
        assert_eq!(leaked, Some(false));
    }

    #[test]
    fn plaintext_local_isp_resolver_is_a_leak() {
        let observations = vec![observation("AS4134", "CN", false, false)];
        let (leaked, notes) = evaluate_dns_leak(
            &observations,
            &["US".to_string()],
            &["AS4134".to_string()],
        );
        assert_eq!(leaked, Some(true));
        assert!(notes.iter().any(|note| note.contains("local ISP")));
        assert!(notes.iter().any(|note| note.contains("plaintext")));
    }

    #[test]
    fn mixed_observations_are_a_leak_if_any_resolver_leaks() {
        let observations = vec![
            observation("AS13335", "US", true, true),
            observation("AS4134", "CN", true, true),
        ];
        let (leaked, notes) = evaluate_dns_leak(
            &observations,
            &["US".to_string()],
            &["AS4134".to_string()],
        );
        assert_eq!(leaked, Some(true));
        assert_eq!(notes.len(), 2);
    }
}
