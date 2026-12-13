//! Dual-stack egress parity evaluation (Opusetta semantics).
//!
//! IPv4 and IPv6 are probed independently; a proxied IPv4 exit paired with a
//! direct/local IPv6 exit is a real leak, not a cosmetic mismatch.  The
//! evaluator never throws away evidence: every branch returns explanatory
//! notes suitable for the panel/`sys/explain` surfaces.

use std::net::IpAddr;

use crate::contracts::DualStackStatus;

/// One observed egress endpoint (IPv4 or IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEndpoint {
    pub ip: IpAddr,
    pub asn: Option<String>,
    pub country: Option<String>,
    pub isp: Option<String>,
}

fn asn_equal(left: &EgressEndpoint, right: &EgressEndpoint) -> bool {
    match (left.asn.as_deref(), right.asn.as_deref()) {
        (Some(left), Some(right)) => left.trim().eq_ignore_ascii_case(right.trim()),
        _ => false,
    }
}

fn country_equal(left: &EgressEndpoint, right: &EgressEndpoint) -> bool {
    match (left.country.as_deref(), right.country.as_deref()) {
        (Some(left), Some(right)) => left.trim().eq_ignore_ascii_case(right.trim()),
        _ => false,
    }
}

fn matches_expected(endpoint: &EgressEndpoint, expected: (&str, &str)) -> bool {
    let (expected_asn, expected_country) = (expected.0.trim(), expected.1.trim());
    let asn_match = !expected_asn.is_empty()
        && endpoint
            .asn
            .as_deref()
            .is_some_and(|asn| asn.trim().eq_ignore_ascii_case(expected_asn));
    let country_match = !expected_country.is_empty()
        && endpoint
            .country
            .as_deref()
            .is_some_and(|country| country.trim().eq_ignore_ascii_case(expected_country));
    asn_match || country_match
}

fn endpoint_label(endpoint: &EgressEndpoint) -> String {
    let asn = endpoint.asn.as_deref().unwrap_or("?");
    let country = endpoint.country.as_deref().unwrap_or("?");
    format!("{} (asn={asn}, country={country})", endpoint.ip)
}

/// Compare the IPv4 and IPv6 exits against each other and, when supplied,
/// against the expected proxy ASN / country.
///
/// * `Consistent` — both families use the same, expected exit.
/// * `Ipv4Only` — no IPv6 exit was observed at all.
/// * `Ipv6Leak` — IPv4 is proxied but IPv6 resolves to a different/local exit.
/// * `SplitExit` — both families exist but disagree with each other or with the
///   expected proxy, without the clear "v4 proxied, v6 direct" leak shape.
/// * `Unknown` — insufficient evidence (empty, or IPv6-only with no expectation).
pub fn evaluate_dual_stack(
    ipv4: Option<&EgressEndpoint>,
    ipv6: Option<&EgressEndpoint>,
    expected_proxy_asn_or_country: Option<(&str, &str)>,
) -> (DualStackStatus, Vec<String>) {
    let expected = expected_proxy_asn_or_country
        .filter(|(asn, country)| !asn.trim().is_empty() || !country.trim().is_empty());
    let mut notes = Vec::new();
    match (ipv4, ipv6) {
        (None, None) => {
            notes.push("no IPv4 or IPv6 egress probe result".to_string());
            (DualStackStatus::Unknown, notes)
        }
        (Some(v4), None) => {
            notes.push(format!(
                "IPv4 exit {} observed but no IPv6 exit evidence",
                endpoint_label(v4)
            ));
            (DualStackStatus::Ipv4Only, notes)
        }
        (None, Some(v6)) => match expected {
            Some(expected) if !matches_expected(v6, expected) => {
                notes.push(format!(
                    "IPv6-only exit {} does not match the expected proxy asn/country",
                    endpoint_label(v6)
                ));
                (DualStackStatus::Ipv6Leak, notes)
            }
            _ => {
                notes.push(format!(
                    "IPv6 exit {} observed without an IPv4 counterpart",
                    endpoint_label(v6)
                ));
                (DualStackStatus::Unknown, notes)
            }
        },
        (Some(v4), Some(v6)) => {
            if asn_equal(v4, v6) && country_equal(v4, v6) {
                notes.push(format!(
                    "IPv4 and IPv6 exits agree: {}",
                    endpoint_label(v4)
                ));
                return (DualStackStatus::Consistent, notes);
            }
            match expected {
                Some(expected) => {
                    let v4_ok = matches_expected(v4, expected);
                    let v6_ok = matches_expected(v6, expected);
                    if v4_ok && !v6_ok {
                        notes.push(format!(
                            "IPv4 exit {} matches the expected proxy but IPv6 exit {} leaks to a different/local exit",
                            endpoint_label(v4),
                            endpoint_label(v6)
                        ));
                        (DualStackStatus::Ipv6Leak, notes)
                    } else if !v4_ok && v6_ok {
                        notes.push(format!(
                            "IPv6 exit {} matches the expected proxy while IPv4 exit {} does not",
                            endpoint_label(v6),
                            endpoint_label(v4)
                        ));
                        (DualStackStatus::SplitExit, notes)
                    } else if !v4_ok && !v6_ok {
                        notes.push(format!(
                            "neither exit matches the expected proxy: IPv4 {}, IPv6 {}",
                            endpoint_label(v4),
                            endpoint_label(v6)
                        ));
                        (DualStackStatus::SplitExit, notes)
                    } else {
                        notes.push(
                            "both exits match the expected proxy asn/country".to_string()
                        );
                        (DualStackStatus::Consistent, notes)
                    }
                }
                None => {
                    notes.push(format!(
                        "IPv4 exit {} and IPv6 exit {} disagree (split egress)",
                        endpoint_label(v4),
                        endpoint_label(v6)
                    ));
                    (DualStackStatus::SplitExit, notes)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(asn: &str, country: &str) -> EgressEndpoint {
        EgressEndpoint {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            asn: Some(asn.to_string()),
            country: Some(country.to_string()),
            isp: Some("ProxyNet".to_string()),
        }
    }

    fn v6(asn: &str, country: &str) -> EgressEndpoint {
        EgressEndpoint {
            ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
            asn: Some(asn.to_string()),
            country: Some(country.to_string()),
            isp: Some("LastMile".to_string()),
        }
    }

    #[test]
    fn consistent_when_both_families_share_the_expected_exit() {
        let (status, notes) = evaluate_dual_stack(
            Some(&v4("AS13335", "US")),
            Some(&v6("AS13335", "US")),
            Some(("AS13335", "US")),
        );
        assert_eq!(status, DualStackStatus::Consistent);
        assert!(notes.iter().any(|note| note.contains("agree")));
    }

    #[test]
    fn ipv6_leak_when_v6_bypasses_the_proxied_v4_exit() {
        let (status, notes) = evaluate_dual_stack(
            Some(&v4("AS13335", "US")),
            Some(&v6("AS4134", "CN")),
            Some(("AS13335", "US")),
        );
        assert_eq!(status, DualStackStatus::Ipv6Leak);
        assert!(notes.iter().any(|note| note.contains("leaks")));
    }

    #[test]
    fn split_exit_when_families_disagree_without_a_clear_leak_shape() {
        let (status, notes) = evaluate_dual_stack(
            Some(&v4("AS100", "US")),
            Some(&v6("AS200", "JP")),
            None,
        );
        assert_eq!(status, DualStackStatus::SplitExit);
        assert!(notes.iter().any(|note| note.contains("split")));

        let (status, _) = evaluate_dual_stack(
            Some(&v4("AS100", "US")),
            Some(&v6("AS200", "JP")),
            Some(("AS999", "DE")),
        );
        assert_eq!(status, DualStackStatus::SplitExit);

        let (status, _) = evaluate_dual_stack(
            Some(&v4("AS100", "US")),
            Some(&v6("AS200", "JP")),
            Some(("AS100", "")),
        );
        // IPv4 matches, IPv6 does not -> the clear leak shape.
        assert_eq!(status, DualStackStatus::Ipv6Leak);
    }

    #[test]
    fn ipv4_only_and_unknown_states() {
        let (status, notes) = evaluate_dual_stack(Some(&v4("AS13335", "US")), None, None);
        assert_eq!(status, DualStackStatus::Ipv4Only);
        assert!(notes.iter().any(|note| note.contains("no IPv6")));

        let (status, notes) = evaluate_dual_stack(None, None, None);
        assert_eq!(status, DualStackStatus::Unknown);
        assert!(!notes.is_empty());

        let (status, _) = evaluate_dual_stack(None, Some(&v6("AS13335", "US")), None);
        assert_eq!(status, DualStackStatus::Unknown);
    }
}
