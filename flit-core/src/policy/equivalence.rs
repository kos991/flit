//! Differential equivalence harness between the compiled `FastPathPlan` and
//! the Honk userspace router.
//!
//! The compiler is only allowed to claim `Direct` / `Block` / `Proxy` for a
//! `(device, destination)` pair when the kernel fast path is provably
//! identical to [`honk_core::routing::Router::route_action`].  Everything else
//! is [`FastPathDecision::Userspace`] and therefore carries no claim.  These
//! helpers make that contract executable: `differential_check` walks a probe
//! matrix and records every case where a *claimed* plan decision disagrees
//! with the Rust adjudication.  A non-empty `deviations` list is a production
//! bug; an `unclaimed` probe is the expected safe fallback for complex rules.

use std::net::{IpAddr, Ipv4Addr};

use honk_core::routing::{ConnectionInfo, Router};

use crate::contracts::{FastPathDecision, FastPathPlan};

use super::compiler::{FastPathDevice, decision_for_outbound, resolve_plan_decision};

/// Transport used by an equivalence probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// One synthetic connection used to compare the plan against the router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivalenceProbe {
    pub device: FastPathDevice,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub transport: Transport,
    /// Ground truth for the kernel CN LPM map, normally derived from the
    /// `geoip:cn` asset that populates the fast path.
    pub dst_in_cn: bool,
}

impl EquivalenceProbe {
    pub fn new(device: FastPathDevice, dst_ip: IpAddr, dst_in_cn: bool) -> Self {
        Self {
            device,
            dst_ip,
            dst_port: 443,
            transport: Transport::Tcp,
            dst_in_cn,
        }
    }

    /// Build the equivalent `ConnectionInfo` for the userspace router.
    pub fn router_connection(&self) -> ConnectionInfo {
        ConnectionInfo {
            domain: None,
            dst_ip: self.dst_ip,
            dst_port: self.dst_port,
            src_ip: self
                .device
                .source_ip
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            src_port: 0,
            protocol: self.transport.as_str(),
            process_name: None,
            mac: self.device.mac.clone(),
            dscp: None,
        }
    }
}

/// A claimed plan decision that disagreed with the Rust router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deviation {
    pub device_key: String,
    pub dst_ip: IpAddr,
    pub plan: FastPathDecision,
    pub router: FastPathDecision,
}

/// Summary of one differential run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EquivalenceReport {
    pub probes: usize,
    /// Probes where the plan made a deterministic kernel claim.
    pub claimed: usize,
    /// Probes deliberately deferred to userspace (no claim).
    pub unclaimed: usize,
    pub deviations: Vec<Deviation>,
}

impl EquivalenceReport {
    pub fn is_zero_deviation(&self) -> bool {
        self.deviations.is_empty()
    }

    pub fn summary(&self) -> String {
        format!(
            "{} probes, {} claimed, {} unclaimed, {} deviations",
            self.probes,
            self.claimed,
            self.unclaimed,
            self.deviations.len()
        )
    }
}

/// Userspace verdict of the Honk router for one probe.
pub fn router_decision(router: &Router, probe: &EquivalenceProbe) -> FastPathDecision {
    let connection = probe.router_connection();
    let (action, _) = router.route_action(&connection);
    decision_for_outbound(&action.outbound)
}

/// Compare the plan against the router over a probe matrix.
pub fn differential_check(
    router: &Router,
    plan: &FastPathPlan,
    probes: &[EquivalenceProbe],
) -> EquivalenceReport {
    let mut report = EquivalenceReport::default();
    for probe in probes {
        report.probes += 1;
        let plan_decision =
            resolve_plan_decision(plan, &probe.device, probe.dst_ip, probe.dst_in_cn);
        let userspace_decision = router_decision(router, probe);
        if plan_decision == FastPathDecision::Userspace {
            report.unclaimed += 1;
            continue;
        }
        report.claimed += 1;
        if plan_decision != userspace_decision {
            report.deviations.push(Deviation {
                device_key: probe.device.device_key.clone(),
                dst_ip: probe.dst_ip,
                plan: plan_decision,
                router: userspace_decision,
            });
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};

    use super::super::compiler::{compile_fast_path_plan, device_overrides};

    fn rule(name: &str, condition: RoutingCondition, outbound: &str) -> RoutingRule {
        RoutingRule {
            name: name.to_string(),
            condition,
            outbound: RoutingOutbound::Simple(outbound.to_string()),
            priority: 0,
            must: false,
            mark: 0,
        }
    }

    fn condition(modify: impl FnOnce(&mut RoutingCondition)) -> RoutingCondition {
        let mut condition = RoutingCondition::default();
        modify(&mut condition);
        condition
    }

    fn device(key: &str, last_octet: u8) -> FastPathDevice {
        FastPathDevice::new(key)
            .with_source_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, last_octet)))
    }

    fn probes(devices: &[FastPathDevice]) -> Vec<EquivalenceProbe> {
        let mut probes = Vec::new();
        for device in devices {
            probes.push(EquivalenceProbe::new(
                device.clone(),
                "1.2.3.4".parse().unwrap(),
                true,
            ));
            probes.push(EquivalenceProbe::new(
                device.clone(),
                "203.0.113.9".parse().unwrap(),
                false,
            ));
        }
        probes
    }

    fn config_device_proxy_and_cn_direct() -> Vec<RoutingRule> {
        vec![
            rule(
                "device-a-proxy",
                condition(|c| c.source_ip = vec!["192.168.1.10/32".into()]),
                "Proxy",
            ),
            rule(
                "cn-direct",
                condition(|c| c.ip = vec!["1.2.0.0/16".into()]),
                "direct",
            ),
        ]
    }

    #[test]
    fn supported_subset_has_zero_deviation_and_device_isolation() {
        let router = Router::new(&config_device_proxy_and_cn_direct(), "Proxy").unwrap();
        let plan = compile_fast_path_plan(&router, 1);
        let device_a = device("device-a", 10);
        let device_b = device("device-b", 11);
        let report = differential_check(&router, &plan, &probes(&[device_a.clone(), device_b.clone()]));

        assert!(
            report.is_zero_deviation(),
            "claimed plan decisions must match the router: {report:?}"
        );
        // A/CN and A/Internet are claimed by the device rule; B/CN by the CN
        // direct rule.  B/Internet is intentionally unclaimed.
        assert_eq!(report.claimed, 3);
        assert_eq!(report.unclaimed, 1);
        assert!(plan.global_cn_lpm_enabled);
        assert_eq!(
            resolve_plan_decision(&plan, &device_b, "1.2.3.4".parse().unwrap(), true),
            FastPathDecision::Direct
        );
        assert!(device_overrides(&plan, &device_b)
            .iter()
            .all(|entry| entry.device_key == super::super::compiler::GLOBAL_DEVICE_KEY));
    }

    #[test]
    fn complex_predicates_fall_back_to_userspace_without_deviation() {
        let rules = vec![
            rule(
                "device-a-domain",
                condition(|c| {
                    c.source_ip = vec!["192.168.1.10/32".into()];
                    c.domain_keyword = vec!["video".into()];
                }),
                "Proxy",
            ),
            rule(
                "device-b-port",
                condition(|c| {
                    c.source_ip = vec!["192.168.1.11/32".into()];
                    c.port = vec!["443".into()];
                }),
                "block",
            ),
            rule(
                "global-process",
                condition(|c| c.process_name = vec!["curl".into()]),
                "Proxy",
            ),
        ];
        let router = Router::new(&rules, "Proxy").unwrap();
        let plan = compile_fast_path_plan(&router, 2);
        assert!(!plan.global_cn_lpm_enabled);
        let report = differential_check(
            &router,
            &plan,
            &probes(&[device("device-a", 10), device("device-b", 11)]),
        );
        assert!(report.is_zero_deviation(), "{report:?}");
        assert_eq!(report.claimed, 0);
        assert_eq!(report.unclaimed, report.probes);
    }

    #[test]
    fn table_driven_differential_matrix() {
        struct Case {
            name: &'static str,
            rules: Vec<RoutingRule>,
            fallback: &'static str,
            expected_global_lpm: bool,
            expected_claimed: usize,
        }

        let cases = vec![
            Case {
                name: "device-only proxy",
                rules: config_device_proxy_and_cn_direct(),
                fallback: "Proxy",
                expected_global_lpm: true,
                expected_claimed: 3,
            },
            Case {
                name: "global tuple rules",
                rules: vec![
                    rule(
                        "block-metadata",
                        condition(|c| c.ip = vec!["169.254.0.0/16".into()]),
                        "block",
                    ),
                    rule(
                        "cn-direct",
                        condition(|c| c.ip = vec!["1.2.0.0/16".into()]),
                        "direct",
                    ),
                ],
                fallback: "Proxy",
                expected_global_lpm: true,
                expected_claimed: 2,
            },
            Case {
                name: "global domain proxy disables lpm",
                rules: vec![
                    rule(
                        "proxy-example",
                        condition(|c| c.domain_suffix = vec!["example.org".into()]),
                        "Proxy",
                    ),
                    rule(
                        "cn-direct",
                        condition(|c| c.ip = vec!["1.2.0.0/16".into()]),
                        "direct",
                    ),
                ],
                fallback: "Proxy",
                expected_global_lpm: false,
                expected_claimed: 2,
            },
            Case {
                name: "direct-only global rules keep lpm",
                rules: vec![
                    rule(
                        "host-direct",
                        condition(|c| c.process_name = vec!["oxidns".into()]),
                        "direct",
                    ),
                    rule(
                        "cn-direct",
                        condition(|c| c.ip = vec!["1.2.0.0/16".into()]),
                        "direct",
                    ),
                ],
                fallback: "Proxy",
                expected_global_lpm: true,
                expected_claimed: 2,
            },
        ];

        let devices = [device("device-a", 10), device("device-b", 11)];
        for case in cases {
            let router = Router::new(&case.rules, case.fallback).unwrap();
            let plan = compile_fast_path_plan(&router, 1);
            assert_eq!(
                plan.global_cn_lpm_enabled, case.expected_global_lpm,
                "case {}: global CN LPM flag",
                case.name
            );
            let report = differential_check(&router, &plan, &probes(&devices));
            assert!(
                report.is_zero_deviation(),
                "case {}: {report:?}",
                case.name
            );
            assert_eq!(
                report.claimed, case.expected_claimed,
                "case {}: claimed count ({})",
                case.name,
                report.summary()
            );
        }
    }

    #[test]
    fn router_decision_maps_outbound_targets() {
        assert_eq!(decision_for_outbound("direct"), FastPathDecision::Direct);
        assert_eq!(decision_for_outbound("DIRECT"), FastPathDecision::Direct);
        assert_eq!(decision_for_outbound("block"), FastPathDecision::Block);
        assert_eq!(decision_for_outbound("proxy"), FastPathDecision::Proxy);
        assert_eq!(decision_for_outbound("MyGroup"), FastPathDecision::Proxy);
        assert_eq!(decision_for_outbound("userspace"), FastPathDecision::Userspace);
    }
}
