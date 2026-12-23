//! Deterministic per-device / per-CIDR `FastPathPlan` compiler.
//!
//! Input is the public Honk routing IR (`honk_core::routing::{CompiledRoute,
//! CompiledPredicate, ...}`) — no `.dae` re-parser lives here.  Each compiled
//! route is lowered into zero or more [`DeviceFastPathRule`] entries in
//! *compiled route order*, which is the same order
//! [`honk_core::routing::Router::route_action`] evaluates, so the kernel plan
//! reproduces the Rust adjudication for the representable subset.
//!
//! Safety rule: a predicate is only lowered when its kernel meaning is
//! provably identical to the userspace evaluator (source IP / source MAC /
//! destination IP, no negation).  Everything else — domains, geosite, DSCP,
//! process names, ports, protocols, IP version, negated matchers — is
//! *degraded* to [`FastPathDecision::Userspace`] for the affected device
//! instead of guessing.
//!
//! Crucially, a source-scoped rule only ever produces source-scoped
//! overrides.  A single device with a proxy rule therefore leaves
//! `global_cn_lpm_enabled` untouched, so every other device keeps the kernel
//! CN LPM direct fast path.

use std::collections::BTreeSet;
use std::net::IpAddr;

use honk_core::routing::{CompiledPredicate, CompiledRoute, Router};

use crate::contracts::{DeviceFastPathRule, FastPathDecision, FastPathPlan};

/// Synthetic device key for rules that are not source-scoped.
pub const GLOBAL_DEVICE_KEY: &str = "global";
/// Device key prefix for source-CIDR-scoped rules (`cidr:192.168.1.10/32`).
pub const CIDR_DEVICE_PREFIX: &str = "cidr:";
/// Device key prefix for source-MAC-scoped rules (`mac:aa:bb:cc:dd:ee:ff`).
pub const MAC_DEVICE_PREFIX: &str = "mac:";
/// Hard ceiling on emitted overrides; beyond it the plan degrades globally.
pub const MAX_FASTPATH_OVERRIDES: usize = 4096;

/// Identity of one client device for plan resolution and equivalence probes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FastPathDevice {
    /// Caller supplied stable key (often the same `mac:` / `cidr:` spelling the
    /// plan uses, but any label works because matching also inspects `mac` and
    /// `source_ip`).
    pub device_key: String,
    pub mac: Option<String>,
    pub source_ip: Option<IpAddr>,
}

impl FastPathDevice {
    pub fn new(device_key: impl Into<String>) -> Self {
        Self {
            device_key: device_key.into(),
            mac: None,
            source_ip: None,
        }
    }

    pub fn with_source_ip(mut self, source_ip: IpAddr) -> Self {
        self.source_ip = Some(source_ip);
        self
    }

    pub fn with_mac(mut self, mac: impl Into<String>) -> Self {
        self.mac = Some(mac.into());
        self
    }
}

/// Minimal CIDR value used by the plan resolver (no extra dependency needed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiteNet {
    addr: IpAddr,
    prefix: u8,
}

impl LiteNet {
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        let (addr, prefix) = match value.split_once('/') {
            Some((addr, prefix)) => (addr.trim().parse::<IpAddr>().ok()?, prefix.trim().parse::<u8>().ok()?),
            None => {
                let addr = value.parse::<IpAddr>().ok()?;
                let prefix = if addr.is_ipv4() { 32 } else { 128 };
                (addr, prefix)
            }
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Self { addr, prefix })
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(net) & mask) == (u32::from(*ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(net) & mask) == (u128::from(*ip) & mask)
            }
            _ => false,
        }
    }
}

/// Canonical `aa:bb:cc:dd:ee:ff` lowercase MAC.
pub fn normalize_mac(mac: &str) -> Option<String> {
    let stripped: String = mac
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    if stripped.len() != 12 || !stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = (0..12)
        .step_by(2)
        .map(|index| u8::from_str_radix(&stripped[index..index + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    Some(
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn format_mac(bytes: &[u8; 6]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Map a Honk outbound target to a kernel fast-path disposition.
pub fn decision_for_outbound(outbound: &str) -> FastPathDecision {
    let outbound = outbound.trim();
    if outbound.eq_ignore_ascii_case("direct") {
        FastPathDecision::Direct
    } else if outbound.eq_ignore_ascii_case("block") || outbound.eq_ignore_ascii_case("reject") {
        FastPathDecision::Block
    } else if outbound.eq_ignore_ascii_case("userspace") {
        FastPathDecision::Userspace
    } else if outbound.eq_ignore_ascii_case("proxy") {
        FastPathDecision::Proxy
    } else {
        // Group / node name: still a deterministic proxy redirect.
        FastPathDecision::Proxy
    }
}

fn predicate_label(predicate: &CompiledPredicate) -> &'static str {
    match predicate {
        CompiledPredicate::Domain(_) => "domain",
        CompiledPredicate::DestinationIp(_) => "destination_ip",
        CompiledPredicate::SourceIp(_) => "source_ip",
        CompiledPredicate::DestinationPort(_) => "destination_port",
        CompiledPredicate::SourcePort(_) => "source_port",
        CompiledPredicate::Protocol(_) => "protocol",
        CompiledPredicate::IpVersion(_) => "ip_version",
        CompiledPredicate::Dscp(_) => "dscp",
        CompiledPredicate::ProcessName(_) => "process_name",
        CompiledPredicate::Mac(_) => "mac",
    }
}

fn route_reason(route: &CompiledRoute, scope: &str) -> String {
    format!("rule#{}:{}:{scope}", route.id, route.name)
}

fn push_override(overrides: &mut Vec<DeviceFastPathRule>, rule: DeviceFastPathRule) {
    overrides.push(rule);
}

fn overflow_plan(policy_generation: u64) -> FastPathPlan {
    FastPathPlan {
        policy_generation,
        global_cn_lpm_enabled: false,
        per_device_overrides: vec![DeviceFastPathRule {
            device_key: GLOBAL_DEVICE_KEY.to_string(),
            cidr: None,
            decision: Some(FastPathDecision::Userspace),
            reason: "plan_overflow:promote_to_userspace".to_string(),
            qos_tier: 0,
        }],
    }
}

/// Compile the current Honk routing IR generation into a `FastPathPlan`.
///
/// `policy_generation` is the projection/policy generation the plan belongs
/// to; M1 should never install a plan from an older generation.
pub fn compile_fast_path_plan(router: &Router, policy_generation: u64) -> FastPathPlan {
    let mut overrides: Vec<DeviceFastPathRule> = Vec::new();
    let mut global_cn_lpm_enabled = true;

    for route in router.compiled_routes() {
        let decision = decision_for_outbound(&route.action.outbound);
        let mut source_nets: BTreeSet<String> = BTreeSet::new();
        let mut destination_nets: BTreeSet<String> = BTreeSet::new();
        let mut macs: BTreeSet<String> = BTreeSet::new();
        let mut has_source = false;
        let mut has_destination = false;
        let mut has_mac = false;
        let mut unrepresentable: Option<&'static str> = None;

        for condition in &route.conditions {
            if condition.not {
                unrepresentable.get_or_insert("negated_condition");
                continue;
            }
            match &condition.predicate {
                CompiledPredicate::SourceIp(matcher) => {
                    has_source = true;
                    source_nets.extend(matcher.nets().iter().map(ToString::to_string));
                }
                CompiledPredicate::DestinationIp(matcher) => {
                    has_destination = true;
                    destination_nets.extend(matcher.nets().iter().map(ToString::to_string));
                }
                CompiledPredicate::Mac(values) => {
                    has_mac = true;
                    macs.extend(values.iter().map(format_mac));
                }
                other => {
                    unrepresentable.get_or_insert(predicate_label(other));
                }
            }
        }

        // A matcher with no networks can never fire; mirror the userspace
        // evaluator by dropping the route instead of inventing a decision.
        if (has_source && source_nets.is_empty())
            || (has_mac && macs.is_empty())
            || (has_destination && destination_nets.is_empty())
        {
            continue;
        }
        if has_source && has_mac {
            // The plan can express one device identity per entry; matching
            // both a source net and a MAC at once needs userspace.
            unrepresentable.get_or_insert("source_ip+mac");
        }

        if !has_source && !has_mac {
            // ---- Global rule -------------------------------------------------
            if unrepresentable.is_some() {
                if decision != FastPathDecision::Direct {
                    global_cn_lpm_enabled = false;
                }
                continue;
            }
            if !has_destination {
                if decision != FastPathDecision::Direct {
                    // Destination-agnostic global block/proxy: CN LPM would
                    // silently bypass it for every device.
                    global_cn_lpm_enabled = false;
                }
                continue;
            }
            for cidr in &destination_nets {
                push_override(
                    &mut overrides,
                    DeviceFastPathRule {
                        device_key: GLOBAL_DEVICE_KEY.to_string(),
                        cidr: Some(cidr.clone()),
                        decision: Some(decision),
                        reason: route_reason(route, "global_cidr"),
                        qos_tier: 0,
                    },
                );
            }
            continue;
        }

        // ---- Source-scoped rule (device / CIDR / MAC) ----------------------
        let device_keys: Vec<String> = if has_mac {
            macs.iter()
                .map(|mac| format!("{MAC_DEVICE_PREFIX}{mac}"))
                .collect()
        } else {
            source_nets
                .iter()
                .map(|net| format!("{CIDR_DEVICE_PREFIX}{net}"))
                .collect()
        };
        for device_key in device_keys {
            if let Some(predicate) = unrepresentable {
                push_override(
                    &mut overrides,
                    DeviceFastPathRule {
                        device_key,
                        cidr: None,
                        decision: Some(FastPathDecision::Userspace),
                        reason: format!(
                            "{}:userspace({predicate})",
                            route_reason(route, "device")
                        ),
                        qos_tier: 0,
                    },
                );
                continue;
            }
            if !has_destination {
                // Whole-device decision: every destination for this device.
                push_override(
                    &mut overrides,
                    DeviceFastPathRule {
                        device_key,
                        cidr: None,
                        decision: Some(decision),
                        reason: route_reason(route, "device_no_destination"),
                        qos_tier: 0,
                    },
                );
                continue;
            }
            for cidr in &destination_nets {
                push_override(
                    &mut overrides,
                    DeviceFastPathRule {
                        device_key: device_key.clone(),
                        cidr: Some(cidr.clone()),
                        decision: Some(decision),
                        reason: route_reason(route, "device_cidr"),
                        qos_tier: 0,
                    },
                );
            }
        }

        if overrides.len() > MAX_FASTPATH_OVERRIDES {
            return overflow_plan(policy_generation);
        }
    }

    if overrides.len() > MAX_FASTPATH_OVERRIDES {
        return overflow_plan(policy_generation);
    }

    FastPathPlan {
        policy_generation,
        global_cn_lpm_enabled,
        per_device_overrides: overrides,
    }
}

fn override_matches_device(rule: &DeviceFastPathRule, device: &FastPathDevice) -> bool {
    if rule.device_key == GLOBAL_DEVICE_KEY || rule.device_key == device.device_key {
        return true;
    }
    if let Some(mac) = rule.device_key.strip_prefix(MAC_DEVICE_PREFIX) {
        return device.mac.as_deref().and_then(normalize_mac).as_deref() == Some(mac);
    }
    if let Some(cidr) = rule.device_key.strip_prefix(CIDR_DEVICE_PREFIX) {
        return device
            .source_ip
            .is_some_and(|source| LiteNet::parse(cidr).is_some_and(|net| net.contains(&source)));
    }
    false
}

/// Resolve the plan's disposition for `(device, dst_ip)`.
///
/// First matching override in plan order wins (same order as
/// `Router::route_action`).  When no override matches, a CN destination keeps
/// the kernel LPM direct fast path if it is enabled; everything else is
/// deliberately unclaimed (`Userspace`) so the caller never installs a
/// decision the compiler could not prove.
pub fn resolve_plan_decision(
    plan: &FastPathPlan,
    device: &FastPathDevice,
    dst_ip: IpAddr,
    dst_in_cn: bool,
) -> FastPathDecision {
    for rule in &plan.per_device_overrides {
        if !override_matches_device(rule, device) {
            continue;
        }
        let Some(decision) = rule.decision else {
            continue;
        };
        match rule.cidr.as_deref() {
            None => return decision,
            Some(cidr) => {
                if LiteNet::parse(cidr).is_some_and(|net| net.contains(&dst_ip)) {
                    return decision;
                }
            }
        }
    }
    if plan.global_cn_lpm_enabled && dst_in_cn {
        FastPathDecision::Direct
    } else {
        FastPathDecision::Userspace
    }
}

/// Overrides that explicitly target this device (tests / diagnostics).
pub fn device_overrides<'a>(
    plan: &'a FastPathPlan,
    device: &FastPathDevice,
) -> Vec<&'a DeviceFastPathRule> {
    plan.per_device_overrides
        .iter()
        .filter(|rule| override_matches_device(rule, device))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};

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

    fn router(rules: Vec<RoutingRule>, fallback: &str) -> Router {
        Router::new(&rules, fallback).expect("compile honk router")
    }

    fn device_a() -> FastPathDevice {
        FastPathDevice::new("device-a").with_source_ip(Ipv4Addr::new(192, 168, 1, 10).into())
    }

    fn device_b() -> FastPathDevice {
        FastPathDevice::new("device-b").with_source_ip(Ipv4Addr::new(192, 168, 1, 11).into())
    }

    fn cn_ip() -> IpAddr {
        Ipv4Addr::new(1, 2, 3, 4).into()
    }

    fn non_cn_ip() -> IpAddr {
        Ipv4Addr::new(203, 0, 113, 9).into()
    }

    #[test]
    fn single_device_proxy_rule_keeps_global_cn_lpm_for_other_devices() {
        let router = router(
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
            ],
            "Proxy",
        );
        let plan = compile_fast_path_plan(&router, 42);

        assert_eq!(plan.policy_generation, 42);
        assert!(
            plan.global_cn_lpm_enabled,
            "a device-scoped proxy rule must not disable the global CN LPM"
        );
        // Device A is deterministically redirected.
        assert_eq!(
            resolve_plan_decision(&plan, &device_a(), non_cn_ip(), false),
            FastPathDecision::Proxy
        );
        assert_eq!(
            resolve_plan_decision(&plan, &device_a(), cn_ip(), true),
            FastPathDecision::Proxy,
            "the device rule precedes the CN direct rule"
        );
        // Device B keeps deterministic kernel CN direct, nothing else is claimed.
        assert_eq!(
            resolve_plan_decision(&plan, &device_b(), cn_ip(), true),
            FastPathDecision::Direct
        );
        assert_eq!(
            resolve_plan_decision(&plan, &device_b(), non_cn_ip(), false),
            FastPathDecision::Userspace
        );
        // Only the source-scoped rule created a device entry; B has none.
        let a_specific: Vec<_> = plan
            .per_device_overrides
            .iter()
            .filter(|entry| entry.device_key == "cidr:192.168.1.10/32")
            .collect();
        assert!(!a_specific.is_empty());
        assert!(
            a_specific
                .iter()
                .all(|entry| entry.decision == Some(FastPathDecision::Proxy))
        );
        assert!(device_overrides(&plan, &device_b()).iter().all(|entry| {
            entry.device_key == GLOBAL_DEVICE_KEY
        }));
    }

    #[test]
    fn device_cidr_rule_compiles_per_destination_cidr() {
        let router = router(
            vec![
                rule(
                    "device-a-block-video",
                    condition(|c| {
                        c.source_ip = vec!["192.168.1.10/32".into()];
                        c.ip = vec!["203.0.113.0/24".into()];
                    }),
                    "block",
                ),
                rule(
                    "cn-direct",
                    condition(|c| c.ip = vec!["1.2.0.0/16".into()]),
                    "direct",
                ),
            ],
            "Proxy",
        );
        let plan = compile_fast_path_plan(&router, 7);
        assert!(plan.global_cn_lpm_enabled);
        assert_eq!(
            resolve_plan_decision(&plan, &device_a(), non_cn_ip(), false),
            FastPathDecision::Block
        );
        // Same device, other destinations keeps the CN LPM fast path.
        assert_eq!(
            resolve_plan_decision(&plan, &device_a(), cn_ip(), true),
            FastPathDecision::Direct
        );
        assert_eq!(
            resolve_plan_decision(&plan, &device_b(), non_cn_ip(), false),
            FastPathDecision::Userspace
        );
    }

    #[test]
    fn global_tuple_rule_stays_in_kernel_and_keeps_cn_lpm() {
        let router = router(
            vec![
                rule(
                    "block-testnet",
                    condition(|c| c.ip = vec!["8.8.0.0/16".into()]),
                    "block",
                ),
                rule(
                    "cn-direct",
                    condition(|c| c.ip = vec!["1.2.0.0/16".into()]),
                    "direct",
                ),
            ],
            "Proxy",
        );
        let plan = compile_fast_path_plan(&router, 1);
        assert!(plan.global_cn_lpm_enabled);
        assert_eq!(
            resolve_plan_decision(&plan, &device_b(), Ipv4Addr::new(8, 8, 8, 8).into(), false),
            FastPathDecision::Block
        );
        assert_eq!(
            resolve_plan_decision(&plan, &device_b(), cn_ip(), true),
            FastPathDecision::Direct
        );
    }

    #[test]
    fn global_destination_agnostic_non_direct_rule_disables_cn_lpm() {
        let router = router(
            vec![
                rule(
                    "all-curl-via-proxy",
                    condition(|c| c.process_name = vec!["curl".into()]),
                    "Proxy",
                ),
                rule(
                    "cn-direct",
                    condition(|c| c.ip = vec!["1.2.0.0/16".into()]),
                    "direct",
                ),
            ],
            "Proxy",
        );
        let plan = compile_fast_path_plan(&router, 3);
        assert!(!plan.global_cn_lpm_enabled);
        // The explicit `dip(cn) -> direct` override is still a valid claim,
        // but without LPM every other destination is deliberately unclaimed.
        assert_eq!(
            resolve_plan_decision(&plan, &device_b(), non_cn_ip(), false),
            FastPathDecision::Userspace
        );
    }

    #[test]
    fn complex_device_predicate_degrades_to_userspace() {
        let router = router(
            vec![rule(
                "device-a-domain-proxy",
                condition(|c| {
                    c.source_ip = vec!["192.168.1.10/32".into()];
                    c.domain_suffix = vec!["example.com".into()];
                }),
                "Proxy",
            )],
            "Proxy",
        );
        let plan = compile_fast_path_plan(&router, 5);
        assert!(plan.global_cn_lpm_enabled);
        assert_eq!(
            resolve_plan_decision(&plan, &device_a(), non_cn_ip(), false),
            FastPathDecision::Userspace
        );
        let entry = device_overrides(&plan, &device_a())[0];
        assert_eq!(entry.decision, Some(FastPathDecision::Userspace));
        assert!(entry.reason.contains("domain"), "reason={}", entry.reason);
    }

    #[test]
    fn negated_device_predicate_degrades_to_userspace() {
        let router = router(
            vec![rule(
                "device-a-not-testnet",
                condition(|c| {
                    c.source_ip = vec!["192.168.1.10/32".into()];
                    c.not.ip = vec!["1.2.3.0/24".into()];
                }),
                "block",
            )],
            "Proxy",
        );
        let plan = compile_fast_path_plan(&router, 5);
        let entry = device_overrides(&plan, &device_a())[0];
        assert_eq!(entry.decision, Some(FastPathDecision::Userspace));
        assert!(entry.reason.contains("negated_condition"));
    }

    #[test]
    fn mac_scoped_rule_targets_the_right_device() {
        let router = router(
            vec![rule(
                "device-a-mac-proxy",
                condition(|c| c.mac = vec!["AA-BB-CC-DD-EE-FF".into()]),
                "Proxy",
            )],
            "Proxy",
        );
        let plan = compile_fast_path_plan(&router, 1);
        let mac_device = FastPathDevice::new("laptop")
            .with_source_ip(Ipv4Addr::new(192, 168, 1, 20).into())
            .with_mac("aa:bb:cc:dd:ee:ff");
        let other = FastPathDevice::new("phone")
            .with_source_ip(Ipv4Addr::new(192, 168, 1, 21).into())
            .with_mac("11:22:33:44:55:66");
        assert_eq!(
            resolve_plan_decision(&plan, &mac_device, non_cn_ip(), false),
            FastPathDecision::Proxy
        );
        assert_eq!(
            resolve_plan_decision(&plan, &other, non_cn_ip(), false),
            FastPathDecision::Userspace
        );
    }

    #[test]
    fn plan_is_deterministic_and_ordered() {
        let rules = vec![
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
        ];
        let plan_1 = compile_fast_path_plan(&router(rules.clone(), "Proxy"), 11);
        let plan_2 = compile_fast_path_plan(&router(rules, "Proxy"), 11);
        assert_eq!(plan_1, plan_2);
        assert_eq!(plan_1.per_device_overrides[0].device_key, "cidr:192.168.1.10/32");
        assert_eq!(
            plan_1.per_device_overrides.last().unwrap().device_key,
            GLOBAL_DEVICE_KEY
        );
    }

    #[test]
    fn lite_net_contains_handles_v4_v6_and_host_bits() {
        let v4 = LiteNet::parse("192.168.1.0/24").unwrap();
        assert!(v4.contains(&Ipv4Addr::new(192, 168, 1, 255).into()));
        assert!(!v4.contains(&Ipv4Addr::new(192, 168, 2, 1).into()));
        let all = LiteNet::parse("0.0.0.0/0").unwrap();
        assert!(all.contains(&Ipv4Addr::new(203, 0, 113, 1).into()));
        let v6 = LiteNet::parse("2408:8000::/32").unwrap();
        assert!(v6.contains(&"2408:8000::1".parse::<Ipv6Addr>().unwrap().into()));
        assert!(!v6.contains(&"2408:8001::1".parse::<Ipv6Addr>().unwrap().into()));
        assert!(LiteNet::parse("not-a-cidr").is_none());
        assert!(LiteNet::parse("1.2.3.4/33").is_none());
    }
}
