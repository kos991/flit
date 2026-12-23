//! Per-device degraded-mode policy. The gateway control loop owns heartbeat cadence.
use crate::arena::{ArenaView, CORE7_PROT_ALLOW_LAN_MGMT, DEVICE_MAX, Device};
use crate::contracts::{DeviceFastPathRule, DeviceProtectionRule, FailMode, FastPathPlan, ProtectionPolicy};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, Ipv6Addr};

const NS_PER_MS: u64 = 1_000_000;

pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC is the userspace clock corresponding to bpf_ktime_get_ns.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 || ts.tv_sec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

pub fn touch_heartbeat(arena: &ArenaView) -> u64 {
    arena.refresh_heartbeat(monotonic_now_ns())
}

fn extract_selector_parts(rule: &DeviceProtectionRule) -> Result<(Option<String>, Option<String>)> {
    let key = rule.device_key.trim();
    let mac_key = key
        .strip_prefix("mac:")
        .or_else(|| (key.matches(':').count() == 5).then_some(key));
    let mac = rule
        .mac
        .as_deref()
        .map(str::trim)
        .map(|m| m.strip_prefix("mac:").unwrap_or(m));
    if let (Some(a), Some(b)) = (mac_key, mac) {
        ensure!(a.eq_ignore_ascii_case(b), "conflicting MAC selectors");
    }
    let ip_key = key
        .strip_prefix("ip:")
        .or_else(|| key.strip_prefix("cidr:"))
        .or_else(|| (key.parse::<Ipv4Addr>().is_ok() || key.contains('/')).then_some(key));
    let cidr = rule
        .cidr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(ip_key)
        .map(str::to_owned);
    Ok((mac.or(mac_key).map(str::to_ascii_lowercase), cidr))
}

fn selector(rule: &DeviceProtectionRule) -> Result<Device> {
    let (mac, cidr) = extract_selector_parts(rule)?;
    let cidr = match cidr {
        Some(ref ip) if !ip.contains('/') => Some(format!("{}/32", ip.parse::<Ipv4Addr>()?)),
        other => other,
    };
    Device::selector(mac.as_deref(), cidr.as_deref())
}

fn collect_fail_closed_selectors(policy: &ProtectionPolicy) -> Result<Vec<Device>> {
    let mut strict = Vec::new();
    for rule in policy
        .devices
        .iter()
        .filter(|r| r.fail_mode == FailMode::FailClosed)
    {
        let d = selector(rule)
            .with_context(|| format!("invalid fail-closed selector {:?}", rule.device_key))?;
        if !strict.contains(&d) {
            ensure!(strict.len() < DEVICE_MAX, "too many fail-closed selectors");
            strict.push(d);
        }
    }
    Ok(strict)
}

pub fn count_fail_closed_selectors(policy: &ProtectionPolicy) -> Result<usize> {
    Ok(collect_fail_closed_selectors(policy)?.len())
}

fn is_ipv6_cidr_or_ip(raw: &str) -> bool {
    let ip_part = raw.split_once('/').map_or(raw, |(ip, _)| ip);
    ip_part.parse::<Ipv6Addr>().is_ok()
}

pub fn merge_protection_qos_tiers(
    mut plan: FastPathPlan,
    policy: &ProtectionPolicy,
) -> Result<FastPathPlan> {
    for rule in &policy.devices {
        ensure!(
            rule.qos_tier <= 3,
            "device rule {:?} qos_tier must be in 0..=3",
            rule.device_key
        );
        if rule.qos_tier == 0 {
            continue;
        }
        let (mac, raw_cidr) = extract_selector_parts(rule)
            .with_context(|| format!("invalid qos_tier selector {:?}", rule.device_key))?;
        let cidr = match raw_cidr {
            Some(ref c) if is_ipv6_cidr_or_ip(c) => {
                if mac.is_some() {
                    None
                } else {
                    bail!(
                        "device rule {:?} specifies IPv6 CIDR without MAC selector",
                        rule.device_key
                    );
                }
            }
            Some(ref ip) if !ip.contains('/') => Some(format!("{}/32", ip.parse::<Ipv4Addr>()?)),
            other => other,
        };
        let candidate = DeviceFastPathRule {
            device_key: match &mac {
                Some(m) => format!("mac:{m}"),
                None => rule.device_key.clone(),
            },
            cidr,
            decision: None,
            reason: format!("protection_qos:{}", rule.device_key),
            qos_tier: rule.qos_tier,
        };
        let compiled = Device::compile(&candidate)
            .with_context(|| format!("compile qos_tier selector {:?}", rule.device_key))?;
        let mut matched = false;
        for existing in &mut plan.per_device_overrides {
            if let Ok(existing_dev) = Device::compile(existing)
                && existing_dev.same_selector(compiled)
            {
                existing.qos_tier = rule.qos_tier;
                matched = true;
            }
        }
        if !matched {
            plan.per_device_overrides.push(candidate);
        }
    }
    Ok(plan)
}

pub fn apply_protection_policy(arena: &ArenaView, policy: &ProtectionPolicy) -> Result<Value> {
    let timeout = policy
        .heartbeat_timeout_ms
        .checked_mul(NS_PER_MS)
        .context("heartbeat timeout overflow")?;
    let strict = collect_fail_closed_selectors(policy)?;
    let flags = if policy.allow_lan_management {
        CORE7_PROT_ALLOW_LAN_MGMT
    } else {
        0
    };
    let now = monotonic_now_ns();
    ensure!(now != 0, "CLOCK_MONOTONIC unavailable");
    arena.replace_protection(&strict, timeout, flags, Some(now))?;
    Ok(protection_snapshot(arena))
}

pub fn disarm_protection(arena: &ArenaView) -> Value {
    arena
        .replace_protection(&[], 0, 0, None)
        .expect("empty protection policy always fits");
    protection_snapshot(arena)
}

pub fn protection_snapshot(arena: &ArenaView) -> Value {
    let hdr = arena.header();
    let age = monotonic_now_ns().saturating_sub(hdr.heartbeat_ns);
    let unhealthy = hdr.datapath_ready == 0
        || hdr.exit_guard_triggered_ns != 0
        || (hdr.heartbeat_timeout_ns != 0 && age > hdr.heartbeat_timeout_ns);
    json!({
        "heartbeat_ns":hdr.heartbeat_ns,
        "heartbeat_age_ms":age/NS_PER_MS,
        "heartbeat_timeout_ms":hdr.heartbeat_timeout_ns/NS_PER_MS,
        "fail_closed_count":hdr.fail_closed_count,
        "fail_closed_drops":hdr.fail_closed_drops,
        "exit_guard_triggered_ns":hdr.exit_guard_triggered_ns,
        "allow_lan_management":hdr.protection_flags & CORE7_PROT_ALLOW_LAN_MGMT !=0,
        "degraded_triggered":unhealthy && hdr.fail_closed_count!=0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arena::{CORE7_ARENA_MAGIC, CORE7_ARENA_VERSION, Core7ArenaLayout};
    use crate::contracts::{DeviceFastPathRule, FastPathDecision, FastPathPlan};

    fn fixture() -> (Box<Core7ArenaLayout>, ArenaView) {
        let mut slot = Box::<Core7ArenaLayout>::new_uninit();
        unsafe {
            slot.as_mut_ptr().write_bytes(0, 1);
            let mut layout = slot.assume_init();
            layout.hdr.magic = CORE7_ARENA_MAGIC;
            layout.hdr.version = CORE7_ARENA_VERSION;
            layout.hdr.datapath_ready = 1;
            let view = ArenaView::from_raw(&mut *layout).unwrap();
            (layout, view)
        }
    }

    fn rule(key: &str, mode: FailMode) -> DeviceProtectionRule {
        DeviceProtectionRule {
            device_key: key.into(),
            fail_mode: mode,
            cidr: None,
            mac: None,
            strict_dns: false,
            reason: String::new(),
            qos_tier: 0,
        }
    }

    #[test]
    fn heartbeat_expiry_recovery_exit_guard_and_disarm() {
        let (mut layout, arena) = fixture();
        let policy = ProtectionPolicy {
            devices: vec![
                rule("mac:02:00:00:00:00:01", FailMode::FailClosed),
                rule("ip:10.0.0.2", FailMode::FailOpen),
            ],
            ..Default::default()
        };
        let info = apply_protection_policy(&arena, &policy).unwrap();
        assert_eq!(info["fail_closed_count"], 1);
        assert_eq!(info["heartbeat_timeout_ms"], 5000);
        assert_eq!(info["allow_lan_management"], true);
        assert_eq!(info["degraded_triggered"], false);
        assert!(info["heartbeat_ns"].as_u64().unwrap() > 0);
        layout.hdr.heartbeat_timeout_ns = 1;
        layout.hdr.heartbeat_ns = 1;
        assert_eq!(protection_snapshot(&arena)["degraded_triggered"], true);
        layout.hdr.heartbeat_timeout_ns = 5_000_000_000;
        assert!(touch_heartbeat(&arena) > 1);
        assert_eq!(protection_snapshot(&arena)["degraded_triggered"], false);
        layout.hdr.exit_guard_triggered_ns = 42;
        layout.hdr.fail_closed_drops += 1;
        touch_heartbeat(&arena);
        assert_eq!(protection_snapshot(&arena)["degraded_triggered"], true);
        layout.hdr.datapath_ready = 0;
        let off = disarm_protection(&arena);
        assert_eq!(off["fail_closed_count"], 0);
        assert_eq!(off["heartbeat_timeout_ms"], 0);
        assert_eq!(off["exit_guard_triggered_ns"], 0);
        assert_eq!(off["fail_closed_drops"], 1);
        assert_eq!(off["degraded_triggered"], false);
        assert_eq!(layout.hdr.datapath_ready, 0);
    }

    #[test]
    fn reload_preserves_routing_and_rejects_invalid_or_oversized_policy() {
        let (layout, arena) = fixture();
        let route = DeviceFastPathRule {
            device_key: "mac:00:11:22:33:44:55".into(),
            cidr: None,
            decision: Some(FastPathDecision::Proxy),
            reason: String::new(),
            qos_tier: 0,
        };
        let plan = FastPathPlan {
            policy_generation: 7,
            global_cn_lpm_enabled: true,
            per_device_overrides: vec![route.clone()],
        };
        arena.apply_fast_path_plan(&plan).unwrap();
        let mut rule = rule("workstation", FailMode::FailClosed);
        rule.mac = Some("00:11:22:33:44:55".into());
        rule.cidr = Some("192.168.1.7/24".into());
        let mut p = ProtectionPolicy {
            allow_lan_management: false,
            devices: vec![rule.clone(), rule],
            ..Default::default()
        };
        apply_protection_policy(&arena, &p).unwrap();
        arena.apply_fast_path_plan(&plan).unwrap();
        assert_eq!(layout.hdr.fail_closed_count, 1);
        assert_eq!(layout.hdr.protection_flags, 0);
        let before = layout.hdr.heartbeat_ns;
        p.devices[0].cidr = Some("10.0.0.1/33".into());
        assert!(apply_protection_policy(&arena, &p).is_err());
        p.devices.clear();
        p.heartbeat_timeout_ms = u64::MAX;
        assert!(apply_protection_policy(&arena, &p).is_err());
        let full = FastPathPlan {
            per_device_overrides: vec![route; DEVICE_MAX],
            ..plan
        };
        assert!(arena.apply_fast_path_plan(&full).is_err());
        assert_eq!(layout.hdr.heartbeat_ns, before);
        assert_eq!(layout.hdr.fail_closed_count, 1);
        disarm_protection(&arena);
        arena.apply_fast_path_plan(&full).unwrap();
    }

    #[test]
    fn merge_protection_qos_tiers_preserves_routing_and_coexists_with_fail_closed() {
        let (layout, arena) = fixture();
        let existing_route = DeviceFastPathRule {
            device_key: "mac:02:11:22:33:44:55".into(),
            cidr: None,
            decision: Some(FastPathDecision::Proxy),
            reason: "route".into(),
            qos_tier: 0,
        };
        let base_plan = FastPathPlan {
            policy_generation: 3,
            global_cn_lpm_enabled: true,
            per_device_overrides: vec![existing_route],
        };

        let mut routed_hi = rule("workstation", FailMode::FailClosed);
        routed_hi.mac = Some("02:11:22:33:44:55".into());
        routed_hi.qos_tier = 1;

        let mut qos_only = rule("bulk-nas", FailMode::FailOpen);
        qos_only.cidr = Some("192.168.0.200".into());
        qos_only.qos_tier = 3;

        let mut v6_with_mac = rule("phone-v6", FailMode::FailOpen);
        v6_with_mac.mac = Some("02:AA:BB:CC:DD:EE".into());
        v6_with_mac.cidr = Some("fe80::1/64".into());
        v6_with_mac.qos_tier = 2;

        let policy = ProtectionPolicy {
            policy_generation: 4,
            heartbeat_timeout_ms: 5000,
            allow_lan_management: true,
            devices: vec![routed_hi, qos_only, v6_with_mac],
        };

        let merged = merge_protection_qos_tiers(base_plan.clone(), &policy).unwrap();
        assert_eq!(merged.per_device_overrides.len(), 3);
        assert_eq!(merged.per_device_overrides[0].decision, Some(FastPathDecision::Proxy));
        assert_eq!(merged.per_device_overrides[0].qos_tier, 1);
        assert_eq!(merged.per_device_overrides[1].decision, None);
        assert_eq!(merged.per_device_overrides[1].cidr.as_deref(), Some("192.168.0.200/32"));
        assert_eq!(merged.per_device_overrides[1].qos_tier, 3);
        assert_eq!(merged.per_device_overrides[2].device_key, "mac:02:aa:bb:cc:dd:ee");
        assert_eq!(merged.per_device_overrides[2].cidr, None);
        assert_eq!(merged.per_device_overrides[2].qos_tier, 2);

        arena.apply_fast_path_plan(&merged).unwrap();
        apply_protection_policy(&arena, &policy).unwrap();
        assert_eq!(count_fail_closed_selectors(&policy).unwrap(), 1);
        assert_eq!(layout.device_count, 3);
        assert_eq!(layout.hdr.fail_closed_count, 1);
        assert_eq!(layout.devices[0].qos_tier, 1);
        assert_eq!(layout.devices[1].qos_tier, 3);
        assert_eq!(layout.devices[2].qos_tier, 2);

        let mut bad_tier = policy.clone();
        bad_tier.devices[0].qos_tier = 4;
        assert!(merge_protection_qos_tiers(base_plan.clone(), &bad_tier).is_err());

        let mut bad_v6 = rule("v6-only", FailMode::FailOpen);
        bad_v6.cidr = Some("2001:db8::1/128".into());
        bad_v6.qos_tier = 1;
        let bad_v6_policy = ProtectionPolicy {
            devices: vec![bad_v6],
            ..Default::default()
        };
        assert!(merge_protection_qos_tiers(base_plan, &bad_v6_policy).is_err());
    }
}
