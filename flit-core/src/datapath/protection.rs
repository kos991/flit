//! Per-device degraded-mode policy. The gateway control loop owns heartbeat cadence.
use crate::arena::{ArenaView, CORE7_PROT_ALLOW_LAN_MGMT, DEVICE_MAX, Device};
use crate::contracts::{DeviceProtectionRule, FailMode, ProtectionPolicy};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::net::Ipv4Addr;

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

fn selector(rule: &DeviceProtectionRule) -> Result<Device> {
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
    let cidr = rule.cidr.as_deref().map(str::trim).or(ip_key);
    let host;
    let cidr = match cidr {
        Some(ip) if !ip.contains('/') => {
            host = format!("{}/32", ip.parse::<Ipv4Addr>()?);
            Some(host.as_str())
        }
        other => other,
    };
    Device::selector(mac.or(mac_key), cidr)
}

pub fn apply_protection_policy(arena: &ArenaView, policy: &ProtectionPolicy) -> Result<Value> {
    let timeout = policy
        .heartbeat_timeout_ms
        .checked_mul(NS_PER_MS)
        .context("heartbeat timeout overflow")?;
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
}
