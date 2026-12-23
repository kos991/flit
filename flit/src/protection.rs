use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_POLICY_PATH: &str = "/var/lib/flit/state/protection-policy.json";
pub const DEFAULT_TCX_PIN_PATH: &str = "/sys/fs/bpf/flit/netkit_peer_link";
const GUARDIAN_TOKEN_PATH: &str = "/var/lib/flit/state/guardian.token";
const CORE_API_BASE: &str = "http://127.0.0.1:9527";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    #[default]
    FailOpen,
    FailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProtectionRule {
    pub device_key: String,
    #[serde(default)]
    pub cidr: Option<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub fail_mode: FailMode,
    #[serde(default)]
    pub strict_dns: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub qos_tier: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionPolicy {
    pub policy_generation: u64,
    pub heartbeat_timeout_ms: u64,
    pub allow_lan_management: bool,
    pub devices: Vec<DeviceProtectionRule>,
}

impl Default for ProtectionPolicy {
    fn default() -> Self {
        Self {
            policy_generation: 0,
            heartbeat_timeout_ms: 5_000,
            allow_lan_management: true,
            devices: Vec::new(),
        }
    }
}

pub fn policy_path() -> PathBuf {
    std::env::var_os("FLIT_PROTECTION_POLICY_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_POLICY_PATH))
}

pub fn tcx_pin_path() -> PathBuf {
    std::env::var_os("FLIT_BPF_TCX_PIN_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_TCX_PIN_PATH))
}

pub fn remove_tcx_pin_at(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("remove pinned TCX link {}", path.display())),
    }
}

pub fn validate_policy(policy: &ProtectionPolicy) -> Result<()> {
    if policy.heartbeat_timeout_ms > 600_000 {
        bail!("heartbeat_timeout_ms must be <= 600000 ms");
    }
    if policy.devices.len() > 64 {
        bail!("protection policy supports at most 64 device rules");
    }
    for dev in &policy.devices {
        if dev.device_key.trim().is_empty() {
            bail!("device_key must not be empty");
        }
        if dev.cidr.is_none() && dev.mac.is_none() {
            bail!("device rule {:?} must specify cidr or mac", dev.device_key);
        }
        if let Some(cidr) = &dev.cidr {
            validate_cidr(cidr).with_context(|| format!("invalid cidr {cidr:?}"))?;
        }
        if let Some(mac) = &dev.mac {
            validate_mac(mac).with_context(|| format!("invalid mac {mac:?}"))?;
        }
        if dev.qos_tier > 3 {
            bail!("device rule {:?} qos_tier must be in 0..=3", dev.device_key);
        }
    }
    Ok(())
}

fn validate_cidr(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    let (ip_str, prefix_opt) = match trimmed.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (trimmed, None),
    };
    let ip: std::net::IpAddr = ip_str.parse().context("invalid IP address")?;
    if let Some(prefix) = prefix_opt {
        let bits: u8 = prefix.parse().context("invalid prefix length")?;
        let max_bits = match ip {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        if bits > max_bits {
            bail!("prefix length {bits} exceeds {max_bits}");
        }
    }
    Ok(())
}

fn validate_mac(raw: &str) -> Result<()> {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        bail!("expected 6 colon-separated hex octets");
    }
    for p in parts {
        if p.len() != 2 || u8::from_str_radix(p, 16).is_err() {
            bail!("invalid MAC octet {p:?}");
        }
    }
    Ok(())
}

pub fn load_policy_at(path: &Path) -> Result<ProtectionPolicy> {
    match fs::read_to_string(path) {
        Ok(raw) => {
            let policy: ProtectionPolicy = serde_json::from_str(&raw)
                .with_context(|| format!("parse {}", path.display()))?;
            validate_policy(&policy)?;
            Ok(policy)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ProtectionPolicy::default()),
        Err(err) => Err(err).with_context(|| format!("read {}", path.display())),
    }
}

pub fn save_policy_at(path: &Path, policy: &ProtectionPolicy) -> Result<()> {
    validate_policy(policy)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(policy)?;
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("open {}", tmp.display()))?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

pub fn disarm_policy_at(path: &Path) -> Result<ProtectionPolicy> {
    let mut policy = load_policy_at(path).unwrap_or_default();
    policy.policy_generation = policy.policy_generation.saturating_add(1);
    for dev in &mut policy.devices {
        dev.fail_mode = FailMode::FailOpen;
    }
    save_policy_at(path, &policy)?;
    Ok(policy)
}

fn core_api_request(method: reqwest::Method, endpoint: &str) -> Result<Value> {
    let token = fs::read_to_string(GUARDIAN_TOKEN_PATH)
        .with_context(|| format!("read {GUARDIAN_TOKEN_PATH}"))?;
    let token = token.trim();
    if token.is_empty() {
        anyhow::bail!("empty guardian token");
    }
    let client = Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(3))
        .build()?;
    let resp = client
        .request(method, format!("{CORE_API_BASE}{endpoint}"))
        .bearer_auth(token)
        .send()?;
    if !resp.status().is_success() {
        anyhow::bail!("flit-core returned HTTP {}", resp.status());
    }
    Ok(resp.json()?)
}

pub fn run(args: &[String]) -> Result<()> {
    let path = policy_path();
    let pin = tcx_pin_path();
    match args {
        [cmd] if cmd == "status" => {
            let disk = load_policy_at(&path)?;
            let live = core_api_request(reqwest::Method::GET, "/api/v1/protection").ok();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "policy_path": path.display().to_string(),
                    "tcx_pin_path": pin.display().to_string(),
                    "tcx_pin_exists": pin.exists(),
                    "disk_policy": disk,
                    "live": live,
                    "core_reachable": live.is_some(),
                }))?
            );
            Ok(())
        }
        [cmd] if cmd == "disarm" => {
            let disarmed = disarm_policy_at(&path)?;
            let live = core_api_request(reqwest::Method::POST, "/api/v1/protection/disarm").ok();
            let unpinned_tcx_link = if live.is_none() {
                remove_tcx_pin_at(&pin)?
            } else {
                false
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "policy_path": path.display().to_string(),
                    "tcx_pin_path": pin.display().to_string(),
                    "unpinned_tcx_link": unpinned_tcx_link,
                    "disk_policy": disarmed,
                    "live": live,
                    "core_reachable": live.is_some(),
                }))?
            );
            Ok(())
        }
        _ => bail!("Usage: flit protection <status|disarm>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_round_trip_and_disarm_preserve_disk_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("protection-policy.json");

        assert_eq!(load_policy_at(&path).unwrap(), ProtectionPolicy::default());

        let strict = ProtectionPolicy {
            policy_generation: 2,
            heartbeat_timeout_ms: 2500,
            allow_lan_management: true,
            devices: vec![DeviceProtectionRule {
                device_key: "workstation".to_string(),
                cidr: Some("192.168.0.88/32".to_string()),
                mac: Some("02:11:22:33:44:55".to_string()),
                fail_mode: FailMode::FailClosed,
                strict_dns: true,
                reason: "critical host".to_string(),
                qos_tier: 0,
            }],
        };
        save_policy_at(&path, &strict).unwrap();
        assert_eq!(load_policy_at(&path).unwrap(), strict);

        let disarmed = disarm_policy_at(&path).unwrap();
        assert_eq!(disarmed.policy_generation, 3);
        assert_eq!(disarmed.devices[0].fail_mode, FailMode::FailOpen);
        assert_eq!(load_policy_at(&path).unwrap(), disarmed);
    }

    #[test]
    fn rejects_invalid_cidr_or_mac_or_excessive_timeout() {
        let bad_mac = ProtectionPolicy {
            devices: vec![DeviceProtectionRule {
                device_key: "bad".to_string(),
                cidr: None,
                mac: Some("zz:11:22:33:44:55".to_string()),
                fail_mode: FailMode::FailClosed,
                strict_dns: false,
                reason: String::new(),
                qos_tier: 0,
            }],
            ..Default::default()
        };
        assert!(validate_policy(&bad_mac).is_err());

        let bad_timeout = ProtectionPolicy {
            heartbeat_timeout_ms: 999_999,
            ..Default::default()
        };
        assert!(validate_policy(&bad_timeout).is_err());
    }

    #[test]
    fn offline_disarm_removes_tcx_pin_safely() {
        let dir = tempfile::tempdir().unwrap();
        let pin = dir.path().join("netkit_peer_link");
        fs::write(&pin, b"pin").unwrap();
        assert!(remove_tcx_pin_at(&pin).unwrap());
        assert!(!pin.exists());
        assert!(!remove_tcx_pin_at(&pin).unwrap());
    }

    #[test]
    fn qos_tier_defaults_roundtrips_and_rejects_out_of_range() {
        let legacy: ProtectionPolicy = serde_json::from_str(
            r#"{
                "policy_generation": 1,
                "heartbeat_timeout_ms": 5000,
                "allow_lan_management": true,
                "devices": [{
                    "device_key": "legacy",
                    "cidr": "192.168.0.20/32",
                    "fail_mode": "fail_open",
                    "strict_dns": false,
                    "reason": ""
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(legacy.devices[0].qos_tier, 0);
        assert!(validate_policy(&legacy).is_ok());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        for tier in 1..=3u8 {
            let mut p = legacy.clone();
            p.devices[0].qos_tier = tier;
            save_policy_at(&path, &p).unwrap();
            assert_eq!(load_policy_at(&path).unwrap().devices[0].qos_tier, tier);
        }

        let mut invalid = legacy;
        invalid.devices[0].qos_tier = 4;
        assert!(validate_policy(&invalid).is_err());
    }
}
