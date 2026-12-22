use std::path::{Path, PathBuf};
use std::process::Command;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::Serialize;
use serde_json::{Value, json};

use super::{Panel, err_resp, iso_now, json_resp, require_auth};

#[derive(Debug, Clone, Serialize)]
pub(super) struct Check {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct InterfaceInfo {
    pub name: String,
    pub index: u64,
    pub mtu: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mac: String,
    pub up: bool,
    pub flags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv4: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv6: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct ServiceSummary {
    pub unit: String,
    pub available: bool,
    pub active: bool,
    pub active_state: String,
    pub sub_state: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct DoctorReport {
    pub timestamp: String,
    pub ok: bool,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub kernel_version: String,
    pub btf_available: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub flit_core_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub oxidns_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub systemctl_path: String,
    pub config_dir: String,
    pub data_dir: String,
    pub interfaces: Vec<InterfaceInfo>,
    pub config_files: std::collections::BTreeMap<String, bool>,
    pub geodata_files: std::collections::BTreeMap<String, bool>,
    pub service_status: ServiceSummary,
    pub leak_guard: Value,
    pub checks: Vec<Check>,
}

fn find_binary(candidates: &[&str]) -> String {
    for candidate in candidates {
        if Path::new(candidate).is_file() {
            return (*candidate).to_string();
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        let name = Path::new(candidates[0])
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(candidates[0]);
        for dir in std::env::split_paths(&path_var) {
            let full = dir.join(name);
            if full.is_file() {
                return full.display().to_string();
            }
        }
    }
    String::new()
}

pub(super) fn detect_config_and_data_dirs() -> (PathBuf, PathBuf) {
    let cfg = if flit_config::supervisor::is_available() {
        PathBuf::from("/run/flit/runtime")
    } else {
        let flit_cfg = PathBuf::from("/etc/flit");
        let honk_cfg = PathBuf::from("/etc/honk");
        if flit_cfg.is_dir() || !honk_cfg.is_dir() {
            flit_cfg
        } else {
            honk_cfg
        }
    };
    let flit_data = PathBuf::from("/var/lib/flit");
    let honk_data = PathBuf::from("/var/lib/honk");
    let data = if flit_data.is_dir() || !honk_data.is_dir() {
        flit_data
    } else {
        honk_data
    };
    (cfg, data)
}

fn read_config_entry(cfg_dir: &Path, rel: &str) -> Option<String> {
    if flit_config::supervisor::is_available() {
        let sock = flit_config::supervisor::socket_path();
        if let Ok(val) =
            flit_config::supervisor::call(&sock, "vault.read_file", json!({ "path": rel }))
            && val["exists"] == true
            && let Some(content) = val["content"].as_str()
        {
            return Some(content.to_owned());
        }
    }
    std::fs::read_to_string(cfg_dir.join(rel)).ok()
}

pub(super) fn read_kernel_release() -> String {
    if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(out) = Command::new("uname").arg("-r").output()
        && out.status.success()
    {
        let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    "unknown".to_string()
}

pub(super) fn check_btf() -> (bool, String) {
    const BTF: &str = "/sys/kernel/btf/vmlinux";
    match std::fs::metadata(BTF) {
        Ok(meta) if meta.is_file() => (true, format!("{BTF} ({} bytes)", meta.len())),
        Ok(_) => (false, format!("{BTF} is not a regular file")),
        Err(err) => (false, format!("{BTF} unavailable ({err})")),
    }
}

pub(super) fn parse_ip_addr_json(raw: &[u8]) -> Vec<InterfaceInfo> {
    let Ok(Value::Array(list)) = serde_json::from_slice::<Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in list {
        let name = entry["ifname"].as_str().unwrap_or("").to_string();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let flags: Vec<String> = entry["flags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        if flags.iter().any(|f| f == "LOOPBACK") {
            continue;
        }
        let up = flags.iter().any(|f| f == "UP")
            || entry["operstate"].as_str() == Some("UP");
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for addr in entry["addr_info"].as_array().into_iter().flatten() {
            let Some(local) = addr["local"].as_str() else {
                continue;
            };
            let prefix = addr["prefixlen"].as_u64().unwrap_or(0);
            let cidr = format!("{local}/{prefix}");
            match addr["family"].as_str() {
                Some("inet") => ipv4.push(cidr),
                Some("inet6") => ipv6.push(cidr),
                _ => {}
            }
        }
        out.push(InterfaceInfo {
            name,
            index: entry["ifindex"].as_u64().unwrap_or(0),
            mtu: entry["mtu"].as_u64().unwrap_or(0),
            mac: entry["address"].as_str().unwrap_or("").to_string(),
            up,
            flags,
            ipv4,
            ipv6,
        });
    }
    out.sort_by_key(|i| i.index);
    out
}

pub(super) fn collect_interfaces() -> Result<Vec<InterfaceInfo>, StatusCode> {
    let out = Command::new("ip")
        .args(["-j", "address", "show"])
        .output()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if !out.status.success() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(parse_ip_addr_json(&out.stdout))
}

pub(super) fn service_summary(unit: &str) -> ServiceSummary {
    if flit_config::supervisor::is_available() {
        let sock = flit_config::supervisor::socket_path();
        if let Ok(status) = flit_config::supervisor::call(&sock, "service.status", json!({})) {
            let key = match unit {
                "flit-core.service" | "flit-core" => "flit-core",
                "flit-oxidns.service" | "oxidns" => "oxidns",
                "flit-panel.service" | "flit-panel" => "flit-panel",
                _ => "flit-core",
            };
            let active = status[key]["active"] == true;
            return ServiceSummary {
                unit: unit.to_owned(),
                available: true,
                active,
                active_state: if active { "active" } else { "inactive" }.to_owned(),
                sub_state: if active { "running" } else { "dead" }.to_owned(),
            };
        }
    }
    let out = Command::new("systemctl")
        .args([
            "show",
            "--property=Id,ActiveState,SubState,LoadState",
            unit,
        ])
        .output();
    match out {
        Ok(res) if res.status.success() => {
            let text = String::from_utf8_lossy(&res.stdout);
            let mut active_state = String::new();
            let mut sub_state = String::new();
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k {
                        "ActiveState" => active_state = v.trim().to_string(),
                        "SubState" => sub_state = v.trim().to_string(),
                        _ => {}
                    }
                }
            }
            ServiceSummary {
                unit: unit.to_string(),
                available: true,
                active: active_state == "active",
                active_state,
                sub_state,
            }
        }
        _ => ServiceSummary {
            unit: unit.to_string(),
            available: false,
            active: false,
            active_state: "unknown".to_string(),
            sub_state: "unknown".to_string(),
        },
    }
}

pub(super) fn evaluate_leak_guard(cfg_dir: &Path, oxidns_ok: bool, proj_ok: bool) -> (Value, Check) {
    let routing_raw = read_config_entry(cfg_dir, "config.d/30-routing.dae").unwrap_or_default();
    let has_quic_rule = routing_raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .any(|l| l.contains("dport(443)") && l.contains("udp") && (l.contains("block") || l.contains("must_block")));
    let quic_nft = Path::new("/etc/honk/quic-reject.nft").is_file();
    let flit_quic = Path::new("/usr/lib/flit/quic.nft").is_file()
        && service_summary("flit-extra@quic.service").active;
    let ebpf_quic = super::tune::fetch_core7_stats().is_some_and(|s| {
        (s["feature_flags"].as_u64().unwrap_or(0) & 1) != 0
            && (s["ebpf_datapath_flags"].as_u64().unwrap_or(0) & 1) != 0
    });
    let webrtc_guarded = has_quic_rule || quic_nft || flit_quic || ebpf_quic;

    let dns_guarded = oxidns_ok && proj_ok;
    let status = if dns_guarded && webrtc_guarded {
        "ok"
    } else {
        "warn"
    };
    let detail = format!(
        "DNS防泄漏={} (OxiDNS={}, 投影={}) · WebRTC/UDP443防泄漏={}",
        if dns_guarded { "就绪" } else { "待核查" },
        if oxidns_ok { "正常" } else { "异常" },
        if proj_ok { "正常" } else { "异常" },
        if webrtc_guarded { "已阻断UDP443" } else { "未检测到UDP443阻断" },
    );
    (
        json!({
            "dns_guarded": dns_guarded,
            "oxidns_ready": oxidns_ok,
            "projection_ready": proj_ok,
            "webrtc_udp443_blocked": webrtc_guarded,
            "ebpf_quic_active": ebpf_quic,
            "routing_rule_present": has_quic_rule,
        }),
        Check {
            name: "leak_guard".to_string(),
            status: status.to_string(),
            detail,
        },
    )
}

const EXPECTED_CONFIGS: [&str; 5] = [
    "config.dae",
    "config.d/10-nodes.dae",
    "config.d/20-groups.dae",
    "config.d/30-routing.dae",
    "oxidns.yaml",
];

pub(super) async fn collect_report(panel: &Panel, token: &str) -> DoctorReport {
    let (cfg_dir, data_dir) = detect_config_and_data_dirs();
    let hostname = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "flit".to_string());
    let kernel_version = read_kernel_release();
    let (btf_available, btf_detail) = check_btf();
    let flit_core_path = find_binary(&[
        "/usr/lib/flit/flit-core",
        "/usr/bin/flit-core",
        "/usr/local/bin/flit-core",
        "/usr/local/bin/core7",
    ]);
    let oxidns_path = find_binary(&["/usr/lib/flit/oxidns", "/usr/local/bin/oxidns"]);
    let systemctl_path = find_binary(&["/usr/bin/systemctl", "/bin/systemctl"]);
    let interfaces = collect_interfaces().unwrap_or_default();

    let expected_configs = EXPECTED_CONFIGS;
    let mut config_files = std::collections::BTreeMap::new();
    let mut missing_cfg = 0usize;
    for rel in expected_configs {
        let ok = read_config_entry(&cfg_dir, rel).is_some();
        if !ok {
            missing_cfg += 1;
        }
        config_files.insert(rel.to_string(), ok);
    }

    let mut geodata_files = std::collections::BTreeMap::new();
    let mut missing_geo = 0usize;
    for name in ["geoip.dat", "geosite.dat"] {
        let ok = data_dir.join(name).is_file() || Path::new("/usr/share/flit").join(name).is_file();
        if !ok {
            missing_geo += 1;
        }
        geodata_files.insert(name.to_string(), ok);
    }

    let (core_res, proj_res, dns_res) = tokio::join!(
        panel.request(reqwest::Method::GET, "/api/v1/runtime", Some(token), None),
        Panel::response_json(panel.client.get(super::PROJECTION_STATS)),
        panel
            .client
            .get("http://127.0.0.1:9099/api/readyz")
            .timeout(std::time::Duration::from_secs(3))
            .send(),
    );
    let core_ok = core_res.is_ok();
    let proj_ok = proj_res.is_ok();
    let oxidns_ok = dns_res.is_ok_and(|resp| resp.status().is_success());

    let flit_svc = service_summary("flit-core.service");
    let service_status = if flit_svc.active || !flit_svc.available {
        flit_svc
    } else {
        let legacy = service_summary("core7.service");
        if legacy.active { legacy } else { flit_svc }
    };

    let mut checks = Vec::new();
    checks.push(Check {
        name: "os_arch".to_string(),
        status: if cfg!(target_os = "linux") { "ok" } else { "warn" }.to_string(),
        detail: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
    });
    checks.push(Check {
        name: "kernel".to_string(),
        status: if kernel_version == "unknown" { "warn" } else { "ok" }.to_string(),
        detail: kernel_version.clone(),
    });
    checks.push(Check {
        name: "btf".to_string(),
        status: if btf_available {
            "ok"
        } else if cfg!(target_os = "linux") {
            "fail"
        } else {
            "warn"
        }
        .to_string(),
        detail: btf_detail,
    });
    checks.push(Check {
        name: "flit_core".to_string(),
        status: if !flit_core_path.is_empty() || core_ok {
            "ok"
        } else {
            "fail"
        }
        .to_string(),
        detail: if !flit_core_path.is_empty() {
            flit_core_path.clone()
        } else if core_ok {
            "核心控制面 127.0.0.1:9527 在线".to_string()
        } else {
            "flit-core binary and API unavailable".to_string()
        },
    });
    checks.push(Check {
        name: "oxidns".to_string(),
        status: if oxidns_ok { "ok" } else { "warn" }.to_string(),
        detail: if oxidns_ok {
            "OxiDNS 127.0.0.1:9099 就绪".to_string()
        } else {
            "OxiDNS API 不可达".to_string()
        },
    });
    checks.push(Check {
        name: "config_files".to_string(),
        status: if missing_cfg == 0 { "ok" } else { "warn" }.to_string(),
        detail: format!(
            "{}/{} files present in {}",
            expected_configs.len() - missing_cfg,
            expected_configs.len(),
            cfg_dir.display()
        ),
    });
    checks.push(Check {
        name: "geodata".to_string(),
        status: if missing_geo == 0 { "ok" } else { "warn" }.to_string(),
        detail: format!(
            "{}/2 geodata files present in {}",
            2 - missing_geo,
            data_dir.display()
        ),
    });
    checks.push(Check {
        name: "interfaces".to_string(),
        status: if interfaces.is_empty() { "warn" } else { "ok" }.to_string(),
        detail: if interfaces.is_empty() {
            "no non-loopback interfaces detected".to_string()
        } else {
            let names: Vec<_> = interfaces.iter().map(|i| i.name.as_str()).collect();
            format!("{} non-loopback: {}", interfaces.len(), names.join(", "))
        },
    });
    let (leak_guard, leak_check) = evaluate_leak_guard(&cfg_dir, oxidns_ok, proj_ok);
    checks.push(leak_check);

    let ok = !checks.iter().any(|c| c.status == "fail");
    DoctorReport {
        timestamp: iso_now(),
        ok,
        hostname,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel_version,
        btf_available,
        flit_core_path,
        oxidns_path,
        systemctl_path,
        config_dir: cfg_dir.display().to_string(),
        data_dir: data_dir.display().to_string(),
        interfaces,
        config_files,
        geodata_files,
        service_status,
        leak_guard,
        checks,
    }
}

pub(in crate::panel) async fn get_doctor(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let report = collect_report(&panel, &token).await;
    json_resp(StatusCode::OK, serde_json::to_value(&report).unwrap_or_default())
}

pub(in crate::panel) async fn get_interfaces(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    match collect_interfaces() {
        Ok(interfaces) => json_resp(StatusCode::OK, json!({ "interfaces": interfaces })),
        Err(st) => err_resp(st, "interfaces_error", "读取主机网卡接口列表失败"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_json_interfaces_excluding_loopback() {
        let sample = br#"[
          {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536,"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
          {"ifindex":2,"ifname":"ens32","flags":["BROADCAST","MULTICAST","UP"],"mtu":1500,"address":"00:0c:29:11:22:33","addr_info":[{"family":"inet","local":"192.0.2.138","prefixlen":24}]}
        ]"#;
        let ifaces = parse_ip_addr_json(sample);
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0].name, "ens32");
        assert!(ifaces[0].up);
        assert_eq!(ifaces[0].ipv4, vec!["192.0.2.138/24"]);
    }

    #[test]
    fn detects_udp443_block_in_routing_config() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("config.d")).unwrap();
        std::fs::write(
            dir.path().join("config.d").join("30-routing.dae"),
            "l4proto(udp) && dport(443) -> block\nfallback -> Proxy\n",
        )
        .unwrap();
        let (guard, check) = evaluate_leak_guard(dir.path(), true, true);
        assert_eq!(guard["dns_guarded"], true);
        assert_eq!(guard["webrtc_udp443_blocked"], true);
        assert_eq!(check.status, "ok");
    }

    #[test]
    fn expected_configs_checks_oxidns_yaml_not_legacy_40_dns() {
        assert!(EXPECTED_CONFIGS.contains(&"oxidns.yaml"));
        assert!(!EXPECTED_CONFIGS.contains(&"config.d/40-dns.dae"));
    }
}
