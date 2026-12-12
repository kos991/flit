use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Panel, err_resp, json_resp, require_auth};

const FLIT_SYSCTL_PATH: &str = "/etc/sysctl.d/99-flit-tcp.conf";
const LEGACY_SYSCTL_PATH: &str = "/etc/sysctl.d/99-honk-tcp.conf";
const SYSCTL_BACKUP_SUFFIX: &str = ".bak";

const STATUS_SYSCTL_KEYS: &[&str] = &[
    "net.ipv4.tcp_congestion_control",
    "net.core.default_qdisc",
    "net.ipv4.tcp_available_congestion_control",
    "net.core.rmem_default",
    "net.core.wmem_default",
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.ipv4.tcp_mem",
    "net.core.netdev_max_backlog",
    "net.core.somaxconn",
    "net.ipv4.tcp_max_syn_backlog",
    "net.netfilter.nf_conntrack_max",
    "net.ipv4.tcp_fastopen",
    "net.ipv4.tcp_mtu_probing",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_autocorking",
    "net.core.busy_read",
    "net.core.busy_poll",
    "net.ipv4.tcp_notsent_lowat",
    "net.ipv4.ip_forward",
];

#[derive(Debug, Clone, Serialize)]
pub(super) struct BbrStatus {
    pub enabled: bool,
    pub active_cc: String,
    pub available_cc: Vec<String>,
    pub active_qdisc: String,
    pub cake_active: bool,
    pub persisted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct StackExtrasStatus {
    pub cake_active: bool,
    pub quic_reject_rule: bool,
    pub ip_forward: bool,
    pub tc_summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct TuneStatus {
    pub os: String,
    pub cpus: usize,
    pub mem_total_mb: u64,
    pub config_path: String,
    pub config_exists: bool,
    pub active_cc: String,
    pub active_qdisc: String,
    pub recommended_profile: String,
    pub sysctl: BTreeMap<String, String>,
    pub bbr: BbrStatus,
    pub stack_extras: StackExtrasStatus,
}

fn read_sysctl(key: &str) -> Option<String> {
    let rel = key.replace('.', "/");
    let path = format!("/proc/sys/{rel}");
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
}

fn mem_total_mb() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|raw| {
            raw.lines().find_map(|line| {
                let rest = line.strip_prefix("MemTotal:")?.trim();
                let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                Some(kb / 1024)
            })
        })
        .unwrap_or(0)
}

pub(super) fn recommend_profile(mem_mb: u64) -> &'static str {
    if mem_mb > 0 && mem_mb < 1536 {
        "low-mem"
    } else if mem_mb >= 4096 {
        "aggressive"
    } else {
        "balanced"
    }
}

fn active_sysctl_path() -> &'static str {
    if Path::new(FLIT_SYSCTL_PATH).is_file() || !Path::new(LEGACY_SYSCTL_PATH).is_file() {
        FLIT_SYSCTL_PATH
    } else {
        LEGACY_SYSCTL_PATH
    }
}

fn collect_stack_extras(ip_forward: bool) -> StackExtrasStatus {
    let tc_out = Command::new("tc")
        .args(["-j", "-s", "qdisc", "show"])
        .output();
    let (cake_active, tc_summary) = match tc_out {
        Ok(res) if res.status.success() => {
            let rows: Vec<Value> = serde_json::from_slice(&res.stdout).unwrap_or_default();
            let cakes: Vec<String> = rows
                .iter()
                .filter(|r| r["kind"].as_str() == Some("cake"))
                .filter_map(|r| r["dev"].as_str().map(str::to_string))
                .collect();
            let active = !cakes.is_empty();
            let summary = if active {
                format!("CAKE 已挂载 ({})", cakes.join(", "))
            } else {
                "未检测到活跃 CAKE 队列".to_string()
            };
            (active, summary)
        }
        _ => (false, "tc 不可用".to_string()),
    };
    let quic_reject_rule = [
        "/etc/flit/config.d/30-routing.dae",
        "/etc/honk/config.d/30-routing.dae",
    ]
    .into_iter()
    .filter_map(|p| std::fs::read_to_string(p).ok())
    .any(|s| s.contains("dport(443)") && s.contains("block"));
    StackExtrasStatus {
        cake_active,
        quic_reject_rule,
        ip_forward,
        tc_summary,
    }
}

pub(super) fn collect_status() -> TuneStatus {
    let mut sysctl = BTreeMap::new();
    for &key in STATUS_SYSCTL_KEYS {
        if let Some(val) = read_sysctl(key) {
            sysctl.insert(key.to_string(), val);
        }
    }
    let cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let mem_mb = mem_total_mb();
    let cfg_path = active_sysctl_path();
    let config_exists = Path::new(cfg_path).is_file();
    let active_cc = sysctl
        .get("net.ipv4.tcp_congestion_control")
        .cloned()
        .unwrap_or_default();
    let available_cc = sysctl
        .get("net.ipv4.tcp_available_congestion_control")
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();
    let active_qdisc = sysctl
        .get("net.core.default_qdisc")
        .cloned()
        .unwrap_or_default();
    let ip_forward = sysctl.get("net.ipv4.ip_forward").map(String::as_str) == Some("1");
    let stack_extras = collect_stack_extras(ip_forward);
    let bbr = BbrStatus {
        enabled: active_cc.starts_with("bbr"),
        active_cc: active_cc.clone(),
        available_cc,
        active_qdisc: active_qdisc.clone(),
        cake_active: stack_extras.cake_active,
        persisted: config_exists,
    };

    TuneStatus {
        os: std::env::consts::OS.to_string(),
        cpus,
        mem_total_mb: mem_mb,
        config_path: cfg_path.to_string(),
        config_exists,
        active_cc,
        active_qdisc,
        recommended_profile: recommend_profile(mem_mb).to_string(),
        sysctl,
        bbr,
        stack_extras,
    }
}

pub(super) fn render_sysctl_profile(
    profile: &str,
    bandwidth_mbps: u64,
    rtt_ms: u64,
    cc: &str,
    qdisc: &str,
) -> Result<(BTreeMap<String, String>, String, i64, i64), String> {
    let resolved = match profile {
        "" | "auto" => recommend_profile(mem_total_mb()),
        "balanced" | "aggressive" | "low-mem" => profile,
        other => return Err(format!("unsupported tune profile {other:?}")),
    };
    let cc = if cc.is_empty() { "bbr" } else { cc };
    if !matches!(cc, "bbr" | "cubic" | "reno") {
        return Err(format!("unsupported congestion control {cc:?}"));
    }
    let qdisc = if qdisc.is_empty() { "fq" } else { qdisc };
    if !matches!(qdisc, "fq" | "cake" | "fq_codel") {
        return Err(format!("unsupported qdisc {qdisc:?}"));
    }
    let bw = if bandwidth_mbps == 0 {
        500
    } else {
        bandwidth_mbps.clamp(10, 40_000)
    };
    let rtt = if rtt_ms == 0 {
        150
    } else {
        rtt_ms.clamp(5, 1000)
    };
    let bdp_bytes = ((bw as i64 * 125_000) * (rtt as i64)) / 1000;
    let max_buf = match resolved {
        "low-mem" => (bdp_bytes * 2).clamp(2 * 1024 * 1024, 8 * 1024 * 1024),
        "aggressive" => (bdp_bytes * 4).clamp(16 * 1024 * 1024, 64 * 1024 * 1024),
        _ => (bdp_bytes * 3).clamp(8 * 1024 * 1024, 32 * 1024 * 1024),
    };

    let mut params = BTreeMap::new();
    params.insert("net.ipv4.tcp_congestion_control".into(), cc.into());
    params.insert("net.core.default_qdisc".into(), qdisc.into());
    params.insert("net.core.rmem_max".into(), max_buf.to_string());
    params.insert("net.core.wmem_max".into(), max_buf.to_string());
    params.insert("net.ipv4.tcp_rmem".into(), format!("4096 131072 {max_buf}"));
    params.insert("net.ipv4.tcp_wmem".into(), format!("4096 65536 {max_buf}"));
    params.insert("net.ipv4.tcp_slow_start_after_idle".into(), "0".into());
    params.insert("net.ipv4.tcp_mtu_probing".into(), "1".into());
    params.insert("net.ipv4.tcp_fastopen".into(), "3".into());
    params.insert("net.ipv4.ip_forward".into(), "1".into());

    let mut content = format!("# Managed by Flit gateway ({resolved}, {bw}Mbps, {rtt}ms RTT)\n");
    for (k, v) in &params {
        content.push_str(&format!("{k} = {v}\n"));
    }
    Ok((params, content, bdp_bytes, max_buf))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct TuneApplyReq {
    profile: String,
    bandwidth_mbps: u64,
    rtt_ms: u64,
    cc: String,
    qdisc: String,
    dry_run: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct TuneExtrasReq {
    cake: Option<bool>,
    route_tune: Option<bool>,
    pkt_qos: Option<bool>,
    quic_reject: Option<bool>,
}

pub(in crate::panel) async fn get_status(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    json_resp(
        StatusCode::OK,
        serde_json::to_value(collect_status()).unwrap_or_default(),
    )
}

pub(in crate::panel) async fn post_probe(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let default_if = Command::new("ip")
        .args(["-j", "route", "show", "default"])
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice::<Vec<Value>>(&o.stdout).ok())
        .and_then(|rows| {
            rows.first()
                .and_then(|r| r["dev"].as_str().map(str::to_string))
        })
        .unwrap_or_default();
    let link_speed = if !default_if.is_empty() {
        std::fs::read_to_string(format!("/sys/class/net/{default_if}/speed"))
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(0)
    } else {
        0
    };
    let bw = if link_speed > 0 {
        link_speed.min(2500)
    } else {
        500
    };
    let rtt = 150i64;
    let bdp_bytes = (bw * 125_000 * rtt) / 1000;
    let max_buf = (bdp_bytes * 3).clamp(8 * 1024 * 1024, 32 * 1024 * 1024);
    json_resp(
        StatusCode::OK,
        json!({
            "interface": default_if,
            "link_speed_mbps": link_speed,
            "measured_mbps": 0,
            "measured_rtt_ms": 0,
            "bandwidth_mbps": bw,
            "rtt_ms": rtt,
            "bdp_bytes": bdp_bytes,
            "max_buffer_bytes": max_buf,
            "source": if link_speed > 0 { "nic_link" } else { "default" },
            "note": if link_speed > 0 {
                format!("检测到默认出口 {default_if} 链路速率 {link_speed} Mbps")
            } else {
                "使用默认网关 BDP 基准值 (500 Mbps / 150 ms)".to_string()
            },
        }),
    )
}

pub(in crate::panel) async fn post_apply(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<TuneApplyReq>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let resolved_profile = match req.profile.trim() {
        "" | "auto" => recommend_profile(mem_total_mb()).to_string(),
        other => other.to_string(),
    };
    let (params, content, bdp_bytes, max_buf) = match render_sysctl_profile(
        &resolved_profile,
        req.bandwidth_mbps,
        req.rtt_ms,
        req.cc.trim(),
        req.qdisc.trim(),
    ) {
        Ok(v) => v,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, "invalid_tune_option", &msg),
    };
    let diff: Vec<Value> = params
        .iter()
        .map(|(k, after)| {
            let before = read_sysctl(k).unwrap_or_default();
            json!({ "key": k, "before": before, "after": after })
        })
        .collect();
    let rendered = json!({
        "requested_profile": req.profile,
        "profile": resolved_profile,
        "bandwidth_mbps": if req.bandwidth_mbps == 0 { 500 } else { req.bandwidth_mbps },
        "rtt_ms": if req.rtt_ms == 0 { 150 } else { req.rtt_ms },
        "cc": if req.cc.is_empty() { "bbr" } else { req.cc.as_str() },
        "qdisc": if req.qdisc.is_empty() { "fq" } else { req.qdisc.as_str() },
        "bdp_bytes": bdp_bytes,
        "max_buffer_bytes": max_buf,
        "params": params,
        "content": content,
    });
    if req.dry_run {
        return json_resp(
            StatusCode::OK,
            json!({
                "dry_run": true,
                "applied": false,
                "config_path": FLIT_SYSCTL_PATH,
                "profile": resolved_profile,
                "rendered": rendered,
                "diff": diff,
                "sysctl_applied": false,
                "message": "已生成内核调优预览 diff",
            }),
        );
    }

    let backup_path = format!("{FLIT_SYSCTL_PATH}{SYSCTL_BACKUP_SUFFIX}");
    if Path::new(FLIT_SYSCTL_PATH).is_file() {
        let _ = std::fs::copy(FLIT_SYSCTL_PATH, &backup_path);
    }
    if let Some(parent) = Path::new(FLIT_SYSCTL_PATH).parent() {
        if let Err(err) = std::fs::create_dir_all(parent) {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tune_apply_failed",
                &format!("create sysctl.d dir: {err}"),
            );
        }
    }
    if let Err(err) = std::fs::write(FLIT_SYSCTL_PATH, &content) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tune_apply_failed",
            &format!("write sysctl config: {err}"),
        );
    }
    let out = Command::new("sysctl")
        .args(["-p", FLIT_SYSCTL_PATH])
        .output();
    let sysctl_applied = out.as_ref().is_ok_and(|o| o.status.success());
    if !sysctl_applied {
        let stderr = out
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
            .unwrap_or_else(|| "sysctl execution failed".to_string());
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tune_apply_failed",
            &stderr,
        );
    }

    json_resp(
        StatusCode::OK,
        json!({
            "dry_run": false,
            "applied": true,
            "config_path": FLIT_SYSCTL_PATH,
            "backup_path": backup_path,
            "profile": resolved_profile,
            "rendered": rendered,
            "diff": diff,
            "sysctl_applied": true,
            "message": format!("已应用 {resolved_profile} 内核参数至 {FLIT_SYSCTL_PATH}"),
        }),
    )
}

pub(in crate::panel) async fn post_rollback(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let backup_path = format!("{FLIT_SYSCTL_PATH}{SYSCTL_BACKUP_SUFFIX}");
    if Path::new(&backup_path).is_file() {
        if let Err(err) = std::fs::rename(&backup_path, FLIT_SYSCTL_PATH) {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tune_rollback_failed",
                &err.to_string(),
            );
        }
        if !Command::new("sysctl")
            .arg("--system")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tune_reload_failed",
                "配置文件已变更，sysctl 重载失败",
            );
        }
        return json_resp(
            StatusCode::OK,
            json!({ "ok": true, "restored": true, "message": "已回滚至先前 sysctl 配置" }),
        );
    }
    if Path::new(FLIT_SYSCTL_PATH).is_file() {
        if let Err(err) = std::fs::remove_file(FLIT_SYSCTL_PATH) {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tune_rollback_failed",
                &err.to_string(),
            );
        }
        if !Command::new("sysctl")
            .arg("--system")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tune_reload_failed",
                "配置文件已变更，sysctl 重载失败",
            );
        }
        return json_resp(
            StatusCode::OK,
            json!({ "ok": true, "restored": true, "message": "已移除托管 sysctl 配置并重载系统默认参数" }),
        );
    }
    json_resp(
        StatusCode::OK,
        json!({ "ok": true, "restored": false, "message": "当前无待回滚的托管调优文件" }),
    )
}

pub(in crate::panel) async fn post_extras(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<TuneExtrasReq>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let ip_fwd = read_sysctl("net.ipv4.ip_forward").as_deref() == Some("1");
    let status = collect_stack_extras(ip_fwd);
    let matches = req.cake.is_none_or(|v| v == status.cake_active)
        && req.quic_reject.is_none_or(|v| v == status.quic_reject_rule)
        && req.route_tune.is_none()
        && req.pkt_qos.is_none();
    if !matches {
        return err_resp(
            StatusCode::CONFLICT,
            "external_tuning_required",
            "请通过 flit qos 和路由规则管理这些设置，面板未修改系统状态",
        );
    }
    json_resp(
        StatusCode::OK,
        json!({"ok":true,"changed":false,"status":status}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_bdp_sysctl_profile_for_balanced_and_low_mem() {
        let (params, content, bdp, max_buf) =
            render_sysctl_profile("balanced", 1000, 100, "bbr", "fq").unwrap();
        assert_eq!(bdp, 12_500_000);
        assert_eq!(max_buf, 32 * 1024 * 1024);
        assert_eq!(
            params.get("net.ipv4.tcp_congestion_control").unwrap(),
            "bbr"
        );
        assert!(content.contains("net.ipv4.ip_forward = 1"));
        assert!(render_sysctl_profile("bogus", 500, 100, "bbr", "fq").is_err());
    }
}
