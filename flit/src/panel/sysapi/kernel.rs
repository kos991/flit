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

use super::{Panel, doctor, err_resp, json_resp, require_auth};

const XANMOD_KEYRING_PATH: &str = "/etc/apt/keyrings/xanmod-archive-keyring.gpg";
const XANMOD_LIST_PATH: &str = "/etc/apt/sources.list.d/xanmod-release.list";

#[derive(Debug, Clone, Default, Serialize)]
pub(super) struct DistroInfo {
    pub id: String,
    pub version_codename: String,
    pub pretty_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct KernelStatus {
    pub os: String,
    pub arch: String,
    pub distro: DistroInfo,
    pub current_kernel: String,
    pub btf_available: bool,
    pub psabi_level: String,
    pub xanmod_repo_configured: bool,
    pub installed_kernels: Vec<String>,
    pub recommended_package: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct PlanStep {
    pub action: String,
    pub description: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub write_file: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct UpgradePlan {
    pub flavor: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub branch: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub level: String,
    pub arch: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub codename: String,
    pub package: String,
    pub steps: Vec<PlanStep>,
    pub commands: Vec<String>,
    pub reboot_required: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct KernelUpgradeJobStatus {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub running: bool,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub package: String,
    pub step_index: usize,
    pub total_steps: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub step_action: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub step_label: String,
    pub percent: u8,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<PlanStep>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub started_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub finished_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl Default for KernelUpgradeJobStatus {
    fn default() -> Self {
        Self {
            id: String::new(),
            running: false,
            status: "idle".to_string(),
            package: String::new(),
            step_index: 0,
            total_steps: 0,
            step_action: String::new(),
            step_label: String::new(),
            percent: 0,
            steps: Vec::new(),
            logs: Vec::new(),
            started_at: String::new(),
            finished_at: String::new(),
            error: String::new(),
        }
    }
}

pub(super) fn parse_os_release(content: &str) -> DistroInfo {
    let mut info = DistroInfo::default();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let clean = v
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .replace("\\\"", "\"")
            .replace("\\\\", "\\");
        match k.trim() {
            "ID" => info.id = clean,
            "VERSION_CODENAME" => info.version_codename = clean,
            "PRETTY_NAME" => info.pretty_name = clean,
            _ => {}
        }
    }
    info
}

pub(super) fn detect_psabi_level(cpuinfo: &str) -> &'static str {
    const V2: &[&str] = &["cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3"];
    const V3: &[&str] = &[
        "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "movbe", "xsave",
    ];
    const V4: &[&str] = &["avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"];

    let mut sets: Vec<std::collections::HashSet<String>> = Vec::new();
    for line in cpuinfo.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("flags")
        {
            let set = v
                .split_whitespace()
                .map(|f| f.to_ascii_lowercase())
                .collect();
            sets.push(set);
        }
    }
    if sets.is_empty() {
        let set: std::collections::HashSet<String> = cpuinfo
            .split_whitespace()
            .map(|f| f.to_ascii_lowercase())
            .collect();
        sets.push(set);
    }
    let has_all = |req: &[&str]| {
        req.iter()
            .all(|flag| sets.iter().all(|s| s.contains(*flag)))
    };
    if !has_all(V2) {
        "v1"
    } else if !has_all(V3) {
        "v2"
    } else if !has_all(V4) {
        "v3"
    } else {
        "v4"
    }
}

fn go_arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn list_installed_kernels() -> Vec<String> {
    let mut kernels = Vec::new();
    if let Ok(out) = Command::new("dpkg-query")
        .args([
            "-W",
            "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n",
            "linux-image-*",
        ])
        .output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let parts: Vec<_> = line.split('\t').collect();
            if parts.len() >= 3 && parts[2].starts_with("ii") {
                kernels.push(format!("{} ({})", parts[0], parts[1]));
            }
        }
    }
    if kernels.is_empty()
        && let Ok(entries) = std::fs::read_dir("/boot")
    {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(rel) = name.strip_prefix("vmlinuz-") {
                kernels.push(rel.to_string());
            }
        }
    }
    kernels.sort();
    kernels
}

fn recommend_package(arch: &str, psabi: &str) -> String {
    if arch == "amd64" {
        let level = match psabi {
            "v1" | "v2" | "v3" | "v4" => psabi,
            _ => "v3",
        };
        format!("linux-xanmod-x64{level}")
    } else {
        format!("linux-image-{arch}")
    }
}

pub(super) fn collect_status() -> KernelStatus {
    let arch = go_arch_name().to_string();
    let distro = std::fs::read_to_string("/etc/os-release")
        .map(|s| parse_os_release(&s))
        .unwrap_or_default();
    let current_kernel = doctor::read_kernel_release();
    let (btf_available, _) = doctor::check_btf();
    let psabi_level = if arch == "amd64" {
        std::fs::read_to_string("/proc/cpuinfo")
            .map(|s| detect_psabi_level(&s).to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let xanmod_repo_configured = (Path::new(XANMOD_LIST_PATH).is_file()
        || Path::new("/etc/apt/sources.list.d/xanmod.sources").is_file())
        && [
            "/usr/share/keyrings/xanmod-archive-keyring.asc",
            "/usr/share/keyrings/xanmod-archive-keyring.gpg",
            "/etc/apt/keyrings/xanmod-archive-keyring.asc",
            "/etc/apt/keyrings/xanmod-archive-keyring.gpg",
        ]
        .iter()
        .any(|p| Path::new(p).is_file());
    let installed_kernels = list_installed_kernels();
    let recommended_package = recommend_package(&arch, &psabi_level);
    KernelStatus {
        os: std::env::consts::OS.to_string(),
        arch,
        distro,
        current_kernel,
        btf_available,
        psabi_level,
        xanmod_repo_configured,
        installed_kernels,
        recommended_package,
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::panel) struct KernelUpgradeReq {
    flavor: String,
    branch: String,
    level: String,
    dry_run: bool,
    yes: bool,
    reboot: bool,
    #[serde(rename = "async")]
    async_job: bool,
}

fn build_plan(req: &KernelUpgradeReq, status: &KernelStatus) -> Result<UpgradePlan, String> {
    let flavor_raw = req.flavor.trim().to_ascii_lowercase();
    let flavor = if flavor_raw.is_empty() {
        if status.arch == "amd64" {
            "xanmod"
        } else {
            "debian-backports"
        }
    } else {
        flavor_raw.as_str()
    };
    let branch_raw = req.branch.trim().to_ascii_lowercase();
    let branch = if branch_raw.is_empty() {
        "main"
    } else {
        branch_raw.as_str()
    };
    let level_raw = req.level.trim().to_ascii_lowercase();
    let level = if level_raw.is_empty() || level_raw == "auto" {
        if matches!(status.psabi_level.as_str(), "v1" | "v2" | "v3" | "v4") {
            status.psabi_level.as_str()
        } else {
            "v3"
        }
    } else {
        level_raw.as_str()
    };
    if !matches!(flavor, "xanmod" | "debian-backports") {
        return Err(format!("unsupported kernel flavor {flavor:?}"));
    }
    if !matches!(branch, "main" | "lts" | "edge") {
        return Err(format!("unsupported xanmod branch {branch:?}"));
    }
    if !matches!(level, "v1" | "v2" | "v3" | "v4") {
        return Err(format!("unsupported psABI level {level:?}"));
    }
    if flavor == "xanmod" && status.arch != "amd64" {
        return Err("XanMod kernels are only supported on amd64".to_string());
    }

    let codename = if !status.distro.version_codename.is_empty() {
        status.distro.version_codename.clone()
    } else {
        "trixie".to_string()
    };
    let mut steps = Vec::new();
    let mut commands = Vec::new();
    let package =
        super::admin::kernel_package(flavor, branch, level, true).map_err(|e| e.to_string())?;
    let mut args = vec![
        "install".to_string(),
        "-y".into(),
        "--no-install-recommends".into(),
        "--no-remove".into(),
    ];
    if flavor == "debian-backports" {
        if codename != "trixie" {
            return Err("仅支持 Debian trixie-backports".into());
        }
        args.extend(["-t".into(), "trixie-backports".into()]);
    }
    args.push(package.clone());
    commands.push(format!("apt-get {}", args.join(" ")));
    steps.push(PlanStep {
        action: "exec".into(),
        description: format!("仅从已配置的软件源安装 {package}"),
        command: "apt-get".into(),
        args,
        write_file: String::new(),
        content: String::new(),
    });
    if req.reboot {
        steps.push(PlanStep {
            action: "reboot".to_string(),
            description: "重启宿主机以加载新内核".to_string(),
            command: "systemctl".to_string(),
            args: vec!["reboot".into()],
            write_file: String::new(),
            content: String::new(),
        });
        commands.push("systemctl reboot".to_string());
    }

    Ok(UpgradePlan {
        flavor: flavor.to_string(),
        branch: branch.to_string(),
        level: level.to_string(),
        arch: status.arch.clone(),
        codename,
        package: package.clone(),
        steps,
        commands,
        reboot_required: true,
        message: format!("已生成内核升级方案：{package}"),
    })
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

pub(super) fn map_job_to_kernel_status(job: &Value) -> KernelUpgradeJobStatus {
    let state = job["state"].as_str().unwrap_or("idle");
    if state == "idle" {
        return KernelUpgradeJobStatus::default();
    }
    let id = job["id"].as_str().unwrap_or("").to_owned();
    let payload = &job["payload"];
    let result = &job["result"];
    let package = result["package"]
        .as_str()
        .or_else(|| payload["package"].as_str())
        .unwrap_or("")
        .to_owned();
    let steps: Vec<PlanStep> = payload
        .get("steps")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let total_steps = payload["total_steps"]
        .as_u64()
        .map(|n| n as usize)
        .unwrap_or_else(|| if steps.is_empty() { 1 } else { steps.len() });
    let percent = job["progress"].as_u64().unwrap_or(0).min(100) as u8;
    let started_at = job["created_at"].as_str().unwrap_or("").to_owned();
    let updated_at = job["updated_at"].as_str().unwrap_or("").to_owned();
    let raw_error = job["error"].as_str().unwrap_or("").to_owned();

    let (running, status, step_action, step_label, step_index, finished_at, error) = match state {
        "queued" => (
            true,
            "running",
            "queued",
            "排队等待执行内核升级",
            0,
            String::new(),
            String::new(),
        ),
        "running" => {
            let idx = if total_steps > 0 {
                ((percent as usize * total_steps) / 100).min(total_steps.saturating_sub(1))
            } else {
                0
            };
            (
                true,
                "running",
                "running",
                "正在执行内核升级",
                idx,
                String::new(),
                String::new(),
            )
        }
        "succeeded" => (
            false,
            "succeeded",
            "done",
            "内核升级完成",
            total_steps,
            updated_at,
            String::new(),
        ),
        "cancelled" => (
            false,
            "failed",
            "cancelled",
            "内核升级已取消",
            0,
            updated_at,
            if raw_error.is_empty() {
                "cancelled".to_owned()
            } else {
                raw_error
            },
        ),
        "failed" => (
            false,
            "failed",
            "failed",
            "内核升级失败",
            0,
            updated_at,
            raw_error,
        ),
        _ => return KernelUpgradeJobStatus::default(),
    };

    KernelUpgradeJobStatus {
        id,
        running,
        status: status.to_owned(),
        package,
        step_index,
        total_steps,
        step_action: step_action.to_owned(),
        step_label: step_label.to_owned(),
        percent: if status == "succeeded" { 100 } else { percent },
        steps,
        logs: Vec::new(),
        started_at,
        finished_at,
        error,
    }
}

fn apply_job_events(status: &mut KernelUpgradeJobStatus, events: &[Value]) {
    for ev in events {
        if let Some(msg) = ev["message"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
            status.logs.push(msg.to_owned());
            if status.running {
                status.step_label = msg.to_owned();
            }
        }
    }
}

pub(in crate::panel) async fn get_upgrade_status(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let list_val = match super::supervisor_call("job.list", json!({ "limit": 50 })).await {
        Ok(v) => v,
        Err((st, msg)) => {
            let code = if st == StatusCode::SERVICE_UNAVAILABLE {
                "supervisor_unavailable"
            } else {
                "kernel_upgrade_status_failed"
            };
            return err_resp(st, code, &msg);
        }
    };
    let latest_id = list_val["jobs"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|j| j["kind"].as_str() == Some("kernel.upgrade"))
        })
        .and_then(|j| j["id"].as_str())
        .map(str::to_owned);
    let Some(job_id) = latest_id else {
        return json_resp(
            StatusCode::OK,
            serde_json::to_value(KernelUpgradeJobStatus::default()).unwrap_or_default(),
        );
    };
    let detail = match super::supervisor_call(
        "job.get",
        json!({ "job_id": job_id, "since_event_id": 0 }),
    )
    .await
    {
        Ok(v) => v,
        Err((st, msg)) => {
            let code = if st == StatusCode::SERVICE_UNAVAILABLE {
                "supervisor_unavailable"
            } else {
                "kernel_upgrade_status_failed"
            };
            return err_resp(st, code, &msg);
        }
    };
    let mut mapped = map_job_to_kernel_status(&detail["job"]);
    if let Some(events) = detail["events"].as_array() {
        apply_job_events(&mut mapped, events);
    }
    json_resp(
        StatusCode::OK,
        serde_json::to_value(mapped).unwrap_or_default(),
    )
}

pub(in crate::panel) async fn post_upgrade(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<KernelUpgradeReq>,
) -> Response {
    if let Err(r) = require_auth(&panel, &headers).await {
        return r;
    }
    if !req.dry_run && !req.yes {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_kernel_upgrade_option",
            "kernel upgrade requires yes=true confirmation (or set dry_run=true to preview)",
        );
    }
    let status = collect_status();
    let mut plan = match build_plan(&req, &status) {
        Ok(p) => p,
        Err(msg) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_kernel_upgrade_option",
                &msg,
            );
        }
    };
    if req.dry_run {
        let addon_key = format!("{}-{}-{}", plan.flavor, plan.branch, plan.level);
        if let Some((manifest_url, manifest)) = super::updater::fetch_manifest_json(&panel.client).await {
            let entry = &manifest["addons"]["kernel"][&status.arch][&addon_key];
            let u = entry["deb_url"].as_str().unwrap_or("").trim();
            let s = entry["deb_sha256"].as_str().unwrap_or("").trim();
            if !u.is_empty() && !s.is_empty() && super::validate_manifest_url(u).is_ok() {
                let pkg_name = entry["package"].as_str().unwrap_or(&plan.package);
                plan.message = format!("已生成内核升级方案：{pkg_name}（镜像源 {manifest_url}）");
                if let Some(first) = plan.steps.first_mut() {
                    first.description = format!("从镜像源下载并校验安装 {pkg_name}");
                }
            }
        }
        return json_resp(
            StatusCode::OK,
            json!({
                "dry_run": true,
                "executed": false,
                "plan": plan,
                "outputs": [],
                "reboot_required": plan.reboot_required,
                "rebooted": false,
                "message": plan.message,
            }),
        );
    }

    let job = match super::supervisor_call(
        "job.submit",
        json!({
            "kind": "kernel.upgrade",
            "payload": {
                "flavor": plan.flavor,
                "branch": plan.branch,
                "level": plan.level,
                "yes": req.yes,
                "reboot": req.reboot,
                "package": plan.package,
                "total_steps": plan.steps.len(),
                "steps": plan.steps,
            },
        }),
    )
    .await
    {
        Ok(v) => v,
        Err((StatusCode::CONFLICT, _)) => {
            return err_resp(
                StatusCode::CONFLICT,
                "kernel_upgrade_busy",
                "another kernel upgrade is already in progress",
            );
        }
        Err((st, msg)) => {
            let code = if st == StatusCode::SERVICE_UNAVAILABLE {
                "supervisor_unavailable"
            } else {
                "kernel_upgrade_submit_failed"
            };
            return err_resp(st, code, &msg);
        }
    };
    let snap = map_job_to_kernel_status(&job);

    if req.async_job {
        json_resp(
            StatusCode::ACCEPTED,
            json!({ "accepted": true, "job": snap }),
        )
    } else {
        json_resp(
            StatusCode::ACCEPTED,
            json!({
                "dry_run": false,
                "executed": false,
                "accepted": true,
                "job": snap,
                "plan": plan,
                "message": "内核升级任务已在后台启动，请轮询 /sys/kernel/upgrade/status",
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_debian_trixie_os_release_and_psabi_v3() {
        let info = parse_os_release(
            "ID=debian\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"Debian GNU/Linux 13\"\n",
        );
        assert_eq!(info.id, "debian");
        assert_eq!(info.version_codename, "trixie");
        assert_eq!(
            detect_psabi_level(
                "flags : fpu cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave"
            ),
            "v3"
        );
        assert_eq!(
            detect_psabi_level(
                "flags : cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave avx512f avx512bw avx512cd avx512dq avx512vl"
            ),
            "v4"
        );
    }

    #[test]
    fn plans_xanmod_dry_run_for_amd64() {
        let status = KernelStatus {
            os: "linux".into(),
            arch: "amd64".into(),
            distro: DistroInfo {
                id: "debian".into(),
                version_codename: "trixie".into(),
                pretty_name: "Debian 13".into(),
            },
            current_kernel: "6.12.117+deb13-amd64".into(),
            btf_available: true,
            psabi_level: "v3".into(),
            xanmod_repo_configured: false,
            installed_kernels: vec![],
            recommended_package: "linux-xanmod-x64v3".into(),
        };
        let req = KernelUpgradeReq {
            flavor: "xanmod".into(),
            branch: "lts".into(),
            level: "auto".into(),
            dry_run: true,
            yes: false,
            reboot: false,
            async_job: false,
        };
        let plan = build_plan(&req, &status).unwrap();
        assert_eq!(plan.package, "linux-xanmod-lts-x64v3");
        assert_eq!(plan.steps.len(), 1);
    }

    #[test]
    fn maps_job_record_states_to_legacy_kernel_status() {
        let queued = json!({
            "id": "job-1",
            "kind": "kernel.upgrade",
            "state": "queued",
            "progress": 0,
            "payload": {
                "package": "linux-xanmod-x64v3",
                "total_steps": 2,
                "steps": [{
                    "action": "exec",
                    "description": "install",
                    "command": "apt-get",
                    "args": ["install", "-y", "linux-xanmod-x64v3"]
                }]
            },
            "result": null,
            "error": null,
            "created_at": "2026-12-23T01:00:00Z",
            "updated_at": "2026-12-23T01:00:00Z"
        });
        let q = serde_json::to_value(map_job_to_kernel_status(&queued)).unwrap();
        assert_eq!(q["id"], "job-1");
        assert_eq!(q["running"], true);
        assert_eq!(q["status"], "running");
        assert_eq!(q["package"], "linux-xanmod-x64v3");
        assert_eq!(q["step_index"], 0);
        assert_eq!(q["total_steps"], 2);
        assert_eq!(q["step_action"], "queued");
        assert_eq!(q["percent"], 0);
        assert_eq!(q["started_at"], "2026-12-23T01:00:00Z");
        assert!(q.get("finished_at").is_none());
        assert!(q.get("error").is_none());
        assert_eq!(q["steps"].as_array().unwrap().len(), 1);

        let running = json!({
            "id": "job-1",
            "kind": "kernel.upgrade",
            "state": "running",
            "progress": 70,
            "payload": { "package": "linux-xanmod-x64v3", "total_steps": 2 },
            "result": null,
            "error": null,
            "created_at": "2026-12-23T01:00:00Z",
            "updated_at": "2026-12-23T01:00:10Z"
        });
        let r = serde_json::to_value(map_job_to_kernel_status(&running)).unwrap();
        assert_eq!(r["running"], true);
        assert_eq!(r["status"], "running");
        assert_eq!(r["step_index"], 1);
        assert_eq!(r["total_steps"], 2);
        assert_eq!(r["percent"], 70);
        assert_eq!(r["step_action"], "running");
        assert!(r.get("finished_at").is_none());

        let succeeded = json!({
            "id": "job-1",
            "kind": "kernel.upgrade",
            "state": "succeeded",
            "progress": 100,
            "payload": { "total_steps": 2 },
            "result": { "package": "linux-xanmod-lts-x64v3" },
            "error": null,
            "created_at": "2026-12-23T01:00:00Z",
            "updated_at": "2026-12-23T01:01:00Z"
        });
        let s = serde_json::to_value(map_job_to_kernel_status(&succeeded)).unwrap();
        assert_eq!(s["running"], false);
        assert_eq!(s["status"], "succeeded");
        assert_eq!(s["package"], "linux-xanmod-lts-x64v3");
        assert_eq!(s["step_index"], 2);
        assert_eq!(s["total_steps"], 2);
        assert_eq!(s["step_action"], "done");
        assert_eq!(s["percent"], 100);
        assert_eq!(s["finished_at"], "2026-12-23T01:01:00Z");
        assert!(s.get("error").is_none());

        let failed = json!({
            "id": "job-1",
            "kind": "kernel.upgrade",
            "state": "failed",
            "progress": 40,
            "payload": { "package": "linux-xanmod-x64v3", "total_steps": 2 },
            "result": null,
            "error": "apt-get failed",
            "created_at": "2026-12-23T01:00:00Z",
            "updated_at": "2026-12-23T01:00:20Z"
        });
        let f = serde_json::to_value(map_job_to_kernel_status(&failed)).unwrap();
        assert_eq!(f["running"], false);
        assert_eq!(f["status"], "failed");
        assert_eq!(f["percent"], 40);
        assert_eq!(f["error"], "apt-get failed");
        assert_eq!(f["finished_at"], "2026-12-23T01:00:20Z");
        assert_eq!(f["step_action"], "failed");
        assert_eq!(f["step_index"], 0);

        let cancelled = json!({
            "id": "job-1",
            "kind": "kernel.upgrade",
            "state": "cancelled",
            "progress": 30,
            "payload": { "package": "linux-xanmod-x64v3", "total_steps": 2 },
            "result": null,
            "error": null,
            "created_at": "2026-12-23T01:00:00Z",
            "updated_at": "2026-12-23T01:00:15Z"
        });
        let c = serde_json::to_value(map_job_to_kernel_status(&cancelled)).unwrap();
        assert_eq!(c["running"], false);
        assert_eq!(c["status"], "failed");
        assert_eq!(c["step_action"], "cancelled");
        assert_eq!(c["error"], "cancelled");
        assert_eq!(c["finished_at"], "2026-12-23T01:00:15Z");
    }
}
