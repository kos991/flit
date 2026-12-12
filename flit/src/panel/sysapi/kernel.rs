use std::path::Path;
use std::process::Command;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Panel, doctor, err_resp, iso_now, json_resp, require_auth};

const XANMOD_KEY_URL: &str = "https://dl.xanmod.org/archive.key";
const XANMOD_KEYRING_PATH: &str = "/etc/apt/keyrings/xanmod-archive-keyring.gpg";
const XANMOD_LIST_PATH: &str = "/etc/apt/sources.list.d/xanmod-release.list";
const BACKPORTS_LIST_PATH: &str = "/etc/apt/sources.list.d/flit-backports.list";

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

#[derive(Debug, Clone, Serialize)]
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
    const V3: &[&str] = &["avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "movbe", "xsave"];
    const V4: &[&str] = &["avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"];

    let mut sets: Vec<std::collections::HashSet<String>> = Vec::new();
    for line in cpuinfo.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("flags")
        {
            let set = v.split_whitespace().map(|f| f.to_ascii_lowercase()).collect();
            sets.push(set);
        }
    }
    if sets.is_empty() {
        let set: std::collections::HashSet<String> =
            cpuinfo.split_whitespace().map(|f| f.to_ascii_lowercase()).collect();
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
        .args(["-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n", "linux-image-*"])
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
    let xanmod_repo_configured =
        Path::new(XANMOD_LIST_PATH).is_file() && Path::new(XANMOD_KEYRING_PATH).is_file();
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
    let package = if flavor == "xanmod" {
        let pkg = if branch == "main" {
            format!("linux-xanmod-x64{level}")
        } else {
            format!("linux-xanmod-{branch}-x64{level}")
        };
        let repo_line = format!("deb [signed-by={XANMOD_KEYRING_PATH}] http://deb.xanmod.org releases main\n");
        steps.push(PlanStep {
            action: "fetch_gpg_key".to_string(),
            description: format!("下载并安装 XanMod GPG 密钥至 {XANMOD_KEYRING_PATH}"),
            command: XANMOD_KEY_URL.to_string(),
            args: Vec::new(),
            write_file: XANMOD_KEYRING_PATH.to_string(),
            content: String::new(),
        });
        steps.push(PlanStep {
            action: "write_file".to_string(),
            description: format!("写入 APT 源列表 {XANMOD_LIST_PATH}"),
            command: String::new(),
            args: Vec::new(),
            write_file: XANMOD_LIST_PATH.to_string(),
            content: repo_line,
        });
        steps.push(PlanStep {
            action: "exec".to_string(),
            description: "刷新 APT 软件源索引".to_string(),
            command: "apt-get".to_string(),
            args: vec!["update".into()],
            write_file: String::new(),
            content: String::new(),
        });
        steps.push(PlanStep {
            action: "exec".to_string(),
            description: format!("安装目标内核包 {pkg}"),
            command: "apt-get".to_string(),
            args: vec!["install".into(), "-y".into(), pkg.clone()],
            write_file: String::new(),
            content: String::new(),
        });
        commands.push(format!("curl -fsSL {XANMOD_KEY_URL} | gpg --dearmor -o {XANMOD_KEYRING_PATH}"));
        commands.push("apt-get update".to_string());
        commands.push(format!("apt-get install -y {pkg}"));
        pkg
    } else {
        let pkg = format!("linux-image-{}", status.arch);
        let bp_line = format!("deb http://deb.debian.org/debian {codename}-backports main\n");
        steps.push(PlanStep {
            action: "write_file".to_string(),
            description: format!("配置 {codename}-backports 源列表"),
            command: String::new(),
            args: Vec::new(),
            write_file: BACKPORTS_LIST_PATH.to_string(),
            content: bp_line,
        });
        steps.push(PlanStep {
            action: "exec".to_string(),
            description: "刷新 APT 软件源索引".to_string(),
            command: "apt-get".to_string(),
            args: vec!["update".into()],
            write_file: String::new(),
            content: String::new(),
        });
        steps.push(PlanStep {
            action: "exec".to_string(),
            description: format!("安装 backports 内核包 {pkg}"),
            command: "apt-get".to_string(),
            args: vec![
                "install".into(),
                "-y".into(),
                "-t".into(),
                format!("{codename}-backports"),
                pkg.clone(),
            ],
            write_file: String::new(),
            content: String::new(),
        });
        commands.push("apt-get update".to_string());
        commands.push(format!("apt-get install -y -t {codename}-backports {pkg}"));
        pkg
    };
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

pub(in crate::panel) async fn get_status(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    json_resp(
        StatusCode::OK,
        serde_json::to_value(collect_status()).unwrap_or_default(),
    )
}

pub(in crate::panel) async fn get_upgrade_status(
    State(panel): State<Panel>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let job = panel.sys.kernel_job.lock().unwrap().clone();
    json_resp(StatusCode::OK, serde_json::to_value(job).unwrap_or_default())
}

pub(in crate::panel) async fn post_upgrade(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<KernelUpgradeReq>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if !req.dry_run && !req.yes {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_kernel_upgrade_option",
            "kernel upgrade requires yes=true confirmation (or set dry_run=true to preview)",
        );
    }
    let status = collect_status();
    let plan = match build_plan(&req, &status) {
        Ok(p) => p,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, "invalid_kernel_upgrade_option", &msg),
    };
    if req.dry_run {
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

    {
        let mut job = panel.sys.kernel_job.lock().unwrap();
        if job.running {
            return err_resp(
                StatusCode::CONFLICT,
                "kernel_upgrade_busy",
                "another kernel upgrade is already in progress",
            );
        }
        *job = KernelUpgradeJobStatus {
            id: format!("ku-{}", uuid::Uuid::new_v4().simple()),
            running: true,
            status: "running".to_string(),
            package: plan.package.clone(),
            step_index: 0,
            total_steps: plan.steps.len(),
            step_action: "init".to_string(),
            step_label: "准备执行内核升级".to_string(),
            percent: 5,
            steps: plan.steps.clone(),
            logs: vec![format!("开始安装内核包：{}", plan.package)],
            started_at: iso_now(),
            finished_at: String::new(),
            error: String::new(),
        };
    }

    let snap = panel.sys.kernel_job.lock().unwrap().clone();
    let panel_bg = panel.clone();
    let plan_bg = plan.clone();
    tokio::spawn(async move {
        let res = execute_plan(&panel_bg, &plan_bg).await;
        let mut job = panel_bg.sys.kernel_job.lock().unwrap();
        job.running = false;
        job.finished_at = iso_now();
        match res {
            Ok(()) => {
                job.status = "succeeded".to_string();
                job.percent = 100;
                job.step_index = job.total_steps;
                job.step_action = "done".to_string();
                job.step_label = "内核升级完成".to_string();
                job.logs.push(format!("完成安装：{}", plan_bg.package));
            }
            Err(err) => {
                job.status = "failed".to_string();
                job.error = err.clone();
                job.step_label = "内核升级失败".to_string();
                job.logs.push(format!("ERROR: {err}"));
            }
        }
    });

    if req.async_job {
        json_resp(StatusCode::ACCEPTED, json!({ "accepted": true, "job": snap }))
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

async fn execute_plan(panel: &Panel, plan: &UpgradePlan) -> Result<(), String> {
    let total = plan.steps.len().max(1);
    for (idx, step) in plan.steps.iter().enumerate() {
        {
            let mut job = panel.sys.kernel_job.lock().unwrap();
            job.step_index = idx + 1;
            job.step_action = step.action.clone();
            job.step_label = step.description.clone();
            job.percent = (((idx + 1) * 90) / total) as u8;
            job.logs.push(format!("[{}/{}] {}", idx + 1, total, step.description));
        }
        match step.action.as_str() {
            "write_file" => {
                if let Some(parent) = Path::new(&step.write_file).parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                std::fs::write(&step.write_file, &step.content).map_err(|e| e.to_string())?;
            }
            "fetch_gpg_key" => {
                let bytes = panel
                    .client
                    .get(&step.command)
                    .timeout(std::time::Duration::from_secs(20))
                    .send()
                    .await
                    .map_err(|e| e.to_string())?
                    .error_for_status()
                    .map_err(|e| e.to_string())?
                    .bytes()
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(parent) = Path::new(&step.write_file).parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let mut child = Command::new("gpg")
                    .args(["--dearmor", "--yes", "-o", &step.write_file])
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|e| e.to_string())?;
                if let Some(mut stdin) = child.stdin.take() {
                    use std::io::Write;
                    stdin.write_all(&bytes).map_err(|e| e.to_string())?;
                }
                let st = child.wait().map_err(|e| e.to_string())?;
                if !st.success() {
                    return Err(format!("gpg --dearmor exited with {st}"));
                }
            }
            "exec" | "reboot" => {
                let out = tokio::process::Command::new(&step.command)
                    .args(&step.args)
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .output()
                    .await
                    .map_err(|e| format!("{}: {e}", step.command))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(format!("{} failed: {}", step.command, stderr.trim()));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_debian_trixie_os_release_and_psabi_v3() {
        let info = parse_os_release("ID=debian\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"Debian GNU/Linux 13\"\n");
        assert_eq!(info.id, "debian");
        assert_eq!(info.version_codename, "trixie");
        assert_eq!(
            detect_psabi_level("flags : fpu cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave"),
            "v3"
        );
        assert_eq!(
            detect_psabi_level("flags : cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave avx512f avx512bw avx512cd avx512dq avx512vl"),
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
        assert_eq!(plan.steps.len(), 4);
    }
}
