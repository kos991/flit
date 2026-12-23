//! Closed privileged operation set. Only flit-core launches this helper after
//! authenticating the request. Neither paths nor executable names come from JSON.
use super::{Panel, stage_dns_rule, tune::render_sysctl_profile};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::Path,
    process::{Command, Stdio},
};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Tune {
        profile: String,
        bandwidth_mbps: u64,
        rtt_ms: u64,
        cc: String,
        qdisc: String,
    },
    Rollback {},
    KernelNet {
        enabled: bool,
    },
    Extras {
        cake: Option<bool>,
        route_tune: Option<bool>,
        pkt_qos: Option<bool>,
        quic_reject: Option<bool>,
    },
    Kernel {
        flavor: String,
        branch: String,
        level: String,
        yes: bool,
        reboot: bool,
        #[serde(default)]
        deb_url: String,
        #[serde(default)]
        deb_sha256: String,
    },
    InstallNetbird {
        #[serde(default)]
        deb_url: String,
        #[serde(default)]
        deb_sha256: String,
    },
    NetbirdUp {
        management_url: String,
        admin_url: String,
        setup_key: String,
        #[serde(default)]
        hostname: String,
        disable_dns: bool,
    },
    NetbirdDown {},
}

pub(super) async fn request(panel: &Panel, token: &str, body: Value) -> Result<Value, String> {
    if flit_config::supervisor::is_available() {
        let sock = flit_config::supervisor::socket_path();
        return tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call_with_timeout(
                &sock,
                "host.admin_op",
                body,
                std::time::Duration::from_secs(600),
            )
        })
        .await
        .map_err(|e| format!("守护任务异常: {e}"))?
        .map_err(|e| format!("{e:#}"));
    }
    let res = panel
        .client
        .post("http://127.0.0.1:9527/api/v1/x-flit/admin-operation")
        .timeout(std::time::Duration::from_secs(920))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .map_err(|_| "控制服务不可用")?;
    let status = res.status();
    let result: Value = res.json().await.map_err(|_| "无效的控制服务响应")?;
    if !status.is_success() || result["ok"] != true {
        return Err(result["error"]["message"]
            .as_str()
            .unwrap_or("特权操作被拒绝")
            .to_owned());
    }
    Ok(result)
}

type Params = BTreeMap<String, String>;
#[derive(Serialize, Deserialize)]
struct Snapshot {
    values: Params,
    file: Option<Vec<u8>>,
}

fn capture(root: &Path, keys: &Params, file: &Path) -> Result<Snapshot> {
    let mut values = Params::new();
    for k in keys.keys() {
        let data = fs::read_to_string(root.join(k.replace('.', "/")))
            .with_context(|| format!("missing sysctl {k}"))?;
        values.insert(k.clone(), data.trim().to_owned());
    }
    let file = if file.try_exists()? {
        Some(fs::read(file)?)
    } else {
        None
    };
    Ok(Snapshot { values, file })
}

fn write_state(root: &Path, file: &Path, state: &Snapshot) -> Result<()> {
    // Changing forwarding can reset other network parameters. Set it first.
    for k in ["net.ipv4.ip_forward"].into_iter().chain(
        state
            .values
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "net.ipv4.ip_forward"),
    ) {
        let v = &state.values[k];
        let path = root.join(k.replace('.', "/"));
        let normalize = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        if normalize(&fs::read_to_string(&path)?) != normalize(v) {
            fs::write(&path, format!("{v}\n")).with_context(|| format!("sysctl rejected {k}"))?;
            ensure!(
                normalize(&fs::read_to_string(&path)?) == normalize(v),
                "sysctl did not retain {k}"
            );
        }
    }
    if let Some(data) = &state.file {
        stage_dns_rule(file, data)?;
    } else if file.try_exists()? {
        fs::remove_file(file)?;
    }
    Ok(())
}

fn tune(root: &Path, file: &Path, backup: &Path, next: Option<(Params, String)>) -> Result<()> {
    let (keys, _, _, _) =
        render_sysctl_profile("balanced", 0, 0, "", "").map_err(anyhow::Error::msg)?;
    let old = capture(root, &keys, file)?;
    let rollback = next.is_none();
    let target = match next {
        Some((values, content)) => Snapshot {
            values,
            file: Some(content.into_bytes()),
        },
        None => serde_json::from_slice(&fs::read(backup).context("no tuning snapshot")?)?,
    };
    ensure!(target.values.keys().eq(keys.keys()), "invalid tuning keys");
    let prior = if rollback {
        None
    } else {
        Some(stage_dns_rule(backup, &serde_json::to_vec(&old)?)?)
    };
    if let Err(err) = write_state(root, file, &target) {
        write_state(root, file, &old)
            .with_context(|| format!("manual rollback required after {err:#}"))?;
        if let Some(previous) = prior {
            ensure!(
                super::rollback_dns_rules(vec![(backup, previous)]),
                "snapshot recovery failed"
            );
        }
        return Err(err);
    }
    if rollback {
        fs::remove_file(backup)?;
    }
    Ok(())
}

pub(super) fn kernel_package(flavor: &str, branch: &str, level: &str, yes: bool) -> Result<String> {
    ensure!(yes, "explicit confirmation required");
    if flavor == "debian-backports" {
        return Ok(match std::env::consts::ARCH {
            "x86_64" => "linux-image-amd64",
            "aarch64" => "linux-image-arm64",
            _ => bail!("unsupported architecture"),
        }
        .to_owned());
    }
    ensure!(
        flavor == "xanmod" && matches!(level, "v1" | "v2" | "v3" | "v4"),
        "invalid kernel flavor or level"
    );
    let branch = match branch {
        "main" => "",
        "lts" => "lts-",
        "edge" => "edge-",
        _ => bail!("invalid branch"),
    };
    Ok(format!("linux-xanmod-{branch}x64{level}"))
}

fn checked(cmd: &mut Command) -> Result<()> {
    let status = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(
        status.success(),
        "{} failed ({status})",
        cmd.get_program().to_string_lossy()
    );
    Ok(())
}

fn checked_output(cmd: &mut Command, redact: Option<&str>) -> Result<()> {
    let output = cmd.stdin(Stdio::null()).output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut detail = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .last()
        .unwrap_or("")
        .to_owned();
    if let Some(secret) = redact
        && !secret.is_empty()
    {
        detail = detail.replace(secret, "[REDACTED]");
    }
    if detail.len() > 240 {
        detail.truncate(240);
    }
    let prog = cmd.get_program().to_string_lossy();
    if detail.is_empty() {
        bail!("{prog} failed ({})", output.status);
    }
    bail!("{prog} failed ({}): {detail}", output.status);
}

const XANMOD_FALLBACK_PGP_KEY: &str = "\
-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: GnuPG v2

mQENBFhxW04BCAC61HuxBVf1XJiQjXu/DSAtVcnuK38geDoDjcqFtHskFy32NgJG
X118EFNym6noF+oibaSftI9yjHthWvMnYZ/+DPwd7YZhbAjBvxMIQCsP6cFVxrgc
VV8g+uh4TCfbpalDBFoncRhQCgkmDN9Vd4kIWRh6BHJuzpKB/h2KxUHZVEKgWlK2
dR1xUtbrc+kp8gLwPbxTgC3tZ4x2uMMMlnbyCMSRa5oJ/AvoW4W1XphKL9ivsFHM
PSQkUBDvgv2RPw+0XBxPy8SYE0r0onx0ZIpjJRTODt3bSV6/0owwlpNogV9bT8HY
kl3+w3mTwax6S1akHZuJtLkZS0uUBz1BHt5bABEBAAG0IVhhbk1vZCBLZXJuZWwg
PGtlcm5lbEB4YW5tb2Qub3JnPokBNwQTAQgAIQUCWHFbTgIbAwULCQgHAgYVCAkK
CwIEFgIDAQIeAQIXgAAKCRCG99Ce5zTmIwTmB/9/S4rmwU6efDgEaBDwBDbOfLBA
P2+kDpabjG4K+V4NSvDqlPN49KrI7C21jHghAa2VuTPbSZVQ9ziUd5DjX9OuXov8
CYVG+rrlG1UadHS8SBpgw0gNylEvo9/U6u0hl8mrbVOlpzu+eE+e4cMTHax2y580
fC2xmnM8wKgyRFEyVc6ilWU+UNTAeUFlg0YfU3cV1Ut4DzVFfamtNYg0p7Q/9MSy
VgFpt5C2U5prk4wi++51OgrtaNhMrUhzYXLINWVF6IrXhQ+mkI/FWXUZ0oyVo55v
+dQzuds/gos90q+tKyE514pYAmwQSftSjf+RmHOMpPQyMZZKSywrz4vlfveDuQEN
BFhxW04BCACs5bXq73MDb2+AsvNL2XkkbnzmE4K3k0gejB9OxrO+puAZn3wWyYIk
b0Op8qVUh+/FIiW/uFfmdFD8BypC3YkCNfg6e74f5TT3qQciccpMGy62teo3jfhT
T8E1OL1i76ALq7eNbByJKiKLBrTUDM6BDIeRZBWXQMase4+aqUAP47Kd/ByPsmCh
/pzb6yPdDPKwkspELssdPXYI7enddjQsCPoBko0j8CTPgKqMTeCuKMXCtD2gtRBN
eoVj4cbjZoZvBh8oJktzbYA8FX8eKdxIXhSP9MoVOPSWhxIQdwzkzUPK+0vUV8jA
NBTnGOkrRJPOHGPJWFWnTUGrzvcwi7czABEBAAGJAR8EGAEIAAkFAlhxW04CGwwA
CgkQhvfQnuc05iMIswgAmzSpCHFGKdkFLdC673FidJcL8adKFTO5Mpyholc5N8vG
ROJbpso+DpssF14NKoBfBWqPRgHxYzHakxHiNf0R2+EEwXH3rblzpx3PXzB0OgNe
T9T0UStrGgc9nZ8nZVURHZZ2z5zakEWS+rB2TiSxz3YArR3wiTHQW49G09uZvfp6
5Mim2w+eUxbQ689eT0DlDI1d2eDP/j5lrv1elsg3kBE2Awzdvi8DdGUpMFrSsYJw
WS85uZrwbeAs/nPO62wNIvAbbRsWnDg3AV3vc02eRvy52tTBY1W/67N02M4AxgPd
ukDDFZMifwa03yTHD/a57O4dFOnzsEVojBnbzQ7W7w==
=HKlF
-----END PGP PUBLIC KEY BLOCK-----
";

fn install_verified_deb(deb_url: &str, deb_sha256: &str, name: &str) -> Result<()> {
    use sha2::{Digest, Sha256};
    let url = super::validate_manifest_url(deb_url).map_err(anyhow::Error::msg)?;
    ensure!(!url.is_empty(), "empty deb_url");
    let expected = deb_sha256.trim().to_ascii_lowercase();
    ensure!(
        expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid deb_sha256"
    );
    let safe_name = if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !name.is_empty() {
        name
    } else {
        "addon"
    };
    let dir = tempfile::Builder::new().prefix("flit-addon-").tempdir()?;
    let deb_path = dir.path().join(format!("{safe_name}.deb"));
    let mut dl = Command::new("/usr/bin/curl");
    dl.args([
        "-fsSL",
        "--connect-timeout",
        "15",
        "--max-time",
        "300",
        "-o",
    ])
    .arg(&deb_path)
    .arg(&url);
    checked_output(&mut dl, None).with_context(|| format!("download {safe_name} deb failed"))?;

    let mut hasher = Sha256::new();
    let mut file = fs::File::open(&deb_path)?;
    std::io::copy(&mut file, &mut hasher)?;
    let actual = format!("{:x}", hasher.finalize());
    ensure!(
        actual == expected,
        "{safe_name} deb SHA-256 mismatch (expected {expected}, got {actual})"
    );

    let mut apt = Command::new("/usr/bin/apt-get");
    apt.env("DEBIAN_FRONTEND", "noninteractive")
        .args(["install", "-y", "--no-install-recommends", "--no-remove"])
        .arg(&deb_path);
    checked_output(&mut apt, None).with_context(|| format!("install {safe_name} deb failed"))?;
    Ok(())
}

fn detect_debian_codename() -> String {
    let raw = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let parsed = super::kernel::parse_os_release(&raw).version_codename;
    if !parsed.is_empty()
        && parsed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        parsed
    } else {
        "trixie".to_owned()
    }
}

fn ensure_xanmod_repo(package: &str) -> Result<()> {
    if Command::new("/usr/bin/apt-cache")
        .args(["show", package])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Ok(());
    }
    let mut key_bytes: Option<Vec<u8>> = None;
    for key_url in [
        "https://gitlab.com/afrd.gpg",
        "https://dl.xanmod.org/archive.key",
    ] {
        if let Ok(out) = Command::new("/usr/bin/curl")
            .args(["-fsSL", "--max-time", "10", key_url])
            .stdin(Stdio::null())
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")
                && text.contains("-----END PGP PUBLIC KEY BLOCK-----")
            {
                key_bytes = Some(out.stdout);
                break;
            }
        }
    }
    let key_bytes = key_bytes.unwrap_or_else(|| XANMOD_FALLBACK_PGP_KEY.as_bytes().to_vec());
    let keyring_dir = Path::new("/usr/share/keyrings");
    fs::create_dir_all(keyring_dir)?;
    stage_dns_rule(&keyring_dir.join("xanmod-archive-keyring.asc"), &key_bytes)?;

    let codename = detect_debian_codename();
    let mirrors = [
        "https://mirror.nju.edu.cn/xanmod",
        "https://mirrors.cernet.edu.cn/xanmod",
        "https://mirrors.tuna.tsinghua.edu.cn/xanmod",
        "https://deb.xanmod.org",
    ];
    let selected = mirrors
        .iter()
        .copied()
        .find(|mirror| {
            Command::new("/usr/bin/curl")
                .args([
                    "-fsSI",
                    "--max-time",
                    "5",
                    &format!("{mirror}/dists/{codename}/Release"),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
        .unwrap_or(mirrors[0]);
    let list_line = format!(
        "deb [signed-by=/usr/share/keyrings/xanmod-archive-keyring.asc] {selected} {codename} main\n"
    );
    stage_dns_rule(
        Path::new("/etc/apt/sources.list.d/xanmod-release.list"),
        list_line.as_bytes(),
    )?;
    let mut update = Command::new("/usr/bin/apt-get");
    update.env("DEBIAN_FRONTEND", "noninteractive").arg("update");
    checked_output(&mut update, None).context("apt-get update for XanMod repo failed")?;
    Ok(())
}

fn ensure_netbird_repo() -> Result<()> {
    if Command::new("/usr/bin/apt-cache")
        .args(["show", "netbird"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Ok(());
    }
    let key_out = Command::new("/usr/bin/curl")
        .args(["-fsSL", "--max-time", "20", "https://pkgs.netbird.io/debian/public.key"])
        .stdin(Stdio::null())
        .output()
        .context("failed to download NetBird APT signing key")?;
    ensure!(
        key_out.status.success(),
        "NetBird signing key download failed ({})",
        key_out.status
    );
    let key_text = String::from_utf8_lossy(&key_out.stdout);
    ensure!(
        key_text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            && key_text.contains("-----END PGP PUBLIC KEY BLOCK-----"),
        "invalid NetBird APT PGP key"
    );
    let keyring_dir = Path::new("/usr/share/keyrings");
    fs::create_dir_all(keyring_dir)?;
    stage_dns_rule(&keyring_dir.join("netbird.asc"), key_out.stdout.as_slice())?;
    let list_line =
        "deb [signed-by=/usr/share/keyrings/netbird.asc] https://pkgs.netbird.io/debian stable main\n";
    stage_dns_rule(
        Path::new("/etc/apt/sources.list.d/netbird.list"),
        list_line.as_bytes(),
    )?;
    let mut update = Command::new("/usr/bin/apt-get");
    update.env("DEBIAN_FRONTEND", "noninteractive").arg("update");
    checked_output(&mut update, None).context("apt-get update for NetBird repo failed")?;
    Ok(())
}

fn validate_nb_hostname(raw: &str) -> Result<String> {
    let h = raw.trim();
    if h.is_empty() {
        return Ok(String::new());
    }
    ensure!(
        h.len() <= 63
            && !h.starts_with('-')
            && !h.ends_with('-')
            && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid hostname"
    );
    Ok(h.to_owned())
}

fn install(package: &str, backports: bool) -> Result<()> {
    // Only configured signed repositories. Never import unverified keys.
    let mut apt = Command::new("/usr/bin/apt-get");
    apt.env("DEBIAN_FRONTEND", "noninteractive").args([
        "install",
        "-y",
        "--no-install-recommends",
        "--no-remove",
    ]);
    if backports {
        apt.args(["-t", "trixie-backports"]);
    }
    checked_output(apt.arg(package), None)
        .context("check configured APT sources and package indexes")
}

fn netbird() -> Result<Command> {
    let path = ["/usr/bin/netbird", "/usr/local/bin/netbird"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .context("NetBird missing")?;
    Ok(Command::new(path))
}

const EXTRA_UNITS: [&str; 4] = [
    "flit-cake.service",
    "flit-extra@route.service",
    "flit-extra@packets.service",
    "flit-extra@quic.service",
];

fn unit_state(unit: &str) -> Result<(bool, bool)> {
    let read = |query: &str| -> Result<String> {
        let output = Command::new("/usr/bin/systemctl")
            .args([query, unit])
            .output()?;
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    };
    let enabled = read("is-enabled")?;
    let active = read("is-active")?;
    ensure!(
        matches!(enabled.as_str(), "enabled" | "disabled")
            && matches!(active.as_str(), "active" | "inactive" | "failed"),
        "unmanaged or busy unit {unit}"
    );
    Ok((enabled == "enabled", active == "active"))
}

fn set_unit(unit: &str, enabled: bool, active: bool) -> Result<()> {
    for verb in [
        if enabled { "enable" } else { "disable" },
        if active { "start" } else { "stop" },
    ] {
        checked(Command::new("/usr/bin/systemctl").args([verb, unit]))
            .with_context(|| format!("{verb} {unit} failed"))?;
    }
    ensure!(
        unit_state(unit)? == (enabled, active),
        "unit state mismatch: {unit}"
    );
    Ok(())
}

fn extras(
    settings: [Option<bool>; 4],
    apply_extras: Option<&(dyn Fn(&Value) -> Result<Value> + Sync)>,
) -> Result<()> {
    ensure!(settings.iter().any(Option::is_some), "no settings");
    if apply_extras.is_some() || flit_config::supervisor::is_available() {
        let mut patch = serde_json::Map::new();
        for (key, val) in ["cake", "route_tune", "pkt_qos", "quic_reject"]
            .into_iter()
            .zip(settings)
        {
            if let Some(on) = val {
                patch.insert(key.to_owned(), json!(on));
            }
        }
        let body = Value::Object(patch);
        if let Some(cb) = apply_extras {
            cb(&body)?;
        } else {
            let sock = flit_config::supervisor::socket_path();
            flit_config::supervisor::call(&sock, "host.extras", body)?;
        }
        return Ok(());
    }
    let mut changes = vec![];
    for (unit, setting) in EXTRA_UNITS.into_iter().zip(settings) {
        if let Some(on) = setting {
            let old = unit_state(unit)?;
            if old != (on, on) {
                changes.push((unit, old, on));
            }
        }
    }
    for (i, &(unit, _, on)) in changes.iter().enumerate() {
        if let Err(err) = set_unit(unit, on, on) {
            let mut failed = vec![];
            for &(name, (enabled, active), _) in changes[..=i].iter().rev() {
                if set_unit(name, enabled, active).is_err() {
                    failed.push(name);
                }
            }
            ensure!(failed.is_empty(), "manual restore required for {failed:?}");
            return Err(err);
        }
    }
    Ok(())
}

pub(crate) fn run() -> Result<()> {
    let mut bytes = vec![];
    std::io::stdin().take(8193).read_to_end(&mut bytes)?;
    let out = execute_with_extras(&bytes, None)?;
    println!("{out}");
    Ok(())
}

pub(crate) fn execute_with_extras(
    bytes: &[u8],
    apply_extras: Option<&(dyn Fn(&Value) -> Result<Value> + Sync)>,
) -> Result<Value> {
    ensure!(bytes.len() <= 8192, "operation too large");
    let op = serde_json::from_slice::<Operation>(bytes)
        .map_err(|_| anyhow::anyhow!("invalid admin operation"))?;
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open("/var/lib/flit/state/operation.lock")?;
    lock.try_lock().context("operation busy")?;
    let apply = |next| {
        tune(
            Path::new("/proc/sys"),
            Path::new("/etc/sysctl.d/99-flit-tcp.conf"),
            Path::new("/var/lib/flit/state/tuning.json"),
            next,
        )
    };
    match op {
        Operation::Tune {
            profile,
            bandwidth_mbps,
            rtt_ms,
            cc,
            qdisc,
        } => {
            let (params, content, _, _) =
                render_sysctl_profile(&profile, bandwidth_mbps, rtt_ms, &cc, &qdisc)
                    .map_err(anyhow::Error::msg)?;
            apply(Some((params, content)))?;
        }
        Operation::Rollback {} => apply(None)?,
        Operation::KernelNet { enabled } => {
            if apply_extras.is_some() || flit_config::supervisor::is_available() {
                let current = if let Some(cb) = apply_extras {
                    cb(&json!({}))?
                } else {
                    let sock = flit_config::supervisor::socket_path();
                    flit_config::supervisor::call(&sock, "host.extras", json!({}))?
                };
                let was_enabled = current["cake"].as_bool().unwrap_or(false);
                if was_enabled != enabled {
                    extras([Some(enabled), None, None, None], apply_extras)?;
                    let target = if enabled {
                        let (params, text, _, _) = render_sysctl_profile("auto", 0, 0, "bbr", "cake")
                            .map_err(anyhow::Error::msg)?;
                        Some((params, text))
                    } else {
                        None
                    };
                    if let Err(err) = apply(target) {
                        let _ = extras([Some(was_enabled), None, None, None], apply_extras);
                        return Err(err);
                    }
                }
            } else {
                let (enabled_before, active_before) = unit_state(EXTRA_UNITS[0])?;
                if (enabled_before, active_before) != (enabled, enabled) {
                    extras([Some(enabled), None, None, None], None)?;
                    let target = if enabled {
                        let (params, text, _, _) = render_sysctl_profile("auto", 0, 0, "bbr", "cake")
                            .map_err(anyhow::Error::msg)?;
                        Some((params, text))
                    } else {
                        None
                    };
                    if let Err(err) = apply(target) {
                        set_unit(EXTRA_UNITS[0], enabled_before, active_before)?;
                        return Err(err);
                    }
                }
            }
        }
        Operation::Extras {
            cake,
            route_tune,
            pkt_qos,
            quic_reject,
        } => extras([cake, route_tune, pkt_qos, quic_reject], apply_extras)?,
        Operation::Kernel {
            flavor,
            branch,
            level,
            yes,
            reboot,
            deb_url,
            deb_sha256,
        } => {
            ensure!(
                flavor != "xanmod" || cfg!(target_arch = "x86_64"),
                "unsupported architecture"
            );
            let pkg = kernel_package(&flavor, &branch, &level, yes)?;
            if !deb_url.is_empty() && !deb_sha256.is_empty() {
                install_verified_deb(&deb_url, &deb_sha256, "kernel")?;
            } else if flavor == "xanmod" {
                ensure_xanmod_repo(&pkg)?;
                install(&pkg, false)?;
            } else {
                install(&pkg, true)?;
            }
            if reboot {
                checked(Command::new("/usr/bin/systemctl").args(["--no-block", "reboot"]))?;
            }
        }
        Operation::InstallNetbird {
            deb_url,
            deb_sha256,
        } => {
            if !deb_url.is_empty() && !deb_sha256.is_empty() {
                install_verified_deb(&deb_url, &deb_sha256, "netbird")?;
            } else {
                ensure_netbird_repo()?;
                install("netbird", false)?;
            }
            let has_unit = Command::new("/usr/bin/systemctl")
                .args(["cat", "netbird.service"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !has_unit {
                let _ = checked_output(netbird()?.args(["service", "install"]), None);
            }
            let _ = checked_output(
                Command::new("/usr/bin/systemctl").args(["enable", "--now", "netbird.service"]),
                None,
            );
        }
        Operation::NetbirdDown {} => checked_output(netbird()?.arg("down"), None)?,
        Operation::NetbirdUp {
            management_url,
            admin_url,
            setup_key,
            hostname,
            disable_dns,
        } => {
            let _ = Command::new("/usr/bin/systemctl")
                .args(["start", "netbird.service"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let mut cmd = netbird()?;
            cmd.arg("up");
            for (arg, url) in [
                ("--management-url", management_url),
                ("--admin-url", admin_url),
            ] {
                if url.is_empty() {
                    continue;
                }
                let parsed =
                    reqwest::Url::parse(&url).map_err(|_| anyhow::anyhow!("invalid URL"))?;
                ensure!(
                    parsed.scheme() == "https"
                        && parsed.host().is_some()
                        && parsed.username().is_empty()
                        && parsed.password().is_none(),
                    "expected HTTPS endpoint"
                );
                cmd.args([arg, parsed.as_str()]);
            }
            let clean_host = validate_nb_hostname(&hostname)?;
            if !clean_host.is_empty() {
                cmd.args(["--hostname", &clean_host]);
            }
            if disable_dns {
                cmd.arg("--disable-dns");
            }
            if !setup_key.is_empty() {
                cmd.env("NB_SETUP_KEY", &setup_key);
            }
            checked_output(
                &mut cmd,
                (!setup_key.is_empty()).then_some(setup_key.as_str()),
            )?;
        }
    }
    Ok(json!({"ok":true}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unlisted_commands_and_packages() {
        for raw in [
            r#"{"action":"shell"}"#,
            r#"{"action":"rollback","command":"x"}"#,
            r#"{"action":"kernel","yes":true}"#,
            r#"{"action":"extras","unit":"ssh.service","cake":true}"#,
            r#"{"action":"extras","route_tune":"true"}"#,
        ] {
            assert!(serde_json::from_str::<Operation>(raw).is_err());
        }
        assert!(kernel_package("xanmod", "main", "v3", false).is_err());
        assert!(kernel_package("xanmod", "--help", "v3", true).is_err());
        assert!(kernel_package("xanmod", "main", "v3;bad", true).is_err());

        assert!(serde_json::from_str::<Operation>(
            r#"{"action":"netbird_up","management_url":"https://nb.example.com","admin_url":"","setup_key":"abc","hostname":"flit-gw","disable_dns":true}"#
        ).is_ok());
        assert!(serde_json::from_str::<Operation>(
            r#"{"action":"netbird_up","management_url":"https://nb.example.com","admin_url":"","setup_key":"","disable_dns":true}"#
        ).is_ok());
        assert!(serde_json::from_str::<Operation>(
            r#"{"action":"netbird_up","management_url":"https://nb.example.com","admin_url":"","setup_key":"","disable_dns":true,"extra":1}"#
        ).is_err());
        assert!(serde_json::from_str::<Operation>(
            r#"{"action":"install_netbird","deb_url":"https://resh.jinfei.org:9998/addons/netbird/nb.deb","deb_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#
        ).is_ok());
        assert!(serde_json::from_str::<Operation>(
            r#"{"action":"kernel","flavor":"xanmod","branch":"main","level":"v3","yes":true,"reboot":false,"deb_url":"https://resh.jinfei.org:9998/addons/kernel/k.deb","deb_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#
        ).is_ok());
        assert_eq!(validate_nb_hostname("flit-gw").unwrap(), "flit-gw");
        assert!(validate_nb_hostname("-bad").is_err());
        assert!(validate_nb_hostname("bad host").is_err());
    }
    #[test]
    fn tuning_roundtrip_and_reject_unknown_keys() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let file = root.join("sys.conf");
        let backup = root.join("saved");
        let (keys, text, _, _) = render_sysctl_profile("balanced", 100, 50, "cubic", "fq").unwrap();
        for key in keys.keys() {
            let p = root.join(key.replace('.', "/"));
            fs::create_dir_all(p.parent().unwrap())?;
            fs::write(p, "0\n")?;
        }
        fs::write(&file, "old")?;
        tune(root, &file, &backup, Some((keys.clone(), text.clone())))?;
        assert_eq!(fs::read_to_string(&file)?, text);
        assert_eq!(
            fs::read_to_string(root.join("net/ipv4/ip_forward"))?.trim(),
            "1"
        );
        tune(root, &file, &backup, None)?;
        assert_eq!(fs::read_to_string(&file)?, "old");
        assert_eq!(
            fs::read_to_string(root.join("net/ipv4/ip_forward"))?.trim(),
            "0"
        );
        assert!(tune(root, &file, &backup, None).is_err());
        assert!(tune(root, &file, &backup, Some((Params::new(), "bad".into()))).is_err());
        Ok(())
    }
}
