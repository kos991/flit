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
    },
    InstallNetbird {},
    NetbirdUp {
        management_url: String,
        admin_url: String,
        setup_key: String,
        disable_dns: bool,
    },
    NetbirdDown {},
}

pub(super) async fn request(panel: &Panel, token: &str, body: Value) -> Result<Value, String> {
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

fn install(package: &str, backports: bool) -> Result<()> {
    // Only configured signed repositories. Never import keys from the network.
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
    checked(apt.arg(package)).context("check configured APT sources and package indexes")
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

fn extras(settings: [Option<bool>; 4]) -> Result<()> {
    ensure!(settings.iter().any(Option::is_some), "no settings");
    if flit_config::supervisor::is_available() {
        let mut patch = serde_json::Map::new();
        for (key, val) in ["cake", "route_tune", "pkt_qos", "quic_reject"]
            .into_iter()
            .zip(settings)
        {
            if let Some(on) = val {
                patch.insert(key.to_owned(), json!(on));
            }
        }
        let sock = flit_config::supervisor::socket_path();
        flit_config::supervisor::call(&sock, "host.extras", Value::Object(patch))?;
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
    ensure!(bytes.len() <= 8192, "operation too large");
    let op = serde_json::from_slice::<Operation>(&bytes)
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
            if flit_config::supervisor::is_available() {
                let sock = flit_config::supervisor::socket_path();
                let current = flit_config::supervisor::call(&sock, "host.extras", json!({}))?;
                let was_enabled = current["cake"].as_bool().unwrap_or(false);
                if was_enabled != enabled {
                    extras([Some(enabled), None, None, None])?;
                    let target = if enabled {
                        let (params, text, _, _) = render_sysctl_profile("auto", 0, 0, "bbr", "cake")
                            .map_err(anyhow::Error::msg)?;
                        Some((params, text))
                    } else {
                        None
                    };
                    if let Err(err) = apply(target) {
                        let _ = extras([Some(was_enabled), None, None, None]);
                        return Err(err);
                    }
                }
            } else {
                let (enabled_before, active_before) = unit_state(EXTRA_UNITS[0])?;
                if (enabled_before, active_before) != (enabled, enabled) {
                    extras([Some(enabled), None, None, None])?;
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
        } => extras([cake, route_tune, pkt_qos, quic_reject])?,
        Operation::Kernel {
            flavor,
            branch,
            level,
            yes,
            reboot,
        } => {
            ensure!(
                flavor != "xanmod" || cfg!(target_arch = "x86_64"),
                "unsupported architecture"
            );
            let pkg = kernel_package(&flavor, &branch, &level, yes)?;
            install(&pkg, flavor == "debian-backports")?;
            if reboot {
                checked(Command::new("/usr/bin/systemctl").args(["--no-block", "reboot"]))?;
            }
        }
        Operation::InstallNetbird {} => install("netbird", false)?,
        Operation::NetbirdDown {} => checked(netbird()?.arg("down"))?,
        Operation::NetbirdUp {
            management_url,
            admin_url,
            setup_key,
            disable_dns,
        } => {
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
            if disable_dns {
                cmd.arg("--disable-dns");
            }
            if !setup_key.is_empty() {
                cmd.env("NB_SETUP_KEY", setup_key);
            }
            checked(&mut cmd)?;
        }
    }
    println!("{}", json!({"ok":true}));
    Ok(())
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
