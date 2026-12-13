use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

const CORE: &str = "flit-core.service";
const DNS: &str = "flit-oxidns.service";
const PANEL: &str = "flit-panel.service";
const UNITS: [&str; 3] = [CORE, DNS, PANEL];
const CONFIG: &str = "/etc/flit";

pub fn run(interface: &str, address: &str, source: &Path, username: &str) -> Result<()> {
    ensure!(cfg!(target_os = "linux"), "gateway setup requires Linux");
    ensure!(
        !interface.is_empty()
            && interface.len() <= 15
            && !interface.starts_with('-')
            && interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)),
        "invalid LAN interface name"
    );
    let address: Ipv4Addr = address.parse().context("invalid gateway IPv4 address")?;
    verify_interface(interface, address)?;
    for unit in UNITS {
        ensure!(!active(unit)?, "{unit} is already running");
    }
    for port in [80, 9526, 9527] {
        std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
            .with_context(|| format!("TCP port {port} is unavailable"))?;
    }
    std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 53)).context("UDP port 53 is unavailable")?;
    std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 53))
        .context("TCP port 53 is unavailable")?;

    let config = Path::new(CONFIG);
    let stage = tempfile::Builder::new()
        .prefix(".flit-setup-")
        .tempdir_in("/etc")?;
    let files = stage_config(source, stage.path())?;
    let environment = format!("FLIT_LAN_INTERFACE={interface}\nFLIT_GATEWAY_IPV4={address}\n");
    fs::write(stage.path().join("gateway.env"), &environment)?;
    checked(
        Command::new("/usr/bin/flit-core")
            .arg("check-config")
            .arg(stage.path().join("config.dae")),
    )?;
    checked(
        Command::new("/usr/lib/flit/oxidns")
            .arg("check")
            .arg("-c")
            .arg(stage.path().join("oxidns.yaml"))
            .args(["-d", "/var/lib/flit/oxidns"]),
    )?;
    checked(Command::new("systemctl").args(["start", "sys-kernel-tracing.mount"]))?;
    checked(Command::new("/usr/bin/flit-core").arg("check-gateway-load"))?;

    if config.try_exists()? && fs::read_dir(config)?.next().is_some() {
        for file in files
            .iter()
            .map(PathBuf::as_path)
            .chain([Path::new("gateway.env")])
        {
            ensure!(
                fs::read(config.join(file))? == fs::read(stage.path().join(file))?,
                "existing configuration differs at {}",
                file.display()
            );
        }
    } else {
        fs::rename(stage.path(), config).context("install Flit configuration")?;
        if !config.join("link-profile").try_exists()? {
            fs::write(config.join("link-profile"), "de-gwd\n")
                .context("write default link-profile")?;
        }
    }
    if !flit_auth::is_initialized(Path::new("/var/lib/flit/state/flit.db"))? {
        crate::init_admin(username)?;
    }
    checked(Command::new("systemctl").arg("daemon-reload"))?;

    let mut started = Vec::new();
    let result = (|| {
        started.push(CORE);
        checked(Command::new("systemctl").args(["start", CORE]))?;
        wait_for_core()?;
        for unit in [DNS, PANEL] {
            started.push(unit);
            checked(Command::new("systemctl").args(["start", unit]))?;
            ensure!(active(unit)?, "{unit} did not stay active");
        }
        let http = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;
        wait_for_http(&http, "http://127.0.0.1/login", |_| true)?;
        checked(
            Command::new("systemctl")
                .arg("enable")
                .args(UNITS)
                .arg("flit-network-recover.service"),
        )?;
        Ok(())
    })();
    if result.is_err() {
        for unit in started.into_iter().rev() {
            match checked(Command::new("systemctl").args(["stop", unit])) {
                Ok(()) => {}
                Err(err) => eprintln!("{err:#}"),
            }
        }
    }
    result
}

fn stage_config(source: &Path, stage: &Path) -> Result<Vec<PathBuf>> {
    let mut copied = Vec::new();
    for name in ["config.dae", "oxidns.yaml", "config.d", "oxidns.d", "oxidns", "link-profile"] {
        let relative = Path::new(name);
        if matches!(name, "config.d" | "oxidns.d" | "oxidns" | "link-profile") && !source.join(relative).try_exists()? {
            continue;
        }
        copy_config(source, stage, relative, &mut copied)?;
    }
    Ok(copied)
}

fn copy_config(
    source: &Path,
    stage: &Path,
    relative: &Path,
    copied: &mut Vec<PathBuf>,
) -> Result<()> {
    let input = source.join(relative);
    let metadata = input
        .symlink_metadata()
        .with_context(|| format!("read {}", input.display()))?;
    let out = stage.join(relative);
    if metadata.is_dir() {
        fs::create_dir(&out)?;
        for entry in fs::read_dir(&input)? {
            copy_config(source, stage, &relative.join(entry?.file_name()), copied)?;
        }
    } else if metadata.is_file() {
        ensure!(
            metadata.len() <= 16 * 1024 * 1024 && copied.len() < 256,
            "configuration tree is too large"
        );
        fs::copy(&input, &out)?;
        copied.push(relative.to_path_buf());
    } else {
        bail!("unsupported configuration entry: {}", input.display());
    }
    Ok(())
}

fn verify_interface(interface: &str, address: Ipv4Addr) -> Result<()> {
    let output = Command::new("ip")
        .args(["-j", "-4", "address", "show", "dev", interface])
        .output()?;
    ensure!(
        output.status.success(),
        "cannot inspect LAN interface {interface}"
    );
    let interfaces: Vec<Value> = serde_json::from_slice(&output.stdout)?;
    let present = interfaces
        .iter()
        .filter_map(|iface| iface["addr_info"].as_array())
        .flatten()
        .any(|entry| {
            entry["local"]
                .as_str()
                .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
                == Some(address)
        });
    ensure!(present, "{address} is not assigned to {interface}");
    Ok(())
}

fn active(unit: &str) -> Result<bool> {
    let output = Command::new("systemctl")
        .args(["is-active", unit])
        .output()?;
    Ok(matches!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "active" | "activating" | "reloading"
    ))
}

fn checked(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("run {command:?}"))?;
    ensure!(status.success(), "{command:?} returned {status}");
    Ok(())
}

fn wait_for_core() -> Result<()> {
    let http = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()?;
    wait_for_http(&http, "http://127.0.0.1:9526/stats", |response| {
        response
            .json::<Value>()
            .is_ok_and(|stats| stats["datapath_ready"] == true)
    })?;
    wait_for_http(&http, "http://127.0.0.1:9527/api", |response| {
        response
            .json::<Value>()
            .is_ok_and(|api| api["name"] == "flit-core")
    })
}

pub(crate) fn wait_for_http(
    client: &reqwest::blocking::Client,
    url: &str,
    ready: impl Fn(reqwest::blocking::Response) -> bool,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if client
            .get(url)
            .send()
            .is_ok_and(|response| response.status().is_success() && ready(response))
        {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "{url} did not become ready");
        thread::sleep(Duration::from_millis(350));
    }
}
