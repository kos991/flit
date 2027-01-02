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
const SYSCTL_PATH: &str = "/etc/sysctl.d/99-flit-tcp.conf";

const AUX_ENABLE_UNITS: [&str; 7] = [
    "flit-network-recover.service",
    "flit-single-arm-nat.service",
    "flit-extra@quic.service",
    "flit-extra@packets.service",
    "flit-extra@route.service",
    "flit-netwatch.service",
    "flit-adblock-refresh.timer",
];

pub const DEFAULT_MANIFEST_URL: &str = "https://resh.jinfei.org:9998/release.json";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AutoSetupOptions {
    pub interface: Option<String>,
    pub address: Option<String>,
    pub manifest_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupCommand {
    Legacy {
        interface: String,
        address: String,
        config: PathBuf,
        username: String,
    },
    Auto(AutoSetupOptions),
}

pub fn parse_setup_args(args: &[String]) -> Result<SetupCommand> {
    if args.len() == 4 && args.iter().all(|a| !a.starts_with('-')) {
        return Ok(SetupCommand::Legacy {
            interface: args[0].clone(),
            address: args[1].clone(),
            config: PathBuf::from(&args[2]),
            username: args[3].clone(),
        });
    }
    if !args.iter().any(|a| a == "--auto") {
        bail!(
            "usage: flit setup --auto [--iface <if>] [--ip <ipv4>] OR flit setup <lan-if> <gateway-ipv4> <config-directory> <username>"
        );
    }

    let mut opts = AutoSetupOptions::default();
    let mut positional_ignored = 0usize;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--auto" => i += 1,
            "--iface" => {
                let val = args.get(i + 1).context("--iface requires a value")?;
                opts.interface = Some(val.clone());
                i += 2;
            }
            "--ip" => {
                let val = args.get(i + 1).context("--ip requires a value")?;
                opts.address = Some(val.clone());
                i += 2;
            }
            "--manifest-url" => {
                let val = args.get(i + 1).context("--manifest-url requires a value")?;
                opts.manifest_url = Some(val.clone());
                i += 2;
            }
            other if other.starts_with('-') => bail!("unknown setup flag {other}"),
            _ if positional_ignored == 0 => {
                // Allow optional trailing username (`flit setup --auto admin`) for script compatibility;
                // Web UI wizard handles first-time admin creation cleanly.
                positional_ignored += 1;
                i += 1;
            }
            other => bail!("unexpected setup argument {other}"),
        }
    }
    Ok(SetupCommand::Auto(opts))
}

pub fn run_cli(args: &[String]) -> Result<()> {
    match parse_setup_args(args)? {
        SetupCommand::Legacy {
            interface,
            address,
            config,
            username,
        } => run(&interface, &address, &config, &username),
        SetupCommand::Auto(opts) => run_auto(opts),
    }
}

pub fn run_auto(opts: AutoSetupOptions) -> Result<()> {
    ensure!(cfg!(target_os = "linux"), "gateway setup requires Linux");
    let (interface, address, subnet_cidr) =
        detect_network_defaults(opts.interface.as_deref(), opts.address.as_deref())?;
    let address_str = address.to_string();
    let _ = maybe_release_systemd_resolved_stub()?;
    preflight_host(&interface, address)?;

    let vault_path = Path::new("/var/lib/flit/vault.bin");
    ensure!(
        !vault_path.exists(),
        "{} already exists; use `flit service reload` or `flit upgrade apply`",
        vault_path.display()
    );
    let config = Path::new(CONFIG);
    ensure!(
        !config.try_exists()? || fs::read_dir(config)?.next().is_none(),
        "{CONFIG} is already populated; start `flitd.service` to trigger automatic migration"
    );

    let stage = tempfile::Builder::new()
        .prefix("flit-setup-")
        .tempdir()?;
    render_default_config_tree(stage.path(), &interface, address, &subnet_cidr)?;

    // Ensure runtime state dirs exist even if reinstalling after uninstall.
    fs::create_dir_all("/var/lib/flit/oxidns")?;
    fs::create_dir_all("/var/lib/flit/state")?;

    let manifest_url = opts
        .manifest_url
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("FLIT_MANIFEST_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| DEFAULT_MANIFEST_URL.to_owned());
    let manifest_url = crate::panel::sysapi::validate_manifest_url(&manifest_url)
        .map_err(|msg| anyhow::anyhow!("invalid manifest_url: {msg}"))?;

    // Rewrite oxidns list paths for private MountNS runtime before validating/sealing.
    let dns_yaml_path = stage.path().join("oxidns.yaml");
    if let Ok(raw) = fs::read_to_string(&dns_yaml_path) {
        let mut updated = raw.replace("/etc/flit/oxidns", "/run/flit/runtime/oxidns");
        if let Some(base) = crate::panel::sysapi::manifest_base_url(&manifest_url) {
            updated = updated.replace(
                "https://cdn.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute",
                &format!("{base}/rules/cn_ip.txt"),
            );
        }
        fs::write(&dns_yaml_path, updated)?;
    }

    let geoip_dat = Path::new("/var/lib/flit/geoip.dat");
    if geoip_dat.is_file() {
        let core_bin = if Path::new("/usr/lib/flit/flit-core").is_file() {
            "/usr/lib/flit/flit-core"
        } else {
            "/usr/bin/flit-core"
        };
        checked(
            Command::new(core_bin)
                .arg("export-cn-ip")
                .arg(geoip_dat)
                .arg(stage.path().join("oxidns/cn_ip.txt")),
        )?;
    }

    validate_staged_gateway(stage.path())?;
    let mut files = std::collections::BTreeMap::new();
    collect_setup_files(stage.path(), stage.path(), &mut files)?;
    files.insert(
        "extras.json".to_owned(),
        serde_json::to_vec_pretty(&serde_json::json!({
            "cake": false,
            "route_tune": true,
            "pkt_qos": true,
            "quic_reject": true,
            "single_arm_nat": true,
            "manifest_url": manifest_url,
        }))?,
    );
    files.insert(
        "single-arm-nat.json".to_owned(),
        serde_json::to_vec_pretty(&serde_json::json!({ "subnet_cidr": subnet_cidr }))?,
    );
    let root_key = crate::obf::decode_zeroizing(crate::obf::assets::OBF_ROOT_MATERIAL);
    let mid = flit_config::vault::host_machine_id().context("resolve host machine-id")?;
    let vault = flit_config::vault::Vault::open_at(
        vault_path,
        Path::new("/var/lib/flit/vault.lock"),
        root_key.as_bytes(),
    )?;
    vault.seal_with_machine_id(&mid, files, true)?;

    install_sysctl_defaults()?;
    checked(Command::new("systemctl").arg("daemon-reload"))?;
    checked(Command::new("systemctl").args(["enable", "--now", "flitd.service"]))?;

    let http = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()?;
    wait_for_http(&http, "http://127.0.0.1/login", |_| true)?;

    println!(
        "Flit blackbox gateway is ready on {interface} ({address_str}, NAT {subnet_cidr}). Open http://{address_str}/ in a browser to complete setup."
    );
    Ok(())
}

fn collect_setup_files(
    root: &Path,
    dir: &Path,
    out: &mut std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_setup_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
            out.insert(rel, fs::read(&path)?);
        }
    }
    Ok(())
}

pub fn run(interface: &str, address: &str, source: &Path, username: &str) -> Result<()> {
    ensure!(cfg!(target_os = "linux"), "gateway setup requires Linux");
    let address_ip: Ipv4Addr = address.parse().context("invalid gateway IPv4 address")?;
    preflight_host(interface, address_ip)?;

    let config = Path::new(CONFIG);
    let stage = tempfile::Builder::new()
        .prefix(".flit-setup-")
        .tempdir_in("/etc")?;
    let files = stage_config(source, stage.path())?;
    let environment = format!("FLIT_LAN_INTERFACE={interface}\nFLIT_GATEWAY_IPV4={address}\n");
    fs::write(stage.path().join("gateway.env"), &environment)?;
    validate_staged_gateway(stage.path())?;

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
    start_and_enable_services(false)
}

fn is_resolved_stub_target(target: &Path) -> bool {
    target
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "stub-resolv.conf")
}

fn maybe_release_systemd_resolved_stub() -> Result<bool> {
    match std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 53)) {
        Ok(_) => return Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {}
        Err(_) => return Ok(false),
    }
    if !active("systemd-resolved.service").unwrap_or(false) {
        return Ok(false);
    }

    let dropin_dir = Path::new("/etc/systemd/resolved.conf.d");
    fs::create_dir_all(dropin_dir).context("create /etc/systemd/resolved.conf.d")?;
    fs::write(
        dropin_dir.join("99-flit-no-stub.conf"),
        "[Resolve]\nDNSStubListener=no\n",
    )
    .context("write 99-flit-no-stub.conf")?;

    let resolv = Path::new("/etc/resolv.conf");
    let upstream_resolv = Path::new("/run/systemd/resolve/resolv.conf");
    if let Ok(target) = fs::read_link(resolv)
        && is_resolved_stub_target(&target)
        && upstream_resolv.exists()
    {
        #[cfg(unix)]
        {
            let _ = fs::remove_file(resolv);
            std::os::unix::fs::symlink(upstream_resolv, resolv)
                .context("point /etc/resolv.conf to systemd-resolved upstream resolv.conf")?;
        }
    }

    checked(Command::new("systemctl").args(["restart", "systemd-resolved.service"]))?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 53)).is_ok() {
            println!("Disabled systemd-resolved DNSStubListener to free port 53 for OxiDNS.");
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(true)
}

fn validate_interface_name(interface: &str) -> Result<()> {
    ensure!(
        !interface.is_empty()
            && interface.len() <= 15
            && !interface.starts_with('-')
            && interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)),
        "invalid LAN interface name"
    );
    Ok(())
}

fn check_kernel_prereqs(release: &str, btf_exists: bool) -> Result<()> {
    let trimmed = release.trim();
    let mut parts = trimmed.split('.');
    let major: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let minor: u32 = parts
        .next()
        .and_then(|s| s.split(['-', '+']).next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let ver_ok = major > 6 || (major == 6 && minor >= 12);
    ensure!(
        ver_ok,
        "Flit requires Linux kernel >= 6.12 (Debian 13 LTS minimum, XanMod 7.x recommended); detected '{trimmed}'. Upgrade the kernel (e.g. install.sh --install-xanmod) and reboot first."
    );
    ensure!(
        btf_exists,
        "Flit requires kernel BTF (/sys/kernel/btf/vmlinux), which is missing on '{trimmed}'. Upgrade to Debian 13 (6.12 LTS) or XanMod 7.x and reboot first."
    );
    Ok(())
}

fn preflight_host(interface: &str, address: Ipv4Addr) -> Result<()> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    check_kernel_prereqs(&release, Path::new("/sys/kernel/btf/vmlinux").is_file())?;
    validate_interface_name(interface)?;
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
    Ok(())
}

fn validate_staged_gateway(stage: &Path) -> Result<()> {
    let core_bin = if Path::new("/usr/lib/flit/flit-core").is_file() {
        "/usr/lib/flit/flit-core"
    } else {
        "/usr/bin/flit-core"
    };
    checked(
        Command::new(core_bin)
            .arg("check-config")
            .arg(stage.join("config.dae")),
    )?;
    let dns_yaml = stage.join("oxidns.yaml");
    let raw_dns = fs::read_to_string(&dns_yaml)
        .with_context(|| format!("read staged {}", dns_yaml.display()))?;
    let check_dns = stage.join(".oxidns-check.yaml");
    fs::write(
        &check_dns,
        raw_dns.replace(
            "/run/flit/runtime/oxidns",
            &stage.join("oxidns").to_string_lossy(),
        ),
    )?;
    let dns_res = checked(
        Command::new("/usr/lib/flit/oxidns")
            .arg("check")
            .arg("-c")
            .arg(&check_dns)
            .args(["-d", "/var/lib/flit/oxidns"]),
    );
    let _ = fs::remove_file(&check_dns);
    dns_res?;
    checked(Command::new("systemctl").args(["start", "sys-kernel-tracing.mount"]))?;
    checked(Command::new(core_bin).arg("check-gateway-load"))?;
    Ok(())
}

fn start_and_enable_services(enable_auxiliary: bool) -> Result<()> {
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
        if enable_auxiliary {
            for unit in AUX_ENABLE_UNITS {
                if let Err(err) = checked(Command::new("systemctl").args(["enable", unit])) {
                    eprintln!("warn: failed to enable {unit}: {err:#}");
                    continue;
                }
                if unit == "flit-extra@route.service" {
                    // Route hints may fail if DHCP installed non-standard default route metrics; keep non-fatal.
                    if let Err(err) = checked(Command::new("systemctl").args(["start", unit])) {
                        eprintln!("warn: {unit} skipped on this route: {err:#}");
                    }
                } else {
                    started.push(unit);
                    if let Err(err) = checked(Command::new("systemctl").args(["start", unit])) {
                        eprintln!("warn: failed to start {unit}: {err:#}");
                    }
                }
            }
        }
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

fn install_sysctl_defaults() -> Result<()> {
    let path = Path::new(SYSCTL_PATH);
    if !path.exists() {
        let (_, content, _, _) =
            crate::panel::sysapi::tune::render_sysctl_profile("auto", 0, 0, "bbr", "cake")
                .map_err(anyhow::Error::msg)?;
        fs::write(path, content).with_context(|| format!("write {SYSCTL_PATH}"))?;
    }
    if let Err(err) = checked(Command::new("sysctl").args(["-p", SYSCTL_PATH])) {
        eprintln!("warn: some sysctl keys were rejected by kernel ({err:#})");
    }
    let fwd = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default();
    if fwd.trim() != "1" {
        checked(Command::new("sysctl").args(["-w", "net.ipv4.ip_forward=1"]))?;
    }
    Ok(())
}

fn compute_subnet_cidr(ip: Ipv4Addr, prefix: u8) -> String {
    let prefix = prefix.min(32);
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    format!("{network}/{prefix}")
}

fn detect_network_defaults(
    iface_override: Option<&str>,
    ip_override: Option<&str>,
) -> Result<(String, Ipv4Addr, String)> {
    let iface = match iface_override {
        Some(name) => name.trim().to_string(),
        None => {
            let routes = Command::new("ip")
                .args(["-j", "-4", "route", "show", "default"])
                .output()
                .context("inspect default IPv4 route")?;
            ensure!(routes.status.success(), "ip route show default failed");
            let list: Vec<Value> = serde_json::from_slice(&routes.stdout)?;
            list.iter()
                .find_map(|r| r["dev"].as_str().map(str::to_string))
                .context("cannot auto-detect default interface; pass --iface <if>")?
        }
    };
    validate_interface_name(&iface)?;

    let desired_ip: Option<Ipv4Addr> = ip_override
        .map(|s| s.parse::<Ipv4Addr>().context("invalid --ip address"))
        .transpose()?;

    let addrs = Command::new("ip")
        .args(["-j", "-4", "address", "show", "dev", &iface])
        .output()
        .with_context(|| format!("inspect IPv4 address on {iface}"))?;
    ensure!(addrs.status.success(), "cannot inspect interface {iface}");
    let ifaces: Vec<Value> = serde_json::from_slice(&addrs.stdout)?;
    let info = ifaces
        .iter()
        .filter_map(|entry| entry["addr_info"].as_array())
        .flatten()
        .filter(|a| a["family"].as_str() == Some("inet"))
        .find(|a| {
            let local = a["local"].as_str().and_then(|s| s.parse::<Ipv4Addr>().ok());
            match desired_ip {
                Some(want) => local == Some(want),
                None => local.is_some() && a["scope"].as_str() == Some("global"),
            }
        })
        .with_context(|| format!("no matching IPv4 address found on {iface}"))?;

    let ip: Ipv4Addr = info["local"]
        .as_str()
        .context("missing local IPv4 address")?
        .parse()?;
    let prefix = info["prefixlen"].as_u64().unwrap_or(24) as u8;
    Ok((iface, ip, compute_subnet_cidr(ip, prefix)))
}

pub(crate) fn render_default_config_tree(
    stage: &Path,
    iface: &str,
    gw_ip: Ipv4Addr,
    subnet_cidr: &str,
) -> Result<()> {
    fs::create_dir_all(stage.join("config.d"))?;
    fs::create_dir_all(stage.join("oxidns"))?;

    fs::write(
        stage.join("gateway.env"),
        format!("FLIT_LAN_INTERFACE={iface}\nFLIT_GATEWAY_IPV4={gw_ip}\n"),
    )?;
    fs::write(stage.join("link-profile"), "de-gwd\n")?;

    let config_dae = format!(
        r#"# flit entry config
# split files live in config.d/ and are managed by the panel

include {{
    config.d/*.dae
}}

global {{
    wan_interface: {iface}
    lan_interface: {iface}
    log_level: info
    dial_mode: domain
    auto_config_kernel_parameter: true
    bootstrap_resolver: '223.5.5.5:53'
    fallback_resolver: '119.29.29.29:53'
    external_dns_projection_listen: '127.0.0.1:9526'
    preconnect_node_count: 16
    udp_warm_node_count: 2
    max_concurrent_dials: 256
    mux_warm_carriers: 16
    external_dns_projection_seed_db: '/var/lib/flit/oxidns/queries.db'
}}

node {{
}}

subscription {{
}}
"#
    );
    fs::write(stage.join("config.dae"), config_dae)?;

    fs::write(
        stage.join("config.d/10-nodes.dae"),
        "# managed: nodes\nnode {\n}\n\nsubscription {\n}\n",
    )?;

    fs::write(
        stage.join("config.d/20-groups.dae"),
        "# managed: groups\ngroup {\n    Proxy {\n        filter: name(direct)\n        policy: min_moving_avg\n    }\n}\n",
    )?;

    let routing_dae = format!(
        r#"# managed: routing
routing {{
    pname(oxidns) && dport(53) -> direct(must)
    pname(oxidns) && dip(223.5.5.5, 223.6.6.6, 119.29.29.29, 101.198.198.198, 101.226.4.6) -> direct(must)
    pname(nexttrace) -> direct(must)
    dip({gw_ip}) -> direct(must)
    sip({subnet_cidr}) && !sip({gw_ip}) && dport(53) -> direct(must)
    dip(geoip:private) -> direct(must)
    l4proto(udp) && dport(443) -> direct(must)
    dip(224.0.0.0/3, 'ff00::/8') -> direct(must)
    domain(geosite:apple-cn, geosite:tencent) -> direct
    dip(geoip:cn) -> direct
    fallback: Proxy
}}
"#
    );
    fs::write(stage.join("config.d/30-routing.dae"), routing_dae)?;

    let single_arm_nft = format!(
        r#"table inet flit_nat {{
  chain prerouting {{
    type nat hook prerouting priority dstnat; policy accept;
    iifname "{iface}" ip saddr {subnet_cidr} ip daddr != {gw_ip} meta l4proto {{ udp, tcp }} th dport 53 counter redirect to :53
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    oifname "{iface}" ip saddr {subnet_cidr} masquerade
  }}
}}
"#
    );
    fs::write(stage.join("single-arm-nat.nft"), single_arm_nft)?;

    for f in [
        "oxidns/custom_allow.txt",
        "oxidns/adguard_custom.txt",
        "oxidns/learned_cn.txt",
        "oxidns/cn_ip.txt",
    ] {
        fs::write(stage.join(f), "")?;
    }

    let oxidns_yaml = r#"api:
  http:
    listen: 127.0.0.1:9099
log:
  level: warn
plugins:
- args:
    file: /var/lib/flit/geosite.dat
    selectors:
    - cn
  tag: geosite_cn
  type: geosite
- args:
    file: /var/lib/flit/geosite.dat
    selectors:
    - apple-cn
  tag: geosite_apple_cn
  type: geosite
- args:
    file: /var/lib/flit/geosite.dat
    selectors:
    - tencent
  tag: geosite_tencent
  type: geosite
- args:
    file: /var/lib/flit/geosite.dat
    selectors:
    - geolocation-!cn
  tag: geosite_global
  type: geosite
- args:
    files:
    - /etc/flit/oxidns/cn_ip.txt
    ips:
    - 10.0.0.0/8
    - 100.64.0.0/10
    - 127.0.0.0/8
    - 169.254.0.0/16
    - 172.16.0.0/12
    - 192.168.0.0/16
  tag: cn_ip
  type: ip_set
- args:
    async: true
    error_mode: continue
    json:
      qname: ${qname}
      qtype: ${qtype_name}
      rcode: ${rcode_name}
      resp_ip: ${resp_ip}
      ttl: 7200
    method: POST
    phase: after
    timeout: 500ms
    url: http://127.0.0.1:9526/projection
  tag: push_honk_projection
  type: http_request
- args:
    concurrent: 2
    response_selection: balanced
    upstreams:
    - addr: udp://223.5.5.5:53
    - addr: udp://119.29.29.29:53
    - addr: udp://223.6.6.6:53
    - addr: https://223.5.5.5/dns-query
  tag: forward_cn
  type: forward
- args:
    concurrent: 2
    response_selection: balanced
    upstreams:
    - addr: https://1.1.1.1/dns-query
    - addr: https://8.8.8.8/dns-query
  tag: forward_remote
  type: forward
- args:
    cache_negative: true
    dump_file: /var/lib/flit/oxidns/main_cache.dump
    dump_interval: 300
    lazy_cache_ttl: 86400
    size: 32768
  tag: main_cache
  type: cache
- args:
  - exec: $metrics
  - exec: $recorder
  - exec: $block_ads
    matches:
    - '!qname $custom_allow'
    - qname $geosite_ads
  - exec: $block_ads
    matches:
    - '!qname $custom_allow'
    - qname $adguard_custom
  - exec: $block_nodata
    matches: qtype AAAA HTTPS SVCB
  - exec: $push_honk_projection
  - exec: $main_cache
  - exec: accept
    matches: has_resp
  - exec: $forward_cn
    matches: qname $geosite_apple_cn
  - exec: accept
    matches: has_resp
  - exec: $forward_cn
    matches: qname $geosite_tencent
  - exec: accept
    matches: has_resp
  - exec: $fallback_cn
    matches: qname $learned_cn
  - exec: accept
    matches: has_resp
  - exec: $fallback_cn
    matches: qname $geosite_cn
  - exec: accept
    matches: has_resp
  - exec: $forward_remote
    matches: qname $geosite_global
  - exec: accept
    matches: has_resp
  - exec: $seq_unknown_zero_leak
  tag: seq_main
  type: sequence
- args:
    entry: seq_main
    listen: 0.0.0.0:53
  tag: udp_main
  type: udp_server
- args:
    entry: seq_main
    listen: 0.0.0.0:53
  tag: tcp_main
  type: tcp_server
- args:
  - exec: $forward_cn
  - exec: accept
    matches: rcode 3
  - exec: $cn_ip_selector
    matches:
    - qtype A
    - '!qtype A'
    - resp_ip $cn_ip
  - exec: accept
    matches: resp_ip $cn_ip
  - exec: drop_resp
  tag: seq_cn_verified
  type: sequence
- args:
    always_standby: false
    primary: seq_cn_verified
    secondary: forward_remote
    threshold: 500
  tag: fallback_cn
  type: fallback
- args:
  - exec: $learn_cn
  - exec: $forward_cn
  - exec: $cn_ip_selector
    matches:
    - qtype A
    - '!qtype A'
    - resp_ip $cn_ip
  - exec: accept
  tag: seq_promote_cn
  type: sequence
- args:
  - exec: $forward_remote
  - exec: $seq_promote_cn
    matches: resp_ip $cn_ip
  - exec: accept
  tag: seq_unknown_zero_leak
  type: sequence
- args:
    path: /etc/flit/oxidns/learned_cn.txt
  tag: learned_cn
  type: dynamic_domain_set
- args:
    answer_required: true
    error_mode: continue
    phase: after
    provider: learned_cn
    qtypes:
    - A
    questions: first
    rule_kind: domain
    success_only: true
  tag: learn_cn
  type: learn_domain
- args:
    mode: nodata
    short_circuit: true
  tag: block_nodata
  type: black_hole
- args:
    cleanup_interval_hours: 1
    path: /var/lib/flit/oxidns/queries.db
    retention_days: 3
  tag: recorder
  type: query_recorder
- args:
    files:
    - /etc/flit/oxidns/custom_allow.txt
  tag: custom_allow
  type: domain_set
- args:
    file: /var/lib/flit/geosite.dat
    selectors:
    - category-ads-all
  tag: geosite_ads
  type: geosite
- args:
    files:
    - /etc/flit/oxidns/adguard_custom.txt
  tag: adguard_custom
  type: adguard_rule
- args:
    mode: nxdomain
    short_circuit: true
  tag: block_ads
  type: black_hole
- args:
    cache:
      enabled: true
    probe_methods:
    - tcp:443
    selection_mode: best_within_budget
  tag: cn_ip_selector
  type: ip_selector
- args:
    name: main
  tag: metrics
  type: metrics_collector
- args:
    downloads:
    - dir: /etc/flit/oxidns
      filename: cn_ip.txt
      url: https://cdn.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute
    startup_if_missing: false
    timeout: 30s
  tag: dl_cnip
  type: download
- args:
  - $cn_ip
  tag: reload_cnip
  type: reload_provider
- args:
  - exec: $dl_cnip
  - exec: $reload_cnip
  tag: seq_update_cnip
  type: sequence
- args:
    jobs:
    - executors:
      - $seq_update_cnip
      name: refresh_cn_ip
      schedule: 0 4 * * *
    timezone: Asia/Shanghai
  tag: daily_cron
  type: cron
"#;
    fs::write(stage.join("oxidns.yaml"), oxidns_yaml)?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_and_auto_setup_args() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_setup_args(&s(&["ens192", "192.168.0.138", "/tmp/cfg", "admin"])).unwrap(),
            SetupCommand::Legacy {
                interface: "ens192".into(),
                address: "192.168.0.138".into(),
                config: PathBuf::from("/tmp/cfg"),
                username: "admin".into(),
            }
        );
        assert_eq!(
            parse_setup_args(&s(&["--auto"])).unwrap(),
            SetupCommand::Auto(AutoSetupOptions::default())
        );
        assert_eq!(
            parse_setup_args(&s(&["--auto", "admin", "--iface", "eth0", "--ip", "10.0.0.2"])).unwrap(),
            SetupCommand::Auto(AutoSetupOptions {
                interface: Some("eth0".into()),
                address: Some("10.0.0.2".into()),
                manifest_url: None,
            })
        );
        assert_eq!(
            parse_setup_args(&s(&[
                "--auto",
                "--manifest-url",
                "https://resh.jinfei.org:9998/release.json"
            ]))
            .unwrap(),
            SetupCommand::Auto(AutoSetupOptions {
                interface: None,
                address: None,
                manifest_url: Some("https://resh.jinfei.org:9998/release.json".into()),
            })
        );
        assert!(parse_setup_args(&s(&["--bogus"])).is_err());
    }

    #[test]
    fn validates_kernel_prerequisites_for_ebpf_arena() {
        assert!(check_kernel_prereqs("6.1.0-28-amd64", true).is_err());
        assert!(check_kernel_prereqs("6.11.5-amd64", true).is_err());
        assert!(check_kernel_prereqs("6.12.117+deb13-amd64", false).is_err());
        assert!(check_kernel_prereqs("6.12.117+deb13-amd64", true).is_ok());
        assert!(check_kernel_prereqs("7.3.9-x64v3-xanmod1", true).is_ok());
        assert!(check_kernel_prereqs("7.3.10-x64v3-xanmod2", true).is_ok());
    }

    #[test]
    fn computes_subnet_cidr_and_renders_valid_default_tree() {
        assert_eq!(
            compute_subnet_cidr(Ipv4Addr::new(192, 168, 0, 138), 24),
            "192.168.0.0/24"
        );
        assert_eq!(
            compute_subnet_cidr(Ipv4Addr::new(10, 12, 34, 56), 20),
            "10.12.32.0/20"
        );

        let dir = tempfile::tempdir().unwrap();
        let gw = Ipv4Addr::new(192, 168, 1, 2);
        render_default_config_tree(dir.path(), "eth0", gw, "192.168.1.0/24").unwrap();

        let loaded = flit_config::ConfigFiles::open(&dir.path().join("config.dae"))
            .unwrap()
            .load()
            .unwrap();
        assert_eq!(loaded.config.global.lan_interface, vec!["eth0"]);
        let routing = std::fs::read_to_string(dir.path().join("config.d/30-routing.dae")).unwrap();
        assert!(routing.contains("domain(geosite:apple-cn, geosite:tencent) -> direct"));
        assert!(routing.contains("dip(geoip:cn) -> direct"));
        assert!(routing.contains(
            "pname(oxidns) && dip(223.5.5.5, 223.6.6.6, 119.29.29.29, 101.198.198.198, 101.226.4.6) -> direct(must)"
        ));
        let nat = std::fs::read_to_string(dir.path().join("single-arm-nat.nft")).unwrap();
        assert!(nat.contains("192.168.1.0/24") && nat.contains("192.168.1.2"));

        let oxidns_raw = std::fs::read_to_string(dir.path().join("oxidns.yaml")).unwrap();
        let oxidns: serde_yaml::Value = serde_yaml::from_str(&oxidns_raw).unwrap();
        let plugins = oxidns["plugins"].as_sequence().unwrap();
        let seq = plugins
            .iter()
            .find(|p| p["tag"] == "seq_main")
            .unwrap()["args"]
            .as_sequence()
            .unwrap();
        let pos_apple = seq
            .iter()
            .position(|r| r["matches"] == "qname $geosite_apple_cn")
            .unwrap();
        let pos_tencent = seq
            .iter()
            .position(|r| r["matches"] == "qname $geosite_tencent")
            .unwrap();
        let pos_cn = seq.iter().position(|r| r["matches"] == "qname $geosite_cn").unwrap();
        let pos_gl = seq.iter().position(|r| r["matches"] == "qname $geosite_global").unwrap();
        assert!(pos_apple < pos_tencent);
        assert!(pos_tencent < pos_cn);
        assert!(pos_cn < pos_gl);
        let cache = plugins.iter().find(|p| p["tag"] == "main_cache").unwrap();
        assert_eq!(cache["args"]["size"], 32768);
        let rec = plugins.iter().find(|p| p["tag"] == "recorder").unwrap();
        assert_eq!(rec["args"]["retention_days"], 3);
        let forward_cn = plugins.iter().find(|p| p["tag"] == "forward_cn").unwrap();
        assert_eq!(forward_cn["args"]["concurrent"], 2);
        let upstreams = forward_cn["args"]["upstreams"].as_sequence().unwrap();
        assert_eq!(upstreams.len(), 4);
        assert_eq!(upstreams[0]["addr"], "udp://223.5.5.5:53");
        assert_eq!(upstreams[1]["addr"], "udp://119.29.29.29:53");
        assert_eq!(upstreams[2]["addr"], "udp://223.6.6.6:53");
        assert_eq!(upstreams[3]["addr"], "https://223.5.5.5/dns-query");
        let fallback_cn = plugins.iter().find(|p| p["tag"] == "fallback_cn").unwrap();
        assert_eq!(fallback_cn["args"]["threshold"], 500);
        for seq_tag in ["seq_cn_verified", "seq_promote_cn"] {
            let steps = plugins
                .iter()
                .find(|p| p["tag"] == seq_tag)
                .unwrap()["args"]
                .as_sequence()
                .unwrap();
            let sel = steps
                .iter()
                .find(|s| s["exec"] == "$cn_ip_selector")
                .unwrap();
            assert_eq!(
                sel["matches"].as_sequence().unwrap(),
                &[
                    serde_yaml::Value::String("qtype A".to_string()),
                    serde_yaml::Value::String("!qtype A".to_string()),
                    serde_yaml::Value::String("resp_ip $cn_ip".to_string()),
                ],
                "{seq_tag} must disable $cn_ip_selector reversibly by default"
            );
        }
    }

    #[test]
    fn default_templates_include_verified_138_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let gw = Ipv4Addr::new(192, 168, 0, 138);
        render_default_config_tree(dir.path(), "ens192", gw, "192.168.0.0/24").unwrap();

        let config_dae = std::fs::read_to_string(dir.path().join("config.dae")).unwrap();
        assert!(config_dae.contains("mux_warm_carriers: 16"));

        let oxidns: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(dir.path().join("oxidns.yaml")).unwrap())
                .unwrap();
        let seq_cn = oxidns["plugins"]
            .as_sequence()
            .unwrap()
            .iter()
            .find(|p| p["tag"] == "seq_cn_verified")
            .unwrap()["args"]
            .as_sequence()
            .unwrap();
        let pos_fwd = seq_cn
            .iter()
            .position(|s| s["exec"] == "$forward_cn")
            .unwrap();
        let pos_nxd = seq_cn
            .iter()
            .position(|s| s["exec"] == "accept" && s["matches"] == "rcode 3")
            .expect("seq_cn_verified must fast-accept rcode 3");
        let pos_sel = seq_cn
            .iter()
            .position(|s| s["exec"] == "$cn_ip_selector")
            .unwrap();
        assert_eq!(pos_nxd, pos_fwd + 1);
        assert!(pos_nxd < pos_sel);
    }

    #[test]
    fn identifies_systemd_resolved_stub_symlink_targets() {
        assert!(is_resolved_stub_target(Path::new(
            "../run/systemd/resolve/stub-resolv.conf"
        )));
        assert!(is_resolved_stub_target(Path::new(
            "/run/systemd/resolve/stub-resolv.conf"
        )));
        assert!(!is_resolved_stub_target(Path::new(
            "/run/systemd/resolve/resolv.conf"
        )));
    }
}
