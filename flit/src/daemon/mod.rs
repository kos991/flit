#![cfg(target_os = "linux")]

pub mod control;
pub mod migrate_legacy;
pub mod mountns;
pub mod netwatch;
pub mod nft;
pub mod proc_guard;
pub mod route_tune;
pub mod rpc;
pub mod scheduler;
pub mod sync_watch;

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use flit_config::vault::{Vault, host_machine_id};
use tokio::sync::{mpsc, watch};

use crate::obf::{assets::OBF_ROOT_MATERIAL, decode_zeroizing};
use proc_guard::ProcIdentity;

pub const RUNTIME_DIR: &str = "/run/flit/runtime";
pub const CONTROL_DB_PATH: &str = "/var/lib/flit/control.db";
pub const VAULT_PATH: &str = "/var/lib/flit/vault.bin";
pub const VAULT_LOCK_PATH: &str = "/var/lib/flit/vault.lock";
pub const LEGACY_BACKUP_VAULT: &str = "/var/lib/flit/legacy-migration.vault";
pub const UPGRADE_LOCK_PATH: &str = "/var/lib/flit/packages/upgrade.lock";
pub const CORE_BIN: &str = "/usr/lib/flit/flit-core";
pub const OXIDNS_BIN: &str = "/usr/lib/flit/oxidns";
pub const PANEL_USER: &str = "flit-panel";
const TMPFS_SIZE_MB: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Component {
    Core,
    Oxidns,
    Panel,
}

impl Component {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "flit-core",
            Self::Oxidns => "oxidns",
            Self::Panel => "flit-panel",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "flit-core" | "core" => Some(Self::Core),
            "oxidns" | "flit-oxidns" | "dns" => Some(Self::Oxidns),
            "flit-panel" | "panel" => Some(Self::Panel),
            _ => None,
        }
    }
}

pub struct ManagedChild {
    pub child: Child,
    pub identity: ProcIdentity,
}

pub type ChildMap = Arc<Mutex<BTreeMap<Component, ManagedChild>>>;

pub fn sd_notify(state: &str) {
    let Some(sock_path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let s = sock_path.to_string_lossy();
    if s.is_empty() {
        return;
    }
    if let Ok(sock) = UnixDatagram::unbound() {
        let _ = sock.send_to(state.as_bytes(), Path::new(&*s));
    }
}

fn parse_gateway_env(raw: &str) -> (String, String) {
    let mut iface = "eth0".to_owned();
    let mut ip = "192.168.0.1".to_owned();
    for line in raw.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("FLIT_LAN_INTERFACE=") {
            iface = v.trim_matches('"').to_owned();
        } else if let Some(v) = line.strip_prefix("FLIT_GATEWAY_IPV4=") {
            ip = v.trim_matches('"').to_owned();
        }
    }
    (iface, ip)
}

pub fn materialize_vault_files(runtime_dir: &Path, files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    for (rel, bytes) in files {
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!("unsafe vault path: {rel}");
        }
        let dest = runtime_dir.join(rel_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, bytes)?;
    }
    Ok(())
}

pub fn collect_runtime_files(runtime_dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    collect_dir_rec(runtime_dir, runtime_dir, &mut files)?;
    Ok(files)
}

fn collect_dir_rec(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(".restore-stage-") || name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let meta = path.symlink_metadata()?;
        if meta.is_dir() {
            collect_dir_rec(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
            out.insert(rel, fs::read(&path)?);
        }
    }
    Ok(())
}

fn spawn_component(component: Component, runtime_dir: &Path) -> Result<ManagedChild> {
    let mut cmd = match component {
        Component::Core => {
            let topo = control::topology::load_topology(runtime_dir);
            let env_raw = fs::read_to_string(runtime_dir.join("gateway.env")).unwrap_or_default();
            let (env_iface, env_gw_ip) = parse_gateway_env(&env_raw);
            let (iface, gw_ip, extra_args) =
                control::core_gateway_args(&topo, &env_iface, &env_gw_ip);
            let mut c = Command::new(CORE_BIN);
            c.args([
                "gateway",
                &iface,
                &gw_ip,
                &runtime_dir.join("config.dae").to_string_lossy(),
            ]);
            c.args(&extra_args)
            .env("DAE_LOCATION_ASSET", "/var/lib/flit")
            .env("MALLOC_ARENA_MAX", "2")
            .env("MALLOC_MMAP_THRESHOLD_", "131072")
            .env(
                "FLIT_SUPERVISOR_SOCK",
                flit_config::supervisor::SUPERVISOR_SOCK_PATH,
            )
            .current_dir("/var/lib/flit");
            c
        }
        Component::Oxidns => {
            let mut c = Command::new(OXIDNS_BIN);
            c.args([
                "start",
                "-c",
                &runtime_dir.join("oxidns.yaml").to_string_lossy(),
                "-d",
                "/var/lib/flit/oxidns",
            ]);
            c
        }
        Component::Panel => {
            let (uid, gid) = mountns::lookup_user_ids(PANEL_USER)
                .context("resolve flit-panel user before spawn")?;
            let mp_c = CString::new(RUNTIME_DIR).expect("valid runtime path");
            let exe = std::env::current_exe()?;
            let mut c = Command::new(exe);
            c.arg("panel")
                .env("MALLOC_ARENA_MAX", "2")
                .env("MALLOC_MMAP_THRESHOLD_", "131072")
                .env(
                    "FLIT_SUPERVISOR_SOCK",
                    flit_config::supervisor::SUPERVISOR_SOCK_PATH,
                );
            // SAFETY: only async-signal-safe syscalls inside detach_and_drop_privileges_for_panel.
            unsafe {
                c.pre_exec(move || mountns::detach_and_drop_privileges_for_panel(&mp_c, uid, gid));
            }
            c
        }
    };

    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("spawn {}", component.as_str()))?;
    let identity = proc_guard::capture_identity(child.id(), Path::new("/proc"))
        .unwrap_or_else(|_| ProcIdentity {
            pid: child.id(),
            starttime_ticks: 0,
            exe_path: PathBuf::new(),
        });
    Ok(ManagedChild { child, identity })
}

pub(crate) fn validate_staged_migration(stage: &Path) -> Result<()> {
    let core_status = Command::new(CORE_BIN)
        .args(["check-config", &stage.join("config.dae").to_string_lossy()])
        .status()
        .context("run flit-core check-config on staged migration")?;
    if !core_status.success() {
        bail!("staged config.dae failed flit-core check-config");
    }
    let dns_yaml = stage.join("oxidns.yaml");
    if dns_yaml.is_file() {
        let raw = fs::read_to_string(&dns_yaml)
            .with_context(|| format!("read staged {}", dns_yaml.display()))?;
        let check_yaml = stage.join(".oxidns-check.yaml");
        let rewritten = raw.replace(
            "/run/flit/runtime/oxidns",
            &stage.join("oxidns").to_string_lossy(),
        );
        fs::write(&check_yaml, rewritten)
            .with_context(|| format!("write {}", check_yaml.display()))?;
        let dns_status = Command::new(OXIDNS_BIN)
            .args([
                "check",
                "-c",
                &check_yaml.to_string_lossy(),
                "-d",
                "/var/lib/flit/oxidns",
            ])
            .status()
            .context("run oxidns check on staged migration");
        let _ = fs::remove_file(&check_yaml);
        if !dns_status?.success() {
            bail!("staged oxidns.yaml failed oxidns check");
        }
    }
    Ok(())
}

fn detect_legacy_extras() -> Vec<u8> {
    let hint_path = Path::new("/var/lib/flit/state/legacy-extras-hint.json");
    if let Ok(raw) = fs::read(hint_path)
        && serde_json::from_slice::<serde_json::Value>(&raw).is_ok()
    {
        let _ = fs::remove_file(hint_path);
        return raw;
    }
    let is_enabled = |unit: &str| {
        Command::new("systemctl")
            .args(["is-enabled", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success())
    };
    let extras = serde_json::json!({
        "cake": is_enabled("flit-cake.service"),
        "route_tune": is_enabled("flit-extra@route.service"),
        "pkt_qos": is_enabled("flit-extra@packets.service"),
        "quic_reject": is_enabled("flit-extra@quic.service"),
        "single_arm_nat": is_enabled("flit-single-arm-nat.service"),
    });
    serde_json::to_vec_pretty(&extras).unwrap_or_else(|_| b"{}".to_vec())
}

#[cfg(target_os = "linux")]
fn raise_nofile_rlimit(target: u64) {
    unsafe {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) != 0 {
            return;
        }
        let target_rlim = target as libc::rlim_t;
        let desired_max = cur.rlim_max.max(target_rlim);
        if cur.rlim_cur < desired_max {
            let raised = libc::rlimit {
                rlim_cur: desired_max,
                rlim_max: desired_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                return;
            }
        }
        if cur.rlim_cur < cur.rlim_max {
            let fallback = libc::rlimit {
                rlim_cur: cur.rlim_max,
                rlim_max: cur.rlim_max,
            };
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &fallback);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn raise_nofile_rlimit(_target: u64) {}

pub fn run(args: &[String]) -> Result<()> {
    match args {
        [sub] if sub == "cleanup" => {
            cleanup_sync();
            return Ok(());
        }
        [] => {}
        _ => bail!("usage: flit daemon [cleanup]"),
    }

    raise_nofile_rlimit(1_048_576);

    let root_key = decode_zeroizing(OBF_ROOT_MATERIAL);
    let machine_id = host_machine_id().context("resolve host machine-id")?;

    let mig_paths = migrate_legacy::MigrationPaths {
        vault_path: PathBuf::from(VAULT_PATH),
        vault_lock: PathBuf::from(VAULT_LOCK_PATH),
        legacy_backup_vault: PathBuf::from(LEGACY_BACKUP_VAULT),
        legacy_etc: PathBuf::from("/etc/flit"),
        upgrade_lock: PathBuf::from(UPGRADE_LOCK_PATH),
    };
    let extras = detect_legacy_extras();
    let _ = migrate_legacy::run_if_needed(
        &mig_paths,
        root_key.as_bytes(),
        &machine_id,
        &extras,
        validate_staged_migration,
    )?;

    let vault = Vault::open_at(
        Path::new(VAULT_PATH),
        Path::new(VAULT_LOCK_PATH),
        root_key.as_bytes(),
    )?;

    // MUST run single-threaded before constructing the Tokio runtime.
    let runtime_dir = Path::new(RUNTIME_DIR);
    mountns::enter_private_tmpfs(runtime_dir, TMPFS_SIZE_MB)?;

    let payload = match vault.read_with_machine_id(&machine_id) {
        Ok(p) => p,
        Err(_) => vault
            .restore_last_good(&machine_id)
            .context("vault unreadable and last_good unavailable")?,
    };
    materialize_vault_files(runtime_dir, &payload.files)?;
    ensure_boot_extras_defaults(runtime_dir)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(supervise_main(runtime_dir.to_path_buf()))
}

fn cleanup_sync() {
    control::topology::cleanup_table_main_return_routes_sync();
    let _ = Command::new(CORE_BIN)
        .arg("cleanup-gateway-route")
        .status();
    for table in ["flit_packets", "flit_quic", "flit_nat"] {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", table])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn ensure_boot_extras_defaults(runtime_dir: &Path) -> Result<()> {
    let path = runtime_dir.join("extras.json");
    let raw_opt = match fs::read_to_string(&path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let mut extras = match raw_opt {
        Some(ref s) => match serde_json::from_str::<serde_json::Value>(s) {
            Ok(v) if v.is_object() => v,
            Ok(_) => serde_json::json!({}),
            Err(_) => return Ok(()),
        },
        None => serde_json::json!({}),
    };
    let before = extras.clone();
    control::apply_default_extras(&mut extras);
    if raw_opt.is_none() || extras != before {
        let bytes = serde_json::to_vec_pretty(&extras)?;
        let tmp = tempfile::NamedTempFile::new_in(runtime_dir)?;
        fs::write(tmp.path(), &bytes)?;
        tmp.persist(&path).map_err(|e| e.error)?;
    }
    Ok(())
}

#[derive(Clone, Default)]
struct HealthzSupervisor {
    active: Arc<Mutex<Option<(std::net::SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>)>>>,
}

impl HealthzSupervisor {
    async fn reconcile(&self, topo: &control::TopologyConfig, state: Arc<control::HealthzState>) {
        let desired = if topo.mode == control::TopologyMode::TransitPbr
            && control::validate_topology(topo).is_ok()
        {
            topo.effective_probe_bind()
                .and_then(|raw| raw.parse::<std::net::SocketAddr>().ok())
        } else {
            None
        };

        let old = {
            let mut guard = self.active.lock().expect("healthz supervisor mutex poisoned");
            if guard.as_ref().map(|(addr, _, _)| *addr) == desired {
                return;
            }
            guard.take()
        };
        if let Some((_, tx, handle)) = old {
            let _ = tx.send(true);
            handle.abort();
            let _ = handle.await;
        }
        if let Some(addr) = desired {
            let (tx, rx) = watch::channel(false);
            let handle = tokio::spawn(async move {
                if let Err(err) = control::serve_healthz(addr, state, rx).await {
                    eprintln!("flitd: /healthz probe on {addr} exited: {err:#}");
                }
            });
            *self.active.lock().expect("healthz supervisor mutex poisoned") =
                Some((addr, tx, handle));
        }
    }

    async fn stop(&self) {
        let old = self
            .active
            .lock()
            .expect("healthz supervisor mutex poisoned")
            .take();
        if let Some((_, tx, handle)) = old {
            let _ = tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

fn core_binding_changed(a: &control::TopologyConfig, b: &control::TopologyConfig) -> bool {
    a.mode != b.mode
        || a.ingress_if != b.ingress_if
        || a.ingress_ip != b.ingress_ip
        || a.egress_if != b.egress_if
        || a.egress_ip != b.egress_ip
        || a.icmp_gate_on_unhealthy != b.icmp_gate_on_unhealthy
}

async fn apply_topology_networking_checked(
    runtime_dir: &Path,
    topo: &control::TopologyConfig,
) -> Result<()> {
    if topo.mode == control::TopologyMode::TransitPbr {
        control::validate_topology(topo)?;
        let _ = nft::delete_table(nft::NftTable::Nat).await;
        control::topology::apply_return_routes(topo).await?;
        if let Some(rules) = nft::render_transit_nat_ruleset(topo)? {
            nft::apply_stdin(nft::NftTable::Nat, &rules).await?;
        }
        return Ok(());
    }

    let extras: serde_json::Value = fs::read_to_string(runtime_dir.join("extras.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    if extras["single_arm_nat"] != false {
        let custom_nat = fs::read_to_string(runtime_dir.join("single-arm-nat.nft")).ok();
        if let Some(rules) = custom_nat {
            nft::apply_stdin(nft::NftTable::Nat, &rules).await?;
        } else {
            let env_raw = fs::read_to_string(runtime_dir.join("gateway.env")).unwrap_or_default();
            let (lan_if, gw_ip) = parse_gateway_env(&env_raw);
            let subnet_cidr = fs::read_to_string(runtime_dir.join("single-arm-nat.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v["subnet_cidr"].as_str().map(str::to_owned))
                .or_else(|| {
                    let ip: std::net::Ipv4Addr = gw_ip.parse().ok()?;
                    let [a, b, c, _] = ip.octets();
                    Some(format!("{a}.{b}.{c}.0/24"))
                });
            if let Some(cidr) = subnet_cidr {
                let rules = nft::render_ruleset(
                    nft::NftTable::Nat,
                    &[],
                    Some(&cidr),
                    Some(&lan_if),
                    Some(&gw_ip),
                )?;
                nft::apply_stdin(nft::NftTable::Nat, &rules).await?;
            }
        }
    } else {
        let _ = nft::delete_table(nft::NftTable::Nat).await;
    }
    Ok(())
}

async fn apply_qdisc_for_topology(
    runtime_dir: &Path,
    topo: &control::TopologyConfig,
    qdisc: &control::QdiscController<control::LiveQdiscBackend>,
) {
    let extras: serde_json::Value = fs::read_to_string(runtime_dir.join("extras.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    if extras["cake"] != true {
        return;
    }
    let Ok(qos_yaml) = fs::read_to_string(runtime_dir.join("qos.yaml")) else {
        return;
    };
    match crate::qos::parse_yaml_str(&qos_yaml) {
        Ok(cfg) => {
            let mode = if extras["qdisc_mode"].as_str() == Some("core7_qdisc") {
                control::QdiscMode::Core7Qdisc
            } else {
                control::QdiscMode::Cake
            };
            let shape_iface = if topo.mode == control::TopologyMode::TransitPbr
                && control::validate_topology(topo).is_ok()
            {
                topo.egress_if.as_str()
            } else {
                cfg.interface.as_str()
            };
            if mode == control::QdiscMode::Cake
                && (cfg.upload_kbit == 0 || cfg.download_kbit == 0)
            {
                eprintln!("flitd: ignoring qos.yaml with non-positive CAKE rates");
            } else {
                match qdisc
                    .apply(mode, shape_iface, cfg.upload_kbit, cfg.download_kbit)
                    .await
                {
                    Ok(status) => {
                        if let Some(err) = status.fallback_error {
                            eprintln!("flitd: qdisc fell back to cake: {err}");
                        }
                    }
                    Err(err) => eprintln!("flitd: failed to apply qdisc at startup: {err:#}"),
                }
            }
        }
        Err(err) => eprintln!("flitd: invalid qos.yaml: {err:#}"),
    }
}

async fn apply_extras_startup(
    runtime_dir: &Path,
    topo: &control::TopologyConfig,
    qdisc: &control::QdiscController<control::LiveQdiscBackend>,
) -> route_tune::RouteTuneState {
    let mut rt_state = route_tune::RouteTuneState::default();
    let extras: serde_json::Value = fs::read_to_string(runtime_dir.join("extras.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    // QUIC reject and egress packet QoS are enforced natively in flit-core eBPF
    // (TCX ingress/egress + SEC("netfilter")). Explicitly remove legacy nft tables.
    for table in ["flit_packets", "flit_quic"] {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", table])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    if let Err(err) = apply_topology_networking_checked(runtime_dir, topo).await {
        eprintln!("flitd: failed to apply topology networking at startup: {err:#}");
    }
    if extras["route_tune"] == true {
        let _ = route_tune::apply(&mut rt_state).await;
    }
    apply_qdisc_for_topology(runtime_dir, topo, qdisc).await;
    rt_state
}

async fn supervise_main(runtime_dir: PathBuf) -> Result<()> {
    let control_store = Arc::new(control::ControlStore::open(Path::new(CONTROL_DB_PATH))?);
    let qdisc = Arc::new(
        control::QdiscController::new(
            control::LiveQdiscBackend::new(),
            PathBuf::from(control::DEFAULT_QDISC_PIN_DIR),
        )
        .with_store(Arc::clone(&control_store)),
    );
    let healthz_state = Arc::new(control::HealthzState::default());
    let healthz_sup = HealthzSupervisor::default();

    let children: ChildMap = Arc::new(Mutex::new(BTreeMap::new()));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (seal_tx, mut seal_rx) = mpsc::channel::<()>(16);
    let (restart_tx, mut restart_rx) = mpsc::channel::<Component>(16);

    let apply_runtime = runtime_dir.clone();
    let apply_qdisc = Arc::clone(&qdisc);
    let apply_hz_sup = healthz_sup.clone();
    let apply_hz_state = Arc::clone(&healthz_state);
    let apply_children = Arc::clone(&children);
    let apply_restart_tx = restart_tx.clone();
    let revert_runtime = runtime_dir.clone();
    let revert_qdisc = Arc::clone(&qdisc);
    let revert_hz_sup = healthz_sup.clone();
    let revert_hz_state = Arc::clone(&healthz_state);
    let revert_children = Arc::clone(&children);
    let revert_restart_tx = restart_tx.clone();
    let revert_seal_tx = seal_tx.clone();

    let topology = Arc::new(control::TopologyManager::new(
        Arc::clone(&control_store),
        runtime_dir.clone(),
        control::DEFAULT_TOPOLOGY_CONFIRM_TIMEOUT,
        Arc::new(move |prev, target| {
            let runtime = apply_runtime.clone();
            let qdisc = Arc::clone(&apply_qdisc);
            let hz_sup = apply_hz_sup.clone();
            let hz_state = Arc::clone(&apply_hz_state);
            let children = Arc::clone(&apply_children);
            let restart_tx = apply_restart_tx.clone();
            Box::pin(async move {
                apply_topology_networking_checked(&runtime, &target).await?;
                if prev.mode == control::TopologyMode::TransitPbr {
                    let stale = control::TopologyConfig {
                        lan_subnets: prev
                            .lan_subnets
                            .iter()
                            .filter(|c| {
                                target.mode != control::TopologyMode::TransitPbr
                                    || !target.lan_subnets.contains(*c)
                            })
                            .cloned()
                            .collect(),
                        ..prev.clone()
                    };
                    if !stale.lan_subnets.is_empty() {
                        control::topology::delete_return_routes(&stale).await;
                    }
                }
                apply_qdisc_for_topology(&runtime, &target, &qdisc).await;
                hz_sup.reconcile(&target, hz_state).await;
                if core_binding_changed(&prev, &target)
                    && children.lock().unwrap().contains_key(&Component::Core)
                {
                    let _ = restart_tx.try_send(Component::Core);
                }
                Ok(())
            })
        }),
        Arc::new(move |failed, prev| {
            let runtime = revert_runtime.clone();
            let qdisc = Arc::clone(&revert_qdisc);
            let hz_sup = revert_hz_sup.clone();
            let hz_state = Arc::clone(&revert_hz_state);
            let children = Arc::clone(&revert_children);
            let restart_tx = revert_restart_tx.clone();
            let seal_tx = revert_seal_tx.clone();
            Box::pin(async move {
                control::topology::delete_return_routes(&failed).await;
                if let Err(err) = apply_topology_networking_checked(&runtime, &prev).await {
                    eprintln!("flitd: failed to restore topology networking: {err:#}");
                }
                apply_qdisc_for_topology(&runtime, &prev, &qdisc).await;
                hz_sup.reconcile(&prev, hz_state).await;
                if core_binding_changed(&failed, &prev)
                    && children.lock().unwrap().contains_key(&Component::Core)
                {
                    let _ = restart_tx.try_send(Component::Core);
                }
                let _ = seal_tx.try_send(());
                Ok(())
            })
        }),
    ));
    if let Err(err) = topology.recover_on_boot().await {
        eprintln!("flitd: failed to recover pending topology switch on boot: {err:#}");
    }
    let active_topo = control::topology::load_topology(&runtime_dir);
    let rt_state = apply_extras_startup(&runtime_dir, &active_topo, &qdisc).await;
    healthz_sup
        .reconcile(&active_topo, Arc::clone(&healthz_state))
        .await;

    let sock_path = PathBuf::from(flit_config::supervisor::SUPERVISOR_SOCK_PATH);
    let jobs = Arc::new(control::JobManager::new(
        Arc::clone(&control_store),
        runtime_dir.clone(),
    ));
    match jobs.reconcile_interrupted_on_boot(
        control::jobs::probe_installed_firmware_version,
        control::jobs::probe_running_kernel_release,
    ) {
        Ok(0) => {}
        Ok(n) => eprintln!("flitd: reconciled {n} interrupted job(s) on boot"),
        Err(err) => eprintln!("flitd: failed to reconcile interrupted jobs: {err:#}"),
    }
    let extras_lock = Arc::new(Mutex::new(()));
    let reconciler = Arc::new(
        control::Reconciler::new(
            Arc::clone(&control_store),
            runtime_dir.clone(),
            control::LiveReconcileBackend,
        )
        .with_extras_lock(Arc::clone(&extras_lock)),
    );
    let rpc_listener = rpc::bind_socket(&sock_path)?;
    let reconciler_seal = Arc::clone(&reconciler);
    let rpc_ctx = rpc::RpcContext {
        runtime_dir: runtime_dir.clone(),
        children: Arc::clone(&children),
        seal_tx: seal_tx.clone(),
        restart_tx,
        extras_lock,
        control_store,
        jobs,
        reconciler,
        qdisc: Arc::clone(&qdisc),
        topology: Arc::clone(&topology),
    };
    tokio::spawn(rpc::serve(rpc_listener, rpc_ctx, shutdown_rx.clone()));

    for comp in [Component::Core, Component::Oxidns, Component::Panel] {
        match spawn_component(comp, &runtime_dir) {
            Ok(mc) => {
                children.lock().unwrap().insert(comp, mc);
            }
            Err(err) => eprintln!("flitd: failed to spawn {}: {err:#}", comp.as_str()),
        }
    }

    tokio::spawn(sync_watch::run_watch_loop(
        runtime_dir.clone(),
        vec![
            "oxidns.yaml".to_owned(),
            "oxidns/learned_cn.txt".to_owned(),
            "oxidns/cn_ip.txt".to_owned(),
        ],
        Duration::from_millis(500),
        seal_tx,
        shutdown_rx.clone(),
    ));

    let children_nw = Arc::clone(&children);
    let children_ok: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
        let mut guard = children_nw.lock().unwrap();
        [Component::Core, Component::Oxidns, Component::Panel]
            .iter()
            .all(|c| {
                guard
                    .get_mut(c)
                    .is_some_and(|mc| mc.child.try_wait().ok().flatten().is_none())
            })
    });
    tokio::spawn(netwatch::run_loop(
        "http://127.0.0.1:19529/stats".to_owned(),
        PathBuf::from("/var/log/flit-netwatch"),
        children_ok,
        Arc::clone(&healthz_state),
        shutdown_rx.clone(),
    ));
    tokio::spawn(scheduler::run_adblock_loop(shutdown_rx.clone()));

    sd_notify("READY=1");

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut watchdog = tokio::time::interval(Duration::from_secs(10));

    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = shutdown_rx.changed() => if *shutdown_rx.borrow() { break; },
            Some(()) = seal_rx.recv() => {
                let _write_guard = reconciler_seal.lock_write().await;
                let seal_dir = runtime_dir.clone();
                match tokio::task::spawn_blocking(move || rpc::seal_runtime_to_vault(&seal_dir)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => eprintln!("flitd: vault seal failed: {err:#}"),
                    Err(err) => eprintln!("flitd: vault seal task failed: {err:#}"),
                }
            }
            Some(comp) = restart_rx.recv() => {
                let old = children.lock().unwrap().remove(&comp);
                if let Some(mc) = old {
                    let _ = proc_guard::safe_terminate(&mc.identity, Path::new("/proc"), Duration::from_secs(5));
                }
                if let Ok(mc) = spawn_component(comp, &runtime_dir) {
                    children.lock().unwrap().insert(comp, mc);
                }
            }
            _ = watchdog.tick() => {
                sd_notify("WATCHDOG=1");
                let mut dead = Vec::new();
                {
                    let mut guard = children.lock().unwrap();
                    for (&comp, mc) in guard.iter_mut() {
                        if let Ok(Some(status)) = mc.child.try_wait() {
                            eprintln!("flitd: {} exited ({status}), restarting", comp.as_str());
                            dead.push(comp);
                        }
                    }
                    for comp in &dead {
                        guard.remove(comp);
                    }
                }
                for comp in dead {
                    if let Ok(mc) = spawn_component(comp, &runtime_dir) {
                        children.lock().unwrap().insert(comp, mc);
                    }
                }
            }
        }
    }

    let _ = shutdown_tx.send(true);
    sd_notify("STOPPING=1");
    topology.cancel_timer();
    healthz_sup.stop().await;
    let to_stop: Vec<_> = {
        let mut guard = children.lock().unwrap();
        std::mem::take(&mut *guard).into_values().collect()
    };
    for mc in to_stop {
        let _ = proc_guard::safe_terminate(&mc.identity, Path::new("/proc"), Duration::from_secs(5));
    }
    let active_topo = control::topology::load_topology(&runtime_dir);
    control::topology::delete_return_routes(&active_topo).await;
    qdisc.shutdown().await;
    let _ = route_tune::restore(&rt_state).await;
    let _ = nft::delete_flit_tables().await;
    let _ = fs::remove_file(&sock_path);
    cleanup_sync();
    Ok(())
}
