use std::fs;
use std::future::Future;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::network::{ct_eq, now_epoch};
use super::store::ControlStore;
pub use crate::daemon::nft::render_transit_nat_ruleset;
use crate::daemon::rpc;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type TopologyHook =
    Arc<dyn Fn(TopologyConfig, TopologyConfig) -> BoxFuture<'static, Result<()>> + Send + Sync>;

pub const TOPOLOGY_FILE: &str = "topology.json";
pub const DEFAULT_TOPOLOGY_CONFIRM_TIMEOUT: Duration = Duration::from_secs(120);
pub const RETURN_ROUTE_PROTO: &str = "242";
pub const PENDING_TOPOLOGY_KIND: &str = "topology_switch";

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyMode {
    #[default]
    SingleArm,
    TransitPbr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyConfig {
    #[serde(default)]
    pub mode: TopologyMode,
    #[serde(default)]
    pub ingress_if: String,
    #[serde(default)]
    pub ingress_ip: String,
    #[serde(default)]
    pub egress_if: String,
    #[serde(default)]
    pub egress_ip: String,
    #[serde(default)]
    pub upstream_router_ip: String,
    #[serde(default)]
    pub lan_subnets: Vec<String>,
    #[serde(default = "default_true")]
    pub egress_snat_direct: bool,
    #[serde(default)]
    pub probe_bind: Option<String>,
    #[serde(default)]
    pub icmp_gate_on_unhealthy: bool,
}

impl Default for TopologyConfig {
    fn default() -> Self {
        Self {
            mode: TopologyMode::SingleArm,
            ingress_if: String::new(),
            ingress_ip: String::new(),
            egress_if: String::new(),
            egress_ip: String::new(),
            upstream_router_ip: String::new(),
            lan_subnets: Vec::new(),
            egress_snat_direct: true,
            probe_bind: None,
            icmp_gate_on_unhealthy: false,
        }
    }
}

impl TopologyConfig {
    pub fn effective_probe_bind(&self) -> Option<String> {
        if let Some(bind) = self
            .probe_bind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(bind.to_owned());
        }
        if self.mode == TopologyMode::TransitPbr && !self.ingress_ip.trim().is_empty() {
            return Some(format!("{}:9529", self.ingress_ip.trim()));
        }
        None
    }
}

#[derive(Debug, Default)]
pub struct HealthzState {
    pub datapath_ready: AtomicBool,
    pub active_node_l7_healthy: AtomicBool,
    pub dns_ok: AtomicBool,
}

impl HealthzState {
    #[allow(dead_code)]
    pub fn new(datapath_ready: bool, active_node_l7_healthy: bool, dns_ok: bool) -> Self {
        Self {
            datapath_ready: AtomicBool::new(datapath_ready),
            active_node_l7_healthy: AtomicBool::new(active_node_l7_healthy),
            dns_ok: AtomicBool::new(dns_ok),
        }
    }

    pub fn snapshot(&self) -> (bool, bool, bool) {
        (
            self.datapath_ready.load(Ordering::Acquire),
            self.active_node_l7_healthy.load(Ordering::Acquire),
            self.dns_ok.load(Ordering::Acquire),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTopologySwitch {
    pub kind: String,
    pub id: String,
    pub nonce: String,
    pub token: String,
    pub deadline_epoch: u64,
    pub previous_raw: Option<String>,
    pub previous: TopologyConfig,
    pub target: TopologyConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyApplyOutcome {
    pub pending: bool,
    pub id: String,
    pub nonce: String,
    pub token: String,
    pub deadline_epoch: u64,
    pub topology: TopologyConfig,
}

fn validate_iface(iface: &str, field: &str) -> Result<()> {
    ensure!(
        !iface.is_empty() && iface.len() <= 15,
        "invalid {field} length: {iface}"
    );
    ensure!(iface != "lo", "{field} cannot be loopback interface 'lo'");
    ensure!(
        iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
        "invalid {field} characters: {iface}"
    );
    Ok(())
}

fn validate_ipv4(raw: &str, field: &str) -> Result<Ipv4Addr> {
    let ip: Ipv4Addr = raw
        .parse()
        .with_context(|| format!("invalid {field} IPv4 address: {raw}"))?;
    ensure!(!ip.is_unspecified(), "{field} must not be unspecified: {raw}");
    ensure!(!ip.is_loopback(), "{field} must not be loopback: {raw}");
    Ok(ip)
}

fn validate_ipv4_cidr(cidr: &str, field: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .with_context(|| format!("invalid {field} CIDR (missing '/'): {cidr}"))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .with_context(|| format!("invalid {field} CIDR IP: {cidr}"))?;
    ensure!(
        !prefix_str.is_empty() && prefix_str.bytes().all(|b| b.is_ascii_digit()),
        "invalid {field} CIDR prefix: {cidr}"
    );
    let prefix: u8 = prefix_str
        .parse()
        .with_context(|| format!("invalid {field} CIDR prefix: {cidr}"))?;
    ensure!(
        (1..=32).contains(&prefix),
        "{field} CIDR prefix must be in 1..=32: {cidr}"
    );
    ensure!(!ip.is_unspecified(), "{field} must not be unspecified: {cidr}");
    ensure!(!ip.is_loopback(), "{field} must not be loopback: {cidr}");
    let ip_u32 = u32::from(ip);
    let mask = u32::MAX << (32 - prefix);
    let start = ip_u32 & mask;
    let end = start | !mask;
    ensure!(
        !(start <= 0x7fff_ffff && end >= 0x7f00_0000),
        "{field} must not overlap loopback 127.0.0.0/8: {cidr}"
    );
    Ok((ip, prefix))
}

pub fn validate_topology(cfg: &TopologyConfig) -> Result<()> {
    if let Some(bind) = cfg
        .probe_bind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        bind.parse::<SocketAddr>()
            .with_context(|| format!("invalid probe_bind socket address: {bind}"))?;
    }

    match cfg.mode {
        TopologyMode::SingleArm => {
            if !cfg.ingress_if.is_empty() {
                validate_iface(&cfg.ingress_if, "ingress_if")?;
            }
            if !cfg.egress_if.is_empty() {
                validate_iface(&cfg.egress_if, "egress_if")?;
            }
            if !cfg.ingress_ip.is_empty() {
                validate_ipv4(&cfg.ingress_ip, "ingress_ip")?;
            }
            if !cfg.egress_ip.is_empty() {
                validate_ipv4(&cfg.egress_ip, "egress_ip")?;
            }
            if !cfg.upstream_router_ip.is_empty() {
                validate_ipv4(&cfg.upstream_router_ip, "upstream_router_ip")?;
            }
            for cidr in &cfg.lan_subnets {
                validate_ipv4_cidr(cidr, "lan_subnets")?;
            }
            Ok(())
        }
        TopologyMode::TransitPbr => {
            validate_iface(&cfg.ingress_if, "ingress_if")?;
            let ingress_ip = validate_ipv4(&cfg.ingress_ip, "ingress_ip")?;
            validate_iface(&cfg.egress_if, "egress_if")?;
            ensure!(
                cfg.egress_if != cfg.ingress_if,
                "transit_pbr requires distinct ingress_if and egress_if"
            );
            if !cfg.egress_ip.is_empty() {
                let egress_ip = validate_ipv4(&cfg.egress_ip, "egress_ip")?;
                ensure!(
                    egress_ip != ingress_ip,
                    "egress_ip must differ from ingress_ip"
                );
            }
            let upstream_ip = validate_ipv4(&cfg.upstream_router_ip, "upstream_router_ip")?;
            ensure!(
                upstream_ip != ingress_ip,
                "upstream_router_ip must differ from ingress_ip"
            );
            ensure!(
                !cfg.lan_subnets.is_empty(),
                "transit_pbr requires at least one lan_subnets entry"
            );
            for cidr in &cfg.lan_subnets {
                validate_ipv4_cidr(cidr, "lan_subnets")?;
            }
            Ok(())
        }
    }
}

pub fn render_return_route_commands(cfg: &TopologyConfig) -> Vec<Vec<String>> {
    if cfg.mode != TopologyMode::TransitPbr || validate_topology(cfg).is_err() {
        return Vec::new();
    }
    cfg.lan_subnets
        .iter()
        .map(|cidr| {
            vec![
                "route".to_owned(),
                "replace".to_owned(),
                cidr.clone(),
                "via".to_owned(),
                cfg.upstream_router_ip.clone(),
                "dev".to_owned(),
                cfg.ingress_if.clone(),
                "table".to_owned(),
                "main".to_owned(),
                "proto".to_owned(),
                RETURN_ROUTE_PROTO.to_owned(),
            ]
        })
        .collect()
}

pub fn render_delete_return_route_commands(cfg: &TopologyConfig) -> Vec<Vec<String>> {
    if cfg.mode != TopologyMode::TransitPbr || validate_topology(cfg).is_err() {
        return Vec::new();
    }
    cfg.lan_subnets
        .iter()
        .map(|cidr| {
            vec![
                "route".to_owned(),
                "del".to_owned(),
                cidr.clone(),
                "table".to_owned(),
                "main".to_owned(),
                "proto".to_owned(),
                RETURN_ROUTE_PROTO.to_owned(),
            ]
        })
        .collect()
}

pub fn core_gateway_args(
    cfg: &TopologyConfig,
    env_iface: &str,
    env_gw_ip: &str,
) -> (String, String, Vec<String>) {
    if cfg.mode == TopologyMode::TransitPbr && validate_topology(cfg).is_ok() {
        let mut extra = vec!["--egress-if".to_owned(), cfg.egress_if.clone()];
        if !cfg.egress_ip.is_empty() {
            extra.push("--egress-ip".to_owned());
            extra.push(cfg.egress_ip.clone());
        }
        return (cfg.ingress_if.clone(), cfg.ingress_ip.clone(), extra);
    }
    (env_iface.to_owned(), env_gw_ip.to_owned(), Vec::new())
}

pub fn parse_table_main_proto_242_prefixes(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let Some(first) = line.split_whitespace().next() else {
            continue;
        };
        if first == "default" {
            continue;
        }
        if validate_ipv4_cidr(first, "route").is_ok() {
            out.push(first.to_owned());
        } else if validate_ipv4(first, "route").is_ok() {
            out.push(format!("{first}/32"));
        }
    }
    out
}

pub async fn apply_return_routes(cfg: &TopologyConfig) -> Result<()> {
    for args in render_return_route_commands(cfg) {
        let out = tokio::process::Command::new("ip")
            .args(&args)
            .output()
            .await
            .with_context(|| format!("run ip {}", args.join(" ")))?;
        ensure!(
            out.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub async fn delete_return_routes(cfg: &TopologyConfig) {
    for args in render_delete_return_route_commands(cfg) {
        let _ = tokio::process::Command::new("ip")
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
}

pub fn cleanup_table_main_return_routes_sync() {
    let Ok(out) = std::process::Command::new("ip")
        .args([
            "-4",
            "route",
            "show",
            "table",
            "main",
            "proto",
            RETURN_ROUTE_PROTO,
        ])
        .output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for cidr in parse_table_main_proto_242_prefixes(&stdout) {
        let _ = std::process::Command::new("ip")
            .args([
                "route",
                "del",
                &cidr,
                "table",
                "main",
                "proto",
                RETURN_ROUTE_PROTO,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn load_topology_raw(runtime_dir: &Path) -> (Option<String>, TopologyConfig) {
    let path = runtime_dir.join(TOPOLOGY_FILE);
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(_) => return (None, TopologyConfig::default()),
    };
    let cfg = serde_json::from_str::<TopologyConfig>(&raw).unwrap_or_default();
    (Some(raw), cfg)
}

pub fn load_topology(runtime_dir: &Path) -> TopologyConfig {
    load_topology_raw(runtime_dir).1
}

fn write_topology_atomic(runtime_dir: &Path, raw: Option<&str>) -> Result<()> {
    let target = rpc::ensure_no_symlink_under(runtime_dir, TOPOLOGY_FILE)?;
    match raw {
        Some(content) => {
            if let Ok(meta) = fs::symlink_metadata(&target) {
                ensure!(
                    meta.is_file() && !meta.file_type().is_symlink(),
                    "topology.json must be a regular non-symlink file"
                );
            }
            let mut tmp = tempfile::NamedTempFile::new_in(runtime_dir)?;
            tmp.write_all(content.as_bytes())?;
            tmp.as_file().sync_all()?;
            tmp.persist(&target).map_err(|e| e.error)?;
            Ok(())
        }
        None => match fs::remove_file(&target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).context("remove topology.json"),
        },
    }
}

pub async fn serve_healthz(
    bind: SocketAddr,
    state: Arc<HealthzState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind healthz probe on {bind}"))?;
    let app = axum::Router::new().route(
        "/healthz",
        axum::routing::get({
            let state = Arc::clone(&state);
            move || {
                let state = Arc::clone(&state);
                async move {
                    let (datapath_ready, active_node_l7_healthy, dns_ok) = state.snapshot();
                    let ok = datapath_ready && active_node_l7_healthy && dns_ok;
                    let code = if ok {
                        axum::http::StatusCode::OK
                    } else {
                        axum::http::StatusCode::SERVICE_UNAVAILABLE
                    };
                    (
                        code,
                        axum::Json(serde_json::json!({
                            "ok": ok,
                            "datapath_ready": datapath_ready,
                            "active_node_l7_healthy": active_node_l7_healthy,
                            "dns_ok": dns_ok,
                        })),
                    )
                }
            }
        }),
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            if *shutdown.borrow() {
                return;
            }
            while shutdown.changed().await.is_ok() {
                if *shutdown.borrow() {
                    break;
                }
            }
        })
        .await
        .context("serve healthz")?;
    Ok(())
}

#[derive(Clone)]
struct TopologyInner {
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    confirm_timeout: Duration,
    apply_cb: TopologyHook,
    revert_cb: TopologyHook,
    op_lock: Arc<tokio::sync::Mutex<()>>,
    timer_task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl TopologyInner {
    fn clear_pending_if_id(&self, id: &str) {
        let id = id.to_owned();
        let _ = self.store.update_pending_topology_atomic(|cur| {
            let Some(val) = cur else {
                return Ok((None, ()));
            };
            let is_match = val
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|stored| ct_eq(stored, &id));
            if is_match {
                Ok((Some(None), ()))
            } else {
                Ok((None, ()))
            }
        });
    }

    async fn revert_if_still_pending(&self, id: &str) {
        let _guard = self.op_lock.lock().await;
        let rec_opt = self
            .store
            .update_pending_topology_atomic(|cur| {
                let Some(val) = cur else {
                    return Ok((None, None));
                };
                let Ok(rec) = serde_json::from_value::<PendingTopologySwitch>(val) else {
                    return Ok((Some(None), None));
                };
                if ct_eq(&rec.id, id) {
                    Ok((None, Some(rec)))
                } else {
                    Ok((None, None))
                }
            })
            .ok()
            .flatten();

        let Some(rec) = rec_opt else {
            return;
        };

        let _ = write_topology_atomic(&self.runtime_dir, rec.previous_raw.as_deref());
        let _ = (self.revert_cb)(rec.target, rec.previous).await;
        self.clear_pending_if_id(&rec.id);
    }

    fn arm_timer(&self, id: String, delay: Duration) {
        let inner = self.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            inner.revert_if_still_pending(&id).await;
        });
        let mut slot = self.timer_task.lock().expect("topology timer mutex poisoned");
        if let Some(prev) = slot.replace(handle) {
            prev.abort();
        }
    }
}

pub struct TopologyManager {
    inner: TopologyInner,
}

impl TopologyManager {
    pub fn new(
        store: Arc<ControlStore>,
        runtime_dir: PathBuf,
        confirm_timeout: Duration,
        apply_cb: TopologyHook,
        revert_cb: TopologyHook,
    ) -> Self {
        Self {
            inner: TopologyInner {
                store,
                runtime_dir,
                confirm_timeout,
                apply_cb,
                revert_cb,
                op_lock: Arc::new(tokio::sync::Mutex::new(())),
                timer_task: Arc::new(Mutex::new(None)),
            },
        }
    }

    pub fn current(&self) -> TopologyConfig {
        load_topology(&self.inner.runtime_dir)
    }

    pub fn pending(&self) -> Result<Option<PendingTopologySwitch>> {
        let Some(val) = self.inner.store.get_pending_topology()? else {
            return Ok(None);
        };
        Ok(serde_json::from_value::<PendingTopologySwitch>(val).ok())
    }

    pub async fn recover_on_boot(&self) -> Result<()> {
        let Some(rec) = self.pending()? else {
            return Ok(());
        };
        let now = now_epoch();
        if now >= rec.deadline_epoch {
            self.inner.revert_if_still_pending(&rec.id).await;
        } else {
            self.inner
                .arm_timer(rec.id, Duration::from_secs(rec.deadline_epoch - now));
        }
        Ok(())
    }

    pub async fn begin_apply(&self, target: TopologyConfig) -> Result<TopologyApplyOutcome> {
        validate_topology(&target)?;
        let _guard = self.inner.op_lock.lock().await;

        let (previous_raw, previous) = load_topology_raw(&self.inner.runtime_dir);
        let now = now_epoch();
        let timeout_secs = self.inner.confirm_timeout.as_secs().max(1);
        let deadline_epoch = now.saturating_add(timeout_secs);
        let id = format!("topo-{}", uuid::Uuid::new_v4());
        let nonce = uuid::Uuid::new_v4().to_string();
        let token = uuid::Uuid::new_v4().to_string();

        let rec = PendingTopologySwitch {
            kind: PENDING_TOPOLOGY_KIND.to_owned(),
            id: id.clone(),
            nonce: nonce.clone(),
            token: token.clone(),
            deadline_epoch,
            previous_raw: previous_raw.clone(),
            previous: previous.clone(),
            target: target.clone(),
        };
        let rec_val = serde_json::to_value(&rec).context("serialize pending topology switch")?;

        if let Some(existing_net) = self.inner.store.load_pending_network()? {
            let existing_deadline = existing_net
                .get("deadline_epoch")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if existing_deadline >= now {
                bail!("another network change is awaiting confirmation");
            }
        }

        self.inner.store.update_pending_topology_atomic(|cur| {
            if cur.is_some() {
                bail!("a topology switch is already awaiting confirmation or rollback");
            }
            Ok((Some(Some(rec_val)), ()))
        })?;

        let target_raw =
            serde_json::to_string_pretty(&target).context("serialize topology.json")?;
        if let Err(err) = write_topology_atomic(&self.inner.runtime_dir, Some(&target_raw)) {
            self.inner.clear_pending_if_id(&id);
            return Err(err);
        }

        if let Err(err) = (self.inner.apply_cb)(previous.clone(), target.clone()).await {
            let _ = write_topology_atomic(&self.inner.runtime_dir, previous_raw.as_deref());
            let _ = (self.inner.revert_cb)(target, previous).await;
            self.inner.clear_pending_if_id(&id);
            return Err(err);
        }

        self.inner.arm_timer(id.clone(), self.inner.confirm_timeout);

        Ok(TopologyApplyOutcome {
            pending: true,
            id,
            nonce,
            token,
            deadline_epoch,
            topology: target,
        })
    }

    pub async fn confirm(&self, id: &str, nonce: &str, token: &str) -> Result<bool> {
        if id.trim().is_empty() || nonce.trim().is_empty() || token.trim().is_empty() {
            return Ok(false);
        }
        let _guard = self.inner.op_lock.lock().await;
        let now = now_epoch();
        let confirmed = self.inner.store.update_pending_topology_atomic(|cur| {
            let Some(val) = cur else {
                return Ok((None, false));
            };
            let Ok(rec) = serde_json::from_value::<PendingTopologySwitch>(val) else {
                return Ok((Some(None), false));
            };
            // Leave expired records intact so the dead-man timer / boot recovery can restore previous_raw.
            if now > rec.deadline_epoch {
                return Ok((None, false));
            }
            if ct_eq(&rec.id, id) && ct_eq(&rec.nonce, nonce) && ct_eq(&rec.token, token) {
                Ok((Some(None), true))
            } else {
                Ok((None, false))
            }
        })?;
        if confirmed
            && let Some(handle) = self
                .inner
                .timer_task
                .lock()
                .expect("topology timer mutex poisoned")
                .take()
        {
            handle.abort();
        }
        Ok(confirmed)
    }

    pub fn cancel_timer(&self) {
        if let Some(handle) = self
            .inner
            .timer_task
            .lock()
            .expect("topology timer mutex poisoned")
            .take()
        {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;

    use tempfile::tempdir;

    use super::*;

    fn sample_transit() -> TopologyConfig {
        TopologyConfig {
            mode: TopologyMode::TransitPbr,
            ingress_if: "eth0".to_owned(),
            ingress_ip: "10.254.0.2".to_owned(),
            egress_if: "eth1".to_owned(),
            egress_ip: "192.168.100.2".to_owned(),
            upstream_router_ip: "10.254.0.1".to_owned(),
            lan_subnets: vec!["192.168.0.0/24".to_owned(), "10.20.0.0/16".to_owned()],
            egress_snat_direct: true,
            probe_bind: None,
            icmp_gate_on_unhealthy: false,
        }
    }

    #[test]
    fn transit_pbr_return_routes_scoped_strictly_to_table_main() {
        let cfg = sample_transit();
        validate_topology(&cfg).unwrap();

        let add_cmds = render_return_route_commands(&cfg);
        assert_eq!(add_cmds.len(), 2);
        assert_eq!(
            add_cmds[0],
            vec![
                "route",
                "replace",
                "192.168.0.0/24",
                "via",
                "10.254.0.1",
                "dev",
                "eth0",
                "table",
                "main",
                "proto",
                "242",
            ]
        );
        assert_eq!(
            add_cmds[1],
            vec![
                "route",
                "replace",
                "10.20.0.0/16",
                "via",
                "10.254.0.1",
                "dev",
                "eth0",
                "table",
                "main",
                "proto",
                "242",
            ]
        );

        let del_cmds = render_delete_return_route_commands(&cfg);
        assert_eq!(del_cmds.len(), 2);
        for (cmd, expected_cidr) in del_cmds.iter().zip(&cfg.lan_subnets) {
            assert_eq!(
                cmd,
                &vec![
                    "route",
                    "del",
                    expected_cidr.as_str(),
                    "table",
                    "main",
                    "proto",
                    "242",
                ]
            );
        }

        for cmd in add_cmds.iter().chain(del_cmds.iter()) {
            assert!(cmd.windows(2).any(|w| w == ["table", "main"]));
            assert!(cmd.windows(2).any(|w| w == ["proto", "242"]));
            assert!(
                !cmd.iter().any(|arg| arg == "177"),
                "return route command must never touch table 177: {cmd:?}"
            );
        }

        let single = TopologyConfig::default();
        assert!(single.egress_snat_direct, "Q2-A default must be true");
        assert!(render_return_route_commands(&single).is_empty());
        assert!(render_delete_return_route_commands(&single).is_empty());
    }

    #[test]
    fn validate_topology_enforces_allowlist_and_rejects_loopback_and_177() {
        let defaults: TopologyConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.mode, TopologyMode::SingleArm);
        assert!(defaults.egress_snat_direct);
        assert!(!defaults.icmp_gate_on_unhealthy);
        assert_eq!(defaults.probe_bind, None);
        validate_topology(&defaults).unwrap();

        let transit = sample_transit();
        assert_eq!(
            transit.effective_probe_bind().as_deref(),
            Some("10.254.0.2:9529")
        );

        let bad_cases = [
            TopologyConfig {
                ingress_if: "lo".to_owned(),
                ..sample_transit()
            },
            TopologyConfig {
                egress_if: "eth0".to_owned(),
                ..sample_transit()
            },
            TopologyConfig {
                egress_if: "eth1;reboot".to_owned(),
                ..sample_transit()
            },
            TopologyConfig {
                upstream_router_ip: "127.0.0.1".to_owned(),
                ..sample_transit()
            },
            TopologyConfig {
                lan_subnets: vec!["127.0.0.0/8".to_owned()],
                ..sample_transit()
            },
            TopologyConfig {
                lan_subnets: vec!["126.0.0.0/7".to_owned()],
                ..sample_transit()
            },
            TopologyConfig {
                lan_subnets: vec!["0.0.0.0/0".to_owned()],
                ..sample_transit()
            },
            TopologyConfig {
                lan_subnets: vec!["192.168.0.0/24 table 177".to_owned()],
                ..sample_transit()
            },
            TopologyConfig {
                probe_bind: Some("not-a-socket-addr".to_owned()),
                ..sample_transit()
            },
            TopologyConfig {
                lan_subnets: Vec::new(),
                ..sample_transit()
            },
        ];

        for bad in &bad_cases {
            assert!(
                validate_topology(bad).is_err(),
                "expected validation failure for {bad:?}"
            );
        }

        let parsed = parse_table_main_proto_242_prefixes(
            "default via 10.0.0.1 dev eth1 proto 242\n\
             192.168.0.0/24 via 10.254.0.1 dev eth0 proto 242\n\
             10.20.30.40 via 10.254.0.1 dev eth0 proto 242\n\
             0.0.0.0/0 via 10.254.0.1 dev eth0 proto 242\n\
             127.0.0.1/32 dev lo proto 242\n\
             invalid-line\n",
        );
        assert_eq!(parsed, vec!["192.168.0.0/24", "10.20.30.40/32"]);
    }

    #[test]
    fn core_gateway_args_passes_egress_flags_only_in_transit_pbr() {
        let single = TopologyConfig::default();
        assert_eq!(
            core_gateway_args(&single, "eth0", "192.168.0.128"),
            ("eth0".to_owned(), "192.168.0.128".to_owned(), Vec::new())
        );

        let transit = sample_transit();
        assert_eq!(
            core_gateway_args(&transit, "eth9", "192.168.9.9"),
            (
                "eth0".to_owned(),
                "10.254.0.2".to_owned(),
                vec![
                    "--egress-if".to_owned(),
                    "eth1".to_owned(),
                    "--egress-ip".to_owned(),
                    "192.168.100.2".to_owned(),
                ],
            )
        );

        let transit_no_egress_ip = TopologyConfig {
            egress_ip: String::new(),
            ..sample_transit()
        };
        assert_eq!(
            core_gateway_args(&transit_no_egress_ip, "eth9", "192.168.9.9"),
            (
                "eth0".to_owned(),
                "10.254.0.2".to_owned(),
                vec!["--egress-if".to_owned(), "eth1".to_owned()],
            )
        );
    }

    #[tokio::test]
    async fn healthz_returns_200_only_when_all_three_healthy() {
        let probe_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bind = probe_sock.local_addr().unwrap();
        drop(probe_sock);

        let state = Arc::new(HealthzState::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_healthz(bind, Arc::clone(&state), shutdown_rx));

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{bind}/healthz");

        for _ in 0..20 {
            if client.get(&url).send().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        for dp in [false, true] {
            for l7 in [false, true] {
                for dns in [false, true] {
                    state.datapath_ready.store(dp, Ordering::SeqCst);
                    state.active_node_l7_healthy.store(l7, Ordering::SeqCst);
                    state.dns_ok.store(dns, Ordering::SeqCst);
                    let resp = client.get(&url).send().await.unwrap();
                    let expected = if dp && l7 && dns { 200 } else { 503 };
                    assert_eq!(
                        resp.status().as_u16(),
                        expected,
                        "dp={dp} l7={l7} dns={dns}"
                    );
                }
            }
        }

        let _ = shutdown_tx.send(true);
        let res = tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("healthz server did not shut down in time")
            .unwrap();
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn unconfirmed_topology_switch_reverts_after_timeout() {
        let dir = tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        let topo_path = runtime.join(TOPOLOGY_FILE);

        let initial = TopologyConfig {
            mode: TopologyMode::SingleArm,
            ingress_if: "eth0".to_owned(),
            ingress_ip: "192.168.0.128".to_owned(),
            ..TopologyConfig::default()
        };
        let initial_raw = serde_json::to_string_pretty(&initial).unwrap();
        fs::write(&topo_path, &initial_raw).unwrap();

        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let apply_events = Arc::clone(&events);
        let revert_events = Arc::clone(&events);

        let mgr = TopologyManager::new(
            Arc::clone(&store),
            runtime.clone(),
            Duration::from_millis(100),
            Arc::new(move |_prev, target| {
                let events = Arc::clone(&apply_events);
                Box::pin(async move {
                    events.lock().unwrap().push(format!("apply:{:?}", target.mode));
                    Ok(())
                })
            }),
            Arc::new(move |failed, prev| {
                let events = Arc::clone(&revert_events);
                Box::pin(async move {
                    events
                        .lock()
                        .unwrap()
                        .push(format!("revert:{:?}->{:?}", failed.mode, prev.mode));
                    Ok(())
                })
            }),
        );

        let outcome = mgr.begin_apply(sample_transit()).await.unwrap();
        assert!(outcome.pending);
        assert_eq!(mgr.current().mode, TopologyMode::TransitPbr);
        assert!(mgr.pending().unwrap().is_some());

        tokio::time::sleep(Duration::from_millis(260)).await;
        assert_eq!(fs::read_to_string(&topo_path).unwrap(), initial_raw);
        assert_eq!(mgr.current().mode, TopologyMode::SingleArm);
        assert!(mgr.pending().unwrap().is_none());
        assert_eq!(
            *events.lock().unwrap(),
            vec!["apply:TransitPbr", "revert:TransitPbr->SingleArm"]
        );

        events.lock().unwrap().clear();
        let outcome2 = mgr.begin_apply(sample_transit()).await.unwrap();
        assert!(
            !mgr.confirm(&outcome2.id, "wrong-nonce", &outcome2.token)
                .await
                .unwrap()
        );
        assert!(
            mgr.confirm(&outcome2.id, &outcome2.nonce, &outcome2.token)
                .await
                .unwrap()
        );
        assert!(
            !mgr.confirm(&outcome2.id, &outcome2.nonce, &outcome2.token)
                .await
                .unwrap()
        );

        tokio::time::sleep(Duration::from_millis(260)).await;
        assert_eq!(mgr.current().mode, TopologyMode::TransitPbr);
        assert!(mgr.pending().unwrap().is_none());
        assert_eq!(*events.lock().unwrap(), vec!["apply:TransitPbr"]);

        fs::remove_file(&topo_path).unwrap();
        events.lock().unwrap().clear();
        let _outcome3 = mgr.begin_apply(sample_transit()).await.unwrap();
        assert!(topo_path.exists());
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert!(!topo_path.exists());
        assert!(mgr.pending().unwrap().is_none());
    }

    #[tokio::test]
    async fn network_confirm_store_cannot_interfere_with_pending_topology_rollback() {
        use super::super::network::{NetworkConfirmStore, PendingNetworkConfirm};

        let dir = tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        let topo_path = runtime.join(TOPOLOGY_FILE);

        let initial = TopologyConfig {
            mode: TopologyMode::SingleArm,
            ingress_if: "eth0".to_owned(),
            ingress_ip: "192.168.0.128".to_owned(),
            ..TopologyConfig::default()
        };
        let initial_raw = serde_json::to_string_pretty(&initial).unwrap();
        fs::write(&topo_path, &initial_raw).unwrap();

        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let net_store = NetworkConfirmStore::new(Arc::clone(&store));
        let revert_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let revert_count_cb = Arc::clone(&revert_count);

        let mgr = TopologyManager::new(
            Arc::clone(&store),
            runtime.clone(),
            Duration::from_millis(120),
            Arc::new(|_, _| Box::pin(async { Ok(()) })),
            Arc::new(move |_, _| {
                revert_count_cb.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }),
        );

        let outcome = mgr.begin_apply(sample_transit()).await.unwrap();
        assert!(mgr.pending().unwrap().is_some());

        // NetworkConfirmStore must not see, consume, or clear the pending topology switch.
        assert_eq!(net_store.load().unwrap(), None);
        assert!(
            !net_store.take_confirm_if_matches(&outcome.id, &outcome.nonce, &outcome.token)
        );
        assert!(
            net_store
                .take_confirm_by_nonce(&outcome.nonce, outcome.deadline_epoch)
                .unwrap()
                .is_none()
        );
        assert!(
            net_store
                .take_confirm_by_nonce(&outcome.nonce, outcome.deadline_epoch + 60)
                .unwrap()
                .is_none()
        );
        assert!(!net_store.clear_if_id(&outcome.id).unwrap());

        // Even saving, taking (expired & matching nonce), and clearing a network confirm row
        // must leave pending_topology_confirm untouched.
        let spoof = PendingNetworkConfirm {
            id: outcome.id.clone(),
            nonce: outcome.nonce.clone(),
            token: outcome.token.clone(),
            deadline_epoch: outcome.deadline_epoch,
        };
        net_store.save(&spoof).unwrap();
        assert_eq!(net_store.load().unwrap(), Some(spoof.clone()));
        assert!(
            net_store
                .take_confirm_by_nonce(&outcome.nonce, outcome.deadline_epoch + 60)
                .unwrap()
                .is_none()
        );
        net_store.save(&spoof).unwrap();
        assert!(net_store.clear_if_id(&outcome.id).unwrap());
        assert_eq!(net_store.load().unwrap(), None);

        // Topology switch is still pending and dead-man rollback fires on schedule.
        assert_eq!(
            mgr.pending().unwrap().as_ref().map(|p| p.id.as_str()),
            Some(outcome.id.as_str())
        );
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert_eq!(fs::read_to_string(&topo_path).unwrap(), initial_raw);
        assert!(mgr.pending().unwrap().is_none());
        assert_eq!(revert_count.load(Ordering::SeqCst), 1);

        // Post-expiry: expired pending_topology_confirm survives NetworkConfirmStore operations
        // and still rolls back on boot recovery.
        let expired_target = sample_transit();
        let expired_raw = serde_json::to_string_pretty(&expired_target).unwrap();
        fs::write(&topo_path, &expired_raw).unwrap();
        let expired_rec = PendingTopologySwitch {
            kind: PENDING_TOPOLOGY_KIND.to_owned(),
            id: "topo-expired".to_owned(),
            nonce: "nonce-expired".to_owned(),
            token: "token-expired".to_owned(),
            deadline_epoch: now_epoch().saturating_sub(10),
            previous_raw: Some(initial_raw.clone()),
            previous: initial,
            target: expired_target,
        };
        store
            .set_pending_topology(&serde_json::to_value(&expired_rec).unwrap())
            .unwrap();
        assert_eq!(net_store.load().unwrap(), None);
        assert!(!net_store.take_confirm_if_matches(
            &expired_rec.id,
            &expired_rec.nonce,
            &expired_rec.token
        ));
        assert!(
            net_store
                .take_confirm_by_nonce(&expired_rec.nonce, now_epoch())
                .unwrap()
                .is_none()
        );
        assert!(!net_store.clear_if_id(&expired_rec.id).unwrap());

        mgr.recover_on_boot().await.unwrap();
        assert_eq!(fs::read_to_string(&topo_path).unwrap(), initial_raw);
        assert!(mgr.pending().unwrap().is_none());
        assert_eq!(revert_count.load(Ordering::SeqCst), 2);
    }
}
