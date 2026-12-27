use std::fs;
use std::path::{Component as PathComponent, Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail, ensure};
use flit_config::supervisor::{RpcRequest, RpcResponse};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc, watch};

use super::{
    ChildMap, Component, RUNTIME_DIR, VAULT_LOCK_PATH, VAULT_PATH, collect_runtime_files,
    control::{
        ApplyRequest, ControlStore, JobManager, LiveQdiscBackend, LiveReconcileBackend,
        NetworkConfirmStore, PendingNetworkConfirm, QdiscController, QdiscMode, Reconciler,
        TopologyConfig, TopologyManager, TopologyMode, apply_default_extras, network::now_epoch,
        topology,
    },
};
use crate::obf::{assets::OBF_ROOT_MATERIAL, decode_zeroizing};
use flit_config::vault::{Vault, host_machine_id};

const MAX_RPC_BYTES: usize = 64 * 1024 * 1024;
const ALLOWED_TOP_FILES: &[&str] = &[
    "config.dae",
    "oxidns.yaml",
    "gateway.env",
    "qos.yaml",
    "link-profile",
    "extras.json",
    "single-arm-nat.json",
    "single-arm-nat.nft",
    "topology.json",
];

pub fn is_allowed_vault_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute()
        || !path
            .components()
            .all(|c| matches!(c, PathComponent::Normal(_)))
    {
        return false;
    }
    if ALLOWED_TOP_FILES.contains(&rel) {
        return true;
    }
    if let Some(rest) = rel.strip_prefix("config.d/") {
        return !rest.contains('/') && rest.ends_with(".dae");
    }
    if let Some(rest) = rel.strip_prefix("oxidns/") {
        return !rest.contains('/') && rest.ends_with(".txt");
    }
    false
}

pub(crate) fn ensure_no_symlink_under(root: &Path, rel: &str) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        let PathComponent::Normal(seg) = comp else {
            bail!("forbidden vault path component in {rel}");
        };
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            ensure!(
                !meta.file_type().is_symlink(),
                "symlink forbidden in vault path: {rel}"
            );
        }
    }
    Ok(cur)
}

#[derive(Clone)]
pub struct RpcContext {
    pub runtime_dir: PathBuf,
    pub children: ChildMap,
    pub seal_tx: mpsc::Sender<()>,
    pub restart_tx: mpsc::Sender<Component>,
    pub extras_lock: Arc<Mutex<()>>,
    pub control_store: Arc<ControlStore>,
    pub jobs: Arc<JobManager>,
    pub reconciler: Arc<Reconciler<LiveReconcileBackend>>,
    pub qdisc: Arc<QdiscController<LiveQdiscBackend>>,
    pub topology: Arc<TopologyManager>,
}

pub fn seal_runtime_to_vault(runtime_dir: &Path) -> Result<u64> {
    let root_key = decode_zeroizing(OBF_ROOT_MATERIAL);
    let mid = host_machine_id().context("resolve host machine-id")?;
    let vault = Vault::open_at(
        Path::new(VAULT_PATH),
        Path::new(VAULT_LOCK_PATH),
        root_key.as_bytes(),
    )?;
    let files = collect_runtime_files(runtime_dir)?;
    let rev = vault.seal_with_machine_id(&mid, files, false)?;
    Ok(rev)
}

pub fn bind_socket(sock_path: &Path) -> Result<UnixListener> {
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o711));
        }
    }
    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("bind {}", sock_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(sock_path, fs::Permissions::from_mode(0o660))?;
        chown_group_if_exists(sock_path, "flit-panel");
    }
    Ok(listener)
}

#[cfg(unix)]
fn chown_group_if_exists(path: &Path, group_name: &str) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(gname) = CString::new(group_name) else {
        return;
    };
    let gr = unsafe { libc::getgrnam(gname.as_ptr()) };
    if gr.is_null() {
        return;
    }
    let gid = unsafe { (*gr).gr_gid };
    if let Ok(p) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            libc::chown(p.as_ptr(), u32::MAX, gid);
        }
    }
}

pub async fn serve(
    listener: UnixListener,
    ctx: RpcContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let limit = Arc::new(Semaphore::new(32));
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        if !matches!(
                            err.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::ConnectionReset
                        ) {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_client(stream, ctx).await;
                });
            }
        }
    }
}

async fn handle_client(stream: UnixStream, ctx: RpcContext) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half.take((MAX_RPC_BYTES + 1) as u64));
    let mut line = String::new();
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        reader.read_line(&mut line),
    )
    .await
    .context("rpc read timeout")??;
    if n == 0 {
        return Ok(());
    }
    let resp = if line.len() > MAX_RPC_BYTES {
        RpcResponse::err("request too large")
    } else {
        match serde_json::from_str::<RpcRequest>(&line) {
            Ok(req) => match dispatch(&req, &ctx).await {
                Ok(val) => RpcResponse::ok(val),
                Err(err) => RpcResponse::err(format!("{err:#}")),
            },
            Err(err) => RpcResponse::err(format!("invalid rpc json: {err}")),
        }
    };
    let mut out = serde_json::to_vec(&resp)?;
    out.push(b'\n');
    write_half.write_all(&out).await?;
    write_half.flush().await?;
    Ok(())
}

fn resolve_log_target(source: Option<&str>, unit: Option<&str>) -> (&'static str, Option<Component>) {
    let raw = source
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| unit.map(str::trim).filter(|s| !s.is_empty()));
    match raw {
        Some("flit-core" | "core7" | "honk-core" | "flit-core.service") => {
            ("flit-core", Some(Component::Core))
        }
        Some("oxidns" | "honk-oxidns" | "flit-oxidns" | "flit-oxidns.service") => {
            ("oxidns", Some(Component::Oxidns))
        }
        Some("flit-panel" | "honkd" | "flit-panel.service") => {
            ("flit-panel", Some(Component::Panel))
        }
        Some("flitd" | "flitd.service" | "all") | None => ("flitd", None),
        Some(_) => ("flitd", None),
    }
}

fn collect_components_health(ctx: &RpcContext) -> Value {
    let mut map = serde_json::Map::new();
    let mut guard = ctx.children.lock().unwrap();
    for comp in [Component::Core, Component::Oxidns, Component::Panel] {
        let active = guard
            .get_mut(&comp)
            .is_some_and(|mc| mc.child.try_wait().ok().flatten().is_none());
        let pid = guard.get(&comp).map(|mc| mc.identity.pid);
        map.insert(
            comp.as_str().to_owned(),
            json!({ "active": active, "pid": pid }),
        );
    }
    Value::Object(map)
}

async fn apply_host_extras(ctx: &RpcContext, params: &Value) -> Result<Value> {
    let (state, changed) = {
        // Lock order: write_lock -> extras_lock; release both before seal_tx.send().await.
        let _write_guard = ctx.reconciler.lock_write().await;
        let _g = ctx.extras_lock.lock().unwrap();
        let extras_path = ctx.runtime_dir.join("extras.json");
        let mut state: Value = fs::read_to_string(&extras_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}));
        let mut changed = false;
        if let Some(obj) = params.as_object() {
            if let Some(state_obj) = state.as_object_mut() {
                for (k, v) in obj {
                    if matches!(
                        k.as_str(),
                        "cake" | "route_tune" | "pkt_qos" | "quic_reject" | "single_arm_nat" | "manifest_url"
                    ) {
                        state_obj.insert(k.clone(), v.clone());
                    }
                }
            }
            if !obj.is_empty() {
                fs::write(&extras_path, serde_json::to_vec_pretty(&state)?)?;
                changed = true;
            }
        }
        (state, changed)
    };
    if changed {
        if state.get("quic_reject").is_some() || state.get("pkt_qos").is_some() {
            let payload = json!({
                "quic_reject": state.get("quic_reject").and_then(Value::as_bool),
                "pkt_qos": state.get("pkt_qos").and_then(Value::as_bool),
            });
            tokio::spawn(async move {
                let Ok(token) = fs::read_to_string("/var/lib/flit/state/guardian.token") else {
                    return;
                };
                let token = token.trim().to_owned();
                if token.is_empty() {
                    return;
                }
                let client = reqwest::Client::builder()
                    .timeout(std::time::Duration::from_millis(500))
                    .build();
                if let Ok(client) = client {
                    let _ = client
                        .post("http://127.0.0.1:9527/api/v1/datapath/features")
                        .bearer_auth(token)
                        .json(&payload)
                        .send()
                        .await;
                }
            });
        }
        let _ = ctx.seal_tx.send(()).await;
    }
    Ok(state)
}

fn completed_network_id(args: &[String], val: &Value) -> Option<String> {
    let state = val.get("state").and_then(Value::as_str)?;
    if !matches!(state, "confirmed" | "rolled_back" | "idle") {
        return None;
    }
    match args {
        [action, id] if matches!(action.as_str(), "confirm" | "rollback") => Some(id.clone()),
        _ => None,
    }
}

fn map_topology_mode(stats: Option<&Value>, runtime_dir: &Path) -> &'static str {
    if let Some(v) = stats.and_then(|s| s.get("topology_mode")) {
        if v.as_u64() == Some(1) || v.as_str() == Some("transit_pbr") {
            return "transit_pbr";
        }
        if v.as_u64() == Some(0) || v.as_str() == Some("single_arm") {
            return "single_arm";
        }
    }
    if let Ok(raw) = fs::read_to_string(runtime_dir.join("topology.json"))
        && let Ok(v) = serde_json::from_str::<Value>(&raw)
        && v.get("mode").and_then(Value::as_str) == Some("transit_pbr")
    {
        return "transit_pbr";
    }
    "single_arm"
}

fn map_qdisc_mode(stats: Option<&Value>) -> &'static str {
    if let Some(v) = stats.and_then(|s| s.get("qdisc_mode")) {
        if v.as_u64() == Some(1) || v.as_str() == Some("core7_qdisc") {
            return "core7_qdisc";
        }
        if v.as_u64() == Some(0) || v.as_str() == Some("cake") {
            return "cake";
        }
    }
    "cake"
}

fn parse_qdisc_apply_params(params: &Value, runtime_dir: &Path) -> Result<(QdiscMode, String, u32, u32)> {
    let mode = match params.get("mode").and_then(Value::as_str) {
        Some("cake") => QdiscMode::Cake,
        Some("core7_qdisc") => QdiscMode::Core7Qdisc,
        Some(other) => bail!("unknown qdisc mode: {other}"),
        None => bail!("missing mode"),
    };
    let qos_defaults = fs::read_to_string(runtime_dir.join("qos.yaml"))
        .ok()
        .and_then(|raw| crate::qos::parse_yaml_str(&raw).ok());
    let topo = topology::load_topology(runtime_dir);
    let topo_egress_if = (topo.mode == TopologyMode::TransitPbr
        && topology::validate_topology(&topo).is_ok())
    .then_some(topo.egress_if);
    let iface = params
        .get("iface")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(topo_egress_if)
        .or_else(|| qos_defaults.as_ref().map(|c| c.interface.clone()))
        .context("missing iface")?;
    ensure!(
        iface != "lo"
            && iface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')),
        "invalid qdisc iface: {iface}"
    );
    let parse_kbit = |field: &str, default: u32| -> Result<u32> {
        match params.get(field) {
            Some(v) if !v.is_null() => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .with_context(|| format!("{field} must be a non-negative u32 integer")),
            _ => Ok(default),
        }
    };
    let upload_kbit = parse_kbit(
        "upload_kbit",
        qos_defaults.as_ref().map_or(0, |c| c.upload_kbit),
    )?;
    let download_kbit = parse_kbit(
        "download_kbit",
        qos_defaults.as_ref().map_or(0, |c| c.download_kbit),
    )?;
    Ok((mode, iface, upload_kbit, download_kbit))
}

async fn build_telemetry_snapshot(ctx: &RpcContext) -> Result<Value> {
    let stats_fut = async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_millis(500))
            .build()
            .ok()?;
        let resp = client
            .get("http://127.0.0.1:19529/stats")
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<Value>().await.ok()
    };
    let dns_addr: std::net::SocketAddr = "127.0.0.1:53".parse().unwrap();
    let dns_fut = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        super::netwatch::dns_probe(dns_addr, "www.baidu.com"),
    );
    let (stats_opt, dns_res) = tokio::join!(stats_fut, dns_fut);
    let dns_ok = matches!(dns_res, Ok(true));
    let stats = stats_opt.as_ref();
    let last_good_generation = ctx.control_store.last_good_generation()?;
    let control_generation = stats
        .and_then(|s| s.get("control_generation").and_then(Value::as_u64))
        .or(last_good_generation);
    let datapath_ready = stats
        .and_then(|s| s.get("datapath_ready"))
        .is_some_and(|v| v.as_i64() == Some(1) || v.as_bool() == Some(true));
    let topology_mode = map_topology_mode(stats, &ctx.runtime_dir);
    let qdisc_status = ctx.qdisc.status().await;
    let qdisc_mode = if qdisc_status.mode == QdiscMode::Core7Qdisc {
        "core7_qdisc"
    } else {
        map_qdisc_mode(stats)
    };
    let components = collect_components_health(ctx);
    let live_qdisc_stats = qdisc_status.stats;
    let qdisc = json!({
        "available": live_qdisc_stats.is_some()
            || stats.is_some_and(|s| s.get("qdisc_hi_pkts").is_some() || s.get("egress_qos_hi_pkts").is_some()),
        "hi_pkts": live_qdisc_stats
            .map(|s| s.hi_enqueued)
            .or_else(|| stats.and_then(|s| s.get("qdisc_hi_pkts").and_then(Value::as_u64)))
            .unwrap_or(0),
        "med_pkts": live_qdisc_stats
            .map(|s| s.med_enqueued)
            .or_else(|| stats.and_then(|s| s.get("qdisc_med_pkts").and_then(Value::as_u64)))
            .unwrap_or(0),
        "lo_pkts": live_qdisc_stats
            .map(|s| s.lo_enqueued)
            .or_else(|| stats.and_then(|s| s.get("qdisc_lo_pkts").and_then(Value::as_u64)))
            .unwrap_or(0),
        "drops": live_qdisc_stats
            .map(|s| s.total_dropped())
            .or_else(|| stats.and_then(|s| s.get("qdisc_drops").and_then(Value::as_u64)))
            .unwrap_or(0),
        "egress_qos_hi_pkts": stats.and_then(|s| s.get("egress_qos_hi_pkts").and_then(Value::as_u64)).unwrap_or(0),
        "mode": qdisc_status.mode,
        "iface": qdisc_status.iface,
        "upload_kbit": qdisc_status.upload_kbit,
        "download_kbit": qdisc_status.download_kbit,
        "ingress_ifb_active": qdisc_status.ingress_ifb_active,
        "fallback_error": qdisc_status.fallback_error,
        "stats": live_qdisc_stats,
    });
    Ok(json!({
        "control_generation": control_generation,
        "last_good_generation": last_good_generation,
        "topology_mode": topology_mode,
        "qdisc_mode": qdisc_mode,
        "components": components,
        "datapath_ready": datapath_ready,
        "dns_ok": dns_ok,
        "qdisc": qdisc,
    }))
}

async fn dispatch(req: &RpcRequest, ctx: &RpcContext) -> Result<Value> {
    match req.method.as_str() {
        "service.status" => Ok(collect_components_health(ctx)),
        "service.restart" => {
            let name = req.params["component"]
                .as_str()
                .context("missing component")?;
            let comp = Component::from_name(name).context("unknown component")?;
            ctx.restart_tx
                .send(comp)
                .await
                .context("restart channel closed")?;
            Ok(json!({ "queued": true, "component": comp.as_str() }))
        }
        "service.logs" => {
            let (canonical_source, comp) = resolve_log_target(
                req.params["source"].as_str(),
                req.params["unit"].as_str(),
            );
            let lines = req.params["lines"].as_u64().unwrap_or(120).clamp(1, 500);
            let pid = comp.and_then(|c| {
                ctx.children
                    .lock()
                    .unwrap()
                    .get(&c)
                    .map(|mc| mc.identity.pid)
            });
            let mut cmd = tokio::process::Command::new("journalctl");
            cmd.args([
                "-u",
                "flitd.service",
                "-n",
                &lines.to_string(),
                "--no-pager",
                "--output=short-iso",
            ]);
            if let Some(pid) = pid {
                cmd.arg(format!("_PID={pid}"));
            }
            let out = cmd.output().await?;
            Ok(json!({
                "unit": "flitd.service",
                "source": canonical_source,
                "pid": pid,
                "lines": String::from_utf8_lossy(&out.stdout).lines().collect::<Vec<_>>(),
            }))
        }
        "vault.read_file" => {
            let rel = req.params["path"].as_str().context("missing path")?;
            ensure!(is_allowed_vault_path(rel), "forbidden vault path: {rel}");
            let target = ensure_no_symlink_under(&ctx.runtime_dir, rel)?;
            match fs::read_to_string(&target) {
                Ok(content) => Ok(json!({ "path": rel, "content": content, "exists": true })),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Ok(json!({ "path": rel, "content": "", "exists": false }))
                }
                Err(e) => Err(e.into()),
            }
        }
        "vault.write_file" => {
            let rel = req.params["path"].as_str().context("missing path")?;
            ensure!(is_allowed_vault_path(rel), "forbidden vault path: {rel}");
            let content = req.params["content"].as_str().context("missing content")?;
            ensure!(content.len() <= 16 * 1024 * 1024, "file too large");
            {
                // Hold write_lock only for filesystem mutation; release before seal_tx.send().await
                // so the seal_rx handler can acquire write_lock without deadlocking on a full channel.
                let _write_guard = ctx.reconciler.lock_write().await;
                let target = ensure_no_symlink_under(&ctx.runtime_dir, rel)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                    let canon_root = ctx.runtime_dir.canonicalize()?;
                    let canon_parent = parent.canonicalize()?;
                    ensure!(
                        canon_parent.starts_with(&canon_root),
                        "resolved vault parent escapes runtime_dir"
                    );
                }
                if target.exists() {
                    let meta = fs::symlink_metadata(&target)?;
                    ensure!(meta.is_file(), "target must be a regular file");
                }
                let tmp = tempfile::NamedTempFile::new_in(
                    target.parent().unwrap_or(&ctx.runtime_dir),
                )?;
                fs::write(tmp.path(), content)?;
                tmp.persist(&target).map_err(|e| e.error)?;
            }
            let _ = ctx.seal_tx.send(()).await;
            Ok(json!({ "path": rel, "written": true }))
        }
        "vault.seal" => {
            let rev = {
                // Serialize vault sealing with Reconciler::apply; release write_lock before
                // awaiting seal_tx so the seal_rx handler cannot deadlock on a full channel.
                let _write_guard = ctx.reconciler.lock_write().await;
                if ctx.runtime_dir == Path::new(RUNTIME_DIR) && Path::new(VAULT_PATH).exists() {
                    let runtime_dir = ctx.runtime_dir.clone();
                    tokio::task::spawn_blocking(move || seal_runtime_to_vault(&runtime_dir))
                        .await
                        .context("join vault seal task")??
                } else {
                    drop(_write_guard);
                    let _ = ctx.seal_tx.send(()).await;
                    0
                }
            };
            if let Some(source) = req
                .params
                .get("source")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let detail = req
                    .params
                    .get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or("post-commit seal");
                let subsystems = req
                    .params
                    .get("subsystems")
                    .and_then(Value::as_str)
                    .unwrap_or("core");
                let generation = ctx.control_store.last_good_generation()?.unwrap_or(0);
                let _ = ctx
                    .control_store
                    .record_audit(generation, source, subsystems, 0, true, detail);
            }
            Ok(json!({ "sealed": true, "revision": rev }))
        }
        "host.network" => {
            let args: Vec<String> = req.params["args"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_else(|| vec!["status".to_owned()]);
            let args_run = args.clone();
            let val = tokio::task::spawn_blocking(move || crate::network::execute(&args_run))
                .await
                .context("join host.network task")??;
            if let Some(id) = completed_network_id(&args, &val) {
                let _ = NetworkConfirmStore::new(Arc::clone(&ctx.control_store)).clear_if_id(&id);
            }
            Ok(val)
        }
        "host.admin_op" => {
            let body = serde_json::to_vec(&req.params)?;
            let rt = tokio::runtime::Handle::current();
            let ctx_cb = ctx.clone();
            let val = tokio::task::spawn_blocking(move || {
                let extras_cb = |patch: &Value| rt.block_on(apply_host_extras(&ctx_cb, patch));
                crate::panel::sysapi::admin::execute_with_extras(&body, Some(&extras_cb))
            })
            .await
            .context("join host.admin_op task")??;
            Ok(val)
        }
        "network.confirm_save" => {
            let rec = PendingNetworkConfirm {
                id: req.params["id"]
                    .as_str()
                    .context("missing id")?
                    .to_owned(),
                nonce: req.params["nonce"]
                    .as_str()
                    .context("missing nonce")?
                    .to_owned(),
                token: req.params["token"]
                    .as_str()
                    .context("missing token")?
                    .to_owned(),
                deadline_epoch: req.params["deadline_epoch"]
                    .as_u64()
                    .context("missing deadline_epoch")?,
            };
            NetworkConfirmStore::new(Arc::clone(&ctx.control_store)).save(&rec)?;
            Ok(json!({ "saved": true }))
        }
        "network.confirm_take" => {
            let nonce = req.params["nonce"].as_str().context("missing nonce")?;
            let matched = NetworkConfirmStore::new(Arc::clone(&ctx.control_store))
                .take_confirm_by_nonce(nonce, now_epoch())?;
            match matched {
                Some(rec) => Ok(json!({
                    "matched": true,
                    "id": rec.id,
                    "token": rec.token,
                })),
                None => Ok(json!({ "matched": false })),
            }
        }
        "network.confirm_clear" => {
            let id = req.params["id"].as_str().context("missing id")?;
            let cleared =
                NetworkConfirmStore::new(Arc::clone(&ctx.control_store)).clear_if_id(id)?;
            Ok(json!({ "cleared": cleared }))
        }
        "telemetry.snapshot" => build_telemetry_snapshot(ctx).await,
        "host.extras" => apply_host_extras(ctx, &req.params).await,
        "host.adblock_refresh" => {
            tokio::spawn(super::scheduler::trigger_adblock_refresh());
            Ok(json!({ "queued": true }))
        }
        "system.backup_export" => {
            let passphrase = req.params["passphrase"]
                .as_str()
                .context("missing passphrase")?;
            let include_admin_db = req.params["include_admin_db"].as_bool().unwrap_or(false);
            let mut paths = crate::backup::BackupPaths::system_default();
            paths.runtime_dir = ctx.runtime_dir.clone();
            let pass = passphrase.to_owned();
            let raw = tokio::task::spawn_blocking(move || {
                crate::backup::export_encrypted_bytes(&pass, include_admin_db, &paths)
            })
            .await??;
            let size = raw.len();
            let backup_b64 = flit_config::backup::encode_b64(&raw);
            Ok(json!({ "backup_b64": backup_b64, "size": size }))
        }
        "system.backup_import" => {
            let passphrase = req.params["passphrase"]
                .as_str()
                .context("missing passphrase")?
                .to_owned();
            let b64 = req.params["backup_b64"]
                .as_str()
                .context("missing backup_b64")?;
            let raw = flit_config::backup::decode_b64(b64).map_err(|e| anyhow::anyhow!("{e}"))?;
            let mut paths = crate::backup::BackupPaths::system_default();
            paths.runtime_dir = ctx.runtime_dir.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                crate::backup::import_encrypted_bytes(&passphrase, &paths, &raw)
            })
            .await??;
            let _ = ctx.seal_tx.send(()).await;
            let _ = ctx.restart_tx.send(Component::Oxidns).await;
            let _ = ctx.restart_tx.send(Component::Core).await;
            Ok(serde_json::to_value(outcome)?)
        }
        "system.factory_reset" => {
            let confirm = req.params["confirm"].as_bool().unwrap_or(false);
            ensure!(confirm, "factory reset requires confirm=true");
            let mut paths = crate::backup::BackupPaths::system_default();
            paths.runtime_dir = ctx.runtime_dir.clone();
            crate::backup::factory_reset(true, &paths)?;
            Ok(json!({ "reset": true }))
        }
        "system.upgrade_apply" => {
            let deb_raw = req.params["deb_path"]
                .as_str()
                .context("missing deb_path")?;
            let sha256 = req.params["sha256"]
                .as_str()
                .context("missing sha256")?;
            let deb_path = Path::new(deb_raw);
            let meta = fs::symlink_metadata(deb_path)
                .with_context(|| format!("inspect deb {deb_raw}"))?;
            ensure!(meta.is_file() && !meta.file_type().is_symlink(), "deb must be a regular non-symlink file");
            let canon = deb_path.canonicalize()?;
            let allowed_uploads = Path::new(crate::upgrade::UPLOAD_DIR);
            let allowed_packages = Path::new(crate::upgrade::DIRECTORY);
            let in_allowed = [allowed_uploads, allowed_packages].iter().any(|base| {
                base.canonicalize()
                    .is_ok_and(|cbase| canon.starts_with(cbase))
            });
            ensure!(in_allowed, "deb_path must live under allowed Flit upload or package directories");
            let sha = sha256.to_owned();
            tokio::task::spawn_blocking(move || crate::upgrade::apply_detached(&canon, &sha))
                .await??;
            Ok(json!({ "queued": true, "unit": "flit-upgrade-worker" }))
        }
        "system.upgrade_rollback" => {
            tokio::task::spawn_blocking(crate::upgrade::rollback_detached).await??;
            Ok(json!({ "queued": true, "unit": "flit-upgrade-rollback" }))
        }
        "job.submit" => {
            let kind = req.params["kind"].as_str().context("missing kind")?;
            let payload = req
                .params
                .get("payload")
                .cloned()
                .filter(|v| !v.is_null())
                .unwrap_or_else(|| json!({}));
            let record = ctx.jobs.submit(kind, payload).await?;
            Ok(serde_json::to_value(record)?)
        }
        "job.get" => {
            let job_id = req.params["job_id"].as_str().context("missing job_id")?;
            let since_event_id = req.params["since_event_id"].as_i64().unwrap_or(0);
            let (job, events) = ctx
                .jobs
                .get(job_id, since_event_id)?
                .with_context(|| format!("job not found: {job_id}"))?;
            Ok(json!({ "job": job, "events": events }))
        }
        "job.list" => {
            let limit = req.params["limit"].as_u64().unwrap_or(50).clamp(1, 500) as usize;
            let jobs = ctx.jobs.list(limit)?;
            Ok(json!({ "jobs": jobs }))
        }
        "job.cancel" => {
            let job_id = req.params["job_id"].as_str().context("missing job_id")?;
            let cancelled = ctx.jobs.cancel(job_id)?;
            Ok(json!({ "cancelled": cancelled }))
        }
        "control.state" => {
            let last_good_generation = ctx.control_store.last_good_generation()?;
            let active_jobs = ctx.control_store.list_running_jobs()?;
            let observed = ctx.control_store.latest_observed()?;
            let defaults = {
                let _g = ctx.extras_lock.lock().unwrap();
                let mut extras: Value = fs::read_to_string(ctx.runtime_dir.join("extras.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_else(|| json!({}));
                apply_default_extras(&mut extras);
                extras
            };
            Ok(json!({
                "last_good_generation": last_good_generation,
                "active_jobs": active_jobs,
                "observed": observed,
                "defaults": defaults,
            }))
        }
        "control.apply" => {
            let source = req
                .params
                .get("source")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("rpc")
                .to_owned();
            let mut files = std::collections::BTreeMap::new();
            if let Some(raw_files) = req.params.get("files").filter(|v| !v.is_null()) {
                let obj = raw_files
                    .as_object()
                    .context("files must be a JSON object")?;
                for (rel, val) in obj {
                    ensure!(is_allowed_vault_path(rel), "forbidden vault path: {rel}");
                    let content = val
                        .as_str()
                        .with_context(|| format!("file content must be a string: {rel}"))?;
                    ensure!(content.len() <= 16 * 1024 * 1024, "file too large: {rel}");
                    files.insert(rel.clone(), content.as_bytes().to_vec());
                }
            }
            let extras_patch = match req.params.get("extras_patch") {
                Some(v) if !v.is_null() => {
                    ensure!(v.is_object(), "extras_patch must be a JSON object");
                    Some(v.clone())
                }
                _ => None,
            };
            let reload_core = match req.params.get("reload_core") {
                Some(v) if !v.is_null() => v.as_bool().context("reload_core must be a boolean")?,
                _ => files
                    .keys()
                    .any(|k| k == "config.dae" || k.starts_with("config.d/")),
            };
            let reload_oxidns = match req.params.get("reload_oxidns") {
                Some(v) if !v.is_null() => {
                    v.as_bool().context("reload_oxidns must be a boolean")?
                }
                _ => files
                    .keys()
                    .any(|k| k == "oxidns.yaml" || k.starts_with("oxidns/")),
            };
            let health_timeout_ms = match req.params.get("health_timeout_ms") {
                Some(v) if !v.is_null() => {
                    v.as_u64().context("health_timeout_ms must be an integer")?
                }
                _ => super::control::reconciler::DEFAULT_HEALTH_TIMEOUT_MS,
            };
            let outcome = ctx
                .reconciler
                .apply(ApplyRequest {
                    source,
                    files,
                    extras_patch,
                    reload_core,
                    reload_oxidns,
                    health_timeout_ms,
                })
                .await?;
            Ok(serde_json::to_value(outcome)?)
        }
        "control.rollback" => {
            let reason = req
                .params
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("manual rollback");
            let outcome = ctx.reconciler.rollback_to_last_good(reason).await?;
            Ok(serde_json::to_value(outcome)?)
        }
        "qdisc.get" => {
            let status = ctx.qdisc.status().await;
            Ok(serde_json::to_value(status)?)
        }
        "qdisc.apply" => {
            let (mode, iface, upload_kbit, download_kbit) =
                parse_qdisc_apply_params(&req.params, &ctx.runtime_dir)?;
            let status = ctx
                .qdisc
                .apply(mode, &iface, upload_kbit, download_kbit)
                .await?;
            Ok(serde_json::to_value(status)?)
        }
        "topology.get" => {
            let current = ctx.topology.current();
            let pending = ctx.topology.pending()?.map(|p| {
                json!({
                    "id": p.id,
                    "deadline_epoch": p.deadline_epoch,
                    "target": p.target,
                })
            });
            Ok(json!({
                "topology": current,
                "pending": pending,
            }))
        }
        "topology.apply" => {
            let cfg_val = req
                .params
                .get("topology")
                .cloned()
                .unwrap_or_else(|| req.params.clone());
            let cfg: TopologyConfig =
                serde_json::from_value(cfg_val).context("invalid topology config")?;
            let outcome = ctx.topology.begin_apply(cfg).await?;
            Ok(serde_json::to_value(outcome)?)
        }
        "topology.confirm" => {
            let id = req.params["id"].as_str().context("missing id")?;
            let nonce = req.params["nonce"].as_str().context("missing nonce")?;
            let token = req.params["token"].as_str().context("missing token")?;
            let confirmed = ctx.topology.confirm(id, nonce, token).await?;
            if confirmed {
                let _ = ctx.seal_tx.send(()).await;
            }
            Ok(json!({ "confirmed": confirmed }))
        }
        other => bail!("unknown supervisor method: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_log_target_maps_canonical_legacy_and_untrusted_inputs() {
        assert_eq!(
            resolve_log_target(Some("flit-core"), None),
            ("flit-core", Some(Component::Core))
        );
        assert_eq!(
            resolve_log_target(Some("core7"), None),
            ("flit-core", Some(Component::Core))
        );
        assert_eq!(
            resolve_log_target(None, Some("flit-core.service")),
            ("flit-core", Some(Component::Core))
        );
        assert_eq!(
            resolve_log_target(Some("oxidns"), None),
            ("oxidns", Some(Component::Oxidns))
        );
        assert_eq!(
            resolve_log_target(Some("honk-oxidns"), None),
            ("oxidns", Some(Component::Oxidns))
        );
        assert_eq!(
            resolve_log_target(None, Some("flit-oxidns.service")),
            ("oxidns", Some(Component::Oxidns))
        );
        assert_eq!(
            resolve_log_target(Some("flit-panel"), None),
            ("flit-panel", Some(Component::Panel))
        );
        assert_eq!(
            resolve_log_target(Some("honkd"), None),
            ("flit-panel", Some(Component::Panel))
        );
        assert_eq!(resolve_log_target(Some("flitd"), None), ("flitd", None));
        assert_eq!(resolve_log_target(Some("all"), None), ("flitd", None));
        assert_eq!(resolve_log_target(None, None), ("flitd", None));
        assert_eq!(
            resolve_log_target(Some("sshd.service"), None),
            ("flitd", None)
        );
        assert_eq!(
            resolve_log_target(Some("../../etc/passwd"), None),
            ("flitd", None)
        );
    }

    #[test]
    fn allowlist_accepts_expected_paths_and_blocks_traversal() {
        assert!(is_allowed_vault_path("config.dae"));
        assert!(is_allowed_vault_path("config.d/10-nodes.dae"));
        assert!(is_allowed_vault_path("oxidns.yaml"));
        assert!(is_allowed_vault_path("oxidns/learned_cn.txt"));
        assert!(is_allowed_vault_path("oxidns/adguard_subs.txt"));
        assert!(is_allowed_vault_path("extras.json"));
        assert!(is_allowed_vault_path("topology.json"));

        assert!(!is_allowed_vault_path("../etc/passwd"));
        assert!(!is_allowed_vault_path("/etc/passwd"));
        assert!(!is_allowed_vault_path("config.d/sub/evil.dae"));
        assert!(!is_allowed_vault_path("oxidns/evil.sh"));
        assert!(!is_allowed_vault_path("random.bin"));
    }

    #[tokio::test]
    async fn uds_rpc_read_write_and_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(runtime.join("oxidns")).unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = bind_socket(&sock).unwrap();

        let (seal_tx, mut seal_rx) = mpsc::channel(4);
        let (restart_tx, _restart_rx) = mpsc::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let control_store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let jobs = Arc::new(JobManager::new(
            Arc::clone(&control_store),
            runtime.clone(),
        ));
        let extras_lock = Arc::new(Mutex::new(()));
        let reconciler = Arc::new(
            Reconciler::new(
                Arc::clone(&control_store),
                runtime.clone(),
                LiveReconcileBackend,
            )
            .with_extras_lock(Arc::clone(&extras_lock)),
        );
        let qdisc = Arc::new(QdiscController::new(
            LiveQdiscBackend::new(),
            PathBuf::from(crate::daemon::control::DEFAULT_QDISC_PIN_DIR),
        ));
        let topology_mgr = Arc::new(TopologyManager::new(
            Arc::clone(&control_store),
            runtime.clone(),
            std::time::Duration::from_secs(120),
            Arc::new(|_, _| Box::pin(async { Ok(()) })),
            Arc::new(|_, _| Box::pin(async { Ok(()) })),
        ));
        let ctx = RpcContext {
            runtime_dir: runtime.clone(),
            children: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            seal_tx,
            restart_tx,
            extras_lock,
            control_store,
            jobs,
            reconciler,
            qdisc,
            topology: topology_mgr,
        };
        let srv = tokio::spawn(serve(listener, ctx, shutdown_rx));

        let sock_c = sock.clone();
        let bad = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_c, "vault.read_file", json!({"path": "../secret"}))
        })
        .await
        .unwrap();
        assert!(bad.is_err());

        let sock_w = sock.clone();
        let wrote = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_w,
                "vault.write_file",
                json!({"path": "oxidns/custom_allow.txt", "content": "ok.example\n"}),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(wrote["written"], true);
        assert!(seal_rx.try_recv().is_ok());

        let sock_r = sock.clone();
        let read = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_r,
                "vault.read_file",
                json!({"path": "oxidns/custom_allow.txt"}),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(read["content"], "ok.example\n");

        // Symlinked intermediate directory must be rejected.
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_cfg = runtime.join("config.d");
        std::os::unix::fs::symlink(&outside, &sym_cfg).unwrap();
        let sock_s = sock.clone();
        let sym_err = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_s,
                "vault.write_file",
                json!({"path": "config.d/evil.dae", "content": "x"}),
            )
        })
        .await
        .unwrap();
        assert!(sym_err.is_err());
        assert!(!outside.join("evil.dae").exists());

        let _ = shutdown_tx.send(true);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn uds_rpc_network_confirm_telemetry_and_seal_audit() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        let db_path = dir.path().join("control.db");
        let sock = dir.path().join("supervisor.sock");
        let listener = bind_socket(&sock).unwrap();

        let (seal_tx, mut seal_rx) = mpsc::channel(4);
        let (restart_tx, _restart_rx) = mpsc::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let control_store = Arc::new(ControlStore::open(&db_path).unwrap());
        let g1 = control_store.next_generation("test", "h1").unwrap();
        control_store.set_generation_status(g1, "last_good", None).unwrap();
        let jobs = Arc::new(JobManager::new(
            Arc::clone(&control_store),
            runtime.clone(),
        ));
        let extras_lock = Arc::new(Mutex::new(()));
        let reconciler = Arc::new(
            Reconciler::new(
                Arc::clone(&control_store),
                runtime.clone(),
                LiveReconcileBackend,
            )
            .with_extras_lock(Arc::clone(&extras_lock)),
        );
        let qdisc = Arc::new(QdiscController::new(
            LiveQdiscBackend::new(),
            PathBuf::from(crate::daemon::control::DEFAULT_QDISC_PIN_DIR),
        ));
        let topology_mgr = Arc::new(TopologyManager::new(
            Arc::clone(&control_store),
            runtime.clone(),
            std::time::Duration::from_secs(120),
            Arc::new(|_, _| Box::pin(async { Ok(()) })),
            Arc::new(|_, _| Box::pin(async { Ok(()) })),
        ));
        let ctx = RpcContext {
            runtime_dir: runtime.clone(),
            children: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            seal_tx,
            restart_tx,
            extras_lock,
            control_store: Arc::clone(&control_store),
            jobs,
            reconciler,
            qdisc,
            topology: topology_mgr,
        };
        let srv = tokio::spawn(serve(listener, ctx, shutdown_rx));

        let deadline = now_epoch() + 120;
        let sock_s = sock.clone();
        let saved = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_s,
                "network.confirm_save",
                json!({
                    "id": "net-1",
                    "nonce": "nonce-xyz",
                    "token": "tok-123",
                    "deadline_epoch": deadline,
                }),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(saved["saved"], true);

        let sock_w = sock.clone();
        let miss = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_w,
                "network.confirm_take",
                json!({ "nonce": "wrong" }),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(miss["matched"], false);

        let sock_t = sock.clone();
        let hit = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_t,
                "network.confirm_take",
                json!({ "nonce": "nonce-xyz" }),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(hit["matched"], true);
        assert_eq!(hit["id"], "net-1");
        assert_eq!(hit["token"], "tok-123");

        let sock_t2 = sock.clone();
        let replay = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_t2,
                "network.confirm_take",
                json!({ "nonce": "nonce-xyz" }),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(replay["matched"], false);

        let sock_tel = sock.clone();
        let tel = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_tel, "telemetry.snapshot", json!({}))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(tel["last_good_generation"], g1);
        assert_eq!(tel["topology_mode"], "single_arm");
        assert_eq!(tel["qdisc_mode"], "cake");
        assert!(tel["components"]["flit-core"].is_object());
        assert!(tel["qdisc"].is_object());
        assert_eq!(tel["qdisc"]["mode"], "cake");
        assert_eq!(tel["qdisc"]["ingress_ifb_active"], false);

        let sock_qg = sock.clone();
        let qg = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_qg, "qdisc.get", json!({}))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(qg["mode"], "cake");

        let sock_qa = sock.clone();
        let qa_bad = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_qa,
                "qdisc.apply",
                json!({ "mode": "bogus", "iface": "eth0" }),
            )
        })
        .await
        .unwrap();
        assert!(qa_bad.is_err());

        let sock_seal = sock.clone();
        let sealed = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_seal,
                "vault.seal",
                json!({
                    "source": "flit-core.edit_node",
                    "detail": "added node",
                    "subsystems": "core",
                }),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(sealed["sealed"], true);
        assert!(seal_rx.try_recv().is_ok());

        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let (diff_summary, detail): (String, String) = conn
            .query_row(
                "SELECT diff_summary, detail FROM reconcile_audit ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(diff_summary, "flit-core.edit_node");
        assert_eq!(detail, "added node");

        let sock_tg = sock.clone();
        let tg = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_tg, "topology.get", json!({}))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(tg["topology"]["mode"], "single_arm");
        assert_eq!(tg["topology"]["egress_snat_direct"], true);
        assert!(tg["pending"].is_null());

        let sock_ta = sock.clone();
        let ta = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_ta,
                "topology.apply",
                json!({
                    "mode": "transit_pbr",
                    "ingress_if": "eth0",
                    "ingress_ip": "10.254.0.2",
                    "egress_if": "eth1",
                    "egress_ip": "192.168.100.2",
                    "upstream_router_ip": "10.254.0.1",
                    "lan_subnets": ["192.168.0.0/24"],
                }),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ta["pending"], true);
        let topo_id = ta["id"].as_str().unwrap().to_owned();
        let topo_nonce = ta["nonce"].as_str().unwrap().to_owned();
        let topo_token = ta["token"].as_str().unwrap().to_owned();

        let sock_tg2 = sock.clone();
        let tg2 = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_tg2, "topology.get", json!({}))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(tg2["pending"]["id"], topo_id);
        assert!(tg2["pending"].get("nonce").is_none());
        assert!(tg2["pending"].get("token").is_none());

        let sock_tc = sock.clone();
        let tc = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_tc,
                "topology.confirm",
                json!({
                    "id": topo_id,
                    "nonce": topo_nonce,
                    "token": topo_token,
                }),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(tc["confirmed"], true);
        assert!(seal_rx.try_recv().is_ok());

        let _ = shutdown_tx.send(true);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn vault_seal_waits_for_reconciler_write_lock() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = bind_socket(&sock).unwrap();

        let (seal_tx, mut seal_rx) = mpsc::channel(4);
        let (restart_tx, _restart_rx) = mpsc::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let control_store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let jobs = Arc::new(JobManager::new(
            Arc::clone(&control_store),
            runtime.clone(),
        ));
        let extras_lock = Arc::new(Mutex::new(()));
        let reconciler = Arc::new(
            Reconciler::new(
                Arc::clone(&control_store),
                runtime.clone(),
                LiveReconcileBackend,
            )
            .with_extras_lock(Arc::clone(&extras_lock)),
        );
        let hold = reconciler.lock_write().await;

        let qdisc = Arc::new(QdiscController::new(
            LiveQdiscBackend::new(),
            PathBuf::from(crate::daemon::control::DEFAULT_QDISC_PIN_DIR),
        ));
        let topology_mgr = Arc::new(TopologyManager::new(
            Arc::clone(&control_store),
            runtime.clone(),
            std::time::Duration::from_secs(120),
            Arc::new(|_, _| Box::pin(async { Ok(()) })),
            Arc::new(|_, _| Box::pin(async { Ok(()) })),
        ));
        let ctx = RpcContext {
            runtime_dir: runtime,
            children: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            seal_tx,
            restart_tx,
            extras_lock,
            control_store,
            jobs,
            reconciler: Arc::clone(&reconciler),
            qdisc,
            topology: topology_mgr,
        };
        let srv = tokio::spawn(serve(listener, ctx, shutdown_rx));

        let sock_seal = sock.clone();
        let seal_task = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_seal, "vault.seal", json!({}))
        });

        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert!(
            !seal_task.is_finished(),
            "vault.seal must block while Reconciler::write_lock is held"
        );
        assert!(
            seal_rx.try_recv().is_err(),
            "vault.seal must not enqueue seal before acquiring write_lock"
        );

        drop(hold);
        let resp = tokio::time::timeout(std::time::Duration::from_secs(2), seal_task)
            .await
            .expect("vault.seal timed out after releasing write_lock")
            .unwrap()
            .unwrap();
        assert_eq!(resp["sealed"], true);
        assert!(seal_rx.try_recv().is_ok());

        let _ = shutdown_tx.send(true);
        let _ = srv.await;
    }
}
