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
        ApplyRequest, ControlStore, JobManager, LiveReconcileBackend, Reconciler,
        apply_default_extras,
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
                let Ok((stream, _)) = accepted else {
                    continue;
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

async fn dispatch(req: &RpcRequest, ctx: &RpcContext) -> Result<Value> {
    match req.method.as_str() {
        "service.status" => {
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
            Ok(Value::Object(map))
        }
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
            let rev = if ctx.runtime_dir == Path::new(RUNTIME_DIR) && Path::new(VAULT_PATH).exists() {
                seal_runtime_to_vault(&ctx.runtime_dir)?
            } else {
                let _ = ctx.seal_tx.send(()).await;
                0
            };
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
            let exe = std::env::current_exe()?;
            let out = tokio::process::Command::new(exe)
                .arg("network")
                .args(&args)
                .output()
                .await?;
            ensure!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let val: Value = serde_json::from_slice(&out.stdout)
                .context("invalid network command output")?;
            Ok(val)
        }
        "host.admin_op" => {
            let body = serde_json::to_vec(&req.params)?;
            let exe = std::env::current_exe()?;
            let mut child = tokio::process::Command::new(exe)
                .arg("admin-operation")
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(&body).await?;
                drop(stdin);
            }
            let out = child.wait_with_output().await?;
            ensure!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let val: Value = serde_json::from_slice(&out.stdout)?;
            Ok(val)
        }
        "host.extras" => {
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
                if let Some(obj) = req.params.as_object() {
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
        let ctx = RpcContext {
            runtime_dir: runtime.clone(),
            children: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            seal_tx,
            restart_tx,
            extras_lock,
            control_store,
            jobs,
            reconciler,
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
}
