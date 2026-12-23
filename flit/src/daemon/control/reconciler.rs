use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::future::Future;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::store::ControlStore;
use crate::daemon::rpc;

pub const MIN_HEALTH_TIMEOUT_MS: u64 = 1_000;
pub const DEFAULT_HEALTH_TIMEOUT_MS: u64 = 5_000;
pub const MAX_HEALTH_TIMEOUT_MS: u64 = 10_000;
/// Recommended supervisor RPC timeout for `control.apply` and `control.rollback`.
/// Callers must use `flit_config::supervisor::call_with_timeout(..., CONTROL_APPLY_RPC_TIMEOUT)`.
pub const CONTROL_APPLY_RPC_TIMEOUT: Duration = Duration::from_secs(60);
const CORE_RELOAD_TIMEOUT_SECS: u64 = 6;
const OXIDNS_RELOAD_TIMEOUT_SECS: u64 = 6;
const OXIDNS_STATUS_HTTP_TIMEOUT_SECS: u64 = 2;
const MAX_STAGED_FILE_BYTES: usize = 16 * 1024 * 1024;
const SNAPSHOTS_DIR_NAME: &str = ".snapshots";
const GUARDIAN_TOKEN_PATH: &str = "/var/lib/flit/state/guardian.token";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone)]
pub struct ApplyRequest {
    pub source: String,
    pub files: BTreeMap<String, Vec<u8>>,
    pub extras_patch: Option<Value>,
    pub reload_core: bool,
    pub reload_oxidns: bool,
    pub health_timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyOutcome {
    pub generation: u64,
    pub status: String,
    pub rolled_back: bool,
    pub error: Option<String>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthStatus {
    pub control_generation: Option<u64>,
    pub datapath_ready: bool,
    pub dns_ok: bool,
    pub detail: Option<String>,
}

pub trait ReconcileBackend: Send + Sync {
    fn validate<'a>(&'a self, stage_dir: &'a Path) -> BoxFuture<'a, Result<()>>;
    fn seal_vault<'a>(
        &'a self,
        runtime_dir: &'a Path,
        mark_last_good: bool,
    ) -> BoxFuture<'a, Result<()>>;
    fn restore_last_good_vault<'a>(
        &'a self,
        _runtime_dir: &'a Path,
    ) -> BoxFuture<'a, Result<Option<BTreeMap<String, Vec<u8>>>>> {
        Box::pin(async { Ok(None) })
    }
    fn reload_core<'a>(&'a self, target_generation: u64) -> BoxFuture<'a, Result<()>>;
    fn reload_oxidns<'a>(&'a self) -> BoxFuture<'a, Result<()>>;
    fn probe_health<'a>(&'a self, expected_generation: u64) -> BoxFuture<'a, Result<HealthStatus>>;
    fn probe_health_for<'a>(
        &'a self,
        expected_generation: u64,
        _check_core: bool,
        _check_dns: bool,
    ) -> BoxFuture<'a, Result<HealthStatus>> {
        self.probe_health(expected_generation)
    }
}

/// Backfills missing non-sensitive defaults (e.g. `manifest_url`) only when the key is absent.
/// Explicit empty string `""` stays disabled and is preserved verbatim.
pub fn apply_default_extras(v: &mut Value) {
    if !v.is_object() {
        *v = json!({});
    }
    if let Some(obj) = v.as_object_mut()
        && !obj.contains_key("manifest_url")
    {
        obj.insert(
            "manifest_url".to_owned(),
            Value::String(crate::setup::DEFAULT_MANIFEST_URL.to_owned()),
        );
    }
}

struct StageDirGuard {
    path: PathBuf,
}

impl StageDirGuard {
    fn create(runtime_dir: &Path, generation: u64) -> Result<Self> {
        let path = runtime_dir.join(format!(".stage-{generation}"));
        if let Ok(meta) = fs::symlink_metadata(&path) {
            ensure!(
                !meta.file_type().is_symlink(),
                "symlink forbidden at staging path: {}",
                path.display()
            );
            if meta.is_dir() {
                fs::remove_dir_all(&path)
                    .with_context(|| format!("remove stale stage dir {}", path.display()))?;
            } else {
                fs::remove_file(&path)
                    .with_context(|| format!("remove stale stage file {}", path.display()))?;
            }
        }
        fs::create_dir(&path)
            .with_context(|| format!("create stage dir {}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && !meta.file_type().is_symlink()
        {
            if meta.is_dir() {
                let _ = fs::remove_dir_all(&self.path);
            } else {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

pub struct Reconciler<B: ReconcileBackend> {
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    backend: B,
    write_lock: Arc<tokio::sync::Mutex<()>>,
    extras_lock: Arc<Mutex<()>>,
    poll_interval: Duration,
    enforce_health_bounds: bool,
}

impl<B: ReconcileBackend> Reconciler<B> {
    pub fn new(store: Arc<ControlStore>, runtime_dir: PathBuf, backend: B) -> Self {
        Self {
            store,
            runtime_dir,
            backend,
            write_lock: Arc::new(tokio::sync::Mutex::new(())),
            extras_lock: Arc::new(Mutex::new(())),
            poll_interval: Duration::from_millis(250),
            enforce_health_bounds: true,
        }
    }

    pub async fn lock_write(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.write_lock.lock().await
    }

    #[allow(dead_code)]
    pub fn try_lock_write(
        &self,
    ) -> std::result::Result<tokio::sync::MutexGuard<'_, ()>, tokio::sync::TryLockError> {
        self.write_lock.try_lock()
    }

    pub fn with_extras_lock(mut self, extras_lock: Arc<Mutex<()>>) -> Self {
        self.extras_lock = extras_lock;
        self
    }

    #[cfg(test)]
    fn with_fast_health_timing(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self.enforce_health_bounds = false;
        self
    }

    pub async fn apply(&self, req: ApplyRequest) -> Result<ApplyOutcome> {
        let started = Instant::now();
        let _guard = self.write_lock.lock().await;

        // Pre-validate request paths, sizes, extras_patch shape, and symlinks before allocating a generation.
        validate_apply_request(&self.runtime_dir, &req)?;

        let config_hash = compute_request_hash(&req);
        let generation = self.store.next_generation(&req.source, &config_hash)?;
        let subsystems = format_subsystems(req.reload_core, req.reload_oxidns);
        let diff_summary = format_diff_summary(&req);

        // Step 2: Stage into private `.stage-<N>` directory (cleaned up on Drop for all paths).
        let stage = match StageDirGuard::create(&self.runtime_dir, generation) {
            Ok(s) => s,
            Err(err) => {
                let msg = format!("{err:#}");
                let elapsed = elapsed_ms(started);
                let _ = self.store.set_generation_status(generation, "failed", Some(&msg));
                let _ = self
                    .store
                    .record_audit(generation, &diff_summary, &subsystems, elapsed, false, &msg);
                return Ok(ApplyOutcome {
                    generation,
                    status: "failed".to_owned(),
                    rolled_back: false,
                    error: Some(msg),
                    elapsed_ms: elapsed,
                });
            }
        };

        let staged_res = self.populate_stage(stage.path(), &req);
        let pending_writes = match staged_res {
            Ok(writes) => writes,
            Err(err) => {
                let msg = format!("{err:#}");
                let elapsed = elapsed_ms(started);
                let _ = self.store.set_generation_status(generation, "failed", Some(&msg));
                let _ = self
                    .store
                    .record_audit(generation, &diff_summary, &subsystems, elapsed, false, &msg);
                return Ok(ApplyOutcome {
                    generation,
                    status: "failed".to_owned(),
                    rolled_back: false,
                    error: Some(msg),
                    elapsed_ms: elapsed,
                });
            }
        };

        // Step 3: Validate staged config before touching runtime files or sealing vault.bin.
        if let Err(err) = self.backend.validate(stage.path()).await {
            let msg = format!("validation failed: {err:#}");
            let elapsed = elapsed_ms(started);
            let _ = self.store.set_generation_status(generation, "failed", Some(&msg));
            let _ = self
                .store
                .record_audit(generation, &diff_summary, &subsystems, elapsed, false, &msg);
            return Ok(ApplyOutcome {
                generation,
                status: "failed".to_owned(),
                rolled_back: false,
                error: Some(msg),
                elapsed_ms: elapsed,
            });
        }

        // Capture rollback baseline BEFORE mutating runtime_dir.
        let prev_last_good = self.store.last_good_generation()?;
        let rollback_files = match self.capture_rollback_baseline(prev_last_good) {
            Ok(files) => files,
            Err(err) => {
                let msg = format!("capture rollback baseline failed: {err:#}");
                let elapsed = elapsed_ms(started);
                let _ = self.store.set_generation_status(generation, "failed", Some(&msg));
                let _ = self
                    .store
                    .record_audit(generation, &diff_summary, &subsystems, elapsed, false, &msg);
                return Ok(ApplyOutcome {
                    generation,
                    status: "failed".to_owned(),
                    rolled_back: false,
                    error: Some(msg),
                    elapsed_ms: elapsed,
                });
            }
        };

        // Step 4: Atomically persist changed files & seal vault.bin (WITHOUT marking last_good).
        let persist_err = {
            let _extras_guard = self.extras_lock.lock().expect("extras lock poisoned");
            persist_files_checked(&self.runtime_dir, &pending_writes).err()
        };
        if let Some(err) = persist_err {
            return self
                .rollback_after_failure(
                    generation,
                    prev_last_good,
                    &rollback_files,
                    &diff_summary,
                    &subsystems,
                    started,
                    false,
                    false,
                    format!("persist failed: {err:#}"),
                )
                .await;
        }

        if let Err(err) = self.backend.seal_vault(&self.runtime_dir, false).await {
            return self
                .rollback_after_failure(
                    generation,
                    prev_last_good,
                    &rollback_files,
                    &diff_summary,
                    &subsystems,
                    started,
                    false,
                    false,
                    format!("vault seal failed: {err:#}"),
                )
                .await;
        }

        // Step 5: Reconcile affected subsystems.
        if req.reload_core
            && let Err(err) = self.backend.reload_core(generation).await
        {
            return self
                .rollback_after_failure(
                    generation,
                    prev_last_good,
                    &rollback_files,
                    &diff_summary,
                    &subsystems,
                    started,
                    true,
                    false,
                    format!("core reload failed: {err:#}"),
                )
                .await;
        }
        if req.reload_oxidns
            && let Err(err) = self.backend.reload_oxidns().await
        {
            return self
                .rollback_after_failure(
                    generation,
                    prev_last_good,
                    &rollback_files,
                    &diff_summary,
                    &subsystems,
                    started,
                    req.reload_core,
                    true,
                    format!("oxidns reload failed: {err:#}"),
                )
                .await;
        }

        // Step 6: Bounded 5s-10s health gate verifying only affected subsystems.
        // Skip network health probes completely when neither core nor oxidns is reloaded.
        let health = if req.reload_core || req.reload_oxidns {
            let timeout = bounded_health_timeout(req.health_timeout_ms, self.enforce_health_bounds);
            match self
                .wait_for_health_gate(generation, req.reload_core, req.reload_oxidns, timeout)
                .await
            {
                Ok(h) => Some(h),
                Err(err) => {
                    return self
                        .rollback_after_failure(
                            generation,
                            prev_last_good,
                            &rollback_files,
                            &diff_summary,
                            &subsystems,
                            started,
                            req.reload_core,
                            req.reload_oxidns,
                            format!("{err:#}"),
                        )
                        .await;
                }
            }
        } else {
            None
        };

        // Health gate passed: snapshot committed generation (without pruning previous last_good),
        // promote vault last_good and control.db, and prune older snapshots only after both succeed.
        let snapshot_files = {
            let _extras_guard = self.extras_lock.lock().expect("extras lock poisoned");
            collect_allowed_files(&self.runtime_dir)
        };
        let snapshot_files = match snapshot_files {
            Ok(files) => files,
            Err(err) => {
                let msg = format!("collect snapshot files failed: {err:#}");
                self.record_commit_failure(generation, &diff_summary, &subsystems, started, &msg);
                return Err(err).context(msg);
            }
        };
        if let Err(err) = save_snapshot_no_prune(&self.runtime_dir, generation, &snapshot_files) {
            let msg = format!("save snapshot failed: {err:#}");
            self.record_commit_failure(generation, &diff_summary, &subsystems, started, &msg);
            return Err(err).context(msg);
        }
        if let Err(err) = self.backend.seal_vault(&self.runtime_dir, true).await {
            remove_snapshot(&self.runtime_dir, generation);
            let msg = format!("promote vault last_good failed: {err:#}");
            self.record_commit_failure(generation, &diff_summary, &subsystems, started, &msg);
            return Err(err).context(msg);
        }

        if let Err(err) = self.store.set_generation_status(generation, "active", None) {
            remove_snapshot(&self.runtime_dir, generation);
            let msg = format!("mark generation active failed: {err:#}");
            self.record_commit_failure(generation, &diff_summary, &subsystems, started, &msg);
            return Err(err).context(msg);
        }
        if let Err(err) = self
            .store
            .set_generation_status(generation, "last_good", None)
        {
            remove_snapshot(&self.runtime_dir, generation);
            let msg = format!("mark generation last_good failed: {err:#}");
            self.record_commit_failure(generation, &diff_summary, &subsystems, started, &msg);
            return Err(err).context(msg);
        }
        prune_snapshots_except(&self.runtime_dir, generation);
        if let Some(health) = health {
            let _ = self.store.save_observed(&json!({
                "control_generation": generation,
                "datapath_ready": health.datapath_ready,
                "dns_ok": health.dns_ok,
            }));
        }
        let elapsed = elapsed_ms(started);
        self.store.record_audit(
            generation,
            &diff_summary,
            &subsystems,
            elapsed,
            true,
            "committed as last_good",
        )?;

        Ok(ApplyOutcome {
            generation,
            status: "last_good".to_owned(),
            rolled_back: false,
            error: None,
            elapsed_ms: elapsed,
        })
    }

    fn record_commit_failure(
        &self,
        generation: u64,
        diff_summary: &str,
        subsystems: &str,
        started: Instant,
        msg: &str,
    ) {
        let elapsed = elapsed_ms(started);
        let _ = self
            .store
            .set_generation_status(generation, "failed", Some(msg));
        let _ = self
            .store
            .record_audit(generation, diff_summary, subsystems, elapsed, false, msg);
    }

    pub async fn rollback_to_last_good(&self, reason: &str) -> Result<ApplyOutcome> {
        let started = Instant::now();
        let _guard = self.write_lock.lock().await;

        let lg = self
            .store
            .last_good_generation()?
            .context("no last_good generation available to roll back to")?;

        let raw_snapshot = match load_snapshot(&self.runtime_dir, lg)? {
            Some(files) => files,
            None => self
                .backend
                .restore_last_good_vault(&self.runtime_dir)
                .await?
                .with_context(|| format!("no snapshot available for last_good generation {lg}"))?,
        };
        let raw_was_empty = raw_snapshot.is_empty();
        let snapshot: BTreeMap<String, Vec<u8>> = raw_snapshot
            .into_iter()
            .filter(|(rel, _)| rpc::is_allowed_vault_path(rel))
            .collect();
        ensure!(
            raw_was_empty || !snapshot.is_empty(),
            "fallback snapshot for generation {lg} contains no allowlisted vault paths"
        );

        {
            let _extras_guard = self.extras_lock.lock().expect("extras lock poisoned");
            restore_snapshot_exact(&self.runtime_dir, &snapshot)?;
        }

        let mut errors = Vec::new();
        if let Err(err) = self.backend.seal_vault(&self.runtime_dir, false).await {
            errors.push(format!("vault seal: {err:#}"));
        }
        if let Err(err) = self.backend.reload_core(lg).await {
            errors.push(format!("core reload: {err:#}"));
        }
        if let Err(err) = self.backend.reload_oxidns().await {
            errors.push(format!("oxidns reload: {err:#}"));
        }

        let elapsed = elapsed_ms(started);
        let ok = errors.is_empty();
        let detail = if ok {
            reason.to_owned()
        } else {
            format!("{reason}; rollback warnings: {}", errors.join("; "))
        };
        let _ = self.store.record_audit(
            lg,
            "manual rollback",
            "core,oxidns",
            elapsed,
            ok,
            &detail,
        );

        Ok(ApplyOutcome {
            generation: lg,
            status: "rolled_back".to_owned(),
            rolled_back: true,
            error: if ok { None } else { Some(detail) },
            elapsed_ms: elapsed,
        })
    }

    fn populate_stage(
        &self,
        stage_dir: &Path,
        req: &ApplyRequest,
    ) -> Result<BTreeMap<String, Vec<u8>>> {
        let base_files = {
            let _extras_guard = self.extras_lock.lock().expect("extras lock poisoned");
            collect_allowed_files(&self.runtime_dir)?
        };
        persist_files_checked(stage_dir, &base_files)?;
        persist_files_checked(stage_dir, &req.files)?;

        let mut pending = req.files.clone();
        if let Some(patch) = &req.extras_patch {
            let patch_obj = patch
                .as_object()
                .context("extras_patch must be a JSON object")?;
            let extras_path = rpc::ensure_no_symlink_under(stage_dir, "extras.json")?;
            let mut extras = match fs::read_to_string(&extras_path) {
                Ok(raw) => serde_json::from_str::<Value>(&raw)
                    .context("existing extras.json is not valid JSON")?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
                Err(e) => return Err(e).context("read staged extras.json"),
            };
            let obj = extras
                .as_object_mut()
                .context("existing extras.json must be a JSON object")?;
            for (k, v) in patch_obj {
                obj.insert(k.clone(), v.clone());
            }
            let bytes = serde_json::to_vec_pretty(&extras).context("serialize merged extras.json")?;
            write_file_checked(stage_dir, "extras.json", &bytes)?;
            pending.insert("extras.json".to_owned(), bytes);
        }
        Ok(pending)
    }

    fn capture_rollback_baseline(
        &self,
        prev_last_good: Option<u64>,
    ) -> Result<BTreeMap<String, Vec<u8>>> {
        if let Some(lg) = prev_last_good
            && let Some(snap) = load_snapshot(&self.runtime_dir, lg)?
        {
            return Ok(snap);
        }
        let _extras_guard = self.extras_lock.lock().expect("extras lock poisoned");
        collect_allowed_files(&self.runtime_dir)
    }

    async fn wait_for_health_gate(
        &self,
        expected_gen: u64,
        require_core: bool,
        require_dns: bool,
        timeout: Duration,
    ) -> Result<HealthStatus> {
        let deadline = Instant::now() + timeout;
        let mut last_reason;
        loop {
            match self
                .backend
                .probe_health_for(expected_gen, require_core, require_dns)
                .await
            {
                Ok(status)
                    if health_gate_passes(&status, expected_gen, require_core, require_dns) =>
                {
                    return Ok(status);
                }
                Ok(status) => {
                    let expected_label = if require_core {
                        expected_gen.to_string()
                    } else {
                        "any".to_owned()
                    };
                    last_reason = format!(
                        "control_generation={:?} (expected {}), datapath_ready={}, dns_ok={}{}",
                        status.control_generation,
                        expected_label,
                        status.datapath_ready,
                        status.dns_ok,
                        status
                            .detail
                            .as_deref()
                            .map(|d| format!(" ({d})"))
                            .unwrap_or_default(),
                    );
                }
                Err(err) => {
                    last_reason = format!("{err:#}");
                }
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            tokio::time::sleep(self.poll_interval.min(deadline - now)).await;
        }
        bail!("health gate timed out: {last_reason}")
    }

    #[allow(clippy::too_many_arguments)]
    async fn rollback_after_failure(
        &self,
        generation: u64,
        prev_last_good: Option<u64>,
        rollback_files: &BTreeMap<String, Vec<u8>>,
        diff_summary: &str,
        subsystems: &str,
        started: Instant,
        reload_core: bool,
        reload_oxidns: bool,
        reason: String,
    ) -> Result<ApplyOutcome> {
        let mut warnings = Vec::new();
        {
            let _extras_guard = self.extras_lock.lock().expect("extras lock poisoned");
            if let Err(err) = restore_snapshot_exact(&self.runtime_dir, rollback_files) {
                warnings.push(format!("restore files: {err:#}"));
            }
        }
        if let Err(err) = self.backend.seal_vault(&self.runtime_dir, false).await {
            warnings.push(format!("vault reseal: {err:#}"));
        }
        if reload_core
            && let Err(err) = self
                .backend
                .reload_core(prev_last_good.unwrap_or(0))
                .await
        {
            warnings.push(format!("core rollback reload: {err:#}"));
        }
        if reload_oxidns
            && let Err(err) = self.backend.reload_oxidns().await
        {
            warnings.push(format!("oxidns rollback reload: {err:#}"));
        }

        let detail = if warnings.is_empty() {
            reason
        } else {
            format!("{reason}; rollback warnings: {}", warnings.join("; "))
        };
        let elapsed = elapsed_ms(started);
        let _ = self
            .store
            .set_generation_status(generation, "rolled_back", Some(&detail));
        let _ = self.store.record_audit(
            generation,
            diff_summary,
            subsystems,
            elapsed,
            false,
            &detail,
        );

        Ok(ApplyOutcome {
            generation,
            status: "rolled_back".to_owned(),
            rolled_back: true,
            error: Some(detail),
            elapsed_ms: elapsed,
        })
    }
}

fn health_gate_passes(
    status: &HealthStatus,
    expected_gen: u64,
    require_core: bool,
    require_dns: bool,
) -> bool {
    if require_core && (status.control_generation != Some(expected_gen) || !status.datapath_ready) {
        return false;
    }
    if require_dns && !status.dns_ok {
        return false;
    }
    true
}

fn bounded_health_timeout(raw_ms: u64, enforce_bounds: bool) -> Duration {
    if raw_ms == 0 {
        return Duration::from_millis(DEFAULT_HEALTH_TIMEOUT_MS);
    }
    if enforce_bounds {
        Duration::from_millis(raw_ms.clamp(MIN_HEALTH_TIMEOUT_MS, MAX_HEALTH_TIMEOUT_MS))
    } else {
        Duration::from_millis(raw_ms)
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn format_subsystems(reload_core: bool, reload_oxidns: bool) -> String {
    match (reload_core, reload_oxidns) {
        (true, true) => "core,oxidns".to_owned(),
        (true, false) => "core".to_owned(),
        (false, true) => "oxidns".to_owned(),
        (false, false) => "none".to_owned(),
    }
}

fn format_diff_summary(req: &ApplyRequest) -> String {
    let mut names: Vec<&str> = req.files.keys().map(String::as_str).collect();
    if req.extras_patch.is_some() && !names.contains(&"extras.json") {
        names.push("extras.json");
        names.sort_unstable();
    }
    if names.is_empty() {
        "no files".to_owned()
    } else {
        format!("files=[{}]", names.join(","))
    }
}

fn compute_request_hash(req: &ApplyRequest) -> String {
    let mut hasher = Sha256::new();
    for (rel, bytes) in &req.files {
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    if let Some(patch) = &req.extras_patch
        && let Ok(raw) = serde_json::to_vec(patch)
    {
        hasher.update(b"__extras_patch__");
        hasher.update((raw.len() as u64).to_le_bytes());
        hasher.update(&raw);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn validate_apply_request(runtime_dir: &Path, req: &ApplyRequest) -> Result<()> {
    ensure!(
        !req.source.trim().is_empty(),
        "apply source must not be empty"
    );
    if let Some(patch) = &req.extras_patch {
        ensure!(patch.is_object(), "extras_patch must be a JSON object");
        rpc::ensure_no_symlink_under(runtime_dir, "extras.json")?;
    }
    for (rel, bytes) in &req.files {
        ensure!(
            rpc::is_allowed_vault_path(rel),
            "forbidden vault path: {rel}"
        );
        ensure!(
            bytes.len() <= MAX_STAGED_FILE_BYTES,
            "file too large: {rel}"
        );
        rpc::ensure_no_symlink_under(runtime_dir, rel)?;
    }
    Ok(())
}

fn write_file_checked(root: &Path, rel: &str, bytes: &[u8]) -> Result<()> {
    ensure!(
        rpc::is_allowed_vault_path(rel),
        "forbidden vault path: {rel}"
    );
    let target = rpc::ensure_no_symlink_under(root, rel)?;
    let parent = target.parent().unwrap_or(root);
    fs::create_dir_all(parent)?;
    let canon_root = root.canonicalize()?;
    let canon_parent = parent.canonicalize()?;
    ensure!(
        canon_parent.starts_with(&canon_root),
        "resolved vault parent escapes target root: {rel}"
    );
    if let Ok(meta) = fs::symlink_metadata(&target) {
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "target must be a regular non-symlink file: {rel}"
        );
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(())
}

fn persist_files_checked(root: &Path, files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    // Validate all targets first to minimize partial-write exposure.
    for rel in files.keys() {
        ensure!(
            rpc::is_allowed_vault_path(rel),
            "forbidden vault path: {rel}"
        );
        let target = rpc::ensure_no_symlink_under(root, rel)?;
        if let Ok(meta) = fs::symlink_metadata(&target) {
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "target must be a regular non-symlink file: {rel}"
            );
        }
    }
    for (rel, bytes) in files {
        write_file_checked(root, rel, bytes)?;
    }
    Ok(())
}

fn collect_allowed_files(root: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    if !root.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(root).with_context(|| format!("read dir {}", root.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if name_str == "config.d" || name_str == "oxidns" {
            ensure!(
                !meta.file_type().is_symlink(),
                "symlink forbidden in vault directory: {name_str}"
            );
            if meta.is_dir() {
                for sub in fs::read_dir(&path)? {
                    let sub = sub?;
                    let sub_name = sub.file_name();
                    let Some(sub_str) = sub_name.to_str() else {
                        continue;
                    };
                    if sub_str.starts_with('.') {
                        continue;
                    }
                    let rel = format!("{name_str}/{sub_str}");
                    if !rpc::is_allowed_vault_path(&rel) {
                        continue;
                    }
                    let sub_meta = fs::symlink_metadata(sub.path())?;
                    ensure!(
                        !sub_meta.file_type().is_symlink() && sub_meta.is_file(),
                        "symlink or non-regular file forbidden in vault path: {rel}"
                    );
                    out.insert(rel, fs::read(sub.path())?);
                }
            }
        } else if rpc::is_allowed_vault_path(name_str) {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "symlink or non-regular file forbidden in vault path: {name_str}"
            );
            out.insert(name_str.to_owned(), fs::read(&path)?);
        }
    }
    Ok(out)
}

fn restore_snapshot_exact(
    runtime_dir: &Path,
    snapshot: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let current = collect_allowed_files(runtime_dir)?;
    persist_files_checked(runtime_dir, snapshot)?;
    for rel in current.keys() {
        if !snapshot.contains_key(rel) {
            let target = rpc::ensure_no_symlink_under(runtime_dir, rel)?;
            match fs::remove_file(&target) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("remove stale file {rel}")),
            }
        }
    }
    Ok(())
}

fn snapshots_root(runtime_dir: &Path) -> Result<PathBuf> {
    let root = runtime_dir.join(SNAPSHOTS_DIR_NAME);
    if let Ok(meta) = fs::symlink_metadata(&root) {
        ensure!(
            meta.is_dir() && !meta.file_type().is_symlink(),
            "snapshots path must be a real directory"
        );
    }
    Ok(root)
}

fn save_snapshot_no_prune(
    runtime_dir: &Path,
    generation: u64,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let root = snapshots_root(runtime_dir)?;
    fs::create_dir_all(&root)?;
    let tmp_name = format!(".tmp-gen-{generation}-{}", uuid::Uuid::new_v4());
    let tmp_dir = root.join(tmp_name);
    fs::create_dir(&tmp_dir)?;
    let write_res = persist_files_checked(&tmp_dir, files);
    if let Err(err) = write_res {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(err);
    }
    let final_dir = root.join(format!("gen-{generation}"));
    if let Ok(meta) = fs::symlink_metadata(&final_dir)
        && !meta.file_type().is_symlink()
    {
        let _ = fs::remove_dir_all(&final_dir);
    }
    if let Err(err) = fs::rename(&tmp_dir, &final_dir) {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(err).context("commit generation snapshot");
    }
    Ok(())
}

fn remove_snapshot(runtime_dir: &Path, generation: u64) {
    let Ok(root) = snapshots_root(runtime_dir) else {
        return;
    };
    let dir = root.join(format!("gen-{generation}"));
    if let Ok(meta) = fs::symlink_metadata(&dir)
        && meta.is_dir()
        && !meta.file_type().is_symlink()
    {
        let _ = fs::remove_dir_all(&dir);
    }
}

fn prune_snapshots_except(runtime_dir: &Path, keep_generation: u64) {
    let Ok(root) = snapshots_root(runtime_dir) else {
        return;
    };
    let keep = format!("gen-{keep_generation}");
    if let Ok(rd) = fs::read_dir(&root) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str != keep && name_str.starts_with("gen-") {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

fn load_snapshot(
    runtime_dir: &Path,
    generation: u64,
) -> Result<Option<BTreeMap<String, Vec<u8>>>> {
    let root = snapshots_root(runtime_dir)?;
    let dir = root.join(format!("gen-{generation}"));
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            ensure!(
                meta.is_dir() && !meta.file_type().is_symlink(),
                "snapshot path must be a real directory: {}",
                dir.display()
            );
            Ok(Some(collect_allowed_files(&dir)?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("inspect snapshot {}", dir.display())),
    }
}

fn build_local_client(timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .context("build local reconcile http client")
}

pub struct LiveReconcileBackend;

impl ReconcileBackend for LiveReconcileBackend {
    fn validate<'a>(&'a self, stage_dir: &'a Path) -> BoxFuture<'a, Result<()>> {
        let stage = stage_dir.to_path_buf();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || crate::daemon::validate_staged_migration(&stage))
                .await
                .context("join validate task")?
        })
    }

    fn seal_vault<'a>(
        &'a self,
        runtime_dir: &'a Path,
        mark_last_good: bool,
    ) -> BoxFuture<'a, Result<()>> {
        let runtime = runtime_dir.to_path_buf();
        Box::pin(async move {
            if runtime != Path::new(crate::daemon::RUNTIME_DIR)
                || !Path::new(crate::daemon::VAULT_PATH).exists()
            {
                return Ok(());
            }
            tokio::task::spawn_blocking(move || -> Result<()> {
                if mark_last_good {
                    let root_key =
                        crate::obf::decode_zeroizing(crate::obf::assets::OBF_ROOT_MATERIAL);
                    let mid = flit_config::vault::host_machine_id()
                        .context("resolve host machine-id")?;
                    let vault = flit_config::vault::Vault::open_at(
                        Path::new(crate::daemon::VAULT_PATH),
                        Path::new(crate::daemon::VAULT_LOCK_PATH),
                        root_key.as_bytes(),
                    )?;
                    let files = crate::daemon::collect_runtime_files(&runtime)?;
                    vault.seal_with_machine_id(&mid, files, true)?;
                } else {
                    rpc::seal_runtime_to_vault(&runtime)?;
                }
                Ok(())
            })
            .await
            .context("join vault seal task")?
        })
    }

    fn restore_last_good_vault<'a>(
        &'a self,
        runtime_dir: &'a Path,
    ) -> BoxFuture<'a, Result<Option<BTreeMap<String, Vec<u8>>>>> {
        let runtime = runtime_dir.to_path_buf();
        Box::pin(async move {
            let lg_path = PathBuf::from(format!("{}.last_good", crate::daemon::VAULT_PATH));
            if runtime != Path::new(crate::daemon::RUNTIME_DIR) || !lg_path.exists() {
                return Ok(None);
            }
            tokio::task::spawn_blocking(move || -> Result<Option<BTreeMap<String, Vec<u8>>>> {
                let root_key =
                    crate::obf::decode_zeroizing(crate::obf::assets::OBF_ROOT_MATERIAL);
                let mid =
                    flit_config::vault::host_machine_id().context("resolve host machine-id")?;
                // Open `.last_good` read-only with the shared vault lock so `vault.bin` is NOT
                // overwritten before allowlist filtering and runtime restoration succeed.
                let lg_vault = flit_config::vault::Vault::open_at(
                    &lg_path,
                    Path::new(crate::daemon::VAULT_LOCK_PATH),
                    root_key.as_bytes(),
                )?;
                let payload = lg_vault.read_with_machine_id(&mid)?;
                Ok(Some(payload.files))
            })
            .await
            .context("join vault restore task")?
        })
    }

    fn reload_core<'a>(&'a self, target_generation: u64) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            tokio::time::timeout(Duration::from_secs(CORE_RELOAD_TIMEOUT_SECS), async {
                let client = build_local_client(CORE_RELOAD_TIMEOUT_SECS)?;
                let mut req = client
                    .post("http://127.0.0.1:9527/api/v1/operations/reload")
                    .json(&json!({ "target_generation": target_generation }));
                if let Ok(token) = fs::read_to_string(GUARDIAN_TOKEN_PATH) {
                    let token = token.trim();
                    if !token.is_empty() {
                        req = req.bearer_auth(token);
                    }
                }
                let resp = req
                    .send()
                    .await
                    .context("call flit-core /api/v1/operations/reload")?;
                ensure!(
                    resp.status().is_success(),
                    "flit-core reload returned HTTP {}",
                    resp.status()
                );
                if let Ok(body) = resp.json::<Value>().await
                    && body.get("ok") == Some(&Value::Bool(false))
                {
                    bail!("flit-core reload returned ok=false: {body}");
                }
                Ok(())
            })
            .await
            .context("flit-core reload timed out")?
        })
    }

    fn reload_oxidns<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            tokio::time::timeout(Duration::from_secs(OXIDNS_RELOAD_TIMEOUT_SECS), async {
                let client = build_local_client(OXIDNS_STATUS_HTTP_TIMEOUT_SECS)?;
                let before: Value = match client
                    .get("http://127.0.0.1:9099/api/reload/status")
                    .send()
                    .await
                {
                    Ok(r) => r.json().await.unwrap_or(Value::Null),
                    Err(_) => Value::Null,
                };
                let resp = client
                    .post("http://127.0.0.1:9099/api/reload")
                    .send()
                    .await?;
                ensure!(
                    resp.status().is_success(),
                    "oxidns /api/reload HTTP {}",
                    resp.status()
                );
                loop {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let Ok(r) = client
                        .get("http://127.0.0.1:9099/api/reload/status")
                        .send()
                        .await
                    else {
                        continue;
                    };
                    let Ok(status) = r.json::<Value>().await else {
                        continue;
                    };
                    if !status["last_completed_ms"].is_number()
                        || status["last_completed_ms"] == before["last_completed_ms"]
                    {
                        continue;
                    }
                    if status["status"].as_str() == Some("failed") {
                        bail!("oxidns reload reported failed");
                    }
                    return Ok(());
                }
            })
            .await
            .context("oxidns reload timed out")?
        })
    }

    fn probe_health<'a>(&'a self, expected_generation: u64) -> BoxFuture<'a, Result<HealthStatus>> {
        self.probe_health_for(expected_generation, true, true)
    }

    fn probe_health_for<'a>(
        &'a self,
        _expected_generation: u64,
        check_core: bool,
        check_dns: bool,
    ) -> BoxFuture<'a, Result<HealthStatus>> {
        Box::pin(async move {
            let (control_generation, datapath_ready, detail) = if check_core {
                let client = build_local_client(2)?;
                match client.get("http://127.0.0.1:19529/stats").send().await {
                    Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                        Ok(v) => {
                            let ready = match v.get("datapath_ready") {
                                Some(Value::Number(n)) => n.as_i64() == Some(1),
                                Some(Value::Bool(b)) => *b,
                                _ => false,
                            };
                            let control_gen = v.get("control_generation").and_then(Value::as_u64);
                            let detail = if control_gen.is_none() {
                                Some("stats missing control_generation".to_owned())
                            } else {
                                None
                            };
                            (control_gen, ready, detail)
                        }
                        Err(err) => (None, false, Some(format!("parse /stats: {err}"))),
                    },
                    Ok(resp) => (None, false, Some(format!("/stats HTTP {}", resp.status()))),
                    Err(err) => (None, false, Some(format!("/stats error: {err}"))),
                }
            } else {
                (None, false, None)
            };
            let dns_ok = if check_dns {
                let dns_addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
                crate::daemon::netwatch::dns_probe(dns_addr, "www.baidu.com").await
            } else {
                false
            };
            Ok(HealthStatus {
                control_generation,
                datapath_ready,
                dns_ok,
                detail,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rusqlite::Connection;
    use tempfile::tempdir;

    use super::*;

    #[derive(Clone, Default)]
    struct MockState {
        validate_results: VecDeque<std::result::Result<(), String>>,
        health_results: VecDeque<HealthStatus>,
        seal_calls: Vec<bool>,
        fail_seal_last_good: Option<String>,
        core_reloads: Vec<u64>,
        oxidns_reloads: usize,
        probe_count: usize,
        saw_stage_dir: bool,
        saw_stage_config: Option<Vec<u8>>,
        last_good_vault_files: Option<BTreeMap<String, Vec<u8>>>,
    }

    #[derive(Clone, Default)]
    struct MockBackend {
        state: Arc<Mutex<MockState>>,
        validate_count: Arc<AtomicUsize>,
        validate_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    }

    impl ReconcileBackend for MockBackend {
        fn validate<'a>(&'a self, stage_dir: &'a Path) -> BoxFuture<'a, Result<()>> {
            self.validate_count.fetch_add(1, Ordering::SeqCst);
            let res = {
                let mut st = self.state.lock().unwrap();
                st.saw_stage_dir = stage_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".stage-"));
                st.saw_stage_config = fs::read(stage_dir.join("config.dae")).ok();
                st.validate_results.pop_front().unwrap_or(Ok(()))
            };
            let gate = self.validate_gate.clone();
            Box::pin(async move {
                if let Some((entered, release)) = gate {
                    entered.notify_one();
                    release.notified().await;
                }
                match res {
                    Ok(()) => Ok(()),
                    Err(msg) => bail!("{msg}"),
                }
            })
        }

        fn seal_vault<'a>(
            &'a self,
            _runtime_dir: &'a Path,
            mark_last_good: bool,
        ) -> BoxFuture<'a, Result<()>> {
            let err = {
                let mut st = self.state.lock().unwrap();
                st.seal_calls.push(mark_last_good);
                if mark_last_good {
                    st.fail_seal_last_good.take()
                } else {
                    None
                }
            };
            Box::pin(async move {
                if let Some(msg) = err {
                    bail!("{msg}");
                }
                Ok(())
            })
        }

        fn restore_last_good_vault<'a>(
            &'a self,
            _runtime_dir: &'a Path,
        ) -> BoxFuture<'a, Result<Option<BTreeMap<String, Vec<u8>>>>> {
            let files = self.state.lock().unwrap().last_good_vault_files.clone();
            Box::pin(async move { Ok(files) })
        }

        fn reload_core<'a>(&'a self, target_generation: u64) -> BoxFuture<'a, Result<()>> {
            self.state.lock().unwrap().core_reloads.push(target_generation);
            Box::pin(async { Ok(()) })
        }

        fn reload_oxidns<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
            self.state.lock().unwrap().oxidns_reloads += 1;
            Box::pin(async { Ok(()) })
        }

        fn probe_health<'a>(
            &'a self,
            expected_generation: u64,
        ) -> BoxFuture<'a, Result<HealthStatus>> {
            let mut st = self.state.lock().unwrap();
            st.probe_count += 1;
            let status = st.health_results.pop_front().unwrap_or(HealthStatus {
                control_generation: Some(expected_generation),
                datapath_ready: true,
                dns_ok: true,
                detail: None,
            });
            Box::pin(async move { Ok(status) })
        }
    }

    fn generation_status(db_path: &Path, generation: u64) -> (String, Option<String>) {
        let conn = Connection::open(db_path).unwrap();
        conn.query_row(
            "SELECT status, error FROM generations WHERE generation = ?1",
            [generation as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    }

    fn audit_rows(db_path: &Path, generation: u64) -> Vec<(bool, String)> {
        let conn = Connection::open(db_path).unwrap();
        let mut stmt = conn
            .prepare("SELECT ok, detail FROM reconcile_audit WHERE generation = ?1 ORDER BY id ASC")
            .unwrap();
        stmt.query_map([generation as i64], |row| {
            let ok: i64 = row.get(0)?;
            let detail: String = row.get(1)?;
            Ok((ok != 0, detail))
        })
        .unwrap()
        .map(std::result::Result::unwrap)
        .collect()
    }

    fn list_stage_entries(runtime_dir: &Path) -> Vec<String> {
        fs::read_dir(runtime_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.starts_with(".stage-").then_some(name)
            })
            .collect()
    }

    #[tokio::test]
    async fn invalid_staged_config_aborts_before_persist() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        fs::write(runtime.join("config.dae"), b"global { old: true }\n").unwrap();

        let store = Arc::new(ControlStore::open(&db_path).unwrap());
        let backend = MockBackend::default();
        backend
            .state
            .lock()
            .unwrap()
            .validate_results
            .push_back(Err("syntax error in config.dae".to_owned()));

        let reconciler = Reconciler::new(Arc::clone(&store), runtime.clone(), backend.clone())
            .with_fast_health_timing(Duration::from_millis(10));

        let mut files = BTreeMap::new();
        files.insert("config.dae".to_owned(), b"global { broken".to_vec());
        let outcome = reconciler
            .apply(ApplyRequest {
                source: "panel".to_owned(),
                files,
                extras_patch: None,
                reload_core: true,
                reload_oxidns: false,
                health_timeout_ms: 80,
            })
            .await
            .unwrap();

        assert_eq!(outcome.generation, 1);
        assert_eq!(outcome.status, "failed");
        assert!(!outcome.rolled_back);
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("syntax error"))
        );

        assert_eq!(
            fs::read(runtime.join("config.dae")).unwrap(),
            b"global { old: true }\n"
        );
        let st = backend.state.lock().unwrap();
        assert!(st.saw_stage_dir);
        assert_eq!(st.saw_stage_config.as_deref(), Some(&b"global { broken"[..]));
        assert!(st.seal_calls.is_empty(), "vault.bin must not be resealed");
        assert!(st.core_reloads.is_empty(), "no core reload allowed");
        assert_eq!(st.oxidns_reloads, 0, "no oxidns reload allowed");
        drop(st);

        assert_eq!(store.last_good_generation().unwrap(), None);
        let (status, err) = generation_status(&db_path, 1);
        assert_eq!(status, "failed");
        assert!(err.as_deref().is_some_and(|e| e.contains("syntax error")));
        assert!(list_stage_entries(&runtime).is_empty());

        let audits = audit_rows(&db_path, 1);
        assert_eq!(audits.len(), 1);
        assert!(!audits[0].0);
    }

    #[tokio::test]
    async fn failed_health_gate_auto_rolls_back_to_last_good() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        fs::write(runtime.join("config.dae"), b"gen0\n").unwrap();

        let store = Arc::new(ControlStore::open(&db_path).unwrap());
        let backend = MockBackend::default();
        let reconciler = Reconciler::new(Arc::clone(&store), runtime.clone(), backend.clone())
            .with_fast_health_timing(Duration::from_millis(10));

        // Commit generation 1 cleanly.
        let mut g1_files = BTreeMap::new();
        g1_files.insert("config.dae".to_owned(), b"global { gen: 1 }\n".to_vec());
        let out1 = reconciler
            .apply(ApplyRequest {
                source: "panel".to_owned(),
                files: g1_files,
                extras_patch: None,
                reload_core: true,
                reload_oxidns: true,
                health_timeout_ms: 80,
            })
            .await
            .unwrap();
        assert_eq!(out1.generation, 1);
        assert_eq!(out1.status, "last_good");
        assert!(!out1.rolled_back);
        assert_eq!(store.last_good_generation().unwrap(), Some(1));

        // Generation 2 passes validate, persists (plus adds a new file), reloads,
        // then fails the health gate with stale control_generation=1 and datapath_ready=false.
        {
            let mut st = backend.state.lock().unwrap();
            st.core_reloads.clear();
            st.oxidns_reloads = 0;
            st.seal_calls.clear();
            for _ in 0..20 {
                st.health_results.push_back(HealthStatus {
                    control_generation: Some(1),
                    datapath_ready: false,
                    dns_ok: true,
                    detail: Some("stale generation".to_owned()),
                });
            }
        }

        let mut g2_files = BTreeMap::new();
        g2_files.insert("config.dae".to_owned(), b"global { gen: 2 }\n".to_vec());
        g2_files.insert("config.d/99-bad.dae".to_owned(), b"routing {}\n".to_vec());
        let out2 = reconciler
            .apply(ApplyRequest {
                source: "panel".to_owned(),
                files: g2_files,
                extras_patch: None,
                reload_core: true,
                reload_oxidns: true,
                health_timeout_ms: 60,
            })
            .await
            .unwrap();

        assert_eq!(out2.generation, 2);
        assert_eq!(out2.status, "rolled_back");
        assert!(out2.rolled_back);
        assert!(out2.error.is_some());

        // Byte-for-byte revert to gen 1, including removing newly added gen 2 file.
        assert_eq!(
            fs::read(runtime.join("config.dae")).unwrap(),
            b"global { gen: 1 }\n"
        );
        assert!(!runtime.join("config.d/99-bad.dae").exists());
        assert_eq!(store.last_good_generation().unwrap(), Some(1));

        let st = backend.state.lock().unwrap();
        assert_eq!(
            st.core_reloads,
            vec![2, 1],
            "must reload gen 2 then rollback gen 1"
        );
        assert_eq!(
            st.oxidns_reloads, 2,
            "must reload oxidns on apply and rollback"
        );
        assert!(
            st.seal_calls.iter().all(|&mark_lg| !mark_lg),
            "must never promote vault last_good when health gate fails"
        );
        drop(st);

        let (status2, _) = generation_status(&db_path, 2);
        assert_eq!(status2, "rolled_back");
        let audits2 = audit_rows(&db_path, 2);
        assert_eq!(audits2.len(), 1);
        assert!(!audits2[0].0);
        assert!(list_stage_entries(&runtime).is_empty());
    }

    #[test]
    fn default_extras_backfills_missing_manifest_url_but_preserves_explicit_empty() {
        let mut missing = json!({"cake": true});
        apply_default_extras(&mut missing);
        assert_eq!(
            missing["manifest_url"],
            crate::setup::DEFAULT_MANIFEST_URL
        );
        assert_eq!(missing["cake"], true);

        let mut explicit_empty = json!({"manifest_url": ""});
        apply_default_extras(&mut explicit_empty);
        assert_eq!(explicit_empty["manifest_url"], "");

        let mut custom = json!({"manifest_url": "https://example.invalid/release.json"});
        apply_default_extras(&mut custom);
        assert_eq!(
            custom["manifest_url"],
            "https://example.invalid/release.json"
        );
    }

    #[tokio::test]
    async fn rejects_disallowed_paths_and_symlinks_in_apply() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let runtime = dir.path().join("runtime");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&runtime).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(runtime.join("config.dae"), b"global {}\n").unwrap();

        let store = Arc::new(ControlStore::open(&db_path).unwrap());
        let backend = MockBackend::default();
        let reconciler = Reconciler::new(Arc::clone(&store), runtime.clone(), backend.clone())
            .with_fast_health_timing(Duration::from_millis(10));

        // Path traversal rejected.
        let mut bad_files = BTreeMap::new();
        bad_files.insert("../evil.dae".to_owned(), b"x".to_vec());
        assert!(
            reconciler
                .apply(ApplyRequest {
                    source: "rpc".to_owned(),
                    files: bad_files,
                    extras_patch: None,
                    reload_core: true,
                    reload_oxidns: false,
                    health_timeout_ms: 50,
                })
                .await
                .is_err()
        );

        // Symlinked subdirectory rejected without escaping runtime_dir.
        std::os::unix::fs::symlink(&outside, runtime.join("config.d")).unwrap();
        let mut sym_files = BTreeMap::new();
        sym_files.insert("config.d/evil.dae".to_owned(), b"x".to_vec());
        assert!(
            reconciler
                .apply(ApplyRequest {
                    source: "rpc".to_owned(),
                    files: sym_files,
                    extras_patch: None,
                    reload_core: true,
                    reload_oxidns: false,
                    health_timeout_ms: 50,
                })
                .await
                .is_err()
        );
        assert_eq!(backend.validate_count.load(Ordering::SeqCst), 0);
        assert!(!outside.join("evil.dae").exists());
        assert!(backend.state.lock().unwrap().seal_calls.is_empty());
        assert!(list_stage_entries(&runtime).is_empty());
    }

    #[tokio::test]
    async fn explicit_rollback_to_last_good_restores_snapshot() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        let store = Arc::new(ControlStore::open(&db_path).unwrap());
        let backend = MockBackend::default();
        let reconciler = Reconciler::new(Arc::clone(&store), runtime.clone(), backend.clone())
            .with_fast_health_timing(Duration::from_millis(10));

        let mut g1 = BTreeMap::new();
        g1.insert("config.dae".to_owned(), b"good-v1\n".to_vec());
        reconciler
            .apply(ApplyRequest {
                source: "panel".to_owned(),
                files: g1,
                extras_patch: None,
                reload_core: true,
                reload_oxidns: true,
                health_timeout_ms: 50,
            })
            .await
            .unwrap();

        // Simulate out-of-band drift.
        fs::write(runtime.join("config.dae"), b"drifted\n").unwrap();
        fs::create_dir_all(runtime.join("config.d")).unwrap();
        fs::write(runtime.join("config.d/extra.dae"), b"orphan\n").unwrap();

        let rb = reconciler.rollback_to_last_good("operator test").await.unwrap();
        assert_eq!(rb.generation, 1);
        assert_eq!(rb.status, "rolled_back");
        assert!(rb.rolled_back);
        assert_eq!(rb.error, None);
        assert_eq!(fs::read(runtime.join("config.dae")).unwrap(), b"good-v1\n");
        assert!(!runtime.join("config.d/extra.dae").exists());
    }

    #[tokio::test]
    async fn commit_failure_preserves_previous_snapshot_and_marks_failed() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        let store = Arc::new(ControlStore::open(&db_path).unwrap());
        let backend = MockBackend::default();
        let reconciler = Reconciler::new(Arc::clone(&store), runtime.clone(), backend.clone())
            .with_fast_health_timing(Duration::from_millis(10));

        let mut g1 = BTreeMap::new();
        g1.insert("config.dae".to_owned(), b"good-v1\n".to_vec());
        reconciler
            .apply(ApplyRequest {
                source: "panel".to_owned(),
                files: g1,
                extras_patch: None,
                reload_core: true,
                reload_oxidns: false,
                health_timeout_ms: 50,
            })
            .await
            .unwrap();
        assert!(runtime.join(".snapshots/gen-1/config.dae").is_file());

        backend.state.lock().unwrap().fail_seal_last_good =
            Some("disk full during vault promote".to_owned());
        let mut g2 = BTreeMap::new();
        g2.insert("config.dae".to_owned(), b"good-v2\n".to_vec());
        let err = reconciler
            .apply(ApplyRequest {
                source: "panel".to_owned(),
                files: g2,
                extras_patch: None,
                reload_core: true,
                reload_oxidns: false,
                health_timeout_ms: 50,
            })
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("disk full"));

        assert!(
            runtime.join(".snapshots/gen-1/config.dae").is_file(),
            "previous last_good snapshot must remain until commit succeeds"
        );
        assert!(
            !runtime.join(".snapshots/gen-2").exists(),
            "uncommitted snapshot gen-2 must be cleaned up"
        );
        assert_eq!(store.last_good_generation().unwrap(), Some(1));
        let (status2, err2) = generation_status(&db_path, 2);
        assert_eq!(status2, "failed");
        assert!(err2.as_deref().is_some_and(|e| e.contains("disk full")));
        let audits2 = audit_rows(&db_path, 2);
        assert_eq!(audits2.len(), 1);
        assert!(!audits2[0].0);
    }

    #[tokio::test]
    async fn rollback_filters_non_allowlisted_entries_from_vault_fallback() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        let store = Arc::new(ControlStore::open(&db_path).unwrap());
        let backend = MockBackend::default();
        let reconciler = Reconciler::new(Arc::clone(&store), runtime.clone(), backend.clone())
            .with_fast_health_timing(Duration::from_millis(10));

        let mut g1 = BTreeMap::new();
        g1.insert("config.dae".to_owned(), b"good-v1\n".to_vec());
        reconciler
            .apply(ApplyRequest {
                source: "panel".to_owned(),
                files: g1,
                extras_patch: None,
                reload_core: true,
                reload_oxidns: false,
                health_timeout_ms: 50,
            })
            .await
            .unwrap();

        // Simulate post-restart tmpfs with no `.snapshots/gen-1`.
        fs::remove_dir_all(runtime.join(".snapshots/gen-1")).unwrap();
        fs::write(runtime.join("config.dae"), b"corrupt\n").unwrap();

        let mut fallback = BTreeMap::new();
        fallback.insert("config.dae".to_owned(), b"good-v1\n".to_vec());
        fallback.insert("legacy/unlisted.txt".to_owned(), b"skip-me".to_vec());
        fallback.insert("../escape.dae".to_owned(), b"nope".to_vec());
        backend.state.lock().unwrap().last_good_vault_files = Some(fallback);

        let rb = reconciler
            .rollback_to_last_good("post-restart rollback")
            .await
            .unwrap();
        assert_eq!(rb.generation, 1);
        assert_eq!(rb.status, "rolled_back");
        assert!(rb.rolled_back);
        assert_eq!(rb.error, None);
        assert_eq!(fs::read(runtime.join("config.dae")).unwrap(), b"good-v1\n");
        assert!(!runtime.join("legacy/unlisted.txt").exists());
        assert!(!dir.path().join("escape.dae").exists());
    }

    #[tokio::test]
    async fn write_lock_serializes_concurrent_writer_against_apply() {
        use std::sync::atomic::AtomicBool;

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        let store = Arc::new(ControlStore::open(&db_path).unwrap());

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let backend = MockBackend {
            state: Arc::new(Mutex::new(MockState::default())),
            validate_count: Arc::new(AtomicUsize::new(0)),
            validate_gate: Some((Arc::clone(&entered), Arc::clone(&release))),
        };
        let reconciler = Arc::new(
            Reconciler::new(Arc::clone(&store), runtime.clone(), backend)
                .with_fast_health_timing(Duration::from_millis(10)),
        );

        let r_apply = Arc::clone(&reconciler);
        let apply_task = tokio::spawn(async move {
            let mut files = BTreeMap::new();
            files.insert("config.dae".to_owned(), b"v1\n".to_vec());
            r_apply
                .apply(ApplyRequest {
                    source: "panel".to_owned(),
                    files,
                    extras_patch: None,
                    reload_core: false,
                    reload_oxidns: false,
                    health_timeout_ms: 50,
                })
                .await
        });

        entered.notified().await;
        assert!(
            reconciler.try_lock_write().is_err(),
            "write_lock must be held during apply"
        );

        let acquired = Arc::new(AtomicBool::new(false));
        let acquired_c = Arc::clone(&acquired);
        let r_writer = Arc::clone(&reconciler);
        let writer_task = tokio::spawn(async move {
            let _g = r_writer.lock_write().await;
            acquired_c.store(true, Ordering::SeqCst);
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !acquired.load(Ordering::SeqCst),
            "concurrent writer must wait for apply write_lock"
        );

        release.notify_one();
        let outcome = apply_task.await.unwrap().unwrap();
        assert_eq!(outcome.status, "last_good");
        writer_task.await.unwrap();
        assert!(acquired.load(Ordering::SeqCst));
    }

    #[test]
    fn health_timeout_and_rpc_timeout_bounds() {
        assert_eq!(
            bounded_health_timeout(0, true),
            Duration::from_millis(DEFAULT_HEALTH_TIMEOUT_MS)
        );
        assert_eq!(
            bounded_health_timeout(100, true),
            Duration::from_millis(MIN_HEALTH_TIMEOUT_MS)
        );
        assert_eq!(
            bounded_health_timeout(99_999, true),
            Duration::from_millis(MAX_HEALTH_TIMEOUT_MS)
        );
        assert_eq!(CONTROL_APPLY_RPC_TIMEOUT, Duration::from_secs(60));
    }

    #[tokio::test]
    async fn health_gate_checks_only_affected_subsystems() {
        let dir = tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(runtime.join("oxidns")).unwrap();
        let db_path = dir.path().join("control.db");
        let store = Arc::new(ControlStore::open(&db_path).unwrap());

        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().unwrap();
            st.health_results.push_back(HealthStatus {
                control_generation: None,
                datapath_ready: false,
                dns_ok: false,
                detail: Some("core down".to_owned()),
            });
        }
        let backend = MockBackend {
            state: Arc::clone(&state),
            ..Default::default()
        };
        let reconciler = Reconciler::new(Arc::clone(&store), runtime.clone(), backend)
            .with_fast_health_timing(Duration::from_millis(5));

        // (a) Extras-only write skips probe_health entirely even when core and dns are down.
        let extras_out = reconciler
            .apply(ApplyRequest {
                source: "panel.updater_manifest".to_owned(),
                files: BTreeMap::new(),
                extras_patch: Some(json!({ "manifest_url": "https://example.com/release.json" })),
                reload_core: false,
                reload_oxidns: false,
                health_timeout_ms: 50,
            })
            .await
            .unwrap();
        assert_eq!(extras_out.status, "last_good");
        assert!(!extras_out.rolled_back);
        assert_eq!(state.lock().unwrap().probe_count, 0);

        // (b) DNS-only write succeeds when dns_ok=true and datapath_ready=false.
        {
            let mut st = state.lock().unwrap();
            st.health_results.clear();
            st.health_results.push_back(HealthStatus {
                control_generation: None,
                datapath_ready: false,
                dns_ok: true,
                detail: None,
            });
        }
        let mut dns_files = BTreeMap::new();
        dns_files.insert("oxidns/adguard_custom.txt".to_owned(), b"||ads.example^\n".to_vec());
        let dns_out = reconciler
            .apply(ApplyRequest {
                source: "panel.dns_rules".to_owned(),
                files: dns_files,
                extras_patch: None,
                reload_core: false,
                reload_oxidns: true,
                health_timeout_ms: 50,
            })
            .await
            .unwrap();
        assert_eq!(dns_out.status, "last_good");
        assert!(!dns_out.rolled_back);
        assert_eq!(state.lock().unwrap().probe_count, 1);
    }
}
