use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use super::store::{ControlStore, JobEvent, JobRecord, JobState};

pub const SUPPORTED_JOB_KINDS: &[&str] = &[
    "firmware.upgrade",
    "kernel.upgrade",
    "netbird.install",
    "netbird.connect",
    "dns.refresh_adblock",
    "dns.update_cn_ip",
    "nodes.sync_dualcore",
];

const INTERRUPTED_ERROR: &str = "interrupted_by_daemon_restart";
const ADBLOCK_SUBS_STATE_PATH: &str = "/var/lib/flit-panel/adblock-subs.json";
const GUARDIAN_TOKEN_PATH: &str = "/var/lib/flit/state/guardian.token";
const MAX_DEB_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ADBLOCK_BYTES: usize = 16 * 1024 * 1024;
const MAX_CNIP_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 64 * 1024;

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

#[cfg(test)]
pub(crate) type TestJobRunner = Arc<
    dyn Fn(
            Arc<ControlStore>,
            String,
            String,
            Value,
            watch::Receiver<bool>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value>> + Send>>
        + Send
        + Sync,
>;

enum JobOutcome {
    Finished(Value),
    /// Detached worker (e.g. `flit-upgrade-worker`) owns finishing and restarting `flitd`.
    Detached {
        result: Value,
        progress: u8,
        message: String,
    },
}

#[derive(Clone)]
pub struct JobManager {
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    cancels: Arc<Mutex<HashMap<String, watch::Sender<bool>>>>,
    #[cfg(test)]
    test_runner: Option<TestJobRunner>,
}

impl JobManager {
    pub fn new(store: Arc<ControlStore>, runtime_dir: PathBuf) -> Self {
        Self {
            store,
            runtime_dir,
            cancels: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            test_runner: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_runner(
        store: Arc<ControlStore>,
        runtime_dir: PathBuf,
        runner: TestJobRunner,
    ) -> Self {
        Self {
            store,
            runtime_dir,
            cancels: Arc::new(Mutex::new(HashMap::new())),
            test_runner: Some(runner),
        }
    }

    pub fn reconcile_interrupted_on_boot<F, G>(
        &self,
        probe_dpkg: F,
        probe_uname: G,
    ) -> Result<usize>
    where
        F: Fn() -> Option<String>,
        G: Fn() -> Option<String>,
    {
        let running = self.store.list_running_jobs()?;
        if running.is_empty() {
            return Ok(0);
        }
        let mut dpkg_cached: Option<Option<String>> = None;
        let mut uname_cached: Option<Option<String>> = None;

        for job in &running {
            match job.kind.as_str() {
                "firmware.upgrade" => {
                    let target = job
                        .payload
                        .get("target_version")
                        .or_else(|| job.result.as_ref().and_then(|r| r.get("target_version")))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let installed = dpkg_cached
                        .get_or_insert_with(|| probe_dpkg().map(|s| s.trim().to_owned()))
                        .as_deref();
                    match (target, installed) {
                        (Some(expected), Some(actual)) if actual == expected => {
                            let res = json!({
                                "target_version": expected,
                                "installed_version": actual,
                                "reconciled_on_boot": true,
                            });
                            self.store.update_job(
                                &job.id,
                                JobState::Succeeded,
                                100,
                                Some(&res),
                                None,
                            )?;
                            let _ = self.store.append_job_event(
                                &job.id,
                                &format!("reconciled on boot: flit-gateway {actual} installed"),
                                100,
                            );
                        }
                        _ => {
                            let err = match (target, installed) {
                                (Some(expected), Some(actual)) => format!(
                                    "firmware upgrade did not reach {expected} (installed: {actual})"
                                ),
                                (Some(expected), None) => format!(
                                    "firmware upgrade target {expected} could not be verified after restart"
                                ),
                                _ => INTERRUPTED_ERROR.to_owned(),
                            };
                            self.store.update_job(
                                &job.id,
                                JobState::Failed,
                                job.progress,
                                job.result.as_ref(),
                                Some(&err),
                            )?;
                            let _ = self.store.append_job_event(&job.id, &err, job.progress);
                        }
                    }
                }
                "kernel.upgrade" => {
                    let target = job
                        .payload
                        .get("target_kernel")
                        .or_else(|| job.result.as_ref().and_then(|r| r.get("target_kernel")))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let running_rel = uname_cached
                        .get_or_insert_with(|| probe_uname().map(|s| s.trim().to_owned()))
                        .as_deref();
                    match (target, running_rel) {
                        (Some(expected), Some(actual)) if actual.contains(expected) => {
                            let res = json!({
                                "target_kernel": expected,
                                "running_kernel": actual,
                                "reconciled_on_boot": true,
                            });
                            self.store.update_job(
                                &job.id,
                                JobState::Succeeded,
                                100,
                                Some(&res),
                                None,
                            )?;
                            let _ = self.store.append_job_event(
                                &job.id,
                                &format!("reconciled on boot: kernel {actual} active"),
                                100,
                            );
                        }
                        _ => {
                            let err = match (target, running_rel) {
                                (Some(expected), Some(actual)) => format!(
                                    "kernel upgrade did not boot into {expected} (running: {actual})"
                                ),
                                (Some(expected), None) => format!(
                                    "kernel upgrade target {expected} could not be verified after restart"
                                ),
                                _ => INTERRUPTED_ERROR.to_owned(),
                            };
                            self.store.update_job(
                                &job.id,
                                JobState::Failed,
                                job.progress,
                                job.result.as_ref(),
                                Some(&err),
                            )?;
                            let _ = self.store.append_job_event(&job.id, &err, job.progress);
                        }
                    }
                }
                _ => {
                    self.store.update_job(
                        &job.id,
                        JobState::Failed,
                        job.progress,
                        job.result.as_ref(),
                        Some(INTERRUPTED_ERROR),
                    )?;
                    let _ = self
                        .store
                        .append_job_event(&job.id, INTERRUPTED_ERROR, job.progress);
                }
            }
        }

        Ok(running.len())
    }

    pub async fn submit(&self, kind: &str, payload: Value) -> Result<JobRecord> {
        if !SUPPORTED_JOB_KINDS.contains(&kind) {
            bail!("unsupported job kind: {kind}");
        }

        let mut normalized = payload;
        if kind == "firmware.upgrade"
            && let Some(obj) = normalized.as_object_mut()
            && !obj.contains_key("deb_sha256")
            && let Some(sha) = obj.get("sha256").cloned()
        {
            obj.insert("deb_sha256".to_owned(), sha);
        }

        let job = self.store.create_job(kind, &normalized)?;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.cancels
            .lock()
            .expect("job cancels mutex poisoned")
            .insert(job.id.clone(), cancel_tx);

        let store = Arc::clone(&self.store);
        let runtime_dir = self.runtime_dir.clone();
        let cancels = Arc::clone(&self.cancels);
        let job_id = job.id.clone();
        let job_kind = job.kind.clone();
        #[cfg(test)]
        let test_runner = self.test_runner.clone();

        tokio::spawn(async move {
            if *cancel_rx.borrow() || is_job_cancelled(&store, &job_id) {
                cancels
                    .lock()
                    .expect("job cancels mutex poisoned")
                    .remove(&job_id);
                return;
            }
            let _ = store.update_job(&job_id, JobState::Running, 5, None, None);
            let _ = store.append_job_event(&job_id, &format!("started {job_kind}"), 5);

            let outcome = {
                #[cfg(test)]
                if let Some(runner) = test_runner {
                    runner(
                        Arc::clone(&store),
                        job_id.clone(),
                        job_kind.clone(),
                        normalized,
                        cancel_rx.clone(),
                    )
                    .await
                    .map(JobOutcome::Finished)
                } else {
                    execute_job(
                        Arc::clone(&store),
                        runtime_dir,
                        job_id.clone(),
                        job_kind.clone(),
                        normalized,
                        cancel_rx.clone(),
                    )
                    .await
                }
                #[cfg(not(test))]
                {
                    execute_job(
                        Arc::clone(&store),
                        runtime_dir,
                        job_id.clone(),
                        job_kind.clone(),
                        normalized,
                        cancel_rx.clone(),
                    )
                    .await
                }
            };

            cancels
                .lock()
                .expect("job cancels mutex poisoned")
                .remove(&job_id);

            if *cancel_rx.borrow() || is_job_cancelled(&store, &job_id) {
                return;
            }

            match outcome {
                Ok(JobOutcome::Finished(result)) => {
                    let _ = store.update_job(&job_id, JobState::Succeeded, 100, Some(&result), None);
                    let _ = store.append_job_event(&job_id, "completed", 100);
                }
                Ok(JobOutcome::Detached {
                    result,
                    progress,
                    message,
                }) => {
                    let _ = store.update_job(
                        &job_id,
                        JobState::Running,
                        progress,
                        Some(&result),
                        None,
                    );
                    let _ = store.append_job_event(&job_id, &message, progress);
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    let _ = store.update_job(&job_id, JobState::Failed, 100, None, Some(&msg));
                    let _ = store.append_job_event(&job_id, &format!("failed: {msg}"), 100);
                }
            }
        });

        Ok(job)
    }

    pub fn get(&self, job_id: &str, since_event_id: i64) -> Result<Option<(JobRecord, Vec<JobEvent>)>> {
        self.store.get_job(job_id, since_event_id)
    }

    pub fn list(&self, limit: usize) -> Result<Vec<JobRecord>> {
        self.store.list_jobs(limit)
    }

    pub fn cancel(&self, job_id: &str) -> Result<bool> {
        let Some((job, _)) = self.store.get_job(job_id, 0)? else {
            return Ok(false);
        };
        if !matches!(job.state, JobState::Queued | JobState::Running) {
            return Ok(false);
        }
        if let Some(tx) = self
            .cancels
            .lock()
            .expect("job cancels mutex poisoned")
            .remove(job_id)
        {
            let _ = tx.send(true);
        }
        self.store.update_job(
            job_id,
            JobState::Cancelled,
            job.progress,
            job.result.as_ref(),
            Some("cancelled"),
        )?;
        let _ = self
            .store
            .append_job_event(job_id, "cancelled by request", job.progress);
        Ok(true)
    }
}

pub fn probe_installed_firmware_version() -> Option<String> {
    let out = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "flit-gateway"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

pub fn probe_running_kernel_release() -> Option<String> {
    let out = Command::new("uname")
        .arg("-r")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

pub(crate) fn read_extras_with_defaults(runtime_dir: &Path) -> Value {
    let mut extras: Value = fs::read_to_string(runtime_dir.join("extras.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    if !extras.is_object() {
        extras = json!({});
    }
    if let Some(obj) = extras.as_object_mut()
        && !obj.contains_key("manifest_url")
    {
        obj.insert(
            "manifest_url".to_owned(),
            Value::String(crate::setup::DEFAULT_MANIFEST_URL.to_owned()),
        );
    }
    extras
}

fn is_job_cancelled(store: &ControlStore, job_id: &str) -> bool {
    store
        .get_job(job_id, 0)
        .ok()
        .flatten()
        .is_some_and(|(job, _)| job.state == JobState::Cancelled)
}

fn check_cancelled(cancel: &watch::Receiver<bool>) -> Result<()> {
    if *cancel.borrow() {
        bail!("cancelled");
    }
    Ok(())
}

fn current_deb_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    }
}

fn configured_manifest_url(runtime_dir: &Path, override_url: Option<&str>) -> String {
    if let Some(raw) = override_url {
        return raw.trim().to_owned();
    }
    read_extras_with_defaults(runtime_dir)
        .get("manifest_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned()
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .context("build http client")
}

async fn fetch_manifest_json(
    client: &reqwest::Client,
    runtime_dir: &Path,
    override_url: Option<&str>,
) -> Result<(String, Value)> {
    let raw = configured_manifest_url(runtime_dir, override_url);
    ensure!(!raw.is_empty(), "manifest_url is not configured");
    let valid = crate::panel::sysapi::validate_manifest_url(&raw)
        .map_err(|msg| anyhow::anyhow!("{msg}"))?;
    let resp = client
        .get(&valid)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .with_context(|| format!("fetch manifest {valid}"))?;
    ensure!(
        resp.status().is_success(),
        "manifest HTTP {}",
        resp.status()
    );
    let body = resp.json::<Value>().await.context("parse manifest json")?;
    Ok((valid, body))
}

async fn execute_job(
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    job_id: String,
    kind: String,
    payload: Value,
    cancel: watch::Receiver<bool>,
) -> Result<JobOutcome> {
    match kind.as_str() {
        "firmware.upgrade" => run_firmware_upgrade(store, runtime_dir, job_id, payload, cancel).await,
        "kernel.upgrade" => run_kernel_upgrade(store, runtime_dir, job_id, payload, cancel).await,
        "netbird.install" => run_netbird_install(store, runtime_dir, job_id, payload, cancel).await,
        "netbird.connect" => run_netbird_connect(store, job_id, payload, cancel).await,
        "dns.refresh_adblock" => {
            run_dns_refresh_adblock(store, runtime_dir, job_id, cancel).await
        }
        "dns.update_cn_ip" => run_dns_update_cn_ip(store, runtime_dir, job_id, cancel).await,
        "nodes.sync_dualcore" => run_nodes_sync_dualcore(store, job_id, cancel).await,
        other => bail!("unsupported job kind: {other}"),
    }
}

async fn run_firmware_upgrade(
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    job_id: String,
    payload: Value,
    cancel: watch::Receiver<bool>,
) -> Result<JobOutcome> {
    let explicit_deb = payload
        .get("deb_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut target_version = payload
        .get("target_version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut deb_sha256 = payload
        .get("deb_sha256")
        .or_else(|| payload.get("sha256"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let deb_path = if let Some(raw_path) = explicit_deb {
        let sha = deb_sha256
            .clone()
            .context("firmware.upgrade with deb_path requires deb_sha256")?;
        validate_sha256_hex(&sha)?;
        let path = PathBuf::from(&raw_path);
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect deb {raw_path}"))?;
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "deb must be a regular non-symlink file"
        );
        let canon = path.canonicalize()?;
        let allowed_uploads = Path::new(crate::upgrade::UPLOAD_DIR);
        let allowed_packages = Path::new(crate::upgrade::DIRECTORY);
        let in_allowed = [allowed_uploads, allowed_packages].iter().any(|base| {
            base.canonicalize()
                .is_ok_and(|cbase| canon.starts_with(cbase))
        });
        ensure!(
            in_allowed,
            "deb_path must live under allowed Flit upload or package directories"
        );
        if target_version.is_none() {
            let p_clone = canon.clone();
            target_version = tokio::task::spawn_blocking(move || read_deb_version(&p_clone))
                .await
                .ok()
                .flatten();
        }
        canon
    } else {
        let client = build_http_client(120)?;
        let override_manifest = payload.get("manifest_url").and_then(Value::as_str);
        let _ = store.append_job_event(&job_id, "fetching release manifest", 15);
        let (_, manifest) = fetch_manifest_json(&client, &runtime_dir, override_manifest).await?;
        check_cancelled(&cancel)?;

        let arch = current_deb_arch();
        let entry = &manifest["arch"][arch];
        let deb_url = entry["deb_url"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("manifest missing arch deb_url")?;
        let manifest_sha = entry["deb_sha256"]
            .as_str()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .context("manifest missing arch deb_sha256")?;
        crate::panel::sysapi::validate_manifest_url(deb_url)
            .map_err(|msg| anyhow::anyhow!("{msg}"))?;
        validate_sha256_hex(&manifest_sha)?;
        if target_version.is_none() {
            target_version = entry["version"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        deb_sha256 = Some(manifest_sha.clone());

        let _ = store.update_job(&job_id, JobState::Running, 30, None, None);
        let _ = store.append_job_event(&job_id, "downloading firmware package", 30);

        let upload_dir = Path::new(crate::upgrade::UPLOAD_DIR);
        fs::create_dir_all(upload_dir)?;
        let dest = upload_dir.join(format!("{}.deb", uuid::Uuid::new_v4()));
        download_verified_deb(&client, deb_url, &manifest_sha, &dest, true).await?;
        check_cancelled(&cancel)?;
        dest
    };

    let sha = deb_sha256.context("missing deb_sha256")?;
    let meta = json!({
        "unit": "flit-upgrade-worker",
        "target_version": target_version,
        "deb_sha256": sha,
    });
    // Persist target_version + deb_sha256 strictly before launching detached worker.
    store.update_job(&job_id, JobState::Running, 75, Some(&meta), None)?;
    let _ = store.append_job_event(
        &job_id,
        "launching detached flit-upgrade-worker",
        75,
    );
    check_cancelled(&cancel)?;

    let deb_for_worker = deb_path.clone();
    let sha_for_worker = sha.clone();
    tokio::task::spawn_blocking(move || {
        crate::upgrade::apply_detached(&deb_for_worker, &sha_for_worker)
    })
    .await??;

    Ok(JobOutcome::Detached {
        result: meta,
        progress: 85,
        message: "flit-upgrade-worker launched; awaiting restart reconciliation".to_owned(),
    })
}

async fn run_kernel_upgrade(
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    job_id: String,
    payload: Value,
    cancel: watch::Receiver<bool>,
) -> Result<JobOutcome> {
    let yes = payload.get("yes").and_then(Value::as_bool).unwrap_or(false);
    ensure!(yes, "kernel.upgrade requires yes=true");
    let reboot = payload
        .get("reboot")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let arch = current_deb_arch();

    let flavor_raw = payload
        .get("flavor")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let flavor = if flavor_raw.is_empty() {
        if arch == "amd64" {
            "xanmod"
        } else {
            "debian-backports"
        }
        .to_owned()
    } else {
        flavor_raw
    };
    let branch = match payload
        .get("branch")
        .and_then(Value::as_str)
        .unwrap_or("main")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" => "main".to_owned(),
        b => b.to_owned(),
    };
    let level_raw = payload
        .get("level")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase();
    let level = if level_raw.is_empty() || level_raw == "auto" {
        detect_psabi_level_from_proc().to_owned()
    } else {
        level_raw
    };

    ensure!(
        flavor != "xanmod" || cfg!(target_arch = "x86_64"),
        "XanMod kernels are only supported on amd64"
    );
    let package = resolve_kernel_package(&flavor, &branch, &level)?;

    let mut deb_url = payload
        .get("deb_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let mut deb_sha256 = payload
        .get("deb_sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if deb_url.is_empty() || deb_sha256.is_empty() {
        let client = build_http_client(15)?;
        let addon_key = format!("{flavor}-{branch}-{level}");
        if let Ok((_, manifest)) = fetch_manifest_json(&client, &runtime_dir, None).await {
            let entry = &manifest["addons"]["kernel"][arch][&addon_key];
            let u = entry["deb_url"].as_str().unwrap_or("").trim();
            let s = entry["deb_sha256"].as_str().unwrap_or("").trim();
            if !u.is_empty()
                && !s.is_empty()
                && crate::panel::sysapi::validate_manifest_url(u).is_ok()
                && validate_sha256_hex(s).is_ok()
            {
                deb_url = u.to_owned();
                deb_sha256 = s.to_ascii_lowercase();
            }
        }
    }

    check_cancelled(&cancel)?;
    if !deb_url.is_empty() && !deb_sha256.is_empty() {
        let _ = store.update_job(&job_id, JobState::Running, 30, None, None);
        let _ = store.append_job_event(&job_id, &format!("downloading {package} deb"), 30);
        let client = build_http_client(300)?;
        let dir = tempfile::Builder::new().prefix("flit-kernel-").tempdir()?;
        let deb_path = dir.path().join("kernel.deb");
        download_verified_deb(&client, &deb_url, &deb_sha256, &deb_path, false).await?;
        check_cancelled(&cancel)?;

        let _ = store.update_job(&job_id, JobState::Running, 70, None, None);
        let _ = store.append_job_event(&job_id, &format!("installing {package}"), 70);
        tokio::task::spawn_blocking(move || {
            let _keep_dir = dir;
            let mut apt = Command::new("/usr/bin/apt-get");
            apt.env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-y", "--no-install-recommends", "--no-remove"])
                .arg(&deb_path);
            checked_output(&mut apt, None).context("install kernel deb failed")
        })
        .await??;
    } else if flavor == "xanmod" {
        let _ = store.update_job(&job_id, JobState::Running, 30, None, None);
        let _ = store.append_job_event(&job_id, "configuring XanMod APT repository", 30);
        let pkg_clone = package.clone();
        tokio::task::spawn_blocking(move || {
            ensure_xanmod_repo(&pkg_clone)?;
            apt_install(&pkg_clone, false)
        })
        .await??;
    } else {
        let _ = store.update_job(&job_id, JobState::Running, 40, None, None);
        let _ = store.append_job_event(&job_id, &format!("installing {package}"), 40);
        let pkg_clone = package.clone();
        tokio::task::spawn_blocking(move || apt_install(&pkg_clone, true)).await??;
    }

    if reboot {
        let _ = store.append_job_event(&job_id, "scheduling host reboot", 95);
        tokio::task::spawn_blocking(|| {
            checked_output(
                Command::new("/usr/bin/systemctl").args(["--no-block", "reboot"]),
                None,
            )
        })
        .await??;
    }

    Ok(JobOutcome::Finished(json!({
        "package": package,
        "flavor": flavor,
        "branch": branch,
        "level": level,
        "reboot": reboot,
    })))
}

async fn run_netbird_install(
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    job_id: String,
    payload: Value,
    cancel: watch::Receiver<bool>,
) -> Result<JobOutcome> {
    if find_netbird_bin().is_some() {
        return Ok(JobOutcome::Finished(json!({
            "installed": true,
            "already_installed": true,
        })));
    }

    let mut deb_url = payload
        .get("deb_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let mut deb_sha256 = payload
        .get("deb_sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if deb_url.is_empty() || deb_sha256.is_empty() {
        let client = build_http_client(15)?;
        let arch = current_deb_arch();
        if let Ok((_, manifest)) = fetch_manifest_json(&client, &runtime_dir, None).await {
            let entry = &manifest["addons"]["netbird"][arch];
            let u = entry["deb_url"].as_str().unwrap_or("").trim();
            let s = entry["deb_sha256"].as_str().unwrap_or("").trim();
            if !u.is_empty()
                && !s.is_empty()
                && crate::panel::sysapi::validate_manifest_url(u).is_ok()
                && validate_sha256_hex(s).is_ok()
            {
                deb_url = u.to_owned();
                deb_sha256 = s.to_ascii_lowercase();
            }
        }
    }

    check_cancelled(&cancel)?;
    if !deb_url.is_empty() && !deb_sha256.is_empty() {
        let _ = store.update_job(&job_id, JobState::Running, 30, None, None);
        let _ = store.append_job_event(&job_id, "downloading NetBird deb", 30);
        let client = build_http_client(300)?;
        let dir = tempfile::Builder::new().prefix("flit-netbird-").tempdir()?;
        let deb_path = dir.path().join("netbird.deb");
        download_verified_deb(&client, &deb_url, &deb_sha256, &deb_path, false).await?;
        check_cancelled(&cancel)?;

        let _ = store.update_job(&job_id, JobState::Running, 70, None, None);
        let _ = store.append_job_event(&job_id, "installing NetBird deb", 70);
        tokio::task::spawn_blocking(move || {
            let _keep_dir = dir;
            let mut apt = Command::new("/usr/bin/apt-get");
            apt.env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-y", "--no-install-recommends", "--no-remove"])
                .arg(&deb_path);
            checked_output(&mut apt, None).context("install netbird deb failed")
        })
        .await??;
    } else {
        let _ = store.update_job(&job_id, JobState::Running, 35, None, None);
        let _ = store.append_job_event(&job_id, "configuring NetBird APT repository", 35);
        tokio::task::spawn_blocking(|| {
            ensure_netbird_repo()?;
            apt_install("netbird", false)
        })
        .await??;
    }

    tokio::task::spawn_blocking(|| {
        let has_unit = Command::new("/usr/bin/systemctl")
            .args(["cat", "netbird.service"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !has_unit && let Some(bin) = find_netbird_bin() {
            let _ = checked_output(Command::new(bin).args(["service", "install"]), None);
        }
        let _ = checked_output(
            Command::new("/usr/bin/systemctl").args(["enable", "--now", "netbird.service"]),
            None,
        );
    })
    .await?;

    Ok(JobOutcome::Finished(json!({ "installed": true })))
}

async fn run_netbird_connect(
    store: Arc<ControlStore>,
    job_id: String,
    payload: Value,
    cancel: watch::Receiver<bool>,
) -> Result<JobOutcome> {
    let action = payload
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("up")
        .trim()
        .to_ascii_lowercase();
    check_cancelled(&cancel)?;
    let bin = find_netbird_bin().context("NetBird binary not installed")?;

    match action.as_str() {
        "down" => {
            let _ = store.append_job_event(&job_id, "disconnecting NetBird", 50);
            tokio::task::spawn_blocking(move || checked_output(Command::new(bin).arg("down"), None))
                .await??;
            Ok(JobOutcome::Finished(json!({
                "action": "down",
                "connected": false,
            })))
        }
        "up" => {
            let mgmt_url = payload
                .get("management_url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let admin_url = payload
                .get("admin_url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let setup_key = payload
                .get("setup_key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let hostname = validate_nb_hostname(
                payload
                    .get("hostname")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            )?;
            let disable_dns = payload
                .get("disable_dns")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            let _ = store.append_job_event(&job_id, "connecting NetBird", 50);
            tokio::task::spawn_blocking(move || {
                let _ = Command::new("/usr/bin/systemctl")
                    .args(["start", "netbird.service"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let mut cmd = Command::new(bin);
                cmd.arg("up");
                for (flag, url) in [
                    ("--management-url", mgmt_url),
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
                        "expected HTTPS endpoint without credentials"
                    );
                    cmd.args([flag, parsed.as_str()]);
                }
                if !hostname.is_empty() {
                    cmd.args(["--hostname", &hostname]);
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
                )
            })
            .await??;

            Ok(JobOutcome::Finished(json!({
                "action": "up",
                "connected": true,
            })))
        }
        other => bail!("unsupported netbird.connect action: {other}"),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct AdblockSub {
    id: String,
    name: String,
    url: String,
    enabled: bool,
    rule_count: usize,
    updated_at: String,
    last_error: String,
}

async fn run_dns_refresh_adblock(
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    job_id: String,
    cancel: watch::Receiver<bool>,
) -> Result<JobOutcome> {
    let subs_path = Path::new(ADBLOCK_SUBS_STATE_PATH);
    let raw = match fs::read_to_string(subs_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(JobOutcome::Finished(json!({
                "ok": true,
                "subscriptions": [],
                "message": "no adblock subscriptions configured",
            })));
        }
        Err(e) => return Err(e).context("read adblock subscriptions state"),
    };
    let mut subs: Vec<AdblockSub> =
        serde_json::from_str(&raw).context("parse adblock subscriptions state")?;
    let client = build_http_client(45)?;
    let mut combined = String::new();
    let total = subs.iter().filter(|s| s.enabled).count().max(1);
    let mut done = 0usize;

    for sub in &mut subs {
        if !sub.enabled {
            continue;
        }
        check_cancelled(&cancel)?;
        let valid_url = validate_http_url(&sub.url)?;
        let pct = 10 + ((done * 65) / total) as u8;
        let _ = store.update_job(&job_id, JobState::Running, pct, None, None);
        let _ = store.append_job_event(
            &job_id,
            &format!("fetching subscription {}", if sub.name.is_empty() { &sub.id } else { &sub.name }),
            pct,
        );
        let bytes = download_bytes(&client, &valid_url, MAX_ADBLOCK_BYTES).await?;
        let text = std::str::from_utf8(&bytes).context("adblock subscription is not valid UTF-8")?;
        let cleaned = sanitize_adblock_rules(text);
        ensure!(!cleaned.trim().is_empty(), "subscription contains no valid rules");
        ensure!(
            combined.len() + cleaned.len() <= MAX_ADBLOCK_BYTES,
            "combined adblock rules exceed 16 MiB limit"
        );
        sub.rule_count = cleaned.lines().count();
        sub.updated_at = iso_now();
        sub.last_error.clear();
        combined.push_str(&cleaned);
        combined.push('\n');
        done += 1;
    }

    check_cancelled(&cancel)?;
    let target = runtime_dir.join("oxidns/adguard_subs.txt");
    let prev_rules = fs::read(&target).ok();
    write_file_atomic(&target, combined.as_bytes(), Some(0o644))?;

    let prev_subs = fs::read(subs_path).ok();
    let next_subs = serde_json::to_vec_pretty(&subs)?;
    if let Err(err) = write_file_atomic(subs_path, &next_subs, Some(0o644)) {
        restore_file(&target, prev_rules.as_deref());
        return Err(err);
    }

    let _ = store.update_job(&job_id, JobState::Running, 85, None, None);
    let _ = store.append_job_event(&job_id, "reloading oxidns", 85);
    if let Err(err) = reload_oxidns(&client).await {
        restore_file(&target, prev_rules.as_deref());
        restore_file(subs_path, prev_subs.as_deref());
        let _ = reload_oxidns(&client).await;
        return Err(err).context("oxidns reload failed; rolled back adblock rules");
    }

    maybe_seal_runtime(&runtime_dir);
    Ok(JobOutcome::Finished(json!({
        "ok": true,
        "subscriptions": subs,
        "rule_bytes": combined.len(),
    })))
}

async fn run_dns_update_cn_ip(
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    job_id: String,
    cancel: watch::Receiver<bool>,
) -> Result<JobOutcome> {
    let client = build_http_client(45)?;
    let mut candidates: Vec<(String, String)> = Vec::new();
    if let Ok((_, manifest)) = fetch_manifest_json(&client, &runtime_dir, None).await
        && let Some(url) = manifest["rules"]["cn_ip"]["url"]
            .as_str()
            .filter(|s| !s.is_empty())
        && crate::panel::sysapi::validate_manifest_url(url).is_ok()
    {
        let sha_url = manifest["rules"]["cn_ip"]["sha256_url"]
            .as_str()
            .filter(|s| !s.is_empty() && crate::panel::sysapi::validate_manifest_url(s).is_ok())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{url}.sha256sum"));
        candidates.push((url.to_owned(), sha_url));
    }
    for url in [
        "https://gcore.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute",
        "https://cdn.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute",
        "https://fastly.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute",
        "https://raw.githubusercontent.com/jacyl4/chnroute/main/IPchnroute",
    ] {
        candidates.push((url.to_owned(), format!("{url}.sha256sum")));
    }

    let mut fetched: Option<(String, Vec<u8>, usize, String)> = None;
    let mut saw_invalid = false;
    for (url, sha_url) in candidates {
        check_cancelled(&cancel)?;
        let _ = store.append_job_event(&job_id, &format!("trying {url}"), 25);
        let (Ok(bytes), Ok(checksum)) = tokio::join!(
            download_bytes(&client, &url, MAX_CNIP_BYTES),
            download_bytes(&client, &sha_url, MAX_CHECKSUM_BYTES)
        ) else {
            continue;
        };
        if let Some((count, digest)) = validate_cn_ip(&bytes, &checksum) {
            fetched = Some((url, bytes, count, digest));
            break;
        }
        saw_invalid = true;
    }

    let Some((url, bytes, count, digest)) = fetched else {
        if saw_invalid {
            bail!("CN IP checksum or CIDR validation failed");
        }
        bail!("failed to download CN IP list from all mirrors");
    };

    check_cancelled(&cancel)?;
    let target = runtime_dir.join("oxidns/cn_ip.txt");
    let current = fs::read(&target).unwrap_or_default();
    let changed = current != bytes;
    if changed {
        let _ = store.update_job(&job_id, JobState::Running, 80, None, None);
        let _ = store.append_job_event(&job_id, "writing cn_ip.txt and reloading oxidns", 80);
        let prev = (!current.is_empty()).then_some(current);
        write_file_atomic(&target, &bytes, Some(0o644))?;
        if let Err(err) = reload_oxidns(&client).await {
            restore_file(&target, prev.as_deref());
            let _ = reload_oxidns(&client).await;
            return Err(err).context("oxidns reload failed; rolled back cn_ip.txt");
        }
        maybe_seal_runtime(&runtime_dir);
    }

    Ok(JobOutcome::Finished(json!({
        "ok": true,
        "updated": changed,
        "unchanged": !changed,
        "restarted": changed,
        "entry_count": count,
        "sha256": digest,
        "size_bytes": bytes.len(),
        "source_url": url,
    })))
}

async fn run_nodes_sync_dualcore(
    store: Arc<ControlStore>,
    job_id: String,
    cancel: watch::Receiver<bool>,
) -> Result<JobOutcome> {
    check_cancelled(&cancel)?;
    let _ = store.append_job_event(&job_id, "triggering flit-core reload", 40);
    let client = build_http_client(15)?;
    let mut req = client
        .post("http://127.0.0.1:9527/api/v1/operations/reload")
        .json(&json!({}));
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
    Ok(JobOutcome::Finished(json!({
        "ok": true,
        "summary": "已同步双核节点配置",
    })))
}

fn validate_sha256_hex(raw: &str) -> Result<()> {
    let s = raw.trim();
    ensure!(
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid sha256 digest"
    );
    Ok(())
}

fn validate_http_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed).context("invalid subscription URL")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some(),
        "subscription URL must use http:// or https://"
    );
    Ok(parsed.to_string())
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

fn resolve_kernel_package(flavor: &str, branch: &str, level: &str) -> Result<String> {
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
        "invalid kernel flavor or psABI level"
    );
    let prefix = match branch {
        "main" => "",
        "lts" => "lts-",
        "edge" => "edge-",
        _ => bail!("invalid xanmod branch"),
    };
    Ok(format!("linux-xanmod-{prefix}x64{level}"))
}

fn detect_psabi_level_from_proc() -> &'static str {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    const V2: &[&str] = &["cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3"];
    const V3: &[&str] = &[
        "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "movbe", "xsave",
    ];
    const V4: &[&str] = &["avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"];
    let flags: Vec<String> = cpuinfo
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("flags").then_some(v)
        })
        .flat_map(|v| v.split_whitespace().map(str::to_ascii_lowercase))
        .collect();
    if flags.is_empty() {
        return "v3";
    }
    let has = |req: &[&str]| req.iter().all(|f| flags.iter().any(|got| got == f));
    if !has(V2) {
        "v1"
    } else if !has(V3) {
        "v2"
    } else if !has(V4) {
        "v3"
    } else {
        "v4"
    }
}

fn find_netbird_bin() -> Option<&'static str> {
    ["/usr/bin/netbird", "/usr/local/bin/netbird"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
}

fn read_deb_version(path: &Path) -> Option<String> {
    let out = Command::new("dpkg-deb")
        .arg("--field")
        .arg(path)
        .arg("Version")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!v.is_empty()).then_some(v)
}

fn apt_install(package: &str, backports: bool) -> Result<()> {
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

fn detect_debian_codename() -> String {
    let raw = fs::read_to_string("/etc/os-release").unwrap_or_default();
    for line in raw.lines() {
        if let Some(rest) = line.trim().strip_prefix("VERSION_CODENAME=") {
            let val = rest.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty()
                && val
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return val.to_owned();
            }
        }
    }
    "trixie".to_owned()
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
    write_file_atomic(
        Path::new("/usr/share/keyrings/xanmod-archive-keyring.asc"),
        &key_bytes,
        Some(0o644),
    )?;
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
    write_file_atomic(
        Path::new("/etc/apt/sources.list.d/xanmod-release.list"),
        list_line.as_bytes(),
        Some(0o644),
    )?;
    let mut update = Command::new("/usr/bin/apt-get");
    update.env("DEBIAN_FRONTEND", "noninteractive").arg("update");
    checked_output(&mut update, None).context("apt-get update for XanMod repo failed")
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
        .args([
            "-fsSL",
            "--max-time",
            "20",
            "https://pkgs.netbird.io/debian/public.key",
        ])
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
    write_file_atomic(
        Path::new("/usr/share/keyrings/netbird.asc"),
        &key_out.stdout,
        Some(0o644),
    )?;
    let list_line =
        "deb [signed-by=/usr/share/keyrings/netbird.asc] https://pkgs.netbird.io/debian stable main\n";
    write_file_atomic(
        Path::new("/etc/apt/sources.list.d/netbird.list"),
        list_line.as_bytes(),
        Some(0o644),
    )?;
    let mut update = Command::new("/usr/bin/apt-get");
    update.env("DEBIAN_FRONTEND", "noninteractive").arg("update");
    checked_output(&mut update, None).context("apt-get update for NetBird repo failed")
}

async fn download_verified_deb(
    client: &reqwest::Client,
    url: &str,
    expected_sha256: &str,
    dest: &Path,
    check_ar_magic: bool,
) -> Result<()> {
    crate::panel::sysapi::validate_manifest_url(url).map_err(|msg| anyhow::anyhow!("{msg}"))?;
    let mut resp = client
        .get(url)
        .timeout(Duration::from_secs(300))
        .send()
        .await
        .with_context(|| format!("download {url}"))?;
    ensure!(resp.status().is_success(), "download HTTP {}", resp.status());
    ensure!(
        resp.content_length()
            .is_none_or(|len| len <= MAX_DEB_BYTES),
        "deb exceeds 128 MiB limit"
    );
    let mut file = File::create(dest)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut head = Vec::with_capacity(8);
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                total += chunk.len() as u64;
                if total > MAX_DEB_BYTES {
                    let _ = fs::remove_file(dest);
                    bail!("deb exceeds 128 MiB limit");
                }
                if check_ar_magic && head.len() < 8 {
                    let need = 8 - head.len();
                    head.extend_from_slice(&chunk[..chunk.len().min(need)]);
                }
                hasher.update(&chunk);
                if let Err(err) = file.write_all(&chunk) {
                    let _ = fs::remove_file(dest);
                    return Err(err.into());
                }
            }
            Ok(None) => break,
            Err(err) => {
                let _ = fs::remove_file(dest);
                return Err(err).context("read deb download stream");
            }
        }
    }
    if let Err(err) = file.flush().and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(dest);
        return Err(err.into());
    }
    if check_ar_magic && head.as_slice() != b"!<arch>\n" {
        let _ = fs::remove_file(dest);
        bail!("downloaded file is not a valid Debian archive");
    }
    let actual = format!("{:x}", hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(dest);
        bail!("deb SHA-256 mismatch (expected {expected_sha256}, got {actual})");
    }
    Ok(())
}

async fn download_bytes(client: &reqwest::Client, url: &str, limit: usize) -> Result<Vec<u8>> {
    let mut resp = client
        .get(url)
        .timeout(Duration::from_secs(45))
        .send()
        .await
        .with_context(|| format!("download {url}"))?;
    ensure!(resp.status().is_success(), "HTTP {}", resp.status());
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(out.len() + chunk.len() <= limit, "download exceeds size limit");
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn sanitize_adblock_rules(body: &str) -> String {
    let mut out = String::new();
    for line in body.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('!') || t.starts_with('#') || t.starts_with('[') {
            continue;
        }
        if t.len() <= 512 && !t.chars().any(char::is_control) {
            out.push_str(t);
            out.push('\n');
        }
    }
    out
}

fn validate_cn_ip(bytes: &[u8], checksum: &[u8]) -> Option<(usize, String)> {
    let digest = format!("{:x}", Sha256::digest(bytes));
    if !std::str::from_utf8(checksum)
        .ok()?
        .split_whitespace()
        .next()?
        .eq_ignore_ascii_case(&digest)
    {
        return None;
    }
    let mut count = 0usize;
    for line in std::str::from_utf8(bytes)
        .ok()?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (ip, bits) = line.split_once('/')?;
        ip.parse::<Ipv4Addr>().ok()?;
        if !(1..=32).contains(&bits.parse::<u8>().ok()?) {
            return None;
        }
        count += 1;
    }
    (count >= 100).then_some((count, digest))
}

async fn reload_oxidns(client: &reqwest::Client) -> Result<()> {
    let before: Value = client
        .get("http://127.0.0.1:9099/api/reload/status")
        .timeout(Duration::from_secs(5))
        .send()
        .await?
        .json()
        .await
        .unwrap_or(Value::Null);
    let resp = client
        .post("http://127.0.0.1:9099/api/reload")
        .timeout(Duration::from_secs(5))
        .send()
        .await?;
    ensure!(
        resp.status().is_success(),
        "oxidns /api/reload HTTP {}",
        resp.status()
    );
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let Ok(r) = client
                .get("http://127.0.0.1:9099/api/reload/status")
                .timeout(Duration::from_secs(5))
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
    .context("oxidns reload status timed out")?
}

fn write_file_atomic(dest: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dest.parent().unwrap_or(Path::new(".")))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(m));
    }
    tmp.persist(dest).map_err(|e| e.error)?;
    Ok(())
}

fn restore_file(dest: &Path, previous: Option<&[u8]>) {
    match previous {
        Some(bytes) => {
            let _ = write_file_atomic(dest, bytes, Some(0o644));
        }
        None => {
            let _ = fs::remove_file(dest);
        }
    }
}

fn maybe_seal_runtime(runtime_dir: &Path) {
    if runtime_dir == Path::new(super::super::RUNTIME_DIR)
        && Path::new(super::super::VAULT_PATH).exists()
    {
        let _ = super::super::rpc::seal_runtime_to_vault(runtime_dir);
    }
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

fn iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde_json::json;
    use tempfile::tempdir;
    use tokio::sync::{Notify, mpsc, watch};

    use crate::daemon::control::{ControlStore, JobState};
    use crate::daemon::rpc::{RpcContext, bind_socket, serve};

    #[tokio::test]
    async fn duplicate_concurrent_job_returns_conflict() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let gate = Arc::new(Notify::new());
        let gate_bg = Arc::clone(&gate);

        let manager = JobManager::with_test_runner(
            Arc::clone(&store),
            dir.path().to_path_buf(),
            Arc::new(move |_store, _id, _kind, _payload, mut cancel| {
                let gate = Arc::clone(&gate_bg);
                Box::pin(async move {
                    tokio::select! {
                        _ = gate.notified() => Ok(json!({"done": true})),
                        _ = cancel.changed() => anyhow::bail!("cancelled"),
                    }
                })
            }),
        );

        let (r1, r2) = tokio::join!(
            manager.submit("kernel.upgrade", json!({"target_kernel": "7.3.10", "yes": true})),
            manager.submit("kernel.upgrade", json!({"target_kernel": "7.3.11", "yes": true})),
        );

        let (ok, err) = match (r1, r2) {
            (Ok(a), Err(b)) => (a, b),
            (Err(b), Ok(a)) => (a, b),
            other => panic!("expected exactly one Ok and one Err, got: {other:?}"),
        };
        assert_eq!(ok.kind, "kernel.upgrade");
        assert!(
            err.to_string().contains("already running"),
            "unexpected conflict error: {err:#}"
        );

        gate.notify_waiters();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    #[test]
    fn reconcile_interrupted_jobs_on_boot() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());

        let fw = store
            .create_job(
                "firmware.upgrade",
                &json!({"target_version": "0.1.0~alpha.2-49", "deb_sha256": "abc"}),
            )
            .unwrap();
        store
            .update_job(&fw.id, JobState::Running, 80, None, None)
            .unwrap();

        let kern = store
            .create_job("kernel.upgrade", &json!({"target_kernel": "7.3.10"}))
            .unwrap();
        store
            .update_job(&kern.id, JobState::Running, 60, None, None)
            .unwrap();

        let dns = store.create_job("dns.refresh_adblock", &json!({})).unwrap();
        store
            .update_job(&dns.id, JobState::Running, 40, None, None)
            .unwrap();

        let manager = JobManager::new(Arc::clone(&store), dir.path().to_path_buf());
        let count = manager
            .reconcile_interrupted_on_boot(
                || Some("0.1.0~alpha.2-49".to_owned()),
                || Some("6.12.0".to_owned()),
            )
            .unwrap();
        assert_eq!(count, 3);

        let (fw_after, _) = store.get_job(&fw.id, 0).unwrap().unwrap();
        assert_eq!(fw_after.state, JobState::Succeeded);
        assert_eq!(fw_after.progress, 100);

        let (kern_after, _) = store.get_job(&kern.id, 0).unwrap().unwrap();
        assert_eq!(kern_after.state, JobState::Failed);

        let (dns_after, _) = store.get_job(&dns.id, 0).unwrap().unwrap();
        assert_eq!(dns_after.state, JobState::Failed);
        assert_eq!(
            dns_after.error.as_deref(),
            Some("interrupted_by_daemon_restart")
        );
    }

    #[tokio::test]
    async fn unknown_job_kind_rejected() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let manager = JobManager::new(store, dir.path().to_path_buf());
        let err = manager.submit("evil.exec", json!({})).await.unwrap_err();
        assert!(
            err.to_string().contains("unsupported job kind"),
            "unexpected error: {err:#}"
        );
        assert!(!SUPPORTED_JOB_KINDS.contains(&"evil.exec"));
    }

    #[tokio::test]
    async fn rpc_job_submit_get_list_cancel_and_control_state() {
        let dir = tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());

        let g1 = store.next_generation("test", "hash-1").unwrap();
        store.set_generation_status(g1, "last_good", None).unwrap();
        store
            .save_observed(&json!({"control_generation": 1, "qdisc_mode": "cake"}))
            .unwrap();

        let jobs = Arc::new(JobManager::with_test_runner(
            Arc::clone(&store),
            runtime.clone(),
            Arc::new(|store, id, _kind, _payload, mut cancel| {
                Box::pin(async move {
                    let _ = store.append_job_event(&id, "working", 25);
                    let _ = cancel.changed().await;
                    anyhow::bail!("cancelled")
                })
            }),
        ));

        let sock = dir.path().join("supervisor.sock");
        let listener = bind_socket(&sock).unwrap();
        let (seal_tx, _seal_rx) = mpsc::channel(4);
        let (restart_tx, _restart_rx) = mpsc::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = RpcContext {
            runtime_dir: runtime.clone(),
            children: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            seal_tx,
            restart_tx,
            extras_lock: Arc::new(Mutex::new(())),
            control_store: Arc::clone(&store),
            jobs: Arc::clone(&jobs),
        };
        let srv = tokio::spawn(serve(listener, ctx, shutdown_rx));

        // 1. control.state backfills manifest_url when absent in extras.json.
        let sock_s1 = sock.clone();
        let state1 = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_s1, "control.state", json!({}))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(state1["last_good_generation"], 1);
        assert_eq!(state1["observed"]["qdisc_mode"], "cake");
        assert_eq!(
            state1["defaults"]["manifest_url"],
            crate::setup::DEFAULT_MANIFEST_URL
        );

        // Explicit empty manifest_url in extras.json stays disabled.
        std::fs::write(runtime.join("extras.json"), r#"{"manifest_url":""}"#).unwrap();
        let sock_s2 = sock.clone();
        let state2 = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_s2, "control.state", json!({}))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(state2["defaults"]["manifest_url"], "");

        // 2. job.submit
        let sock_sub = sock.clone();
        let submitted = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_sub,
                "job.submit",
                json!({"kind": "dns.refresh_adblock", "payload": {}}),
            )
        })
        .await
        .unwrap()
        .unwrap();
        let job_id = submitted["id"].as_str().unwrap().to_owned();
        assert_eq!(submitted["kind"], "dns.refresh_adblock");

        // Wait briefly for the test runner to append its event.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 3. control.state sees active job
        let sock_s3 = sock.clone();
        let state3 = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_s3, "control.state", json!({}))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(state3["active_jobs"].as_array().unwrap().len(), 1);
        assert_eq!(state3["active_jobs"][0]["id"], job_id);

        // 4. job.get
        let sock_get = sock.clone();
        let job_id_get = job_id.clone();
        let got = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_get,
                "job.get",
                json!({"job_id": job_id_get, "since_event_id": 0}),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got["job"]["id"], job_id);
        assert!(!got["events"].as_array().unwrap().is_empty());

        // 5. job.list
        let sock_list = sock.clone();
        let listed = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(&sock_list, "job.list", json!({"limit": 10}))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(listed["jobs"].as_array().unwrap().len(), 1);
        assert_eq!(listed["jobs"][0]["id"], job_id);

        // 6. job.cancel
        let sock_cancel = sock.clone();
        let job_id_cancel = job_id.clone();
        let cancelled = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_cancel,
                "job.cancel",
                json!({"job_id": job_id_cancel}),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(cancelled["cancelled"], true);

        let sock_get2 = sock.clone();
        let job_id_get2 = job_id.clone();
        let got2 = tokio::task::spawn_blocking(move || {
            flit_config::supervisor::call(
                &sock_get2,
                "job.get",
                json!({"job_id": job_id_get2, "since_event_id": 0}),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got2["job"]["state"], "cancelled");

        let _ = shutdown_tx.send(true);
        let _ = srv.await;
    }
}
