use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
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

struct CancelEntry {
    tx: watch::Sender<bool>,
    /// True once `firmware.upgrade` has committed to launching detached `flit-upgrade-worker`.
    committing: bool,
}

type CancelMap = Arc<Mutex<HashMap<String, CancelEntry>>>;

#[derive(Clone)]
pub struct JobManager {
    store: Arc<ControlStore>,
    runtime_dir: PathBuf,
    cancels: CancelMap,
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

        let mut raw_payload = payload;
        if kind == "firmware.upgrade"
            && let Some(obj) = raw_payload.as_object_mut()
            && !obj.contains_key("deb_sha256")
            && let Some(sha) = obj.get("sha256").cloned()
        {
            obj.insert("deb_sha256".to_owned(), sha);
        }

        let secret_to_redact = if kind == "netbird.connect" {
            raw_payload
                .get("setup_key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        } else {
            None
        };
        let persisted_payload = sanitize_payload_for_storage(kind, &raw_payload);

        if kind == "firmware.upgrade" {
            let _ = self.reconcile_stale_detached_firmware();
        }
        let job = self.store.create_job(kind, &persisted_payload)?;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.cancels
            .lock()
            .expect("job cancels mutex poisoned")
            .insert(
                job.id.clone(),
                CancelEntry {
                    tx: cancel_tx,
                    committing: false,
                },
            );

        let store = Arc::clone(&self.store);
        let runtime_dir = self.runtime_dir.clone();
        let cancels = Arc::clone(&self.cancels);
        let job_id = job.id.clone();
        let job_kind = job.kind.clone();
        #[cfg(test)]
        let test_runner = self.test_runner.clone();

        tokio::spawn(async move {
            let store_inner = Arc::clone(&store);
            let cancels_inner = Arc::clone(&cancels);
            let job_id_inner = job_id.clone();
            let job_kind_inner = job_kind.clone();
            let cancel_rx_inner = cancel_rx.clone();

            let runner_handle = tokio::spawn(async move {
                if *cancel_rx_inner.borrow() {
                    return Err(anyhow::anyhow!("cancelled"));
                }
                let _ = store_inner.update_job(&job_id_inner, JobState::Running, 5, None, None);
                let _ = store_inner.append_job_event(
                    &job_id_inner,
                    &format!("started {job_kind_inner}"),
                    5,
                );

                #[cfg(test)]
                if let Some(runner) = test_runner {
                    return runner(
                        store_inner,
                        job_id_inner,
                        job_kind_inner,
                        raw_payload,
                        cancel_rx_inner,
                    )
                    .await
                    .map(JobOutcome::Finished);
                }

                execute_job(
                    store_inner,
                    runtime_dir,
                    cancels_inner,
                    job_id_inner,
                    job_kind_inner,
                    raw_payload,
                    cancel_rx_inner,
                )
                .await
            });

            let joined = runner_handle.await;

            cancels
                .lock()
                .expect("job cancels mutex poisoned")
                .remove(&job_id);

            let cancel_requested = *cancel_rx.borrow();
            match joined {
                Ok(Ok(JobOutcome::Finished(result))) => {
                    if cancel_requested {
                        let _ = store.update_job(
                            &job_id,
                            JobState::Cancelled,
                            100,
                            None,
                            Some("cancelled"),
                        );
                        let _ = store.append_job_event(&job_id, "cancelled", 100);
                    } else {
                        let _ = store.update_job(
                            &job_id,
                            JobState::Succeeded,
                            100,
                            Some(&result),
                            None,
                        );
                        let _ = store.append_job_event(&job_id, "completed", 100);
                    }
                }
                Ok(Ok(JobOutcome::Detached {
                    result,
                    progress,
                    message,
                })) => {
                    let _ = store.update_job(
                        &job_id,
                        JobState::Running,
                        progress,
                        Some(&result),
                        None,
                    );
                    let _ = store.append_job_event(&job_id, &message, progress);
                }
                Ok(Err(err)) => {
                    if cancel_requested {
                        let prev_progress = store
                            .get_job(&job_id, 0)
                            .ok()
                            .flatten()
                            .map(|(j, _)| j.progress)
                            .unwrap_or(0);
                        let _ = store.update_job(
                            &job_id,
                            JobState::Cancelled,
                            prev_progress,
                            None,
                            Some("cancelled"),
                        );
                        let _ = store.append_job_event(&job_id, "cancelled", prev_progress);
                    } else {
                        let msg = redact_secret(&format!("{err:#}"), secret_to_redact.as_deref());
                        let _ =
                            store.update_job(&job_id, JobState::Failed, 100, None, Some(&msg));
                        let _ = store.append_job_event(&job_id, &format!("failed: {msg}"), 100);
                    }
                }
                Err(join_err) => {
                    let msg = if join_err.is_panic() {
                        "job task panicked".to_owned()
                    } else {
                        format!("job task aborted: {join_err}")
                    };
                    let _ = store.update_job(&job_id, JobState::Failed, 100, None, Some(&msg));
                    let _ = store.append_job_event(&job_id, &format!("failed: {msg}"), 100);
                }
            }
        });

        Ok(job)
    }

    pub fn reconcile_stale_detached_firmware_with<F, G>(
        &self,
        min_age_secs: i64,
        is_worker_active: F,
        probe_dpkg: G,
    ) -> Result<usize>
    where
        F: Fn() -> bool,
        G: Fn() -> Option<String>,
    {
        let running = self.store.list_running_jobs()?;
        let mut reconciled = 0usize;
        for job in running {
            if job.kind != "firmware.upgrade" || job.progress < 75 {
                continue;
            }
            let in_process = self
                .cancels
                .lock()
                .expect("job cancels mutex poisoned")
                .contains_key(&job.id);
            if in_process {
                continue;
            }
            let age_secs = self.store.job_age_secs(&job.id)?.unwrap_or(0);
            if age_secs < min_age_secs {
                continue;
            }
            if is_worker_active() {
                continue;
            }
            let target = job
                .result
                .as_ref()
                .and_then(|r| r.get("target_version"))
                .or_else(|| job.payload.get("target_version"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let installed = probe_dpkg().map(|s| s.trim().to_owned());
            match (target, installed.as_deref()) {
                (Some(expected), Some(actual)) if actual == expected => {
                    let res = json!({
                        "target_version": expected,
                        "installed_version": actual,
                        "reconciled_after_worker_exit": true,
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
                        &format!("reconciled after worker exit: flit-gateway {actual} installed"),
                        100,
                    );
                }
                _ => {
                    let err = read_last_upgrade_failure_reason()
                        .unwrap_or_else(|| {
                            "flit-upgrade-worker exited without restarting flitd".to_owned()
                        });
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
            reconciled += 1;
        }
        Ok(reconciled)
    }

    pub fn reconcile_stale_detached_firmware(&self) -> Result<usize> {
        self.reconcile_stale_detached_firmware_with(
            5,
            is_upgrade_worker_active,
            probe_installed_firmware_version,
        )
    }

    pub fn get(&self, job_id: &str, since_event_id: i64) -> Result<Option<(JobRecord, Vec<JobEvent>)>> {
        let fetched = self.store.get_job(job_id, since_event_id)?;
        if let Some((ref job, _)) = fetched
            && job.kind == "firmware.upgrade"
            && matches!(job.state, JobState::Running)
            && job.progress >= 75
            && self.reconcile_stale_detached_firmware().unwrap_or(0) > 0
        {
            return self.store.get_job(job_id, since_event_id);
        }
        Ok(fetched)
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
        let signaled = {
            let guard = self.cancels.lock().expect("job cancels mutex poisoned");
            let Some(entry) = guard.get(job_id) else {
                return Ok(false);
            };
            if entry.committing {
                return Ok(false);
            }
            let _ = entry.tx.send(true);
            true
        };
        if signaled {
            // Keep state in Queued/Running so single-flight stays held until the worker exits.
            let _ = self
                .store
                .append_job_event(job_id, "cancellation requested", job.progress);
        }
        Ok(signaled)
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

fn sanitize_payload_for_storage(kind: &str, payload: &Value) -> Value {
    let mut sanitized = payload.clone();
    if kind == "netbird.connect"
        && let Some(obj) = sanitized.as_object_mut()
    {
        let had_key = obj
            .remove("setup_key")
            .and_then(|v| v.as_str().map(|s| !s.trim().is_empty()))
            .unwrap_or(false);
        if had_key {
            obj.insert("setup_key_configured".to_owned(), Value::Bool(true));
        }
    }
    sanitized
}

fn try_enter_commit(cancels: &CancelMap, job_id: &str, cancel: &watch::Receiver<bool>) -> bool {
    let mut guard = cancels.lock().expect("job cancels mutex poisoned");
    if *cancel.borrow() {
        return false;
    }
    let Some(entry) = guard.get_mut(job_id) else {
        return false;
    };
    if *cancel.borrow() {
        return false;
    }
    entry.committing = true;
    true
}

fn redact_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(s) if !s.is_empty() => text.replace(s, "[REDACTED]"),
        _ => text.to_owned(),
    }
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

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
}

fn validate_redirect_url(url: &reqwest::Url) -> Result<()> {
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "URL credentials forbidden"
    );
    let scheme = url.scheme();
    ensure!(
        matches!(scheme, "http" | "https"),
        "URL scheme must be http or https"
    );
    let Some(raw_host) = url.host_str() else {
        bail!("URL missing host");
    };
    let host_unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    if let Ok(ip) = host_unbracketed.parse::<Ipv4Addr>() {
        ensure!(!is_forbidden_ipv4(ip), "forbidden target IPv4 address: {ip}");
        if scheme == "http" {
            ensure!(
                ip.is_private(),
                "HTTP is allowed only for private RFC1918 IPv4 hosts"
            );
        }
    } else if let Ok(ip) = host_unbracketed.parse::<Ipv6Addr>() {
        if let Some(mapped) = ip.to_ipv4_mapped() {
            ensure!(
                !is_forbidden_ipv4(mapped),
                "forbidden mapped target IPv4 address: {mapped}"
            );
            if scheme == "http" {
                ensure!(
                    mapped.is_private(),
                    "HTTP is allowed only for private RFC1918 IPv4 hosts"
                );
            }
        } else {
            let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
            ensure!(
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !is_link_local,
                "forbidden target IPv6 address: {ip}"
            );
            ensure!(
                scheme == "https",
                "HTTP is allowed only for private RFC1918 IPv4 hosts"
            );
        }
    } else {
        let lower = host_unbracketed.to_ascii_lowercase();
        ensure!(
            lower != "localhost" && !lower.ends_with(".localhost"),
            "localhost target forbidden"
        );
        ensure!(
            scheme == "https",
            "public or hostname HTTP URLs are forbidden; use https://"
        );
    }
    Ok(())
}

fn validate_external_url(raw: &str) -> Result<reqwest::Url> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= 512
            && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace()),
        "invalid URL length or characters"
    );
    let parsed = reqwest::Url::parse(trimmed).context("invalid URL")?;
    validate_redirect_url(&parsed)?;
    Ok(parsed)
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        match validate_redirect_url(attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(err) => attempt.error(err),
        }
    });
    reqwest::Client::builder()
        .no_proxy()
        .redirect(policy)
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .context("build http client")
}

fn build_local_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .context("build local http client")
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
    let parsed = validate_external_url(&valid)?;
    let resp = client
        .get(parsed.clone())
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
    cancels: CancelMap,
    job_id: String,
    kind: String,
    payload: Value,
    cancel: watch::Receiver<bool>,
) -> Result<JobOutcome> {
    match kind.as_str() {
        "firmware.upgrade" => {
            run_firmware_upgrade(store, runtime_dir, cancels, job_id, payload, cancel).await
        }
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
    cancels: CancelMap,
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
            target_version = extract_manifest_target_version(&manifest, entry);
        }
        deb_sha256 = Some(manifest_sha.clone());

        let _ = store.update_job(&job_id, JobState::Running, 30, None, None);
        let _ = store.append_job_event(&job_id, "downloading firmware package", 30);

        let upload_dir = Path::new(crate::upgrade::UPLOAD_DIR);
        fs::create_dir_all(upload_dir)?;
        let dest = upload_dir.join(format!("{}.deb", uuid::Uuid::new_v4()));
        download_verified_deb(&client, deb_url, &manifest_sha, &dest, true, cancel.clone()).await?;
        check_cancelled(&cancel)?;
        if target_version.is_none() {
            let p_clone = dest.clone();
            target_version = tokio::task::spawn_blocking(move || read_deb_version(&p_clone))
                .await
                .ok()
                .flatten();
        }
        dest
    };

    let sha = deb_sha256.context("missing deb_sha256")?;
    let target_check = target_version.clone();
    tokio::task::spawn_blocking(move || {
        let current = probe_installed_firmware_version();
        ensure_target_version_newer_with(
            target_check.as_deref(),
            current.as_deref(),
            dpkg_version_is_newer,
        )
    })
    .await??;
    let meta = json!({
        "unit": "flit-upgrade-worker",
        "target_version": target_version,
        "deb_sha256": sha,
    });
    // Persist target_version + deb_sha256 strictly before committing to detached worker.
    store.update_job(&job_id, JobState::Running, 75, Some(&meta), None)?;
    let _ = store.append_job_event(
        &job_id,
        "launching detached flit-upgrade-worker",
        75,
    );
    if !try_enter_commit(&cancels, &job_id, &cancel) {
        bail!("cancelled");
    }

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

    let mut target_kernel = payload
        .get("target_kernel")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    check_cancelled(&cancel)?;
    if !deb_url.is_empty() && !deb_sha256.is_empty() {
        let _ = store.update_job(&job_id, JobState::Running, 30, None, None);
        let _ = store.append_job_event(&job_id, &format!("downloading {package} deb"), 30);
        let client = build_http_client(300)?;
        let dir = tempfile::Builder::new().prefix("flit-kernel-").tempdir()?;
        let deb_path = dir.path().join("kernel.deb");
        download_verified_deb(&client, &deb_url, &deb_sha256, &deb_path, false, cancel.clone())
            .await?;
        check_cancelled(&cancel)?;

        if target_kernel.is_none() {
            let p_clone = deb_path.clone();
            target_kernel = tokio::task::spawn_blocking(move || probe_deb_kernel_release(&p_clone))
                .await
                .ok()
                .flatten();
        }

        let _ = store.update_job(&job_id, JobState::Running, 70, None, None);
        let _ = store.append_job_event(&job_id, &format!("installing {package}"), 70);
        let mut apt = tokio::process::Command::new("/usr/bin/apt-get");
        apt.env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y", "--no-install-recommends", "--no-remove"])
            .arg(&deb_path);
        run_command_cancellable(apt, cancel.clone(), None)
            .await
            .context("install kernel deb failed")?;
        drop(dir);
    } else if flavor == "xanmod" {
        let _ = store.update_job(&job_id, JobState::Running, 30, None, None);
        let _ = store.append_job_event(&job_id, "configuring XanMod APT repository", 30);
        ensure_xanmod_repo(&package, cancel.clone()).await?;
        apt_install_cancellable(&package, false, cancel.clone()).await?;
    } else {
        let _ = store.update_job(&job_id, JobState::Running, 40, None, None);
        let _ = store.append_job_event(&job_id, &format!("installing {package}"), 40);
        apt_install_cancellable(&package, true, cancel.clone()).await?;
    }

    if target_kernel.is_none() {
        let pkg_clone = package.clone();
        target_kernel =
            tokio::task::spawn_blocking(move || probe_installed_kernel_release_for_pkg(&pkg_clone))
                .await
                .ok()
                .flatten();
    }

    let meta = json!({
        "package": package,
        "flavor": flavor,
        "branch": branch,
        "level": level,
        "reboot": reboot,
        "target_kernel": target_kernel,
    });
    // Persist resolved target_kernel strictly before scheduling reboot.
    store.update_job(&job_id, JobState::Running, 90, Some(&meta), None)?;

    if reboot {
        check_cancelled(&cancel)?;
        let _ = store.append_job_event(&job_id, "scheduling host reboot", 95);
        tokio::task::spawn_blocking(|| {
            checked_output(
                Command::new("/usr/bin/systemctl").args(["--no-block", "reboot"]),
                None,
            )
        })
        .await??;
        return Ok(JobOutcome::Detached {
            result: meta,
            progress: 95,
            message: "reboot scheduled; awaiting boot reconciliation".to_owned(),
        });
    }

    Ok(JobOutcome::Finished(meta))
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
        download_verified_deb(&client, &deb_url, &deb_sha256, &deb_path, false, cancel.clone())
            .await?;
        check_cancelled(&cancel)?;

        let _ = store.update_job(&job_id, JobState::Running, 70, None, None);
        let _ = store.append_job_event(&job_id, "installing NetBird deb", 70);
        let mut apt = tokio::process::Command::new("/usr/bin/apt-get");
        apt.env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y", "--no-install-recommends", "--no-remove"])
            .arg(&deb_path);
        run_command_cancellable(apt, cancel.clone(), None)
            .await
            .context("install netbird deb failed")?;
        drop(dir);
    } else {
        let _ = store.update_job(&job_id, JobState::Running, 35, None, None);
        let _ = store.append_job_event(&job_id, "configuring NetBird APT repository", 35);
        ensure_netbird_repo(cancel.clone()).await?;
        apt_install_cancellable("netbird", false, cancel.clone()).await?;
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
            let mut cmd = tokio::process::Command::new(bin);
            cmd.arg("down");
            run_command_cancellable(cmd, cancel, None).await?;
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
            let _ = tokio::process::Command::new("/usr/bin/systemctl")
                .args(["start", "netbird.service"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
            let mut cmd = tokio::process::Command::new(bin);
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
            run_command_cancellable(
                cmd,
                cancel,
                (!setup_key.is_empty()).then_some(setup_key.as_str()),
            )
            .await?;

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
    let Some(raw) = read_regular_file_nofollow(subs_path)? else {
        return Ok(JobOutcome::Finished(json!({
            "ok": true,
            "subscriptions": [],
            "message": "no adblock subscriptions configured",
        })));
    };
    let mut subs: Vec<AdblockSub> =
        serde_json::from_str(&raw).context("parse adblock subscriptions state")?;
    let client = build_http_client(45)?;
    let local_client = build_local_http_client(10)?;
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
        let bytes = download_bytes(&client, &valid_url, MAX_ADBLOCK_BYTES, cancel.clone()).await?;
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

    let oxidns_yaml_path = runtime_dir.join("oxidns.yaml");
    let prev_yaml = match maybe_bind_adblock_yaml(&oxidns_yaml_path, &target) {
        Ok(prev) => prev,
        Err(err) => {
            restore_file(&target, prev_rules.as_deref());
            restore_file(subs_path, prev_subs.as_deref());
            return Err(err);
        }
    };

    let _ = store.update_job(&job_id, JobState::Running, 85, None, None);
    let _ = store.append_job_event(&job_id, "reloading oxidns", 85);
    if let Err(err) = reload_oxidns(&local_client).await {
        restore_file(&target, prev_rules.as_deref());
        restore_file(subs_path, prev_subs.as_deref());
        if let Some(prev) = prev_yaml.as_deref() {
            restore_file(&oxidns_yaml_path, Some(prev));
        }
        let _ = reload_oxidns(&local_client).await;
        return Err(err).context("oxidns reload failed; rolled back adblock rules");
    }

    maybe_seal_runtime(&runtime_dir);
    Ok(JobOutcome::Finished(json!({
        "ok": true,
        "subscriptions": subs,
        "rule_bytes": combined.len(),
    })))
}

fn maybe_bind_adblock_yaml(oxidns_yaml_path: &Path, subs_target: &Path) -> Result<Option<Vec<u8>>> {
    let Some(raw_yaml) = read_regular_file_nofollow(oxidns_yaml_path)? else {
        return Ok(None);
    };
    let subs_str = subs_target.to_string_lossy();
    let Some(updated) =
        crate::panel::sysapi::engine::bind_subscription_rules_yaml(&raw_yaml, &subs_str)
    else {
        return Ok(None);
    };
    if updated == raw_yaml {
        return Ok(None);
    }
    write_file_atomic(oxidns_yaml_path, updated.as_bytes(), Some(0o644))?;
    Ok(Some(raw_yaml.into_bytes()))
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
        let (res_bytes, res_checksum) = tokio::join!(
            download_bytes(&client, &url, MAX_CNIP_BYTES, cancel.clone()),
            download_bytes(&client, &sha_url, MAX_CHECKSUM_BYTES, cancel.clone())
        );
        check_cancelled(&cancel)?;
        let (Ok(bytes), Ok(checksum)) = (res_bytes, res_checksum) else {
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
        let local_client = build_local_http_client(10)?;
        let _ = store.update_job(&job_id, JobState::Running, 80, None, None);
        let _ = store.append_job_event(&job_id, "writing cn_ip.txt and reloading oxidns", 80);
        let prev = (!current.is_empty()).then_some(current);
        write_file_atomic(&target, &bytes, Some(0o644))?;
        if let Err(err) = reload_oxidns(&local_client).await {
            restore_file(&target, prev.as_deref());
            let _ = reload_oxidns(&local_client).await;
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
    let client = build_local_http_client(15)?;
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
    Ok(validate_external_url(raw)?.to_string())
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

fn extract_manifest_target_version(manifest: &Value, arch_entry: &Value) -> Option<String> {
    manifest
        .get("version")
        .or_else(|| arch_entry.get("version"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            arch_entry
                .get("version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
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

fn ensure_target_version_newer_with<F>(
    target: Option<&str>,
    current: Option<&str>,
    compare_gt: F,
) -> Result<()>
where
    F: FnOnce(&str, &str) -> bool,
{
    let Some(t) = target.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Some(c) = current.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if !compare_gt(t, c) {
        bail!("固件版本 {t} 不高于当前已安装版本 {c}，无需重复升级");
    }
    Ok(())
}

fn dpkg_version_is_newer(target: &str, current: &str) -> bool {
    match Command::new("dpkg")
        .args(["--compare-versions", target, "gt", current])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) => status.success(),
        Err(_) => crate::panel::sysapi::is_newer_version(target, current),
    }
}

fn is_upgrade_worker_active() -> bool {
    let Ok(out) = Command::new("systemctl")
        .args(["show", "-p", "ActiveState", "--value", "flit-upgrade-worker.service"])
        .stdin(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    matches!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "active" | "activating" | "reloading"
    )
}

fn read_last_upgrade_failure_reason() -> Option<String> {
    let raw = fs::read_to_string(crate::upgrade::LAST_RESULT).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    if val["status"].as_str() != Some("rolled_back") {
        return None;
    }
    val["reason"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_kernel_release_from_paths(listing: &str) -> Option<String> {
    for line in listing.lines() {
        let trimmed = line.trim();
        for prefix in ["/lib/modules/", "/usr/lib/modules/"] {
            if let Some(pos) = trimmed.find(prefix) {
                let rest = &trimmed[pos + prefix.len()..];
                if let Some(rel) = rest.split('/').next()
                    && !rel.is_empty()
                {
                    return Some(rel.to_owned());
                }
            }
        }
        if let Some(pos) = trimmed.find("/boot/vmlinuz-") {
            let rel = trimmed[pos + "/boot/vmlinuz-".len()..].trim();
            if !rel.is_empty() {
                return Some(rel.to_owned());
            }
        }
    }
    None
}

fn extract_image_dep_from_depends(depends: &str) -> Option<String> {
    for part in depends.split([',', '|']) {
        let pkg = part.split_whitespace().next().unwrap_or("");
        if pkg.starts_with("linux-image-") {
            return Some(pkg.to_owned());
        }
    }
    None
}

fn probe_deb_kernel_release(path: &Path) -> Option<String> {
    let out = Command::new("dpkg-deb")
        .arg("--contents")
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    extract_kernel_release_from_paths(&String::from_utf8_lossy(&out.stdout))
}

fn probe_installed_kernel_release_for_pkg(package: &str) -> Option<String> {
    let query_files = |pkg: &str| -> Option<String> {
        let out = Command::new("dpkg")
            .args(["-L", pkg])
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        extract_kernel_release_from_paths(&String::from_utf8_lossy(&out.stdout))
    };
    if let Some(rel) = query_files(package) {
        return Some(rel);
    }
    let deps_out = Command::new("dpkg-query")
        .args(["-W", "-f=${Depends}", package])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !deps_out.status.success() {
        return None;
    }
    let img_pkg = extract_image_dep_from_depends(&String::from_utf8_lossy(&deps_out.stdout))?;
    query_files(&img_pkg)
}

async fn apt_install_cancellable(
    package: &str,
    backports: bool,
    cancel: watch::Receiver<bool>,
) -> Result<()> {
    let mut apt = tokio::process::Command::new("/usr/bin/apt-get");
    apt.env("DEBIAN_FRONTEND", "noninteractive").args([
        "install",
        "-y",
        "--no-install-recommends",
        "--no-remove",
    ]);
    if backports {
        apt.args(["-t", "trixie-backports"]);
    }
    apt.arg(package);
    run_command_cancellable(apt, cancel, None)
        .await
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

async fn ensure_xanmod_repo(package: &str, cancel: watch::Receiver<bool>) -> Result<()> {
    if tokio::process::Command::new("/usr/bin/apt-cache")
        .args(["show", package])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
    {
        return Ok(());
    }
    let mut key_bytes: Option<Vec<u8>> = None;
    for key_url in [
        "https://gitlab.com/afrd.gpg",
        "https://dl.xanmod.org/archive.key",
    ] {
        check_cancelled(&cancel)?;
        let mut cmd = tokio::process::Command::new("/usr/bin/curl");
        cmd.args([
            "-fsSL",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "10",
            key_url,
        ]);
        if let Ok(out) = run_command_output_cancellable(cmd, cancel.clone()).await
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
    let mut selected = mirrors[0];
    for mirror in mirrors {
        check_cancelled(&cancel)?;
        let mut cmd = tokio::process::Command::new("/usr/bin/curl");
        cmd.args([
            "-fsSI",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "5",
            &format!("{mirror}/dists/{codename}/Release"),
        ]);
        if run_command_output_cancellable(cmd, cancel.clone())
            .await
            .is_ok_and(|o| o.status.success())
        {
            selected = mirror;
            break;
        }
    }
    let list_line = format!(
        "deb [signed-by=/usr/share/keyrings/xanmod-archive-keyring.asc] {selected} {codename} main\n"
    );
    write_file_atomic(
        Path::new("/etc/apt/sources.list.d/xanmod-release.list"),
        list_line.as_bytes(),
        Some(0o644),
    )?;
    let mut update = tokio::process::Command::new("/usr/bin/apt-get");
    update.env("DEBIAN_FRONTEND", "noninteractive").arg("update");
    run_command_cancellable(update, cancel, None)
        .await
        .context("apt-get update for XanMod repo failed")
}

async fn ensure_netbird_repo(cancel: watch::Receiver<bool>) -> Result<()> {
    if tokio::process::Command::new("/usr/bin/apt-cache")
        .args(["show", "netbird"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
    {
        return Ok(());
    }
    let mut key_cmd = tokio::process::Command::new("/usr/bin/curl");
    key_cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--max-time",
        "20",
        "https://pkgs.netbird.io/debian/public.key",
    ]);
    let key_out = run_command_output_cancellable(key_cmd, cancel.clone())
        .await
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
    let mut update = tokio::process::Command::new("/usr/bin/apt-get");
    update.env("DEBIAN_FRONTEND", "noninteractive").arg("update");
    run_command_cancellable(update, cancel, None)
        .await
        .context("apt-get update for NetBird repo failed")
}

async fn download_verified_deb(
    client: &reqwest::Client,
    url: &str,
    expected_sha256: &str,
    dest: &Path,
    check_ar_magic: bool,
    mut cancel: watch::Receiver<bool>,
) -> Result<()> {
    crate::panel::sysapi::validate_manifest_url(url).map_err(|msg| anyhow::anyhow!("{msg}"))?;
    let parsed = validate_external_url(url)?;
    let send_fut = client
        .get(parsed)
        .timeout(Duration::from_secs(300))
        .send();
    let mut resp = tokio::select! {
        r = send_fut => r.with_context(|| format!("download {url}"))?,
        _ = cancel.changed() => bail!("cancelled"),
    };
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
        let next = tokio::select! {
            c = resp.chunk() => c,
            _ = cancel.changed() => {
                let _ = fs::remove_file(dest);
                bail!("cancelled");
            }
        };
        match next {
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

async fn download_bytes(
    client: &reqwest::Client,
    url: &str,
    limit: usize,
    mut cancel: watch::Receiver<bool>,
) -> Result<Vec<u8>> {
    let parsed = validate_external_url(url)?;
    let send_fut = client
        .get(parsed)
        .timeout(Duration::from_secs(45))
        .send();
    let mut resp = tokio::select! {
        r = send_fut => r.with_context(|| format!("download {url}"))?,
        _ = cancel.changed() => bail!("cancelled"),
    };
    ensure!(resp.status().is_success(), "HTTP {}", resp.status());
    let mut out = Vec::new();
    loop {
        let next = tokio::select! {
            c = resp.chunk() => c?,
            _ = cancel.changed() => bail!("cancelled"),
        };
        let Some(chunk) = next else {
            break;
        };
        ensure!(out.len() + chunk.len() <= limit, "download exceeds size limit");
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn is_bare_domain_rule(line: &str) -> bool {
    if line.is_empty() || line.len() > 253 || !line.contains('.') {
        return false;
    }
    if line.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    line.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn sanitize_adblock_rules(body: &str) -> String {
    let mut out = String::new();
    for line in body.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('!') || t.starts_with('#') || t.starts_with('[') {
            continue;
        }
        if t.len() <= 512 && !t.chars().any(char::is_control) {
            if is_bare_domain_rule(t) {
                out.push_str("||");
                out.push_str(t);
                out.push_str("^\n");
            } else {
                out.push_str(t);
                out.push('\n');
            }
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

fn read_regular_file_nofollow(path: &Path) -> Result<Option<String>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    };
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "refusing non-regular or symlink file: {}",
        path.display()
    );
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("open {} (symlinks forbidden)", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "opened path is not a regular file: {}",
        path.display()
    );
    let mut buf = String::new();
    file.read_to_string(&mut buf)
        .with_context(|| format!("read {}", path.display()))?;
    Ok(Some(buf))
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn format_command_failure(prog: &str, output: &std::process::Output, redact: Option<&str>) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let raw_last = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .last()
        .unwrap_or("");
    let redacted = redact_secret(raw_last, redact);
    let detail = truncate_utf8(&redacted, 240);
    if detail.is_empty() {
        format!("{prog} failed ({})", output.status)
    } else {
        format!("{prog} failed ({}): {detail}", output.status)
    }
}

async fn run_command_output_cancellable(
    mut cmd: tokio::process::Command,
    mut cancel: watch::Receiver<bool>,
) -> Result<std::process::Output> {
    if *cancel.borrow() {
        bail!("cancelled");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let stdout_task = child.stdout.take().map(|mut out| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut out, &mut buf).await;
            buf
        })
    });
    let stderr_task = child.stderr.take().map(|mut err| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut err, &mut buf).await;
            buf
        })
    });
    tokio::select! {
        status = child.wait() => {
            let status = status?;
            let stdout = match stdout_task {
                Some(task) => task.await.unwrap_or_default(),
                None => Vec::new(),
            };
            let stderr = match stderr_task {
                Some(task) => task.await.unwrap_or_default(),
                None => Vec::new(),
            };
            Ok(std::process::Output { status, stdout, stderr })
        }
        _ = cancel.changed() => {
            let _ = child.kill().await;
            if let Some(task) = stdout_task {
                task.abort();
            }
            if let Some(task) = stderr_task {
                task.abort();
            }
            bail!("cancelled");
        }
    }
}

async fn run_command_cancellable(
    cmd: tokio::process::Command,
    cancel: watch::Receiver<bool>,
    redact: Option<&str>,
) -> Result<()> {
    let prog = cmd.as_std().get_program().to_string_lossy().into_owned();
    let output = run_command_output_cancellable(cmd, cancel).await?;
    if output.status.success() {
        return Ok(());
    }
    bail!("{}", format_command_failure(&prog, &output, redact));
}

fn checked_output(cmd: &mut Command, redact: Option<&str>) -> Result<()> {
    let output = cmd.stdin(Stdio::null()).output()?;
    if output.status.success() {
        return Ok(());
    }
    let prog = cmd.get_program().to_string_lossy();
    bail!("{}", format_command_failure(&prog, &output, redact));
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
        let extras_lock = Arc::new(Mutex::new(()));
        let reconciler = Arc::new(
            crate::daemon::control::reconciler::Reconciler::new(
                Arc::clone(&store),
                runtime.clone(),
                crate::daemon::control::reconciler::LiveReconcileBackend,
            )
            .with_extras_lock(Arc::clone(&extras_lock)),
        );
        let qdisc = Arc::new(crate::daemon::control::QdiscController::new(
            crate::daemon::control::LiveQdiscBackend::new(),
            PathBuf::from(crate::daemon::control::DEFAULT_QDISC_PIN_DIR),
        ));
        let topology = Arc::new(crate::daemon::control::TopologyManager::new(
            Arc::clone(&store),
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
            control_store: Arc::clone(&store),
            jobs: Arc::clone(&jobs),
            reconciler,
            qdisc,
            topology,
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
        let mut got2 = json!({});
        for _ in 0..40 {
            let sg = sock_get2.clone();
            let jg = job_id_get2.clone();
            got2 = tokio::task::spawn_blocking(move || {
                flit_config::supervisor::call(
                    &sg,
                    "job.get",
                    json!({"job_id": jg, "since_event_id": 0}),
                )
            })
            .await
            .unwrap()
            .unwrap();
            if got2["job"]["state"] == "cancelled" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(got2["job"]["state"], "cancelled");

        let _ = shutdown_tx.send(true);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn netbird_setup_key_never_persisted_or_echoed() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let store = Arc::new(ControlStore::open(&db_path).unwrap());
        let seen_secret = Arc::new(Mutex::new(None::<String>));
        let seen_bg = Arc::clone(&seen_secret);
        let secret = "super-secret-nb-key-12345";

        let manager = JobManager::with_test_runner(
            Arc::clone(&store),
            dir.path().to_path_buf(),
            Arc::new(move |_store, _id, _kind, payload, _cancel| {
                let seen = Arc::clone(&seen_bg);
                Box::pin(async move {
                    *seen.lock().unwrap() = payload["setup_key"].as_str().map(str::to_owned);
                    Ok(json!({"action": "up", "connected": true}))
                })
            }),
        );

        let submitted = manager
            .submit(
                "netbird.connect",
                json!({
                    "action": "up",
                    "management_url": "https://nb.example.com",
                    "setup_key": secret,
                }),
            )
            .await
            .unwrap();

        let sub_json = serde_json::to_string(&submitted).unwrap();
        assert!(!sub_json.contains(secret));
        assert!(submitted.payload.get("setup_key").is_none());
        assert_eq!(submitted.payload["setup_key_configured"], true);

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(seen_secret.lock().unwrap().as_deref(), Some(secret));

        let (fetched, events) = manager.get(&submitted.id, 0).unwrap().unwrap();
        assert!(!serde_json::to_string(&fetched).unwrap().contains(secret));
        assert!(!serde_json::to_string(&events).unwrap().contains(secret));
        assert!(
            !serde_json::to_string(&manager.list(10).unwrap())
                .unwrap()
                .contains(secret)
        );

        drop(manager);
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let p = format!("{}{suffix}", db_path.display());
            if let Ok(bytes) = std::fs::read(&p) {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "secret leaked into {p}"
                );
            }
        }
    }

    #[tokio::test]
    async fn cancel_holds_single_flight_until_worker_stops() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let cancel_observed = Arc::new(Notify::new());
        let release_worker = Arc::new(Notify::new());
        let obs_bg = Arc::clone(&cancel_observed);
        let rel_bg = Arc::clone(&release_worker);

        let manager = JobManager::with_test_runner(
            Arc::clone(&store),
            dir.path().to_path_buf(),
            Arc::new(move |_store, _id, _kind, _payload, mut cancel| {
                let obs = Arc::clone(&obs_bg);
                let rel = Arc::clone(&rel_bg);
                Box::pin(async move {
                    let _ = cancel.changed().await;
                    obs.notify_waiters();
                    rel.notified().await;
                    anyhow::bail!("cancelled")
                })
            }),
        );

        let j1 = manager
            .submit("dns.refresh_adblock", json!({}))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        assert!(manager.cancel(&j1.id).unwrap());
        cancel_observed.notified().await;

        // Worker is still alive: state must remain Running and single-flight must stay held.
        let (mid, _) = manager.get(&j1.id, 0).unwrap().unwrap();
        assert_eq!(mid.state, JobState::Running);
        let conflict = manager
            .submit("dns.refresh_adblock", json!({}))
            .await
            .unwrap_err();
        assert!(
            conflict.to_string().contains("already running"),
            "unexpected conflict: {conflict:#}"
        );

        // Release worker and confirm transition to Cancelled + lock release.
        release_worker.notify_waiters();
        let mut final_state = JobState::Running;
        for _ in 0..40 {
            final_state = manager.get(&j1.id, 0).unwrap().unwrap().0.state;
            if final_state == JobState::Cancelled {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(final_state, JobState::Cancelled);

        let j2 = manager
            .submit("dns.refresh_adblock", json!({}))
            .await
            .unwrap();
        assert_ne!(j2.id, j1.id);
        let _ = manager.cancel(&j2.id);
    }

    #[tokio::test]
    async fn firmware_commit_gate_prevents_cancel_after_commit() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let manager = JobManager::new(Arc::clone(&store), dir.path().to_path_buf());

        let j1 = store.create_job("firmware.upgrade", &json!({})).unwrap();
        let (tx1, rx1) = watch::channel(false);
        manager.cancels.lock().unwrap().insert(
            j1.id.clone(),
            CancelEntry {
                tx: tx1,
                committing: false,
            },
        );
        assert!(try_enter_commit(&manager.cancels, &j1.id, &rx1));
        assert!(!manager.cancel(&j1.id).unwrap());
        assert!(!*rx1.borrow());

        let j2 = store.create_job("kernel.upgrade", &json!({})).unwrap();
        let (tx2, rx2) = watch::channel(false);
        manager.cancels.lock().unwrap().insert(
            j2.id.clone(),
            CancelEntry {
                tx: tx2,
                committing: false,
            },
        );
        assert!(manager.cancel(&j2.id).unwrap());
        assert!(*rx2.borrow());
        assert!(!try_enter_commit(&manager.cancels, &j2.id, &rx2));
    }

    #[test]
    fn truncate_utf8_handles_multibyte_boundary_at_240() {
        // 239 ASCII bytes + 3-byte UTF-8 char '中' -> byte 240 sits inside '中'.
        let mut s = "a".repeat(239);
        s.push('中');
        s.push_str("tail");
        let out = truncate_utf8(&s, 240);
        assert_eq!(out.len(), 239);
        assert!(out.is_ascii());
        assert_eq!(truncate_utf8("short", 240), "short");
    }

    #[tokio::test]
    async fn panicking_job_runner_transitions_to_failed_and_releases_single_flight() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let manager = JobManager::with_test_runner(
            Arc::clone(&store),
            dir.path().to_path_buf(),
            Arc::new(|_store, _id, _kind, _payload, _cancel| {
                Box::pin(async move {
                    panic!("simulated runner panic");
                })
            }),
        );

        let j1 = manager.submit("nodes.sync_dualcore", json!({})).await.unwrap();
        let mut state = JobState::Queued;
        let mut err = None;
        for _ in 0..40 {
            let (rec, _) = manager.get(&j1.id, 0).unwrap().unwrap();
            state = rec.state;
            err = rec.error;
            if state == JobState::Failed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(state, JobState::Failed);
        assert!(err.unwrap_or_default().contains("panicked"));

        let j2 = manager.submit("nodes.sync_dualcore", json!({})).await.unwrap();
        assert_ne!(j2.id, j1.id);
    }

    #[test]
    fn extract_kernel_release_and_reconcile_from_result_json() {
        let deb_listing = "drwxr-xr-x root/root 0 ./lib/modules/\n\
            drwxr-xr-x root/root 0 ./lib/modules/7.3.10-x64v3-xanmod1/\n\
            -rw-r--r-- root/root 10 ./usr/lib/modules/7.3.10-x64v3-xanmod1/modules.builtin\n";
        assert_eq!(
            extract_kernel_release_from_paths(deb_listing).as_deref(),
            Some("7.3.10-x64v3-xanmod1")
        );
        assert_eq!(
            extract_kernel_release_from_paths("/boot/vmlinuz-6.12.117+deb13-amd64\n").as_deref(),
            Some("6.12.117+deb13-amd64")
        );
        assert_eq!(
            extract_image_dep_from_depends(
                "linux-image-7.3.10-x64v3-xanmod1 (= 7.3.10-0), linux-headers-7.3.10-x64v3-xanmod1"
            )
            .as_deref(),
            Some("linux-image-7.3.10-x64v3-xanmod1")
        );

        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let kern = store.create_job("kernel.upgrade", &json!({"yes": true})).unwrap();
        store
            .update_job(
                &kern.id,
                JobState::Running,
                95,
                Some(&json!({"target_kernel": "7.3.10-x64v3-xanmod1", "reboot": true})),
                None,
            )
            .unwrap();
        let manager = JobManager::new(Arc::clone(&store), dir.path().to_path_buf());
        let count = manager
            .reconcile_interrupted_on_boot(|| None, || Some("7.3.10-x64v3-xanmod1".to_owned()))
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            store.get_job(&kern.id, 0).unwrap().unwrap().0.state,
            JobState::Succeeded
        );
    }

    #[test]
    fn validate_redirect_url_blocks_ssrf_and_public_http() {
        for blocked in [
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1:9527/api/v1/status",
            "http://[::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://0.0.0.0/",
            "https://169.254.169.254/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://localhost/",
            "http://evil.example/file",
            "file:///etc/passwd",
            "https://user:pass@example.com/",
        ] {
            let parsed = reqwest::Url::parse(blocked).unwrap();
            assert!(
                validate_redirect_url(&parsed).is_err(),
                "expected SSRF block for {blocked}"
            );
        }
        for allowed in [
            "https://resh.jinfei.org:9998/release.json",
            "https://raw.githubusercontent.com/jacyl4/chnroute/main/IPchnroute",
            "http://192.168.0.10:8080/release.json",
        ] {
            let parsed = reqwest::Url::parse(allowed).unwrap();
            assert!(
                validate_redirect_url(&parsed).is_ok(),
                "expected allow for {allowed}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_regular_file_nofollow_rejects_symlink() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        std::fs::write(&target, "[]").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_regular_file_nofollow(&link).is_err());
        assert_eq!(read_regular_file_nofollow(&target).unwrap().as_deref(), Some("[]"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_command_output_cancellable_drains_large_stdout_and_stderr() {
        let (_tx, rx) = watch::channel(false);
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args([
            "-c",
            "head -c 196608 /dev/zero; head -c 196608 /dev/zero >&2",
        ]);
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            run_command_output_cancellable(cmd, rx),
        )
        .await
        .expect("timed out draining large stdout/stderr pipes")
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 196_608);
        assert_eq!(output.stderr.len(), 196_608);
    }

    #[test]
    fn maybe_bind_adblock_yaml_binds_subs_and_prunes_geosite_ads() {
        let dir = tempdir().unwrap();
        let yaml_path = dir.path().join("oxidns.yaml");
        let subs_path = dir.path().join("oxidns/adguard_subs.txt");
        let initial = r#"plugins:
- tag: geosite_ads
  type: geosite
  args: {file: /var/lib/flit/geosite.dat, selectors: [category-ads-all]}
- tag: adguard_custom
  type: adguard_rule
  args:
    files:
    - /run/flit/runtime/oxidns/adguard_custom.txt
- tag: seq_main
  type: sequence
  args:
  - {matches: ["!qname $custom_allow", "qname $geosite_ads"], exec: "$block_ads"}
  - {matches: ["!qname $custom_allow", "qname $adguard_custom"], exec: "$block_ads"}
"#;
        std::fs::write(&yaml_path, initial).unwrap();

        let prev = maybe_bind_adblock_yaml(&yaml_path, &subs_path).unwrap();
        assert!(prev.is_some());
        let updated = std::fs::read_to_string(&yaml_path).unwrap();
        assert!(updated.contains(&subs_path.to_string_lossy().to_string()));
        assert!(!updated.contains("geosite_ads"));

        // Second invocation is idempotent.
        let again = maybe_bind_adblock_yaml(&yaml_path, &subs_path).unwrap();
        assert!(again.is_none());
    }

    #[test]
    fn sanitize_adblock_rules_normalizes_bare_domains() {
        let raw = "# PCDN domains\nbsccdn.net\nonethingpcs.com\n||ads.example.com^\n@@||allow.example.com^\n";
        assert_eq!(
            sanitize_adblock_rules(raw),
            "||bsccdn.net^\n||onethingpcs.com^\n||ads.example.com^\n@@||allow.example.com^\n"
        );
    }

    #[test]
    fn extract_manifest_target_version_prefers_top_level_version() {
        let top = json!({
            "version": "0.2.0~alpha.1-2",
            "arch": { "amd64": { "version": "0.1.9-fallback" } }
        });
        assert_eq!(
            extract_manifest_target_version(&top, &top["arch"]["amd64"]).as_deref(),
            Some("0.2.0~alpha.1-2")
        );

        let arch_only = json!({
            "version": "   ",
            "arch": { "amd64": { "version": "0.2.0~alpha.1-3" } }
        });
        assert_eq!(
            extract_manifest_target_version(&arch_only, &arch_only["arch"]["amd64"]).as_deref(),
            Some("0.2.0~alpha.1-3")
        );

        let missing = json!({ "arch": { "amd64": {} } });
        assert_eq!(
            extract_manifest_target_version(&missing, &missing["arch"]["amd64"]),
            None
        );
    }

    #[test]
    fn ensure_target_version_newer_rejects_same_and_older() {
        let cmp = |t: &str, c: &str| crate::panel::sysapi::is_newer_version(t, c);
        assert!(
            ensure_target_version_newer_with(Some("0.2.0~alpha.1-4"), Some("0.2.0~alpha.1-4"), cmp)
                .is_err()
        );
        assert!(
            ensure_target_version_newer_with(Some("0.2.0~alpha.1-3"), Some("0.2.0~alpha.1-4"), cmp)
                .is_err()
        );
        assert!(
            ensure_target_version_newer_with(Some("0.2.0~alpha.1-4"), Some("0.2.0~alpha.1-3"), cmp)
                .is_ok()
        );
        assert!(ensure_target_version_newer_with(None, Some("0.2.0~alpha.1-3"), cmp).is_ok());
        assert!(ensure_target_version_newer_with(Some("0.2.0~alpha.1-4"), None, cmp).is_ok());
    }

    #[test]
    fn reconcile_stale_detached_firmware_unlocks_and_handles_active_or_installed() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let manager = JobManager::new(Arc::clone(&store), dir.path().to_path_buf());

        let job = store
            .create_job("firmware.upgrade", &json!({"manifest_url": "https://example/r.json"}))
            .unwrap();
        store
            .update_job(
                &job.id,
                JobState::Running,
                85,
                Some(&json!({"target_version": "0.2.0~alpha.1-4", "unit": "flit-upgrade-worker"})),
                None,
            )
            .unwrap();

        // Still active worker -> untouched.
        assert_eq!(
            manager
                .reconcile_stale_detached_firmware_with(0, || true, || Some("0.2.0~alpha.1-3".to_owned()))
                .unwrap(),
            0
        );
        assert_eq!(
            store.get_job(&job.id, 0).unwrap().unwrap().0.state,
            JobState::Running
        );

        // Worker exited without installing target -> Failed and lock released.
        assert_eq!(
            manager
                .reconcile_stale_detached_firmware_with(0, || false, || Some("0.2.0~alpha.1-3".to_owned()))
                .unwrap(),
            1
        );
        assert_eq!(
            store.get_job(&job.id, 0).unwrap().unwrap().0.state,
            JobState::Failed
        );

        // Single-flight lock is now released: create a second detached job and reconcile as Succeeded.
        let job2 = store
            .create_job("firmware.upgrade", &json!({"manifest_url": "https://example/r.json"}))
            .unwrap();
        store
            .update_job(
                &job2.id,
                JobState::Running,
                85,
                Some(&json!({"target_version": "0.2.0~alpha.1-4", "unit": "flit-upgrade-worker"})),
                None,
            )
            .unwrap();
        assert_eq!(
            manager
                .reconcile_stale_detached_firmware_with(0, || false, || Some("0.2.0~alpha.1-4".to_owned()))
                .unwrap(),
            1
        );
        assert_eq!(
            store.get_job(&job2.id, 0).unwrap().unwrap().0.state,
            JobState::Succeeded
        );
    }
}
