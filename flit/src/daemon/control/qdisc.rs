use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::store::ControlStore;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const DEFAULT_QDISC_PIN_DIR: &str = "/sys/fs/bpf/flit_qdisc";
pub const DEFAULT_PROBE_DURATION: Duration = Duration::from_secs(5);
pub const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_millis(500);
const PROBE_MIN_DROPS_FOR_RATIO: u64 = 10;
const PROBE_MAX_DROP_PCT: u64 = 5;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QdiscMode {
    #[default]
    Cake,
    Core7Qdisc,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QdiscStats {
    pub hi_enqueued: u64,
    pub med_enqueued: u64,
    pub lo_enqueued: u64,
    pub hi_dropped: u64,
    pub med_dropped: u64,
    pub lo_dropped: u64,
    pub rate_ns_per_byte: u64,
}

impl QdiscStats {
    pub fn total_enqueued(self) -> u64 {
        self.hi_enqueued
            .saturating_add(self.med_enqueued)
            .saturating_add(self.lo_enqueued)
    }

    pub fn total_dropped(self) -> u64 {
        self.hi_dropped
            .saturating_add(self.med_dropped)
            .saturating_add(self.lo_dropped)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QdiscStatus {
    pub mode: QdiscMode,
    pub iface: String,
    pub upload_kbit: u32,
    pub download_kbit: u32,
    pub ingress_ifb_active: bool,
    pub fallback_error: Option<String>,
    pub stats: Option<QdiscStats>,
}

impl Default for QdiscStatus {
    fn default() -> Self {
        Self {
            mode: QdiscMode::Cake,
            iface: String::new(),
            upload_kbit: 0,
            download_kbit: 0,
            ingress_ifb_active: false,
            fallback_error: None,
            stats: None,
        }
    }
}

pub trait QdiscBackend: Send + Sync {
    fn ensure_ingress_cake<'a>(
        &'a self,
        iface: &'a str,
        download_kbit: u32,
    ) -> BoxFuture<'a, Result<bool>>;

    fn remove_ingress<'a>(&'a self, iface: &'a str) -> BoxFuture<'a, ()>;

    fn apply_egress_cake<'a>(
        &'a self,
        iface: &'a str,
        upload_kbit: u32,
    ) -> BoxFuture<'a, Result<()>>;

    fn register_core7<'a>(&'a self, pin_dir: &'a Path, rate_ns: u64) -> BoxFuture<'a, Result<()>>;

    fn attach_core7_egress<'a>(&'a self, iface: &'a str) -> BoxFuture<'a, Result<()>>;

    fn stats_core7<'a>(&'a self, pin_dir: &'a Path) -> BoxFuture<'a, Result<QdiscStats>>;

    fn unregister_core7<'a>(&'a self, pin_dir: &'a Path) -> BoxFuture<'a, Result<()>>;

    fn shutdown<'a>(&'a self, iface: &'a str, pin_dir: &'a Path) -> BoxFuture<'a, ()>;
}

/// Maps upload shaping bandwidth (`kbit/s`) to nanoseconds per byte:
/// `1 kbit/s = 125 bytes/s`, so `1_000_000_000 / (125 * upload_kbit) = 8_000_000 / upload_kbit`.
/// `0` disables pacing.
pub fn upload_kbit_to_rate_ns_per_byte(upload_kbit: u32) -> u64 {
    if upload_kbit == 0 {
        0
    } else {
        8_000_000 / u64::from(upload_kbit)
    }
}

fn is_drop_spike(base: &QdiscStats, sample: &QdiscStats) -> Option<String> {
    let drop_delta = sample.total_dropped().saturating_sub(base.total_dropped());
    if drop_delta < PROBE_MIN_DROPS_FOR_RATIO {
        return None;
    }
    let enq_delta = sample.total_enqueued().saturating_sub(base.total_enqueued());
    // In core7_qdisc.bpf.c, dropped packets return NET_XMIT_DROP without incrementing *_enqueued.
    let total_offered = enq_delta.saturating_add(drop_delta);
    if drop_delta.saturating_mul(100) > total_offered.saturating_mul(PROBE_MAX_DROP_PCT) {
        return Some(format!(
            "core7_qdisc probe drop spike: {drop_delta}/{total_offered} packets dropped (>{PROBE_MAX_DROP_PCT}%)"
        ));
    }
    None
}

pub struct LiveQdiscBackend {
    core_bin: PathBuf,
    shaping: Arc<Mutex<Option<crate::qos::Shaping>>>,
}

impl LiveQdiscBackend {
    pub fn new() -> Self {
        Self {
            core_bin: PathBuf::from(crate::daemon::CORE_BIN),
            shaping: Arc::new(Mutex::new(None)),
        }
    }
}

impl Default for LiveQdiscBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl QdiscBackend for LiveQdiscBackend {
    fn ensure_ingress_cake<'a>(
        &'a self,
        iface: &'a str,
        download_kbit: u32,
    ) -> BoxFuture<'a, Result<bool>> {
        let iface = iface.to_owned();
        let shaping = Arc::clone(&self.shaping);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<bool> {
                let mut guard = shaping.lock().expect("qdisc shaping mutex poisoned");
                if download_kbit == 0 {
                    if let Some(sh) = guard.as_mut()
                        && sh.iface() == iface
                    {
                        sh.remove_ingress();
                    }
                    return Ok(false);
                }
                if let Some(sh) = guard.as_mut()
                    && sh.iface() == iface
                {
                    sh.update_ingress_cake(download_kbit)?;
                    return Ok(sh.ingress_active());
                }
                // Tear down any shaping owned on a previous interface before installing on the new one.
                let _ = guard.take();
                let sh = crate::qos::Shaping::install_mode(
                    crate::qos::QosConfig {
                        interface: iface,
                        upload_kbit: 0,
                        download_kbit,
                    },
                    crate::qos::ShapingMode::IngressOnly,
                )?;
                let active = sh.ingress_active();
                *guard = Some(sh);
                Ok(active)
            })
            .await
            .context("join ensure_ingress_cake task")?
        })
    }

    fn remove_ingress<'a>(&'a self, iface: &'a str) -> BoxFuture<'a, ()> {
        let iface = iface.to_owned();
        let shaping = Arc::clone(&self.shaping);
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || {
                let mut guard = shaping.lock().expect("qdisc shaping mutex poisoned");
                if let Some(sh) = guard.as_mut()
                    && sh.iface() == iface
                {
                    sh.remove_ingress();
                    if !sh.has_owned_resources() {
                        *guard = None;
                    }
                }
            })
            .await;
        })
    }

    fn apply_egress_cake<'a>(
        &'a self,
        iface: &'a str,
        upload_kbit: u32,
    ) -> BoxFuture<'a, Result<()>> {
        let iface = iface.to_owned();
        let shaping = Arc::clone(&self.shaping);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut guard = shaping.lock().expect("qdisc shaping mutex poisoned");
                if let Some(sh) = guard.as_mut()
                    && sh.iface() == iface
                {
                    return sh.replace_egress_cake(upload_kbit);
                }
                let _ = guard.take();
                let sh = crate::qos::Shaping::install_mode(
                    crate::qos::QosConfig {
                        interface: iface,
                        upload_kbit,
                        download_kbit: 0,
                    },
                    crate::qos::ShapingMode::EgressOnly,
                )?;
                *guard = Some(sh);
                Ok(())
            })
            .await
            .context("join apply_egress_cake task")?
        })
    }

    fn register_core7<'a>(&'a self, pin_dir: &'a Path, rate_ns: u64) -> BoxFuture<'a, Result<()>> {
        let core_bin = self.core_bin.clone();
        let pin_dir = pin_dir.to_path_buf();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<()> {
                let pin_str = pin_dir.to_string_lossy().into_owned();
                let rate_str = rate_ns.to_string();
                let out = Command::new(&core_bin)
                    .args(["qdisc", "register", "--pin-dir", &pin_str, "--rate-ns", &rate_str])
                    .output()
                    .with_context(|| format!("run {} qdisc register", core_bin.display()))?;
                ensure!(
                    out.status.success(),
                    "flit-core qdisc register failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                Ok(())
            })
            .await
            .context("join register_core7 task")?
        })
    }

    fn attach_core7_egress<'a>(&'a self, iface: &'a str) -> BoxFuture<'a, Result<()>> {
        let iface = iface.to_owned();
        let shaping = Arc::clone(&self.shaping);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut guard = shaping.lock().expect("qdisc shaping mutex poisoned");
                if let Some(sh) = guard.as_mut()
                    && sh.iface() == iface
                {
                    return sh.replace_egress_core7();
                }
                let _ = guard.take();
                let mut sh = crate::qos::Shaping::new_handle(&iface)?;
                sh.replace_egress_core7()?;
                *guard = Some(sh);
                Ok(())
            })
            .await
            .context("join attach_core7_egress task")?
        })
    }

    fn stats_core7<'a>(&'a self, pin_dir: &'a Path) -> BoxFuture<'a, Result<QdiscStats>> {
        let core_bin = self.core_bin.clone();
        let pin_dir = pin_dir.to_path_buf();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<QdiscStats> {
                let pin_str = pin_dir.to_string_lossy().into_owned();
                let out = Command::new(&core_bin)
                    .args(["qdisc", "stats", "--pin-dir", &pin_str])
                    .output()
                    .with_context(|| format!("run {} qdisc stats", core_bin.display()))?;
                ensure!(
                    out.status.success(),
                    "flit-core qdisc stats failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                serde_json::from_slice(&out.stdout).context("decode flit-core qdisc stats JSON")
            })
            .await
            .context("join stats_core7 task")?
        })
    }

    fn unregister_core7<'a>(&'a self, pin_dir: &'a Path) -> BoxFuture<'a, Result<()>> {
        let core_bin = self.core_bin.clone();
        let pin_dir = pin_dir.to_path_buf();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<()> {
                let pin_str = pin_dir.to_string_lossy().into_owned();
                let out = Command::new(&core_bin)
                    .args(["qdisc", "unregister", "--pin-dir", &pin_str])
                    .output()
                    .with_context(|| format!("run {} qdisc unregister", core_bin.display()))?;
                ensure!(
                    out.status.success(),
                    "flit-core qdisc unregister failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                Ok(())
            })
            .await
            .context("join unregister_core7 task")?
        })
    }

    fn shutdown<'a>(&'a self, _iface: &'a str, pin_dir: &'a Path) -> BoxFuture<'a, ()> {
        let core_bin = self.core_bin.clone();
        let pin_dir = pin_dir.to_path_buf();
        let shaping = Arc::clone(&self.shaping);
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || {
                // Drop Shaping first so root `core7_prio` is detached before unpinning struct_ops.
                let owned = shaping.lock().expect("qdisc shaping mutex poisoned").take();
                drop(owned);
                let pin_str = pin_dir.to_string_lossy().into_owned();
                let _ = Command::new(&core_bin)
                    .args(["qdisc", "unregister", "--pin-dir", &pin_str])
                    .output();
            })
            .await;
        })
    }
}

pub struct QdiscController<B: QdiscBackend> {
    backend: B,
    pin_dir: PathBuf,
    store: Option<Arc<ControlStore>>,
    state: Arc<Mutex<QdiscStatus>>,
    op_lock: tokio::sync::Mutex<()>,
    cancel_tx: watch::Sender<bool>,
    probe_duration: Duration,
    probe_interval: Duration,
}

impl<B: QdiscBackend> QdiscController<B> {
    pub fn new(backend: B, pin_dir: PathBuf) -> Self {
        let (cancel_tx, _) = watch::channel(false);
        Self {
            backend,
            pin_dir,
            store: None,
            state: Arc::new(Mutex::new(QdiscStatus::default())),
            op_lock: tokio::sync::Mutex::new(()),
            cancel_tx,
            probe_duration: DEFAULT_PROBE_DURATION,
            probe_interval: DEFAULT_PROBE_INTERVAL,
        }
    }

    pub fn with_store(mut self, store: Arc<ControlStore>) -> Self {
        self.store = Some(store);
        self
    }

    #[cfg(test)]
    fn with_probe_timing(mut self, duration: Duration, interval: Duration) -> Self {
        self.probe_duration = duration;
        self.probe_interval = interval;
        self
    }

    fn record_audit(&self, elapsed_ms: u64, ok: bool, detail: &str) {
        if let Some(store) = &self.store {
            let generation = store.last_good_generation().ok().flatten().unwrap_or(0);
            let _ = store.record_audit(generation, "qdisc.apply", "qdisc", elapsed_ms, ok, detail);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn revert_to_cake(
        &self,
        iface: &str,
        upload_kbit: u32,
        download_kbit: u32,
        ingress_active: bool,
        newly_installed_ingress: bool,
        reason: String,
        unregister_core7: bool,
        started: Instant,
    ) -> Result<QdiscStatus> {
        // Restore CAKE on egress FIRST while leaving `flifb-*` ingress untouched so root
        // qdisc never drops to unshaped and `core7_prio` is detached before unregister.
        let cake_res = self.backend.apply_egress_cake(iface, upload_kbit).await;
        if unregister_core7 {
            let _ = self.backend.unregister_core7(&self.pin_dir).await;
        }
        if let Err(err) = cake_res {
            if newly_installed_ingress {
                self.backend.remove_ingress(iface).await;
            }
            return Err(err)
                .with_context(|| format!("failed to revert egress to CAKE after: {reason}"));
        }

        let status = QdiscStatus {
            mode: QdiscMode::Cake,
            iface: iface.to_owned(),
            upload_kbit,
            download_kbit,
            ingress_ifb_active: ingress_active,
            fallback_error: Some(reason.clone()),
            stats: None,
        };
        *self.state.lock().expect("qdisc state mutex poisoned") = status.clone();
        self.record_audit(started.elapsed().as_millis() as u64, false, &reason);
        Ok(status)
    }

    pub async fn apply(
        &self,
        mode: QdiscMode,
        iface: &str,
        upload_kbit: u32,
        download_kbit: u32,
    ) -> Result<QdiscStatus> {
        ensure!(!iface.is_empty(), "qdisc interface must not be empty");
        ensure!(iface != "lo", "loopback cannot be the shaping interface");

        let started = Instant::now();
        let _guard = self.op_lock.lock().await;
        let mut cancel_rx = self.cancel_tx.subscribe();
        if *cancel_rx.borrow() {
            bail!("qdisc controller shutting down");
        }

        let (prev_mode, prev_iface, prev_ingress_active) = {
            let st = self.state.lock().expect("qdisc state mutex poisoned");
            (st.mode, st.iface.clone(), st.ingress_ifb_active)
        };

        let switched_iface = !prev_iface.is_empty() && prev_iface != iface;
        if switched_iface {
            self.backend.shutdown(&prev_iface, &self.pin_dir).await;
            *self.state.lock().expect("qdisc state mutex poisoned") = QdiscStatus::default();
        }
        let had_prior_ingress = !switched_iface && prev_ingress_active;

        let ingress_active = self
            .backend
            .ensure_ingress_cake(iface, download_kbit)
            .await?;
        let newly_installed_ingress = ingress_active && !had_prior_ingress;

        match mode {
            QdiscMode::Cake => {
                if let Err(err) = self.backend.apply_egress_cake(iface, upload_kbit).await {
                    if newly_installed_ingress {
                        self.backend.remove_ingress(iface).await;
                    }
                    return Err(err);
                }
                if prev_mode == QdiscMode::Core7Qdisc {
                    let _ = self.backend.unregister_core7(&self.pin_dir).await;
                }
                let status = QdiscStatus {
                    mode: QdiscMode::Cake,
                    iface: iface.to_owned(),
                    upload_kbit,
                    download_kbit,
                    ingress_ifb_active: ingress_active,
                    fallback_error: None,
                    stats: None,
                };
                *self.state.lock().expect("qdisc state mutex poisoned") = status.clone();
                self.record_audit(
                    started.elapsed().as_millis() as u64,
                    true,
                    &format!("applied cake on {iface} ({upload_kbit}/{download_kbit} kbit)"),
                );
                Ok(status)
            }
            QdiscMode::Core7Qdisc => {
                // Linux register_qdisc returns -EEXIST if another core7_prio instance is live;
                // detach and unregister first when re-applying core7_qdisc on the same interface.
                if prev_mode == QdiscMode::Core7Qdisc && prev_iface == iface {
                    if let Err(err) = self.backend.apply_egress_cake(iface, upload_kbit).await {
                        if newly_installed_ingress {
                            self.backend.remove_ingress(iface).await;
                        }
                        return Err(err);
                    }
                    let _ = self.backend.unregister_core7(&self.pin_dir).await;
                }

                let rate_ns = upload_kbit_to_rate_ns_per_byte(upload_kbit);
                if let Err(err) = self.backend.register_core7(&self.pin_dir, rate_ns).await {
                    return self
                        .revert_to_cake(
                            iface,
                            upload_kbit,
                            download_kbit,
                            ingress_active,
                            newly_installed_ingress,
                            format!("core7_qdisc register failed: {err:#}"),
                            false,
                            started,
                        )
                        .await;
                }

                if let Err(err) = self.backend.attach_core7_egress(iface).await {
                    return self
                        .revert_to_cake(
                            iface,
                            upload_kbit,
                            download_kbit,
                            ingress_active,
                            newly_installed_ingress,
                            format!("core7_qdisc attach failed: {err:#}"),
                            true,
                            started,
                        )
                        .await;
                }

                let baseline = match self.backend.stats_core7(&self.pin_dir).await {
                    Ok(st) => st,
                    Err(err) => {
                        return self
                            .revert_to_cake(
                                iface,
                                upload_kbit,
                                download_kbit,
                                ingress_active,
                                newly_installed_ingress,
                                format!("core7_qdisc probe baseline stats failed: {err:#}"),
                                true,
                                started,
                            )
                            .await;
                    }
                };

                let deadline = Instant::now() + self.probe_duration;
                let mut latest = baseline;
                let mut sampled_once = false;
                loop {
                    let now = Instant::now();
                    if sampled_once && now >= deadline {
                        break;
                    }
                    let wait = if now >= deadline {
                        Duration::ZERO
                    } else {
                        self.probe_interval.min(deadline - now)
                    };
                    if !wait.is_zero() {
                        tokio::select! {
                            _ = tokio::time::sleep(wait) => {}
                            changed = cancel_rx.changed() => {
                                if changed.is_err() || *cancel_rx.borrow() {
                                    bail!("core7_qdisc probe cancelled by shutdown");
                                }
                            }
                        }
                    }

                    sampled_once = true;
                    match self.backend.stats_core7(&self.pin_dir).await {
                        Ok(sample) => {
                            if let Some(reason) = is_drop_spike(&baseline, &sample) {
                                return self
                                    .revert_to_cake(
                                        iface,
                                        upload_kbit,
                                        download_kbit,
                                        ingress_active,
                                        newly_installed_ingress,
                                        reason,
                                        true,
                                        started,
                                    )
                                    .await;
                            }
                            latest = sample;
                        }
                        Err(err) => {
                            return self
                                .revert_to_cake(
                                    iface,
                                    upload_kbit,
                                    download_kbit,
                                    ingress_active,
                                    newly_installed_ingress,
                                    format!("core7_qdisc probe stats failed: {err:#}"),
                                    true,
                                    started,
                                )
                                .await;
                        }
                    }
                }

                let status = QdiscStatus {
                    mode: QdiscMode::Core7Qdisc,
                    iface: iface.to_owned(),
                    upload_kbit,
                    download_kbit,
                    ingress_ifb_active: ingress_active,
                    fallback_error: None,
                    stats: Some(latest),
                };
                *self.state.lock().expect("qdisc state mutex poisoned") = status.clone();
                self.record_audit(
                    started.elapsed().as_millis() as u64,
                    true,
                    &format!(
                        "applied core7_qdisc on {iface} (rate_ns={rate_ns}, ingress_ifb={ingress_active})"
                    ),
                );
                Ok(status)
            }
        }
    }

    pub async fn status(&self) -> QdiscStatus {
        let mut snapshot = self
            .state
            .lock()
            .expect("qdisc state mutex poisoned")
            .clone();
        if snapshot.mode == QdiscMode::Core7Qdisc
            && let Ok(live) = self.backend.stats_core7(&self.pin_dir).await
        {
            snapshot.stats = Some(live);
            let mut st = self.state.lock().expect("qdisc state mutex poisoned");
            if st.mode == QdiscMode::Core7Qdisc {
                st.stats = Some(live);
            }
        }
        snapshot
    }

    pub async fn shutdown(&self) {
        // Use send_replace (not send) so shutdown is recorded even with zero active subscribers.
        self.cancel_tx.send_replace(true);
        let _guard = self.op_lock.lock().await;
        let iface = self
            .state
            .lock()
            .expect("qdisc state mutex poisoned")
            .iface
            .clone();
        self.backend.shutdown(&iface, &self.pin_dir).await;
        *self.state.lock().expect("qdisc state mutex poisoned") = QdiscStatus::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct MockState {
        calls: Vec<String>,
        ingress_active: bool,
        egress_cake_err: Option<String>,
        attach_err: Option<String>,
        stats_seq: VecDeque<Result<QdiscStats>>,
        shutdown_entered: Option<Arc<tokio::sync::Notify>>,
        allow_shutdown_finish: Option<Arc<tokio::sync::Notify>>,
    }

    #[derive(Clone, Default)]
    struct MockQdiscBackend {
        state: Arc<Mutex<MockState>>,
    }

    impl MockQdiscBackend {
        fn calls(&self) -> Vec<String> {
            self.state.lock().unwrap().calls.clone()
        }

        fn ingress_active(&self) -> bool {
            self.state.lock().unwrap().ingress_active
        }
    }

    impl QdiscBackend for MockQdiscBackend {
        fn ensure_ingress_cake<'a>(
            &'a self,
            iface: &'a str,
            download_kbit: u32,
        ) -> BoxFuture<'a, Result<bool>> {
            Box::pin(async move {
                let mut st = self.state.lock().unwrap();
                st.calls.push(format!("ingress_cake:{iface}:{download_kbit}"));
                st.ingress_active = download_kbit > 0;
                Ok(st.ingress_active)
            })
        }

        fn remove_ingress<'a>(&'a self, iface: &'a str) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let mut st = self.state.lock().unwrap();
                st.calls.push(format!("remove_ingress:{iface}"));
                st.ingress_active = false;
            })
        }

        fn apply_egress_cake<'a>(
            &'a self,
            iface: &'a str,
            upload_kbit: u32,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut st = self.state.lock().unwrap();
                st.calls.push(format!("egress_cake:{iface}:{upload_kbit}"));
                if let Some(msg) = st.egress_cake_err.take() {
                    bail!("{msg}");
                }
                Ok(())
            })
        }

        fn register_core7<'a>(
            &'a self,
            pin_dir: &'a Path,
            rate_ns: u64,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut st = self.state.lock().unwrap();
                st.calls
                    .push(format!("register:{}:{rate_ns}", pin_dir.display()));
                Ok(())
            })
        }

        fn attach_core7_egress<'a>(&'a self, iface: &'a str) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut st = self.state.lock().unwrap();
                st.calls.push(format!("attach:{iface}"));
                if let Some(msg) = st.attach_err.take() {
                    bail!("{msg}");
                }
                Ok(())
            })
        }

        fn stats_core7<'a>(&'a self, _pin_dir: &'a Path) -> BoxFuture<'a, Result<QdiscStats>> {
            Box::pin(async move {
                let mut st = self.state.lock().unwrap();
                st.calls.push("stats".to_owned());
                st.stats_seq.pop_front().unwrap_or_else(|| {
                    Ok(QdiscStats {
                        hi_enqueued: 100,
                        med_enqueued: 100,
                        lo_enqueued: 100,
                        hi_dropped: 0,
                        med_dropped: 0,
                        lo_dropped: 0,
                        rate_ns_per_byte: 80,
                    })
                })
            })
        }

        fn unregister_core7<'a>(&'a self, pin_dir: &'a Path) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut st = self.state.lock().unwrap();
                st.calls.push(format!("unregister:{}", pin_dir.display()));
                Ok(())
            })
        }

        fn shutdown<'a>(&'a self, iface: &'a str, pin_dir: &'a Path) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let (entered, allow) = {
                    let mut st = self.state.lock().unwrap();
                    st.calls
                        .push(format!("shutdown:{iface}:{}", pin_dir.display()));
                    st.ingress_active = false;
                    (
                        st.shutdown_entered.take(),
                        st.allow_shutdown_finish.take(),
                    )
                };
                if let Some(n) = entered {
                    n.notify_one();
                }
                if let Some(gate) = allow {
                    gate.notified().await;
                }
            })
        }
    }

    #[test]
    fn upload_kbit_to_rate_ns_per_byte_math() {
        assert_eq!(upload_kbit_to_rate_ns_per_byte(0), 0);
        assert_eq!(upload_kbit_to_rate_ns_per_byte(100_000), 80);
        assert_eq!(upload_kbit_to_rate_ns_per_byte(1_000), 8_000);
    }

    #[tokio::test]
    async fn failed_core7_qdisc_probe_reverts_to_cake_keeping_ifb() {
        let backend = MockQdiscBackend::default();
        {
            let mut st = backend.state.lock().unwrap();
            // Baseline immediately after attach: clean counters.
            st.stats_seq.push_back(Ok(QdiscStats {
                hi_enqueued: 10,
                med_enqueued: 20,
                lo_enqueued: 5,
                hi_dropped: 0,
                med_dropped: 0,
                lo_dropped: 0,
                rate_ns_per_byte: 80,
            }));
            // Subsequent probe sample: severe drop spike (40 dropped vs 60 enqueued = 40%).
            st.stats_seq.push_back(Ok(QdiscStats {
                hi_enqueued: 30,
                med_enqueued: 50,
                lo_enqueued: 15,
                hi_dropped: 10,
                med_dropped: 20,
                lo_dropped: 10,
                rate_ns_per_byte: 80,
            }));
        }

        let ctrl = QdiscController::new(backend.clone(), PathBuf::from(DEFAULT_QDISC_PIN_DIR))
            .with_probe_timing(Duration::from_millis(20), Duration::from_millis(5));

        let status = ctrl
            .apply(QdiscMode::Core7Qdisc, "eth0", 100_000, 500_000)
            .await
            .unwrap();

        assert_eq!(status.mode, QdiscMode::Cake);
        assert!(status.ingress_ifb_active, "flifb-* ingress must remain active");
        assert!(backend.ingress_active(), "backend IFB must not be torn down");
        assert!(
            status
                .fallback_error
                .as_deref()
                .is_some_and(|e| e.contains("drop spike")),
            "expected drop spike fallback_error, got {:?}",
            status.fallback_error
        );

        let calls = backend.calls();
        assert!(calls.iter().any(|c| c == "ingress_cake:eth0:500000"));
        assert!(calls.iter().any(|c| c == "register:/sys/fs/bpf/flit_qdisc:80"));
        assert!(calls.iter().any(|c| c == "attach:eth0"));
        let cake_restore_idx = calls
            .iter()
            .position(|c| c == "egress_cake:eth0:100000")
            .expect("expected CAKE egress restoration");
        let unreg_idx = calls
            .iter()
            .position(|c| c == "unregister:/sys/fs/bpf/flit_qdisc")
            .expect("expected core7_qdisc unregister");
        assert!(
            cake_restore_idx < unreg_idx,
            "must replace root with CAKE before unregistering core7_qdisc: {calls:?}"
        );
        assert!(!calls.iter().any(|c| c.starts_with("shutdown:")));
    }

    #[tokio::test]
    async fn core7_qdisc_attach_error_reverts_to_cake_cleanly() {
        let backend = MockQdiscBackend::default();
        backend.state.lock().unwrap().attach_err = Some("tc replace failed: ENOENT".to_owned());

        let ctrl = QdiscController::new(backend.clone(), PathBuf::from(DEFAULT_QDISC_PIN_DIR))
            .with_probe_timing(Duration::from_millis(20), Duration::from_millis(5));

        let status = ctrl
            .apply(QdiscMode::Core7Qdisc, "eth0", 50_000, 200_000)
            .await
            .unwrap();

        assert_eq!(status.mode, QdiscMode::Cake);
        assert!(status.ingress_ifb_active);
        assert!(backend.ingress_active());
        assert!(
            status
                .fallback_error
                .as_deref()
                .is_some_and(|e| e.contains("attach failed")),
            "expected attach failure fallback_error, got {:?}",
            status.fallback_error
        );

        let calls = backend.calls();
        let cake_restore_idx = calls
            .iter()
            .position(|c| c == "egress_cake:eth0:50000")
            .expect("expected CAKE egress restoration");
        let unreg_idx = calls
            .iter()
            .position(|c| c == "unregister:/sys/fs/bpf/flit_qdisc")
            .expect("expected core7_qdisc unregister");
        assert!(
            cake_restore_idx < unreg_idx,
            "must replace root with CAKE before unregistering core7_qdisc: {calls:?}"
        );
    }

    #[tokio::test]
    async fn queued_apply_after_shutdown_does_not_install_shaping() {
        let backend = MockQdiscBackend::default();
        let entered = Arc::new(tokio::sync::Notify::new());
        let allow_finish = Arc::new(tokio::sync::Notify::new());
        {
            let mut st = backend.state.lock().unwrap();
            st.shutdown_entered = Some(Arc::clone(&entered));
            st.allow_shutdown_finish = Some(Arc::clone(&allow_finish));
        }

        let ctrl = Arc::new(
            QdiscController::new(backend.clone(), PathBuf::from(DEFAULT_QDISC_PIN_DIR))
                .with_probe_timing(Duration::from_millis(20), Duration::from_millis(5)),
        );

        let ctrl_sd = Arc::clone(&ctrl);
        let sd_task = tokio::spawn(async move {
            ctrl_sd.shutdown().await;
        });
        entered.notified().await;

        let ctrl_q = Arc::clone(&ctrl);
        let queued_apply = tokio::spawn(async move {
            ctrl_q.apply(QdiscMode::Cake, "eth0", 50_000, 100_000).await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(
            !queued_apply.is_finished(),
            "queued apply must wait behind in-flight shutdown"
        );

        allow_finish.notify_one();
        sd_task.await.unwrap();
        let queued_err = queued_apply.await.unwrap().unwrap_err();
        assert!(
            queued_err.to_string().contains("shutting down"),
            "unexpected queued apply error: {queued_err:#}"
        );

        let late_err = ctrl
            .apply(QdiscMode::Core7Qdisc, "eth0", 50_000, 100_000)
            .await
            .unwrap_err();
        assert!(
            late_err.to_string().contains("shutting down"),
            "unexpected late apply error: {late_err:#}"
        );

        assert!(!backend.ingress_active());
        assert!(!ctrl.status().await.ingress_ifb_active);
        assert_eq!(
            backend.calls(),
            vec!["shutdown::/sys/fs/bpf/flit_qdisc".to_owned()]
        );
    }

    #[tokio::test]
    async fn failed_initial_egress_cake_apply_rolls_back_ingress() {
        let backend = MockQdiscBackend::default();
        backend.state.lock().unwrap().egress_cake_err =
            Some("the shaping interface already has an explicitly configured root qdisc".to_owned());

        let ctrl = QdiscController::new(backend.clone(), PathBuf::from(DEFAULT_QDISC_PIN_DIR))
            .with_probe_timing(Duration::from_millis(20), Duration::from_millis(5));

        let err = ctrl
            .apply(QdiscMode::Cake, "eth0", 100_000, 500_000)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("configured root qdisc"));

        assert!(!backend.ingress_active(), "newly installed IFB must be rolled back");
        assert!(!ctrl.status().await.ingress_ifb_active);
        assert_eq!(
            backend.calls(),
            vec![
                "ingress_cake:eth0:500000".to_owned(),
                "egress_cake:eth0:100000".to_owned(),
                "remove_ingress:eth0".to_owned(),
            ]
        );
    }

    #[tokio::test]
    async fn successful_core7_qdisc_keeps_ifb_and_switches_back_to_cake_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let backend = MockQdiscBackend::default();
        let ctrl = QdiscController::new(backend.clone(), PathBuf::from(DEFAULT_QDISC_PIN_DIR))
            .with_store(store)
            .with_probe_timing(Duration::from_millis(15), Duration::from_millis(5));

        assert_eq!(
            serde_json::to_string(&QdiscMode::Core7Qdisc).unwrap(),
            "\"core7_qdisc\""
        );
        assert_eq!(serde_json::to_string(&QdiscMode::Cake).unwrap(), "\"cake\"");

        let status = ctrl
            .apply(QdiscMode::Core7Qdisc, "eth0", 100_000, 500_000)
            .await
            .unwrap();
        assert_eq!(status.mode, QdiscMode::Core7Qdisc);
        assert!(status.ingress_ifb_active);
        assert!(status.fallback_error.is_none());
        assert!(status.stats.is_some());

        let reverted = ctrl
            .apply(QdiscMode::Cake, "eth0", 100_000, 500_000)
            .await
            .unwrap();
        assert_eq!(reverted.mode, QdiscMode::Cake);
        assert!(reverted.ingress_ifb_active);
        assert!(reverted.stats.is_none());

        ctrl.shutdown().await;
        assert!(!backend.ingress_active());
        assert!(backend.calls().iter().any(|c| c.starts_with("shutdown:eth0:")));
    }
}
