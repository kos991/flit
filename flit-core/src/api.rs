//! Wire-compatible `127.0.0.1:9527` Control Plane API for `honkd` and the 4-page `honk-panel`.
//!
//! Full panel compatibility on `core7`:
//!   - Live SSE stream on `GET /api/v1/events` & `GET /api/v1/logs` (green LIVE status)
//!   - Real node health (`purpose="data"`, `warmth="warm"`, `state="healthy"`, ISO `observed_at`)
//!   - Real manual probes (`POST /api/v1/probes` + `GET /api/v1/operations/{id}`, TCP & HTTP)
//!   - Real `upload_bytes` / `download_bytes` outbounds + 2s traffic & memory history ring buffer
//!   - Real `/api/v1/config` & `/api/v1/rules` + `/api/v1/routing/trace` + live node switching

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use flit_config::{Backup, ConfigFiles, EditError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::arena::ArenaView;
use crate::bpf_ffi::Core7Bpf;
use flit_routing::ConnectionInfo;
use honk_config::types::NodeProtocol;
use crate::outbound::Core7Outbound;

#[derive(Debug, Clone)]
pub struct NodeHealth {
    pub alive: bool,
    pub latency_ms: Option<u64>,
    pub checked_iso: String,
    kind: Option<ProbeKind>,
    failure: Option<ProbeFailure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeKind {
    TcpConnect,
    Http,
}

impl ProbeKind {
    fn parse(kind: &str) -> Option<Self> {
        match kind {
            "http" => Some(Self::Http),
            "tcp" | "tcp_connect" => Some(Self::TcpConnect),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::TcpConnect => "tcp_connect",
            Self::Http => "http",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeFailure {
    Failed(&'static str),
    EndpointRefused,
}

impl ProbeFailure {
    fn code(self) -> &'static str {
        match self {
            Self::Failed(_) => "probe_failed",
            Self::EndpointRefused => "node_unreachable",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Failed(reason) => reason,
            Self::EndpointRefused => "connection_refused",
        }
    }
}

impl NodeHealth {
    fn pending(alive: bool) -> Self {
        Self {
            alive,
            latency_ms: None,
            checked_iso: String::new(),
            kind: None,
            failure: None,
        }
    }

    fn measured(kind: ProbeKind, result: Result<Duration, ProbeFailure>) -> Self {
        Self {
            alive: result.is_ok(),
            latency_ms: result.ok().map(|time| (time.as_millis() as u64).max(1)),
            checked_iso: iso_now(),
            kind: Some(kind),
            failure: result.err(),
        }
    }

    fn state(&self) -> &'static str {
        match self.failure {
            Some(ProbeFailure::EndpointRefused) => "unavailable",
            Some(ProbeFailure::Failed(_)) => "probe_failed",
            None if self.kind.is_none() => "not_probed",
            None => "healthy",
        }
    }

    fn result(&self) -> Value {
        json!({
            "state": self.state(),
            "probe_kind": self.kind.map(ProbeKind::name),
            "probe_status": self.failure.map(ProbeFailure::code)
                .unwrap_or(if self.kind.is_some() { "succeeded" } else { "not_probed" }),
            "latency_ms": self.latency_ms,
            "error": self.failure.map(ProbeFailure::code),
            "reason": self.failure.map(ProbeFailure::reason),
            "observed_at": self.checked_iso,
        })
    }
}

#[derive(Debug, Clone)]
struct TrafficSample {
    ts: String,
    ts_unix: u64,
    up_bps: u64,
    down_bps: u64,
    rss_bytes: u64,
}

struct IdempotentRequest {
    fingerprint: Uuid,
    response: tokio::sync::OnceCell<(Instant, (u16, Value))>,
}

#[derive(Debug, Default)]
struct AutoSelector {
    tcp_ewma_ms: HashMap<Uuid, f64>,
    better_candidate: Option<(Uuid, u32)>,
    last_switch: Option<Instant>,
    l7_backoff_until: HashMap<Uuid, Instant>,
    node_failover_history: HashMap<Uuid, (u32, Instant)>,
    pinned_failover_count: u32,
    last_pinned_failover: Option<Instant>,
}

impl AutoSelector {
    const EWMA_ALPHA: f64 = 0.3;
    const QUALITY_SWITCH_COOLDOWN: Duration = Duration::from_secs(300);
    const L7_REJECT_BACKOFF: Duration = Duration::from_secs(300);
    const AUTO_FLAP_WINDOW: Duration = Duration::from_secs(1800);
    const AUTO_QUARANTINE_STEP_1: Duration = Duration::from_secs(300);
    const AUTO_QUARANTINE_STEP_2: Duration = Duration::from_secs(900);
    const AUTO_QUARANTINE_STEP_3: Duration = Duration::from_secs(3600);
    const AUTO_QUARANTINE_MAX: Duration = Duration::from_secs(21600);
    const PINNED_RECOVER_BASE_COOLDOWN: Duration = Duration::from_secs(60);
    const PINNED_RECOVER_MID_COOLDOWN: Duration = Duration::from_secs(180);
    const PINNED_RECOVER_MAX_COOLDOWN: Duration = Duration::from_secs(300);
    const PINNED_FLAP_WINDOW: Duration = Duration::from_secs(900);
    const DEGRADED_L7_MS: u64 = 800;
    const MIN_IMPROVEMENT_MS: f64 = 40.0;
    const MAX_RELATIVE_RATIO: f64 = 0.75;
    const NORMAL_STREAK_REQUIRED: u32 = 3;
    const DEGRADED_STREAK_REQUIRED: u32 = 2;
    const L7_IMPROVEMENT_MS: u64 = 60;

    fn observe_samples(&mut self, tcp_samples: &[(Uuid, Option<u64>)]) {
        let present: HashSet<Uuid> = tcp_samples.iter().map(|(id, _)| *id).collect();
        self.tcp_ewma_ms.retain(|id, _| present.contains(id));
        for &(id, sample) in tcp_samples {
            match sample {
                Some(ms) => {
                    let next = match self.tcp_ewma_ms.get(&id) {
                        Some(&prev) => {
                            (1.0 - Self::EWMA_ALPHA) * prev + Self::EWMA_ALPHA * (ms as f64)
                        }
                        None => ms as f64,
                    };
                    self.tcp_ewma_ms.insert(id, next);
                }
                None => {
                    self.tcp_ewma_ms.remove(&id);
                }
            }
        }
    }

    fn decide(
        &mut self,
        now: Instant,
        active_id: Uuid,
        active_l7_ms: Option<u64>,
        active_l7_failed_once: bool,
    ) -> Option<Uuid> {
        if !active_l7_failed_once
            && self
                .last_switch
                .is_some_and(|t| now.saturating_duration_since(t) < Self::QUALITY_SWITCH_COOLDOWN)
        {
            self.better_candidate = None;
            return None;
        }

        let Some((best_id, best_ewma)) = self
            .tcp_ewma_ms
            .iter()
            .filter(|&(&id, _)| {
                id != active_id
                    && self
                        .l7_backoff_until
                        .get(&id)
                        .is_none_or(|&until| until <= now)
            })
            .min_by(|a, b| a.1.total_cmp(b.1).then_with(|| a.0.cmp(b.0)))
            .map(|(&id, &ewma)| (id, ewma))
        else {
            self.better_candidate = None;
            return None;
        };

        let active_tcp = self.tcp_ewma_ms.get(&active_id).copied();
        let active_degraded =
            active_l7_failed_once || active_l7_ms.is_some_and(|ms| ms >= Self::DEGRADED_L7_MS);
        let is_better = if active_degraded {
            best_ewma < 500.0
                && (active_l7_ms.is_some_and(|ms| ms >= Self::DEGRADED_L7_MS)
                    || active_l7_failed_once
                    || active_tcp.is_none_or(|a| best_ewma + 20.0 < a))
        } else {
            active_tcp.is_none_or(|a| {
                best_ewma + Self::MIN_IMPROVEMENT_MS <= a
                    && best_ewma <= a * Self::MAX_RELATIVE_RATIO
            })
        };

        if !is_better {
            self.better_candidate = None;
            return None;
        }

        let streak = match self.better_candidate {
            Some((prev_id, count)) if prev_id == best_id => count.saturating_add(1),
            _ => 1,
        };
        self.better_candidate = Some((best_id, streak));

        let needed = if active_l7_failed_once {
            1
        } else if active_degraded {
            Self::DEGRADED_STREAK_REQUIRED
        } else {
            Self::NORMAL_STREAK_REQUIRED
        };
        (streak >= needed).then_some(best_id)
    }

    #[cfg(test)]
    fn update_and_decide(
        &mut self,
        now: Instant,
        active_id: Uuid,
        active_l7_ms: Option<u64>,
        active_l7_failed_once: bool,
        tcp_samples: &[(Uuid, Option<u64>)],
    ) -> Option<Uuid> {
        self.observe_samples(tcp_samples);
        self.decide(now, active_id, active_l7_ms, active_l7_failed_once)
    }

    fn should_accept_l7(active_l7_ms: Option<u64>, cand_l7_ms: Option<u64>) -> bool {
        let Some(cand) = cand_l7_ms else {
            return false;
        };
        let Some(act) = active_l7_ms else {
            return true;
        };
        if act >= Self::DEGRADED_L7_MS {
            cand < act
        } else {
            cand.saturating_add(Self::L7_IMPROVEMENT_MS) <= act && cand.saturating_mul(100) <= act.saturating_mul(75)
        }
    }

    fn record_switch(&mut self, now: Instant) {
        self.last_switch = Some(now);
        self.better_candidate = None;
    }

    fn record_l7_reject(&mut self, id: Uuid, now: Instant) {
        let deadline = now + Self::L7_REJECT_BACKOFF;
        let entry = self.l7_backoff_until.entry(id).or_insert(deadline);
        if *entry < deadline {
            *entry = deadline;
        }
        self.better_candidate = None;
    }

    fn record_node_failure(&mut self, id: Uuid, now: Instant) -> Duration {
        let count = match self.node_failover_history.get(&id).copied() {
            Some((prev_count, last_at))
                if now.saturating_duration_since(last_at) <= Self::AUTO_FLAP_WINDOW =>
            {
                prev_count.saturating_add(1)
            }
            _ => 1,
        };
        self.node_failover_history.insert(id, (count, now));
        let quarantine = match count {
            0 | 1 => Self::AUTO_QUARANTINE_STEP_1,
            2 => Self::AUTO_QUARANTINE_STEP_2,
            3 => Self::AUTO_QUARANTINE_STEP_3,
            _ => Self::AUTO_QUARANTINE_MAX,
        };
        self.l7_backoff_until.insert(id, now + quarantine);
        self.better_candidate = None;
        quarantine
    }

    fn record_pinned_failover(&mut self, failed_pref_id: Uuid, now: Instant) {
        if self
            .last_pinned_failover
            .is_some_and(|t| now.saturating_duration_since(t) <= Self::PINNED_FLAP_WINDOW)
        {
            self.pinned_failover_count = self.pinned_failover_count.saturating_add(1);
        } else {
            self.pinned_failover_count = 1;
        }
        self.last_pinned_failover = Some(now);
        self.record_node_failure(failed_pref_id, now);
    }

    #[allow(dead_code)]
    fn pinned_recover_cooldown(&self) -> Duration {
        match self.pinned_failover_count {
            0 | 1 => Self::PINNED_RECOVER_BASE_COOLDOWN,
            2 => Self::PINNED_RECOVER_MID_COOLDOWN,
            _ => Self::PINNED_RECOVER_MAX_COOLDOWN,
        }
    }

    #[allow(dead_code)]
    fn can_attempt_pinned_recovery(&self, now: Instant) -> bool {
        let cooldown = self.pinned_recover_cooldown();
        if self
            .last_pinned_failover
            .is_some_and(|t| now.saturating_duration_since(t) < cooldown)
        {
            return false;
        }
        if self
            .last_switch
            .is_some_and(|t| now.saturating_duration_since(t) < Self::PINNED_RECOVER_BASE_COOLDOWN)
        {
            return false;
        }
        true
    }

    fn reset_transient(&mut self) {
        self.better_candidate = None;
        self.l7_backoff_until.clear();
        self.node_failover_history.clear();
        self.last_switch = None;
        self.pinned_failover_count = 0;
        self.last_pinned_failover = None;
    }

    fn prune_candidates(&mut self, candidates: &[crate::outbound::CandidateNode]) {
        let keep: HashSet<Uuid> = candidates.iter().map(|(id, ..)| *id).collect();
        self.tcp_ewma_ms.retain(|id, _| keep.contains(id));
        self.l7_backoff_until.retain(|id, _| keep.contains(id));
        self.node_failover_history.retain(|id, _| keep.contains(id));
        if self.better_candidate.is_some_and(|(id, _)| !keep.contains(&id)) {
            self.better_candidate = None;
        }
    }

    fn ranked_healthy_ids(
        &self,
        results: &[(Uuid, NodeHealth)],
        tcp_latencies: &HashMap<Uuid, Option<u64>>,
    ) -> Vec<Uuid> {
        let mut ranked: Vec<(u64, Uuid)> = results
            .iter()
            .filter(|(_, nh)| nh.alive)
            .map(|(id, _)| {
                let score = self
                    .tcp_ewma_ms
                    .get(id)
                    .map(|&v| (v * 1000.0) as u64)
                    .or_else(|| tcp_latencies.get(id).copied().flatten().map(|ms| ms * 1000))
                    .unwrap_or(u64::MAX);
                (score, *id)
            })
            .collect();
        ranked.sort_by_key(|&(score, id)| (score, id));
        ranked.into_iter().map(|(_, id)| id).collect()
    }
}

#[allow(dead_code)]
const PINNED_RECOVER_STREAK_REQUIRED: u32 = 2;

fn ordered_failover_candidates(
    healthy_ids: Vec<Uuid>,
    active_id: Uuid,
    preferred_if_manual: Option<Uuid>,
) -> Vec<Uuid> {
    let mut ordered = Vec::with_capacity(healthy_ids.len());
    if let Some(pref) = preferred_if_manual
        && pref != active_id
        && healthy_ids.contains(&pref)
    {
        ordered.push(pref);
    }
    for id in healthy_ids {
        if id != active_id && Some(id) != preferred_if_manual {
            ordered.push(id);
        }
    }
    ordered
}

#[allow(dead_code)]
fn next_pinned_recover_streak(current: u32, pref_alive: bool) -> (u32, bool) {
    if !pref_alive {
        return (0, false);
    }
    let next = current.saturating_add(1);
    (next, next >= PINNED_RECOVER_STREAK_REQUIRED)
}

fn should_destroy_old_node_sockets(
    flush_proxy_flows: bool,
    profile: crate::outbound::ProxyTcpProfile,
    used_by_other_group: bool,
) -> bool {
    flush_proxy_flows
        && profile == crate::outbound::ProxyTcpProfile::Configured
        && !used_by_other_group
}

pub struct ControlPlane {
    pub outbound: Arc<Core7Outbound>,
    pub bpf: Option<Arc<Core7Bpf>>,
    pub arena: Arc<ArenaView>,
    pub started_at: Instant,
    guardian_tokens: HashSet<String>,
    sessions: RwLock<HashMap<String, u64>>,
    idempotency: std::sync::Mutex<HashMap<(String, String), Arc<IdempotentRequest>>>,
    pub node_health: RwLock<HashMap<Uuid, NodeHealth>>,
    pub quadrant_health: crate::health::SharedQuadrantHealthRegistry,
    pub projection: Arc<crate::projection::ProjectionBridge>,
    pub diagnostics: Arc<crate::diagnostics::SharedDiagnosticsEngine>,
    pub protection_policy: RwLock<crate::contracts::ProtectionPolicy>,
    pub operations: RwLock<HashMap<String, Value>>,
    pub history: RwLock<VecDeque<TrafficSample>>,
    pub runtime_mode: RwLock<String>,
    pub proxy_policy: RwLock<String>,
    pub manual_selected: RwLock<bool>,
    pub suspended: RwLock<bool>,
    pub active_fail_streak: RwLock<u32>,
    pub preferred_node_id: RwLock<Option<Uuid>>,
    pub preferred_node_name: RwLock<Option<String>>,
    pub preferred_recover_streak: RwLock<u32>,
    selection_state_path: std::path::PathBuf,
    last_active_traffic_bytes: std::sync::atomic::AtomicU64,
    last_active_probe_at: std::sync::Mutex<Option<Instant>>,
    last_backup_probe_at: std::sync::Mutex<Option<Instant>>,
    auto_selector: std::sync::Mutex<AutoSelector>,
    config_files: Arc<ConfigFiles>,
    config_updates: tokio::sync::Mutex<()>,
    provider_fetches: tokio::sync::Semaphore,
}

#[derive(Deserialize)]
struct SourceEdit {
    path: String,
    revision: String,
    content: String,
}

#[derive(Deserialize)]
struct RestoreConfig {
    revision: String,
    backup: Backup,
}

#[derive(Deserialize)]
struct NewNode {
    name: String,
    link: String,
}

#[derive(Deserialize)]
struct NewSubscription {
    name: String,
    url: String,
}

#[derive(Deserialize)]
struct NetworkRequest {
    action: String,
    #[serde(default)] interface: String,
    #[serde(default)] address: String,
    #[serde(default)] gateway: String,
    #[serde(default)] id: String,
}

#[derive(Deserialize, Default)]
struct ReloadRequest {
    #[serde(default)]
    target_generation: Option<u64>,
}

impl ControlPlane {
    pub fn new(
        outbound: Arc<Core7Outbound>,
        bpf: Option<Arc<Core7Bpf>>,
        arena: Arc<ArenaView>,
        config_files: Arc<ConfigFiles>,
        projection: Arc<crate::projection::ProjectionBridge>,
        diagnostics: Arc<crate::diagnostics::SharedDiagnosticsEngine>,
        initial_policy: crate::contracts::ProtectionPolicy,
    ) -> Arc<Self> {
        Self::new_with_selection_path(
            outbound,
            bpf,
            arena,
            config_files,
            projection,
            diagnostics,
            initial_policy,
            proxy_selection_path(),
        )
    }

    fn new_with_selection_path(
        outbound: Arc<Core7Outbound>,
        bpf: Option<Arc<Core7Bpf>>,
        arena: Arc<ArenaView>,
        config_files: Arc<ConfigFiles>,
        projection: Arc<crate::projection::ProjectionBridge>,
        diagnostics: Arc<crate::diagnostics::SharedDiagnosticsEngine>,
        initial_policy: crate::contracts::ProtectionPolicy,
        selection_state_path: std::path::PathBuf,
    ) -> Arc<Self> {
        let mut tokens = HashSet::new();
        if let Ok(raw) = std::fs::read_to_string("/var/lib/flit/state/guardian.token") {
            let token = raw.trim();
            if !token.is_empty() {
                tokens.insert(token.to_owned());
            }
        }
        if !Path::new("/var/lib/flit/state/guardian.token").exists() {
            let tok = format!("hnk1_svc_{}", Uuid::new_v4().simple());
            let _ = std::fs::create_dir_all("/var/lib/flit/state");
            let _ = std::fs::write("/var/lib/flit/state/guardian.token", &tok);
            tokens.insert(tok);
        }

        let (initial_policy_str, initial_manual) =
            apply_persisted_proxy_selection_at(&outbound, &selection_state_path);
        let (active_id, active_name, _) = outbound.active_node();
        let mut health = HashMap::new();
        for (id, _, _, _, _) in outbound.candidate_nodes_snapshot() {
            health.insert(id, NodeHealth::pending(id == active_id));
        }

        let cp = Arc::new(Self {
            outbound,
            bpf,
            arena,
            started_at: Instant::now(),
            guardian_tokens: tokens,
            sessions: RwLock::new(HashMap::new()),
            idempotency: Default::default(),
            node_health: RwLock::new(health),
            quadrant_health: crate::health::SharedQuadrantHealthRegistry::default(),
            projection,
            diagnostics,
            protection_policy: RwLock::new(initial_policy),
            operations: RwLock::new(HashMap::new()),
            history: RwLock::new(VecDeque::with_capacity(300)),
            runtime_mode: RwLock::new("rule".to_string()),
            proxy_policy: RwLock::new(initial_policy_str),
            manual_selected: RwLock::new(initial_manual),
            suspended: RwLock::new(false),
            active_fail_streak: RwLock::new(0),
            preferred_node_id: RwLock::new(Some(active_id)),
            preferred_node_name: RwLock::new((!active_name.is_empty()).then_some(active_name)),
            preferred_recover_streak: RwLock::new(0),
            selection_state_path,
            last_active_traffic_bytes: std::sync::atomic::AtomicU64::new(0),
            last_active_probe_at: std::sync::Mutex::new(None),
            last_backup_probe_at: std::sync::Mutex::new(None),
            auto_selector: std::sync::Mutex::new(AutoSelector::default()),
            config_files,
            config_updates: tokio::sync::Mutex::new(()),
            provider_fetches: tokio::sync::Semaphore::new(4),
        });
        let weak = Arc::downgrade(&cp);
        cp.outbound.set_on_dataplane_failover(move |old_id, new_id| {
            if let Some(cp) = weak.upgrade() {
                cp.on_dataplane_failover(old_id, new_id);
            }
        });
        cp
    }

    fn persist_proxy_selection(&self) {
        let manual = *self.manual_selected.read().unwrap();
        let policy = self.proxy_policy.read().unwrap().clone();
        let (active_id, active_name, _) = self.outbound.active_node();
        let member_id = (*self.preferred_node_id.read().unwrap())
            .filter(|id| !id.is_nil())
            .or_else(|| (!active_id.is_nil()).then_some(active_id))
            .map(|id| id.to_string());
        let member_name = self
            .preferred_node_name
            .read()
            .unwrap()
            .clone()
            .or_else(|| (!active_name.is_empty()).then_some(active_name));
        let state = ProxySelectionState {
            policy,
            manual,
            member_id,
            member_name,
        };
        if let Err(err) = save_persisted_proxy_selection_at(&self.selection_state_path, &state) {
            eprintln!("core7 proxy selection persist warning: {err:#}");
        }
    }

    pub(crate) fn on_dataplane_failover(&self, old_id: Uuid, new_id: Uuid) {
        *self.active_fail_streak.write().unwrap() = 0;
        *self.preferred_recover_streak.write().unwrap() = 0;
        let manual = *self.manual_selected.read().unwrap();
        if !manual {
            *self.preferred_node_id.write().unwrap() = Some(new_id);
        }
        let now = Instant::now();
        let mut sel = self.auto_selector.lock().unwrap();
        sel.record_switch(now);
        if manual && *self.preferred_node_id.read().unwrap() == Some(old_id) {
            sel.record_pinned_failover(old_id, now);
        } else {
            sel.record_node_failure(old_id, now);
        }
    }

    pub fn start_health_prober(self: &Arc<Self>) {
        // Low-frequency 15s tick: active node uses zero-packet passive traffic RTT while healthy,
        // never firing periodic 0-byte bare TCP connect/close beacons or fixed 10s generate_204 polls.
        let delay = Duration::from_secs(15);
        let cp = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                cp.probe_all_nodes().await;
                tokio::time::sleep(delay).await;
            }
        });

        // 2. Background 2s traffic & RSS sampler for Overview.vue charts
        let cp2 = Arc::clone(self);
        tokio::spawn(async move {
            let mut prev_tx = 0u64;
            let mut prev_rx = 0u64;
            loop {
                let (tx, rx, _, _) = cp2.outbound.traffic_snapshot();
                let up_bps = tx.saturating_sub(prev_tx) / 2;
                let down_bps = rx.saturating_sub(prev_rx) / 2;
                prev_tx = tx;
                prev_rx = rx;
                let sample = TrafficSample {
                    ts: iso_now(),
                    ts_unix: now_unix(),
                    up_bps,
                    down_bps,
                    rss_bytes: read_self_rss_bytes(),
                };
                {
                    let mut h = cp2.history.write().unwrap();
                    if h.len() >= 300 {
                        h.pop_front();
                    }
                    h.push_back(sample);
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }

    pub async fn probe_all_nodes(&self) {
        let (active_id, active_name, active_proto) = self.outbound.active_node();
        let candidates = self.outbound.candidate_nodes_snapshot();
        if candidates.is_empty() {
            self.outbound.set_healthy_order(Vec::new());
            return;
        }
        let now = Instant::now();
        let (tx, rx, _, _) = self.outbound.proxy_traffic_snapshot();
        let cur_bytes = tx.saturating_add(rx);
        let prev_bytes = self
            .last_active_traffic_bytes
            .swap(cur_bytes, std::sync::atomic::Ordering::AcqRel);
        let has_recent_traffic = cur_bytes > prev_bytes;
        let dial_fail_streak = self.outbound.active_dial_fail_streak();
        let active_stats = self.outbound.current_generation().node_stats(&active_id);
        let active_live = active_stats.is_some_and(|s| s.live > 0);
        let active_ewma_ms = active_stats.and_then(|s| s.ewma_rtt_ms);

        // Deterministic jitter per tick in [150s..=240s] so idle checks never fire at fixed 10s intervals.
        let idle_probe_interval = Duration::from_secs(150 + (now_unix() % 91));
        let need_active_probe = {
            let last = *self.last_active_probe_at.lock().unwrap();
            dial_fail_streak > 0
                || !active_live
                || match last {
                    None => true,
                    Some(t) => !has_recent_traffic && now.saturating_duration_since(t) >= idle_probe_interval,
                }
        };
        let need_backup_probe = {
            let last = *self.last_backup_probe_at.lock().unwrap();
            dial_fail_streak > 0
                || match last {
                    None => true,
                    Some(t) => now.saturating_duration_since(t) >= Duration::from_secs(180),
                }
        };

        let cached_health = self.node_health.read().unwrap().clone();
        let mut futs = Vec::new();
        for (id, _name, proto, host, port) in candidates.clone() {
            let gen_reg = self.outbound.current_generation();
            let is_active = id == active_id;
            let cached = cached_health.get(&id).cloned();
            futs.push(async move {
                let quadrant = probe_quadrant_for(&host, proto);
                if is_active {
                    if !need_active_probe {
                        let rtt = Duration::from_millis(u64::from(active_ewma_ms.unwrap_or(50)));
                        let h = NodeHealth::measured(ProbeKind::Http, Ok(rtt));
                        let lat = h.latency_ms;
                        return (id, h, lat, quadrant, true, false);
                    }
                    // Never send a 0-byte bare TCP connect/close handshake to the active node.
                    let h = probe_http_target_with_mode(gen_reg, id, true).await;
                    let lat = h.latency_ms;
                    let alive = h.alive;
                    return (id, h, lat, quadrant, alive, true);
                }
                if !need_backup_probe {
                    if let Some(h) = cached {
                        let lat = h.latency_ms;
                        let alive = h.alive;
                        return (id, h, lat, quadrant, alive, false);
                    }
                }
                let (health, sample_latency, sample_alive) = if is_udp_only_protocol(proto) {
                    let h = probe_http_target_with_mode(gen_reg, id, false).await;
                    let lat = h.latency_ms;
                    let alive = h.alive;
                    (h, lat, alive)
                } else {
                    let tcp = probe_tcp_endpoint(&host, port, proto).await;
                    let tcp_latency = tcp.latency_ms;
                    let tcp_alive = tcp.alive;
                    (tcp, tcp_latency, tcp_alive)
                };
                (id, health, sample_latency, quadrant, sample_alive, true)
            });
        }
        if need_active_probe {
            *self.last_active_probe_at.lock().unwrap() = Some(now);
        }
        if need_backup_probe {
            *self.last_backup_probe_at.lock().unwrap() = Some(now);
        }
        let mut handles = Vec::with_capacity(futs.len());
        for f in futs {
            handles.push(tokio::spawn(f));
        }
        let mut results = Vec::new();
        let mut tcp_latencies = HashMap::new();
        let observed_at = now_unix();
        for h in handles {
            if let Ok((id, health, tcp_latency, tcp_quadrant, tcp_alive, freshly_probed)) = h.await {
                if freshly_probed {
                    let outcome = if tcp_alive {
                        crate::health::ProbeOutcome::Success
                    } else {
                        crate::health::ProbeOutcome::Failure
                    };
                    self.quadrant_health
                        .observe(&id.to_string(), tcp_quadrant, outcome, observed_at);
                }
                tcp_latencies.insert(id, tcp_latency);
                results.push((id, health));
            }
        }
        {
            let mut guard = self.node_health.write().unwrap();
            for (id, nh) in &results {
                guard.insert(*id, nh.clone());
            }
        }

        // Update smoothed EWMA latency state and sorted healthy fallback list in outbound engine
        let tcp_samples: Vec<(Uuid, Option<u64>)> = candidates
            .iter()
            .map(|(id, ..)| (*id, tcp_latencies.get(id).copied().flatten()))
            .collect();
        let healthy_ids = {
            let mut selector = self.auto_selector.lock().unwrap();
            selector.observe_samples(&tcp_samples);
            selector.ranked_healthy_ids(&results, &tcp_latencies)
        };
        self.outbound.set_healthy_order(healthy_ids.clone());

        // Abort switch/failover decisions if the active node changed concurrently during probes.
        if self.outbound.active_node().0 != active_id {
            return;
        }

        let manual = *self.manual_selected.read().unwrap();
        let active_alive = results
            .iter()
            .find(|(id, _)| *id == active_id)
            .is_some_and(|(_, nh)| nh.alive);
        if manual {
            // Manual / selector lock: NEVER auto-switch away from the user-pinned node
            // (no load balancing, no latency jump, no background failover). Keep updating
            // node_health above purely for live panel visibility.
            if active_alive {
                *self.active_fail_streak.write().unwrap() = 0;
            } else {
                let mut s = self.active_fail_streak.write().unwrap();
                *s = s.saturating_add(1);
            }
            *self.preferred_recover_streak.write().unwrap() = 0;
            return;
        }

        if active_alive {
            *self.active_fail_streak.write().unwrap() = 0;
            *self.preferred_recover_streak.write().unwrap() = 0;
            let active_l7_ms = results
                .iter()
                .find(|(id, _)| *id == active_id)
                .and_then(|(_, nh)| nh.latency_ms);
            // Avoid comparing a healthy UDP-only node's full HTTPS L7 latency against
            // TCP nodes' bare L4 SYN-ACK RTT; still switch if the active L7 latency degrades.
            let skip_cross_layer_quality_switch = is_udp_only_protocol(active_proto)
                && active_l7_ms.is_some_and(|ms| ms < AutoSelector::DEGRADED_L7_MS);
            if !skip_cross_layer_quality_switch {
                self.try_quality_switch(active_id, &active_name, active_l7_ms, false)
                    .await;
            }
        } else {
            let streak = {
                let mut s = self.active_fail_streak.write().unwrap();
                *s = s.saturating_add(1);
                *s
            };
            let switched_early = if streak == 1 {
                self.try_quality_switch(active_id, &active_name, None, true)
                    .await
            } else {
                false
            };
            if !switched_early && streak >= 1 {
                for cand_id in ordered_failover_candidates(healthy_ids, active_id, None) {
                    if !candidates.iter().any(|(id, ..)| *id == cand_id) {
                        continue;
                    }
                    let l7 = probe_http_target(
                        self.outbound.current_generation(),
                        cand_id,
                    )
                    .await;
                    if !l7.alive {
                        self.node_health.write().unwrap().insert(cand_id, l7);
                        continue;
                    }
                    let l7_ms = l7.latency_ms.unwrap_or(0);
                    self.node_health.write().unwrap().insert(cand_id, l7);
                    let reason = format!("failover streak={streak} l7={l7_ms}ms");
                    if self.apply_auto_switch(
                        active_id,
                        &active_name,
                        cand_id,
                        &reason,
                        true,
                        true,
                    ) {
                        let now = Instant::now();
                        let mut sel = self.auto_selector.lock().unwrap();
                        let quarantine = sel.record_node_failure(active_id, now);
                        eprintln!(
                            "core7 auto-select: quarantined failed node {active_name} for {}s",
                            quarantine.as_secs()
                        );
                        break;
                    }
                }
            }
        }
    }

    fn apply_auto_switch(
        &self,
        old_id: Uuid,
        old_name: &str,
        cand_id: Uuid,
        reason: &str,
        update_preferred: bool,
        flush_proxy_flows: bool,
    ) -> bool {
        if self.outbound.active_node().0 != old_id {
            return false;
        }
        if !self.outbound.switch_active_node(&cand_id.to_string()) {
            return false;
        }
        let (_, new_name, _) = self.outbound.active_node();
        eprintln!("core7 auto-select: {old_name} -> {new_name} ({reason})");
        *self.active_fail_streak.write().unwrap() = 0;
        if update_preferred {
            *self.preferred_node_id.write().unwrap() = Some(cand_id);
        }
        *self.preferred_recover_streak.write().unwrap() = 0;
        self.auto_selector
            .lock()
            .unwrap()
            .record_switch(Instant::now());
        if should_destroy_old_node_sockets(
            flush_proxy_flows,
            crate::outbound::proxy_tcp_profile(),
            self.outbound.is_node_used_by_non_proxy_group(old_id),
        ) && let Some(ref bpf) = self.bpf
        {
            self.outbound.destroy_node_sockets(bpf, old_id);
        }
        if flush_proxy_flows {
            self.outbound.close_active_proxy_flows();
        }
        let ob = Arc::clone(&self.outbound);
        tokio::spawn(async move {
            ob.warm_carriers_with_retry().await;
        });
        true
    }

    async fn try_quality_switch(
        &self,
        active_id: Uuid,
        active_name: &str,
        active_l7_ms: Option<u64>,
        active_l7_failed_once: bool,
    ) -> bool {
        let cand_id = self.auto_selector.lock().unwrap().decide(
            Instant::now(),
            active_id,
            active_l7_ms,
            active_l7_failed_once,
        );
        let Some(cand_id) = cand_id else {
            return false;
        };
        let gen_reg = self.outbound.current_generation();
        let (active_l7_fresh, l7) = if active_l7_failed_once {
            let l7 = probe_http_target(gen_reg, cand_id).await;
            (None, l7)
        } else {
            let (act, cand) = tokio::join!(
                probe_http_target_with_mode(Arc::clone(&gen_reg), active_id, true),
                probe_http_target(gen_reg, cand_id),
            );
            (Some(act), cand)
        };
        let eff_active_l7_ms = match active_l7_fresh {
            Some(act_nh) => {
                let ms = if act_nh.alive { act_nh.latency_ms } else { None };
                self.node_health.write().unwrap().insert(active_id, act_nh);
                ms
            }
            None => active_l7_ms,
        };
        let cand_l7_ms = if l7.alive { l7.latency_ms } else { None };
        self.node_health.write().unwrap().insert(cand_id, l7);
        if AutoSelector::should_accept_l7(eff_active_l7_ms, cand_l7_ms) {
            let cand_ms = cand_l7_ms.unwrap_or(0);
            let reason = match eff_active_l7_ms {
                Some(act) => format!("min_moving_avg l7={cand_ms}ms vs {act}ms"),
                None => format!("min_moving_avg l7={cand_ms}ms after active failure"),
            };
            let active_degraded = active_l7_failed_once
                || eff_active_l7_ms.is_some_and(|ms| ms >= AutoSelector::DEGRADED_L7_MS);
            let switched = self.apply_auto_switch(
                active_id,
                active_name,
                cand_id,
                &reason,
                true,
                active_l7_failed_once,
            );
            if switched && active_degraded {
                let quarantine = self
                    .auto_selector
                    .lock()
                    .unwrap()
                    .record_node_failure(active_id, Instant::now());
                eprintln!(
                    "core7 auto-select: quarantined degraded node {active_name} for {}s",
                    quarantine.as_secs()
                );
            }
            return switched;
        }
        self.auto_selector
            .lock()
            .unwrap()
            .record_l7_reject(cand_id, Instant::now());
        eprintln!("core7 auto-select: skipped candidate {cand_id} after L7 check; backoff 300s");
        false
    }

    fn issue_session_response(&self) -> (u16, Value) {
        let tok = format!("hnk1_usr_{}", Uuid::new_v4().simple());
        let now = now_unix();
        let expires_at = now + 86_400;
        {
            let mut sessions = self.sessions.write().unwrap();
            sessions.retain(|_, expiry| *expiry > now);
            sessions.insert(tok.clone(), expires_at);
        }
        (
            200,
            json!({
                "token": tok,
                "access_token": tok,
                "token_type": "Bearer",
                "expires_at": iso_timestamp(expires_at)
            }),
        )
    }

    fn is_authorized(&self, token: Option<&str>) -> bool {
        token.is_some_and(|token| {
            self.guardian_tokens.contains(token)
                || self.sessions.read().unwrap().get(token).is_some_and(|&expiry| expiry > now_unix())
        })
    }

    fn protection_status_snapshot(&self) -> Value {
        let mut snap = crate::datapath::protection::protection_snapshot(&self.arena);
        let pinned = self.bpf.as_ref().is_some_and(|b| b.is_netkit_peer_pinned());
        if let Some(obj) = snap.as_object_mut() {
            obj.insert("tcx_link_pinned".into(), json!(pinned));
        }
        snap
    }

    fn build_nodes_json(&self) -> Value {
        let health = self.node_health.read().unwrap();
        let candidates = self.outbound.candidate_nodes_snapshot();
        let mut list = Vec::new();
        for (id, name, proto, host, port) in &candidates {
            let h = health.get(id).cloned().unwrap_or_else(|| NodeHealth::pending(false));
            let proto_s = format!("{proto:?}").to_ascii_lowercase();
            let mut sample = h.result();
            sample["purpose"] = json!("data");
            sample["domain"] = json!("tcp");
            sample["transport"] = json!("tcp");
            sample["alive"] = json!(h.alive);
            list.push(json!({
                "id": id.to_string(),
                "name": name,
                "protocol": proto_s,
                "host": host,
                "address": format!("{host}:{port}"),
                "port": port,
                "alive": h.alive,
                "healthy": h.alive,
                "status": if h.state() == "healthy" { "alive" } else { h.state() },
                "state": h.state(),
                "probe_status": sample["probe_status"],
                "latency_ms": h.latency_ms,
                "delay_ms": h.latency_ms,
                "health": [sample]
            }));
        }
        json!({ "nodes": list })
    }

    fn build_groups_json(&self) -> Value {
        let (active_id, active_name, _) = self.outbound.active_node();
        let manual = *self.manual_selected.read().unwrap();
        let policy = self.proxy_policy.read().unwrap().clone();
        let mode_str = if manual { "manual" } else { "auto" };
        let candidates = self.outbound.candidate_nodes_snapshot();

        let all_members: Vec<Value> = candidates
            .iter()
            .map(|(id, name, _, _, _)| {
                json!({
                    "id": id.to_string(),
                    "name": name,
                    "kind": "node"
                })
            })
            .collect();

        let mut groups = vec![json!({
            "id": "Proxy",
            "name": "Proxy",
            "policy": policy,
            "members": all_members,
            "selection": {
                "mode": mode_str,
                "source": mode_str,
                "manual": manual,
                "is_manual": manual,
                "pinned": manual,
                "member_id": active_id.to_string(),
                "member_name": active_name,
                "tcp_member_id": active_id.to_string(),
                "udp_member_id": active_id.to_string(),
                "tcp": { "member_id": active_id.to_string(), "mode": mode_str, "manual": manual },
                "udp": { "member_id": active_id.to_string(), "mode": mode_str, "manual": manual }
            }
        })];

        for (id, name, _, _, _) in &candidates {
            let gtag = format!("G_{name}");
            groups.push(json!({
                "id": gtag,
                "name": gtag,
                "policy": "fixed",
                "members": [{ "id": id.to_string(), "name": name, "kind": "node" }],
                "selection": {
                    "mode": "auto",
                    "manual": false,
                    "member_id": id.to_string(),
                    "member_name": name,
                    "tcp_member_id": id.to_string(),
                    "udp_member_id": id.to_string()
                }
            }));
        }
        json!({ "groups": groups })
    }

    fn build_devices_traffic_json(&self) -> Value {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let gw_ip = Ipv4Addr::from(self.arena.header().gw_ip4_be.to_ne_bytes());
        let is_eligible_ip = |ip: IpAddr| match ip {
            IpAddr::V4(v4) => {
                !v4.is_loopback()
                    && !v4.is_unspecified()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && (gw_ip.is_unspecified() || v4 != gw_ip)
            }
            IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
        };

        let mut map: std::collections::BTreeMap<String, (String, Option<String>, u64, u64, usize, u64)> =
            std::collections::BTreeMap::new();

        if let Some(ref bpf) = self.bpf {
            for (v4, tx, rx) in bpf.dump_lan_traffic() {
                let ip = IpAddr::V4(v4);
                if !is_eligible_ip(ip) {
                    continue;
                }
                let mac = bpf.lookup_lan_mac(v4).map(|m| {
                    format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        m[0], m[1], m[2], m[3], m[4], m[5]
                    )
                });
                let ip_s = v4.to_string();
                map.entry(ip_s.clone())
                    .and_modify(|e| {
                        e.2 = e.2.max(tx);
                        e.3 = e.3.max(rx);
                        if e.1.is_none() {
                            e.1 = mac.clone();
                        }
                    })
                    .or_insert((ip_s, mac, tx, rx, 0, 0));
            }
        }

        let snap = self.outbound.connections.snapshot_client_traffic();
        for (ip, row) in snap.by_ip {
            if !is_eligible_ip(ip) {
                continue;
            }
            let mac = snap.ip_to_mac.get(&ip).cloned();
            let ip_s = ip.to_string();
            let (mut up, mut down, mut active, mut last_seen) = (
                row.upload_bytes,
                row.download_bytes,
                row.active_connections,
                row.last_seen_unix,
            );
            if let Some(m) = mac.as_deref()
                && let Some(mrow) = snap.by_mac.get(m)
            {
                up = up.max(mrow.upload_bytes);
                down = down.max(mrow.download_bytes);
                active = active.max(mrow.active_connections);
                last_seen = last_seen.max(mrow.last_seen_unix);
            }
            map.entry(ip_s.clone())
                .and_modify(|e| {
                    e.2 = e.2.max(up);
                    e.3 = e.3.max(down);
                    e.4 = e.4.max(active);
                    e.5 = e.5.max(last_seen);
                    if e.1.is_none() {
                        e.1 = mac.clone();
                    }
                })
                .or_insert((ip_s, mac, up, down, active, last_seen));
        }

        let devices: Vec<Value> = map
            .into_values()
            .map(|(ip, mac, upload_bytes, download_bytes, active_connections, last_seen_unix)| {
                json!({
                    "ip": ip,
                    "mac": mac.unwrap_or_default(),
                    "upload_bytes": upload_bytes,
                    "download_bytes": download_bytes,
                    "active_connections": active_connections,
                    "last_seen_unix": last_seen_unix,
                })
            })
            .collect();

        json!({
            "timestamp_ms": now_ms,
            "devices": devices,
        })
    }

    fn build_runtime_json(&self) -> Value {
        let h = self.arena.header();
        let (active_id, active_name, active_proto) = self.outbound.active_node();
        let (tx, rx, active_c, total_c) = self.outbound.traffic_snapshot();
        let (wp_floor, wp_live, wp_idle, wp_busy, wp_rotations, wp_mode, wp_rtt_ms) =
            self.outbound.warm_pool_snapshot();
        let mode = self.runtime_mode.read().unwrap().clone();
        let (up_bps, down_bps) = self
            .history
            .read()
            .unwrap()
            .back()
            .map(|s| (s.up_bps, s.down_bps))
            .unwrap_or((0, 0));
        let rss = read_self_rss_bytes();
        let is_suspended = *self.suspended.read().unwrap();
        let state_str = if is_suspended { "suspended" } else { "running" };
        let uptime_secs = self.started_at.elapsed().as_secs();
        let dp_state = if h.datapath_ready != 0 && !is_suspended { "loaded" } else { "suspended" };
        json!({
            "state": state_str,
            "running": !is_suspended,
            "lifecycle": {
                "state": state_str,
                "uptime_seconds": uptime_secs
            },
            "datapath": {
                "kind": "ebpf",
                "state": dp_state,
                "ebpf": {
                    "programs": dp_state,
                    "routing": { "state": "published" }
                }
            },
            "engine": "flit-core",
            "mode": mode,
            "link_profile": match crate::outbound::proxy_tcp_profile() {
                crate::outbound::ProxyTcpProfile::LossTolerant => "de-gwd",
                crate::outbound::ProxyTcpProfile::Configured => "configured",
            },
            "warm_pool": {
                "floor": wp_floor,
                "live": wp_live,
                "idle": wp_idle,
                "busy": wp_busy,
                "rotations": wp_rotations,
                "ewma_rtt_ms": wp_rtt_ms,
                "mode": wp_mode
            },
            "uptime_secs": uptime_secs,
            "active_node": active_name,
            "active_protocol": format!("{active_proto:?}").to_ascii_lowercase(),
            "upload_bytes": tx,
            "download_bytes": rx,
            "tx_bytes": tx,
            "rx_bytes": rx,
            "upload_speed": up_bps,
            "download_speed": down_bps,
            "rss_bytes": rss,
            "active_connections": active_c,
            "total_connections": total_c,
            "traffic": {
                "upload_bytes": tx,
                "download_bytes": rx,
                "upload_bytes_per_sec": up_bps,
                "download_bytes_per_sec": down_bps,
                "bytes": {
                    "upload": tx,
                    "download": rx
                },
                "rates": {
                    "upload_bytes_per_second": up_bps,
                    "download_bytes_per_second": down_bps
                },
                "connections": {
                    "total": active_c,
                    "active": active_c
                }
            },
            "core7_arena": {
                "datapath_ready": h.datapath_ready,
                "cgroup_direct_bypasses": h.cgroup_direct_bypasses,
                "cgroup_proxy_redirects": h.cgroup_proxy_redirects,
                "cn_lpm_hits": h.cn_lpm_hits,
                "proj_hits": h.proj_hits,
                "dns_l1_hits": h.dns_l1_hits,
                "dns_l1_misses": h.dns_l1_misses,
                "netkit_dns_l1_replies": h.netkit_dns_l1_replies,
                "netkit_tx_pkts": h.netkit_tx_pkts,
                "lan_tcx_rx_pkts": h.netkit_tx_pkts,
                "netkit_active": false,
                "lan_tproxy_marks": h.lan_tproxy_marks,
                "sk_lookup_assigns": h.sk_lookup_assigns,
                "sockmap_redirect_pkts": h.sockmap_redirect_pkts,
                "sockmap_redirect_bytes": h.sockmap_redirect_bytes,
                "sock_destroyed_count": h.sock_destroyed_count,
                "userspace_policy": h.userspace_policy
            },
            "udp_datapath": crate::datapath::udp_snapshot(),
            "qos_datapath": crate::datapath::qos_snapshot(),
            "flit_lane": if active_proto == NodeProtocol::Flit {
                self.outbound.current_generation().node_stats(&active_id).map(|s| json!({
                    "floor": s.floor,
                    "live": s.live,
                    "idle": s.idle,
                    "busy": s.busy,
                    "rotations": s.rotations,
                    "ewma_rtt_ms": s.ewma_rtt_ms,
                    "quic_udp_alive": s.quic_udp_alive,
                    "quic_udp_rtt_ms": s.quic_udp_rtt_ms,
                    "quic_udp_hop_port": s.quic_udp_hop_port,
                    "quic_udp_sessions": s.quic_udp_sessions,
                    "quic_udp_fallbacks": s.quic_udp_fallbacks,
                    "quic_tcp_streams": s.quic_tcp_streams,
                    "quic_tcp_fallbacks": s.quic_tcp_fallbacks
                }))
            } else {
                None
            },
            "quadrant_health": self.quadrant_health.snapshot(&active_id.to_string()),
            "protection": self.protection_status_snapshot()
        })
    }

    async fn config_sources(&self) -> (u16, Value) {
        let files = Arc::clone(&self.config_files);
        match tokio::task::spawn_blocking(move || files.read()).await {
            Ok(Ok(sources)) => {
                let revision = flit_config::revision(&sources);
                let sources: Vec<_> = sources.into_iter().map(|source| json!({
                    "id": source.path,
                    "path": source.path,
                    "revision": source.revision,
                    "content": source.content.as_ref(),
                })).collect();
                (200, json!({ "revision": revision, "sources": sources, "engine": "flit-core" }))
            }
            _ => api_error(503, "config_unavailable", "could not read the configuration".into()),
        }
    }

    fn send_supervisor_seal_at(sock: &Path, source: &str, detail: &str) -> Result<()> {
        let params = json!({
            "source": source,
            "detail": detail,
            "subsystems": "core",
        });
        flit_config::supervisor::call_with_timeout(
            sock,
            "vault.seal",
            params,
            Duration::from_secs(5),
        )?;
        Ok(())
    }

    fn notify_supervisor_seal(source: &str, detail: &str) {
        let Some(sock_os) = std::env::var_os("FLIT_SUPERVISOR_SOCK") else {
            return;
        };
        if sock_os.is_empty() {
            return;
        }
        let sock = std::path::PathBuf::from(sock_os);
        if !sock.exists() {
            return;
        }
        let source = source.to_owned();
        let detail = detail.to_owned();
        tokio::task::spawn_blocking(move || {
            let _ = Self::send_supervisor_seal_at(&sock, &source, &detail);
        });
    }

    async fn hot_reload_config(&self, body: &str) -> (u16, Value) {
        let target_generation = if body.trim().is_empty() {
            None
        } else {
            match serde_json::from_str::<ReloadRequest>(body) {
                Ok(req) => req.target_generation,
                Err(err) => {
                    return api_error(
                        400,
                        "invalid_request",
                        format!("invalid reload payload: {err}"),
                    );
                }
            }
        };
        let _update = self.config_updates.lock().await;
        let loaded = match self.config_files.load() {
            Ok(loaded) => loaded,
            Err(err) => return api_error(422, "invalid_config", format!("{err:#}")),
        };
        match Core7Outbound::prepare_gateway(loaded).await {
            Ok(prepared) => {
                let rule_count = self.apply_prepared(prepared);
                // Publish control_generation only after apply_gateway and policy_seq seqlock complete.
                if let Some(target_gen) = target_generation {
                    self.arena.set_control_generation(target_gen);
                }
                Self::notify_supervisor_seal("flit-core.reload", "hot reload committed");
                (200, json!({
                    "state": "reloaded",
                    "rule_count": rule_count,
                    "control_generation": self.arena.header().control_generation,
                    "ok": true,
                    "engine": "flit-core"
                }))
            }
            Err(err) => api_error(422, "reload_failed", format!("{err:#}")),
        }
    }

    fn sync_fast_path_plan(&self, policy: &crate::contracts::ProtectionPolicy) -> Result<(), String> {
        let merged = crate::datapath::protection::merge_protection_qos_tiers(
            self.outbound.userspace_policy(),
            policy,
        )
        .map_err(|err| format!("{err:#}"))?;
        self.arena
            .apply_fast_path_plan(&merged)
            .map_err(|err| format!("{err:#}"))
    }

    fn apply_prepared(&self, prepared: crate::outbound::PreparedGateway) -> usize {
        let rule_count = self.outbound.apply_gateway(prepared, self.bpf.as_deref());
        let prot = self.protection_policy.read().unwrap().clone();
        if let Err(err) = self.sync_fast_path_plan(&prot) {
            eprintln!("fast path disabled: {err}");
            self.arena.set_userspace_policy(true);
        }
        let manual = *self.manual_selected.read().unwrap();
        if manual {
            let pref_id = *self.preferred_node_id.read().unwrap();
            let pref_name = self.preferred_node_name.read().unwrap().clone();
            let mut switched = false;
            if let Some(pid) = pref_id {
                switched = self.outbound.switch_active_node(&pid.to_string());
            }
            if !switched && let Some(ref pname) = pref_name {
                let _ = self.outbound.switch_active_node(pname);
            }
            self.outbound.set_manual_pinned(true);
        }
        let (active_id, active_name, _) = self.outbound.active_node();
        let candidates = self.outbound.candidate_nodes_snapshot();
        self.auto_selector
            .lock()
            .unwrap()
            .prune_candidates(&candidates);
        {
            let mut pref = self.preferred_node_id.write().unwrap();
            let mut pref_name = self.preferred_node_name.write().unwrap();
            if manual || pref.is_none_or(|pid| !candidates.iter().any(|(id, ..)| *id == pid)) {
                *pref = Some(active_id);
                *pref_name = (!active_name.is_empty()).then_some(active_name);
                *self.preferred_recover_streak.write().unwrap() = 0;
            }
        }
        if manual {
            self.persist_proxy_selection();
        }
        let mut health = self.node_health.write().unwrap();
        for (id, _, _, _, _) in candidates {
            health.entry(id).or_insert_with(|| NodeHealth::pending(id == active_id));
        }
        drop(health);
        let closed = self.outbound.close_stale_flows_after_reload();
        if closed > 0 {
            eprintln!("flit-core cut over {closed} active flow(s) whose route changed on reload");
        }
        let outbound = Arc::clone(&self.outbound);
        tokio::spawn(async move { outbound.warm_carriers_with_retry().await; });
        rule_count
    }

    async fn save_config_source(&self, body: &str, apply: bool) -> (u16, Value) {
        let Ok(edit) = serde_json::from_str::<SourceEdit>(body) else {
            return api_error(400, "invalid_source", "expected path, revision and content".into());
        };
        let _update = self.config_updates.lock().await;
        let (prepared, revision) = if apply {
            match self.config_files.preview_write(&edit.path, &edit.revision, &edit.content) {
                Ok((loaded, revision)) => match Core7Outbound::prepare_gateway(loaded).await {
                    Ok(prepared) => (Some(prepared), Some(revision)),
                    Err(err) => return api_error(422, "reload_failed", format!("{err:#}")),
                },
                Err(err) => return config_error(err),
            }
        } else { (None, None) };
        match self.config_files.write_checked(&edit.path, &edit.revision, &edit.content, revision.as_deref()) {
            Ok(source) => {
                if let Some(prepared) = prepared {
                    let rule_count = self.apply_prepared(prepared);
                    Self::notify_supervisor_seal(
                        "flit-core.save_config",
                        &format!("saved and reloaded {}", source.path),
                    );
                    return (200, json!({
                        "path": source.path,
                        "revision": source.revision,
                        "state": "reloaded",
                        "rule_count": rule_count,
                    }));
                }
                Self::notify_supervisor_seal(
                    "flit-core.save_config",
                    &format!("saved {}", source.path),
                );
                (
                    200,
                    json!({
                        "path": source.path,
                        "revision": source.revision,
                        "state": "saved_pending_restart",
                    }),
                )
            }
            Err(err) => config_error(err),
        }
    }

    async fn save_config_source_by_id(&self, raw_id: &str, if_match: Option<&str>, body: &str) -> (u16, Value) {
        let Ok(req) = serde_json::from_str::<Value>(body) else {
            return api_error(400, "invalid_source", "expected JSON object with content".into());
        };
        let Some(content) = req.get("content").and_then(Value::as_str) else {
            return api_error(400, "invalid_source", "missing content field".into());
        };
        let decoded_id = percent_decode(raw_id);
        let files = Arc::clone(&self.config_files);
        let Ok(Ok(sources)) = tokio::task::spawn_blocking(move || files.read()).await else {
            return api_error(503, "config_unavailable", "could not read the configuration".into());
        };
        let Some(matched) = sources.iter().find(|source| source.path == decoded_id) else {
            return api_error(404, "unknown_source", format!("unknown configuration source {decoded_id}"));
        };
        let rev = if_match
            .map(|h| h.trim().trim_start_matches("W/").trim_matches('"').to_string())
            .filter(|h| !h.is_empty() && h != "*")
            .unwrap_or_else(|| matched.revision.clone());
        let edit = json!({
            "path": matched.path,
            "revision": rev,
            "content": content,
        });
        let (code, mut val) = self.save_config_source(&edit.to_string(), true).await;
        if code == 200
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert("source_id".into(), json!(matched.path));
            obj.insert("state".into(), json!("applied"));
            obj.insert("status".into(), json!("succeeded"));
            obj.insert("ok".into(), json!(true));
        }
        (code, val)
    }

    async fn validate_config_sources(&self, body: &str) -> (u16, Value) {
        let Ok(req) = serde_json::from_str::<Value>(body) else {
            return api_error(400, "invalid_request", "expected JSON object".into());
        };
        let Some(items) = req.get("sources").and_then(Value::as_array) else {
            return (200, json!({ "valid": true, "ok": true }));
        };
        let files = Arc::clone(&self.config_files);
        let Ok(Ok(existing)) = tokio::task::spawn_blocking(move || files.read()).await else {
            return api_error(503, "config_unavailable", "could not read the configuration".into());
        };
        for item in items {
            let path = item.get("path").and_then(Value::as_str).unwrap_or("");
            let content = item.get("content").and_then(Value::as_str).unwrap_or("");
            let Some(matched) = existing.iter().find(|source| source.path == path) else {
                return api_error(400, "unknown_source", format!("unknown configuration source {path}"));
            };
            if let Err(err) = self.config_files.preview_write(&matched.path, &matched.revision, content) {
                return config_error(err);
            }
        }
        (200, json!({ "valid": true, "ok": true }))
    }

    async fn restore_config(&self, body: &str, apply: bool) -> (u16, Value) {
        let Ok(restore) = serde_json::from_str::<RestoreConfig>(body) else {
            return api_error(400, "invalid_backup", "expected a Flit backup and the current revision".into());
        };
        let _update = self.config_updates.lock().await;
        let prepared = if apply {
            let loaded = match self.config_files.preview_restore(&restore.backup) {
                Ok(loaded) => loaded,
                Err(err) => return config_error(err),
            };
            match Core7Outbound::prepare_gateway(loaded).await {
                Ok(prepared) => Some(prepared),
                Err(err) => return api_error(422, "reload_failed", format!("{err:#}")),
            }
        } else { None };
        if let Err(err) = self.config_files.restore_managed(&restore.backup, &restore.revision) {
            return config_error(err);
        }
        match prepared {
            Some(prepared) => {
                let rule_count = self.apply_prepared(prepared);
                Self::notify_supervisor_seal("flit-core.restore_config", "restored and reloaded config");
                (200, json!({
                    "state": "reloaded",
                    "rule_count": rule_count,
                    "ok": true,
                    "engine": "flit-core"
                }))
            }
            None => {
                Self::notify_supervisor_seal("flit-core.restore_config", "restored config");
                (200, json!({"state": "saved_pending_restart"}))
            }
        }
    }

    async fn edit_node(&self, request: Option<NewNode>, id: Option<Uuid>) -> (u16, Value) {
        let _update = self.config_updates.lock().await;
        let files = Arc::clone(&self.config_files);
        let action = if request.is_some() { "added node" } else { "removed node" };
        let result = tokio::task::spawn_blocking(move || match (request, id) {
            (Some(node), None) => files.add_node(node.name.trim(), node.link.trim()),
            (None, Some(id)) => files.remove_node(id),
            _ => Err(EditError::UnknownSource),
        }).await;
        match result {
            Ok(Ok(source)) => {
                Self::notify_supervisor_seal("flit-core.edit_node", action);
                (200, json!({"path": source.path, "revision": source.revision, "state": "saved_pending_restart"}))
            }
            Ok(Err(err)) => config_error(err),
            Err(_) => api_error(503, "config_unavailable", "could not edit the node configuration".into()),
        }
    }

    async fn provider_request(&self, method: &str, path: &str, body: &str) -> (u16, Value) {
        if method == "POST" && path == "/api/v1/providers" {
            let Ok(provider) = serde_json::from_str::<NewSubscription>(body) else {
                return api_error(400, "invalid_provider", "expected subscription name and URL".into());
            };
            let _update = self.config_updates.lock().await;
            let files = Arc::clone(&self.config_files);
            return match tokio::task::spawn_blocking(move || files.add_subscription(provider.name.trim(), provider.url.trim())).await {
                Ok(Ok(source)) => {
                    Self::notify_supervisor_seal("flit-core.provider", "added subscription");
                    (200, json!({"path":source.path, "revision":source.revision, "state":"saved_pending_restart"}))
                }
                Ok(Err(err)) => config_error(err),
                Err(_) => api_error(503, "config_unavailable", "could not edit subscriptions".into()),
            };
        }
        let files = Arc::clone(&self.config_files);
        let Ok(Ok((sources, store))) = tokio::task::spawn_blocking(move || files.subscriptions()).await else {
            return api_error(503, "config_unavailable", "could not read Flit subscriptions".into());
        };
        if method == "GET" {
            let list = crate::providers::list(sources, store);
            return (200, json!({ "providers": list, "subscriptions": list }));
        }
        let target = path.trim_start_matches("/api/v1/providers/");
        let id = target.strip_suffix("/refresh").unwrap_or(target).parse::<Uuid>().ok();
        let Some(provider) = sources.into_iter().find(|provider| Some(crate::providers::id(provider)) == id) else {
            return api_error(404, "unknown_provider", "subscription does not exist".into());
        };
        if method == "DELETE" {
            let _update = self.config_updates.lock().await;
            let files = Arc::clone(&self.config_files);
            return match tokio::task::spawn_blocking(move || files.remove_subscription(&provider)).await {
                Ok(Ok(source)) => {
                    Self::notify_supervisor_seal("flit-core.provider", "removed subscription");
                    (200, json!({"path":source.path, "revision":source.revision, "state":"saved_pending_restart"}))
                }
                Ok(Err(err)) => config_error(err),
                Err(_) => api_error(503, "config_unavailable", "could not remove subscription".into()),
            };
        }
        let Ok(_permit) = self.provider_fetches.try_acquire() else {
            return api_error(503, "provider_busy", "too many refresh requests".into());
        };
        let cached = store && provider.cache;
        let config = match self.config_files.load() {
            Ok(loaded) => loaded.config,
            Err(_) => return api_error(503, "config_unavailable", "could not read Flit configuration".into()),
        };
        match crate::providers::refresh(provider, config).await {
            Ok(nodes) => {
                if cached {
                    Self::notify_supervisor_seal("flit-core.provider_refresh", "refreshed cached subscription");
                }
                (200, json!({
                    "state": if cached { "saved_pending_restart" } else { "validated_without_cache" },
                    "node_count": nodes.len(),
                }))
            }
            Err(_) => api_error(502, "provider_fetch_failed", "could not refresh the subscription through its configured route".into()),
        }
    }

    async fn queue_restart(&self) -> (u16, Value) {
        let files = Arc::clone(&self.config_files);
        match tokio::task::spawn_blocking(move || files.read()).await {
            Ok(Ok(_)) => {}
            _ => return api_error(422, "invalid_config", "fix the configuration before restarting the gateway".into()),
        }
        if flit_config::supervisor::is_available() {
            let sock = flit_config::supervisor::socket_path();
            let res = tokio::task::spawn_blocking(move || {
                flit_config::supervisor::call(
                    &sock,
                    "service.restart",
                    json!({"component": "flit-core"}),
                )
            })
            .await;
            return match res {
                Ok(Ok(_)) => (202, json!({"state":"restart_queued", "engine":"flit-core"})),
                _ => api_error(503, "restart_unavailable", "could not queue the Flit service restart".into()),
            };
        }
        if std::env::var_os("INVOCATION_ID").is_none() {
            return api_error(501, "reload_unavailable", "start the gateway with flit-core.service to apply configuration".into());
        }
        let restart = tokio::process::Command::new("systemd-run")
            .args(["--quiet", "--unit=flit-config-apply", "--on-active=1s", "--timer-property=AccuracySec=100ms",
                "/usr/bin/systemctl", "try-restart", "flit-core.service"])
            .status().await;
        if restart.is_ok_and(|status| status.success()) {
            (202, json!({"state":"restart_queued", "engine":"flit-core"}))
        } else {
            api_error(503, "restart_unavailable", "could not queue the Flit service restart".into())
        }
    }

    // Invoked only after dispatch_request validates the bearer. Sensitive
    // arguments travel over stdin, never via shell interpolation or argv.
    async fn admin_operation(body: &str) -> (u16, Value) {
        use std::process::Stdio;
        if body.len() > 8192 {
            return api_error(413, "oversize", "operation too large".into());
        }
        if flit_config::supervisor::is_available() {
            let Ok(params) = serde_json::from_str::<Value>(body) else {
                return api_error(400, "invalid_admin", "invalid admin operation".into());
            };
            let sock = flit_config::supervisor::socket_path();
            return match tokio::task::spawn_blocking(move || {
                flit_config::supervisor::call(&sock, "host.admin_op", params)
            })
            .await
            {
                Ok(Ok(data)) => (200, data),
                Ok(Err(err)) => api_error(422, "admin_rejected", err.to_string().chars().take(256).collect()),
                Err(_) => api_error(503, "admin_unavailable", "operation unavailable".into()),
            };
        }
        let run = async {
            let mut child = tokio::process::Command::new("/usr/bin/flit")
                .arg("admin-operation")
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                .kill_on_drop(true).spawn()?;
            let mut input = child.stdin.take().unwrap();
            input.write_all(body.as_bytes()).await?;
            drop(input);
            child.wait_with_output().await
        };
        match tokio::time::timeout(Duration::from_secs(900), run).await {
            Ok(Ok(out)) if out.status.success() => match serde_json::from_slice(&out.stdout) {
                Ok(data) => (200, data),
                Err(_) => api_error(502,"admin_failed","invalid operation result".into()),
            },
            Ok(Ok(out)) => api_error(422,"admin_rejected",String::from_utf8_lossy(&out.stderr).chars().take(256).collect()),
            _ => api_error(503,"admin_unavailable","operation unavailable".into()),
        }
    }

    async fn network_request(&self, body: Option<&str>) -> (u16, Value) {
        let mut args = vec!["network".to_owned()];
        if let Some(body) = body {
            let Ok(request) = serde_json::from_str::<NetworkRequest>(body) else {
                return api_error(400, "invalid_network", "invalid network request".into());
            };
            match request.action.as_str() {
                "preview" | "apply" => args.extend([request.action, request.interface, request.address, request.gateway]),
                "confirm" | "rollback" if request.id.parse::<Uuid>().is_ok() => args.extend([request.action, request.id]),
                _ => return api_error(400, "invalid_network", "invalid network operation".into()),
            }
        } else {
            args.push("status".into());
        }
        if flit_config::supervisor::is_available() {
            let sock = flit_config::supervisor::socket_path();
            let sub_args = args[1..].to_vec();
            return match tokio::task::spawn_blocking(move || {
                flit_config::supervisor::call(&sock, "host.network", json!({"args": sub_args}))
            })
            .await
            {
                Ok(Ok(result)) => (200, result),
                Ok(Err(err)) => api_error(422, "network_rejected", err.to_string().chars().take(512).collect()),
                Err(_) => api_error(503, "network_unavailable", "Flit network management is unavailable".into()),
            };
        }
        let output = tokio::time::timeout(Duration::from_secs(20),
            tokio::process::Command::new("/usr/bin/flit").args(args).kill_on_drop(true).output()).await;
        match output {
            Ok(Ok(result)) if result.status.success() => match serde_json::from_slice::<Value>(&result.stdout) {
                Ok(result) => (200, result),
                Err(_) => api_error(503, "network_unavailable", "invalid Flit network status".into()),
            },
            Ok(Ok(result)) => api_error(422, "network_rejected", String::from_utf8_lossy(&result.stderr).chars().take(512).collect()),
            _ => api_error(503, "network_unavailable", "Flit network management is unavailable".into()),
        }
    }

    fn build_rules_json(&self) -> Value {
        let (rows, fallback) = self.outbound.compiled_rules_snapshot();
        let mut rules: Vec<_> = rows
            .into_iter()
            .map(|(id, expression, outbound, must)| {
                let raw = format!("{expression} -> {outbound}");
                json!({
                    "index": id,
                    "expression": expression,
                    "outbound": outbound,
                    "must": must,
                    "raw": raw,
                })
            })
            .collect();
        let fallback_name = fallback.as_ref().map(|f| f.outbound.clone());
        if let Some(fallback) = fallback {
            rules.push(json!({
                "index": rules.len(),
                "expression": "fallback",
                "outbound": fallback.outbound,
                "must": fallback.must,
                "raw": format!("fallback: {}", fallback.outbound),
            }));
        }
        json!({ "rules": rules, "fallback": fallback_name })
    }

    async fn handle_probe_post(&self, body: &str) -> (u16, Value) {
        let req: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
        let Some(kind) = ProbeKind::parse(req.get("kind").and_then(Value::as_str).unwrap_or("tcp_connect")) else {
            return api_error(400, "unsupported_probe_kind", "expected http or tcp_connect".into());
        };
        let target_node_id = req
            .get("target")
            .and_then(|t| t.get("node_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let targets: Vec<_> = self
            .outbound
            .candidate_nodes_snapshot()
            .into_iter()
            .filter(|(id, name, _, _, _)| match target_node_id.as_deref() {
                Some(want) => {
                    id.to_string().eq_ignore_ascii_case(want) || name.eq_ignore_ascii_case(want)
                }
                None => true,
            })
            .collect();

        let active_id_now = self.outbound.active_node().0;
        let mut futs = Vec::with_capacity(targets.len());
        for (id, name, proto, host, port) in targets {
            let gen_c = self.outbound.current_generation();
            let use_prod = id == active_id_now;
            futs.push(tokio::spawn(async move {
                let actual_kind = effective_probe_kind(kind, proto);
                let nh = match actual_kind {
                    ProbeKind::Http => probe_http_target_with_mode(gen_c, id, use_prod).await,
                    ProbeKind::TcpConnect => probe_tcp_endpoint(&host, port, proto).await,
                };
                let quadrant = probe_quadrant_for(&host, proto);
                (id, name, nh, quadrant, proto)
            }));
        }
        let mut rows = Vec::new();
        let observed_at = now_unix();
        for f in futs {
            if let Ok((id, name, nh, quadrant, proto)) = f.await {
                if kind == ProbeKind::TcpConnect || is_udp_only_protocol(proto) {
                    let outcome = if nh.alive {
                        crate::health::ProbeOutcome::Success
                    } else {
                        crate::health::ProbeOutcome::Failure
                    };
                    self.quadrant_health
                        .observe(&id.to_string(), quadrant, outcome, observed_at);
                }
                self.node_health.write().unwrap().insert(id, nh.clone());
                let mut row = nh.result();
                row["node_id"] = json!(id);
                row["member_id"] = json!(id);
                row["resolved_leaf_node_id"] = json!(id);
                row["node_name"] = json!(name);
                row["status"] = json!(if nh.alive { "succeeded" } else { "failed" });
                rows.push(row);
            }
        }

        let op_id = format!("op_{}", Uuid::new_v4().simple());
        let finished_at = iso_now();
        let op_val = json!({
            "id": op_id,
            "operation_id": op_id,
            "kind": kind.name(),
            "status": "succeeded",
            "finished_at": finished_at,
            "result": {
                "kind": kind.name(),
                "results": rows
            }
        });
        {
            let mut ops = self.operations.write().unwrap();
            if ops.len() > 128 {
                ops.clear();
            }
            ops.insert(op_id.clone(), op_val.clone());
        }
        (200, op_val)
    }

    async fn dispatch_request(
        &self,
        method: &str,
        path: &str,
        auth: Option<&str>,
        if_match: Option<&str>,
        key: Option<&str>,
        body: &str,
    ) -> (u16, Value) {
        let execute = || self.handle_request(method, path, auth, if_match, body);
        let Some((token, key)) = auth.and_then(bearer_token).zip(key).filter(|(token, _)| {
            matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
                && !path.starts_with("/api/v1/auth/")
                && self.is_authorized(Some(token))
        }) else {
            return execute().await;
        };
        if key.is_empty() || key.len() > 128 {
            return api_error(400, "invalid_idempotency_key", "invalid idempotency key".into());
        }
        let fingerprint = Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            &serde_json::to_vec(&(method, path, if_match, body)).expect("serialize request fields"),
        );
        let request = {
            let mut cache = self.idempotency.lock().unwrap();
            cache.retain(|_, entry| entry.response.get()
                .map_or_else(|| Arc::strong_count(entry) > 1, |(at, _)| at.elapsed() < Duration::from_secs(120)));
            let cache_key = (token.to_owned(), key.to_owned());
            if let Some(request) = cache.get(&cache_key) {
                if request.fingerprint != fingerprint {
                    return api_error(409, "idempotency_conflict", "idempotency key already used for another request".into());
                }
                Arc::clone(request)
            } else {
                if cache.len() >= 256 {
                    return api_error(503, "idempotency_capacity", "too many recent writes".into());
                }
                let request = Arc::new(IdempotentRequest {
                    fingerprint,
                    response: tokio::sync::OnceCell::new(),
                });
                cache.insert(cache_key, Arc::clone(&request));
                request
            }
        };
        request.response.get_or_init(|| async {
            let result = execute().await;
            (Instant::now(), result)
        }).await.1.clone()
    }

    async fn handle_request(&self, method: &str, raw_path: &str, auth_hdr: Option<&str>, if_match: Option<&str>, body: &str) -> (u16, Value) {
        let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));

        if method == "GET" && (path == "/api" || path == "/api/") {
            let setup_required = !admin_is_initialized(Path::new(ADMIN_DB_PATH));
            return (
                200,
                json!({
                    "api_major": 1,
                    "name": "flit-core",
                    "engine": "flit-core",
                    "auth": { "mode": "password", "setup_required": setup_required },
                    "links": {
                        "auth_login": "/api/v1/auth/login",
                        "auth_setup": "/api/v1/auth/setup"
                    }
                }),
            );
        }

        if method == "POST" && path == "/api/v1/auth/login" {
            let req: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
            let username = req.get("username").and_then(|v| v.as_str()).unwrap_or("");
            let password = req.get("password").and_then(|v| v.as_str()).unwrap_or("");
            if !verify_admin_password_db(username, password) {
                return (
                    401,
                    json!({ "error": { "code": "invalid_credentials", "message": "invalid username or password" } }),
                );
            }
            return self.issue_session_response();
        }

        if method == "POST" && path == "/api/v1/auth/setup" {
            let req: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
            let username = req.get("username").and_then(|v| v.as_str()).unwrap_or("").trim();
            let password = req.get("password").and_then(|v| v.as_str()).unwrap_or("");
            return match setup_initial_admin(Path::new(ADMIN_DB_PATH), username, password) {
                Ok(()) => self.issue_session_response(),
                Err((status, code, msg)) => api_error(status, code, msg),
            };
        }

        let token = auth_hdr.and_then(bearer_token);
        if !self.is_authorized(token) {
            return (
                401,
                json!({ "error": { "code": "unauthorized", "message": "invalid or missing bearer token" } }),
            );
        }

        if method == "POST" && path == "/api/v1/auth/logout" {
            if let Some(token) = token {
                self.sessions.write().unwrap().remove(token);
            }
            return (200, json!({ "ok": true }));
        }

        match (method, path) {
            ("GET", "/api/v1/version") => (
                200,
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "engine": "flit-core",
                    "kernel": crate::kernel7::probe().release,
                    "api_version": "v1"
                }),
            ),
            ("GET", "/api/v1/capabilities") => {
                let hdr = self.arena.header();
                let arena_ready = self.bpf.is_some() && hdr.datapath_ready != 0;
                let sk_lookup_attached = arena_ready && hdr.gateway_sk_lookup != 0;
                let sockhash_enabled =
                    std::env::var_os("FLIT_EXPERIMENTAL_SOCKMAP").is_some_and(|v| v == "1");
                (
                    200,
                    build_capabilities_json(
                        &crate::kernel7::probe(),
                        arena_ready,
                        sk_lookup_attached,
                        sockhash_enabled,
                    ),
                )
            }
            ("GET", "/api/v1/status") | ("GET", "/api/v1/runtime") => {
                (200, self.build_runtime_json())
            }
            ("GET", "/api/v1/runtime/outbounds") => {
                let (active_id, active_name, _) = self.outbound.active_node();
                let (tx, rx, active_c, total_c) = self.outbound.proxy_traffic_snapshot();
                let (d_tx, d_rx, d_active, d_total) = self.outbound.direct_traffic_snapshot();
                let h = self.arena.header();
                (
                    200,
                    json!({
                        "outbounds": [
                            {
                                "id": active_id.to_string(),
                                "name": active_name,
                                "group": "Proxy",
                                "upload_bytes": tx,
                                "download_bytes": rx,
                                "tx_bytes": tx,
                                "rx_bytes": rx,
                                "active_connections": active_c,
                                "total_connections": total_c
                            },
                            {
                                "id": "direct",
                                "name": "direct",
                                "group": "direct",
                                "upload_bytes": d_tx,
                                "download_bytes": d_rx,
                                "tx_bytes": d_tx,
                                "rx_bytes": d_rx,
                                "active_connections": d_active,
                                "total_connections": d_total + h.cgroup_direct_bypasses
                            }
                        ]
                    }),
                )
            }
            ("GET", "/api/v1/runtime/memory") => {
                let rss = read_self_rss_bytes();
                (200, json!({
                    "rss_bytes": rss,
                    "memory_bytes": rss,
                    "process": { "rss_bytes": rss },
                    "kernel": { "ebpf_bytes": 0 },
                    "engine": "flit-core"
                }))
            }
            ("GET", "/api/v1/runtime/traffic/history") => {
                let pts: Vec<Value> = self
                    .history
                    .read()
                    .unwrap()
                    .iter()
                    .map(|s| {
                        json!({
                            "timestamp": s.ts,
                            "ts": s.ts_unix,
                            "upload_bytes_per_sec": s.up_bps,
                            "download_bytes_per_sec": s.down_bps,
                            "upload_bytes_per_second": s.up_bps,
                            "download_bytes_per_second": s.down_bps,
                            "upload_speed": s.up_bps,
                            "download_speed": s.down_bps
                        })
                    })
                    .collect();
                (200, json!({ "points": pts, "samples": pts }))
            }
            ("GET", "/api/v1/runtime/memory/history") => {
                let pts: Vec<Value> = self
                    .history
                    .read()
                    .unwrap()
                    .iter()
                    .map(|s| {
                        json!({
                            "timestamp": s.ts,
                            "ts": s.ts_unix,
                            "rss_bytes": s.rss_bytes
                        })
                    })
                    .collect();
                (200, json!({ "points": pts, "samples": pts }))
            }
            ("GET", "/api/v1/datapath") => {
                let h = self.arena.header();
                (
                    200,
                    json!({
                        "engine": "flit-core",
                        "ready": h.datapath_ready != 0,
                        "cn_lpm_hits": h.cn_lpm_hits,
                        "proj_hits": h.proj_hits,
                        "dns_l1_hits": h.dns_l1_hits,
                        "cgroup_direct_bypasses": h.cgroup_direct_bypasses,
                        "cgroup_proxy_redirects": h.cgroup_proxy_redirects,
                        "sockmap_redirect_pkts": h.sockmap_redirect_pkts,
                        "sockmap_redirect_bytes": h.sockmap_redirect_bytes,
                        "sock_destroyed_count": h.sock_destroyed_count,
                        "feature_flags": h.feature_flags,
                        "ebpf_datapath_flags": h.ebpf_datapath_flags,
                        "routing_mode": h.routing_mode,
                        "quic_icmp_rejects": h.quic_icmp_rejects,
                        "nf_quic_drops": h.nf_quic_drops,
                        "egress_qos_hi_pkts": h.egress_qos_hi_pkts,
                        "carrier_retrans_events": h.carrier_retrans_events,
                        "carrier_degraded_evictions": h.carrier_degraded_evictions,
                        "uring_zc_tx_bytes": h.uring_zc_tx_bytes,
                        "uring_zc_sends": h.uring_zc_sends,
                        "uring_regular_sends": h.uring_regular_sends,
                        "uring_rx_bytes": h.uring_rx_bytes
                    }),
                )
            }
            ("POST", "/api/v1/datapath/features") => {
                #[derive(Deserialize)]
                struct FeatureToggle {
                    quic_reject: Option<bool>,
                    pkt_qos: Option<bool>,
                    icmp_gate: Option<bool>,
                }
                match serde_json::from_str::<FeatureToggle>(body) {
                    Ok(req) => {
                        if let Some(enabled) = req.quic_reject {
                            self.arena.set_feature_bit(crate::arena::CORE7_FEAT_QUIC_REJECT, enabled);
                        }
                        if let Some(enabled) = req.pkt_qos {
                            self.arena.set_feature_bit(crate::arena::CORE7_FEAT_PKT_QOS, enabled);
                        }
                        if let Some(enabled) = req.icmp_gate {
                            self.arena.set_feature_bit(crate::arena::CORE7_FEAT_ICMP_GATE, enabled);
                        }
                        let h = self.arena.header();
                        (
                            200,
                            json!({
                                "ok": true,
                                "feature_flags": h.feature_flags,
                                "ebpf_datapath_flags": h.ebpf_datapath_flags,
                                "quic_reject": (h.feature_flags & crate::arena::CORE7_FEAT_QUIC_REJECT) != 0,
                                "pkt_qos": (h.feature_flags & crate::arena::CORE7_FEAT_PKT_QOS) != 0,
                                "icmp_gate": (h.feature_flags & crate::arena::CORE7_FEAT_ICMP_GATE) != 0
                            }),
                        )
                    }
                    Err(_) => api_error(
                        400,
                        "invalid_features",
                        "expected {quic_reject?, pkt_qos?, icmp_gate?}".into(),
                    ),
                }
            }
            ("GET", "/api/v1/nodes") => (200, self.build_nodes_json()),
            ("POST", "/api/v1/nodes") => {
                match serde_json::from_str::<NewNode>(body) {
                    Ok(node) => self.edit_node(Some(node), None).await,
                    Err(_) => api_error(400, "invalid_node", "expected node name and link".into()),
                }
            }
            ("DELETE", path) if path.starts_with("/api/v1/nodes/") => {
                match path.trim_start_matches("/api/v1/nodes/").parse::<Uuid>() {
                    Ok(id) => self.edit_node(None, Some(id)).await,
                    Err(_) => api_error(400, "invalid_node", "invalid node identity".into()),
                }
            }
            ("GET", "/api/v1/groups") => (200, self.build_groups_json()),
            ("GET", p) if p.starts_with("/api/v1/groups/") && !p.ends_with("/selection") && !p.ends_with("/config") => {
                let want = percent_decode(p.trim_start_matches("/api/v1/groups/"));
                let all = self.build_groups_json();
                if let Some(found) = all["groups"].as_array().and_then(|arr| {
                    arr.iter().find(|g| {
                        g["id"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(&want))
                            || g["name"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(&want))
                    })
                }) {
                    (200, found.clone())
                } else {
                    api_error(404, "not_found", "group not found".into())
                }
            }
            ("PATCH", p) if p.starts_with("/api/v1/groups/") && p.ends_with("/config") => {
                let group_id = percent_decode(
                    p.trim_start_matches("/api/v1/groups/")
                        .trim_end_matches("/config"),
                );
                if !group_id.eq_ignore_ascii_case("Proxy") {
                    return api_error(
                        400,
                        "fixed_group",
                        format!("group '{group_id}' uses a fixed single-node policy"),
                    );
                }
                let Some(raw_policy) = parse_group_policy_patch(body) else {
                    return api_error(
                        400,
                        "invalid_group_patch",
                        "expected policy patch for group config".into(),
                    );
                };
                let Some(norm_policy) = normalize_proxy_policy(&raw_policy) else {
                    return api_error(
                        400,
                        "unsupported_policy",
                        format!("unsupported group policy '{raw_policy}'"),
                    );
                };
                let manual = is_manual_lock_policy(norm_policy);
                *self.proxy_policy.write().unwrap() = norm_policy.to_string();
                *self.manual_selected.write().unwrap() = manual;
                self.outbound.set_manual_pinned(manual);
                let (id, name, _) = self.outbound.active_node();
                *self.preferred_node_id.write().unwrap() = Some(id);
                *self.preferred_node_name.write().unwrap() = (!name.is_empty()).then_some(name.clone());
                *self.preferred_recover_streak.write().unwrap() = 0;
                self.auto_selector.lock().unwrap().reset_transient();
                self.persist_proxy_selection();
                (
                    200,
                    json!({
                        "ok": true,
                        "status": "succeeded",
                        "policy": norm_policy,
                        "manual": manual,
                        "member_id": id.to_string(),
                        "member_name": name
                    }),
                )
            }
            ("GET", "/api/v1/runtime/settings") => {
                let mode = self.runtime_mode.read().unwrap().clone();
                (200, json!({ "mode": mode, "engine": "flit-core" }))
            }
            ("PATCH", "/api/v1/runtime/settings") => (200, json!({ "ok": true })),
            ("GET", "/api/v1/geodata") => {
                let geoip = std::fs::metadata("/var/lib/flit/geoip.dat").ok().map(|m| m.len());
                let geosite = std::fs::metadata("/var/lib/flit/geosite.dat").ok().map(|m| m.len());
                (200, json!({ "geoip": { "present": geoip.is_some(), "size": geoip.unwrap_or(0) }, "geosite": { "present": geosite.is_some(), "size": geosite.unwrap_or(0) } }))
            }
            ("GET", "/api/v1/dns/rules") => (200, json!({ "rules": [], "fallback": "direct" })),
            ("GET", "/api/v1/dns/cache") => (200, json!({ "entries": [] })),
            ("POST", "/api/v1/probes") => self.handle_probe_post(body).await,
            ("GET", p) if p.starts_with("/api/v1/operations/") => {
                let op_id = p.trim_start_matches("/api/v1/operations/");
                if let Some(op) = self.operations.read().unwrap().get(op_id).cloned() {
                    (200, op)
                } else {
                    (404, json!({ "error": { "code": "not_found", "message": "operation not found" } }))
                }
            }
            ("GET", "/api/v1/x-flit/runtime/mode" | "/api/v1/x-honk/runtime/mode") => {
                let mode = self.runtime_mode.read().unwrap().clone();
                (200, json!({ "mode": mode, "current": mode, "runtime_mode": mode }))
            }
            ("PUT", "/api/v1/x-flit/runtime/mode" | "/api/v1/x-honk/runtime/mode") => {
                if let Ok(v) = serde_json::from_str::<Value>(body)
                    && let Some(m) = v.get("mode").and_then(|x| x.as_str())
                {
                    let norm = m.trim().to_ascii_lowercase();
                    if matches!(norm.as_str(), "rule" | "global" | "direct") {
                        *self.runtime_mode.write().unwrap() = norm.clone();
                        self.outbound.set_routing_mode(&norm);
                        self.arena.set_routing_mode(match norm.as_str() {
                            "direct" => crate::arena::CORE7_ROUTE_MODE_DIRECT,
                            "global" => crate::arena::CORE7_ROUTE_MODE_GLOBAL,
                            _ => crate::arena::CORE7_ROUTE_MODE_RULE,
                        });
                        let prot = self.protection_policy.read().unwrap().clone();
                        if let Err(err) = self.sync_fast_path_plan(&prot) {
                            eprintln!("fast path disabled: {err}");
                            self.arena.set_userspace_policy(true);
                        }
                        let is_suspended = *self.suspended.read().unwrap();
                        let active = !is_suspended && norm != "direct";
                        if norm == "direct"
                            && let Some(ref bpf) = self.bpf
                        {
                            self.outbound
                                .destroy_node_sockets(bpf, self.outbound.active_node().0);
                        }
                        self.arena.set_datapath_ready(active);
                        return (200, json!({ "mode": norm, "datapath_ready": active, "ok": true }));
                    }
                }
                (400, json!({ "error": { "code": "invalid_mode", "message": "expected rule|global|direct" } }))
            }
            ("POST", "/api/v1/routing/trace") => {
                let raw_req: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
                let req = raw_req.get("input").unwrap_or(&raw_req);
                let domain = req
                    .get("domain")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let dip = req
                    .get("dst_ip")
                    .or_else(|| req.get("dip"))
                    .or_else(|| req.get("ip"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let dport = req
                    .get("dst_port")
                    .or_else(|| req.get("dport"))
                    .or_else(|| req.get("port"))
                    .and_then(|v| v.as_u64())
                    .and_then(|value| u16::try_from(value).ok())
                    .unwrap_or(443);
                let dst_ip = dip.parse::<IpAddr>().unwrap_or(Ipv4Addr::UNSPECIFIED.into());
                let field = |name: &str| {
                    req.get(name)
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned)
                };
                let src_ip = field("src_ip")
                    .or_else(|| field("src"))
                    .and_then(|ip| ip.parse().ok())
                    .unwrap_or(Ipv4Addr::UNSPECIFIED.into());
                let mac = field("mac")
                    .or_else(|| field("src_mac"))
                    .map(|m| m.to_ascii_lowercase());
                let protocol = if field("network")
                    .or_else(|| field("protocol"))
                    .is_some_and(|p| p.eq_ignore_ascii_case("udp"))
                {
                    "udp"
                } else {
                    "tcp"
                };
                let flow = ConnectionInfo {
                    domain: (!domain.is_empty()).then_some(domain),
                    dst_ip,
                    dst_port: dport,
                    src_ip,
                    src_port: req["src_port"]
                        .as_u64()
                        .and_then(|port| u16::try_from(port).ok())
                        .unwrap_or(0),
                    protocol,
                    process_name: field("process_name").or_else(|| field("pname")),
                    mac,
                    dscp: req["dscp"]
                        .as_u64()
                        .and_then(|number| u8::try_from(number).ok())
                        .filter(|value| *value < 64),
                };
                let (outbound, rule, mark) = if matches!(dport, 22 | 53 | 9526 | 9527 | 9528)
                    || matches!(dst_ip, IpAddr::V4(ip) if ip.is_private() || ip.is_loopback() || ip.is_link_local())
                {
                    ("direct".to_string(), "gateway bypass".to_string(), None)
                } else {
                    self.outbound.route(&flow)
                };
                let kind = match outbound.to_ascii_lowercase().as_str() {
                    "direct" => "direct",
                    "block" | "reject" | "reject_rst" | "reject_icmp" | "reject(rst)" | "reject(icmp)" => "block",
                    _ => "proxy",
                };
                let selected = (kind == "proxy").then(|| self.outbound.peek_route_node(&outbound)).flatten();

                (
                    200,
                    json!({
                        "outbound": outbound,
                        "action": outbound,
                        "outbound_kind": kind,
                        "group": outbound,
                        "selected_node": selected.as_ref().map(|(_, name, _)| name),
                        "selected_protocol": selected.as_ref().map(|(_, _, protocol)| format!("{protocol:?}").to_ascii_lowercase()),
                        "rule": rule,
                        "matched_rule": rule,
                        "mark": mark,
                        "engine": "flit-core",
                        "evidence": "static",
                        "destination_address_supplied": !dip.is_empty() && !dst_ip.is_unspecified(),
                    }),
                )
            }
            ("GET", "/api/v1/devices/traffic") => {
                (200, self.build_devices_traffic_json())
            }
            ("GET", "/api/v1/connections") => {
                let limit = query_param(query, "limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(200);
                let include_recent = query_param(query, "include_recent")
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
                let (tcp, udp) = self
                    .outbound
                    .connections
                    .list_active(limit);
                let mut all = Vec::with_capacity(tcp.len() + udp.len());
                all.extend(tcp.iter().cloned());
                all.extend(udp.iter().cloned());
                all.sort_unstable_by(|a, b| {
                    b.opened_at_unix
                        .cmp(&a.opened_at_unix)
                        .then_with(|| (b.upload_bytes + b.download_bytes).cmp(&(a.upload_bytes + a.download_bytes)))
                        .then_with(|| a.id.cmp(&b.id))
                });
                let (tx, rx, active_c, total_c) = self.outbound.traffic_snapshot();
                let mut payload = json!({
                    "tcp": tcp,
                    "udp": udp,
                    "connections": all,
                    "active": active_c,
                    "total": total_c,
                    "upload_bytes": tx,
                    "download_bytes": rx
                });
                if include_recent {
                    let recent = self
                        .outbound
                        .connections
                        .list_recent_flows_matching(limit, |flow| flow.state != "active");
                    payload["recent"] = json!(recent);
                }
                (200, payload)
            }
            ("DELETE", "/api/v1/connections") => {
                let src = query_param(query, "src").or_else(|| query_param(query, "src_ip"));
                let mac = query_param(query, "mac");
                let net = query_param(query, "type").or_else(|| query_param(query, "network"));
                let all = query_param(query, "all").is_some_and(|v| v == "true" || v == "1");
                if !all && src.is_none() && mac.is_none() {
                    return api_error(
                        400,
                        "missing_filter",
                        "specify src, mac, or all=true to close connections".into(),
                    );
                }
                let closed = self.outbound.connections.close_filtered(
                    src.as_deref(),
                    mac.as_deref(),
                    net.as_deref(),
                    all,
                );
                (200, json!({ "closed": closed, "ok": true }))
            }
            ("DELETE", path) if path.starts_with("/api/v1/connections/") => {
                match path.trim_start_matches("/api/v1/connections/").parse::<Uuid>() {
                    Ok(id) if self.outbound.connections.close_one(id) => (200, json!({"state":"closing", "ok": true})),
                    _ => api_error(404, "connection_not_found", "the connection is no longer active".into()),
                }
            }
            ("GET", "/api/v1/flows") => {
                let limit = query_param(query, "limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(200);
                let domain = query_param(query, "domain");
                let dst_ip = query_param(query, "dst_ip");
                let src_ip = query_param(query, "src_ip");
                let network = query_param(query, "network");
                let port = query_param(query, "dst_port").and_then(|v| v.parse::<u16>().ok());
                let mac = query_param(query, "mac");
                let flows = self.outbound.connections.list_recent_flows_matching(limit, |flow| {
                    domain.as_ref().is_none_or(|domain| flow.domain.as_ref().is_some_and(|value| value.eq_ignore_ascii_case(domain)))
                        && dst_ip.as_ref().is_none_or(|ip| *ip == flow.dst_ip)
                        && src_ip.as_ref().is_none_or(|ip| *ip == flow.src_ip)
                        && network.as_ref().is_none_or(|network| *network == flow.network)
                        && port.is_none_or(|port| port == flow.dst_port)
                        && mac.as_ref().is_none_or(|mac| flow.mac.as_ref().is_some_and(|value| value.eq_ignore_ascii_case(mac)))
                });
                (200, json!({ "flows": flows, "total": flows.len() }))
            }
            ("GET", path) if path.starts_with("/api/v1/flows/") => {
                let id = path.trim_start_matches("/api/v1/flows/");
                match self.outbound.connections.get_flow(id) {
                    Some(flow) => (200, json!(flow)),
                    None => api_error(404, "flow_not_found", "flow record not found".into()),
                }
            }
            ("GET", "/api/v1/config") => self.config_sources().await,
            ("POST", "/api/v1/config/validate") => self.validate_config_sources(body).await,
            ("PUT", "/api/v1/config/source") => {
                let apply = query_param(query, "apply").is_some_and(|v| v == "true" || v == "1");
                self.save_config_source(body, apply).await
            }
            ("PUT", p) if p.starts_with("/api/v1/config/sources/") => {
                let id = p.trim_start_matches("/api/v1/config/sources/");
                self.save_config_source_by_id(id, if_match, body).await
            }
            ("PUT", "/api/v1/config/restore") => {
                let apply = query_param(query, "apply").is_some_and(|v| v == "true" || v == "1");
                self.restore_config(body, apply).await
            }
            ("GET", "/api/v1/rules") => (200, self.build_rules_json()),
            ("GET" | "POST", "/api/v1/providers") | ("GET", "/api/v1/subscriptions") =>
                self.provider_request(method, path, body).await,
            ("DELETE", path) if path.starts_with("/api/v1/providers/") && !path.ends_with("/refresh") =>
                self.provider_request(method, path, body).await,
            ("POST", path) if path.starts_with("/api/v1/providers/") && path.ends_with("/refresh") =>
                self.provider_request(method, path, body).await,
            ("POST", "/api/v1/operations/reload") => {
                if query_param(query, "restart").is_some_and(|v| v == "true" || v == "1") {
                    self.queue_restart().await
                } else {
                    self.hot_reload_config(body).await
                }
            }
            ("POST", "/api/v1/operations/restart") => self.queue_restart().await,
            ("POST", "/api/v1/x-flit/admin-operation") => {
                // The local guardian credential is for automation, not host administration.
                if !token.is_some_and(|t| self.sessions.read().unwrap().get(t).is_some_and(|&expiry| expiry > now_unix())) {
                    return api_error(403, "session_required", "interactive login required".into());
                }
                Self::admin_operation(body).await
            }
            ("GET", "/api/v1/network") => self.network_request(None).await,
            ("POST", "/api/v1/network") => self.network_request(Some(body)).await,
            ("POST", "/api/v1/operations/suspend") => {
                *self.suspended.write().unwrap() = true;
                if let Some(ref bpf) = self.bpf {
                    self.outbound
                        .destroy_node_sockets(bpf, self.outbound.active_node().0);
                }
                self.arena.set_datapath_ready(false);
                eprintln!("core7 datapath suspended (all traffic direct bypass)");
                (200, json!({
                    "id": "op_suspend",
                    "operation_id": "op_suspend",
                    "status": "succeeded",
                    "state": "suspended",
                    "ok": true
                }))
            }
            ("POST", "/api/v1/operations/resume") => {
                *self.suspended.write().unwrap() = false;
                let mode = self.runtime_mode.read().unwrap().clone();
                self.arena.set_datapath_ready(mode != "direct");
                eprintln!("core7 datapath resumed (mode={mode})");
                (200, json!({
                    "id": "op_resume",
                    "operation_id": "op_resume",
                    "status": "succeeded",
                    "state": "running",
                    "ok": true
                }))
            }
            ("PUT", p) if p.starts_with("/api/v1/groups/") && p.ends_with("/selection") => {
                let group_id = p
                    .trim_start_matches("/api/v1/groups/")
                    .trim_end_matches("/selection");
                if !group_id.eq_ignore_ascii_case("Proxy") {
                    return (
                        400,
                        json!({
                            "error": {
                                "code": "fixed_group",
                                "message": format!("group '{group_id}' does not support selection changes")
                            }
                        }),
                    );
                }
                let req: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
                let member = req
                    .get("member_id")
                    .or_else(|| req.get("node"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let old_id = self.outbound.active_node().0;
                if self.outbound.switch_active_node(member) {
                    *self.manual_selected.write().unwrap() = true;
                    *self.proxy_policy.write().unwrap() = "selector".to_string();
                    self.outbound.set_manual_pinned(true);
                    let (id, name, _) = self.outbound.active_node();
                    *self.preferred_node_id.write().unwrap() = Some(id);
                    *self.preferred_node_name.write().unwrap() = (!name.is_empty()).then_some(name.clone());
                    *self.preferred_recover_streak.write().unwrap() = 0;
                    self.auto_selector.lock().unwrap().reset_transient();
                    self.persist_proxy_selection();
                    if id != old_id {
                        if !self.outbound.is_node_used_by_non_proxy_group(old_id)
                            && let Some(ref bpf) = self.bpf
                        {
                            self.outbound.destroy_node_sockets(bpf, old_id);
                        }
                        self.outbound.close_active_proxy_flows();
                    }
                    let ob = Arc::clone(&self.outbound);
                    tokio::spawn(async move {
                        ob.warm_carriers_with_retry().await;
                    });
                    (200, json!({ "ok": true, "policy": "selector", "manual": true, "member_id": id.to_string(), "member_name": name }))
                } else {
                    (404, json!({ "error": { "code": "not_found", "message": "member not found" } }))
                }
            }
            ("DELETE", p) if p.starts_with("/api/v1/groups/") && p.ends_with("/selection") => {
                let group_id = p
                    .trim_start_matches("/api/v1/groups/")
                    .trim_end_matches("/selection");
                if !group_id.eq_ignore_ascii_case("Proxy") {
                    return (
                        400,
                        json!({
                            "error": {
                                "code": "fixed_group",
                                "message": format!("group '{group_id}' does not support selection changes")
                            }
                        }),
                    );
                }
                *self.manual_selected.write().unwrap() = false;
                {
                    let mut pol = self.proxy_policy.write().unwrap();
                    if is_manual_lock_policy(&pol) {
                        *pol = "urltest".to_string();
                    }
                }
                self.outbound.set_manual_pinned(false);
                let (id, name, _) = self.outbound.active_node();
                *self.preferred_node_id.write().unwrap() = Some(id);
                *self.preferred_node_name.write().unwrap() = (!name.is_empty()).then_some(name.clone());
                *self.preferred_recover_streak.write().unwrap() = 0;
                self.auto_selector.lock().unwrap().reset_transient();
                self.persist_proxy_selection();
                let pol = self.proxy_policy.read().unwrap().clone();
                (200, json!({ "ok": true, "mode": "auto", "policy": pol, "manual": false, "member_id": id.to_string(), "member_name": name }))
            }
            ("GET", "/api/v1/protection") => {
                let policy = self.protection_policy.read().unwrap().clone();
                let snapshot = self.protection_status_snapshot();
                (200, json!({ "policy": policy, "snapshot": snapshot }))
            }
            ("PUT", "/api/v1/protection") => {
                let Ok(policy) = serde_json::from_str::<crate::contracts::ProtectionPolicy>(body) else {
                    return api_error(400, "invalid_protection_policy", "expected ProtectionPolicy JSON".into());
                };
                if let Err(msg) = validate_protection_policy(&policy) {
                    return api_error(422, "invalid_protection_policy", msg);
                }
                let prev_policy = self.protection_policy.read().unwrap().clone();
                let prev_plan = crate::datapath::protection::merge_protection_qos_tiers(
                    self.outbound.userspace_policy(),
                    &prev_policy,
                )
                .unwrap_or_else(|_| self.outbound.userspace_policy());
                let merged_plan = match crate::datapath::protection::merge_protection_qos_tiers(
                    self.outbound.userspace_policy(),
                    &policy,
                ) {
                    Ok(plan) => plan,
                    Err(err) => return api_error(422, "protection_apply_failed", format!("{err:#}")),
                };
                let new_strict = match crate::datapath::protection::count_fail_closed_selectors(&policy) {
                    Ok(n) => n,
                    Err(err) => return api_error(422, "protection_apply_failed", format!("{err:#}")),
                };
                if merged_plan.per_device_overrides.len() + new_strict > crate::arena::DEVICE_MAX {
                    return api_error(
                        422,
                        "protection_apply_failed",
                        format!(
                            "device rules ({}) + fail-closed selectors ({}) exceed {}",
                            merged_plan.per_device_overrides.len(),
                            new_strict,
                            crate::arena::DEVICE_MAX
                        ),
                    );
                }
                let old_strict = self.arena.header().fail_closed_count as usize;
                if new_strict <= old_strict {
                    if let Err(err) = crate::datapath::protection::apply_protection_policy(&self.arena, &policy) {
                        return api_error(422, "protection_apply_failed", format!("{err:#}"));
                    }
                    if let Err(err) = self.arena.apply_fast_path_plan(&merged_plan) {
                        let _ = crate::datapath::protection::apply_protection_policy(&self.arena, &prev_policy);
                        return api_error(422, "protection_apply_failed", format!("{err:#}"));
                    }
                } else {
                    if let Err(err) = self.arena.apply_fast_path_plan(&merged_plan) {
                        return api_error(422, "protection_apply_failed", format!("{err:#}"));
                    }
                    if let Err(err) = crate::datapath::protection::apply_protection_policy(&self.arena, &policy) {
                        let _ = self.arena.apply_fast_path_plan(&prev_plan);
                        return api_error(422, "protection_apply_failed", format!("{err:#}"));
                    }
                }
                if let Err(err) = save_persisted_protection_policy(&policy) {
                    return api_error(503, "protection_persist_failed", format!("{err:#}"));
                }
                self.projection
                    .set_strict_dns_scopes(strict_dns_scopes_from_policy(&policy));
                *self.protection_policy.write().unwrap() = policy.clone();
                let snap = self.protection_status_snapshot();
                (200, json!({ "ok": true, "policy": policy, "snapshot": snap }))
            }
            ("POST", "/api/v1/protection/disarm") => {
                let _ = crate::datapath::protection::disarm_protection(&self.arena);
                let mut policy = self.protection_policy.write().unwrap();
                policy.policy_generation = policy.policy_generation.saturating_add(1);
                for dev in &mut policy.devices {
                    dev.fail_mode = crate::contracts::FailMode::FailOpen;
                }
                let persisted = save_persisted_protection_policy(&policy).is_ok();
                let snap = self.protection_status_snapshot();
                (200, json!({ "ok": true, "persisted": persisted, "policy": *policy, "snapshot": snap }))
            }
            ("GET", "/api/v1/dns/overrides") => {
                let overrides = self.projection.list_overrides();
                (200, json!({ "overrides": overrides }))
            }
            ("POST", "/api/v1/dns/overrides") => {
                let Ok(req) = serde_json::from_str::<DnsOverrideUpsertRequest>(body) else {
                    return api_error(400, "invalid_dns_override", "expected domain, ips, ttl_secs".into());
                };
                match self.projection.add_override(&req.domain, req.ips, req.ttl_secs, req.reason) {
                    Ok(entry) => (200, json!({ "ok": true, "override": entry })),
                    Err(err) => api_error(422, "invalid_dns_override", format!("{err:#}")),
                }
            }
            ("DELETE", p) if p.starts_with("/api/v1/dns/overrides/") => {
                let domain = percent_decode(p.trim_start_matches("/api/v1/dns/overrides/"));
                let removed = self.projection.remove_override(&domain);
                (200, json!({ "ok": true, "domain": domain, "removed": removed }))
            }
            ("GET", "/api/v1/dns/degradations") => {
                let degradations = self.projection.list_degradations();
                (200, json!({ "degradations": degradations }))
            }
            ("GET", "/api/v1/diagnostics/egress") => {
                let report = self.diagnostics.latest_report();
                (200, json!({ "report": report }))
            }
            ("POST", "/api/v1/diagnostics/egress/evaluate") => {
                let Ok(req) = serde_json::from_str::<EvaluateEgressRequest>(body) else {
                    return api_error(400, "invalid_egress_request", "expected egress diagnostics input JSON".into());
                };
                let expected = match (req.expected_proxy_asn, req.expected_proxy_country) {
                    (None, None) => None,
                    (a, c) => Some((a.unwrap_or_default(), c.unwrap_or_default())),
                };
                let input = crate::diagnostics::EgressHygieneInput {
                    sources: req.sources,
                    ipv4: req.ipv4.map(|e| crate::diagnostics::EgressEndpoint {
                        ip: e.ip,
                        asn: e.asn,
                        country: e.country,
                        isp: e.isp,
                    }),
                    ipv6: req.ipv6.map(|e| crate::diagnostics::EgressEndpoint {
                        ip: e.ip,
                        asn: e.asn,
                        country: e.country,
                        isp: e.isp,
                    }),
                    expected_proxy_asn_or_country: expected,
                    dns_observations: req
                        .dns_observations
                        .into_iter()
                        .map(|o| crate::diagnostics::DnsProbeObservation {
                            resolver_ip: o.resolver_ip,
                            resolver_asn: o.resolver_asn,
                            resolver_country: o.resolver_country,
                            encrypted: o.encrypted,
                            expected_upstream: o.expected_upstream,
                        })
                        .collect(),
                    expected_dns_countries: req.expected_dns_countries,
                    local_isp_asns: req.local_isp_asns,
                };
                let report = self.diagnostics.evaluate_and_cache(&input);
                (200, json!(report))
            }
            _ => (404, json!({ "error": { "code": "not_found", "message": "API endpoint not found" } })),
        }
    }

    async fn serve_sse(&self, mut stream: TcpStream, auth_hdr: Option<&str>, query: &str, is_logs: bool) {
        let token = auth_hdr.and_then(bearer_token).or_else(|| {
            query.split('&').find_map(|pair| pair.strip_prefix("token="))
        });
        if !self.is_authorized(token) {
            let body = r#"{"error":{"code":"unauthorized","message":"invalid or missing bearer token"}}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return;
        }

        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache, no-transform\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\nretry: 3000\n\n";
        if stream.write_all(headers.as_bytes()).await.is_err() {
            return;
        }
        let _ = stream.flush().await;

        let mut seq = 1u64;
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            if !self.is_authorized(token) {
                break;
            }
            let frame = if is_logs {
                let (_, aname, _) = self.outbound.active_node();
                let (tx, rx, ac, tc) = self.outbound.traffic_snapshot();
                let msg = json!({
                    "timestamp": iso_now(),
                    "level": "INFO",
                    "target": "flit-core",
                    "message": format!("flit-core active_node={aname} active_conns={ac} total_conns={tc} tx={tx} rx={rx}")
                });
                format!("id: {seq}\nevent: log\ndata: {msg}\n\n")
            } else {
                let rt = self.build_runtime_json();
                format!("id: {seq}\nevent: runtime\ndata: {rt}\n\n")
            };
            seq += 1;
            let write = tokio::time::timeout(Duration::from_secs(10), stream.write_all(frame.as_bytes())).await;
            if !matches!(write, Ok(Ok(()))) {
                break;
            }
            if stream.flush().await.is_err() {
                break;
            }
        }
    }
}

const HTTP_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
const HTTP_PROBE_BUDGET: Duration = Duration::from_secs(5);
const TCP_PROBE_BUDGET: Duration = Duration::from_secs(2);

pub(crate) fn is_udp_only_protocol(protocol: NodeProtocol) -> bool {
    matches!(
        protocol,
        NodeProtocol::Hysteria2 | NodeProtocol::Tuic | NodeProtocol::Juicity
    )
}

fn effective_probe_kind(requested: ProbeKind, protocol: NodeProtocol) -> ProbeKind {
    if is_udp_only_protocol(protocol) {
        ProbeKind::Http
    } else {
        requested
    }
}

fn probe_quadrant_for(host: &str, protocol: NodeProtocol) -> crate::health::Quadrant {
    let trimmed = host.trim();
    let is_v6 = trimmed.starts_with('[') || trimmed.parse::<std::net::Ipv6Addr>().is_ok();
    match (is_udp_only_protocol(protocol), is_v6) {
        (true, true) => crate::health::Quadrant::Udp6,
        (true, false) => crate::health::Quadrant::Udp4,
        (false, true) => crate::health::Quadrant::Tcp6,
        (false, false) => crate::health::Quadrant::Tcp4,
    }
}

pub(crate) async fn probe_http_target(
    generation: Arc<flit_lane::LanePoolRegistry>,
    id: Uuid,
) -> NodeHealth {
    probe_http_target_with_mode(generation, id, false).await
}

struct EphemeralConnGuard(Option<Arc<flit_lane::LaneConnection>>);

impl Drop for EphemeralConnGuard {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            c.mark_closed();
        }
    }
}

pub(crate) async fn probe_http_target_with_mode(
    generation: Arc<flit_lane::LanePoolRegistry>,
    id: Uuid,
    use_production_pool: bool,
) -> NodeHealth {
    let result = tokio::time::timeout(HTTP_PROBE_BUDGET, async {
        if !generation.contains(&id) {
            return Err(ProbeFailure::Failed("unsupported_protocol"));
        }
        let custom = std::env::var("FLIT_HTTP_PROBE_URL").ok();
        let raw_url = custom.as_deref().unwrap_or(HTTP_PROBE_URL);
        let parsed = url::Url::parse(raw_url)
            .map_err(|_| ProbeFailure::Failed("invalid_probe_target"))?;
        let is_https = match parsed.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(ProbeFailure::Failed("invalid_probe_target")),
        };
        let host = parsed
            .host_str()
            .ok_or(ProbeFailure::Failed("invalid_probe_target"))?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .ok_or(ProbeFailure::Failed("invalid_probe_target"))?;
        let authority = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let path_and_query = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => {
                let p = parsed.path();
                if p.is_empty() { "/".to_string() } else { p.to_string() }
            }
        };

        let clean_host = host.trim_matches(['[', ']']);
        let (target_addr, target_domain) = match clean_host.parse::<IpAddr>() {
            Ok(ip) => (SocketAddr::new(ip, port), None),
            Err(_) => (
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                Some(clean_host),
            ),
        };

        let (stream, _eph_guard) = if use_production_pool {
            let s = generation
                .dial_tcp(id, target_addr, target_domain, Duration::from_secs(4))
                .await
                .map_err(|_| ProbeFailure::Failed("carrier_dial"))?;
            (s, EphemeralConnGuard(None))
        } else {
            let (s, c) = generation
                .dial_ephemeral_tcp(id, target_addr, target_domain, Duration::from_secs(4))
                .await
                .map_err(|_| ProbeFailure::Failed("carrier_dial"))?;
            (s, EphemeralConnGuard(c))
        };

        let req_bytes = format!(
            "HEAD {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: flit-http-probe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        if is_https {
            exchange_https_probe(stream, clean_host, req_bytes.as_bytes()).await
        } else {
            exchange_plain_http_probe(stream, req_bytes.as_bytes()).await
        }
    })
    .await
    .unwrap_or(Err(ProbeFailure::Failed("timeout")));
    NodeHealth::measured(ProbeKind::Http, result)
}

async fn exchange_https_probe(
    stream: flit_lane::LaneStream,
    host: &str,
    req_bytes: &[u8],
) -> Result<Duration, ProbeFailure> {
    static CONNECTOR: std::sync::OnceLock<tokio_rustls::TlsConnector> =
        std::sync::OnceLock::new();
    let connector = CONNECTOR.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    });
    let sni = rustls_pki_types::ServerName::try_from(host.trim_matches(['[', ']']).to_string())
        .map_err(|_| ProbeFailure::Failed("invalid_probe_target"))?;
    let tls = connector
        .connect(sni, stream)
        .await
        .map_err(|_| ProbeFailure::Failed("target_exchange"))?;
    exchange_plain_http_probe(tls, req_bytes).await
}

async fn exchange_plain_http_probe<S>(
    mut stream: S,
    req_bytes: &[u8],
) -> Result<Duration, ProbeFailure>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let t0 = Instant::now();
    stream
        .write_all(req_bytes)
        .await
        .map_err(|_| ProbeFailure::Failed("target_exchange"))?;
    stream
        .flush()
        .await
        .map_err(|_| ProbeFailure::Failed("target_exchange"))?;

    let mut buf = [0u8; 512];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = stream
            .read(&mut buf[filled..])
            .await
            .map_err(|_| ProbeFailure::Failed("target_exchange"))?;
        if n == 0 {
            break;
        }
        filled += n;
        if buf[..filled].windows(2).any(|w| w == b"\r\n") {
            break;
        }
    }
    let elapsed = t0.elapsed();
    let head = std::str::from_utf8(&buf[..filled])
        .map_err(|_| ProbeFailure::Failed("target_exchange"))?;
    let line = head
        .lines()
        .next()
        .ok_or(ProbeFailure::Failed("target_exchange"))?;
    let code: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or(ProbeFailure::Failed("target_exchange"))?;
    if (200..400).contains(&code) {
        Ok(elapsed)
    } else {
        Err(ProbeFailure::Failed("target_exchange"))
    }
}

fn is_supported_tcp_probe_protocol(protocol: NodeProtocol) -> bool {
    matches!(
        protocol,
        NodeProtocol::Flit
            | NodeProtocol::VLess
            | NodeProtocol::VMess
            | NodeProtocol::Trojan
            | NodeProtocol::SS
            | NodeProtocol::Socks5
            | NodeProtocol::AnyTLS
    )
}

fn tcp_endpoint_failure(host: &str, protocol: NodeProtocol, kind: std::io::ErrorKind) -> ProbeFailure {
    use std::io::ErrorKind;

    // A named endpoint may have several addresses, while the shared dialer reports
    // one error. Only classify a refusal for one explicit TCP endpoint as unreachable.
    let single_tcp_endpoint = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok()
        && is_supported_tcp_probe_protocol(protocol);
    match kind {
        ErrorKind::ConnectionRefused if single_tcp_endpoint => ProbeFailure::EndpointRefused,
        ErrorKind::ConnectionRefused => ProbeFailure::Failed("connection_refused"),
        ErrorKind::TimedOut => ProbeFailure::Failed("timeout"),
        _ => ProbeFailure::Failed("endpoint_connect"),
    }
}

async fn probe_tcp_endpoint(host: &str, port: u16, protocol: NodeProtocol) -> NodeHealth {
    if !is_supported_tcp_probe_protocol(protocol) {
        return NodeHealth::measured(
            ProbeKind::TcpConnect,
            Err(ProbeFailure::Failed("unsupported_protocol")),
        );
    }
    let bare = host.trim().trim_matches(['[', ']']);
    let address = if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    };
    let start = Instant::now();
    let result = match tokio::time::timeout(
        TCP_PROBE_BUDGET,
        tokio::net::TcpStream::connect(&address),
    )
    .await
    {
        Ok(Ok(_)) => Ok(start.elapsed()),
        Ok(Err(error)) => Err(tcp_endpoint_failure(host, protocol, error.kind())),
        Err(_) => Err(ProbeFailure::Failed("timeout")),
    };
    NodeHealth::measured(ProbeKind::TcpConnect, result)
}

const ADMIN_DB_PATH: &str = "/var/lib/flit/state/flit.db";

fn admin_is_initialized(path: &Path) -> bool {
    flit_auth::is_initialized(path).unwrap_or(false)
}

fn setup_initial_admin(
    path: &Path,
    username: &str,
    password: &str,
) -> Result<(), (u16, &'static str, String)> {
    if admin_is_initialized(path) {
        return Err((
            409,
            "already_initialized",
            "administrator is already configured".into(),
        ));
    }
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let _ = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent);
        }
        #[cfg(not(unix))]
        let _ = std::fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path);
    }
    match flit_auth::initialize(path, username, password) {
        Ok(()) => Ok(()),
        Err(err) => {
            if admin_is_initialized(path) {
                Err((
                    409,
                    "already_initialized",
                    "administrator is already configured".into(),
                ))
            } else {
                Err((400, "invalid_request", err.to_string()))
            }
        }
    }
}

fn verify_admin_password_db(username: &str, password: &str) -> bool {
    flit_auth::verify(Path::new(ADMIN_DB_PATH), username, password).unwrap_or(false)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn bearer_token(header: &str) -> Option<&str> {
    let (scheme, token) = header.trim().split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

fn iso_timestamp(secs: u64) -> String {
    let secs = secs as i64;
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::gmtime_r(&secs, &mut tm);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}

fn iso_now() -> String {
    iso_timestamp(now_unix())
}

fn read_self_rss_bytes() -> u64 {
    if let Ok(raw) = std::fs::read_to_string("/proc/self/statm")
        && let Some(pages_str) = raw.split_whitespace().nth(1)
        && let Ok(pages) = pages_str.parse::<u64>()
    {
        return pages * 4096;
    }
    0
}

pub async fn serve(listen: SocketAddr, cp: Arc<ControlPlane>) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    let mut last_warn = None;
    loop {
        let (mut stream, _) =
            crate::accept_tcp_resilient(&listener, ":9527 control-plane", &mut last_warn).await?;
        let cp = Arc::clone(&cp);
        tokio::spawn(async move {
            let mut raw = Vec::with_capacity(4096);
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;

            let ok = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > 8 * 1024 * 1024 {
                        return false;
                    }
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        if let Ok(hdrs) = std::str::from_utf8(&raw[..pos]) {
                            for line in hdrs.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                true
            })
            .await
            .unwrap_or(false);

            if !ok {
                return;
            }
            let Some(end) = header_end else { return };
            let head = String::from_utf8_lossy(&raw[..end]).to_string();
            let body = String::from_utf8_lossy(&raw[end..raw.len().min(end + content_len)]).to_string();

            let mut lines = head.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let raw_path = parts.next().unwrap_or("/");
            let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));

            let mut auth_hdr: Option<String> = None;
            let mut if_match: Option<String> = None;
            let mut idempotency_key: Option<String> = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("authorization") {
                        auth_hdr = Some(v.trim().to_string());
                    } else if k.trim().eq_ignore_ascii_case("if-match") {
                        if_match = Some(v.trim().to_string());
                    } else if k.trim().eq_ignore_ascii_case("idempotency-key") {
                        idempotency_key = Some(v.trim().to_string());
                    }
                }
            }

            if method == "GET" && (path == "/api/v1/events" || path == "/api/v1/logs") {
                cp.serve_sse(stream, auth_hdr.as_deref(), query, path == "/api/v1/logs")
                    .await;
                return;
            }

            let (code, payload) = cp
                .dispatch_request(method, raw_path, auth_hdr.as_deref(), if_match.as_deref(), idempotency_key.as_deref(), &body)
                .await;
            let body_str = payload.to_string();
            let reason = match code {
                200 => "OK",
                202 => "Accepted",
                400 => "Bad Request",
                401 => "Unauthorized",
                404 => "Not Found",
                409 => "Conflict",
                413 => "Content Too Large",
                422 => "Unprocessable Content",
                501 => "Not Implemented",
                502 => "Bad Gateway",
                503 => "Service Unavailable",
                _ => "OK",
            };
            let resp = format!(
                "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_str.len(),
                body_str
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            let decoded = percent_decode(v);
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn build_capabilities_json(
    kernel: &crate::kernel7::Kernel7Capabilities,
    arena_ready: bool,
    sk_lookup_attached: bool,
    sockhash_enabled: bool,
) -> Value {
    use crate::contracts::CapabilityState;

    let mut features = Vec::new();
    if arena_ready && kernel.bpf_arena {
        features.push("ebpf_arena");
    }
    if sk_lookup_attached {
        features.push("sk_lookup");
    }
    if arena_ready {
        features.push("udp_tproxy");
    }
    if sockhash_enabled {
        features.push("bpf_sockhash");
    }
    features.extend(["mac_routing", "hot_reload", "connections", "flows", "sse", "probes"]);

    let capability_states = vec![
        CapabilityState {
            name: "ebpf_arena".to_string(),
            supported: kernel.bpf_arena,
            compiled: true,
            attached: arena_ready,
            active: arena_ready && kernel.bpf_arena,
            note: None,
        },
        CapabilityState {
            name: "sk_lookup".to_string(),
            supported: kernel.btf_vmlinux,
            compiled: true,
            attached: sk_lookup_attached,
            active: sk_lookup_attached,
            note: (!sk_lookup_attached)
                .then(|| "scoped sk_lookup not attached; TCX fallback".to_string()),
        },
        CapabilityState {
            name: "udp_tproxy".to_string(),
            supported: kernel.btf_vmlinux,
            compiled: true,
            attached: arena_ready,
            active: arena_ready,
            note: (!arena_ready).then(|| "datapath offline".to_string()),
        },
        CapabilityState {
            name: "netkit".to_string(),
            supported: kernel.netkit,
            compiled: true,
            attached: false,
            active: false,
            note: Some("skipped in host gateway mode".to_string()),
        },
        CapabilityState {
            name: "bpf_qdisc".to_string(),
            supported: kernel.bpf_qdisc,
            compiled: cfg!(feature = "bpf-qdisc"),
            attached: false,
            active: false,
            note: Some("Core7Qdisc not loaded in gateway mode".to_string()),
        },
        CapabilityState {
            name: "bpf_sockhash".to_string(),
            supported: true,
            compiled: true,
            attached: sockhash_enabled,
            active: sockhash_enabled,
            note: (!sockhash_enabled).then(|| "requires FLIT_EXPERIMENTAL_SOCKMAP=1".to_string()),
        },
        CapabilityState {
            name: "io_uring".to_string(),
            supported: kernel.io_uring,
            compiled: true,
            attached: false,
            active: false,
            note: Some("bench-only in current release".to_string()),
        },
    ];

    json!({
        "engine": "flit-core",
        "config_write": true,
        "connections": true,
        "flows": true,
        "rules": true,
        "features": features,
        "capability_states": capability_states,
    })
}

#[derive(Deserialize)]
struct DnsOverrideUpsertRequest {
    domain: String,
    ips: Vec<IpAddr>,
    ttl_secs: u32,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct EgressEndpointDto {
    ip: IpAddr,
    #[serde(default)]
    asn: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    isp: Option<String>,
}

#[derive(Deserialize)]
struct DnsObservationDto {
    resolver_ip: IpAddr,
    #[serde(default)]
    resolver_asn: Option<String>,
    #[serde(default)]
    resolver_country: Option<String>,
    encrypted: bool,
    expected_upstream: bool,
}

#[derive(Deserialize)]
struct EvaluateEgressRequest {
    #[serde(default)]
    sources: Vec<crate::contracts::EgressSourceEvidence>,
    #[serde(default)]
    ipv4: Option<EgressEndpointDto>,
    #[serde(default)]
    ipv6: Option<EgressEndpointDto>,
    #[serde(default)]
    expected_proxy_asn: Option<String>,
    #[serde(default)]
    expected_proxy_country: Option<String>,
    #[serde(default)]
    dns_observations: Vec<DnsObservationDto>,
    #[serde(default)]
    expected_dns_countries: Vec<String>,
    #[serde(default)]
    local_isp_asns: Vec<String>,
}

const PROXY_SELECTION_DEFAULT_PATH: &str = "/var/lib/flit/state/proxy-selection.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ProxySelectionState {
    #[serde(default = "default_proxy_policy")]
    policy: String,
    #[serde(default = "default_manual_true")]
    manual: bool,
    #[serde(default)]
    member_id: Option<String>,
    #[serde(default)]
    member_name: Option<String>,
}

fn default_proxy_policy() -> String {
    "selector".to_string()
}

fn default_manual_true() -> bool {
    true
}

fn is_manual_lock_policy(policy: &str) -> bool {
    matches!(
        policy.trim().to_ascii_lowercase().as_str(),
        "selector" | "fixed" | "manual"
    )
}

fn normalize_proxy_policy(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "selector" | "fixed" | "manual" => Some("selector"),
        "urltest" | "min_moving_avg" | "min_avg10" | "min" => Some("urltest"),
        "score" => Some("score"),
        "fallback" => Some("fallback"),
        "loadbalance" => Some("loadbalance"),
        _ => None,
    }
}

fn parse_group_policy_patch(body: &str) -> Option<String> {
    let val: Value = serde_json::from_str(body).ok()?;
    if let Some(arr) = val.as_array() {
        for op in arr {
            let path = op.get("path").and_then(|v| v.as_str()).unwrap_or("");
            if matches!(path, "/policy" | "policy" | "/strategy" | "strategy")
                && let Some(p) = op.get("value").and_then(|v| v.as_str())
                && !p.trim().is_empty()
            {
                return Some(p.trim().to_string());
            }
        }
        return None;
    }
    val.get("policy")
        .or_else(|| val.get("strategy"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub fn proxy_selection_path() -> std::path::PathBuf {
    std::env::var_os("FLIT_SELECTION_STATE_PATH")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(PROXY_SELECTION_DEFAULT_PATH))
}

fn load_persisted_proxy_selection_at(path: &Path) -> Option<ProxySelectionState> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_persisted_proxy_selection_at(path: &Path, state: &ProxySelectionState) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn apply_persisted_proxy_selection_at(outbound: &Core7Outbound, path: &Path) -> (String, bool) {
    if let Some(st) = load_persisted_proxy_selection_at(path) {
        let manual = st.manual || is_manual_lock_policy(&st.policy);
        let policy = normalize_proxy_policy(&st.policy)
            .unwrap_or(if manual { "selector" } else { "urltest" })
            .to_string();
        if manual {
            let mut switched = false;
            if let Some(ref id) = st.member_id
                && !id.trim().is_empty()
            {
                switched = outbound.switch_active_node(id);
            }
            if !switched
                && let Some(ref name) = st.member_name
                && !name.trim().is_empty()
            {
                let _ = outbound.switch_active_node(name);
            }
            outbound.set_manual_pinned(true);
            return ("selector".to_string(), true);
        }
        outbound.set_manual_pinned(false);
        return (policy, false);
    }
    // Default to manual selector lock on fresh boot: never silently jump or load-balance nodes.
    outbound.set_manual_pinned(true);
    ("selector".to_string(), true)
}

pub fn apply_persisted_proxy_selection(outbound: &Core7Outbound) {
    let _ = apply_persisted_proxy_selection_at(outbound, &proxy_selection_path());
}

pub fn protection_policy_path() -> std::path::PathBuf {
    std::env::var_os("FLIT_PROTECTION_POLICY_PATH")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(crate::contracts::PROTECTION_POLICY_DEFAULT_PATH))
}

pub fn load_persisted_protection_policy() -> crate::contracts::ProtectionPolicy {
    let path = protection_policy_path();
    match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => crate::contracts::ProtectionPolicy::default(),
    }
}

fn save_persisted_protection_policy(policy: &crate::contracts::ProtectionPolicy) -> Result<()> {
    let path = protection_policy_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(policy)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn validate_protection_policy(policy: &crate::contracts::ProtectionPolicy) -> Result<(), String> {
    if policy.heartbeat_timeout_ms > 600_000 {
        return Err("heartbeat_timeout_ms must be <= 600000".to_string());
    }
    if policy.devices.len() > 64 {
        return Err("protection policy supports at most 64 devices".to_string());
    }
    for d in &policy.devices {
        if d.device_key.trim().is_empty() {
            return Err("device_key must not be empty".to_string());
        }
        if d.cidr.is_none() && d.mac.is_none() {
            return Err(format!("device {:?} must specify cidr or mac", d.device_key));
        }
        if d.qos_tier > 3 {
            return Err(format!("device {:?} qos_tier must be in 0..=3", d.device_key));
        }
    }
    Ok(())
}

pub fn strict_dns_scopes_from_policy(policy: &crate::contracts::ProtectionPolicy) -> Vec<String> {
    policy
        .devices
        .iter()
        .filter(|d| d.strict_dns)
        .map(|d| d.device_key.clone())
        .collect()
}

fn api_error(status: u16, code: &'static str, message: String) -> (u16, Value) {
    (status, json!({ "error": { "code": code, "message": message } }))
}

fn config_error(err: EditError) -> (u16, Value) {
    match err {
        EditError::Conflict => api_error(409, "revision_conflict", "the configuration changed since you opened it".into()),
        EditError::UnknownSource => api_error(404, "unknown_source", "the configuration source is unavailable".into()),
        EditError::Invalid(message) => api_error(422, "invalid_config", message),
        EditError::TooLarge => api_error(413, "config_too_large", "configuration sources are limited to 1 MiB".into()),
        EditError::Storage => api_error(503, "config_unavailable", "could not write the configuration".into()),
    }
}

#[cfg(test)]
mod probe_status_tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn timeout_reports_probe_failure_instead_of_an_unreachable_node() {
        let sample = NodeHealth::measured(ProbeKind::Http, Err(ProbeFailure::Failed("timeout"))).result();
        assert_eq!(sample["probe_status"], "probe_failed");
        assert_eq!(sample["reason"], "timeout");
        assert_eq!(sample["state"], "probe_failed");
        assert!(sample["latency_ms"].is_null());
    }

    #[test]
    fn only_an_explicit_tcp_endpoint_refusal_reports_unreachable() {
        for host in ["192.0.2.1", "[2001:db8::1]"] {
            let failure = tcp_endpoint_failure(host, NodeProtocol::Flit, ErrorKind::ConnectionRefused);
            let sample = NodeHealth::measured(ProbeKind::TcpConnect, Err(failure)).result();
            assert_eq!(sample["probe_status"], "node_unreachable");
            assert_eq!(sample["reason"], "connection_refused");
        }
        for (host, protocol, error) in [
            ("example.test", NodeProtocol::Flit, ErrorKind::ConnectionRefused),
            ("192.0.2.1", NodeProtocol::Tuic, ErrorKind::ConnectionRefused),
            ("192.0.2.1", NodeProtocol::Flit, ErrorKind::TimedOut),
        ] {
            assert_eq!(tcp_endpoint_failure(host, protocol, error).code(), "probe_failed");
        }
    }

    #[test]
    fn no_sample_has_no_synthetic_latency_or_timestamp() {
        let sample = NodeHealth::pending(true).result();
        assert_eq!(sample["probe_status"], "not_probed");
        assert!(sample["reason"].is_null());
        assert!(sample["latency_ms"].is_null());
        assert_eq!(sample["observed_at"], "");
    }

    #[tokio::test]
    async fn tcp_probe_records_reachable_loopback_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sample = probe_tcp_endpoint("127.0.0.1", port, NodeProtocol::Flit).await;
        assert!(sample.alive);
        let result = sample.result();
        assert_eq!(result["probe_status"], "succeeded");
        assert_eq!(result["probe_kind"], "tcp_connect");
        assert!(result["latency_ms"].as_u64().is_some());

        // Supported legacy TCP protocols probe alive cleanly
        let legacy = probe_tcp_endpoint("127.0.0.1", port, NodeProtocol::VMess).await;
        assert!(legacy.alive);
        assert_eq!(legacy.result()["probe_status"], "succeeded");

        // Unsupported protocols still report unsupported_protocol
        let unsupported = probe_tcp_endpoint("127.0.0.1", port, NodeProtocol::Juicity).await;
        assert!(!unsupported.alive);
        assert_eq!(unsupported.result()["reason"], "unsupported_protocol");
    }

    #[test]
    fn udp_only_protocols_use_http_probe_and_udp_quadrant() {
        for proto in [NodeProtocol::Hysteria2, NodeProtocol::Tuic, NodeProtocol::Juicity] {
            assert!(is_udp_only_protocol(proto), "{proto:?} should be udp-only");
        }
        for proto in [
            NodeProtocol::VLess,
            NodeProtocol::VMess,
            NodeProtocol::SS,
            NodeProtocol::Trojan,
            NodeProtocol::Socks5,
            NodeProtocol::AnyTLS,
        ] {
            assert!(!is_udp_only_protocol(proto), "{proto:?} should not be udp-only");
        }
        assert_eq!(
            effective_probe_kind(ProbeKind::TcpConnect, NodeProtocol::Hysteria2),
            ProbeKind::Http
        );
        assert_eq!(
            effective_probe_kind(ProbeKind::TcpConnect, NodeProtocol::VLess),
            ProbeKind::TcpConnect
        );
        assert_eq!(
            probe_quadrant_for("cao.wwa.im", NodeProtocol::Hysteria2),
            crate::health::Quadrant::Udp4
        );
        assert_eq!(
            probe_quadrant_for("[2001:db8::1]", NodeProtocol::Hysteria2),
            crate::health::Quadrant::Udp6
        );
        assert_eq!(
            probe_quadrant_for("bwg.wwa.im", NodeProtocol::VLess),
            crate::health::Quadrant::Tcp4
        );
        assert_eq!(
            probe_quadrant_for("2001:db8::1", NodeProtocol::VLess),
            crate::health::Quadrant::Tcp6
        );
    }

    #[test]
    fn capabilities_never_claim_bpf_qdisc_or_netkit_active_in_gateway_mode() {
        let kernel = crate::kernel7::Kernel7Capabilities {
            release: "6.12.117+deb13-amd64".to_string(),
            major: 6,
            minor: 12,
            is_linux_7: false,
            btf_vmlinux: true,
            bpf_arena: true,
            bpf_arena_non_sleepable: false,
            bpf_global_percpu: true,
            bpf_dynptr_from_skb: true,
            bpf_crypto: false,
            bpf_sock_destroy: true,
            bpf_wq: true,
            bpf_qdisc: false,
            netkit: true,
            io_uring: true,
            io_uring_zcrx: false,
            io_uring_bpf_ops: false,
            netfilter_bpf_link: true,
            sched_ext: true,
            tcp_congestion: "bbr".to_string(),
            default_qdisc: "cake".to_string(),
        };

        let off = build_capabilities_json(&kernel, true, false, false);
        let features = off["features"].as_array().unwrap();
        assert!(!features.iter().any(|v| v == "bpf_qdisc"));
        assert!(!features.iter().any(|v| v == "netkit"));
        assert!(!features.iter().any(|v| v == "bpf_sockhash"));
        assert!(!features.iter().any(|v| v == "sk_lookup"));
        assert!(features.iter().any(|v| v == "ebpf_arena"));

        let states = off["capability_states"].as_array().unwrap();
        for name in ["bpf_qdisc", "netkit", "io_uring", "bpf_sockhash", "sk_lookup"] {
            let st = states.iter().find(|s| s["name"] == name).unwrap();
            assert_eq!(st["active"], false, "{name} must not report active");
        }
        let qdisc_note = states
            .iter()
            .find(|s| s["name"] == "bpf_qdisc")
            .unwrap()["note"]
            .as_str()
            .unwrap();
        assert!(!qdisc_note.contains("CAKE active"));

        let on = build_capabilities_json(&kernel, true, true, true);
        assert!(on["features"].as_array().unwrap().iter().any(|v| v == "bpf_sockhash"));
        assert!(on["features"].as_array().unwrap().iter().any(|v| v == "sk_lookup"));
        let sockhash_st = on["capability_states"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "bpf_sockhash")
            .unwrap();
        assert_eq!(sockhash_st["active"], true);
    }

    #[test]
    fn validates_protection_policy_and_extracts_strict_dns_scopes() {
        use crate::contracts::{DeviceProtectionRule, FailMode, ProtectionPolicy};

        let policy = ProtectionPolicy {
            policy_generation: 1,
            heartbeat_timeout_ms: 5000,
            allow_lan_management: true,
            devices: vec![
                DeviceProtectionRule {
                    device_key: "strict-dev".to_string(),
                    cidr: Some("192.168.0.50/32".to_string()),
                    mac: None,
                    fail_mode: FailMode::FailClosed,
                    strict_dns: true,
                    reason: "workstation".to_string(),
                    qos_tier: 0,
                },
                DeviceProtectionRule {
                    device_key: "normal-dev".to_string(),
                    cidr: None,
                    mac: Some("02:00:00:00:00:99".to_string()),
                    fail_mode: FailMode::FailOpen,
                    strict_dns: false,
                    reason: String::new(),
                    qos_tier: 0,
                },
            ],
        };
        assert!(validate_protection_policy(&policy).is_ok());
        assert_eq!(strict_dns_scopes_from_policy(&policy), vec!["strict-dev"]);

        let bad = ProtectionPolicy {
            heartbeat_timeout_ms: 700_000,
            ..policy.clone()
        };
        assert!(validate_protection_policy(&bad).is_err());

        let legacy: ProtectionPolicy = serde_json::from_str(
            r#"{
                "policy_generation": 1,
                "heartbeat_timeout_ms": 5000,
                "allow_lan_management": true,
                "devices": [{
                    "device_key": "legacy",
                    "cidr": "192.168.0.10/32",
                    "fail_mode": "fail_open",
                    "strict_dns": false,
                    "reason": ""
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(legacy.devices[0].qos_tier, 0);

        let mut with_qos = policy;
        with_qos.devices[0].qos_tier = 2;
        let roundtrip: ProtectionPolicy =
            serde_json::from_str(&serde_json::to_string(&with_qos).unwrap()).unwrap();
        assert_eq!(roundtrip.devices[0].qos_tier, 2);
        assert!(validate_protection_policy(&roundtrip).is_ok());

        with_qos.devices[0].qos_tier = 4;
        assert!(validate_protection_policy(&with_qos).is_err());
    }
}

#[cfg(test)]
mod auto_selector_tests {
    use super::*;

    #[test]
    fn small_rtt_jitter_never_flaps() {
        let mut sel = AutoSelector::default();
        let active = Uuid::from_u128(1);
        let backup = Uuid::from_u128(2);
        let t0 = Instant::now();

        for i in 0..10 {
            let now = t0 + Duration::from_secs(i * 8);
            let decision = sel.update_and_decide(
                now,
                active,
                Some(200),
                false,
                &[(active, Some(143)), (backup, Some(138))],
            );
            assert_eq!(decision, None);
        }
    }

    #[test]
    fn sustained_advantage_requires_three_samples_and_respects_cooldown() {
        let mut sel = AutoSelector::default();
        let active = Uuid::from_u128(1);
        let fast = Uuid::from_u128(2);
        let t0 = Instant::now();

        assert_eq!(
            sel.update_and_decide(t0, active, Some(180), false, &[(active, Some(140)), (fast, Some(40))]),
            None
        );
        assert_eq!(
            sel.update_and_decide(
                t0 + Duration::from_secs(8),
                active,
                Some(180),
                false,
                &[(active, Some(140)), (fast, Some(40))]
            ),
            None
        );
        assert_eq!(
            sel.update_and_decide(
                t0 + Duration::from_secs(16),
                active,
                Some(180),
                false,
                &[(active, Some(140)), (fast, Some(40))]
            ),
            Some(fast)
        );

        let switch_at = t0 + Duration::from_secs(16);
        sel.record_switch(switch_at);
        // Immediately after switching, even a much faster alternative is held back by 300s cooldown.
        for offset in [24, 32, 40, 48, 76, 180, 300] {
            assert_eq!(
                sel.update_and_decide(
                    t0 + Duration::from_secs(offset),
                    fast,
                    Some(100),
                    false,
                    &[(fast, Some(100)), (active, Some(15))]
                ),
                None
            );
        }
        // After cooldown expires (at t0 + 316s), 3 consecutive samples trigger switch.
        for (idx, offset) in [316, 324].into_iter().enumerate() {
            assert_eq!(
                sel.update_and_decide(
                    t0 + Duration::from_secs(offset),
                    fast,
                    Some(100),
                    false,
                    &[(fast, Some(100)), (active, Some(15))]
                ),
                None,
                "streak step {idx} should not switch yet"
            );
        }
        assert_eq!(
            sel.update_and_decide(
                t0 + Duration::from_secs(332),
                fast,
                Some(100),
                false,
                &[(fast, Some(100)), (active, Some(15))]
            ),
            Some(active)
        );
    }

    #[test]
    fn degraded_active_l7_or_single_failure_switches_in_two_samples() {
        let mut sel = AutoSelector::default();
        let active = Uuid::from_u128(1);
        let backup = Uuid::from_u128(2);
        let t0 = Instant::now();

        assert_eq!(
            sel.update_and_decide(
                t0,
                active,
                Some(900),
                false,
                &[(active, Some(140)), (backup, Some(138))]
            ),
            None
        );
        assert_eq!(
            sel.update_and_decide(
                t0 + Duration::from_secs(8),
                active,
                None,
                true,
                &[(active, Some(140)), (backup, Some(138))]
            ),
            Some(backup)
        );
    }

    #[test]
    fn l7_reject_applies_backoff_without_blocking_other_backups() {
        assert!(!AutoSelector::should_accept_l7(Some(150), None));
        assert!(!AutoSelector::should_accept_l7(Some(150), Some(180)));
        assert!(!AutoSelector::should_accept_l7(Some(150), Some(120)));
        assert!(!AutoSelector::should_accept_l7(Some(150), Some(110)));
        assert!(AutoSelector::should_accept_l7(Some(150), Some(90)));
        assert!(!AutoSelector::should_accept_l7(Some(400), Some(320)));
        assert!(AutoSelector::should_accept_l7(Some(400), Some(300)));
        assert!(AutoSelector::should_accept_l7(Some(850), Some(700)));
        assert!(AutoSelector::should_accept_l7(None, Some(250)));

        let mut sel = AutoSelector::default();
        let active = Uuid::from_u128(1);
        let bad_l7 = Uuid::from_u128(2);
        let good_b = Uuid::from_u128(3);
        let t0 = Instant::now();

        sel.record_l7_reject(bad_l7, t0);
        for step in 1..=2 {
            assert_eq!(
                sel.update_and_decide(
                    t0 + Duration::from_secs(step * 8),
                    active,
                    Some(200),
                    false,
                    &[(active, Some(140)), (bad_l7, Some(30)), (good_b, Some(50))]
                ),
                None
            );
        }
        // bad_l7 is backed off for 300s, so good_b wins on sample 3.
        assert_eq!(
            sel.update_and_decide(
                t0 + Duration::from_secs(24),
                active,
                Some(200),
                false,
                &[(active, Some(140)), (bad_l7, Some(30)), (good_b, Some(50))]
            ),
            Some(good_b)
        );
    }

    #[test]
    fn initial_admin_setup_runs_once_validates_password_and_rejects_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state/flit.db");
        assert!(!admin_is_initialized(&db));

        let err_short = setup_initial_admin(&db, "admin", "short").unwrap_err();
        assert_eq!(err_short.0, 400);
        assert!(!admin_is_initialized(&db));

        setup_initial_admin(&db, "admin", "goodpass123").unwrap();
        assert!(admin_is_initialized(&db));
        assert!(flit_auth::verify(&db, "admin", "goodpass123").unwrap());

        let err_dup = setup_initial_admin(&db, "admin", "otherpass123").unwrap_err();
        assert_eq!(err_dup.0, 409);
        assert_eq!(err_dup.1, "already_initialized");
        assert!(flit_auth::verify(&db, "admin", "goodpass123").unwrap());
    }

    #[test]
    fn pinned_failover_prioritizes_preferred_and_requires_two_recover_samples() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        let c = Uuid::from_u128(3);

        assert_eq!(
            ordered_failover_candidates(vec![b, c, a], b, Some(a)),
            vec![a, c]
        );
        assert_eq!(
            ordered_failover_candidates(vec![b, c], b, Some(a)),
            vec![c]
        );
        assert_eq!(
            ordered_failover_candidates(vec![b, c, a], b, None),
            vec![c, a]
        );

        assert_eq!(next_pinned_recover_streak(0, true), (1, false));
        assert_eq!(next_pinned_recover_streak(1, false), (0, false));
        assert_eq!(next_pinned_recover_streak(1, true), (2, true));
    }

    #[test]
    fn dataplane_failover_sync_updates_auto_preferred_preserves_manual_and_arms_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        std::fs::write(&cfg, "global {\n}\nrouting {\n fallback: direct\n}\n").unwrap();
        let outbound = Arc::new(Core7Outbound::load_from_dae(&cfg, None).unwrap());
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (_layout, arena) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = 4;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        let projection = Arc::new(crate::projection::ProjectionBridge::new(
            Arc::clone(&arena),
            dir.path().join("proj.snap"),
        ));
        let cp = Arc::new(ControlPlane {
            outbound,
            bpf: None,
            arena,
            started_at: Instant::now(),
            guardian_tokens: HashSet::new(),
            sessions: RwLock::new(HashMap::new()),
            idempotency: Default::default(),
            node_health: RwLock::new(HashMap::new()),
            quadrant_health: crate::health::SharedQuadrantHealthRegistry::default(),
            projection,
            diagnostics: Arc::new(crate::diagnostics::SharedDiagnosticsEngine::new()),
            protection_policy: RwLock::new(crate::contracts::ProtectionPolicy::default()),
            operations: RwLock::new(HashMap::new()),
            history: RwLock::new(VecDeque::with_capacity(16)),
            runtime_mode: RwLock::new("rule".to_string()),
            proxy_policy: RwLock::new("urltest".to_string()),
            manual_selected: RwLock::new(false),
            suspended: RwLock::new(false),
            active_fail_streak: RwLock::new(2),
            preferred_node_id: RwLock::new(Some(Uuid::from_u128(10))),
            preferred_node_name: RwLock::new(None),
            preferred_recover_streak: RwLock::new(1),
            selection_state_path: dir.path().join("proxy-selection.json"),
            last_active_traffic_bytes: std::sync::atomic::AtomicU64::new(0),
            last_active_probe_at: std::sync::Mutex::new(None),
            last_backup_probe_at: std::sync::Mutex::new(None),
            auto_selector: std::sync::Mutex::new(AutoSelector::default()),
            config_files: Arc::new(ConfigFiles::open(&cfg).unwrap()),
            config_updates: tokio::sync::Mutex::new(()),
            provider_fetches: tokio::sync::Semaphore::new(4),
        });

        let old1 = Uuid::from_u128(10);
        let fb1 = Uuid::from_u128(20);
        cp.on_dataplane_failover(old1, fb1);
        assert_eq!(*cp.active_fail_streak.read().unwrap(), 0);
        assert_eq!(*cp.preferred_recover_streak.read().unwrap(), 0);
        assert_eq!(*cp.preferred_node_id.read().unwrap(), Some(fb1));
        assert!(cp.auto_selector.lock().unwrap().last_switch.is_some());

        *cp.manual_selected.write().unwrap() = true;
        *cp.active_fail_streak.write().unwrap() = 3;
        *cp.preferred_recover_streak.write().unwrap() = 1;
        cp.auto_selector.lock().unwrap().reset_transient();
        let fb2 = Uuid::from_u128(30);
        cp.on_dataplane_failover(fb1, fb2);
        assert_eq!(*cp.active_fail_streak.read().unwrap(), 0);
        assert_eq!(*cp.preferred_recover_streak.read().unwrap(), 0);
        assert_eq!(*cp.preferred_node_id.read().unwrap(), Some(fb1));
        assert!(cp.auto_selector.lock().unwrap().last_switch.is_some());
    }

    #[test]
    fn dataplane_failover_applies_300s_backoff_to_old_node() {
        let mut sel = AutoSelector::default();
        let old = Uuid::from_u128(100);
        let new = Uuid::from_u128(200);
        let t0 = Instant::now();
        sel.record_switch(t0);
        sel.record_l7_reject(old, t0);
        sel.observe_samples(&[(old, Some(20)), (new, Some(150))]);
        // At t0 + 120s, old is faster in unloaded probe but still inside 300s backoff.
        for _ in 0..4 {
            assert_eq!(sel.decide(t0 + Duration::from_secs(120), new, None, false), None);
        }
        // After t0 + 301s, old becomes eligible again.
        let mut decided = None;
        for _ in 0..3 {
            decided = sel.decide(t0 + Duration::from_secs(301), new, None, false);
        }
        assert_eq!(decided, Some(old));
    }

    #[tokio::test]
    async fn datapath_features_endpoint_toggles_arena_bits() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        std::fs::write(&cfg, "global {\n}\nrouting {\n fallback: direct\n}\n").unwrap();
        let outbound = Arc::new(Core7Outbound::load_from_dae(&cfg, None).unwrap());
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (_layout, arena) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = crate::arena::CORE7_ARENA_VERSION;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        let projection = Arc::new(crate::projection::ProjectionBridge::new(
            Arc::clone(&arena),
            dir.path().join("proj.snap"),
        ));
        let mut tokens = HashSet::new();
        tokens.insert("test-token".to_string());
        let cp = Arc::new(ControlPlane {
            outbound,
            bpf: None,
            arena: Arc::clone(&arena),
            started_at: Instant::now(),
            guardian_tokens: tokens,
            sessions: RwLock::new(HashMap::new()),
            idempotency: Default::default(),
            node_health: RwLock::new(HashMap::new()),
            quadrant_health: crate::health::SharedQuadrantHealthRegistry::default(),
            projection,
            diagnostics: Arc::new(crate::diagnostics::SharedDiagnosticsEngine::new()),
            protection_policy: RwLock::new(crate::contracts::ProtectionPolicy::default()),
            operations: RwLock::new(HashMap::new()),
            history: RwLock::new(VecDeque::with_capacity(16)),
            runtime_mode: RwLock::new("rule".to_string()),
            proxy_policy: RwLock::new("urltest".to_string()),
            manual_selected: RwLock::new(false),
            suspended: RwLock::new(false),
            active_fail_streak: RwLock::new(0),
            preferred_node_id: RwLock::new(None),
            preferred_node_name: RwLock::new(None),
            preferred_recover_streak: RwLock::new(0),
            selection_state_path: dir.path().join("proxy-selection.json"),
            last_active_traffic_bytes: std::sync::atomic::AtomicU64::new(0),
            last_active_probe_at: std::sync::Mutex::new(None),
            last_backup_probe_at: std::sync::Mutex::new(None),
            auto_selector: std::sync::Mutex::new(AutoSelector::default()),
            config_files: Arc::new(ConfigFiles::open(&cfg).unwrap()),
            config_updates: tokio::sync::Mutex::new(()),
            provider_fetches: tokio::sync::Semaphore::new(4),
        });

        let auth = Some("Bearer test-token");
        let (code, body) = cp
            .handle_request("POST", "/api/v1/datapath/features", auth, None, r#"{"quic_reject":true,"pkt_qos":true}"#)
            .await;
        assert_eq!(code, 200);
        assert_eq!(body["quic_reject"], true);
        assert_eq!(body["pkt_qos"], true);
        let flags = arena.header().feature_flags;
        assert_ne!(flags & crate::arena::CORE7_FEAT_QUIC_REJECT, 0);
        assert_ne!(flags & crate::arena::CORE7_FEAT_PKT_QOS, 0);

        let (code, body) = cp
            .handle_request("POST", "/api/v1/datapath/features", auth, None, r#"{"quic_reject":false}"#)
            .await;
        assert_eq!(code, 200);
        assert_eq!(body["quic_reject"], false);
        assert_eq!(body["pkt_qos"], true);
        let flags = arena.header().feature_flags;
        assert_eq!(flags & crate::arena::CORE7_FEAT_QUIC_REJECT, 0);
        assert_ne!(flags & crate::arena::CORE7_FEAT_PKT_QOS, 0);

        let (code, dp) = cp
            .handle_request("GET", "/api/v1/datapath", auth, None, "")
            .await;
        assert_eq!(code, 200);
        assert_eq!(dp["feature_flags"], flags);
        assert!(dp.get("quic_icmp_rejects").is_some());
        assert!(dp.get("egress_qos_hi_pkts").is_some());
        assert!(dp.get("uring_zc_tx_bytes").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn send_supervisor_seal_at_emits_vault_seal_with_audit_fields() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            let resp = json!({ "ok": true, "result": { "sealed": true, "revision": 7 } });
            let mut out = serde_json::to_vec(&resp).unwrap();
            out.push(b'\n');
            stream.write_all(&out).unwrap();
            req
        });

        ControlPlane::send_supervisor_seal_at(&sock, "flit-core.edit_node", "added node")
            .unwrap();
        let req = srv.join().unwrap();
        assert_eq!(req["method"], "vault.seal");
        assert_eq!(req["params"]["source"], "flit-core.edit_node");
        assert_eq!(req["params"]["detail"], "added node");
        assert_eq!(req["params"]["subsystems"], "core");
    }

    #[tokio::test]
    async fn reload_endpoint_publishes_control_generation_only_after_success() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        std::fs::write(&cfg, "global {\n}\nrouting {\n fallback: direct\n}\n").unwrap();
        let outbound = Arc::new(Core7Outbound::load_from_dae(&cfg, None).unwrap());
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (_layout, arena) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = crate::arena::CORE7_ARENA_VERSION;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        let projection = Arc::new(crate::projection::ProjectionBridge::new(
            Arc::clone(&arena),
            dir.path().join("proj.snap"),
        ));
        let mut tokens = HashSet::new();
        tokens.insert("test-token".to_string());
        let cp = Arc::new(ControlPlane {
            outbound,
            bpf: None,
            arena: Arc::clone(&arena),
            started_at: Instant::now(),
            guardian_tokens: tokens,
            sessions: RwLock::new(HashMap::new()),
            idempotency: Default::default(),
            node_health: RwLock::new(HashMap::new()),
            quadrant_health: crate::health::SharedQuadrantHealthRegistry::default(),
            projection,
            diagnostics: Arc::new(crate::diagnostics::SharedDiagnosticsEngine::new()),
            protection_policy: RwLock::new(crate::contracts::ProtectionPolicy::default()),
            operations: RwLock::new(HashMap::new()),
            history: RwLock::new(VecDeque::with_capacity(16)),
            runtime_mode: RwLock::new("rule".to_string()),
            proxy_policy: RwLock::new("urltest".to_string()),
            manual_selected: RwLock::new(false),
            suspended: RwLock::new(false),
            active_fail_streak: RwLock::new(0),
            preferred_node_id: RwLock::new(None),
            preferred_node_name: RwLock::new(None),
            preferred_recover_streak: RwLock::new(0),
            selection_state_path: dir.path().join("proxy-selection.json"),
            last_active_traffic_bytes: std::sync::atomic::AtomicU64::new(0),
            last_active_probe_at: std::sync::Mutex::new(None),
            last_backup_probe_at: std::sync::Mutex::new(None),
            auto_selector: std::sync::Mutex::new(AutoSelector::default()),
            config_files: Arc::new(ConfigFiles::open(&cfg).unwrap()),
            config_updates: tokio::sync::Mutex::new(()),
            provider_fetches: tokio::sync::Semaphore::new(4),
        });

        let auth = Some("Bearer test-token");
        let (code, body) = cp
            .handle_request("POST", "/api/v1/operations/reload", auth, None, r#"{"target_generation":42}"#)
            .await;
        assert_eq!(code, 200);
        assert_eq!(body["ok"], true);
        assert_eq!(body["control_generation"], 42);
        assert_eq!(arena.header().control_generation, 42);

        // Empty body stays compatible and preserves current control_generation.
        let (code, body) = cp
            .handle_request("POST", "/api/v1/operations/reload", auth, None, "")
            .await;
        assert_eq!(code, 200);
        assert_eq!(body["control_generation"], 42);
        assert_eq!(arena.header().control_generation, 42);

        // Malformed payload is rejected without changing control_generation.
        let (code, _) = cp
            .handle_request("POST", "/api/v1/operations/reload", auth, None, "{bad")
            .await;
        assert_eq!(code, 400);
        assert_eq!(arena.header().control_generation, 42);

        // Invalid config fails reload without advancing control_generation.
        std::fs::write(&cfg, "routing { unclosed").unwrap();
        let (code, _) = cp
            .handle_request("POST", "/api/v1/operations/reload", auth, None, r#"{"target_generation":43}"#)
            .await;
        assert_eq!(code, 422);
        assert_eq!(arena.header().control_generation, 42);
    }

    #[tokio::test]
    async fn devices_traffic_endpoint_merges_monotonic_userspace_counters_and_skips_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        std::fs::write(
            &cfg,
            "node {\n t: 'socks5://127.0.0.1:1080'\n}\ngroup {\n Proxy {}\n}\nrouting {\n fallback: Proxy\n}\n",
        )
        .unwrap();
        let outbound = Arc::new(Core7Outbound::load_from_dae(&cfg, None).unwrap());
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (_layout, arena) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = crate::arena::CORE7_ARENA_VERSION;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        arena.set_gw_ip4(Ipv4Addr::new(192, 168, 0, 128));
        let projection = Arc::new(crate::projection::ProjectionBridge::new(
            Arc::clone(&arena),
            dir.path().join("proj.snap"),
        ));
        let mut tokens = HashSet::new();
        tokens.insert("test-token".to_string());
        let cp = Arc::new(ControlPlane {
            outbound: Arc::clone(&outbound),
            bpf: None,
            arena: Arc::clone(&arena),
            started_at: Instant::now(),
            guardian_tokens: tokens,
            sessions: RwLock::new(HashMap::new()),
            idempotency: Default::default(),
            node_health: RwLock::new(HashMap::new()),
            quadrant_health: crate::health::SharedQuadrantHealthRegistry::default(),
            projection,
            diagnostics: Arc::new(crate::diagnostics::SharedDiagnosticsEngine::new()),
            protection_policy: RwLock::new(crate::contracts::ProtectionPolicy::default()),
            operations: RwLock::new(HashMap::new()),
            history: RwLock::new(VecDeque::with_capacity(16)),
            runtime_mode: RwLock::new("rule".to_string()),
            proxy_policy: RwLock::new("urltest".to_string()),
            manual_selected: RwLock::new(false),
            suspended: RwLock::new(false),
            active_fail_streak: RwLock::new(0),
            preferred_node_id: RwLock::new(None),
            preferred_node_name: RwLock::new(None),
            preferred_recover_streak: RwLock::new(0),
            selection_state_path: dir.path().join("proxy-selection.json"),
            last_active_traffic_bytes: std::sync::atomic::AtomicU64::new(0),
            last_active_probe_at: std::sync::Mutex::new(None),
            last_backup_probe_at: std::sync::Mutex::new(None),
            auto_selector: std::sync::Mutex::new(AutoSelector::default()),
            config_files: Arc::new(ConfigFiles::open(&cfg).unwrap()),
            config_updates: tokio::sync::Mutex::new(()),
            provider_fetches: tokio::sync::Semaphore::new(4),
        });

        let flow = flit_routing::ConnectionInfo {
            src_ip: "192.168.0.28".parse().unwrap(),
            src_port: 50001,
            dst_ip: "1.1.1.1".parse().unwrap(),
            dst_port: 443,
            protocol: "tcp",
            mac: Some("4e:fe:51:3e:16:95".into()),
            dscp: None,
            process_name: None,
            domain: None,
        };
        let (g1, _s1) = outbound.connections.track(
            &flow,
            "Proxy",
            vec![],
            "rule",
            None,
            crate::datapath::qos_classifier::Binding::new(&flow, None, None),
        );
        g1.add_upload(1200);
        g1.add_download(4800);
        drop(g1);

        let mut loop_flow = flow.clone();
        loop_flow.src_ip = "127.0.0.1".parse().unwrap();
        let (gl, _sl) = outbound.connections.track(
            &loop_flow,
            "direct",
            vec![],
            "loop",
            None,
            crate::datapath::qos_classifier::Binding::new(&loop_flow, None, None),
        );
        gl.add_upload(999);
        drop(gl);

        let (code, body) = cp
            .handle_request("GET", "/api/v1/devices/traffic", Some("Bearer test-token"), None, "")
            .await;
        assert_eq!(code, 200);
        let devs = body["devices"].as_array().unwrap();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0]["ip"], "192.168.0.28");
        assert_eq!(devs[0]["mac"], "4e:fe:51:3e:16:95");
        assert_eq!(devs[0]["upload_bytes"], 1200);
        assert_eq!(devs[0]["download_bytes"], 4800);
    }

    #[test]
    fn pinned_recovery_enforces_progressive_hold_down_cooldown_and_resets_on_manual_pick() {
        let mut sel = AutoSelector::default();
        let pinned = Uuid::from_u128(11);
        let t0 = Instant::now();

        // First pinned failover arms a 60s hold-down before pinned_recovery may start counting.
        sel.record_switch(t0);
        sel.record_pinned_failover(pinned, t0);
        assert!(!sel.can_attempt_pinned_recovery(t0 + Duration::from_secs(18)));
        assert!(!sel.can_attempt_pinned_recovery(t0 + Duration::from_secs(59)));
        assert!(sel.can_attempt_pinned_recovery(t0 + Duration::from_secs(60)));

        // Second pinned failover within 15m escalates hold-down to 180s.
        let t1 = t0 + Duration::from_secs(90);
        sel.record_switch(t1);
        sel.record_pinned_failover(pinned, t1);
        assert!(!sel.can_attempt_pinned_recovery(t1 + Duration::from_secs(120)));
        assert!(sel.can_attempt_pinned_recovery(t1 + Duration::from_secs(180)));

        // Third pinned failover within 15m escalates hold-down to 300s.
        let t2 = t1 + Duration::from_secs(200);
        sel.record_switch(t2);
        sel.record_pinned_failover(pinned, t2);
        assert!(!sel.can_attempt_pinned_recovery(t2 + Duration::from_secs(299)));
        assert!(sel.can_attempt_pinned_recovery(t2 + Duration::from_secs(300)));

        // Explicit manual user selection clears transient flap penalties immediately.
        sel.reset_transient();
        assert_eq!(sel.pinned_failover_count, 0);
        assert!(sel.can_attempt_pinned_recovery(t2 + Duration::from_secs(1)));
    }

    #[test]
    fn auto_selector_escalates_quarantine_on_repeated_node_failures_and_switches_on_first_active_failure() {
        let mut sel = AutoSelector::default();
        let flappy = Uuid::from_u128(101);
        let stable = Uuid::from_u128(202);
        let t0 = Instant::now();

        // Even right after a switch (within 60s quality cooldown), an active L7 failure
        // (`active_l7_failed_once = true`) must pick the healthy backup on strike 1!
        sel.record_switch(t0);
        sel.observe_samples(&[(flappy, Some(45)), (stable, Some(140))]);
        assert_eq!(
            sel.decide(t0 + Duration::from_secs(12), flappy, None, true),
            Some(stable)
        );

        // 1st active failure quarantines flappy for 5m (300s).
        sel.record_switch(t0 + Duration::from_secs(12));
        sel.record_node_failure(flappy, t0 + Duration::from_secs(12));
        for _ in 0..4 {
            assert_eq!(
                sel.decide(t0 + Duration::from_secs(250), stable, Some(140), false),
                None
            );
        }
        // After 5m+12s, 1st quarantine expires (3 consecutive quality ticks allow recovery).
        let mut pick = None;
        for _ in 0..3 {
            pick = sel.decide(t0 + Duration::from_secs(315), stable, Some(140), false);
        }
        assert_eq!(pick, Some(flappy));

        // 2nd failure within 30m escalates quarantine to 15m (900s).
        let t2 = t0 + Duration::from_secs(330);
        sel.record_switch(t2);
        sel.record_node_failure(flappy, t2);
        for _ in 0..4 {
            assert_eq!(
                sel.decide(t2 + Duration::from_secs(600), stable, Some(140), false),
                None,
                "2nd failure must hold flappy node in quarantine past 5m (up to 15m)"
            );
        }
        let mut pick2 = None;
        for _ in 0..3 {
            pick2 = sel.decide(t2 + Duration::from_secs(901), stable, Some(140), false);
        }
        assert_eq!(pick2, Some(flappy));

        // 3rd failure within 30m escalates quarantine to 60m (3600s).
        let t3 = t2 + Duration::from_secs(920);
        sel.record_switch(t3);
        sel.record_node_failure(flappy, t3);
        for _ in 0..4 {
            assert_eq!(
                sel.decide(t3 + Duration::from_secs(1800), stable, Some(140), false),
                None,
                "3rd failure must hold flappy node in quarantine for 60m"
            );
        }

        // 4th failure within 30m escalates quarantine to 6h (21600s).
        let t4 = t3 + Duration::from_secs(100);
        sel.record_node_failure(flappy, t4);
        for _ in 0..4 {
            assert_eq!(
                sel.decide(t4 + Duration::from_secs(7200), stable, Some(140), false),
                None,
                "4th failure must hold flappy node in quarantine for 6h"
            );
        }

        // Manual reset clears node quarantine immediately.
        sel.reset_transient();
        let mut pick_reset = None;
        for _ in 0..3 {
            pick_reset = sel.decide(t4 + Duration::from_secs(7201), stable, Some(140), false);
        }
        assert_eq!(pick_reset, Some(flappy));
    }

    #[test]
    fn graceful_quality_switch_does_not_destroy_old_node_sockets() {
        use crate::outbound::ProxyTcpProfile;
        assert!(!should_destroy_old_node_sockets(
            false,
            ProxyTcpProfile::Configured,
            false
        ));
        assert!(should_destroy_old_node_sockets(
            true,
            ProxyTcpProfile::Configured,
            false
        ));
        assert!(!should_destroy_old_node_sockets(
            true,
            ProxyTcpProfile::Configured,
            true
        ));
        assert!(!should_destroy_old_node_sockets(
            true,
            ProxyTcpProfile::LossTolerant,
            false
        ));
    }

    #[tokio::test]
    async fn manual_selection_persists_across_restart_and_group_policy_patch_updates_lock() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        let sel_path = dir.path().join("proxy-selection.json");
        std::fs::write(
            &cfg,
            "node {\n node_a: 'socks5://127.0.0.1:1081'\n node_b: 'socks5://127.0.0.1:1082'\n}\ngroup {\n Proxy {}\n}\nrouting {\n fallback: Proxy\n}\n",
        )
        .unwrap();

        let make_cp = |cfg_p: &Path, sel_p: &Path| {
            let outbound = Arc::new(Core7Outbound::load_from_dae(cfg_p, None).unwrap());
            let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
            let (layout_box, arena) = unsafe {
                layout.as_mut_ptr().write_bytes(0, 1);
                let mut layout = layout.assume_init();
                layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
                layout.hdr.version = crate::arena::CORE7_ARENA_VERSION;
                let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
                (layout, view)
            };
            let projection = Arc::new(crate::projection::ProjectionBridge::new(
                Arc::clone(&arena),
                dir.path().join("proj.snap"),
            ));
            let cp = ControlPlane::new_with_selection_path(
                outbound,
                None,
                arena,
                Arc::new(ConfigFiles::open(cfg_p).unwrap()),
                projection,
                Arc::new(crate::diagnostics::SharedDiagnosticsEngine::new()),
                crate::contracts::ProtectionPolicy::default(),
                sel_p.to_path_buf(),
            );
            (layout_box, cp)
        };

        let (_l1, cp1) = make_cp(&cfg, &sel_path);
        assert_eq!(*cp1.proxy_policy.read().unwrap(), "selector");
        assert!(*cp1.manual_selected.read().unwrap());
        assert!(cp1.outbound.is_manual_pinned());

        let tok = cp1.guardian_tokens.iter().next().cloned().unwrap();
        let auth_hdr = format!("Bearer {tok}");
        let auth = Some(auth_hdr.as_str());

        let (code, body) = cp1
            .handle_request("PUT", "/api/v1/groups/Proxy/selection", auth, None, r#"{"member_id":"node_b"}"#)
            .await;
        assert_eq!(code, 200);
        assert_eq!(body["member_name"], "node_b");
        assert_eq!(body["policy"], "selector");

        // Fresh restart must restore node_b and keep manual lock armed.
        let (_l2, cp2) = make_cp(&cfg, &sel_path);
        assert_eq!(cp2.outbound.active_node().1, "node_b");
        assert!(cp2.outbound.is_manual_pinned());
        assert_eq!(*cp2.proxy_policy.read().unwrap(), "selector");

        let tok2 = cp2.guardian_tokens.iter().next().cloned().unwrap();
        let auth_hdr2 = format!("Bearer {tok2}");
        let auth2 = Some(auth_hdr2.as_str());

        let (code, groups) = cp2.handle_request("GET", "/api/v1/groups", auth2, None, "").await;
        assert_eq!(code, 200);
        assert_eq!(groups["groups"][0]["policy"], "selector");
        assert_eq!(groups["groups"][0]["selection"]["manual"], true);
        assert_eq!(groups["groups"][0]["selection"]["member_name"], "node_b");

        // Non-Flit node must report flit_lane: null in runtime status.
        let (code, st) = cp2.handle_request("GET", "/api/v1/status", auth2, None, "").await;
        assert_eq!(code, 200);
        assert!(st["flit_lane"].is_null());

        // Switching group policy via JSON-Patch array (flit-panel wire format) updates lock and persists.
        let (code, patch_res) = cp2
            .handle_request(
                "PATCH",
                "/api/v1/groups/Proxy/config",
                auth2,
                None,
                r#"[{"op":"replace","path":"/policy","value":"urltest"}]"#,
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(patch_res["policy"], "urltest");
        assert_eq!(patch_res["manual"], false);
        assert!(!cp2.outbound.is_manual_pinned());

        let (_l3, cp3) = make_cp(&cfg, &sel_path);
        assert!(!cp3.outbound.is_manual_pinned());
        assert_eq!(*cp3.proxy_policy.read().unwrap(), "urltest");

        let tok3 = cp3.guardian_tokens.iter().next().cloned().unwrap();
        let auth_hdr3 = format!("Bearer {tok3}");
        let auth3 = Some(auth_hdr3.as_str());

        // Switching back to selector re-locks manually.
        let (code, patch_lock) = cp3
            .handle_request(
                "PATCH",
                "/api/v1/groups/Proxy/config",
                auth3,
                None,
                r#"[{"op":"replace","path":"/policy","value":"selector"}]"#,
            )
            .await;
        assert_eq!(code, 200);
        assert_eq!(patch_lock["policy"], "selector");
        assert_eq!(patch_lock["manual"], true);
        assert!(cp3.outbound.is_manual_pinned());
    }

    #[tokio::test]
    async fn manual_pinned_node_never_switches_on_probe_failure_and_survives_hot_reload() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        let sel_path = dir.path().join("proxy-selection.json");

        // Local TCP listener for alive_backup; unreachable closed port for dead_pin.
        let alive_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alive_port = alive_listener.local_addr().unwrap().port();
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let flit_tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        std::fs::write(
            &cfg,
            format!(
                "node {{\n alive_backup: 'socks5://127.0.0.1:{alive_port}'\n flit_pin: 'flit://{flit_tok}@127.0.0.1:{dead_port}?sni=localhost&lanes=2'\n}}\ngroup {{\n Proxy {{}}\n}}\nrouting {{\n fallback: Proxy\n}}\n"
            ),
        )
        .unwrap();

        let outbound = Arc::new(Core7Outbound::load_from_dae(&cfg, None).unwrap());
        let mut layout = Box::<crate::arena::Core7ArenaLayout>::new_uninit();
        let (_layout, arena) = unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = crate::arena::CORE7_ARENA_MAGIC;
            layout.hdr.version = crate::arena::CORE7_ARENA_VERSION;
            let view = Arc::new(ArenaView::from_raw(&mut *layout).unwrap());
            (layout, view)
        };
        let projection = Arc::new(crate::projection::ProjectionBridge::new(
            Arc::clone(&arena),
            dir.path().join("proj.snap"),
        ));
        let cp = ControlPlane::new_with_selection_path(
            outbound,
            None,
            arena,
            Arc::new(ConfigFiles::open(&cfg).unwrap()),
            projection,
            Arc::new(crate::diagnostics::SharedDiagnosticsEngine::new()),
            crate::contracts::ProtectionPolicy::default(),
            sel_path,
        );
        let tok = cp.guardian_tokens.iter().next().cloned().unwrap();
        let auth_hdr = format!("Bearer {tok}");
        let auth = Some(auth_hdr.as_str());

        let (code, _) = cp
            .handle_request("PUT", "/api/v1/groups/Proxy/selection", auth, None, r#"{"member_id":"flit_pin"}"#)
            .await;
        assert_eq!(code, 200);
        assert_eq!(cp.outbound.active_node().1, "flit_pin");

        // Flit node must expose flit_lane telemetry in runtime status.
        let (code, st) = cp.handle_request("GET", "/api/v1/status", auth, None, "").await;
        assert_eq!(code, 200);
        assert!(st["flit_lane"].is_object());

        // Even after 3 failing probes, manually pinned flit_pin MUST NEVER switch to alive_backup.
        for _ in 0..3 {
            *cp.last_active_probe_at.lock().unwrap() = None;
            cp.probe_all_nodes().await;
            assert_eq!(cp.outbound.active_node().1, "flit_pin");
        }

        // Hot-reload changing flit_pin query params (changing its derived UUID) still keeps flit_pin locked by name.
        std::fs::write(
            &cfg,
            format!(
                "node {{\n alive_backup: 'socks5://127.0.0.1:{alive_port}'\n flit_pin: 'flit://{flit_tok}@127.0.0.1:{dead_port}?sni=localhost&lanes=2&hop=20000-29999'\n}}\ngroup {{\n Proxy {{}}\n}}\nrouting {{\n fallback: Proxy\n}}\n"
            ),
        )
        .unwrap();
        let (code, _) = cp
            .handle_request("POST", "/api/v1/operations/reload", auth, None, "")
            .await;
        assert_eq!(code, 200);
        assert_eq!(cp.outbound.active_node().1, "flit_pin");
        assert!(cp.outbound.is_manual_pinned());
        drop(alive_listener);
    }
}
