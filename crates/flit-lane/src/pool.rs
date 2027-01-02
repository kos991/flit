use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ring::rand::{SecureRandom, SystemRandom};
use uuid::Uuid;

use crate::config::FlitLaneNodeConfig;
use crate::conn::{LaneConnection, LaneStream, LaneUdpSession, RollPolicy};
use crate::wire::TargetAddr;

#[derive(Debug, Clone)]
pub struct LanePoolOptions {
    pub roll_bytes_min: u64,
    pub roll_bytes_max: u64,
    pub roll_age_min: Duration,
    pub roll_age_max: Duration,
    pub warm_floor_lanes: usize,
    pub burst_lane_idle_ttl: Duration,
    /// Evict a draining old lane only after this much continuous inactivity (zero frames).
    pub drain_idle_timeout: Duration,
    /// Hard safety ceiling on a draining lane's extra lifetime even under continuous traffic.
    pub drain_max_lifetime: Duration,
}

impl Default for LanePoolOptions {
    fn default() -> Self {
        Self {
            roll_bytes_min: 200 * 1024 * 1024,
            roll_bytes_max: 320 * 1024 * 1024,
            roll_age_min: Duration::from_secs(600),
            roll_age_max: Duration::from_secs(900),
            warm_floor_lanes: 2,
            burst_lane_idle_ttl: Duration::from_secs(90),
            drain_idle_timeout: Duration::from_secs(300),
            drain_max_lifetime: Duration::from_secs(3600),
        }
    }
}

impl LanePoolOptions {
    fn jittered_limits(&self) -> (u64, Duration) {
        let mut rnd = [0u8; 8];
        let _ = SystemRandom::new().fill(&mut rnd);
        let r = u64::from_le_bytes(rnd);

        let b_span = self.roll_bytes_max.saturating_sub(self.roll_bytes_min);
        let max_bytes = if b_span == 0 {
            self.roll_bytes_min.max(1)
        } else {
            self.roll_bytes_min + (r % (b_span + 1))
        };

        let a_min_ms = self.roll_age_min.as_millis() as u64;
        let a_max_ms = self.roll_age_max.as_millis() as u64;
        let a_span = a_max_ms.saturating_sub(a_min_ms);
        let age_ms = if a_span == 0 {
            a_min_ms.max(1000)
        } else {
            a_min_ms + ((r >> 16) % (a_span + 1))
        };
        (max_bytes, Duration::from_millis(age_ms))
    }

    fn jittered_idle_ttl(&self) -> Duration {
        let base_ms = self.burst_lane_idle_ttl.as_millis() as u64;
        if base_ms <= 2_000 {
            return self.burst_lane_idle_ttl;
        }
        let mut rnd = [0u8; 4];
        let _ = SystemRandom::new().fill(&mut rnd);
        let span = base_ms / 3; // +/- 33% jitter (e.g. 60..120s around 90s)
        let lo = base_ms.saturating_sub(span);
        let r = u64::from(u32::from_le_bytes(rnd));
        Duration::from_millis(lo + (r % (span * 2 + 1)))
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LanePoolStats {
    pub floor: usize,
    pub live: usize,
    pub idle: usize,
    pub busy: usize,
    pub rotations: u64,
    pub ewma_rtt_ms: Option<u32>,
    pub quic_udp_alive: bool,
    pub quic_udp_rtt_ms: Option<u32>,
    pub quic_udp_hop_port: Option<u16>,
    pub quic_udp_sessions: u64,
    pub quic_udp_fallbacks: u64,
    pub quic_tcp_streams: u64,
    pub quic_tcp_fallbacks: u64,
}

struct LaneSlot {
    active: RwLock<Option<Arc<LaneConnection>>>,
    idle_ttl: RwLock<Duration>,
    dial_mu: tokio::sync::Mutex<()>,
}

impl LaneSlot {
    fn new(_id: usize) -> Self {
        Self {
            active: RwLock::new(None),
            idle_ttl: RwLock::new(Duration::ZERO),
            dial_mu: tokio::sync::Mutex::new(()),
        }
    }

    fn current_healthy(&self) -> Option<Arc<LaneConnection>> {
        let guard = self.active.read().unwrap();
        guard.as_ref().filter(|c| c.is_healthy()).cloned()
    }

    fn effective_idle_ttl(&self, fallback: Duration) -> Duration {
        let d = *self.idle_ttl.read().unwrap();
        if d.is_zero() { fallback } else { d }
    }
}

const MAX_OVERFLOW_LANES: usize = 16;

struct PoolInner {
    cfg: FlitLaneNodeConfig,
    opts: LanePoolOptions,
    slots: Vec<LaneSlot>,
    overflow: RwLock<Vec<(Arc<LaneConnection>, Duration)>>,
    expand_sem: Arc<tokio::sync::Semaphore>,
    overflow_dial_sem: Arc<tokio::sync::Semaphore>,
    next_overflow_id: AtomicUsize,
    next_gen: AtomicU64,
    release_epoch: AtomicU64,
    network_epoch: Arc<AtomicU64>,
    rotations: AtomicU64,
    rr_cursor: AtomicUsize,
    burst_cursor: AtomicUsize,
    udp_rr_cursor: AtomicUsize,
    quic_udp: Arc<crate::quic_udp::QuicUdpCarrier>,
}

impl PoolInner {
    fn warm_target(&self) -> usize {
        self.opts.warm_floor_lanes.clamp(1, self.slots.len())
    }
}

#[derive(Clone)]
pub struct NodeLanePool {
    inner: Arc<PoolInner>,
}

impl NodeLanePool {
    pub fn new(cfg: FlitLaneNodeConfig, opts: LanePoolOptions) -> Self {
        let lane_count = usize::from(cfg.lanes.clamp(1, 8));
        let slots = (0..lane_count).map(LaneSlot::new).collect();
        let quic_udp = Arc::new(crate::quic_udp::QuicUdpCarrier::new(cfg.clone()));
        Self {
            inner: Arc::new(PoolInner {
                cfg,
                opts,
                slots,
                overflow: RwLock::new(Vec::new()),
                expand_sem: Arc::new(tokio::sync::Semaphore::new(4)),
                overflow_dial_sem: Arc::new(tokio::sync::Semaphore::new(1)),
                next_overflow_id: AtomicUsize::new(lane_count),
                next_gen: AtomicU64::new(1),
                release_epoch: AtomicU64::new(1),
                network_epoch: Arc::new(AtomicU64::new(1)),
                rotations: AtomicU64::new(0),
                rr_cursor: AtomicUsize::new(0),
                burst_cursor: AtomicUsize::new(0),
                udp_rr_cursor: AtomicUsize::new(0),
                quic_udp,
            }),
        }
    }

    pub fn config(&self) -> &FlitLaneNodeConfig {
        &self.inner.cfg
    }

    async fn ensure_slot_connected(
        inner: &Arc<PoolInner>,
        slot_id: usize,
        timeout: Duration,
    ) -> Result<Arc<LaneConnection>> {
        let slot = &inner.slots[slot_id];
        if let Some(c) = slot.current_healthy() {
            return Ok(c);
        }
        let _guard = slot.dial_mu.lock().await;
        if let Some(c) = slot.current_healthy() {
            return Ok(c);
        }
        let epoch = inner.release_epoch.load(Ordering::Acquire);
        let conn = Self::dial_fresh_for_slot(inner, slot_id, timeout).await?;
        let mut active_w = slot.active.write().unwrap();
        if inner.release_epoch.load(Ordering::Acquire) != epoch {
            drop(active_w);
            conn.mark_closed();
            bail!("flit-lane pool released during connect");
        }
        let prev = active_w.replace(Arc::clone(&conn));
        drop(active_w);
        *slot.idle_ttl.write().unwrap() = inner.opts.jittered_idle_ttl();
        if let Some(old) = prev {
            Self::spawn_drain_cleanup(
                old,
                inner.opts.drain_idle_timeout,
                inner.opts.drain_max_lifetime,
                Arc::clone(&inner.network_epoch),
            );
        }
        Ok(conn)
    }

    fn dial_fresh_for_slot(
        inner: &Arc<PoolInner>,
        slot_id: usize,
        timeout: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Arc<LaneConnection>>> + Send>> {
        let inner = Arc::clone(inner);
        Box::pin(async move {
            let generation = inner.next_gen.fetch_add(1, Ordering::Relaxed);
            let (max_bytes, max_age) = inner.opts.jittered_limits();
            let weak_inner: Weak<PoolInner> = Arc::downgrade(&inner);
            let on_threshold: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                if let Some(strong) = weak_inner.upgrade()
                    && let Ok(handle) = tokio::runtime::Handle::try_current()
                {
                    handle.spawn(async move {
                        let _ = Self::rotate_slot_mbb(strong, slot_id, generation).await;
                    });
                }
            });
            let weak_dirty: Weak<PoolInner> = Arc::downgrade(&inner);
            let on_dirty_retire: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                if let Some(strong) = weak_dirty.upgrade()
                    && let Ok(handle) = tokio::runtime::Handle::try_current()
                {
                    handle.spawn(async move {
                        let _ = Self::ensure_slot_connected(&strong, slot_id, Duration::from_secs(10)).await;
                    });
                }
            });
            let policy = RollPolicy {
                max_bytes,
                max_age,
                on_threshold: Some(on_threshold),
                on_dirty_retire: Some(on_dirty_retire),
            };
            LaneConnection::connect(&inner.cfg, slot_id, generation, policy, timeout).await
        })
    }

    async fn rotate_slot_mbb(
        inner: Arc<PoolInner>,
        slot_id: usize,
        trigger_gen: u64,
    ) -> Result<()> {
        let slot = &inner.slots[slot_id];
        let _guard = slot.dial_mu.lock().await;
        let trigger_conn = {
            let cur = slot.active.read().unwrap();
            match cur.as_ref().filter(|c| c.generation() == trigger_gen) {
                Some(c) => Arc::clone(c),
                None => return Ok(()),
            }
        };
        let epoch = inner.release_epoch.load(Ordering::Acquire);
        let fresh = match Self::dial_fresh_for_slot(&inner, slot_id, Duration::from_secs(10)).await {
            Ok(c) => c,
            Err(err) => {
                // Reset roll_triggered so subsequent traffic retries MBB rotation!
                trigger_conn.reset_roll_trigger();
                return Err(err);
            }
        };
        let old_opt = {
            let mut active_w = slot.active.write().unwrap();
            let still_matches = inner.release_epoch.load(Ordering::Acquire) == epoch
                && active_w
                    .as_ref()
                    .is_some_and(|c| c.generation() == trigger_gen);
            if !still_matches {
                drop(active_w);
                fresh.mark_closed();
                return Ok(());
            }
            active_w.replace(fresh)
        };
        inner.rotations.fetch_add(1, Ordering::AcqRel);
        if let Some(old) = old_opt {
            Self::spawn_drain_cleanup(
                old,
                inner.opts.drain_idle_timeout,
                inner.opts.drain_max_lifetime,
                Arc::clone(&inner.network_epoch),
            );
        }
        Ok(())
    }

    fn spawn_drain_cleanup(
        old: Arc<LaneConnection>,
        idle_timeout: Duration,
        max_lifetime: Duration,
        network_epoch: Arc<AtomicU64>,
    ) {
        old.set_draining(true);
        if old.active_streams() == 0 {
            old.mark_closed_with_code(crate::conn::RST_CODE_MBB_DRAIN_TIMEOUT);
            return;
        }
        let start_net_epoch = network_epoch.load(Ordering::Acquire);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let hard_deadline = tokio::time::Instant::now() + max_lifetime;
                let poll = Duration::from_millis(250)
                    .min(idle_timeout / 4)
                    .max(Duration::from_millis(25));
                let mut evicted_by_net = false;
                while tokio::time::Instant::now() < hard_deadline {
                    if old.is_closed() || old.active_streams() == 0 {
                        break;
                    }
                    if network_epoch.load(Ordering::Acquire) != start_net_epoch {
                        evicted_by_net = true;
                        break;
                    }
                    if old.last_activity_elapsed() >= idle_timeout {
                        break;
                    }
                    tokio::time::sleep(poll).await;
                }
                let code = if evicted_by_net {
                    crate::conn::RST_CODE_LOCAL_EVICT
                } else {
                    crate::conn::RST_CODE_MBB_DRAIN_TIMEOUT
                };
                old.mark_closed_with_code(code);
            });
        }
    }

    /// Warms only the low-footprint idle floor (`opts.warm_floor_lanes`, default 2:
    /// Slot 0 Express + Slot 1 Data) so idle WAN connections match normal browser behavior.
    /// Remaining slots (`warm_target..slots.len()`) expand strictly on demand under concurrency.
    pub async fn warm_all(&self, timeout: Duration) -> Result<usize> {
        let target = self.inner.warm_target();
        let sem = Arc::new(tokio::sync::Semaphore::new(2));
        let mut set = tokio::task::JoinSet::new();
        for idx in 0..target {
            let inner = Arc::clone(&self.inner);
            let sem_c = Arc::clone(&sem);
            set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.ok()?;
                let conn = Self::ensure_slot_connected(&inner, idx, timeout).await.ok()?;
                Some(conn)
            });
        }
        if self.inner.cfg.tcp_quic_enabled {
            let q = Arc::clone(&self.inner.quic_udp);
            tokio::spawn(async move {
                let _ = q.warm(timeout).await;
            });
        }
        let mut ok_count = 0usize;
        while let Some(res) = set.join_next().await {
            if matches!(res, Ok(Some(_))) {
                ok_count += 1;
            }
        }
        if ok_count == 0 {
            bail!("failed to warm any flit-lane connection for node '{}'", self.inner.cfg.name);
        }
        Ok(ok_count)
    }

    /// Gracefully releases warm connections when this node is deselected.
    pub async fn release_warm(&self) {
        self.inner.release_epoch.fetch_add(1, Ordering::AcqRel);
        let idle_t = self.inner.opts.drain_idle_timeout;
        let max_t = self.inner.opts.drain_max_lifetime;
        for slot in &self.inner.slots {
            let old = slot.active.write().unwrap().take();
            if let Some(c) = old {
                Self::spawn_drain_cleanup(c, idle_t, max_t, Arc::clone(&self.inner.network_epoch));
            }
        }
        let ov: Vec<_> = self.inner.overflow.write().unwrap().drain(..).collect();
        for (c, _) in ov {
            Self::spawn_drain_cleanup(c, idle_t, max_t, Arc::clone(&self.inner.network_epoch));
        }
        self.inner.quic_udp.close().await;
    }

    /// Immediately evicts all sockets bound to a stale network interface (e.g. WiFi <-> 5G
    /// handover or WAN redial) and resets the QUIC UDP circuit breaker so subsequent dials
    /// reconnect cleanly on the new network without waiting for idle/keepalive timeouts.
    pub async fn on_network_change(&self) {
        self.inner.release_epoch.fetch_add(1, Ordering::AcqRel);
        self.inner.network_epoch.fetch_add(1, Ordering::AcqRel);
        for slot in &self.inner.slots {
            if let Some(c) = slot.active.write().unwrap().take() {
                c.mark_closed_with_code(crate::conn::RST_CODE_LOCAL_EVICT);
            }
        }
        let ov: Vec<_> = self.inner.overflow.write().unwrap().drain(..).collect();
        for (c, _) in ov {
            c.mark_closed_with_code(crate::conn::RST_CODE_LOCAL_EVICT);
        }
        self.inner.quic_udp.reset_on_network_change().await;
    }

    /// Non-blocking hint to replenish any cold floor lane slots (`0..warm_target`) in the background.
    pub fn hint_replenish(&self) {
        let target = self.inner.warm_target();
        let missing = self
            .inner
            .slots
            .iter()
            .take(target)
            .any(|slot| slot.current_healthy().is_none());
        if missing && let Ok(handle) = tokio::runtime::Handle::try_current() {
            let pool = self.clone();
            handle.spawn(async move {
                let _ = pool.warm_all(Duration::from_secs(8)).await;
            });
        }
    }

    /// Dials a one-off ephemeral carrier connection without inserting it into the warm pool.
    /// Used for cold backup-node health checks so inactive backup servers do not hold idle sockets.
    pub async fn dial_ephemeral_tcp(
        &self,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<(LaneStream, Arc<LaneConnection>)> {
        let roll_policy = RollPolicy {
            max_bytes: u64::MAX,
            max_age: Duration::from_secs(60),
            on_threshold: None,
            on_dirty_retire: None,
        };
        let conn = LaneConnection::connect(&self.inner.cfg, 0, 0, roll_policy, timeout).await?;
        let target = TargetAddr::from_addr_and_domain(target_addr, target_domain);
        match conn.open_tcp_stream(target).await {
            Ok(stream) => Ok((stream, conn)),
            Err(err) => {
                conn.mark_closed();
                Err(err).context("open ephemeral flit-lane TCP stream")
            }
        }
    }

    /// Evicts closed slots, retires idle burst slots (`warm_target..slots.len()`), and reaps
    /// idle elastic overflow lanes using jittered TTLs.
    pub fn reap_closed(&self) {
        let warm_target = self.inner.warm_target();
        let fallback_ttl = self.inner.opts.burst_lane_idle_ttl;
        for (idx, slot) in self.inner.slots.iter().enumerate() {
            let burst_ttl = slot.effective_idle_ttl(fallback_ttl);
            let should_evict = slot
                .active
                .read()
                .unwrap()
                .as_ref()
                .is_some_and(|c| {
                    c.is_closed()
                        || (idx >= warm_target
                            && c.active_streams() == 0
                            && c.idle_duration().is_some_and(|d| d >= burst_ttl))
                });
            if should_evict {
                let old = {
                    let mut w = slot.active.write().unwrap();
                    if w.as_ref().is_some_and(|c| {
                        c.is_closed()
                            || (idx >= warm_target
                                && c.active_streams() == 0
                                && c.idle_duration().is_some_and(|d| d >= burst_ttl))
                    }) {
                        w.take()
                    } else {
                        None
                    }
                };
                if let Some(c) = old {
                    c.mark_closed();
                }
            }
        }
        Self::prune_overflow(&self.inner);
    }

    fn prune_overflow(inner: &PoolInner) {
        let needs_prune = {
            let r = inner.overflow.read().unwrap();
            r.iter().any(|(c, ttl)| {
                !c.is_healthy() || c.idle_duration().is_some_and(|d| d >= *ttl)
            })
        };
        if needs_prune {
            let mut expired = Vec::new();
            {
                let mut w = inner.overflow.write().unwrap();
                w.retain(|(c, ttl)| {
                    let keep = c.is_healthy() && !c.idle_duration().is_some_and(|d| d >= *ttl);
                    if !keep {
                        expired.push(Arc::clone(c));
                    }
                    keep
                });
            }
            for c in expired {
                if c.active_streams() == 0 {
                    c.mark_closed_with_code(crate::conn::RST_CODE_MBB_DRAIN_TIMEOUT);
                } else {
                    Self::spawn_drain_cleanup(
                        c,
                        inner.opts.drain_idle_timeout,
                        inner.opts.drain_max_lifetime,
                        Arc::clone(&inner.network_epoch),
                    );
                }
            }
        }
    }

    async fn dial_overflow_lane(
        inner: &Arc<PoolInner>,
        timeout: Duration,
    ) -> Result<Arc<LaneConnection>> {
        let lane_id = inner.next_overflow_id.fetch_add(1, Ordering::Relaxed);
        let generation = inner.next_gen.fetch_add(1, Ordering::Relaxed);
        let (max_bytes, max_age) = inner.opts.jittered_limits();
        let idle_ttl = inner.opts.jittered_idle_ttl();
        let epoch = inner.release_epoch.load(Ordering::Acquire);
        let weak_ov = Arc::downgrade(inner);
        let on_dirty_ov: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(strong) = weak_ov.upgrade() {
                Self::prune_overflow(&strong);
            }
        });
        let conn = LaneConnection::connect(
            &inner.cfg,
            lane_id,
            generation,
            RollPolicy {
                max_bytes,
                max_age,
                on_threshold: None,
                on_dirty_retire: Some(on_dirty_ov),
            },
            timeout,
        )
        .await?;
        let mut w = inner.overflow.write().unwrap();
        if inner.release_epoch.load(Ordering::Acquire) != epoch || w.len() >= MAX_OVERFLOW_LANES {
            drop(w);
            conn.mark_closed();
            bail!("overflow lane superseded during connect");
        }
        w.push((Arc::clone(&conn), idle_ttl));
        drop(w);

        // Background self-reap when this overflow lane returns to idle for its jittered idle_ttl
        let weak_inner = Arc::downgrade(inner);
        let weak_conn = Arc::downgrade(&conn);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let (Some(strong_inner), Some(strong_conn)) =
                        (weak_inner.upgrade(), weak_conn.upgrade())
                    else {
                        break;
                    };
                    if strong_conn.is_closed() {
                        Self::prune_overflow(&strong_inner);
                        break;
                    }
                    if strong_conn.total_bytes_exceeded_or_draining() {
                        strong_conn.set_draining(true);
                        Self::prune_overflow(&strong_inner);
                        Self::spawn_drain_cleanup(
                            strong_conn,
                            strong_inner.opts.drain_idle_timeout,
                            strong_inner.opts.drain_max_lifetime,
                            Arc::clone(&strong_inner.network_epoch),
                        );
                        break;
                    }
                    if strong_conn
                        .idle_duration()
                        .is_some_and(|d| d >= idle_ttl)
                    {
                        Self::prune_overflow(&strong_inner);
                        break;
                    }
                }
            });
        }
        Ok(conn)
    }

    pub fn stats(&self) -> LanePoolStats {
        Self::prune_overflow(&self.inner);
        let floor = self.inner.slots.len();
        let mut live = 0usize;
        let mut idle = 0usize;
        let mut busy = 0usize;
        let mut rtt_sum = 0.0f64;
        let mut rtt_cnt = 0usize;

        let mut observe = |conn: &Arc<LaneConnection>| {
            live += 1;
            if conn.active_streams() == 0 {
                idle += 1;
            } else {
                busy += 1;
            }
            let ms = conn.ewma_rtt_ms();
            if ms > 0.0 {
                rtt_sum += ms;
                rtt_cnt += 1;
            }
        };

        for slot in &self.inner.slots {
            if let Some(conn) = slot.current_healthy() {
                observe(&conn);
            }
        }
        for (conn, _) in self.inner.overflow.read().unwrap().iter() {
            if conn.is_healthy() {
                observe(conn);
            }
        }
        let ewma_rtt_ms = (rtt_cnt > 0).then(|| (rtt_sum / (rtt_cnt as f64)).round().max(1.0) as u32);
        let qstats = self.inner.quic_udp.stats();
        LanePoolStats {
            floor,
            live,
            idle,
            busy,
            rotations: self.inner.rotations.load(Ordering::Acquire),
            ewma_rtt_ms,
            quic_udp_alive: qstats.alive,
            quic_udp_rtt_ms: qstats.rtt_ms,
            quic_udp_hop_port: qstats.hop_port,
            quic_udp_sessions: qstats.sessions,
            quic_udp_fallbacks: qstats.fallbacks,
            quic_tcp_streams: qstats.tcp_streams,
            quic_tcp_fallbacks: qstats.tcp_fallbacks,
        }
    }

    pub async fn probe_ping(&self, timeout: Duration) -> Result<Duration> {
        let conn = Self::ensure_slot_connected(&self.inner, 0, timeout).await?;
        conn.ping(timeout).await
    }

    fn spawn_replenish_slot(inner: &Arc<PoolInner>, slot_id: usize) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let inner_bg = Arc::clone(inner);
            handle.spawn(async move {
                let _ = Self::ensure_slot_connected(&inner_bg, slot_id, Duration::from_secs(10)).await;
            });
        }
    }

    fn burst_dial_wait_cap(sample_rtt_ms: f64, timeout: Duration) -> Duration {
        // Full TCP + TLS 1.3 + flit-lane Auth takes 3 RTTs.
        // Budget 6.0 * RTT + 120ms (clamped to 120..4000ms):
        // - Localhost (~1ms RTT): ~126ms (satisfies <250ms blackhole 0-RTT fallback test)
        // - Trans-Pacific (~188ms RTT): ~1248ms (>2x 3-RTT handshake, zero premature TLS aborts)
        let ms = ((sample_rtt_ms * 6.0) + 120.0).clamp(120.0, 4000.0) as u64;
        timeout.min(Duration::from_millis(ms))
    }

    async fn pick_tcp_connection(&self, timeout: Duration) -> Result<(Arc<LaneConnection>, bool)> {
        let total = self.inner.slots.len();
        if total <= 1 {
            let conn = Self::ensure_slot_connected(&self.inner, 0, timeout).await?;
            return Ok((conn, true));
        }

        Self::prune_overflow(&self.inner);
        let data_range = 1..total;
        let rr = self.inner.rr_cursor.fetch_add(1, Ordering::Relaxed);
        let data_len = data_range.len();

        let mut idle_bbr_primed: Option<Arc<LaneConnection>> = None;
        let mut idle_warm: Option<Arc<LaneConnection>> = None;
        let mut best_non_bulk: Option<(f64, Arc<LaneConnection>)> = None;
        let mut best: Option<(f64, Arc<LaneConnection>)> = None;
        let mut cold_floor_slots: Vec<usize> = Vec::new();
        let mut cold_burst_slots: Vec<usize> = Vec::new();
        let warm_target = self.inner.warm_target();

        const CLEAN_IDLE_OUTQ_CAP: usize = 16 * 1024;
        const BBR_PRIMED_MIN_BYTES: u64 = 64 * 1024;
        let score_of = |conn: &LaneConnection, tie: usize| -> f64 {
            let tcp_active = conn.active_tcp_streams();
            let udp_extra = conn.active_streams().saturating_sub(tcp_active);
            let pending_out = conn.pending_outbound_bytes();
            conn.ewma_rtt_ms()
                + (conn.bulk_streams() as f64) * 250.0
                + (tcp_active as f64) * 12.0
                + (udp_extra as f64) * 0.5
                + (pending_out as f64) / 2048.0
                + (tie as f64) * 0.01
        };

        for offset in 0..data_len {
            let idx = data_range.start + ((rr + offset) % data_len);
            match self.inner.slots[idx].current_healthy() {
                Some(conn) => {
                    let pending_out = conn.pending_outbound_bytes();
                    if conn.active_tcp_streams() == 0 && pending_out <= CLEAN_IDLE_OUTQ_CAP {
                        if idle_bbr_primed.is_none() && conn.total_bytes() >= BBR_PRIMED_MIN_BYTES {
                            idle_bbr_primed = Some(Arc::clone(&conn));
                        }
                        if idle_warm.is_none() {
                            idle_warm = Some(Arc::clone(&conn));
                        }
                    }
                    let score = score_of(&conn, offset);
                    if conn.bulk_streams() == 0
                        && pending_out <= CLEAN_IDLE_OUTQ_CAP * 4
                        && best_non_bulk.as_ref().is_none_or(|(b_sc, _)| score < *b_sc)
                    {
                        best_non_bulk = Some((score, Arc::clone(&conn)));
                    }
                    if best.as_ref().is_none_or(|(b_sc, _)| score < *b_sc) {
                        best = Some((score, conn));
                    }
                }
                None => {
                    if idx < warm_target {
                        cold_floor_slots.push(idx);
                    } else {
                        cold_burst_slots.push(idx);
                    }
                }
            }
        }

        // Only auto-heal cold standing FLOOR slots (`0..warm_target`), never burst slots on idle traffic.
        for &cold_idx in &cold_floor_slots {
            Self::spawn_replenish_slot(&self.inner, cold_idx);
        }

        // Tier 1a-Hot: Clean idle standing lane whose BBR window is ALREADY primed (`cwnd >> 10`) -> instant high-BDP start!
        if let Some(conn) = idle_bbr_primed {
            return Ok((conn, true));
        }

        // Tier 1a-Cold: Clean idle standing warm data lane -> 0-RTT!
        if let Some(conn) = idle_warm {
            return Ok((conn, true));
        }

        // Tier 1b: Already-open elastic overflow lane with zero active TCP streams and clean send queue -> 0-RTT!
        {
            let ov = self.inner.overflow.read().unwrap();
            for (i, (conn, _)) in ov.iter().enumerate() {
                if !conn.is_healthy() {
                    continue;
                }
                let pending_out = conn.pending_outbound_bytes();
                if conn.active_tcp_streams() == 0 && pending_out <= CLEAN_IDLE_OUTQ_CAP {
                    return Ok((Arc::clone(conn), true));
                }
                let score = score_of(conn, data_len + i);
                if conn.bulk_streams() == 0
                    && pending_out <= CLEAN_IDLE_OUTQ_CAP * 4
                    && best_non_bulk.as_ref().is_none_or(|(b_sc, _)| score < *b_sc)
                {
                    best_non_bulk = Some((score, Arc::clone(conn)));
                }
                if best.as_ref().is_none_or(|(b_sc, _)| score < *b_sc) {
                    best = Some((score, Arc::clone(conn)));
                }
            }
        }

        // Tier 2a-Expand: Every live data lane is busy. Expand cold standing burst slots
        // (`warm_target..total`) strictly on demand, spreading concurrent dials across distinct
        // cold slots via `burst_cursor` (avoiding collision when `rr` lands on a busy floor slot)
        // and aborting on `wait_cap` expiry so zero orphaned 0B sockets are left behind!
        if !cold_burst_slots.is_empty()
            && best.is_some()
            && let Ok(permit) = Arc::clone(&self.inner.expand_sem).try_acquire_owned()
        {
            cold_burst_slots.sort_unstable();
            let pick = self.inner.burst_cursor.fetch_add(1, Ordering::Relaxed) % cold_burst_slots.len();
            let burst_idx = cold_burst_slots[pick];
            let sample_rtt_ms = best.as_ref().map(|(_, c)| c.ewma_rtt_ms()).unwrap_or(80.0);
            let wait_cap = Self::burst_dial_wait_cap(sample_rtt_ms, timeout);
            let inner_bg = Arc::clone(&self.inner);
            let dial_handle = tokio::spawn(async move {
                let _permit = permit;
                Self::ensure_slot_connected(&inner_bg, burst_idx, wait_cap).await
            });
            let abort_handle = dial_handle.abort_handle();
            match tokio::time::timeout(wait_cap, dial_handle).await {
                Ok(Ok(Ok(fresh))) => return Ok((fresh, false)),
                _ => {
                    abort_handle.abort();
                }
            }
        }

        // Tier 2a-Overflow: ALL standing data slots (`1..total`) are live and busy.
        // Serialize overflow expansion (1 permit) and abort immediately on wait_cap timeout
        // so timed-out dials never finish in the background to idle with 0B payload!
        let can_overflow = self.inner.overflow.read().unwrap().len() < MAX_OVERFLOW_LANES;
        if best.is_some()
            && cold_burst_slots.is_empty()
            && can_overflow
            && let Ok(permit) = Arc::clone(&self.inner.overflow_dial_sem).try_acquire_owned()
        {
            let sample_rtt_ms = best.as_ref().map(|(_, c)| c.ewma_rtt_ms()).unwrap_or(80.0);
            let wait_cap = Self::burst_dial_wait_cap(sample_rtt_ms, timeout);
            let inner_bg = Arc::clone(&self.inner);
            let dial_handle = tokio::spawn(async move {
                let _permit = permit;
                Self::dial_overflow_lane(&inner_bg, wait_cap).await
            });
            let abort_handle = dial_handle.abort_handle();
            match tokio::time::timeout(wait_cap, dial_handle).await {
                Ok(Ok(Ok(fresh))) => return Ok((fresh, false)),
                _ => {
                    abort_handle.abort();
                }
            }
        }

        // Tier 2b: Reuse lowest-score warm lane that carries zero bulk streams (0-RTT, no bulk HoL contention!)
        if let Some((_, conn)) = best_non_bulk {
            return Ok((conn, true));
        }

        // Tier 3: All warm lanes carry bulk traffic -> multiplex onto lowest-score warm BBR carrier
        if let Some((_, conn)) = best {
            return Ok((conn, true));
        }

        // Tier 4: Cold-start fallback ONLY when zero healthy warm data/overflow lanes exist
        for idx in data_range.chain(0..1) {
            if let Ok(conn) = Self::ensure_slot_connected(&self.inner, idx, timeout).await {
                return Ok((conn, false));
            }
        }
        bail!("all flit-lane carriers unreachable for node '{}'", self.inner.cfg.name)
    }

    async fn pick_udp_connection(&self, timeout: Duration) -> Result<Arc<LaneConnection>> {
        let total = self.inner.slots.len();
        // Fast path: single / interactive UDP session takes Express Lane 0 whenever Lane 0 is idle
        if let Some(conn0) = self.inner.slots[0].current_healthy() {
            if conn0.active_streams() == 0 {
                return Ok(conn0);
            }
        } else if let Ok(conn0) = Self::ensure_slot_connected(&self.inner, 0, timeout).await
            && conn0.active_streams() == 0
        {
            return Ok(conn0);
        }

        // Multi-session UDP burst (e.g. QUIC/UDP 600M): shard across all warm lanes choosing idle/least-loaded!
        let rr = self.inner.udp_rr_cursor.fetch_add(1, Ordering::Relaxed);
        let mut best: Option<(f64, Arc<LaneConnection>)> = None;
        let mut first_cold: Option<usize> = None;
        for offset in 0..total {
            let idx = (rr + offset) % total;
            match self.inner.slots[idx].current_healthy() {
                Some(conn) => {
                    let pending_out = conn.pending_outbound_bytes();
                    if conn.active_streams() == 0
                        && conn.bulk_streams() == 0
                        && pending_out <= 16 * 1024
                    {
                        return Ok(conn);
                    }
                    let score = conn.ewma_rtt_ms()
                        + (conn.bulk_streams() as f64) * 250.0
                        + (conn.active_streams() as f64) * 16.0
                        + (pending_out as f64) / 2048.0
                        + (offset as f64) * 0.01;
                    if best.as_ref().is_none_or(|(b_sc, _)| score < *b_sc) {
                        best = Some((score, conn));
                    }
                }
                None => {
                    if first_cold.is_none() {
                        first_cold = Some(idx);
                    }
                }
            }
        }
        if let Some(cold_idx) = first_cold
            && let Ok(fresh) = Self::ensure_slot_connected(&self.inner, cold_idx, timeout).await
        {
            return Ok(fresh);
        }
        if let Some((_, conn)) = best {
            return Ok(conn);
        }
        for idx in 0..total {
            if let Ok(conn) = Self::ensure_slot_connected(&self.inner, idx, timeout).await {
                return Ok(conn);
            }
        }
        bail!("no healthy flit-lane carrier for UDP on node '{}'", self.inner.cfg.name)
    }

    pub async fn dial_tcp(
        &self,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<LaneStream> {
        self.dial_tcp_with_source(target_addr, target_domain, timeout)
            .await
            .map(|(s, _)| s)
    }

    /// Returns `(LaneStream, from_warm_pool)`.
    pub async fn dial_tcp_with_source(
        &self,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<(LaneStream, bool)> {
        let target = TargetAddr::from_addr_and_domain(target_addr, target_domain);
        if self.inner.cfg.tcp_quic_enabled {
            match self
                .inner
                .quic_udp
                .open_tcp_stream(target.clone(), timeout)
                .await
            {
                Ok((qs, reused)) => return Ok((LaneStream::Quic(qs), reused)),
                Err(_) => {
                    self.inner.quic_udp.record_tcp_fallback();
                }
            }
        }
        let (conn, from_pool) = self.pick_tcp_connection(timeout).await?;
        match conn.open_tcp_stream(target.clone()).await {
            Ok(s) => Ok((s, from_pool)),
            Err(_) => {
                // Single transparent retry on a freshly dialed lane if the cached socket raced with EOF
                let (conn2, from_pool2) = self.pick_tcp_connection(timeout).await?;
                let s = conn2
                    .open_tcp_stream(target)
                    .await
                    .context("open flit-lane TCP stream")?;
                Ok((s, from_pool2))
            }
        }
    }

    pub async fn dial_udp(
        &self,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<LaneUdpSession> {
        let target = TargetAddr::from_addr_and_domain(target_addr, target_domain);
        if self.inner.cfg.udp_quic_enabled {
            match self.inner.quic_udp.open_session(target.clone(), timeout).await {
                Ok(q) => return Ok(LaneUdpSession::Quic(q)),
                Err(_) => {
                    self.inner.quic_udp.record_fallback();
                }
            }
        }
        let conn = self.pick_udp_connection(timeout).await?;
        match conn.open_udp_session(target.clone()).await {
            Ok(s) => Ok(s),
            Err(_) => {
                let conn2 = self.pick_udp_connection(timeout).await?;
                conn2
                    .open_udp_session(target)
                    .await
                    .context("open flit-lane UDP session")
            }
        }
    }
}

#[derive(Default, Clone)]
pub struct LanePoolRegistry {
    pools: Arc<HashMap<Uuid, NodeLanePool>>,
    legacy: Arc<HashMap<Uuid, Arc<crate::legacy::LegacyNodeDialer>>>,
}

impl LanePoolRegistry {
    pub fn from_honk_nodes(
        nodes: &[honk_config::node::Node],
        opts: LanePoolOptions,
    ) -> (Self, Vec<String>) {
        let mut map = HashMap::new();
        let mut legacy_map = HashMap::new();
        let mut skipped_warnings = Vec::new();
        for node in nodes {
            match node.protocol() {
                honk_config::types::NodeProtocol::Direct
                | honk_config::types::NodeProtocol::Block => continue,
                honk_config::types::NodeProtocol::Flit => match FlitLaneNodeConfig::from_honk_node(node) {
                    Ok(cfg) => {
                        map.insert(node.id, NodeLanePool::new(cfg, opts.clone()));
                    }
                    Err(err) => {
                        skipped_warnings.push(format!(
                            "skipping invalid flit:// node '{}': {err}",
                            node.name
                        ));
                    }
                },
                _ => match crate::legacy::LegacyNodeDialer::from_honk_node(node) {
                    Ok(dialer) => {
                        legacy_map.insert(node.id, Arc::new(dialer));
                    }
                    Err(err) => {
                        skipped_warnings.push(format!(
                            "skipping unsupported node '{}' ({:?}): {err}",
                            node.name,
                            node.protocol()
                        ));
                    }
                },
            }
        }
        (
            Self {
                pools: Arc::new(map),
                legacy: Arc::new(legacy_map),
            },
            skipped_warnings,
        )
    }

    pub fn get(&self, id: &Uuid) -> Option<&NodeLanePool> {
        self.pools.get(id)
    }

    pub fn get_legacy(&self, id: &Uuid) -> Option<&Arc<crate::legacy::LegacyNodeDialer>> {
        self.legacy.get(id)
    }

    pub fn contains(&self, id: &Uuid) -> bool {
        self.pools.contains_key(id) || self.legacy.contains_key(id)
    }

    pub fn node_stats(&self, id: &Uuid) -> Option<LanePoolStats> {
        if let Some(p) = self.pools.get(id) {
            Some(p.stats())
        } else {
            self.legacy.get(id).map(|l| l.stats())
        }
    }

    pub async fn dial_tcp(
        &self,
        id: Uuid,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<LaneStream> {
        if let Some(pool) = self.pools.get(&id) {
            return pool.dial_tcp(target_addr, target_domain, timeout).await;
        }
        if let Some(leg) = self.legacy.get(&id) {
            let s = leg.dial_tcp(target_addr, target_domain, timeout).await?;
            return Ok(LaneStream::from_legacy(s));
        }
        bail!("outbound node {id} not found in registry")
    }

    pub async fn dial_tcp_with_source(
        &self,
        id: Uuid,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<(LaneStream, bool)> {
        if let Some(pool) = self.pools.get(&id) {
            return pool
                .dial_tcp_with_source(target_addr, target_domain, timeout)
                .await;
        }
        if let Some(leg) = self.legacy.get(&id) {
            let s = leg.dial_tcp(target_addr, target_domain, timeout).await?;
            return Ok((LaneStream::from_legacy(s), false));
        }
        bail!("outbound node {id} not found in registry")
    }

    pub async fn dial_ephemeral_tcp(
        &self,
        id: Uuid,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<(LaneStream, Option<Arc<LaneConnection>>)> {
        if let Some(pool) = self.pools.get(&id) {
            let (s, conn) = pool
                .dial_ephemeral_tcp(target_addr, target_domain, timeout)
                .await?;
            return Ok((s, Some(conn)));
        }
        if let Some(leg) = self.legacy.get(&id) {
            let s = leg.dial_tcp(target_addr, target_domain, timeout).await?;
            return Ok((LaneStream::from_legacy(s), None));
        }
        bail!("outbound node {id} not found in registry")
    }

    pub async fn dial_udp(
        &self,
        id: Uuid,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<LaneUdpSession> {
        if let Some(pool) = self.pools.get(&id) {
            return pool.dial_udp(target_addr, target_domain, timeout).await;
        }
        if let Some(leg) = self.legacy.get(&id) {
            let u = leg.dial_udp(target_addr, target_domain, timeout).await?;
            return Ok(LaneUdpSession::from_legacy(u));
        }
        bail!("outbound node {id} not found in registry")
    }

    pub async fn warm_node(&self, id: Uuid, timeout: Duration) -> Result<usize> {
        if let Some(pool) = self.pools.get(&id) {
            return pool.warm_all(timeout).await;
        }
        if self.legacy.contains_key(&id) {
            return Ok(1);
        }
        bail!("outbound node {id} not found in registry")
    }

    pub async fn probe_ping(&self, id: Uuid, timeout: Duration) -> Result<Duration> {
        if let Some(pool) = self.pools.get(&id) {
            return pool.probe_ping(timeout).await;
        }
        if let Some(leg) = self.legacy.get(&id) {
            return leg.probe_ping(timeout).await;
        }
        bail!("outbound node {id} not found in registry")
    }

    pub async fn retire_all(&self) {
        for pool in self.pools.values() {
            pool.release_warm().await;
        }
    }

    pub async fn on_network_change(&self) {
        for pool in self.pools.values() {
            pool.on_network_change().await;
        }
    }

    pub fn reap_idle_resources(&self) {
        for pool in self.pools.values() {
            pool.reap_closed();
        }
    }
}
