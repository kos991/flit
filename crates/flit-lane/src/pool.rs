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
}

impl Default for LanePoolOptions {
    fn default() -> Self {
        Self {
            roll_bytes_min: 200 * 1024 * 1024,
            roll_bytes_max: 320 * 1024 * 1024,
            roll_age_min: Duration::from_secs(600),
            roll_age_max: Duration::from_secs(900),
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
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LanePoolStats {
    pub floor: usize,
    pub live: usize,
    pub idle: usize,
    pub busy: usize,
    pub rotations: u64,
    pub ewma_rtt_ms: Option<u32>,
}

struct LaneSlot {
    active: RwLock<Option<Arc<LaneConnection>>>,
    dial_mu: tokio::sync::Mutex<()>,
}

impl LaneSlot {
    fn new(_id: usize) -> Self {
        Self {
            active: RwLock::new(None),
            dial_mu: tokio::sync::Mutex::new(()),
        }
    }

    fn current_healthy(&self) -> Option<Arc<LaneConnection>> {
        let guard = self.active.read().unwrap();
        guard.as_ref().filter(|c| c.is_healthy()).cloned()
    }
}

struct PoolInner {
    cfg: FlitLaneNodeConfig,
    opts: LanePoolOptions,
    slots: Vec<LaneSlot>,
    next_gen: AtomicU64,
    release_epoch: AtomicU64,
    rotations: AtomicU64,
    rr_cursor: AtomicUsize,
}

#[derive(Clone)]
pub struct NodeLanePool {
    inner: Arc<PoolInner>,
}

impl NodeLanePool {
    pub fn new(cfg: FlitLaneNodeConfig, opts: LanePoolOptions) -> Self {
        let lane_count = cfg.lanes.clamp(1, 8);
        let slots = (0..lane_count).map(LaneSlot::new).collect();
        Self {
            inner: Arc::new(PoolInner {
                cfg,
                opts,
                slots,
                next_gen: AtomicU64::new(1),
                release_epoch: AtomicU64::new(1),
                rotations: AtomicU64::new(0),
                rr_cursor: AtomicUsize::new(0),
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
        if let Some(old) = prev {
            Self::spawn_drain_cleanup(old);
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
            let policy = RollPolicy {
                max_bytes,
                max_age,
                on_threshold: Some(on_threshold),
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
            Self::spawn_drain_cleanup(old);
        }
        Ok(())
    }

    fn spawn_drain_cleanup(old: Arc<LaneConnection>) {
        old.set_draining(true);
        if old.active_streams() == 0 {
            old.mark_closed();
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
                while tokio::time::Instant::now() < deadline {
                    if old.is_closed() || old.active_streams() == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                old.mark_closed();
            });
        }
    }

    /// Warms all configured lanes with bounded concurrency (max 3 simultaneous handshakes)
    /// so switching nodes never triggers a 12-connection burst storm.
    pub async fn warm_all(&self, timeout: Duration) -> Result<usize> {
        let sem = Arc::new(tokio::sync::Semaphore::new(3));
        let mut set = tokio::task::JoinSet::new();
        for idx in 0..self.inner.slots.len() {
            let inner = Arc::clone(&self.inner);
            let sem_c = Arc::clone(&sem);
            set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.ok()?;
                let conn = Self::ensure_slot_connected(&inner, idx, timeout).await.ok()?;
                let _ = conn.ping(Duration::from_secs(2)).await;
                Some(conn)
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
        for slot in &self.inner.slots {
            let old = slot.active.write().unwrap().take();
            if let Some(c) = old {
                Self::spawn_drain_cleanup(c);
            }
        }
    }

    /// Non-blocking hint to replenish any cold lane slots in the background.
    pub fn hint_replenish(&self) {
        let missing = self
            .inner
            .slots
            .iter()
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

    /// Evicts any already-closed lane slots so periodic maintenance keeps slot pointers clean.
    pub fn reap_closed(&self) {
        for slot in &self.inner.slots {
            let is_dead = slot
                .active
                .read()
                .unwrap()
                .as_ref()
                .is_some_and(|c| c.is_closed());
            if is_dead {
                let mut w = slot.active.write().unwrap();
                if w.as_ref().is_some_and(|c| c.is_closed()) {
                    w.take();
                }
            }
        }
    }

    pub fn stats(&self) -> LanePoolStats {
        let floor = self.inner.slots.len();
        let mut live = 0usize;
        let mut idle = 0usize;
        let mut busy = 0usize;
        let mut rtt_sum = 0.0f64;
        let mut rtt_cnt = 0usize;

        for slot in &self.inner.slots {
            if let Some(conn) = slot.current_healthy() {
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
            }
        }
        let ewma_rtt_ms = (rtt_cnt > 0).then(|| (rtt_sum / (rtt_cnt as f64)).round().max(1.0) as u32);
        LanePoolStats {
            floor,
            live,
            idle,
            busy,
            rotations: self.inner.rotations.load(Ordering::Acquire),
            ewma_rtt_ms,
        }
    }

    pub async fn probe_ping(&self, timeout: Duration) -> Result<Duration> {
        let conn = Self::ensure_slot_connected(&self.inner, 0, timeout).await?;
        conn.ping(timeout).await
    }

    async fn pick_tcp_connection(&self, timeout: Duration) -> Result<(Arc<LaneConnection>, bool)> {
        let total = self.inner.slots.len();
        let data_range = if total > 1 { 1..total } else { 0..1 };
        let rr = self.inner.rr_cursor.fetch_add(1, Ordering::Relaxed);
        let data_len = data_range.len();

        let mut best: Option<(f64, Arc<LaneConnection>)> = None;
        let mut first_cold: Option<usize> = None;

        for offset in 0..data_len {
            let idx = data_range.start + ((rr + offset) % data_len);
            match self.inner.slots[idx].current_healthy() {
                Some(conn) => {
                    let score = conn.ewma_rtt_ms()
                        + (conn.bulk_streams() as f64) * 250.0
                        + (conn.active_streams() as f64) * 4.0
                        + (conn.queued_bytes() as f64) / 4096.0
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

        // Background replenish if any data slot is cold while we already have a healthy non-bulk lane
        if let Some(cold_idx) = first_cold {
            let need_sync_dial = best
                .as_ref()
                .is_none_or(|(_, c)| c.bulk_streams() > 0);
            if need_sync_dial {
                if let Ok(fresh) = Self::ensure_slot_connected(&self.inner, cold_idx, timeout).await
                {
                    return Ok((fresh, false));
                }
            } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let inner = Arc::clone(&self.inner);
                handle.spawn(async move {
                    let _ = Self::ensure_slot_connected(&inner, cold_idx, Duration::from_secs(8)).await;
                });
            }
        }

        if let Some((_, conn)) = best {
            return Ok((conn, true));
        }

        // All data lanes cold/failed: try dialing each data lane, then Lane 0 as last resort
        for idx in data_range.chain(0..1) {
            if let Ok(conn) = Self::ensure_slot_connected(&self.inner, idx, timeout).await {
                return Ok((conn, false));
            }
        }
        bail!("all flit-lane carriers unreachable for node '{}'", self.inner.cfg.name)
    }

    async fn pick_udp_connection(&self, timeout: Duration) -> Result<Arc<LaneConnection>> {
        if let Ok(conn) = Self::ensure_slot_connected(&self.inner, 0, timeout).await {
            return Ok(conn);
        }
        for idx in 1..self.inner.slots.len() {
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
}

impl LanePoolRegistry {
    pub fn from_honk_nodes(
        nodes: &[honk_config::node::Node],
        opts: LanePoolOptions,
    ) -> (Self, Vec<String>) {
        let mut map = HashMap::new();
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
                legacy => {
                    skipped_warnings.push(format!(
                        "skipping legacy {:?} node '{}' (honk-outbound removed; replace with flit://)",
                        legacy, node.name
                    ));
                }
            }
        }
        (
            Self {
                pools: Arc::new(map),
            },
            skipped_warnings,
        )
    }

    pub fn get(&self, id: &Uuid) -> Option<&NodeLanePool> {
        self.pools.get(id)
    }

    pub fn contains(&self, id: &Uuid) -> bool {
        self.pools.contains_key(id)
    }

    pub async fn dial_tcp(
        &self,
        id: Uuid,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<LaneStream> {
        let pool = self
            .pools
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("flit-lane node {id} not found in registry"))?;
        pool.dial_tcp(target_addr, target_domain, timeout).await
    }

    pub async fn dial_tcp_with_source(
        &self,
        id: Uuid,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<(LaneStream, bool)> {
        let pool = self
            .pools
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("flit-lane node {id} not found in registry"))?;
        pool.dial_tcp_with_source(target_addr, target_domain, timeout)
            .await
    }

    pub async fn dial_ephemeral_tcp(
        &self,
        id: Uuid,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<(LaneStream, Arc<LaneConnection>)> {
        let pool = self
            .pools
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("flit-lane node {id} not found in registry"))?;
        pool.dial_ephemeral_tcp(target_addr, target_domain, timeout)
            .await
    }

    pub async fn dial_udp(
        &self,
        id: Uuid,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<LaneUdpSession> {
        let pool = self
            .pools
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("flit-lane node {id} not found in registry"))?;
        pool.dial_udp(target_addr, target_domain, timeout).await
    }

    pub async fn warm_node(&self, id: Uuid, timeout: Duration) -> Result<usize> {
        let pool = self
            .pools
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("flit-lane node {id} not found in registry"))?;
        pool.warm_all(timeout).await
    }

    pub async fn probe_ping(&self, id: Uuid, timeout: Duration) -> Result<Duration> {
        let pool = self
            .pools
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("flit-lane node {id} not found in registry"))?;
        pool.probe_ping(timeout).await
    }

    pub async fn retire_all(&self) {
        for pool in self.pools.values() {
            pool.release_warm().await;
        }
    }

    pub fn reap_idle_resources(&self) {
        for pool in self.pools.values() {
            pool.reap_closed();
        }
    }
}
