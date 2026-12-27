//! Pre-handshaken TLS warm pool for direct TCP proxy protocols (VLESS direct/Vision,
//! Trojan, and non-mux VMess).
//!
//! Keeps a bounded LIFO deque of idle [`crate::tls::TlsStream<ObservedTcp>`] sockets
//! already past TCP connect + TLS/REALITY handshake. Hot dials pop the freshest entry
//! after a zero-blocking `poll_read` liveness probe and asynchronously replenish back
//! up to `floor` while the node is selector-retained.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_util::future::BoxFuture;
use honk_config::node::{Node, VlessTcpPath};
use honk_config::types::NodeProtocol;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::Instant;

use super::{CapturedDialAdmission, NodeRuntime};
use crate::transport_quality::tcp::ObservedTcp;

/// Default idle TLS warm-pool floor (created once on warm/switch, never re-dialed while idle).
pub const DEFAULT_TLS_WARM_IDLE_FLOOR: usize = 2;
/// Default active TLS warm-pool target during overseas activity windows.
pub const DEFAULT_TLS_WARM_ACTIVE_FLOOR: usize = 12;
/// Backward-compatible alias for the active target floor.
pub const DEFAULT_TLS_WARM_FLOOR: usize = DEFAULT_TLS_WARM_ACTIVE_FLOOR;
/// Maximum idle age before an unused pre-handshaken TLS socket is evicted.
pub const DEFAULT_TLS_WARM_TTL: Duration = Duration::from_secs(40);
/// Active burst window kept open after each `pop_fresh()` or `hint_replenish()`.
pub const DEFAULT_TLS_WARM_ACTIVE_WINDOW: Duration = Duration::from_secs(60);
/// Maximum background dials launched per single replenish trigger.
const MAX_REFILL_BURST: usize = 4;
/// Maximum concurrent in-flight background replenish dials.
const MAX_INFLIGHT: usize = 8;
/// Minimum idle capacity even when `active_floor` is small.
const MIN_MAX_IDLE: usize = 16;
/// Backoff applied to background replenishment after a dial failure.
const REPLENISH_ERROR_BACKOFF: Duration = Duration::from_secs(2);

tokio::task_local! {
    /// When `true`, synthetic dials (e.g. health probes) bypass `TlsWarmPool`
    /// without popping warm sockets, updating `last_activity`, or spawning refills.
    static BYPASS_TLS_WARM: bool;
}

/// Run `future` with `TlsWarmPool` bypassed so synthetic probes neither consume
/// warm sockets nor refresh the pool's `active_window`.
pub async fn without_pool<F, T>(future: F) -> T
where
    F: std::future::Future<Output = T>,
{
    BYPASS_TLS_WARM.scope(true, future).await
}

/// Whether the current task is executing inside [`without_pool`].
pub fn is_bypassed() -> bool {
    BYPASS_TLS_WARM.try_with(|bypassed| *bypassed).unwrap_or(false)
}

/// Configured active TLS warm-pool target from `FLIT_TLS_WARM_FLOOR` (`0..=16`).
/// Default is `12`; `0` disables the TLS warm pool entirely.
pub fn tls_warm_floor() -> usize {
    static FLOOR: OnceLock<usize> = OnceLock::new();
    *FLOOR.get_or_init(|| match std::env::var("FLIT_TLS_WARM_FLOOR") {
        Ok(value) => value
            .trim()
            .parse::<usize>()
            .map(|n| n.min(16))
            .unwrap_or(DEFAULT_TLS_WARM_ACTIVE_FLOOR),
        Err(_) => DEFAULT_TLS_WARM_ACTIVE_FLOOR,
    })
}

/// Whether `node` qualifies for the direct pre-handshaken TLS warm pool.
pub fn is_tls_warm_eligible(node: &Node) -> bool {
    is_tls_warm_eligible_with_floor(node, tls_warm_floor())
}

pub(crate) fn is_tls_warm_eligible_with_floor(node: &Node, floor: usize) -> bool {
    if floor == 0 || node.is_xhttp() {
        return false;
    }
    let plain_tcp = node
        .transport()
        .is_some_and(|transport| matches!(transport.transport.as_str(), "" | "tcp"));
    if !plain_tcp {
        return false;
    }
    let encrypted = node.tls().is_some_and(|tls| tls.enabled)
        || crate::reality::parse_reality_config(node)
            .ok()
            .flatten()
            .is_some();
    if !encrypted {
        return false;
    }
    match node.protocol() {
        NodeProtocol::Trojan => true,
        NodeProtocol::VLess => node.vless().is_some_and(|vless| {
            crate::util::proxy_tcp_profile().vless_tcp_path(vless) == VlessTcpPath::Direct
        }),
        NodeProtocol::VMess => node
            .vmess()
            .is_some_and(|vmess| !crate::util::proxy_tcp_profile().uses_vmess_mux(vmess)),
        _ => false,
    }
}

pub(crate) type TlsWarmStream = crate::tls::TlsStream<ObservedTcp>;
type TlsWarmDialer =
    Arc<dyn Fn() -> BoxFuture<'static, anyhow::Result<TlsWarmStream>> + Send + Sync>;

struct WarmEntry {
    stream: TlsWarmStream,
    created_at: Instant,
}

struct TlsWarmState {
    idle: VecDeque<WarmEntry>,
    inflight: usize,
    retained: bool,
    closed: bool,
    rotations: u64,
    effective_ttl: Duration,
    last_activity: Option<Instant>,
    backoff_until: Option<Instant>,
    dial_admission: Option<CapturedDialAdmission>,
    dialer: Option<TlsWarmDialer>,
    task_scope: super::TaskScope,
}

/// Bounded adaptive LIFO pool of pre-handshaken TLS streams scoped to one `NodeRuntime`.
///
/// Stays at `idle_floor` when idle (never re-dialed after TTL expiry), expands to
/// `active_floor` during the `active_window` after `pop_fresh()` or `hint_replenish()`,
/// and rate-limits background refill waves via `max_refill_burst` and `max_inflight`.
pub struct TlsWarmPool {
    self_weak: Weak<Self>,
    idle_floor: usize,
    active_floor: usize,
    active_window: Duration,
    max_idle: usize,
    idle_ttl: Duration,
    max_inflight: usize,
    max_refill_burst: usize,
    state: parking_lot::Mutex<TlsWarmState>,
}

impl std::fmt::Debug for TlsWarmPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock();
        f.debug_struct("TlsWarmPool")
            .field("idle_floor", &self.idle_floor)
            .field("active_floor", &self.active_floor)
            .field("active_window", &self.active_window)
            .field("max_idle", &self.max_idle)
            .field("idle_ttl", &self.idle_ttl)
            .field("idle", &state.idle.len())
            .field("inflight", &state.inflight)
            .field("retained", &state.retained)
            .field("closed", &state.closed)
            .field("rotations", &state.rotations)
            .finish()
    }
}

struct InflightGuard {
    pool: Arc<TlsWarmPool>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock();
        state.inflight = state.inflight.saturating_sub(1);
    }
}

impl TlsWarmPool {
    /// Construct a pool with process default idle/active watermarks, TTL, and rate limits.
    pub fn new_default() -> Arc<Self> {
        let active_floor = tls_warm_floor();
        let idle_floor = active_floor.min(DEFAULT_TLS_WARM_IDLE_FLOOR);
        Self::with_adaptive_config(
            idle_floor,
            active_floor,
            DEFAULT_TLS_WARM_ACTIVE_WINDOW,
            active_floor.max(MIN_MAX_IDLE),
            DEFAULT_TLS_WARM_TTL,
            active_floor.clamp(1, MAX_INFLIGHT),
            MAX_REFILL_BURST,
        )
    }

    /// Construct a pool with explicit sizing parameters (sets `idle_floor = min(floor, 2)`).
    pub fn with_config(
        floor: usize,
        max_idle: usize,
        idle_ttl: Duration,
        max_inflight: usize,
    ) -> Arc<Self> {
        Self::with_adaptive_config(
            floor.min(DEFAULT_TLS_WARM_IDLE_FLOOR),
            floor,
            DEFAULT_TLS_WARM_ACTIVE_WINDOW,
            max_idle,
            idle_ttl,
            max_inflight,
            MAX_REFILL_BURST,
        )
    }

    /// Construct a pool with explicit dual-watermark and burst-limit parameters.
    #[allow(clippy::too_many_arguments)]
    pub fn with_adaptive_config(
        idle_floor: usize,
        active_floor: usize,
        active_window: Duration,
        max_idle: usize,
        idle_ttl: Duration,
        max_inflight: usize,
        max_refill_burst: usize,
    ) -> Arc<Self> {
        let active_floor = active_floor.min(16);
        let idle_floor = idle_floor.min(active_floor);
        Arc::new_cyclic(|self_weak| Self {
            self_weak: self_weak.clone(),
            idle_floor,
            active_floor,
            active_window,
            max_idle: max_idle.max(1),
            idle_ttl,
            max_inflight: max_inflight.max(1),
            max_refill_burst: max_refill_burst.max(1),
            state: parking_lot::Mutex::new(TlsWarmState {
                idle: VecDeque::new(),
                inflight: 0,
                retained: false,
                closed: false,
                rotations: 0,
                effective_ttl: idle_ttl,
                last_activity: None,
                backoff_until: None,
                dial_admission: None,
                dialer: None,
                task_scope: super::TaskScope::default(),
            }),
        })
    }

    fn effective_floor_locked(&self, state: &TlsWarmState, now: Instant) -> usize {
        if self.active_floor == 0 {
            return 0;
        }
        if state
            .last_activity
            .is_some_and(|at| now.duration_since(at) < self.active_window)
        {
            self.active_floor
        } else {
            self.idle_floor
        }
    }

    /// Lazily bind a weak reference to the owning `NodeRuntime` for background dials.
    /// Captures only `Weak<NodeRuntime>` so no reference cycle is created.
    pub fn bind_runtime_dialer(&self, runtime: &Arc<NodeRuntime>, connect_timeout: Duration) {
        let mut state = self.state.lock();
        if state.closed {
            return;
        }
        if state.dial_admission.is_none()
            && let Some(admission) = super::try_capture_dial_admission()
        {
            state.dial_admission = Some(admission);
        }
        if state.dialer.is_some() {
            return;
        }
        let weak = Arc::downgrade(runtime);
        state.task_scope = runtime.task_scope();
        state.dialer = Some(Arc::new(move || {
            let weak = weak.clone();
            Box::pin(async move {
                let Some(runtime) = weak.upgrade() else {
                    anyhow::bail!("TLS warm pool owner dropped");
                };
                runtime
                    .scope_tasks(runtime.transport_quality().scope(
                        super::flow_observation::without(
                            crate::proxy::transport::dial_fresh_tls_stream(
                                &runtime.node,
                                connect_timeout,
                            ),
                        ),
                    ))
                    .await
            })
        }));
    }

    /// Bind generation dial admission so background replenishes honor the dial ceiling.
    pub(super) fn set_dial_admission(&self, admission: CapturedDialAdmission) {
        self.state.lock().dial_admission = Some(admission);
    }

    fn evict_expired_locked(&self, state: &mut TlsWarmState, now: Instant) -> usize {
        let mut evicted = 0usize;
        let ttl = state.effective_ttl.min(self.idle_ttl);
        while let Some(front) = state.idle.front() {
            if now.duration_since(front.created_at) >= ttl {
                state.idle.pop_front();
                evicted += 1;
            } else {
                break;
            }
        }
        state.rotations = state.rotations.saturating_add(evicted as u64);
        evicted
    }

    /// Pop the freshest healthy pre-handshaken TLS stream, or `None` if empty.
    /// Expired entries and sockets failing a zero-blocking `poll_read` liveness probe
    /// are discarded and counted in `rotations`.
    pub fn pop_fresh(&self) -> Option<TlsWarmStream> {
        if is_bypassed() {
            return None;
        }
        let now = Instant::now();
        let mut chosen = None;
        loop {
            let mut candidate = {
                let mut state = self.state.lock();
                if state.closed {
                    return None;
                }
                state.last_activity = Some(now);
                self.evict_expired_locked(&mut state, now);
                let Some(entry) = state.idle.pop_back() else {
                    break;
                };
                entry
            };
            if is_tls_stream_alive(&mut candidate.stream) {
                chosen = Some(candidate.stream);
                break;
            }
            // EOF, RST, error, or unexpected pre-request bytes: discard, keep probing,
            // and adaptively shrink effective_ttl if the peer closed earlier than expected
            // (e.g. Xray's 4s post-TLS handshake timeout vs 40s default TTL).
            let age = now.duration_since(candidate.created_at);
            let mut state = self.state.lock();
            state.rotations = state.rotations.saturating_add(1);
            if age >= Duration::from_secs(2) && age < state.effective_ttl {
                let shrunk = age
                    .mul_f64(0.75)
                    .clamp(Duration::from_secs(2), self.idle_ttl);
                if shrunk < state.effective_ttl {
                    state.effective_ttl = shrunk;
                }
            }
        }
        self.maybe_spawn_replenish();
        chosen
    }

    /// Insert a freshly dialed stream (primarily for tests / explicit pre-fill).
    #[cfg(test)]
    pub(crate) fn push_idle_for_test(&self, stream: TlsWarmStream, created_at: Instant) {
        let mut state = self.state.lock();
        if !state.closed && state.idle.len() < self.max_idle {
            state.idle.push_back(WarmEntry { stream, created_at });
        }
    }

    /// Warm this pool synchronously with at least 1 live pre-handshaken TLS stream,
    /// then schedule background replenishment up to the current effective watermark.
    pub async fn warm(
        &self,
        runtime: &Arc<NodeRuntime>,
        connect_timeout: Duration,
    ) -> anyhow::Result<()> {
        if self.active_floor == 0 {
            return Ok(());
        }
        self.bind_runtime_dialer(runtime, connect_timeout);
        {
            let mut state = self.state.lock();
            if state.closed {
                anyhow::bail!("TLS warm pool is closed");
            }
            self.evict_expired_locked(&mut state, Instant::now());
            if !state.idle.is_empty() {
                drop(state);
                self.maybe_spawn_replenish();
                return Ok(());
            }
        }
        let stream = super::flow_observation::without(
            crate::proxy::transport::dial_fresh_tls_stream(&runtime.node, connect_timeout),
        )
        .await?;
        {
            let mut state = self.state.lock();
            let now = Instant::now();
            let cap = self.effective_floor_locked(&state, now).min(self.max_idle);
            if !state.closed && state.idle.len() < cap {
                state.idle.push_back(WarmEntry {
                    stream,
                    created_at: now,
                });
                state.backoff_until = None;
            }
        }
        self.maybe_spawn_replenish();
        Ok(())
    }

    /// Spawn rate-limited background dials to refill `idle + inflight` up to the
    /// current effective watermark (`idle_floor` or `active_floor` inside `active_window`).
    pub fn maybe_spawn_replenish(&self) {
        let Some(pool_arc) = self.self_weak.upgrade() else {
            return;
        };
        let (need, dialer, admission, scope) = {
            let mut state = self.state.lock();
            if state.closed || !state.retained || self.active_floor == 0 {
                return;
            }
            let now = Instant::now();
            self.evict_expired_locked(&mut state, now);
            if state.backoff_until.is_some_and(|until| now < until) {
                return;
            }
            let Some(dialer) = state.dialer.as_ref().map(Arc::clone) else {
                return;
            };
            let target = self.effective_floor_locked(&state, now);
            let have = state.idle.len().saturating_add(state.inflight);
            let deficit = target.saturating_sub(have);
            let budget = self.max_inflight.saturating_sub(state.inflight);
            let need = deficit.min(budget).min(self.max_refill_burst);
            if need == 0 {
                return;
            }
            state.inflight = state.inflight.saturating_add(need);
            (
                need,
                dialer,
                state.dial_admission.clone(),
                state.task_scope.clone(),
            )
        };
        for _ in 0..need {
            // Construct InflightGuard BEFORE `async move` so tasks refused by a closed/full
            // TaskOwner or dropped before their first poll still decrement `state.inflight`.
            let guard = InflightGuard {
                pool: Arc::clone(&pool_arc),
            };
            let pool = Arc::clone(&pool_arc);
            let dialer = Arc::clone(&dialer);
            let admission = admission.clone();
            let task = async move {
                let _guard = guard;
                let result = match admission {
                    Some(admission) => admission.scope(dialer()).await,
                    None => dialer().await,
                };
                let mut state = pool.state.lock();
                match result {
                    Ok(stream) => {
                        let now = Instant::now();
                        let cap = pool.effective_floor_locked(&state, now).min(pool.max_idle);
                        if !state.closed && state.retained && state.idle.len() < cap {
                            state.idle.push_back(WarmEntry {
                                stream,
                                created_at: now,
                            });
                            state.backoff_until = None;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(error = %error, "TLS warm pool background dial failed");
                        state.backoff_until = Some(Instant::now() + REPLENISH_ERROR_BACKOFF);
                    }
                }
            };
            if tokio::runtime::Handle::try_current().is_ok() {
                let _ = scope.spawn(task);
            } else {
                drop(task);
            }
        }
    }

    pub(super) fn set_warm_retained(&self, retained: bool) {
        let should_replenish = {
            let mut state = self.state.lock();
            state.retained = retained && !state.closed;
            if !state.retained {
                state.idle.clear();
                false
            } else {
                true
            }
        };
        if should_replenish {
            self.maybe_spawn_replenish();
        }
    }

    /// Reap expired entries and trim idle sockets above the current effective watermark.
    /// Never spawns replenishment dials (prevents overnight idle handshake storms).
    pub(super) fn reap_unretained_idle(&self) -> usize {
        let mut state = self.state.lock();
        let now = Instant::now();
        let mut reaped = self.evict_expired_locked(&mut state, now);
        if !state.retained {
            reaped = reaped.saturating_add(state.idle.len());
            state.idle.clear();
        } else {
            let target = self.effective_floor_locked(&state, now);
            while state.idle.len() > target {
                state.idle.pop_front();
                reaped = reaped.saturating_add(1);
            }
        }
        reaped
    }

    pub(super) fn retire(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        state.retained = false;
        state.dialer = None;
        state.dial_admission = None;
        state.idle.clear();
    }

    pub(super) fn shutdown(&self) {
        self.retire();
    }

    /// Snapshot `(effective_floor, live, idle, inflight)`.
    pub fn pool_stats(&self) -> (usize, usize, usize, usize) {
        let mut state = self.state.lock();
        let now = Instant::now();
        self.evict_expired_locked(&mut state, now);
        let target = self.effective_floor_locked(&state, now);
        let idle = state.idle.len();
        (target, idle, idle, state.inflight)
    }

    /// Cumulative expired or dead-probe entries discarded from this pool.
    pub fn rotation_count(&self) -> u64 {
        self.state.lock().rotations
    }

    /// Mark overseas activity (e.g. OxiDNS projection) and expand pool toward `active_floor`.
    pub(super) fn hint_replenish(&self) {
        {
            let mut state = self.state.lock();
            if state.closed || !state.retained || self.active_floor == 0 {
                return;
            }
            state.last_activity = Some(Instant::now());
        }
        self.maybe_spawn_replenish();
    }

    pub(super) fn live_session_count(&self) -> usize {
        let mut state = self.state.lock();
        self.evict_expired_locked(&mut state, Instant::now());
        state.idle.len()
    }
}

/// Zero-blocking TLS socket liveness probe: only `Poll::Pending` is treated as healthy.
/// Any `Poll::Ready(_)` (EOF, error, or unexpected early server bytes) discards the socket.
/// Polling also lets BoringSSL consume any post-handshake TLS 1.3 `NewSessionTicket` waiting
/// in the kernel receive buffer, populating the client session cache.
fn is_tls_stream_alive(stream: &mut TlsWarmStream) -> bool {
    let mut byte = [0u8; 1];
    let mut read_buf = ReadBuf::new(&mut byte);
    let mut cx = Context::from_waker(Waker::noop());
    matches!(
        Pin::new(stream).poll_read(&mut cx, &mut read_buf),
        Poll::Pending
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
    use boring::x509::X509;
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use tokio::io::AsyncWriteExt;

    fn test_cert() -> (String, String) {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn test_trojan_tls_node(port: u16) -> Node {
        let mut node = Node {
            name: "tls-warm-test".into(),
            address: format!("127.0.0.1:{port}"),
            host: "127.0.0.1".into(),
            port,
            outbound: honk_config::node::OutboundConfig::Trojan(honk_config::node::TrojanConfig {
                password: Some("secret".into()),
                tls: honk_config::node::TlsOptions {
                    enabled: true,
                    sni: Some("localhost".into()),
                    skip_cert_verify: true,
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    }

    fn spawn_tls_server(
        cert_pem: &str,
        key_pem: &str,
        expected: usize,
        close_first: bool,
    ) -> (u16, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor
            .set_certificate(&X509::from_pem(cert_pem.as_bytes()).unwrap())
            .unwrap();
        acceptor
            .set_private_key(&PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
            .unwrap();
        acceptor.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        let acceptor = acceptor.build();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&handshakes);
        let handle = thread::spawn(move || {
            let mut workers = Vec::with_capacity(expected);
            for idx in 0..expected {
                let (stream, _) = listener.accept().unwrap();
                let acceptor = acceptor.clone();
                let counter = Arc::clone(&counter);
                workers.push(thread::spawn(move || {
                    if let Ok(mut tls) = acceptor.accept(stream) {
                        counter.fetch_add(1, Ordering::SeqCst);
                        if close_first && idx == 0 {
                            let _ = tls.shutdown();
                            return;
                        }
                        let mut buf = [0u8; 32];
                        let _ = tls.read(&mut buf);
                    }
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        (port, handshakes, handle)
    }

    async fn dial_local(port: u16) -> TlsWarmStream {
        let node = test_trojan_tls_node(port);
        crate::proxy::transport::dial_fresh_tls_stream(&node, Duration::from_secs(5))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn pop_fresh_reuses_warm_stream_without_extra_handshake() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (cert, key) = test_cert();
            let (port, handshakes, server) = spawn_tls_server(&cert, &key, 1, false);
            let pool = TlsWarmPool::with_config(2, 8, Duration::from_secs(40), 2);
            let stream = dial_local(port).await;
            pool.push_idle_for_test(stream, Instant::now());

            let mut reused = pool.pop_fresh().expect("expected warm TLS stream");
            reused.write_all(b"hello").await.unwrap();
            reused.shutdown().await.unwrap();
            drop(reused);
            server.join().unwrap();
            assert_eq!(handshakes.load(Ordering::SeqCst), 1);
            assert!(pool.pop_fresh().is_none());
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pop_fresh_evicts_expired_ttl_entries() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (cert, key) = test_cert();
            let (port, _handshakes, server) = spawn_tls_server(&cert, &key, 1, false);
            let pool = TlsWarmPool::with_config(1, 4, Duration::from_millis(20), 1);
            let stream = dial_local(port).await;
            pool.push_idle_for_test(stream, Instant::now() - Duration::from_millis(50));
            assert!(pool.pop_fresh().is_none());
            assert_eq!(pool.rotation_count(), 1);
            server.join().unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pop_fresh_discards_dead_socket_and_returns_healthy_entry() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (cert, key) = test_cert();
            let (port, _handshakes, server) = spawn_tls_server(&cert, &key, 2, true);
            let pool = TlsWarmPool::with_config(2, 8, Duration::from_secs(40), 2);

            let dead = dial_local(port).await;
            let healthy = dial_local(port).await;
            // Wait briefly so server's close_notify on connection #0 arrives.
            tokio::time::sleep(Duration::from_millis(50)).await;
            // Push healthy first, dead last so LIFO pops the dead socket first.
            pool.push_idle_for_test(healthy, Instant::now());
            pool.push_idle_for_test(dead, Instant::now());

            let mut picked = pool.pop_fresh().expect("should skip dead and return healthy");
            assert_eq!(pool.rotation_count(), 1);
            picked.write_all(b"ok").await.unwrap();
            picked.shutdown().await.unwrap();
            drop(picked);
            server.join().unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn close_drains_all_idle_entries() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (cert, key) = test_cert();
            let (port, _handshakes, server) = spawn_tls_server(&cert, &key, 2, false);
            let pool = TlsWarmPool::with_config(2, 8, Duration::from_secs(40), 2);
            pool.push_idle_for_test(dial_local(port).await, Instant::now());
            pool.push_idle_for_test(dial_local(port).await, Instant::now());
            assert_eq!(pool.pool_stats().2, 2);
            pool.shutdown();
            assert_eq!(pool.pool_stats().2, 0);
            assert!(pool.pop_fresh().is_none());
            server.join().unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn eligibility_respects_floor_zero_and_protocol() {
        let trojan_tls = test_trojan_tls_node(443);
        assert!(is_tls_warm_eligible_with_floor(&trojan_tls, 4));
        assert!(!is_tls_warm_eligible_with_floor(&trojan_tls, 0));

        let mut cleartext = trojan_tls.clone();
        cleartext.tls_mut().unwrap().enabled = false;
        assert!(!is_tls_warm_eligible_with_floor(&cleartext, 4));

        let mut xhttp = trojan_tls.clone();
        xhttp.transport_mut().unwrap().transport = "xhttp".into();
        assert!(!is_tls_warm_eligible_with_floor(&xhttp, 4));
    }

    #[tokio::test]
    async fn adaptive_floor_expands_on_activity_and_reaps_without_redialing() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (cert, key) = test_cert();
            let (port, _handshakes, server) = spawn_tls_server(&cert, &key, 4, false);
            let pool = TlsWarmPool::with_adaptive_config(
                2,
                12,
                Duration::from_millis(60),
                16,
                Duration::from_secs(40),
                8,
                4,
            );
            pool.set_warm_retained(true);
            assert_eq!(pool.pool_stats().0, 2);

            // Hint expands target floor to active_floor (12).
            pool.hint_replenish();
            assert_eq!(pool.pool_stats().0, 12);

            // Push 4 idle sockets during active window: reap keeps all 4.
            for _ in 0..4 {
                pool.push_idle_for_test(dial_local(port).await, Instant::now());
            }
            assert_eq!(pool.reap_unretained_idle(), 0);
            assert_eq!(pool.pool_stats().2, 4);

            // After active window expires, floor drops to 2 and reap trims 2 without redialing.
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(pool.pool_stats().0, 2);
            assert_eq!(pool.reap_unretained_idle(), 2);
            let (floor, live, idle, inflight) = pool.pool_stats();
            assert_eq!((floor, live, idle, inflight), (2, 2, 2, 0));
            pool.shutdown();
            server.join().unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn refill_burst_rate_limits_single_trigger() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&calls);
            let gate = Arc::new(tokio::sync::Notify::new());
            let gate_wait = Arc::clone(&gate);
            let pool = TlsWarmPool::with_adaptive_config(
                2,
                12,
                Duration::from_secs(60),
                16,
                Duration::from_secs(40),
                8,
                4,
            );
            {
                let mut state = pool.state.lock();
                state.retained = true;
                state.dialer = Some(Arc::new(move || {
                    let counter = Arc::clone(&counter);
                    let gate_wait = Arc::clone(&gate_wait);
                    Box::pin(async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        gate_wait.notified().await;
                        anyhow::bail!("cancelled test dial")
                    })
                }));
            }
            pool.hint_replenish();
            // Even though deficit is 12, a single trigger launches at most MAX_REFILL_BURST (4).
            assert_eq!(pool.pool_stats().3, 4);
            pool.shutdown();
            gate.notify_waiters();
            tokio::task::yield_now().await;
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn without_pool_skips_pop_and_preserves_idle_watermark() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (cert, key) = test_cert();
            let (port, _handshakes, server) = spawn_tls_server(&cert, &key, 2, false);
            let pool = TlsWarmPool::with_adaptive_config(
                2,
                12,
                Duration::from_secs(60),
                16,
                Duration::from_secs(40),
                8,
                4,
            );
            pool.set_warm_retained(true);
            for _ in 0..2 {
                pool.push_idle_for_test(dial_local(port).await, Instant::now());
            }
            assert!(!is_bypassed());
            assert_eq!(pool.pool_stats(), (2, 2, 2, 0));

            without_pool(async {
                assert!(is_bypassed());
                assert!(pool.pop_fresh().is_none());
                assert_eq!(pool.pool_stats(), (2, 2, 2, 0));
                assert_eq!(pool.rotation_count(), 0);
            })
            .await;

            assert!(!is_bypassed());
            assert!(pool.pop_fresh().is_some());
            assert_eq!(pool.pool_stats().0, 12);
            assert_eq!(pool.pool_stats().2, 1);

            pool.shutdown();
            server.join().unwrap();
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn maybe_spawn_replenish_does_not_leak_inflight_without_runtime() {
        let pool = TlsWarmPool::with_adaptive_config(
            2,
            4,
            Duration::from_secs(60),
            8,
            Duration::from_secs(40),
            4,
            4,
        );
        {
            let mut state = pool.state.lock();
            state.retained = true;
            state.dialer = Some(Arc::new(|| Box::pin(async { anyhow::bail!("unreachable") })));
        }
        // Outside any Tokio runtime, tasks are dropped unpolled; InflightGuard must still run.
        pool.maybe_spawn_replenish();
        assert_eq!(pool.pool_stats().3, 0);
    }

    #[tokio::test]
    async fn pop_fresh_shrinks_effective_ttl_on_premature_server_close() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (cert, key) = test_cert();
            let (port, _handshakes, server) = spawn_tls_server(&cert, &key, 1, true);
            let pool = TlsWarmPool::with_adaptive_config(
                1,
                4,
                Duration::from_secs(60),
                8,
                Duration::from_secs(40),
                4,
                4,
            );
            let stream = dial_local(port).await;
            // Give server thread time to close the TLS socket.
            tokio::time::sleep(Duration::from_millis(80)).await;
            let backdated = Instant::now() - Duration::from_secs(4);
            pool.push_idle_for_test(stream, backdated);
            assert!(pool.pop_fresh().is_none());
            let eff = pool.state.lock().effective_ttl;
            assert!(
                eff <= Duration::from_millis(3200) && eff >= Duration::from_secs(2),
                "expected effective_ttl shrunk to ~3s after premature 4s close, got {eff:?}"
            );
            pool.shutdown();
            server.join().unwrap();
        })
        .await
        .expect("test timed out");
    }
}
