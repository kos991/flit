//! Dedicated single-issuer Linux 7.x `io_uring` relay pool v2:
//! `SINGLE_ISSUER | DEFER_TASKRUN` + provided buffer ring (`io_uring_setup_buf_ring`)
//! + `multishot recv` (`K=4` fairness cap + `ENOBUFS` FIFO re-arm)
//! + demand-paged `mmap` fixed send slab (`SEND_ZC` >= 16 KiB) + non-blocking Tokio fallback.
//!
//! Safety invariants:
//! 1. Each `io_uring` shard is created and touched exclusively on its own OS thread.
//! 2. `PbufChunk` shares an `Arc<MmapRegion>` with the shard; C never `munmap`s `pbuf_base`,
//!    so dropping a `PbufChunk` after shard shutdown cannot cause use-after-free.
//! 3. A `SEND_ZC` slab slot (and its `Arc<OwnedFd>`) is ONLY released once both the primary
//!    completion CQE and every `IORING_CQE_F_NOTIF` notification CQE have arrived (`pin_count == 0`).
//! 4. `free_send_slots` is atomically reserved before enqueueing a send; when saturated,
//!    `try_send_chunk` immediately returns `SendAttempt::FullFallback(data)` with zero blocking.
//! 5. Any CQE carrying `IORING_CQE_F_BUFFER` on `res <= 0` or an unregistered connection
//!    immediately returns `buf_id` to the kernel buffer ring.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::ops::Deref;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::JoinHandle;

use anyhow::{Result, bail};
use tokio::sync::{mpsc, oneshot};

use crate::arena::ArenaView;
pub use super::uring_state::{
    URING_SLAB_BUF_SIZE, UringPoolConfig, parse_uring_enable_env,
};
use super::uring_state::{ConnRecvState, RecvAction, RecvCqeOutcome};
#[cfg(target_os = "linux")]
use super::uring_state::{select_round_robin_shard, should_use_send_zc};

#[cfg(target_os = "linux")]
const IORING_CQE_F_BUFFER: u32 = 1 << 0;
#[cfg(target_os = "linux")]
const IORING_CQE_F_MORE: u32 = 1 << 1;
#[cfg(target_os = "linux")]
const IORING_CQE_F_NOTIF: u32 = 1 << 3;
#[cfg(target_os = "linux")]
const IORING_CQE_BUFFER_SHIFT: u32 = 16;
#[cfg(target_os = "linux")]
const EVENTFD_TAG: u64 = 0;
#[cfg(target_os = "linux")]
const CANCEL_TAG: u64 = u64::MAX;
#[cfg(target_os = "linux")]
const PBUF_BGID: u16 = 1;

#[cfg(target_os = "linux")]
#[repr(C)]
struct Core7UringShardRaw {
    _private: [u8; 0],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Core7UringCqe {
    user_data: u64,
    res: i32,
    flags: u32,
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn core7_uring_shard_create_v2(
        entries: u32,
        send_buf_count: u32,
        send_buf_size: u32,
        pbuf_base: *mut u8,
        pbuf_count: u32,
        pbuf_size: u32,
        pbuf_bgid: u16,
        flags_out: *mut u32,
    ) -> *mut Core7UringShardRaw;
    fn core7_uring_shard_destroy_v2(s: *mut Core7UringShardRaw);
    fn core7_uring_shard_buf_ptr(s: *mut Core7UringShardRaw, slot: u32) -> *mut u8;
    fn core7_uring_shard_bufs_registered(s: *mut Core7UringShardRaw) -> i32;
    fn core7_uring_pbuf_enabled(s: *mut Core7UringShardRaw) -> i32;
    fn core7_uring_set_zerocopy(fd: i32) -> i32;
    fn core7_uring_prep_send_zc_fixed(
        s: *mut Core7UringShardRaw,
        fd: i32,
        slot: u32,
        offset: u32,
        len: u32,
        user_data: u64,
    ) -> i32;
    fn core7_uring_prep_send(
        s: *mut Core7UringShardRaw,
        fd: i32,
        slot: u32,
        offset: u32,
        len: u32,
        user_data: u64,
    ) -> i32;
    fn core7_uring_prep_recv_multishot_pbuf(
        s: *mut Core7UringShardRaw,
        fd: i32,
        bgid: u16,
        user_data: u64,
    ) -> i32;
    fn core7_uring_pbuf_return(s: *mut Core7UringShardRaw, buf_id: u16);
    fn core7_uring_prep_poll_in(
        s: *mut Core7UringShardRaw,
        fd: i32,
        user_data: u64,
    ) -> i32;
    fn core7_uring_prep_cancel(
        s: *mut Core7UringShardRaw,
        target_user_data: u64,
        cancel_user_data: u64,
    ) -> i32;
    fn core7_uring_submit(s: *mut Core7UringShardRaw) -> i32;
    fn core7_uring_wait_and_drain(
        s: *mut Core7UringShardRaw,
        timeout_ms: u32,
        out: *mut Core7UringCqe,
        max_out: u32,
    ) -> i32;
}

/// Rust-owned anonymous `mmap` region backing a shard's provided buffer ring.
pub struct MmapRegion {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for MmapRegion {}
unsafe impl Sync for MmapRegion {}

impl MmapRegion {
    #[cfg(target_os = "linux")]
    fn new_anonymous(len: usize) -> io::Result<Arc<Self>> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mmap length must be > 0",
            ));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Arc::new(Self {
            ptr: ptr as *mut u8,
            len,
        }))
    }

    pub fn as_mut_ptr(&self) -> *mut u8 {
        self.ptr
    }
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                let _ = libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

/// Lease on a single kernel-provided receive buffer. Returns `buf_id` on drop.
pub struct PbufChunk {
    region: Arc<MmapRegion>,
    offset: usize,
    len: usize,
    buf_id: u16,
    conn_id: u64,
    shard: Weak<ShardHandle>,
}

impl Deref for PbufChunk {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        unsafe { std::slice::from_raw_parts(self.region.ptr.add(self.offset), self.len) }
    }
}

impl Drop for PbufChunk {
    fn drop(&mut self) {
        if let Some(shard) = self.shard.upgrade() {
            let _ = shard.push(ShardCmd::ReturnBuf {
                conn_id: self.conn_id,
                buf_id: self.buf_id,
            });
        }
    }
}

pub enum RecvItem {
    Data(PbufChunk),
    Eof,
    Err(io::Error),
}

pub enum SendAttempt {
    SentViaUring(io::Result<usize>),
    FullFallback(Vec<u8>),
}

pub struct UringConnHandle {
    pub shard_idx: usize,
    pub conn_id: u64,
    pub rx: mpsc::UnboundedReceiver<RecvItem>,
    shard: Arc<ShardHandle>,
}

impl Drop for UringConnHandle {
    fn drop(&mut self) {
        let _ = self.shard.push(ShardCmd::UnregisterConn {
            conn_id: self.conn_id,
        });
    }
}

#[derive(Default)]
pub struct UringMetrics {
    pub zc_tx_bytes: AtomicU64,
    pub zc_sends: AtomicU64,
    pub regular_sends: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub active_pinned_slots: AtomicUsize,
    pub pbuf_bufs_total: AtomicU64,
    pub pbuf_bufs_inflight: AtomicU64,
    pub pbuf_enobufs: AtomicU64,
    pub fallback_sends: AtomicU64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UringMetricsSnapshot {
    pub zc_tx_bytes: u64,
    pub zc_sends: u64,
    pub regular_sends: u64,
    pub rx_bytes: u64,
    pub active_pinned_slots: usize,
    pub pbuf_bufs_total: u64,
    pub pbuf_bufs_inflight: u64,
    pub pbuf_enobufs: u64,
    pub fallback_sends: u64,
    pub active_conns_per_shard: Vec<u64>,
}

enum ShardCmd {
    RegisterConn {
        conn_id: u64,
        fd: Arc<OwnedFd>,
        tx: mpsc::UnboundedSender<RecvItem>,
    },
    UnregisterConn {
        conn_id: u64,
    },
    ReturnBuf {
        conn_id: u64,
        buf_id: u16,
    },
    Send {
        op_id: u64,
        fd: Arc<OwnedFd>,
        data: Vec<u8>,
        zc_enabled: bool,
        tx: oneshot::Sender<SendAttempt>,
    },
    Shutdown,
}

struct ShardHandle {
    tx: Arc<Mutex<VecDeque<ShardCmd>>>,
    wakeup_pending: Arc<AtomicBool>,
    free_send_slots: Arc<AtomicUsize>,
    active_conns: Arc<AtomicU64>,
    #[cfg(target_os = "linux")]
    event_fd: OwnedFd,
    thread: Mutex<Option<JoinHandle<()>>>,
    flags_used: u32,
    bufs_registered: bool,
    pbuf_enabled: bool,
    _pbuf_region: Arc<MmapRegion>,
    #[cfg(target_os = "linux")]
    self_weak: Mutex<Weak<ShardHandle>>,
}

impl ShardHandle {
    fn push(&self, cmd: ShardCmd) -> bool {
        if let Ok(mut q) = self.tx.lock() {
            q.push_back(cmd);
        } else {
            return false;
        }
        #[cfg(target_os = "linux")]
        if !self.wakeup_pending.swap(true, Ordering::SeqCst) {
            let one = 1u64.to_ne_bytes();
            let _ = unsafe {
                libc::write(self.event_fd.as_raw_fd(), one.as_ptr() as *const _, one.len())
            };
        }
        true
    }

    fn try_reserve_send_slot(&self) -> bool {
        self.free_send_slots
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n > 0 { Some(n - 1) } else { None }
            })
            .is_ok()
    }

    fn release_send_slot_reservation(&self) {
        self.free_send_slots.fetch_add(1, Ordering::AcqRel);
    }
}

pub struct Core7UringPool {
    shards: Vec<Arc<ShardHandle>>,
    next_op_id: AtomicU64,
    next_conn_id: AtomicU64,
    next_shard: AtomicUsize,
    metrics: Arc<UringMetrics>,
    available: Arc<AtomicBool>,
    shutting_down: AtomicBool,
}

impl Core7UringPool {
    pub fn enabled() -> bool {
        let enable_val = std::env::var("FLIT_ENABLE_URING").ok();
        let disable_val = std::env::var("FLIT_DISABLE_URING").ok();
        cfg!(target_os = "linux")
            && parse_uring_enable_env(enable_val.as_deref(), disable_val.as_deref())
    }

    pub fn is_available(&self) -> bool {
        !self.shutting_down.load(Ordering::Acquire) && self.available.load(Ordering::Acquire)
    }

    pub(crate) fn mark_unavailable(&self) {
        self.available.store(false, Ordering::Release);
    }

    pub fn new(
        workers: usize,
        mem_mb: Option<u64>,
        arena: Option<Arc<ArenaView>>,
    ) -> Result<Arc<Self>> {
        Self::with_config(UringPoolConfig::from_mem_mb(workers, mem_mb), arena)
    }

    pub fn with_config(
        cfg: UringPoolConfig,
        arena: Option<Arc<ArenaView>>,
    ) -> Result<Arc<Self>> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (cfg, arena);
            bail!("Core7UringPool requires Linux");
        }
        #[cfg(target_os = "linux")]
        {
            let n_shards = cfg.shards.clamp(1, 4);
            if cfg.send_slots_per_shard == 0 {
                bail!("send_slots_per_shard must be > 0");
            }
            if cfg.pbuf_count_per_shard == 0 || !cfg.pbuf_count_per_shard.is_power_of_two() {
                bail!("pbuf_count_per_shard must be a power of 2");
            }
            let pbuf_bytes = (cfg.pbuf_count_per_shard as usize)
                .checked_mul(cfg.pbuf_size as usize)
                .ok_or_else(|| anyhow::anyhow!("pbuf ring size overflow"))?;

            let metrics = Arc::new(UringMetrics::default());
            metrics.pbuf_bufs_total.store(
                (n_shards as u64) * (cfg.pbuf_count_per_shard as u64),
                Ordering::Relaxed,
            );
            let available = Arc::new(AtomicBool::new(true));
            let mut shards = Vec::with_capacity(n_shards);

            for idx in 0..n_shards {
                let pbuf_region = MmapRegion::new_anonymous(pbuf_bytes)?;
                let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
                if raw_efd < 0 {
                    bail!("eventfd failed: {}", io::Error::last_os_error());
                }
                let efd_owner = unsafe { OwnedFd::from_raw_fd(raw_efd) };
                let dup_efd = unsafe { libc::fcntl(efd_owner.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
                if dup_efd < 0 {
                    bail!("fcntl(F_DUPFD_CLOEXEC) failed: {}", io::Error::last_os_error());
                }
                let efd_thread = unsafe { OwnedFd::from_raw_fd(dup_efd) };

                let queue = Arc::new(Mutex::new(VecDeque::<ShardCmd>::new()));
                let wakeup_pending = Arc::new(AtomicBool::new(false));
                let free_send_slots =
                    Arc::new(AtomicUsize::new(cfg.send_slots_per_shard as usize));
                let active_conns = Arc::new(AtomicU64::new(0));
                let q_thread = Arc::clone(&queue);
                let wake_thread = Arc::clone(&wakeup_pending);
                let free_send_thread = Arc::clone(&free_send_slots);
                let active_thread = Arc::clone(&active_conns);
                let arena_thread = arena.clone();
                let metrics_thread = Arc::clone(&metrics);
                let available_thread = Arc::clone(&available);
                let region_thread = Arc::clone(&pbuf_region);
                let (init_tx, init_rx) =
                    std::sync::mpsc::sync_channel::<Result<(u32, bool, bool)>>(1);
                let (weak_tx, weak_rx) = std::sync::mpsc::sync_channel::<Weak<ShardHandle>>(1);

                let thread = std::thread::Builder::new()
                    .name(format!("core7-uring-{idx}"))
                    .spawn(move || {
                        run_shard_thread(
                            cfg,
                            region_thread,
                            efd_thread,
                            q_thread,
                            wake_thread,
                            free_send_thread,
                            active_thread,
                            arena_thread,
                            metrics_thread,
                            available_thread,
                            init_tx,
                            weak_rx,
                        );
                    })?;

                let (flags_used, bufs_registered, pbuf_enabled) = init_rx
                    .recv()
                    .map_err(|_| anyhow::anyhow!("core7-uring-{idx} exited before init"))??;

                let handle = Arc::new(ShardHandle {
                    tx: queue,
                    wakeup_pending,
                    free_send_slots,
                    active_conns,
                    event_fd: efd_owner,
                    thread: Mutex::new(Some(thread)),
                    flags_used,
                    bufs_registered,
                    pbuf_enabled,
                    _pbuf_region: pbuf_region,
                    self_weak: Mutex::new(Weak::new()),
                });
                let weak = Arc::downgrade(&handle);
                *handle.self_weak.lock().unwrap() = weak.clone();
                let _ = weak_tx.send(weak);
                shards.push(handle);
            }

            Ok(Arc::new(Self {
                shards,
                next_op_id: AtomicU64::new(1),
                next_conn_id: AtomicU64::new(1),
                next_shard: AtomicUsize::new(0),
                metrics,
                available,
                shutting_down: AtomicBool::new(false),
            }))
        }
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    pub fn flags_used(&self) -> u32 {
        self.shards.first().map(|s| s.flags_used).unwrap_or(0)
    }

    pub fn bufs_registered(&self) -> bool {
        self.shards.iter().all(|s| s.bufs_registered)
    }

    pub fn pbuf_enabled(&self) -> bool {
        self.shards.iter().all(|s| s.pbuf_enabled)
    }

    pub fn metrics_snapshot(&self) -> UringMetricsSnapshot {
        UringMetricsSnapshot {
            zc_tx_bytes: self.metrics.zc_tx_bytes.load(Ordering::Relaxed),
            zc_sends: self.metrics.zc_sends.load(Ordering::Relaxed),
            regular_sends: self.metrics.regular_sends.load(Ordering::Relaxed),
            rx_bytes: self.metrics.rx_bytes.load(Ordering::Relaxed),
            active_pinned_slots: self.metrics.active_pinned_slots.load(Ordering::Relaxed),
            pbuf_bufs_total: self.metrics.pbuf_bufs_total.load(Ordering::Relaxed),
            pbuf_bufs_inflight: self.metrics.pbuf_bufs_inflight.load(Ordering::Relaxed),
            pbuf_enobufs: self.metrics.pbuf_enobufs.load(Ordering::Relaxed),
            fallback_sends: self.metrics.fallback_sends.load(Ordering::Relaxed),
            active_conns_per_shard: self
                .shards
                .iter()
                .map(|s| s.active_conns.load(Ordering::Relaxed))
                .collect(),
        }
    }

    pub fn dup_fd(raw: RawFd) -> io::Result<Arc<OwnedFd>> {
        #[cfg(target_os = "linux")]
        {
            let fd = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 0) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = raw;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    pub fn enable_zerocopy(raw: RawFd) -> bool {
        #[cfg(target_os = "linux")]
        {
            unsafe { core7_uring_set_zerocopy(raw) == 0 }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = raw;
            false
        }
    }

    pub fn register_conn(&self, fd: Arc<OwnedFd>) -> io::Result<UringConnHandle> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = fd;
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        #[cfg(target_os = "linux")]
        {
            if !self.is_available() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "io_uring pool unavailable",
                ));
            }
            let shard_idx = select_round_robin_shard(&self.next_shard, self.shards.len());
            let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
            let shard = Arc::clone(&self.shards[shard_idx]);
            let (tx, rx) = mpsc::unbounded_channel();
            if !shard.push(ShardCmd::RegisterConn { conn_id, fd, tx }) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "io_uring shard unavailable",
                ));
            }
            Ok(UringConnHandle {
                shard_idx,
                conn_id,
                rx,
                shard,
            })
        }
    }

    /// Attempt to send `data` via `shard_idx`'s fixed send slab without waiting for a slot.
    /// Returns `SendAttempt::FullFallback(data)` immediately if all slots are busy or SQ is full.
    pub async fn try_send_chunk(
        &self,
        shard_idx: usize,
        fd: Arc<OwnedFd>,
        data: Vec<u8>,
        zc_enabled: bool,
    ) -> SendAttempt {
        if data.is_empty() {
            return SendAttempt::SentViaUring(Ok(0));
        }
        if !self.is_available() || shard_idx >= self.shards.len() {
            self.metrics.fallback_sends.fetch_add(1, Ordering::Relaxed);
            return SendAttempt::FullFallback(data);
        }
        let shard = &self.shards[shard_idx];
        if !shard.try_reserve_send_slot() {
            self.metrics.fallback_sends.fetch_add(1, Ordering::Relaxed);
            return SendAttempt::FullFallback(data);
        }
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if !shard.push(ShardCmd::Send {
            op_id,
            fd,
            data,
            zc_enabled,
            tx,
        }) {
            shard.release_send_slot_reservation();
            self.metrics.fallback_sends.fetch_add(1, Ordering::Relaxed);
            return SendAttempt::SentViaUring(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "io_uring shard stopped",
            )));
        }
        match rx.await {
            Ok(attempt) => {
                if matches!(attempt, SendAttempt::FullFallback(_)) {
                    self.metrics.fallback_sends.fetch_add(1, Ordering::Relaxed);
                }
                attempt
            }
            Err(_) => SendAttempt::SentViaUring(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "io_uring shard dropped send",
            ))),
        }
    }

    /// Convenience helper for standalone tests / bulk callers that retry fallback chunks in-line.
    #[cfg(all(test, target_os = "linux"))]
    pub async fn send_all(
        &self,
        fd: Arc<OwnedFd>,
        data: &[u8],
        zc_enabled: bool,
    ) -> io::Result<()> {
        let shard_idx = select_round_robin_shard(&self.next_shard, self.shards.len());
        let mut off = 0usize;
        while off < data.len() {
            let end = (off + URING_SLAB_BUF_SIZE).min(data.len());
            let mut chunk = data[off..end].to_vec();
            loop {
                match self
                    .try_send_chunk(shard_idx, Arc::clone(&fd), chunk, zc_enabled)
                    .await
                {
                    SendAttempt::SentViaUring(Ok(n)) => {
                        off += n.max(1).min(end - off);
                        break;
                    }
                    SendAttempt::SentViaUring(Err(e)) => return Err(e),
                    SendAttempt::FullFallback(returned) => {
                        chunk = returned;
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        if self.shutting_down.swap(true, Ordering::AcqRel) {
            return;
        }
        self.available.store(false, Ordering::Release);
        for s in &self.shards {
            let _ = s.push(ShardCmd::Shutdown);
        }
        for s in &self.shards {
            if let Ok(mut guard) = s.thread.lock()
                && let Some(handle) = guard.take()
            {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for Core7UringPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(target_os = "linux")]
struct SlotState {
    pin_count: u32,
    fd_keep: Option<Arc<OwnedFd>>,
}

#[cfg(target_os = "linux")]
struct ConnEntry {
    fd: Arc<OwnedFd>,
    tx: mpsc::UnboundedSender<RecvItem>,
    state: ConnRecvState,
    active_sqe_id: Option<u64>,
    enqueued_enobufs: bool,
    enqueued_rearm: bool,
}

#[cfg(target_os = "linux")]
enum SendKind {
    SendZc {
        tx: Option<oneshot::Sender<SendAttempt>>,
        offset: usize,
        len: usize,
    },
    SendReg {
        tx: Option<oneshot::Sender<SendAttempt>>,
        offset: usize,
        len: usize,
    },
}

#[cfg(target_os = "linux")]
struct InFlightSend {
    slot: u32,
    _fd: Arc<OwnedFd>,
    kind: SendKind,
}

#[cfg(target_os = "linux")]
enum SqTag {
    Recv { conn_id: u64 },
    Send { send_id: u64 },
}

#[cfg(target_os = "linux")]
fn alloc_sqe_id(next: &mut u64) -> u64 {
    let mut id = *next;
    if id == EVENTFD_TAG || id >= CANCEL_TAG - 1 {
        id = 1;
    }
    *next = id + 1;
    id
}

#[cfg(target_os = "linux")]
fn pin_slot(slot: u32, fd: &Arc<OwnedFd>, slots: &mut [SlotState], metrics: &UringMetrics) {
    let st = &mut slots[slot as usize];
    if st.pin_count == 0 {
        st.fd_keep = Some(Arc::clone(fd));
        metrics.active_pinned_slots.fetch_add(1, Ordering::Relaxed);
    }
    st.pin_count += 1;
}

#[cfg(target_os = "linux")]
fn unpin_slot(
    slot: u32,
    slots: &mut [SlotState],
    free_slots: &mut Vec<u32>,
    free_send_slots: &AtomicUsize,
    metrics: &UringMetrics,
) {
    let st = &mut slots[slot as usize];
    if st.pin_count == 0 {
        return;
    }
    st.pin_count -= 1;
    if st.pin_count == 0 {
        st.fd_keep = None;
        free_slots.push(slot);
        free_send_slots.fetch_add(1, Ordering::AcqRel);
        metrics.active_pinned_slots.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(target_os = "linux")]
fn submit_multishot_recv(
    raw: *mut Core7UringShardRaw,
    conn_id: u64,
    entry: &mut ConnEntry,
    next_sqe_id: &mut u64,
    sq_tags: &mut HashMap<u64, SqTag>,
) -> i32 {
    if entry.state.closed || entry.state.armed || entry.state.cancelling_for_fairness {
        return 0;
    }
    let sid = alloc_sqe_id(next_sqe_id);
    let mut rc = unsafe {
        core7_uring_prep_recv_multishot_pbuf(raw, entry.fd.as_raw_fd(), PBUF_BGID, sid)
    };
    if rc == -libc::EAGAIN {
        let _ = unsafe { core7_uring_submit(raw) };
        rc = unsafe {
            core7_uring_prep_recv_multishot_pbuf(raw, entry.fd.as_raw_fd(), PBUF_BGID, sid)
        };
    }
    if rc == 0 {
        entry.state.mark_armed();
        entry.active_sqe_id = Some(sid);
        entry.enqueued_enobufs = false;
        entry.enqueued_rearm = false;
        sq_tags.insert(sid, SqTag::Recv { conn_id });
    }
    rc
}

#[cfg(target_os = "linux")]
fn queue_or_submit_cancel(
    raw: *mut Core7UringShardRaw,
    target_sid: u64,
    cancel_queue: &mut VecDeque<u64>,
) {
    let mut rc = unsafe { core7_uring_prep_cancel(raw, target_sid, CANCEL_TAG) };
    if rc == -libc::EAGAIN {
        let _ = unsafe { core7_uring_submit(raw) };
        rc = unsafe { core7_uring_prep_cancel(raw, target_sid, CANCEL_TAG) };
    }
    if rc == -libc::EAGAIN {
        cancel_queue.push_back(target_sid);
    }
}

#[cfg(target_os = "linux")]
fn drain_cancel_queue(raw: *mut Core7UringShardRaw, cancel_queue: &mut VecDeque<u64>) {
    let mut attempts = cancel_queue.len();
    while attempts > 0 {
        attempts -= 1;
        let Some(target_sid) = cancel_queue.pop_front() else {
            break;
        };
        let mut rc = unsafe { core7_uring_prep_cancel(raw, target_sid, CANCEL_TAG) };
        if rc == -libc::EAGAIN {
            let _ = unsafe { core7_uring_submit(raw) };
            rc = unsafe { core7_uring_prep_cancel(raw, target_sid, CANCEL_TAG) };
        }
        if rc == -libc::EAGAIN {
            cancel_queue.push_front(target_sid);
            break;
        }
    }
}

#[cfg(target_os = "linux")]
fn drain_pending_rearms(
    raw: *mut Core7UringShardRaw,
    conns: &mut HashMap<u64, ConnEntry>,
    enobufs_waiters: &mut VecDeque<u64>,
    rearm_queue: &mut VecDeque<u64>,
    free_pbufs: usize,
    next_sqe_id: &mut u64,
    sq_tags: &mut HashMap<u64, SqTag>,
) {
    let mut enobufs_budget = free_pbufs;
    let mut attempts = enobufs_waiters.len();
    while attempts > 0 && enobufs_budget > 0 {
        attempts -= 1;
        let Some(cid) = enobufs_waiters.pop_front() else {
            break;
        };
        let Some(entry) = conns.get_mut(&cid) else {
            continue;
        };
        entry.enqueued_enobufs = false;
        if entry.state.closed || entry.state.armed || entry.state.cancelling_for_fairness {
            continue;
        }
        if entry.state.inflight >= entry.state.max_inflight {
            continue;
        }
        enobufs_budget -= 1;
        let rc = submit_multishot_recv(raw, cid, entry, next_sqe_id, sq_tags);
        if rc == -libc::EAGAIN {
            entry.enqueued_enobufs = true;
            enobufs_waiters.push_front(cid);
            break;
        } else if rc < 0 {
            entry.state.mark_closed();
            let _ = entry
                .tx
                .send(RecvItem::Err(io::Error::from_raw_os_error(-rc)));
        }
    }

    let mut r_attempts = rearm_queue.len();
    while r_attempts > 0 {
        r_attempts -= 1;
        let Some(cid) = rearm_queue.pop_front() else {
            break;
        };
        let Some(entry) = conns.get_mut(&cid) else {
            continue;
        };
        entry.enqueued_rearm = false;
        if entry.state.closed || entry.state.armed || entry.state.cancelling_for_fairness {
            continue;
        }
        if entry.state.inflight >= entry.state.max_inflight {
            continue;
        }
        let rc = submit_multishot_recv(raw, cid, entry, next_sqe_id, sq_tags);
        if rc == -libc::EAGAIN {
            entry.enqueued_rearm = true;
            rearm_queue.push_front(cid);
            break;
        } else if rc < 0 {
            entry.state.mark_closed();
            let _ = entry
                .tx
                .send(RecvItem::Err(io::Error::from_raw_os_error(-rc)));
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_shard_thread(
    cfg: UringPoolConfig,
    pbuf_region: Arc<MmapRegion>,
    event_fd: OwnedFd,
    queue: Arc<Mutex<VecDeque<ShardCmd>>>,
    wakeup_pending: Arc<AtomicBool>,
    free_send_slots: Arc<AtomicUsize>,
    active_conns: Arc<AtomicU64>,
    arena: Option<Arc<ArenaView>>,
    metrics: Arc<UringMetrics>,
    available: Arc<AtomicBool>,
    init_tx: std::sync::mpsc::SyncSender<Result<(u32, bool, bool)>>,
    weak_rx: std::sync::mpsc::Receiver<Weak<ShardHandle>>,
) {
    let mut flags_used = 0u32;
    let raw = unsafe {
        core7_uring_shard_create_v2(
            cfg.ring_entries,
            cfg.send_slots_per_shard,
            URING_SLAB_BUF_SIZE as u32,
            pbuf_region.as_mut_ptr(),
            cfg.pbuf_count_per_shard,
            cfg.pbuf_size,
            PBUF_BGID,
            &mut flags_used,
        )
    };
    if raw.is_null() {
        let _ = init_tx.send(Err(anyhow::anyhow!("core7_uring_shard_create_v2 failed")));
        return;
    }
    let bufs_registered = unsafe { core7_uring_shard_bufs_registered(raw) != 0 };
    let pbuf_enabled = unsafe { core7_uring_pbuf_enabled(raw) != 0 };
    let _ = init_tx.send(Ok((flags_used, bufs_registered, pbuf_enabled)));
    let Ok(shard_weak) = weak_rx.recv() else {
        unsafe { core7_uring_shard_destroy_v2(raw) };
        return;
    };

    let buf_count = cfg.send_slots_per_shard;
    let mut free_slots: Vec<u32> = (0..buf_count).rev().collect();
    let mut slots: Vec<SlotState> = (0..buf_count)
        .map(|_| SlotState {
            pin_count: 0,
            fd_keep: None,
        })
        .collect();
    let mut conns: HashMap<u64, ConnEntry> = HashMap::new();
    let mut sends: HashMap<u64, InFlightSend> = HashMap::new();
    let mut sq_tags: HashMap<u64, SqTag> = HashMap::new();
    let mut enobufs_waiters: VecDeque<u64> = VecDeque::new();
    let mut rearm_queue: VecDeque<u64> = VecDeque::new();
    let mut next_sqe_id: u64 = 1;
    let mut cqe_buf = vec![Core7UringCqe::default(); 256];
    let mut cancel_queue: VecDeque<u64> = VecDeque::new();
    let mut shard_inflight: usize = 0;
    let mut shutting_down = false;
    let mut fatal_errors = 0u32;

    let mut poll_armed = unsafe {
        core7_uring_prep_poll_in(raw, event_fd.as_raw_fd(), EVENTFD_TAG) == 0
    };
    let _ = unsafe { core7_uring_submit(raw) };

    loop {
        if shutting_down && sends.is_empty() && sq_tags.is_empty() && cancel_queue.is_empty() {
            break;
        }

        drain_cancel_queue(raw, &mut cancel_queue);

        // Re-arm eventfd poll BEFORE clearing wakeup_pending so no producer signal is lost.
        if !poll_armed && !shutting_down {
            let mut ebuf = [0u8; 8];
            while unsafe {
                libc::read(event_fd.as_raw_fd(), ebuf.as_mut_ptr() as *mut _, ebuf.len())
            } > 0
            {}
            let mut rc = unsafe { core7_uring_prep_poll_in(raw, event_fd.as_raw_fd(), EVENTFD_TAG) };
            if rc == -libc::EAGAIN {
                let _ = unsafe { core7_uring_submit(raw) };
                rc = unsafe { core7_uring_prep_poll_in(raw, event_fd.as_raw_fd(), EVENTFD_TAG) };
            }
            poll_armed = rc == 0;
        }

        // Clear wakeup flag inside queue lock BEFORE draining so producers cannot lose a wakeup on ARM64.
        let drained: Vec<ShardCmd> = queue
            .lock()
            .map(|mut q| {
                wakeup_pending.store(false, Ordering::SeqCst);
                q.drain(..).collect()
            })
            .unwrap_or_default();

        for cmd in drained {
            match cmd {
                ShardCmd::RegisterConn { conn_id, fd, tx } => {
                    if shutting_down {
                        let _ = tx.send(RecvItem::Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "io_uring shutting down",
                        )));
                        continue;
                    }
                    let mut entry = ConnEntry {
                        fd,
                        tx,
                        state: ConnRecvState::new(cfg.max_inflight_recv_per_conn),
                        active_sqe_id: None,
                        enqueued_enobufs: false,
                        enqueued_rearm: false,
                    };
                    let rc = submit_multishot_recv(raw, conn_id, &mut entry, &mut next_sqe_id, &mut sq_tags);
                    if rc == -libc::EAGAIN {
                        entry.enqueued_rearm = true;
                        rearm_queue.push_back(conn_id);
                    } else if rc < 0 {
                        entry.state.mark_closed();
                        let _ = entry
                            .tx
                            .send(RecvItem::Err(io::Error::from_raw_os_error(-rc)));
                    }
                    conns.insert(conn_id, entry);
                    active_conns.store(conns.len() as u64, Ordering::Relaxed);
                }
                ShardCmd::UnregisterConn { conn_id } => {
                    if let Some(mut entry) = conns.remove(&conn_id) {
                        entry.state.mark_closed();
                        if let Some(sid) = entry.active_sqe_id.take() {
                            queue_or_submit_cancel(raw, sid, &mut cancel_queue);
                        }
                    }
                    active_conns.store(conns.len() as u64, Ordering::Relaxed);
                }
                ShardCmd::ReturnBuf { conn_id, buf_id } => {
                    unsafe { core7_uring_pbuf_return(raw, buf_id) };
                    shard_inflight = shard_inflight.saturating_sub(1);
                    metrics.pbuf_bufs_inflight.fetch_sub(1, Ordering::Relaxed);
                    if let Some(entry) = conns.get_mut(&conn_id)
                        && entry.state.on_buf_returned() == RecvAction::Rearm
                        && !entry.enqueued_rearm
                        && !entry.enqueued_enobufs
                    {
                        entry.enqueued_rearm = true;
                        rearm_queue.push_back(conn_id);
                    }
                    let free_pbufs = (cfg.pbuf_count_per_shard as usize).saturating_sub(shard_inflight);
                    drain_pending_rearms(
                        raw,
                        &mut conns,
                        &mut enobufs_waiters,
                        &mut rearm_queue,
                        free_pbufs,
                        &mut next_sqe_id,
                        &mut sq_tags,
                    );
                }
                ShardCmd::Send {
                    op_id: _,
                    fd,
                    data,
                    zc_enabled,
                    tx,
                } => {
                    if shutting_down {
                        free_send_slots.fetch_add(1, Ordering::AcqRel);
                        let _ = tx.send(SendAttempt::FullFallback(data));
                        continue;
                    }
                    let Some(slot) = free_slots.pop() else {
                        free_send_slots.fetch_add(1, Ordering::AcqRel);
                        let _ = tx.send(SendAttempt::FullFallback(data));
                        continue;
                    };
                    let n = data.len().min(URING_SLAB_BUF_SIZE);
                    let ptr = unsafe { core7_uring_shard_buf_ptr(raw, slot) };
                    unsafe {
                        std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, n);
                    }
                    let use_zc = should_use_send_zc(zc_enabled, n);
                    let sid = alloc_sqe_id(&mut next_sqe_id);
                    let mut rc = if use_zc {
                        unsafe {
                            core7_uring_prep_send_zc_fixed(raw, fd.as_raw_fd(), slot, 0, n as u32, sid)
                        }
                    } else {
                        unsafe {
                            core7_uring_prep_send(raw, fd.as_raw_fd(), slot, 0, n as u32, sid)
                        }
                    };
                    if rc == -libc::EAGAIN {
                        let _ = unsafe { core7_uring_submit(raw) };
                        rc = if use_zc {
                            unsafe {
                                core7_uring_prep_send_zc_fixed(
                                    raw,
                                    fd.as_raw_fd(),
                                    slot,
                                    0,
                                    n as u32,
                                    sid,
                                )
                            }
                        } else {
                            unsafe {
                                core7_uring_prep_send(raw, fd.as_raw_fd(), slot, 0, n as u32, sid)
                            }
                        };
                    }
                    if rc != 0 {
                        free_slots.push(slot);
                        free_send_slots.fetch_add(1, Ordering::AcqRel);
                        let _ = tx.send(SendAttempt::FullFallback(data));
                        continue;
                    }
                    pin_slot(slot, &fd, &mut slots, &metrics);
                    let kind = if use_zc {
                        SendKind::SendZc {
                            tx: Some(tx),
                            offset: 0,
                            len: n,
                        }
                    } else {
                        SendKind::SendReg {
                            tx: Some(tx),
                            offset: 0,
                            len: n,
                        }
                    };
                    sends.insert(sid, InFlightSend { slot, _fd: fd, kind });
                    sq_tags.insert(sid, SqTag::Send { send_id: sid });
                }
                ShardCmd::Shutdown => {
                    shutting_down = true;
                    for (_, mut entry) in conns.drain() {
                        entry.state.mark_closed();
                        if let Some(sid) = entry.active_sqe_id.take() {
                            queue_or_submit_cancel(raw, sid, &mut cancel_queue);
                        }
                    }
                    active_conns.store(0, Ordering::Relaxed);
                }
            }
        }

        let free_pbufs = (cfg.pbuf_count_per_shard as usize).saturating_sub(shard_inflight);
        drain_pending_rearms(
            raw,
            &mut conns,
            &mut enobufs_waiters,
            &mut rearm_queue,
            free_pbufs,
            &mut next_sqe_id,
            &mut sq_tags,
        );
        drain_cancel_queue(raw, &mut cancel_queue);

        let has_queued = queue.lock().is_ok_and(|q| !q.is_empty());
        let timeout_ms = if has_queued || !cancel_queue.is_empty() || (!poll_armed && !shutting_down) {
            0
        } else if shutting_down {
            50
        } else {
            250
        };
        let n_cqe = unsafe {
            core7_uring_wait_and_drain(raw, timeout_ms, cqe_buf.as_mut_ptr(), cqe_buf.len() as u32)
        };
        if n_cqe < 0 {
            fatal_errors = fatal_errors.saturating_add(1);
            if fatal_errors >= 8 {
                available.store(false, Ordering::Release);
                break;
            }
            continue;
        }
        fatal_errors = 0;

        for cqe in &cqe_buf[..n_cqe as usize] {
            let sid = cqe.user_data;
            if sid == EVENTFD_TAG {
                poll_armed = false;
                let mut ebuf = [0u8; 8];
                while unsafe {
                    libc::read(event_fd.as_raw_fd(), ebuf.as_mut_ptr() as *mut _, ebuf.len())
                } > 0
                {}
                continue;
            }
            if sid == CANCEL_TAG {
                continue;
            }

            let is_notif = (cqe.flags & IORING_CQE_F_NOTIF) != 0;
            let has_more = (cqe.flags & IORING_CQE_F_MORE) != 0;
            let has_buf = (cqe.flags & IORING_CQE_F_BUFFER) != 0;
            let buf_id = (cqe.flags >> IORING_CQE_BUFFER_SHIFT) as u16;

            let tag = if has_more || is_notif {
                sq_tags.get(&sid).map(|t| match t {
                    SqTag::Recv { conn_id } => SqTag::Recv { conn_id: *conn_id },
                    SqTag::Send { send_id } => SqTag::Send { send_id: *send_id },
                })
            } else {
                sq_tags.remove(&sid)
            };

            let Some(tag) = tag else {
                if has_buf {
                    unsafe { core7_uring_pbuf_return(raw, buf_id) };
                }
                continue;
            };

            match tag {
                SqTag::Recv { conn_id } => {
                    if cqe.res > 0 {
                        let Some(entry) = conns.get_mut(&conn_id) else {
                            if has_buf {
                                unsafe { core7_uring_pbuf_return(raw, buf_id) };
                            }
                            continue;
                        };
                        if !has_more {
                            entry.active_sqe_id = None;
                        }
                        if !has_buf {
                            continue;
                        }
                        let n = (cqe.res as usize).min(cfg.pbuf_size as usize);
                        shard_inflight += 1;
                        metrics.pbuf_bufs_inflight.fetch_add(1, Ordering::Relaxed);
                        metrics.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if let Some(a) = &arena {
                            a.add_uring_stats(0, 0, 0, n as u64);
                        }
                        let chunk = PbufChunk {
                            region: Arc::clone(&pbuf_region),
                            offset: (buf_id as usize) * (cfg.pbuf_size as usize),
                            len: n,
                            buf_id,
                            conn_id,
                            shard: shard_weak.clone(),
                        };
                        if entry.tx.send(RecvItem::Data(chunk)).is_err() {
                            entry.state.mark_closed();
                            if has_more {
                                queue_or_submit_cancel(raw, sid, &mut cancel_queue);
                            }
                            continue;
                        }
                        match entry.state.on_data_received(has_more) {
                            RecvAction::PauseCancelActive => {
                                queue_or_submit_cancel(raw, sid, &mut cancel_queue);
                            }
                            RecvAction::Rearm => {
                                if !entry.enqueued_rearm && !entry.enqueued_enobufs {
                                    entry.enqueued_rearm = true;
                                    rearm_queue.push_back(conn_id);
                                }
                            }
                            RecvAction::None
                            | RecvAction::PauseWaitBuffers
                            | RecvAction::WaitForBuffer => {}
                        }
                    } else {
                        // CRITICAL: Always recycle IORING_CQE_F_BUFFER on res <= 0.
                        if has_buf {
                            unsafe { core7_uring_pbuf_return(raw, buf_id) };
                        }
                        let Some(entry) = conns.get_mut(&conn_id) else {
                            continue;
                        };
                        if !has_more {
                            entry.active_sqe_id = None;
                        }
                        match entry.state.on_cqe_terminated(cqe.res) {
                            RecvCqeOutcome::WaitEnobufs => {
                                metrics.pbuf_enobufs.fetch_add(1, Ordering::Relaxed);
                                if !entry.enqueued_enobufs {
                                    entry.enqueued_enobufs = true;
                                    enobufs_waiters.push_back(conn_id);
                                }
                            }
                            RecvCqeOutcome::CancelledRearm => {
                                if !entry.enqueued_rearm && !entry.enqueued_enobufs {
                                    entry.enqueued_rearm = true;
                                    rearm_queue.push_back(conn_id);
                                }
                            }
                            RecvCqeOutcome::CancelledNoop => {}
                            RecvCqeOutcome::Eof => {
                                let _ = entry.tx.send(RecvItem::Eof);
                            }
                            RecvCqeOutcome::Error(errno) => {
                                let _ = entry
                                    .tx
                                    .send(RecvItem::Err(io::Error::from_raw_os_error(errno)));
                            }
                        }
                    }
                }
                SqTag::Send { send_id } => {
                    if is_notif {
                        if let Some(op) = sends.remove(&send_id) {
                            sq_tags.remove(&send_id);
                            unpin_slot(
                                op.slot,
                                &mut slots,
                                &mut free_slots,
                                &free_send_slots,
                                &metrics,
                            );
                        }
                        continue;
                    }
                    let Some(mut op) = sends.remove(&send_id) else {
                        continue;
                    };
                    let hold_notif = has_more;
                    let mut retry_reg = false;
                    match &mut op.kind {
                        SendKind::SendZc { tx, offset, len } => {
                            if cqe.res > 0 {
                                let sent = cqe.res as usize;
                                *offset = (*offset + sent).min(*len);
                                metrics.zc_tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                metrics.zc_sends.fetch_add(1, Ordering::Relaxed);
                                if let Some(a) = &arena {
                                    a.add_uring_stats(sent as u64, 1, 0, 0);
                                }
                                if let Some(sender) = tx.take() {
                                    let _ = sender.send(SendAttempt::SentViaUring(Ok(*offset)));
                                }
                            } else if !hold_notif
                                && (cqe.res == -libc::EOPNOTSUPP || cqe.res == -libc::EINVAL)
                                && *offset < *len
                            {
                                retry_reg = true;
                            } else if let Some(sender) = tx.take() {
                                let err = if cqe.res == 0 {
                                    io::Error::new(io::ErrorKind::WriteZero, "send_zc returned 0")
                                } else {
                                    io::Error::from_raw_os_error(-cqe.res)
                                };
                                let _ = sender.send(SendAttempt::SentViaUring(Err(err)));
                            }
                        }
                        SendKind::SendReg { tx, offset, len } => {
                            if cqe.res > 0 {
                                let sent = cqe.res as usize;
                                *offset = (*offset + sent).min(*len);
                                metrics.regular_sends.fetch_add(1, Ordering::Relaxed);
                                if let Some(a) = &arena {
                                    a.add_uring_stats(0, 0, 1, 0);
                                }
                                if let Some(sender) = tx.take() {
                                    let _ = sender.send(SendAttempt::SentViaUring(Ok(*offset)));
                                }
                            } else if let Some(sender) = tx.take() {
                                let err = if cqe.res == 0 {
                                    io::Error::new(io::ErrorKind::WriteZero, "send returned 0")
                                } else {
                                    io::Error::from_raw_os_error(-cqe.res)
                                };
                                let _ = sender.send(SendAttempt::SentViaUring(Err(err)));
                            }
                        }
                    }

                    if retry_reg {
                        let (tx, offset, len) = match op.kind {
                            SendKind::SendZc { tx, offset, len } => (tx, offset, len),
                            SendKind::SendReg { tx, offset, len } => (tx, offset, len),
                        };
                        let retry_sid = alloc_sqe_id(&mut next_sqe_id);
                        let mut rc = unsafe {
                            core7_uring_prep_send(
                                raw,
                                op._fd.as_raw_fd(),
                                op.slot,
                                offset as u32,
                                (len - offset) as u32,
                                retry_sid,
                            )
                        };
                        if rc == -libc::EAGAIN {
                            let _ = unsafe { core7_uring_submit(raw) };
                            rc = unsafe {
                                core7_uring_prep_send(
                                    raw,
                                    op._fd.as_raw_fd(),
                                    op.slot,
                                    offset as u32,
                                    (len - offset) as u32,
                                    retry_sid,
                                )
                            };
                        }
                        if rc == 0 {
                            sends.insert(
                                retry_sid,
                                InFlightSend {
                                    slot: op.slot,
                                    _fd: op._fd,
                                    kind: SendKind::SendReg { tx, offset, len },
                                },
                            );
                            sq_tags.insert(retry_sid, SqTag::Send { send_id: retry_sid });
                        } else {
                            if let Some(sender) = tx {
                                let _ = sender.send(SendAttempt::SentViaUring(Err(
                                    io::Error::from_raw_os_error(-rc),
                                )));
                            }
                            unpin_slot(
                                op.slot,
                                &mut slots,
                                &mut free_slots,
                                &free_send_slots,
                                &metrics,
                            );
                        }
                    } else if hold_notif {
                        sends.insert(send_id, op);
                    } else {
                        unpin_slot(
                            op.slot,
                            &mut slots,
                            &mut free_slots,
                            &free_send_slots,
                            &metrics,
                        );
                    }
                }
            }
        }

        let free_pbufs = (cfg.pbuf_count_per_shard as usize).saturating_sub(shard_inflight);
        drain_pending_rearms(
            raw,
            &mut conns,
            &mut enobufs_waiters,
            &mut rearm_queue,
            free_pbufs,
            &mut next_sqe_id,
            &mut sq_tags,
        );
        drain_cancel_queue(raw, &mut cancel_queue);
        let _ = unsafe { core7_uring_submit(raw) };
    }

    // Release any leftover send slot reservations on abnormal exit.
    for (_, op) in sends.drain() {
        unpin_slot(
            op.slot,
            &mut slots,
            &mut free_slots,
            &free_send_slots,
            &metrics,
        );
    }
    unsafe { core7_uring_shard_destroy_v2(raw) };
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (c, (s, _)) = tokio::try_join!(TcpStream::connect(addr), l.accept()).unwrap();
        let _ = c.set_nodelay(true);
        let _ = s.set_nodelay(true);
        (c, s)
    }

    #[tokio::test]
    async fn uring_zc_bulk_16mib_sha256_integrity() {
        let pool = Core7UringPool::new(2, Some(4096), None).expect("init Core7UringPool v2");
        let (tx_sock, mut rx_sock) = tcp_pair().await;
        let zc_ok = Core7UringPool::enable_zerocopy(tx_sock.as_raw_fd());
        let tx_fd = Core7UringPool::dup_fd(tx_sock.as_raw_fd()).unwrap();

        let total = 16 * 1024 * 1024usize;
        let payload: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(131) ^ 0x5A) as u8).collect();
        let expected = payload.clone();

        let rx_task = tokio::spawn(async move {
            let mut got = Vec::with_capacity(total);
            rx_sock.read_to_end(&mut got).await.unwrap();
            got
        });

        pool.send_all(Arc::clone(&tx_fd), &payload, zc_ok)
            .await
            .expect("uring send_all 16 MiB");
        drop(tx_fd);
        drop(tx_sock);

        let got = tokio::time::timeout(Duration::from_secs(20), rx_task)
            .await
            .expect("recv timeout")
            .unwrap();
        assert_eq!(got.len(), total);
        assert_eq!(got, expected);

        tokio::time::sleep(Duration::from_millis(50)).await;
        let m = pool.metrics_snapshot();
        if zc_ok {
            assert!(m.zc_tx_bytes >= total as u64, "expected zc_tx_bytes >= {total}, got {m:?}");
            assert!(m.zc_sends > 0);
        } else {
            assert!(m.regular_sends > 0);
        }
        assert_eq!(m.active_pinned_slots, 0, "expected all slab slots unpinned, got {m:?}");
        pool.shutdown();
    }

    #[tokio::test]
    async fn uring_small_packets_use_regular_send() {
        let pool = Core7UringPool::new(1, Some(4096), None).expect("init Core7UringPool v2");
        let (tx_sock, mut rx_sock) = tcp_pair().await;
        let zc_ok = Core7UringPool::enable_zerocopy(tx_sock.as_raw_fd());
        let tx_fd = Core7UringPool::dup_fd(tx_sock.as_raw_fd()).unwrap();

        let small = vec![0x77u8; 4096];
        let mut expected = Vec::new();
        for _ in 0..8 {
            expected.extend_from_slice(&small);
            pool.send_all(Arc::clone(&tx_fd), &small, zc_ok)
                .await
                .unwrap();
        }
        drop(tx_fd);
        drop(tx_sock);

        let mut got = Vec::new();
        rx_sock.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expected);

        let m = pool.metrics_snapshot();
        assert_eq!(m.zc_sends, 0, "small 4 KiB packets must skip SEND_ZC: {m:?}");
        assert!(m.regular_sends >= 8, "expected >= 8 regular sends: {m:?}");
        assert_eq!(m.active_pinned_slots, 0);
        pool.shutdown();
    }

    #[tokio::test]
    async fn uring_concurrent_streams_and_midflight_cancel_drain_safely() {
        let pool = Core7UringPool::new(2, Some(1024), None).expect("init Core7UringPool v2");

        let (peer_a, sock_a) = tcp_pair().await;
        let recv_fd = Core7UringPool::dup_fd(sock_a.as_raw_fd()).unwrap();
        let mut uconn = pool.register_conn(recv_fd).unwrap();
        let timed = tokio::time::timeout(Duration::from_millis(50), uconn.rx.recv()).await;
        assert!(timed.is_err(), "expected recv timeout triggering cancel");
        drop(uconn);
        drop(peer_a);
        drop(sock_a);

        let mut tasks = Vec::new();
        for i in 0..12usize {
            let p = Arc::clone(&pool);
            tasks.push(tokio::spawn(async move {
                let (tx_s, mut rx_s) = tcp_pair().await;
                let zc = Core7UringPool::enable_zerocopy(tx_s.as_raw_fd());
                let fd = Core7UringPool::dup_fd(tx_s.as_raw_fd()).unwrap();
                let data: Vec<u8> = (0usize..(1024 * 1024))
                    .map(|j| ((j.wrapping_mul(19) ^ i) & 0xff) as u8)
                    .collect();
                let exp = data.clone();
                let reader = tokio::spawn(async move {
                    let mut got = Vec::with_capacity(1024 * 1024);
                    rx_s.read_to_end(&mut got).await.unwrap();
                    got
                });
                p.send_all(fd, &data, zc).await.unwrap();
                drop(tx_s);
                let got = reader.await.unwrap();
                assert_eq!(got, exp);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        for _ in 0..50 {
            if pool.metrics_snapshot().active_pinned_slots == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            pool.metrics_snapshot().active_pinned_slots,
            0,
            "slab leak after concurrent SEND_ZC + cancel: {:?}",
            pool.metrics_snapshot()
        );
        pool.shutdown();
    }

    #[tokio::test]
    async fn uring_2000_idle_keepalive_plus_active_streams_no_stall() {
        let pool = Core7UringPool::new(4, Some(4096), None).expect("init Core7UringPool v2");
        let mut idle_handles = Vec::with_capacity(2000);
        let mut idle_socks = Vec::with_capacity(2000);
        for _ in 0..2000 {
            let (s1, s2) = std::os::unix::net::UnixStream::pair().unwrap();
            let fd = Core7UringPool::dup_fd(s1.as_raw_fd()).unwrap();
            idle_handles.push(pool.register_conn(fd).unwrap());
            idle_socks.push((s1, s2));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let m0 = pool.metrics_snapshot();
        assert_eq!(m0.pbuf_bufs_inflight, 0, "idle sockets must hold 0 pbufs: {m0:?}");

        let mut tasks = Vec::new();
        for i in 0..20usize {
            let p = Arc::clone(&pool);
            tasks.push(tokio::spawn(async move {
                let (mut writer, reader) = tcp_pair().await;
                let fd = Core7UringPool::dup_fd(reader.as_raw_fd()).unwrap();
                let mut uconn = p.register_conn(fd).unwrap();
                let payload = vec![(i as u8).wrapping_add(1); 64 * 1024];
                let exp = payload.clone();
                let w = tokio::spawn(async move {
                    writer.write_all(&payload).await.unwrap();
                    let _ = writer.shutdown().await;
                });
                let mut got = Vec::with_capacity(exp.len());
                while let Some(item) = tokio::time::timeout(Duration::from_secs(10), uconn.rx.recv())
                    .await
                    .expect("active stream stalled under 2000 idle sockets")
                {
                    match item {
                        RecvItem::Data(chunk) => got.extend_from_slice(&chunk),
                        RecvItem::Eof => break,
                        RecvItem::Err(e) => panic!("recv err: {e}"),
                    }
                }
                w.await.unwrap();
                assert_eq!(got, exp);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        drop(idle_handles);
        drop(idle_socks);
        for _ in 0..50 {
            let m = pool.metrics_snapshot();
            if m.active_pinned_slots == 0 && m.pbuf_bufs_inflight == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let m1 = pool.metrics_snapshot();
        assert_eq!(m1.active_pinned_slots, 0, "{m1:?}");
        assert_eq!(m1.pbuf_bufs_inflight, 0, "{m1:?}");
        pool.shutdown();
    }

    #[tokio::test]
    async fn uring_enobufs_recovery_and_sha256_integrity() {
        let cfg = UringPoolConfig {
            shards: 1,
            send_slots_per_shard: 4,
            pbuf_count_per_shard: 8,
            pbuf_size: 16 * 1024,
            ring_entries: 256,
            max_inflight_recv_per_conn: 4,
        };
        let pool = Core7UringPool::with_config(cfg, None).expect("init tiny pbuf pool");
        let mut streams = Vec::new();
        for i in 0..16usize {
            let (mut writer, reader) = tcp_pair().await;
            let fd = Core7UringPool::dup_fd(reader.as_raw_fd()).unwrap();
            let uconn = pool.register_conn(fd).unwrap();
            let payload: Vec<u8> = (0usize..(32 * 1024))
                .map(|j| ((j.wrapping_mul(31) ^ i) & 0xff) as u8)
                .collect();
            let exp = payload.clone();
            tokio::spawn(async move {
                writer.write_all(&payload).await.unwrap();
                let _ = writer.shutdown().await;
            });
            streams.push((uconn, exp, reader));
        }

        // Hold initial chunks across streams briefly to exhaust the 8-buffer ring.
        let mut held = Vec::new();
        let mut collected: Vec<Vec<u8>> = vec![Vec::new(); 16];
        for i in 0..8 {
            if let Ok(Some(RecvItem::Data(chunk))) =
                tokio::time::timeout(Duration::from_secs(5), streams[i].0.rx.recv()).await
            {
                collected[i].extend_from_slice(&chunk);
                held.push(chunk);
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        drop(held);

        for (i, (uconn, exp, _reader)) in streams.iter_mut().enumerate() {
            while let Ok(Some(item)) =
                tokio::time::timeout(Duration::from_secs(10), uconn.rx.recv()).await
            {
                match item {
                    RecvItem::Data(chunk) => collected[i].extend_from_slice(&chunk),
                    RecvItem::Eof => break,
                    RecvItem::Err(e) => panic!("stream {i} failed under ENOBUFS: {e}"),
                }
            }
            assert_eq!(collected[i], *exp, "stream {i} payload mismatch");
        }
        for _ in 0..50 {
            if pool.metrics_snapshot().pbuf_bufs_inflight == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let m = pool.metrics_snapshot();
        assert!(m.pbuf_enobufs > 0, "expected ENOBUFS to fire with 8 bufs / 16 streams: {m:?}");
        assert_eq!(m.pbuf_bufs_inflight, 0, "pbuf leak after ENOBUFS recovery: {m:?}");
        pool.shutdown();
    }
}
