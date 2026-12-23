//! Dedicated single-issuer Linux 7.x `io_uring` relay pool (`SINGLE_ISSUER | DEFER_TASKRUN` + `SEND_ZC`).
//!
//! Safety invariants:
//! 1. Each `io_uring` shard is created and touched exclusively on its own OS thread.
//! 2. Each in-flight operation holds a dup'd `Arc<OwnedFd>` and a pinned slab slot index.
//! 3. A `SEND_ZC` slab slot (and its `Arc<OwnedFd>`) is ONLY released once both the primary
//!    completion CQE and every `IORING_CQE_F_NOTIF` notification CQE have arrived (`pin_count == 0`).
//! 4. Caller drop sends `ASYNC_CANCEL` to the shard; the shard drains kernel CQEs before freeing.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use anyhow::{Result, bail};
use tokio::sync::oneshot;

use crate::arena::ArenaView;

pub const URING_SLAB_BUF_SIZE: usize = 64 * 1024;
pub const URING_ZC_THRESHOLD: usize = 16 * 1024;

#[cfg(target_os = "linux")]
const IORING_CQE_F_MORE: u32 = 1 << 1;
#[cfg(target_os = "linux")]
const IORING_CQE_F_NOTIF: u32 = 1 << 3;
#[cfg(target_os = "linux")]
const EVENTFD_TAG: u64 = 0;
#[cfg(target_os = "linux")]
const CANCEL_TAG: u64 = u64::MAX;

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
    fn core7_uring_shard_create(
        entries: u32,
        buf_count: u32,
        buf_size: u32,
        flags_out: *mut u32,
    ) -> *mut Core7UringShardRaw;
    fn core7_uring_shard_destroy(s: *mut Core7UringShardRaw);
    fn core7_uring_shard_buf_ptr(s: *mut Core7UringShardRaw, slot: u32) -> *mut u8;
    fn core7_uring_shard_bufs_registered(s: *mut Core7UringShardRaw) -> i32;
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
    fn core7_uring_prep_recv(
        s: *mut Core7UringShardRaw,
        fd: i32,
        slot: u32,
        len: u32,
        user_data: u64,
    ) -> i32;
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

#[derive(Default)]
pub struct UringMetrics {
    pub zc_tx_bytes: AtomicU64,
    pub zc_sends: AtomicU64,
    pub regular_sends: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub active_pinned_slots: AtomicUsize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UringMetricsSnapshot {
    pub zc_tx_bytes: u64,
    pub zc_sends: u64,
    pub regular_sends: u64,
    pub rx_bytes: u64,
    pub active_pinned_slots: usize,
}

enum ShardCmd {
    Send {
        op_id: u64,
        fd: Arc<OwnedFd>,
        data: Vec<u8>,
        zc_enabled: bool,
        tx: oneshot::Sender<io::Result<usize>>,
    },
    Recv {
        op_id: u64,
        fd: Arc<OwnedFd>,
        max_len: usize,
        tx: oneshot::Sender<io::Result<Vec<u8>>>,
    },
    Cancel {
        op_id: u64,
    },
    Shutdown,
}

struct ShardHandle {
    tx: Arc<Mutex<VecDeque<ShardCmd>>>,
    #[cfg(target_os = "linux")]
    event_fd: OwnedFd,
    thread: Mutex<Option<JoinHandle<()>>>,
    flags_used: u32,
    bufs_registered: bool,
}

impl ShardHandle {
    fn push(&self, cmd: ShardCmd) -> bool {
        if let Ok(mut q) = self.tx.lock() {
            q.push_back(cmd);
        } else {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            let one = 1u64.to_ne_bytes();
            let _ = unsafe {
                libc::write(self.event_fd.as_raw_fd(), one.as_ptr() as *const _, one.len())
            };
        }
        true
    }
}

pub struct Core7UringPool {
    shards: Vec<Arc<ShardHandle>>,
    next_op_id: AtomicU64,
    metrics: Arc<UringMetrics>,
    shutting_down: AtomicBool,
}

impl Core7UringPool {
    pub fn enabled() -> bool {
        cfg!(target_os = "linux") && std::env::var("FLIT_DISABLE_URING").as_deref() != Ok("1")
    }

    pub fn new(
        workers: usize,
        mem_mb: Option<u64>,
        arena: Option<Arc<ArenaView>>,
    ) -> Result<Arc<Self>> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (workers, mem_mb, arena);
            bail!("Core7UringPool requires Linux");
        }
        #[cfg(target_os = "linux")]
        {
            let n_shards = workers.clamp(1, 4);
            let buf_count: u32 = if mem_mb.is_some_and(|m| m < 1536) {
                32
            } else {
                128
            };
            let entries: u32 = (buf_count * 4).max(256);
            let metrics = Arc::new(UringMetrics::default());
            let mut shards = Vec::with_capacity(n_shards);

            for idx in 0..n_shards {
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
                let q_thread = Arc::clone(&queue);
                let arena_thread = arena.clone();
                let metrics_thread = Arc::clone(&metrics);
                let (init_tx, init_rx) =
                    std::sync::mpsc::sync_channel::<Result<(u32, bool)>>(1);

                let thread = std::thread::Builder::new()
                    .name(format!("core7-uring-{idx}"))
                    .spawn(move || {
                        run_shard_thread(
                            entries,
                            buf_count,
                            URING_SLAB_BUF_SIZE as u32,
                            efd_thread,
                            q_thread,
                            arena_thread,
                            metrics_thread,
                            init_tx,
                        );
                    })?;

                let (flags_used, bufs_registered) = init_rx
                    .recv()
                    .map_err(|_| anyhow::anyhow!("core7-uring-{idx} exited before init"))??;

                shards.push(Arc::new(ShardHandle {
                    tx: queue,
                    event_fd: efd_owner,
                    thread: Mutex::new(Some(thread)),
                    flags_used,
                    bufs_registered,
                }));
            }

            Ok(Arc::new(Self {
                shards,
                next_op_id: AtomicU64::new(1),
                metrics,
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

    pub fn metrics_snapshot(&self) -> UringMetricsSnapshot {
        UringMetricsSnapshot {
            zc_tx_bytes: self.metrics.zc_tx_bytes.load(Ordering::Relaxed),
            zc_sends: self.metrics.zc_sends.load(Ordering::Relaxed),
            regular_sends: self.metrics.regular_sends.load(Ordering::Relaxed),
            rx_bytes: self.metrics.rx_bytes.load(Ordering::Relaxed),
            active_pinned_slots: self.metrics.active_pinned_slots.load(Ordering::Relaxed),
        }
    }

    pub fn dup_fd(raw_fd: RawFd) -> io::Result<Arc<OwnedFd>> {
        #[cfg(target_os = "linux")]
        {
            let dup = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
            if dup < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Arc::new(unsafe { OwnedFd::from_raw_fd(dup) }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = raw_fd;
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }

    pub fn enable_zerocopy(fd: RawFd) -> bool {
        #[cfg(target_os = "linux")]
        {
            unsafe { core7_uring_set_zerocopy(fd) == 0 }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = fd;
            false
        }
    }

    fn alloc_op_id(&self) -> u64 {
        loop {
            let id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 && id != u64::MAX {
                return id;
            }
        }
    }

    fn shard_for(&self, fd: RawFd) -> &Arc<ShardHandle> {
        let idx = (fd.max(0) as usize) % self.shards.len();
        &self.shards[idx]
    }

    /// Sends an entire slice over `fd` using the shard owning `fd`, splitting into `<= 64 KiB` chunks.
    /// Chunks `>= 16 KiB` use registered `SEND_ZC` when `zc_enabled == true`; smaller chunks use regular `send`.
    pub async fn send_all(
        &self,
        fd: Arc<OwnedFd>,
        data: &[u8],
        zc_enabled: bool,
    ) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + URING_SLAB_BUF_SIZE).min(data.len());
            let chunk = data[offset..end].to_vec();
            let sent = self.send_chunk(Arc::clone(&fd), chunk, zc_enabled).await?;
            if sent == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "uring send returned 0"));
            }
            offset += sent;
        }
        Ok(())
    }

    pub async fn send_chunk(
        &self,
        fd: Arc<OwnedFd>,
        data: Vec<u8>,
        zc_enabled: bool,
    ) -> io::Result<usize> {
        if self.shutting_down.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "uring pool shutting down"));
        }
        if data.is_empty() {
            return Ok(0);
        }
        if data.len() > URING_SLAB_BUF_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "chunk exceeds slab size",
            ));
        }
        let shard = Arc::clone(self.shard_for(fd.as_raw_fd()));
        let op_id = self.alloc_op_id();
        let (tx, rx) = oneshot::channel();
        let mut guard = CancelGuard {
            shard: Arc::clone(&shard),
            op_id,
            active: true,
        };
        if !shard.push(ShardCmd::Send {
            op_id,
            fd,
            data,
            zc_enabled,
            tx,
        }) {
            guard.active = false;
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "uring shard stopped"));
        }
        let res = rx
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "uring shard dropped op"))?;
        guard.active = false;
        res
    }

    pub async fn recv_some(&self, fd: Arc<OwnedFd>, max_len: usize) -> io::Result<Vec<u8>> {
        if self.shutting_down.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "uring pool shutting down"));
        }
        let cap = max_len.clamp(1, URING_SLAB_BUF_SIZE);
        let shard = Arc::clone(self.shard_for(fd.as_raw_fd()));
        let op_id = self.alloc_op_id();
        let (tx, rx) = oneshot::channel();
        let mut guard = CancelGuard {
            shard: Arc::clone(&shard),
            op_id,
            active: true,
        };
        if !shard.push(ShardCmd::Recv {
            op_id,
            fd,
            max_len: cap,
            tx,
        }) {
            guard.active = false;
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "uring shard stopped"));
        }
        let res = rx
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "uring shard dropped op"))?;
        guard.active = false;
        res
    }

    pub fn shutdown(&self) {
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            return;
        }
        for shard in &self.shards {
            let _ = shard.push(ShardCmd::Shutdown);
        }
        for shard in &self.shards {
            if let Ok(mut slot) = shard.thread.lock()
                && let Some(handle) = slot.take()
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

struct CancelGuard {
    shard: Arc<ShardHandle>,
    op_id: u64,
    active: bool,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = self.shard.push(ShardCmd::Cancel { op_id: self.op_id });
        }
    }
}

#[cfg(target_os = "linux")]
struct SlotState {
    pin_count: u32,
    fd: Option<Arc<OwnedFd>>,
}

#[cfg(target_os = "linux")]
enum OpKind {
    SendZc {
        tx: Option<oneshot::Sender<io::Result<usize>>>,
        offset: usize,
        len: usize,
    },
    SendReg {
        tx: Option<oneshot::Sender<io::Result<usize>>>,
        offset: usize,
        len: usize,
    },
    Recv {
        tx: Option<oneshot::Sender<io::Result<Vec<u8>>>>,
    },
}

#[cfg(target_os = "linux")]
struct InFlightOp {
    slot: u32,
    fd: Arc<OwnedFd>,
    kind: OpKind,
    cancelled: bool,
    resubmit_pending: bool,
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_shard_thread(
    entries: u32,
    buf_count: u32,
    buf_size: u32,
    event_fd: OwnedFd,
    queue: Arc<Mutex<VecDeque<ShardCmd>>>,
    arena: Option<Arc<ArenaView>>,
    metrics: Arc<UringMetrics>,
    init_tx: std::sync::mpsc::SyncSender<Result<(u32, bool)>>,
) {
    let mut flags_used = 0u32;
    let raw = unsafe { core7_uring_shard_create(entries, buf_count, buf_size, &mut flags_used) };
    if raw.is_null() {
        let _ = init_tx.send(Err(anyhow::anyhow!("core7_uring_shard_create failed")));
        return;
    }
    let bufs_registered = unsafe { core7_uring_shard_bufs_registered(raw) != 0 };
    let _ = init_tx.send(Ok((flags_used, bufs_registered)));

    let mut free_slots: VecDeque<u32> = (0..buf_count).collect();
    let mut slots: Vec<SlotState> = (0..buf_count)
        .map(|_| SlotState {
            pin_count: 0,
            fd: None,
        })
        .collect();
    // Map kernel user_data -> InFlightOp (each op may have a distinct submission id on partial resubmit).
    let mut ops: HashMap<u64, InFlightOp> = HashMap::new();
    // Map logical caller op_id -> current active kernel submission id (for ASYNC_CANCEL).
    let mut logical_to_sqe: HashMap<u64, u64> = HashMap::new();
    let mut sqe_to_logical: HashMap<u64, u64> = HashMap::new();
    let mut next_sqe_id: u64 = 1;
    let mut pending_cmds: VecDeque<ShardCmd> = VecDeque::new();
    let mut shutting_down = false;
    let mut poll_armed = false;

    let mut cqes = [Core7UringCqe::default(); 64];

    let alloc_sqe_id = |next: &mut u64| -> u64 {
        loop {
            let id = *next;
            *next = next.wrapping_add(1);
            if id != 0 && id != CANCEL_TAG {
                return id;
            }
        }
    };

    let pin_slot = |slot: u32,
                    fd: &Arc<OwnedFd>,
                    slots: &mut [SlotState],
                    metrics: &UringMetrics| {
        let st = &mut slots[slot as usize];
        if st.pin_count == 0 {
            st.fd = Some(Arc::clone(fd));
            metrics.active_pinned_slots.fetch_add(1, Ordering::Relaxed);
        }
        st.pin_count += 1;
    };

    let unpin_slot = |slot: u32,
                      slots: &mut [SlotState],
                      free_slots: &mut VecDeque<u32>,
                      metrics: &UringMetrics| {
        let st = &mut slots[slot as usize];
        debug_assert!(st.pin_count > 0);
        st.pin_count = st.pin_count.saturating_sub(1);
        if st.pin_count == 0 {
            st.fd = None;
            free_slots.push_back(slot);
            metrics.active_pinned_slots.fetch_sub(1, Ordering::Relaxed);
        }
    };

    loop {
        if !poll_armed && !shutting_down {
            let rc = unsafe { core7_uring_prep_poll_in(raw, event_fd.as_raw_fd(), EVENTFD_TAG) };
            if rc == 0 {
                poll_armed = true;
            }
        }

        // Drain incoming commands from Tokio workers.
        {
            let mut drained = Vec::new();
            if let Ok(mut q) = queue.lock() {
                while let Some(cmd) = q.pop_front() {
                    drained.push(cmd);
                }
            }
            for cmd in drained {
                match cmd {
                    ShardCmd::Shutdown => {
                        shutting_down = true;
                        // Cancel all currently in-flight ops.
                        let targets: Vec<u64> = ops.keys().copied().collect();
                        for sid in targets {
                            if let Some(op) = ops.get_mut(&sid) {
                                op.cancelled = true;
                            }
                            let _ = unsafe { core7_uring_prep_cancel(raw, sid, CANCEL_TAG) };
                        }
                        // Fail queued commands that were never submitted.
                        for p in pending_cmds.drain(..) {
                            match p {
                                ShardCmd::Send { tx, .. } => {
                                    let _ = tx.send(Err(io::Error::new(
                                        io::ErrorKind::BrokenPipe,
                                        "uring pool shutting down",
                                    )));
                                }
                                ShardCmd::Recv { tx, .. } => {
                                    let _ = tx.send(Err(io::Error::new(
                                        io::ErrorKind::BrokenPipe,
                                        "uring pool shutting down",
                                    )));
                                }
                                _ => {}
                            }
                        }
                    }
                    ShardCmd::Cancel { op_id } => {
                        if let Some(&sid) = logical_to_sqe.get(&op_id) {
                            if let Some(op) = ops.get_mut(&sid) {
                                op.cancelled = true;
                                if let OpKind::SendZc { tx, .. } | OpKind::SendReg { tx, .. } =
                                    &mut op.kind
                                    && let Some(sender) = tx.take()
                                {
                                    let _ = sender.send(Err(io::Error::new(
                                        io::ErrorKind::Interrupted,
                                        "cancelled",
                                    )));
                                } else if let OpKind::Recv { tx } = &mut op.kind
                                    && let Some(sender) = tx.take()
                                {
                                    let _ = sender.send(Err(io::Error::new(
                                        io::ErrorKind::Interrupted,
                                        "cancelled",
                                    )));
                                }
                            }
                            let _ = unsafe { core7_uring_prep_cancel(raw, sid, CANCEL_TAG) };
                        } else {
                            // Remove if still sitting in pending_cmds.
                            pending_cmds.retain(|c| match c {
                                ShardCmd::Send { op_id: id, .. }
                                | ShardCmd::Recv { op_id: id, .. } => *id != op_id,
                                _ => true,
                            });
                        }
                    }
                    other => {
                        if shutting_down {
                            match other {
                                ShardCmd::Send { tx, .. } => {
                                    let _ = tx.send(Err(io::Error::new(
                                        io::ErrorKind::BrokenPipe,
                                        "uring pool shutting down",
                                    )));
                                }
                                ShardCmd::Recv { tx, .. } => {
                                    let _ = tx.send(Err(io::Error::new(
                                        io::ErrorKind::BrokenPipe,
                                        "uring pool shutting down",
                                    )));
                                }
                                _ => {}
                            }
                        } else {
                            pending_cmds.push_back(other);
                        }
                    }
                }
            }
        }

        // Submit as many queued commands as we have free slab slots & SQEs.
        if !shutting_down { loop {
            let Some(&slot) = free_slots.front() else {
                break;
            };
            let Some(cmd) = pending_cmds.pop_front() else {
                break;
            };
            match cmd {
                ShardCmd::Send {
                    op_id,
                    fd,
                    data,
                    zc_enabled,
                    tx,
                } => {
                    let len = data.len();
                    let ptr = unsafe { core7_uring_shard_buf_ptr(raw, slot) };
                    unsafe {
                        std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, len);
                    }
                    let sqe_id = alloc_sqe_id(&mut next_sqe_id);
                    let use_zc = zc_enabled && len >= URING_ZC_THRESHOLD;
                    let rc = if use_zc {
                        unsafe {
                            core7_uring_prep_send_zc_fixed(
                                raw,
                                fd.as_raw_fd(),
                                slot,
                                0,
                                len as u32,
                                sqe_id,
                            )
                        }
                    } else {
                        unsafe {
                            core7_uring_prep_send(
                                raw,
                                fd.as_raw_fd(),
                                slot,
                                0,
                                len as u32,
                                sqe_id,
                            )
                        }
                    };
                    if rc == -libc::EAGAIN {
                        pending_cmds.push_front(ShardCmd::Send {
                            op_id,
                            fd,
                            data,
                            zc_enabled,
                            tx,
                        });
                        break;
                    }
                    if rc < 0 {
                        let _ = tx.send(Err(io::Error::from_raw_os_error(-rc)));
                        continue;
                    }
                    free_slots.pop_front();
                    pin_slot(slot, &fd, &mut slots, &metrics);
                    logical_to_sqe.insert(op_id, sqe_id);
                    sqe_to_logical.insert(sqe_id, op_id);
                    let kind = if use_zc {
                        OpKind::SendZc {
                            tx: Some(tx),
                            offset: 0,
                            len,
                        }
                    } else {
                        OpKind::SendReg {
                            tx: Some(tx),
                            offset: 0,
                            len,
                        }
                    };
                    ops.insert(
                        sqe_id,
                        InFlightOp {
                            slot,
                            fd,
                            kind,
                            cancelled: false,
                            resubmit_pending: false,
                        },
                    );
                }
                ShardCmd::Recv {
                    op_id,
                    fd,
                    max_len,
                    tx,
                } => {
                    let sqe_id = alloc_sqe_id(&mut next_sqe_id);
                    let rc = unsafe {
                        core7_uring_prep_recv(raw, fd.as_raw_fd(), slot, max_len as u32, sqe_id)
                    };
                    if rc == -libc::EAGAIN {
                        pending_cmds.push_front(ShardCmd::Recv {
                            op_id,
                            fd,
                            max_len,
                            tx,
                        });
                        break;
                    }
                    if rc < 0 {
                        let _ = tx.send(Err(io::Error::from_raw_os_error(-rc)));
                        continue;
                    }
                    free_slots.pop_front();
                    pin_slot(slot, &fd, &mut slots, &metrics);
                    logical_to_sqe.insert(op_id, sqe_id);
                    sqe_to_logical.insert(sqe_id, op_id);
                    ops.insert(
                        sqe_id,
                        InFlightOp {
                            slot,
                            fd,
                            kind: OpKind::Recv { tx: Some(tx) },
                            cancelled: false,
                            resubmit_pending: false,
                        },
                    );
                }
                _ => {}
            }
        } }

        if shutting_down && ops.is_empty() && metrics.active_pinned_slots.load(Ordering::Relaxed) == 0
        {
            break;
        }
        // Also exit shutdown cleanly once this shard's own slots are all unpinned.
        if shutting_down && ops.is_empty() && slots.iter().all(|s| s.pin_count == 0) {
            break;
        }

        let timeout_ms = if shutting_down { 50 } else { 250 };
        let count =
            unsafe { core7_uring_wait_and_drain(raw, timeout_ms, cqes.as_mut_ptr(), cqes.len() as u32) };
        if count < 0 {
            if shutting_down && ops.is_empty() && slots.iter().all(|s| s.pin_count == 0) {
                break;
            }
            continue;
        }

        for cqe in &cqes[..count as usize] {
            let sid = cqe.user_data;
            if sid == EVENTFD_TAG {
                poll_armed = false;
                let mut tmp = [0u8; 8];
                while unsafe { libc::read(event_fd.as_raw_fd(), tmp.as_mut_ptr() as *mut _, 8) } > 0
                {}
                continue;
            }
            if sid == CANCEL_TAG {
                continue;
            }

            let is_notif = (cqe.flags & IORING_CQE_F_NOTIF) != 0;
            let has_more = (cqe.flags & IORING_CQE_F_MORE) != 0;

            if is_notif {
                if let Some(op) = ops.get(&sid) {
                    let slot = op.slot;
                    unpin_slot(slot, &mut slots, &mut free_slots, &metrics);
                    if !op.resubmit_pending {
                        // Primary CQE already finished; drop tracking entry.
                        let primary_done = match &op.kind {
                            OpKind::SendZc { tx, .. } | OpKind::SendReg { tx, .. } => tx.is_none(),
                            OpKind::Recv { tx } => tx.is_none(),
                        };
                        if primary_done {
                            ops.remove(&sid);
                            if let Some(lid) = sqe_to_logical.remove(&sid) {
                                if logical_to_sqe.get(&lid) == Some(&sid) {
                                    logical_to_sqe.remove(&lid);
                                }
                            }
                        }
                    }
                }
                continue;
            }

            let Some(mut op) = ops.remove(&sid) else {
                continue;
            };
            let logical_id = sqe_to_logical.remove(&sid);
            let slot = op.slot;

            // If kernel promises a follow-up IORING_CQE_F_NOTIF, transfer primary ref -> notif ref.
            let hold_notif_ref = has_more;
            let mut resubmit_info: Option<(usize, usize, bool)> = None; // (new_off, len, is_zc)

            match &mut op.kind {
                OpKind::SendZc { tx, offset, len } => {
                    if cqe.res > 0 {
                        let sent = cqe.res as usize;
                        metrics.zc_tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                        if let Some(a) = &arena {
                            a.add_uring_stats(sent as u64, 1, 0, 0);
                        }
                        metrics.zc_sends.fetch_add(1, Ordering::Relaxed);
                        *offset += sent;
                        if *offset < *len && !op.cancelled && !shutting_down {
                            resubmit_info = Some((*offset, *len, true));
                        } else if let Some(sender) = tx.take() {
                            let _ = sender.send(Ok(*len));
                        }
                    } else if cqe.res == -libc::EOPNOTSUPP || cqe.res == -libc::EINVAL {
                        // Graceful fallback to regular send on sockets that reject SEND_ZC.
                        if !op.cancelled && !shutting_down {
                            resubmit_info = Some((*offset, *len, false));
                        } else if let Some(sender) = tx.take() {
                            let _ = sender.send(Err(io::Error::from_raw_os_error(-cqe.res)));
                        }
                    } else if let Some(sender) = tx.take() {
                        let err = if cqe.res == 0 {
                            io::Error::new(io::ErrorKind::WriteZero, "send_zc returned 0")
                        } else {
                            io::Error::from_raw_os_error(-cqe.res)
                        };
                        let _ = sender.send(Err(err));
                    }
                }
                OpKind::SendReg { tx, offset, len } => {
                    if cqe.res > 0 {
                        let sent = cqe.res as usize;
                        metrics.regular_sends.fetch_add(1, Ordering::Relaxed);
                        if let Some(a) = &arena {
                            a.add_uring_stats(0, 0, 1, 0);
                        }
                        *offset += sent;
                        if *offset < *len && !op.cancelled && !shutting_down {
                            resubmit_info = Some((*offset, *len, false));
                        } else if let Some(sender) = tx.take() {
                            let _ = sender.send(Ok(*len));
                        }
                    } else if let Some(sender) = tx.take() {
                        let err = if cqe.res == 0 {
                            io::Error::new(io::ErrorKind::WriteZero, "send returned 0")
                        } else {
                            io::Error::from_raw_os_error(-cqe.res)
                        };
                        let _ = sender.send(Err(err));
                    }
                }
                OpKind::Recv { tx } => {
                    if cqe.res > 0 {
                        let n = cqe.res as usize;
                        let ptr = unsafe { core7_uring_shard_buf_ptr(raw, slot) };
                        let mut out = Vec::with_capacity(n);
                        unsafe {
                            std::ptr::copy_nonoverlapping(ptr, out.as_mut_ptr(), n);
                            out.set_len(n);
                        }
                        metrics.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if let Some(a) = &arena {
                            a.add_uring_stats(0, 0, 0, n as u64);
                        }
                        if let Some(sender) = tx.take() {
                            let _ = sender.send(Ok(out));
                        }
                    } else if cqe.res == 0 {
                        if let Some(sender) = tx.take() {
                            let _ = sender.send(Ok(Vec::new()));
                        }
                    } else if let Some(sender) = tx.take() {
                        let _ = sender.send(Err(io::Error::from_raw_os_error(-cqe.res)));
                    }
                }
            }

            if let Some((new_off, total_len, use_zc)) = resubmit_info {
                let remain = total_len - new_off;
                let new_sid = alloc_sqe_id(&mut next_sqe_id);
                let rc = if use_zc {
                    unsafe {
                        core7_uring_prep_send_zc_fixed(
                            raw,
                            op.fd.as_raw_fd(),
                            slot,
                            new_off as u32,
                            remain as u32,
                            new_sid,
                        )
                    }
                } else {
                    unsafe {
                        core7_uring_prep_send(
                            raw,
                            op.fd.as_raw_fd(),
                            slot,
                            new_off as u32,
                            remain as u32,
                            new_sid,
                        )
                    }
                };
                if rc == 0 {
                    // Add a pin for the newly submitted SQE (old notif ref remains attached to `sid` if has_more).
                    pin_slot(slot, &op.fd, &mut slots, &metrics);
                    let tx = match &mut op.kind {
                        OpKind::SendZc { tx, .. } | OpKind::SendReg { tx, .. } => tx.take(),
                        OpKind::Recv { .. } => None,
                    };
                    let new_kind = if use_zc {
                        OpKind::SendZc {
                            tx,
                            offset: new_off,
                            len: total_len,
                        }
                    } else {
                        OpKind::SendReg {
                            tx,
                            offset: new_off,
                            len: total_len,
                        }
                    };
                    if let Some(lid) = logical_id {
                        logical_to_sqe.insert(lid, new_sid);
                        sqe_to_logical.insert(new_sid, lid);
                    }
                    let fd_keep = Arc::clone(&op.fd);
                    ops.insert(
                        new_sid,
                        InFlightOp {
                            slot,
                            fd: fd_keep,
                            kind: new_kind,
                            cancelled: false,
                            resubmit_pending: false,
                        },
                    );
                    if hold_notif_ref {
                        // Keep old sid entry solely so its IORING_CQE_F_NOTIF unpins the extra ref.
                        op.resubmit_pending = false;
                        ops.insert(sid, op);
                    } else {
                        unpin_slot(slot, &mut slots, &mut free_slots, &metrics);
                    }
                    continue;
                } else {
                    // Could not resubmit; fail caller cleanly and release primary ref.
                    if let OpKind::SendZc { tx, .. } | OpKind::SendReg { tx, .. } = &mut op.kind
                        && let Some(sender) = tx.take()
                    {
                        let _ = sender.send(Err(io::Error::from_raw_os_error(-rc)));
                    }
                }
            }

            if hold_notif_ref {
                // Do NOT unpin yet: wait for IORING_CQE_F_NOTIF CQE on `sid`.
                if let Some(lid) = logical_id {
                    logical_to_sqe.remove(&lid);
                }
                ops.insert(sid, op);
            } else {
                if let Some(lid) = logical_id
                    && logical_to_sqe.get(&lid) == Some(&sid)
                {
                    logical_to_sqe.remove(&lid);
                }
                unpin_slot(slot, &mut slots, &mut free_slots, &metrics);
            }
        }

        let _ = unsafe { core7_uring_submit(raw) };
    }

    unsafe { core7_uring_shard_destroy(raw) };
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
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
        let pool = Core7UringPool::new(2, Some(4096), None).expect("init Core7UringPool");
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
        let pool = Core7UringPool::new(1, Some(4096), None).expect("init Core7UringPool");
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
        let pool = Core7UringPool::new(2, Some(1024), None).expect("init Core7UringPool"); // low-mem 32 slots

        // 1. Mid-flight recv cancellation must drain cleanly with 0 leaked slots.
        let (peer_a, sock_a) = tcp_pair().await;
        let recv_fd = Core7UringPool::dup_fd(sock_a.as_raw_fd()).unwrap();
        let recv_fut = pool.recv_some(recv_fd, 4096);
        let timed = tokio::time::timeout(Duration::from_millis(50), recv_fut).await;
        assert!(timed.is_err(), "expected recv timeout triggering cancel");
        drop(peer_a);
        drop(sock_a);

        // 2. 12 concurrent 1 MiB streams sharing low-mem 32-slot slabs.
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

        // Wait briefly for trailing IORING_CQE_F_NOTIF CQEs to settle.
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
}
