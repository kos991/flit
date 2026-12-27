#![cfg_attr(all(test, not(feature = "rprx")), allow(dead_code))]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::proxy::{AsyncReadWrite, MuxSession, PacketTransport};
use crate::session::{
    IdleClock, ManagedSession, OpenError, SessionPermit, SessionPool, SessionPoolConfig,
    SessionState,
};

mod child;
mod codec;

#[cfg(test)]
use child::StreamOperation;
pub use child::VlessXudpTransport;
#[cfg(any(feature = "rprx", test))]
pub(crate) use child::connect_single_xudp;
pub(crate) use child::open_xudp;
use child::{VlessCoolStream, open_tcp};
use codec::{
    IncomingFrame, OPTION_ERROR, STATUS_END, STATUS_KEEP, STATUS_KEEPALIVE, STATUS_NEW, end_frame,
    parse_keep_peer, read_frame,
};
#[cfg(test)]
use codec::{NETWORK_UDP, OPTION_DATA, base_metadata, encode_address, metadata_frame, udp_frame};

pub(crate) const VLESS_MUX_COMMAND: u8 = 0x03;
pub(crate) const MAX_STREAMS_PER_SESSION: usize = 128;
pub(crate) const MAX_SINGLE_XUDP_PACKET_SIZE: usize = 7526;
pub(crate) const MAX_MUX_XUDP_PACKET_SIZE: usize = 8 * 1024;

const MAX_TCP_CHUNK: usize = 16 * 1024;
const MAX_METADATA: usize = 512;
const WRITER_QUEUE_CAPACITY: usize = 256;
const TCP_QUEUE_CAPACITY: usize = 2048;
const UDP_QUEUE_CAPACITY: usize = 64;
const WRITER_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const WRITER_IO_TIMEOUT_LOSS_TOLERANT: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_COOL_SESSIONS_PER_POOL: usize = 64;

fn writer_io_timeout() -> std::time::Duration {
    match crate::util::proxy_tcp_profile() {
        crate::util::ProxyTcpProfile::Configured => WRITER_IO_TIMEOUT,
        crate::util::ProxyTcpProfile::LossTolerant => WRITER_IO_TIMEOUT_LOSS_TOLERANT,
    }
}
const RECEIVE_BYTE_BUDGET: usize = 64 * 1024 * 1024;
// Sibling-protection backpressure wait when multiple logical streams share one carrier;
// a sole stream on a carrier waits naturally on TCP flow control without being killed.
const RECEIVE_BACKPRESSURE_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
const SOLE_STREAM_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);
const READER_YIELD_INTERVAL: usize = 16;

pub(crate) type VlessCoolPool = SessionPool<VlessCoolSession>;

pub(crate) fn session_pool_config(max_streams_per_session: usize) -> SessionPoolConfig {
    let janitor_interval = if max_streams_per_session == 1 {
        std::time::Duration::from_secs(5)
    } else {
        SessionPoolConfig::default().janitor_interval
    };
    SessionPoolConfig {
        // Bound per-pool physical carriers to prevent unbounded FD/slot growth under bursts;
        // stagger graceful carrier rotation at ~4m (±10%) before server idle timeouts hit.
        max_sessions: MAX_COOL_SESSIONS_PER_POOL,
        max_streams_per_session,
        spread_sessions: max_streams_per_session == 1,
        janitor_interval,
        max_session_age: Some(std::time::Duration::from_secs(240)),
        ..SessionPoolConfig::default()
    }
}

#[derive(Clone, Debug)]
enum FailureCause {
    Message(Arc<str>),
    Shared(crate::SharedError),
    SourcePostAdmissionCancellation,
}

#[derive(Clone, Debug)]
struct Failure {
    kind: io::ErrorKind,
    cause: FailureCause,
}

#[derive(Debug)]
struct SourcePostAdmissionCancellation;

impl std::fmt::Display for SourcePostAdmissionCancellation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mux.Cool UDP send was cancelled after queue admission")
    }
}

impl std::error::Error for SourcePostAdmissionCancellation {}

pub fn is_vless_source_post_admission_cancel(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<SourcePostAdmissionCancellation>())
}

impl Failure {
    fn new(kind: io::ErrorKind, message: impl Into<Arc<str>>) -> Self {
        Self {
            kind,
            cause: FailureCause::Message(message.into()),
        }
    }

    fn source_post_admission_cancel() -> Self {
        Self {
            kind: io::ErrorKind::ConnectionAborted,
            cause: FailureCause::SourcePostAdmissionCancellation,
        }
    }

    fn from_io(error: io::Error, context: &'static str) -> Self {
        Self {
            kind: error.kind(),
            cause: FailureCause::Shared(crate::SharedError::fanout(
                crate::proxy::NodeFailure(anyhow::Error::new(error).context(context)).into(),
            )),
        }
    }

    fn io(&self) -> io::Error {
        match &self.cause {
            FailureCause::Message(message) => io::Error::new(self.kind, message.to_string()),
            FailureCause::Shared(error) => io::Error::new(self.kind, error.clone()),
            FailureCause::SourcePostAdmissionCancellation => {
                io::Error::new(self.kind, SourcePostAdmissionCancellation)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct FrameSendFailure {
    failure: Failure,
    #[cfg_attr(not(test), allow(dead_code))]
    committed: bool,
}

struct WriterCommand {
    frame: Bytes,
    flush: bool,
    /// `None` when nobody awaits the write; failures still reach the session.
    done: Option<oneshot::Sender<Result<(), FrameSendFailure>>>,
}

#[derive(Clone)]
struct CarrierWriter {
    tx: mpsc::Sender<WriterCommand>,
    failure: Arc<OnceLock<Failure>>,
}

impl CarrierWriter {
    fn closed_failure(&self, message: &'static str) -> Failure {
        self.failure
            .get()
            .cloned()
            .unwrap_or_else(|| Failure::new(io::ErrorKind::BrokenPipe, message))
    }

    async fn send(&self, frame: Bytes, flush: bool) -> Result<(), FrameSendFailure> {
        self.send_inner(frame, flush, None, || {}).await
    }

    /// Run the binding update only after queue capacity is owned, with no await
    /// between that update, the admission marker, and command publication.
    async fn send_with_admission<F>(
        &self,
        frame: Bytes,
        flush: bool,
        admitted: &AtomicBool,
        before_publish: F,
    ) -> Result<(), FrameSendFailure>
    where
        F: FnOnce() + Send,
    {
        self.send_inner(frame, flush, Some(admitted), before_publish)
            .await
    }

    async fn send_inner<F>(
        &self,
        frame: Bytes,
        flush: bool,
        admitted: Option<&AtomicBool>,
        before_publish: F,
    ) -> Result<(), FrameSendFailure>
    where
        F: FnOnce() + Send,
    {
        let (done, wait) = oneshot::channel();
        let permit = self.tx.reserve().await.map_err(|_| FrameSendFailure {
            failure: self.closed_failure("Mux.Cool carrier writer closed"),
            committed: false,
        })?;
        before_publish();
        if let Some(admitted) = admitted {
            admitted.store(true, Ordering::Release);
        }
        permit.send(WriterCommand {
            frame,
            flush,
            done: Some(done),
        });
        wait.await.unwrap_or_else(|_| {
            Err(FrameSendFailure {
                failure: self
                    .closed_failure("Mux.Cool carrier writer stopped before acknowledgement"),
                committed: true,
            })
        })
    }

    async fn flush(&self) -> io::Result<()> {
        self.send(Bytes::new(), true)
            .await
            .map_err(|error| error.failure.io())
    }
}

struct QueuedPayload {
    payload: Bytes,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
    queued_len: usize,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for QueuedPayload {
    fn drop(&mut self) {
        self.queued_bytes
            .fetch_sub(self.queued_len, Ordering::AcqRel);
    }
}

struct Datagram {
    payload: Bytes,
    peer: SocketAddr,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
#[derive(Clone)]
struct UdpDestination {
    peer: SocketAddr,
    target_domain: Option<Arc<str>>,
}

enum ChildSink {
    Tcp {
        tx: mpsc::Sender<QueuedPayload>,
        failure: Arc<Mutex<Option<Failure>>>,
        ended: Arc<AtomicBool>,
        queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
    },
    Udp {
        tx: mpsc::Sender<Datagram>,
        failure: Arc<Mutex<Option<Failure>>>,
        ended: Arc<AtomicBool>,
        destination: Arc<Mutex<Option<UdpDestination>>>,
    },
}

impl ChildSink {
    fn set_failure(&self, failure: Failure) {
        let state = match self {
            Self::Tcp { failure: state, .. } | Self::Udp { failure: state, .. } => state,
        };
        *state.lock() = Some(failure);
    }

    fn set_ended(&self) {
        let ended = match self {
            Self::Tcp { ended, .. } | Self::Udp { ended, .. } => ended,
        };
        ended.store(true, Ordering::Release);
    }
}

pub struct VlessCoolSession {
    state: AtomicU8,
    carrier_cookie: u64,
    created_at: Instant,
    /// Idle bookkeeping for the pool janitor, stamped at stream open and close.
    idle: IdleClock,
    capacity: Arc<tokio::sync::Semaphore>,
    capacity_notify: std::sync::OnceLock<Arc<tokio::sync::Notify>>,
    active_limit: usize,
    receive_budget: Arc<tokio::sync::Semaphore>,
    next_id: AtomicU16,
    zero_id_issued: AtomicBool,
    writer: CarrierWriter,
    children: Mutex<HashMap<u16, ChildSink>>,
    ending_ids: Mutex<HashSet<u16>>,
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    task_scope: crate::runtime::TaskScope,
}

impl std::fmt::Debug for VlessCoolSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let raw_state = match self.state.load(Ordering::Acquire) {
            v if v == SessionState::Active as u8 => SessionState::Active,
            v if v == SessionState::Draining as u8 => SessionState::Draining,
            _ => SessionState::Closed,
        };
        f.debug_struct("VlessCoolSession")
            .field("state", &raw_state)
            .field("active_streams", &self.active_streams())
            .field("next_id", &self.next_id.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

struct ChildCancellationGuard {
    session: Arc<VlessCoolSession>,
    id: u16,
    armed: bool,
}

impl ChildCancellationGuard {
    fn new(session: &Arc<VlessCoolSession>, id: u16) -> Self {
        Self {
            session: Arc::clone(session),
            id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ChildCancellationGuard {
    fn drop(&mut self) {
        if self.armed {
            self.session.fail_child(
                self.id,
                Failure::new(
                    io::ErrorKind::ConnectionAborted,
                    "Mux.Cool logical open or send was cancelled",
                ),
            );
            let _ = self.session.schedule_end(self.id);
        }
    }
}

impl VlessCoolSession {
    fn install_task(&self, task: Option<tokio::task::AbortHandle>) {
        let Some(task) = task else { return };
        let rejected = {
            let mut tasks = self.tasks.lock();
            if self.state.load(Ordering::Acquire) == SessionState::Closed as u8 {
                Some(task)
            } else {
                tasks.push(task);
                None
            }
        };
        if let Some(task) = rejected {
            task.abort();
        }
    }

    #[cfg(any(feature = "rprx", test))]
    pub(crate) fn drain_on(self: &Arc<Self>, signal: oneshot::Receiver<()>) {
        let weak = Arc::downgrade(self);
        let task = crate::runtime::spawn_owned(async move {
            if signal.await.is_ok()
                && let Some(session) = weak.upgrade()
            {
                ManagedSession::begin_drain(session.as_ref());
            }
        });
        self.install_task(task);
    }

    fn schedule_end(self: &Arc<Self>, id: u16) -> io::Result<()> {
        let unissued = if id == 0 {
            !self.zero_id_issued.load(Ordering::Acquire)
        } else {
            id > MAX_STREAMS_PER_SESSION as u16 || id >= self.next_id.load(Ordering::Acquire)
        };
        if unissued {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Mux.Cool peer referenced an unissued session ID",
            ));
        }
        tokio::runtime::Handle::try_current().map_err(|error| {
            io::Error::other(format!(
                "Mux.Cool END scheduling requires a Tokio runtime: {error}"
            ))
        })?;
        if !self.ending_ids.lock().insert(id) {
            return Ok(());
        }
        let session = Arc::clone(self);
        let writer = self.writer.clone();
        let spawned = self.task_scope.spawn(async move {
            let failure =
                match tokio::time::timeout(writer_io_timeout(), writer.send(end_frame(id), true))
                    .await
                {
                    Ok(Ok(())) => return,
                    Ok(Err(error)) => error.failure,
                    Err(_) => Failure::from_io(
                        io::Error::new(io::ErrorKind::TimedOut, "Mux.Cool END delivery timed out"),
                        "Mux.Cool carrier stalled",
                    ),
                };
            session.fail(failure);
        });
        if spawned.is_none() {
            self.fail(Failure::new(
                io::ErrorKind::Interrupted,
                "Mux.Cool runtime owner closed before END delivery",
            ));
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    fn fail(&self, failure: Failure) {
        // Even a losing set waits for publication before acknowledgements can disappear.
        if self.writer.failure.set(failure.clone()).is_err() {
            return;
        }
        self.state
            .store(SessionState::Closed as u8, Ordering::Release);
        self.capacity.close();
        let children = std::mem::take(&mut *self.children.lock());
        for child in children.values() {
            child.set_failure(failure.clone());
        }
        let tasks = std::mem::take(&mut *self.tasks.lock());
        for task in tasks {
            task.abort();
        }
        if let Some(notify) = self.capacity_notify.get() {
            notify.notify_waiters();
        }
    }

    fn allocate_id(&self) -> Result<u16, OpenError> {
        if self.state() != SessionState::Active {
            return Err(OpenError::Draining(anyhow::anyhow!(
                "Mux.Cool carrier is draining"
            )));
        }
        let id = self.next_id.fetch_add(1, Ordering::AcqRel);
        if id == 0 || id > MAX_STREAMS_PER_SESSION as u16 {
            self.begin_drain();
            return Err(OpenError::Draining(anyhow::anyhow!(
                "Mux.Cool carrier exhausted its session IDs"
            )));
        }
        if id == MAX_STREAMS_PER_SESSION as u16 {
            self.begin_drain();
        }
        Ok(id)
    }

    fn insert_child(&self, id: u16, child: ChildSink) -> io::Result<()> {
        let mut children = self.children.lock();
        if self.writer.failure.get().is_some()
            || self.state.load(Ordering::Acquire) == SessionState::Closed as u8
        {
            return Err(self
                .writer
                .closed_failure("Mux.Cool carrier is closed")
                .io());
        }
        if children.contains_key(&id) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Mux.Cool session ID already exists",
            ));
        }
        children.insert(id, child);
        if id == 0 {
            self.zero_id_issued.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn remove_child(&self, id: u16) {
        self.children.lock().remove(&id);
    }

    fn end_child(&self, id: u16) {
        if let Some(child) = self.children.lock().remove(&id) {
            child.set_ended();
        }
    }

    fn fail_child(&self, id: u16, failure: Failure) {
        if let Some(child) = self.children.lock().remove(&id) {
            child.set_failure(failure);
        }
    }

    fn fail_slow_tcp(self: &Arc<Self>, id: u16, message: &'static str) -> io::Result<()> {
        self.fail_child(id, Failure::new(io::ErrorKind::ConnectionReset, message));
        self.schedule_end(id)
    }

    async fn dispatch(self: &Arc<Self>, frame: IncomingFrame) -> io::Result<()> {
        if frame.status == STATUS_KEEPALIVE {
            return Ok(());
        }
        if frame.status == STATUS_NEW {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Mux.Cool server sent forbidden NEW frame",
            ));
        }
        if !matches!(frame.status, STATUS_KEEP | STATUS_END) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Mux.Cool frame has unknown status",
            ));
        }

        let terminal = frame.status == STATUS_END;
        if frame.options & OPTION_ERROR != 0 {
            let error =
                anyhow::anyhow!("Mux.Cool peer closed the logical connection with an error");
            let error = if matches!(
                self.children.lock().get(&frame.id),
                Some(ChildSink::Udp { .. })
            ) {
                anyhow::Error::new(crate::proxy::NodeFailure(error))
            } else {
                anyhow::Error::new(crate::proxy::TargetFailure(error))
            };
            self.fail_child(
                frame.id,
                Failure {
                    kind: io::ErrorKind::ConnectionReset,
                    cause: FailureCause::Shared(crate::SharedError::fanout(error)),
                },
            );
            return Ok(());
        }
        if terminal && frame.payload.is_none() {
            self.end_child(frame.id);
            return Ok(());
        }

        let Some(payload) = frame.payload else {
            return Ok(());
        };
        enum Delivery {
            Tcp(
                mpsc::Sender<QueuedPayload>,
                Arc<std::sync::atomic::AtomicUsize>,
            ),
            Udp(mpsc::Sender<Datagram>, SocketAddr),
        }
        // A KEEP frame whose UDP metadata cannot be read, or that arrives
        // before its child committed a destination, is that child's failure:
        // the other logical connections on the carrier are untouched.
        let delivery = {
            let children = self.children.lock();
            match children.get(&frame.id) {
                None => None,
                Some(ChildSink::Tcp {
                    tx, queued_bytes, ..
                }) => Some(Delivery::Tcp(tx.clone(), Arc::clone(queued_bytes))),
                Some(ChildSink::Udp {
                    tx, destination, ..
                }) => {
                    let peer = destination
                        .lock()
                        .clone()
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "XUDP peer replied before the first NEW destination was committed",
                            )
                        })
                        .and_then(|destination| {
                            parse_keep_peer(
                                &frame.metadata,
                                destination.peer,
                                destination.target_domain.as_deref(),
                            )
                        });
                    match peer {
                        Ok(peer) => Some(Delivery::Udp(tx.clone(), peer)),
                        Err(error) => {
                            drop(children);
                            self.fail_child(
                                frame.id,
                                Failure::from_io(error, "invalid XUDP KEEP frame"),
                            );
                            if !terminal {
                                self.schedule_end(frame.id)?;
                            }
                            return Ok(());
                        }
                    }
                }
            }
        };
        let Some(delivery) = delivery else {
            if !terminal {
                self.schedule_end(frame.id)?;
            }
            return Ok(());
        };
        match delivery {
            Delivery::Tcp(_, _) if payload.is_empty() => {}
            Delivery::Tcp(tx, queued_bytes) => {
                let budget = Arc::clone(&self.receive_budget);
                let bytes_needed = payload.len() as u32;
                let permit = match Arc::clone(&budget).try_acquire_many_owned(bytes_needed) {
                    Ok(permit) => permit,
                    Err(_) => {
                        let mut sibling_deadline: Option<Instant> = None;
                        let mut evicted_siblings = 0usize;
                        loop {
                            let has_siblings = self.children.lock().len() > 1;
                            let step_deadline = if has_siblings {
                                *sibling_deadline
                                    .get_or_insert_with(|| Instant::now() + RECEIVE_BACKPRESSURE_WAIT)
                            } else {
                                sibling_deadline = None;
                                Instant::now() + SOLE_STREAM_POLL_INTERVAL
                            };
                            match tokio::time::timeout_at(
                                step_deadline,
                                Arc::clone(&budget).acquire_many_owned(bytes_needed),
                            )
                            .await
                            {
                                Ok(Ok(permit)) => break permit,
                                Ok(Err(_)) => {
                                    self.fail_slow_tcp(
                                        frame.id,
                                        "Mux.Cool logical TCP receive budget closed",
                                    )?;
                                    return Ok(());
                                }
                                Err(_) => {
                                    if tx.is_closed() {
                                        self.remove_child(frame.id);
                                        self.schedule_end(frame.id)?;
                                        return Ok(());
                                    }
                                    if has_siblings && self.children.lock().len() > 1 {
                                        // Evict the child actually holding the largest queued
                                        // share of the receive budget instead of killing an
                                        // innocent sibling whose frame happened to arrive next.
                                        let hog_id = {
                                            let children = self.children.lock();
                                            children
                                                .iter()
                                                .filter_map(|(&cid, sink)| match sink {
                                                    ChildSink::Tcp { queued_bytes, .. } => {
                                                        Some((
                                                            cid,
                                                            queued_bytes.load(Ordering::Acquire),
                                                        ))
                                                    }
                                                    ChildSink::Udp { .. } => None,
                                                })
                                                .max_by_key(|&(_, bytes)| bytes)
                                                .map(|(cid, _)| cid)
                                                .unwrap_or(frame.id)
                                        };
                                        if hog_id != frame.id && evicted_siblings < 4 {
                                            evicted_siblings += 1;
                                            sibling_deadline = None;
                                            self.fail_slow_tcp(
                                                hog_id,
                                                "Mux.Cool logical TCP receive budget hog evicted",
                                            )?;
                                            continue;
                                        }
                                        self.fail_slow_tcp(
                                            frame.id,
                                            "Mux.Cool logical TCP receive budget stalled",
                                        )?;
                                        return Ok(());
                                    }
                                }
                            }
                        }
                    }
                };
                let queued_len = payload.len();
                queued_bytes.fetch_add(queued_len, Ordering::AcqRel);
                let queued = QueuedPayload {
                    payload,
                    queued_bytes,
                    queued_len,
                    _permit: permit,
                };
                match tx.try_send(queued) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(mut queued)) => {
                        let mut sibling_deadline: Option<Instant> = None;
                        loop {
                            let has_siblings = self.children.lock().len() > 1;
                            let step_deadline = if has_siblings {
                                *sibling_deadline
                                    .get_or_insert_with(|| Instant::now() + RECEIVE_BACKPRESSURE_WAIT)
                            } else {
                                sibling_deadline = None;
                                Instant::now() + SOLE_STREAM_POLL_INTERVAL
                            };
                            match tokio::time::timeout_at(step_deadline, tx.reserve()).await {
                                Ok(Ok(permit)) => {
                                    permit.send(queued);
                                    break;
                                }
                                Ok(Err(_)) => {
                                    self.remove_child(frame.id);
                                    self.schedule_end(frame.id)?;
                                    break;
                                }
                                Err(_) => {
                                    if has_siblings && self.children.lock().len() > 1 {
                                        self.fail_slow_tcp(
                                            frame.id,
                                            "Mux.Cool logical TCP consumer stopped draining",
                                        )?;
                                        break;
                                    }
                                    // Sole active stream on this carrier: rely on native TCP backpressure
                                    // rather than killing paused/buffering video streams.
                                    let _ = &mut queued;
                                }
                            }
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.remove_child(frame.id);
                        self.schedule_end(frame.id)?;
                    }
                }
            }
            Delivery::Udp(tx, peer) => {
                if let Ok(permit) =
                    Arc::clone(&self.receive_budget).try_acquire_many_owned(payload.len() as u32)
                {
                    match tx.try_send(Datagram {
                        payload,
                        peer,
                        _permit: permit,
                    }) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            self.remove_child(frame.id);
                            self.schedule_end(frame.id)?;
                        }
                    }
                }
            }
        }
        if terminal {
            self.end_child(frame.id);
        }
        Ok(())
    }
}

impl Drop for VlessCoolSession {
    fn drop(&mut self) {
        for task in self.tasks.get_mut().drain(..) {
            task.abort();
        }
    }
}

impl ManagedSession for VlessCoolSession {
    fn active_streams(&self) -> usize {
        self.active_limit - self.capacity.available_permits()
    }
    fn is_closed(&self) -> bool {
        self.state() == SessionState::Closed
    }

    fn close(&self) {
        self.fail(Failure::new(
            io::ErrorKind::ConnectionAborted,
            "Mux.Cool carrier closed",
        ));
    }

    fn bind_capacity_notify(&self, notify: Arc<tokio::sync::Notify>) {
        if let Err(notify) = self.capacity_notify.set(notify) {
            assert!(
                Arc::ptr_eq(self.capacity_notify.get().unwrap(), &notify),
                "session cannot belong to multiple pools"
            );
        }
    }

    fn state(&self) -> SessionState {
        let raw = self.state.load(Ordering::Acquire);
        if raw == SessionState::Active as u8 {
            if self.carrier_cookie != 0 && crate::runtime::is_carrier_degraded(self.carrier_cookie) {
                self.begin_drain();
                return match self.state.load(Ordering::Acquire) {
                    value if value == SessionState::Draining as u8 => SessionState::Draining,
                    _ => SessionState::Closed,
                };
            }
            SessionState::Active
        } else if raw == SessionState::Draining as u8 {
            SessionState::Draining
        } else {
            SessionState::Closed
        }
    }

    fn created_at(&self) -> Instant {
        self.created_at
    }

    fn begin_drain(&self) {
        if self
            .state
            .compare_exchange(
                SessionState::Active as u8,
                SessionState::Draining as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            if let Some(notify) = self.capacity_notify.get() {
                notify.notify_waiters();
            }
            if self.active_streams() == 0 {
                self.close();
            }
        }
    }

    fn permit_released(&self) {
        self.idle.stream_released(self.active_streams());
        if self.state() == SessionState::Draining && self.active_streams() == 0 {
            self.close();
        }
    }

    fn idle_since(&self) -> Option<Instant> {
        self.idle.idle_since()
    }

    fn try_reserve(self: &Arc<Self>) -> Option<SessionPermit<Self>> {
        if self.state() != SessionState::Active {
            return None;
        }
        let permit = Arc::clone(&self.capacity).try_acquire_owned().ok()?;
        self.idle.stream_opened();
        let permit = SessionPermit::new(Arc::clone(self), permit);
        if self.state() != SessionState::Active {
            drop(permit);
            return None;
        }
        Some(permit)
    }
}

async fn run_writer<W: AsyncWrite + Unpin>(
    mut stream: W,
    mut rx: mpsc::Receiver<WriterCommand>,
    session: std::sync::Weak<VlessCoolSession>,
) {
    while let Some(command) = rx.recv().await {
        let mut offset = 0;
        let result = tokio::time::timeout(writer_io_timeout(), async {
            while offset < command.frame.len() {
                let written = stream.write(&command.frame[offset..]).await?;
                if written == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                offset += written;
            }
            if command.flush {
                stream.flush().await?;
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Mux.Cool carrier write timed out",
            ))
        });
        match result {
            Ok(()) => {
                if let Some(done) = command.done {
                    let _ = done.send(Ok(()));
                }
            }
            Err(error) => {
                let failure = FrameSendFailure {
                    failure: Failure::from_io(error, "Mux.Cool carrier write failed"),
                    committed: offset != 0,
                };
                if let Some(session) = session.upgrade() {
                    session.fail(failure.failure.clone());
                }
                if let Some(done) = command.done {
                    let _ = done.send(Err(failure));
                }
                return;
            }
        }
    }
}

async fn run_reader<R: AsyncRead + Unpin>(
    mut stream: R,
    session: std::sync::Weak<VlessCoolSession>,
) {
    let mut frames_until_yield = READER_YIELD_INTERVAL;
    loop {
        let frame = match read_frame(&mut stream).await {
            Ok(frame) => frame,
            Err(error) => {
                if let Some(session) = session.upgrade() {
                    session.fail(Failure::from_io(error, "Mux.Cool carrier read failed"));
                }
                return;
            }
        };
        let Some(session) = session.upgrade() else {
            return;
        };
        if let Err(error) = session.dispatch(frame).await {
            session.fail(Failure::from_io(error, "invalid Mux.Cool frame"));
            return;
        }
        frames_until_yield -= 1;
        if frames_until_yield == 0 {
            frames_until_yield = READER_YIELD_INTERVAL;
            tokio::task::yield_now().await;
        }
    }
}

pub(crate) fn connect(
    stream: Box<dyn AsyncReadWrite>,
    active_limit: usize,
) -> Arc<VlessCoolSession> {
    let (reader, writer) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
    let session = Arc::new(VlessCoolSession {
        state: AtomicU8::new(SessionState::Active as u8),
        carrier_cookie: crate::runtime::current_captured_carrier_cookie(),
        created_at: Instant::now(),
        idle: IdleClock::new(),
        capacity: Arc::new(tokio::sync::Semaphore::new(active_limit)),
        capacity_notify: std::sync::OnceLock::new(),
        active_limit,
        next_id: AtomicU16::new(1),
        zero_id_issued: AtomicBool::new(false),
        writer: CarrierWriter {
            tx,
            failure: Arc::new(OnceLock::new()),
        },
        children: Mutex::new(HashMap::new()),
        ending_ids: Mutex::new(HashSet::new()),
        receive_budget: Arc::new(tokio::sync::Semaphore::new(RECEIVE_BYTE_BUDGET)),
        tasks: Mutex::new(Vec::with_capacity(2)),
        task_scope: crate::runtime::TaskScope::capture(),
    });
    let writer_task = crate::runtime::spawn_owned(run_writer(writer, rx, Arc::downgrade(&session)));
    let reader_task = crate::runtime::spawn_owned(run_reader(reader, Arc::downgrade(&session)));
    if writer_task.is_none() || reader_task.is_none() {
        if let Some(task) = writer_task {
            task.abort();
        }
        if let Some(task) = reader_task {
            task.abort();
        }
        session.fail(Failure::new(
            io::ErrorKind::Interrupted,
            "Mux.Cool runtime owner refused carrier driver tasks",
        ));
        return session;
    }
    session.install_task(writer_task);
    session.install_task(reader_task);
    session
}

impl MuxSession for VlessCoolSession {
    type Stream = VlessCoolStream;
    type Packet = VlessXudpTransport;

    fn open_stream(
        self: Arc<Self>,
        permit: SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Self::Stream, OpenError>> + Send {
        open_tcp(self, permit, target, target_domain)
    }

    fn open_packet(
        self: Arc<Self>,
        permit: SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Arc<Self::Packet>, OpenError>> + Send {
        open_xudp(self, permit, target, target_domain, [0; 8])
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
static CARRIER_CHECKER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
struct CarrierCheckerReset;

#[cfg(test)]
impl Drop for CarrierCheckerReset {
    fn drop(&mut self) {
        crate::runtime::clear_carrier_degraded_checker();
    }
}

#[cfg(test)]
#[tokio::test]
async fn carrier_cookie_degradation_transitions_cool_session_to_draining() {
    let _guard = CARRIER_CHECKER_TEST_LOCK.lock().await;
    let _reset = CarrierCheckerReset;
    crate::runtime::clear_carrier_degraded_checker();
    let (client, _server) = tokio::io::duplex(4096);
    let session = crate::runtime::capture_carrier_cookie(async move {
        crate::runtime::set_captured_carrier_cookie_for_test(0xCAFE);
        connect(Box::new(client), 4)
    })
    .await;
    assert_eq!(session.carrier_cookie, 0xCAFE);
    // Hold one active stream so degradation moves Active -> Draining (not immediate Close).
    let _permit = session.try_reserve().expect("healthy session reserves");
    assert_eq!(session.state(), SessionState::Active);
    crate::runtime::set_carrier_degraded_checker(Arc::new(|c| c == 0xCAFE));
    assert_eq!(session.state(), SessionState::Draining);
    assert!(session.try_reserve().is_none());
    drop(_permit);
    assert_eq!(session.state(), SessionState::Closed);
}

#[cfg(test)]
#[tokio::test]
async fn install_task_does_not_deadlock_when_carrier_cookie_already_degraded() {
    let _guard = CARRIER_CHECKER_TEST_LOCK.lock().await;
    let _reset = CarrierCheckerReset;
    crate::runtime::set_carrier_degraded_checker(Arc::new(|c| c == 0xDEAD));
    let (client, _server) = tokio::io::duplex(4096);
    let session = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        crate::runtime::capture_carrier_cookie(async move {
            crate::runtime::set_captured_carrier_cookie_for_test(0xDEAD);
            let session = connect(Box::new(client), 1);
            let (_tx, rx) = oneshot::channel();
            session.drain_on(rx);
            session
        }),
    )
    .await
    .expect("install_task must not self-deadlock on degraded carrier cookie");
    assert_eq!(session.state(), SessionState::Closed);
}

#[cfg(test)]
#[tokio::test]
async fn open_tcp_dead_carrier_returns_session_error_for_retry() {
    let (client, server) = tokio::io::duplex(4096);
    let session = connect(Box::new(client), 4);
    let permit = session.try_reserve().expect("reserve permit");
    drop(server);
    let err = open_tcp(
        Arc::clone(&session),
        permit,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
        Some("example.com"),
    )
    .await
    .expect_err("dead carrier open_tcp must fail");
    assert!(
        matches!(err, OpenError::Session(_)),
        "dead carrier open_tcp must return OpenError::Session (retryable), got: {err:?}"
    );
}

#[cfg(test)]
#[tokio::test]
async fn insert_child_rejects_closed_session_after_fail() {
    let (client, _server) = tokio::io::duplex(4096);
    let session = connect(Box::new(client), 4);
    session.fail(Failure::new(io::ErrorKind::BrokenPipe, "carrier dead"));
    let (tx, _rx) = mpsc::channel(4);
    let res = session.insert_child(
        1,
        ChildSink::Tcp {
            tx,
            failure: Arc::new(Mutex::new(None)),
            ended: Arc::new(AtomicBool::new(false)),
            queued_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        },
    );
    assert!(
        res.is_err(),
        "insert_child must reject registration on a failed/closed carrier"
    );
}

#[cfg(test)]
#[tokio::test]
async fn poll_shutdown_preserves_in_flight_downlink_until_peer_end() {
    let (client, mut server) = tokio::io::duplex(4096);
    let session = connect(Box::new(client), 4);
    let permit = session.try_reserve().expect("reserve permit");
    let mut stream = open_tcp(
        Arc::clone(&session),
        permit,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80),
        Some("example.com"),
    )
    .await
    .expect("open tcp");

    // Read STATUS_NEW from server side.
    let new_frame = read_frame(&mut server).await.expect("read NEW");
    assert_eq!(new_frame.status, STATUS_NEW);
    let id = new_frame.id;

    // Client performs TCP half-close (FIN) via shutdown().
    stream.shutdown().await.expect("shutdown sends END");
    let end = read_frame(&mut server).await.expect("read END");
    assert_eq!(end.status, STATUS_END);
    assert_eq!(end.id, id);

    // Server sends remaining HTTP response payload AFTER client's half-close, then STATUS_END.
    let reply = b"HTTP/1.1 200 OK\r\n\r\nhello";
    let keep = metadata_frame(base_metadata(id, STATUS_KEEP, OPTION_DATA), Some(reply)).unwrap();
    server.write_all(&keep).await.unwrap();
    server.write_all(&end_frame(id)).await.unwrap();
    server.flush().await.unwrap();

    let mut got = Vec::new();
    stream
        .read_to_end(&mut got)
        .await
        .expect("half-closed stream must still receive server response");
    assert_eq!(got, reply);
}
