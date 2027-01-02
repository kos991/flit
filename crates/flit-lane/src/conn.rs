use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::config::FlitLaneNodeConfig;
use crate::sockopt::{raw_socket_fd, tune_lane_tcp};
use crate::wire::{
    ALIGNED_DATA_CHUNK_LEN, BULK_PROMOTION_BYTES, FIRST_BURST_PRIO_BYTES, Frame,
    INITIAL_STREAM_WINDOW, INTERACTIVE_DATA_CHUNK_LEN, KIND_DATA, KIND_DATA_PAD, KIND_FIN,
    KIND_OPEN_TCP, KIND_OPEN_UDP, KIND_PING, KIND_PONG, KIND_RST, KIND_WINDOW_UPDATE,
    MAX_FRAME_PAYLOAD, MAX_UDP_DATAGRAM, RECORD_IDLE_RESET, TargetAddr,
    WINDOW_REPLENISH_THRESHOLD, build_client_auth_record, build_shaped_data_frame,
    dynamic_record_target, encode_frame_into, extract_data_payload, read_and_verify_server_ack,
    read_frame, write_record_chunks,
};

/// Synthetic local RST reason codes emitted when a lane closes before streams finish.
pub const RST_CODE_TRANSPORT_EOF: u8 = 0xFF;
pub const RST_CODE_MBB_DRAIN_TIMEOUT: u8 = 0xFE;
pub const RST_CODE_PING_TIMEOUT: u8 = 0xFD;
pub const RST_CODE_WRITE_ERROR: u8 = 0xFC;
pub const RST_CODE_LOCAL_EVICT: u8 = 0xFB;

pub struct StreamSendWindow {
    avail: AtomicI64,
    closed: AtomicBool,
    notify: Notify,
}

impl StreamSendWindow {
    pub fn new(initial: i64) -> Self {
        Self {
            avail: AtomicI64::new(initial),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    pub fn add_credit(&self, delta: u32) {
        if delta == 0 {
            return;
        }
        self.avail.fetch_add(i64::from(delta), Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub async fn acquire(&self, want: usize) -> io::Result<usize> {
        if want == 0 {
            return Ok(0);
        }
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "lane stream closed"));
            }
            let cur = self.avail.load(Ordering::Acquire);
            if cur > 0 {
                let take = (want as i64).min(cur);
                if self
                    .avail
                    .compare_exchange(cur, cur - take, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Ok(take as usize);
                }
                continue;
            }
            notified.await;
        }
    }
}

pub enum InboundEvent {
    Data(Bytes),
    Fin,
    Rst(u8),
}

struct StreamEntry {
    tx: mpsc::UnboundedSender<InboundEvent>,
    send_window: Arc<StreamSendWindow>,
    inbound_buffered: Arc<AtomicUsize>,
    cancelled: Arc<AtomicBool>,
}

struct OutboundDataItem {
    frame: Frame,
    queued_len: usize,
    cancelled: Option<Arc<AtomicBool>>,
}

pub struct RollPolicy {
    pub max_bytes: u64,
    pub max_age: Duration,
    pub on_threshold: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_dirty_retire: Option<Arc<dyn Fn() + Send + Sync>>,
}

pub struct LaneConnection {
    lane_id: usize,
    generation: u64,
    raw_fd: Option<i32>,
    created_at: Instant,
    roll_policy: RollPolicy,
    roll_triggered: AtomicBool,
    draining: AtomicBool,
    closed: AtomicBool,

    next_stream_id: AtomicU32,
    active_streams: AtomicUsize,
    active_tcp_streams: AtomicUsize,
    bulk_streams: AtomicUsize,
    queued_bytes: AtomicUsize,
    total_bytes: AtomicU64,
    ewma_rtt_us: AtomicU64,
    next_ping_id: AtomicU64,
    last_activity_ms: AtomicU64,

    closed_tx: tokio::sync::watch::Sender<bool>,
    ctrl_tx: mpsc::UnboundedSender<Frame>,
    prio_data_tx: mpsc::Sender<OutboundDataItem>,
    bulk_data_tx: mpsc::Sender<OutboundDataItem>,
    streams: Mutex<HashMap<u32, StreamEntry>>,
    pings: Mutex<HashMap<u64, (Instant, oneshot::Sender<u64>)>>,
}

impl LaneConnection {
    pub async fn connect(
        cfg: &FlitLaneNodeConfig,
        lane_id: usize,
        generation: u64,
        roll_policy: RollPolicy,
        dial_timeout: Duration,
    ) -> Result<Arc<Self>> {
        let is_express = cfg.lanes > 1 && lane_id == 0;
        let lane_role = if is_express { 0 } else { 1 };
        let dial_start = Instant::now();

        let candidates = tokio::time::timeout(
            dial_timeout,
            crate::legacy::resolve_host_happy_eyeballs(&cfg.host, cfg.port),
        )
        .await
        .with_context(|| format!("DNS lookup timeout for {}:{}", cfg.host, cfg.port))??;
        let rem_timeout = dial_timeout
            .saturating_sub(dial_start.elapsed())
            .max(Duration::from_millis(100));
        let tcp = crate::server::connect_happy_eyeballs(&candidates, rem_timeout)
            .await
            .with_context(|| format!("connect failed to {}:{}", cfg.host, cfg.port))?;
        tune_lane_tcp(&tcp, is_express, cfg.dscp_ef);
        let raw_fd = raw_socket_fd(&tcp);

        let t0 = Instant::now();
        let auth = build_client_auth_record(&cfg.token, lane_role);
        let mut tls = tokio::time::timeout(
            dial_timeout,
            crate::chrome_tls::connect_chrome_tls_with_early_app_data(tcp, cfg, &auth.wire),
        )
        .await
        .context("TLS 1.3 handshake timeout")?
        .context("TLS 1.3 handshake failed")?;

        tokio::time::timeout(
            dial_timeout,
            read_and_verify_server_ack(&mut tls, &cfg.token, &auth.nonce),
        )
        .await
        .context("flit-lane auth handshake timeout")??;

        let init_rtt_us = (t0.elapsed().as_micros() as u64 / 2).max(200);
        let (mut rd, mut wr) = tokio::io::split(tls);
        // Bound client userspace upload channels tightly (`32` prio / `8` bulk = `256 KiB` max per lane)
        // so TCP backpressure reaches LAN uploaders immediately instead of buffering tens of MiB
        // that choke asymmetric 50 Mbps home optical-modem uplinks after a burst ends!
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Frame>();
        let (prio_data_tx, mut prio_data_rx) = mpsc::channel::<OutboundDataItem>(32);
        let (bulk_data_tx, mut bulk_data_rx) = mpsc::channel::<OutboundDataItem>(8);
        let (closed_tx, mut closed_rx) = tokio::sync::watch::channel(false);

        let conn = Arc::new(Self {
            lane_id,
            generation,
            raw_fd,
            created_at: Instant::now(),
            roll_policy,
            roll_triggered: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            next_stream_id: AtomicU32::new(1),
            active_streams: AtomicUsize::new(0),
            active_tcp_streams: AtomicUsize::new(0),
            bulk_streams: AtomicUsize::new(0),
            queued_bytes: AtomicUsize::new(0),
            total_bytes: AtomicU64::new(0),
            ewma_rtt_us: AtomicU64::new(init_rtt_us),
            next_ping_id: AtomicU64::new(1),
            last_activity_ms: AtomicU64::new(0),
            closed_tx,
            ctrl_tx,
            prio_data_tx,
            bulk_data_tx,
            streams: Mutex::new(HashMap::new()),
            pings: Mutex::new(HashMap::new()),
        });

        // Coalescing 3-tier priority writer loop (`ctrl > prio_first_32k > bulk`):
        // packs ready frames into clean outer TLS 1.3 records, eliminating 7B standalone header records
        // and Mux-over-TLS tail-fragment sawtooth while letting interactive streams preempt bulk queues!
        let weak_w = Arc::downgrade(&conn);
        tokio::spawn(async move {
            let mut ctrl_open = true;
            let mut prio_open = true;
            let mut bulk_open = true;
            let mut coalesce_buf = Vec::with_capacity(MAX_FRAME_PAYLOAD + 1024);
            let mut continuous_bytes: u64 = 0;
            let mut last_write_at: Option<Instant> = None;

            let is_cancelled = |item: &OutboundDataItem| -> bool {
                matches!(item.frame.kind, KIND_DATA | KIND_DATA_PAD)
                    && item
                        .cancelled
                        .as_ref()
                        .is_some_and(|ab| ab.load(Ordering::Acquire))
            };

            while (ctrl_open || prio_open || bulk_open) && !*closed_rx.borrow() {
                coalesce_buf.clear();
                let mut batch_data_bytes: usize = 0;
                let mut first_was_open_tcp = false;
                let mut has_prio_or_ctrl = false;

                tokio::select! {
                    biased;
                    _ = closed_rx.changed() => break,
                    mc = ctrl_rx.recv(), if ctrl_open => {
                        match mc {
                            Some(frame) => {
                                has_prio_or_ctrl = true;
                                first_was_open_tcp = frame.kind == KIND_OPEN_TCP;
                                if encode_frame_into(&mut coalesce_buf, &frame).is_err() {
                                    break;
                                }
                            }
                            None => {
                                ctrl_open = false;
                                continue;
                            }
                        }
                    }
                    mp = prio_data_rx.recv(), if prio_open => {
                        match mp {
                            Some(item) => {
                                if is_cancelled(&item) {
                                    if let Some(c) = weak_w.upgrade() {
                                        c.queued_bytes.fetch_sub(item.queued_len, Ordering::Relaxed);
                                    }
                                    continue;
                                }
                                has_prio_or_ctrl = true;
                                if encode_frame_into(&mut coalesce_buf, &item.frame).is_err() {
                                    break;
                                }
                                batch_data_bytes += item.queued_len;
                            }
                            None => {
                                prio_open = false;
                                continue;
                            }
                        }
                    }
                    mb = bulk_data_rx.recv(), if bulk_open => {
                        match mb {
                            Some(item) => {
                                if is_cancelled(&item) {
                                    if let Some(c) = weak_w.upgrade() {
                                        c.queued_bytes.fetch_sub(item.queued_len, Ordering::Relaxed);
                                    }
                                    continue;
                                }
                                if encode_frame_into(&mut coalesce_buf, &item.frame).is_err() {
                                    break;
                                }
                                batch_data_bytes += item.queued_len;
                            }
                            None => {
                                bulk_open = false;
                                continue;
                            }
                        }
                    }
                }

                // Micro-yield once after `OPEN_TCP` so an immediately-following `ClientHello` / `HTTP GET`
                // from the relay task fuses into the exact same outer TLS 1.3 record and single WAN TCP packet!
                if first_was_open_tcp && prio_data_rx.is_empty() {
                    tokio::task::yield_now().await;
                }

                let idle_elapsed = last_write_at
                    .map(|t| t.elapsed())
                    .unwrap_or(RECORD_IDLE_RESET);
                if idle_elapsed >= RECORD_IDLE_RESET {
                    continuous_bytes = 0;
                }
                let mut record_target =
                    dynamic_record_target(has_prio_or_ctrl, continuous_bytes, idle_elapsed);

                // Coalesce any immediately-ready frames up to dynamic outer TLS record target
                while coalesce_buf.len() < record_target && !*closed_rx.borrow() {
                    if ctrl_open {
                        match ctrl_rx.try_recv() {
                            Ok(frame) => {
                                has_prio_or_ctrl = true;
                                record_target = dynamic_record_target(
                                    has_prio_or_ctrl,
                                    continuous_bytes,
                                    idle_elapsed,
                                );
                                let _ = encode_frame_into(&mut coalesce_buf, &frame);
                                continue;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => {}
                            Err(mpsc::error::TryRecvError::Disconnected) => ctrl_open = false,
                        }
                    }
                    if prio_open {
                        match prio_data_rx.try_recv() {
                            Ok(item) => {
                                if is_cancelled(&item) {
                                    if let Some(c) = weak_w.upgrade() {
                                        c.queued_bytes.fetch_sub(item.queued_len, Ordering::Relaxed);
                                    }
                                } else {
                                    has_prio_or_ctrl = true;
                                    record_target = dynamic_record_target(
                                        has_prio_or_ctrl,
                                        continuous_bytes,
                                        idle_elapsed,
                                    );
                                    let _ = encode_frame_into(&mut coalesce_buf, &item.frame);
                                    batch_data_bytes += item.queued_len;
                                }
                                continue;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => {}
                            Err(mpsc::error::TryRecvError::Disconnected) => prio_open = false,
                        }
                    }
                    if bulk_open && coalesce_buf.len() < record_target.min(4096) {
                        match bulk_data_rx.try_recv() {
                            Ok(item) => {
                                if is_cancelled(&item) {
                                    if let Some(c) = weak_w.upgrade() {
                                        c.queued_bytes.fetch_sub(item.queued_len, Ordering::Relaxed);
                                    }
                                } else {
                                    let _ = encode_frame_into(&mut coalesce_buf, &item.frame);
                                    batch_data_bytes += item.queued_len;
                                }
                                continue;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => {}
                            Err(mpsc::error::TryRecvError::Disconnected) => bulk_open = false,
                        }
                    }
                    break;
                }

                if coalesce_buf.is_empty() {
                    continue;
                }
                let write_res = write_record_chunks(&mut wr, &coalesce_buf, record_target).await;
                continuous_bytes = continuous_bytes.saturating_add(coalesce_buf.len() as u64);
                last_write_at = Some(Instant::now());
                if batch_data_bytes > 0
                    && let Some(c) = weak_w.upgrade()
                {
                    c.queued_bytes.fetch_sub(batch_data_bytes, Ordering::Relaxed);
                }
                if write_res.is_err() {
                    if let Some(c) = weak_w.upgrade() {
                        c.mark_closed_with_code(RST_CODE_WRITE_ERROR);
                    }
                    return;
                }
                if batch_data_bytes > 0
                    && let Some(c) = weak_w.upgrade()
                {
                    c.record_bytes(batch_data_bytes as u64);
                }
            }
            let _ = wr.shutdown().await;
            if let Some(c) = weak_w.upgrade() {
                c.mark_closed_with_code(RST_CODE_WRITE_ERROR);
            }
        });

        // Reader loop: holds Weak<Self> so dropping all callers + mark_closed() releases Arc immediately
        let weak_r = Arc::downgrade(&conn);
        let mut closed_rx_r = conn.closed_tx.subscribe();
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    _ = closed_rx_r.changed() => break,
                    res = read_frame(&mut rd) => match res {
                        Ok(f) => f,
                        Err(_) => break,
                    }
                };
                let Some(conn_r) = weak_r.upgrade() else {
                    break;
                };
                match frame.kind {
                    KIND_PING => {
                        let _ = conn_r.ctrl_tx.send(Frame::new(KIND_PONG, 0, frame.payload));
                    }
                    KIND_PONG => {
                        if frame.payload.len() == 8 {
                            let ping_id =
                                u64::from_be_bytes(frame.payload[0..8].try_into().unwrap());
                            let waiter = conn_r.pings.lock().unwrap().remove(&ping_id);
                            if let Some((sent_at, tx)) = waiter {
                                let rtt_us = (sent_at.elapsed().as_micros() as u64).max(50);
                                conn_r.observe_rtt_us(rtt_us);
                                let _ = tx.send(rtt_us);
                            }
                        }
                    }
                    KIND_WINDOW_UPDATE => {
                        if frame.stream_id > 0 && frame.payload.len() == 4 {
                            let delta =
                                u32::from_be_bytes(frame.payload[0..4].try_into().unwrap());
                            let win = conn_r
                                .streams
                                .lock()
                                .unwrap()
                                .get(&frame.stream_id)
                                .map(|s| Arc::clone(&s.send_window));
                            if let Some(w) = win {
                                w.add_credit(delta);
                            }
                        }
                    }
                    KIND_DATA | KIND_DATA_PAD => {
                        let stream_id = frame.stream_id;
                        let wire_len = frame.payload.len();
                        conn_r.record_bytes(wire_len as u64);
                        let payload = match extract_data_payload(frame) {
                            Ok(Some(p)) => p,
                            Ok(None) => continue,
                            Err(_) => break,
                        };
                        let len = payload.len();
                        let target = {
                            let map = conn_r.streams.lock().unwrap();
                            map.get(&stream_id)
                                .map(|s| (s.tx.clone(), Arc::clone(&s.inbound_buffered)))
                        };
                        if let Some((tx, buffered)) = target {
                            let prev = buffered.fetch_add(len, Ordering::Relaxed);
                            if prev + len > (INITIAL_STREAM_WINDOW as usize) * 2 {
                                // Hard protocol guard against misbehaving peer ignoring window
                                conn_r.streams.lock().unwrap().remove(&stream_id);
                                let _ = conn_r.ctrl_tx.send(Frame::rst(stream_id, 2));
                            } else if tx.send(InboundEvent::Data(payload)).is_err() {
                                buffered.fetch_sub(len, Ordering::Relaxed);
                                conn_r.streams.lock().unwrap().remove(&stream_id);
                                let _ = conn_r.ctrl_tx.send(Frame::rst(stream_id, 1));
                            }
                        }
                    }
                    KIND_FIN => {
                        let tx = conn_r
                            .streams
                            .lock()
                            .unwrap()
                            .get(&frame.stream_id)
                            .map(|s| s.tx.clone());
                        if let Some(tx) = tx {
                            let _ = tx.send(InboundEvent::Fin);
                        }
                    }
                    KIND_RST => {
                        let code = frame.payload.first().copied().unwrap_or(0);
                        let removed = conn_r.streams.lock().unwrap().remove(&frame.stream_id);
                        if let Some(ent) = removed {
                            ent.cancelled.store(true, Ordering::Release);
                            ent.send_window.close();
                            let _ = ent.tx.send(InboundEvent::Rst(code));
                        }
                    }
                    _ => {}
                }
            }
            if let Some(conn_r) = weak_r.upgrade() {
                conn_r.mark_closed_with_code(RST_CODE_TRANSPORT_EOF);
            }
        });

        Ok(conn)
    }

    fn observe_rtt_us(&self, sample_us: u64) {
        let prev = self.ewma_rtt_us.load(Ordering::Relaxed);
        let next = if prev == 0 {
            sample_us
        } else {
            (prev * 3 + sample_us) / 4
        };
        self.ewma_rtt_us.store(next.max(50), Ordering::Relaxed);
    }

    fn record_bytes(&self, n: u64) {
        self.touch_activity();
        let total = self.total_bytes.fetch_add(n, Ordering::Relaxed) + n;
        if !self.roll_triggered.load(Ordering::Relaxed)
            && (total >= self.roll_policy.max_bytes
                || self.created_at.elapsed() >= self.roll_policy.max_age)
            && self
                .roll_triggered
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            && let Some(ref cb) = self.roll_policy.on_threshold
        {
            cb();
        }
    }

    pub fn reset_roll_trigger(&self) {
        self.roll_triggered.store(false, Ordering::Release);
    }

    pub fn mark_closed(&self) {
        self.mark_closed_with_code(RST_CODE_TRANSPORT_EOF);
    }

    pub fn mark_closed_with_code(&self, code: u8) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.closed_tx.send(true);
            let mut map = self.streams.lock().unwrap();
            for (_, ent) in map.drain() {
                ent.send_window.close();
                let _ = ent.tx.send(InboundEvent::Rst(code));
            }
            let mut pings = self.pings.lock().unwrap();
            pings.clear();
        }
    }

    fn retire_dirty_download(&self, remaining_active: usize) {
        self.set_draining(true);
        if remaining_active == 0 {
            self.mark_closed();
        }
        if let Some(ref cb) = self.roll_policy.on_dirty_retire {
            cb();
        }
    }

    pub fn is_healthy(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && !self.draining.load(Ordering::Acquire)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn set_draining(&self, val: bool) {
        self.draining.store(val, Ordering::Release);
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub fn total_bytes_exceeded_or_draining(&self) -> bool {
        self.is_draining()
            || self.total_bytes.load(Ordering::Relaxed) >= self.roll_policy.max_bytes
            || self.created_at.elapsed() >= self.roll_policy.max_age
    }

    pub fn lane_id(&self) -> usize {
        self.lane_id
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn raw_fd(&self) -> Option<i32> {
        self.raw_fd
    }

    pub fn active_streams(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    pub fn active_tcp_streams(&self) -> usize {
        self.active_tcp_streams.load(Ordering::Acquire)
    }

    pub fn bulk_streams(&self) -> usize {
        self.bulk_streams.load(Ordering::Acquire)
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Relaxed)
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes.load(Ordering::Relaxed)
    }

    pub fn pending_outbound_bytes(&self) -> usize {
        self.queued_bytes
            .load(Ordering::Relaxed)
            .saturating_add(crate::sockopt::socket_unsent_bytes(self.raw_fd))
    }

    pub fn ewma_rtt_ms(&self) -> f64 {
        (self.ewma_rtt_us.load(Ordering::Relaxed) as f64) / 1000.0
    }

    fn touch_activity(&self) {
        let now_ms = self.created_at.elapsed().as_millis() as u64;
        self.last_activity_ms.store(now_ms, Ordering::Release);
    }

    pub fn last_activity_elapsed(&self) -> Duration {
        let now_ms = self.created_at.elapsed().as_millis() as u64;
        let last_ms = self.last_activity_ms.load(Ordering::Acquire);
        Duration::from_millis(now_ms.saturating_sub(last_ms))
    }

    pub fn idle_duration(&self) -> Option<Duration> {
        if self.active_streams() > 0 {
            return None;
        }
        Some(self.last_activity_elapsed())
    }

    pub async fn ping(&self, timeout: Duration) -> Result<Duration> {
        if self.is_closed() {
            anyhow::bail!("lane connection closed");
        }
        let ping_id = self.next_ping_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pings.lock().unwrap().insert(ping_id, (Instant::now(), tx));
        if self.ctrl_tx.send(Frame::ping(ping_id)).is_err() {
            self.pings.lock().unwrap().remove(&ping_id);
            self.mark_closed_with_code(RST_CODE_WRITE_ERROR);
            anyhow::bail!("lane control channel closed");
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(rtt_us)) => Ok(Duration::from_micros(rtt_us)),
            _ => {
                self.pings.lock().unwrap().remove(&ping_id);
                self.mark_closed_with_code(RST_CODE_PING_TIMEOUT);
                anyhow::bail!("lane ping timeout")
            }
        }
    }

    pub async fn open_tcp_stream(self: &Arc<Self>, target: TargetAddr) -> io::Result<LaneStream> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "lane closed"));
        }
        let stream_id = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        let send_window = Arc::new(StreamSendWindow::new(INITIAL_STREAM_WINDOW));
        let inbound_buffered = Arc::new(AtomicUsize::new(0));
        let cancelled = Arc::new(AtomicBool::new(false));
        self.streams.lock().unwrap().insert(
            stream_id,
            StreamEntry {
                tx,
                send_window: Arc::clone(&send_window),
                inbound_buffered: Arc::clone(&inbound_buffered),
                cancelled: Arc::clone(&cancelled),
            },
        );
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        self.active_tcp_streams.fetch_add(1, Ordering::AcqRel);
        self.touch_activity();

        let mut payload = Vec::with_capacity(32);
        target.encode(&mut payload);
        let open_frame = Frame::new(KIND_OPEN_TCP, stream_id, Bytes::from(payload));
        if self.ctrl_tx.send(open_frame).is_err() {
            self.streams.lock().unwrap().remove(&stream_id);
            self.active_tcp_streams.fetch_sub(1, Ordering::AcqRel);
            self.active_streams.fetch_sub(1, Ordering::AcqRel);
            self.touch_activity();
            self.mark_closed();
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "lane writer closed"));
        }

        Ok(LaneStream::Native(NativeLaneStream {
            conn: Arc::clone(self),
            stream_id,
            rx,
            read_cur: Bytes::new(),
            inbound_buffered,
            consumed_unacked: 0,
            inbound_rx_bytes: 0,
            send_window,
            cancelled,
            transferred_bytes: Arc::new(AtomicU64::new(0)),
            outbound_bytes: Arc::new(AtomicU64::new(0)),
            outbound_frames: Arc::new(AtomicU32::new(0)),
            used_bulk_tx: Arc::new(AtomicBool::new(false)),
            promoted_bulk: Arc::new(AtomicBool::new(false)),
            local_fin_sent: false,
            remote_fin_seen: false,
            write_fut: None,
            shutdown_fut: None,
        }))
    }

    pub async fn open_udp_session(
        self: &Arc<Self>,
        target: TargetAddr,
    ) -> io::Result<LaneUdpSession> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "lane closed"));
        }
        let stream_id = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        let send_window = Arc::new(StreamSendWindow::new(INITIAL_STREAM_WINDOW));
        let inbound_buffered = Arc::new(AtomicUsize::new(0));
        let cancelled = Arc::new(AtomicBool::new(false));
        self.streams.lock().unwrap().insert(
            stream_id,
            StreamEntry {
                tx,
                send_window,
                inbound_buffered: Arc::clone(&inbound_buffered),
                cancelled,
            },
        );
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        self.touch_activity();

        let mut payload = Vec::with_capacity(32);
        target.encode(&mut payload);
        let open_frame = Frame::new(KIND_OPEN_UDP, stream_id, Bytes::from(payload));
        if self.ctrl_tx.send(open_frame).is_err() {
            self.streams.lock().unwrap().remove(&stream_id);
            self.active_streams.fetch_sub(1, Ordering::AcqRel);
            self.touch_activity();
            self.mark_closed();
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "lane writer closed"));
        }

        Ok(LaneUdpSession::Native(NativeLaneUdpSession {
            conn: Arc::clone(self),
            stream_id,
            default_target: target,
            rx: tokio::sync::Mutex::new(rx),
            inbound_buffered,
            consumed_unacked: AtomicUsize::new(0),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_stream_chunk(
        self: Arc<Self>,
        stream_id: u32,
        send_window: Arc<StreamSendWindow>,
        data: Bytes,
        transferred: Arc<AtomicU64>,
        outbound_bytes: Arc<AtomicU64>,
        outbound_frames: Arc<AtomicU32>,
        used_bulk_tx: Arc<AtomicBool>,
        promoted_bulk: Arc<AtomicBool>,
        cancelled: Arc<AtomicBool>,
    ) -> io::Result<usize> {
        let allowed = send_window.acquire(data.len()).await?;
        let slice = data.slice(0..allowed);
        let prior_out = outbound_bytes.fetch_add(allowed as u64, Ordering::Relaxed);
        let fidx = outbound_frames.fetch_add(1, Ordering::Relaxed);
        let frame = build_shaped_data_frame(stream_id, slice, prior_out, fidx);

        let use_prio = !used_bulk_tx.load(Ordering::Acquire) && prior_out < FIRST_BURST_PRIO_BYTES;
        if !use_prio {
            used_bulk_tx.store(true, Ordering::Release);
        }
        let target_tx = if use_prio {
            &self.prio_data_tx
        } else {
            &self.bulk_data_tx
        };

        let permit = target_tx.reserve().await.map_err(|_| {
            self.mark_closed();
            io::Error::new(io::ErrorKind::BrokenPipe, "lane writer closed")
        })?;
        self.queued_bytes.fetch_add(allowed, Ordering::Relaxed);
        permit.send(OutboundDataItem {
            frame,
            queued_len: allowed,
            cancelled: Some(cancelled),
        });
        let tot = transferred.fetch_add(allowed as u64, Ordering::Relaxed) + allowed as u64;
        if tot >= BULK_PROMOTION_BYTES
            && promoted_bulk
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.bulk_streams.fetch_add(1, Ordering::AcqRel);
        }
        Ok(allowed)
    }

    async fn send_stream_fin(self: Arc<Self>, stream_id: u32, used_bulk: bool) -> io::Result<()> {
        let tx = if used_bulk {
            &self.bulk_data_tx
        } else {
            &self.prio_data_tx
        };
        tx.send(OutboundDataItem {
            frame: Frame::fin(stream_id),
            queued_len: 0,
            cancelled: None,
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "lane data writer closed"))
    }
}

type WriteFut = Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>;
type ShutdownFut = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

pub enum LaneStream {
    Native(NativeLaneStream),
    Quic(crate::quic_udp::QuicLaneTcpStream),
    Legacy(Box<dyn crate::legacy::AsyncStream>),
}

impl LaneStream {
    pub fn from_legacy(stream: Box<dyn crate::legacy::AsyncStream>) -> Self {
        Self::Legacy(stream)
    }

    pub fn transport_kind(&self) -> &'static str {
        match self {
            Self::Native(_) => "tcp_lane",
            Self::Quic(_) => "quic_tcp",
            Self::Legacy(_) => "legacy",
        }
    }

    pub fn lane_id(&self) -> usize {
        match self {
            Self::Native(s) => s.lane_id(),
            Self::Quic(_) => 0,
            Self::Legacy(_) => 0,
        }
    }

    pub fn conn_generation(&self) -> u64 {
        match self {
            Self::Native(s) => s.conn_generation(),
            Self::Quic(s) => s.conn_generation(),
            Self::Legacy(_) => 1,
        }
    }

    pub fn carrier_fd(&self) -> Option<i32> {
        match self {
            Self::Native(s) => s.carrier_fd(),
            Self::Quic(_) => None,
            Self::Legacy(_) => None,
        }
    }
}

impl AsyncRead for LaneStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Native(s) => Pin::new(s).poll_read(cx, buf),
            Self::Quic(s) => Pin::new(s).poll_read(cx, buf),
            Self::Legacy(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LaneStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Native(s) => Pin::new(s).poll_write(cx, buf),
            Self::Quic(s) => Pin::new(s).poll_write(cx, buf),
            Self::Legacy(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Native(s) => Pin::new(s).poll_flush(cx),
            Self::Quic(s) => Pin::new(s).poll_flush(cx),
            Self::Legacy(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Native(s) => Pin::new(s).poll_shutdown(cx),
            Self::Quic(s) => Pin::new(s).poll_shutdown(cx),
            Self::Legacy(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct NativeLaneStream {
    conn: Arc<LaneConnection>,
    stream_id: u32,
    rx: mpsc::UnboundedReceiver<InboundEvent>,
    read_cur: Bytes,
    inbound_buffered: Arc<AtomicUsize>,
    consumed_unacked: usize,
    inbound_rx_bytes: u64,
    send_window: Arc<StreamSendWindow>,
    cancelled: Arc<AtomicBool>,
    transferred_bytes: Arc<AtomicU64>,
    outbound_bytes: Arc<AtomicU64>,
    outbound_frames: Arc<AtomicU32>,
    used_bulk_tx: Arc<AtomicBool>,
    promoted_bulk: Arc<AtomicBool>,
    local_fin_sent: bool,
    remote_fin_seen: bool,
    write_fut: Option<WriteFut>,
    shutdown_fut: Option<ShutdownFut>,
}

impl NativeLaneStream {
    pub fn lane_id(&self) -> usize {
        self.conn.lane_id()
    }

    pub fn conn_generation(&self) -> u64 {
        self.conn.generation()
    }

    pub fn carrier_fd(&self) -> Option<i32> {
        self.conn.raw_fd()
    }

    fn note_inbound_consumed(&mut self, bytes: usize) {
        self.inbound_buffered.fetch_sub(bytes, Ordering::Relaxed);
        self.inbound_rx_bytes = self.inbound_rx_bytes.saturating_add(bytes as u64);
        let tot = self
            .transferred_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed)
            + bytes as u64;
        if tot >= BULK_PROMOTION_BYTES
            && self
                .promoted_bulk
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.conn.bulk_streams.fetch_add(1, Ordering::AcqRel);
        }
        self.consumed_unacked += bytes;
        if self.consumed_unacked >= WINDOW_REPLENISH_THRESHOLD {
            let delta = self.consumed_unacked as u32;
            self.consumed_unacked = 0;
            let _ = self
                .conn
                .ctrl_tx
                .send(Frame::window_update(self.stream_id, delta));
        }
    }
}

impl AsyncRead for NativeLaneStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.read_cur.is_empty() {
                let n = buf.remaining().min(this.read_cur.len());
                let chunk = this.read_cur.split_to(n);
                buf.put_slice(&chunk);
                this.note_inbound_consumed(n);
                return Poll::Ready(Ok(()));
            }
            if this.remote_fin_seen {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(InboundEvent::Data(bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    this.read_cur = bytes;
                }
                Poll::Ready(Some(InboundEvent::Fin)) => {
                    this.remote_fin_seen = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(InboundEvent::Rst(code))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("flit-lane stream reset (code={code})"),
                    )));
                }
                Poll::Ready(None) => {
                    this.remote_fin_seen = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "flit-lane carrier closed before FIN",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for NativeLaneStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.local_fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream write half already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_fut.is_none() {
            let max_chunk = if !this.used_bulk_tx.load(Ordering::Acquire)
                && this.outbound_bytes.load(Ordering::Relaxed) < FIRST_BURST_PRIO_BYTES
            {
                INTERACTIVE_DATA_CHUNK_LEN
            } else {
                ALIGNED_DATA_CHUNK_LEN
            };
            let take = buf.len().min(max_chunk);
            let data = Bytes::copy_from_slice(&buf[..take]);
            this.write_fut = Some(Box::pin(Arc::clone(&this.conn).send_stream_chunk(
                this.stream_id,
                Arc::clone(&this.send_window),
                data,
                Arc::clone(&this.transferred_bytes),
                Arc::clone(&this.outbound_bytes),
                Arc::clone(&this.outbound_frames),
                Arc::clone(&this.used_bulk_tx),
                Arc::clone(&this.promoted_bulk),
                Arc::clone(&this.cancelled),
            )));
        }
        let res = this.write_fut.as_mut().unwrap().as_mut().poll(cx);
        if res.is_ready() {
            this.write_fut = None;
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(ref mut fut) = this.write_fut {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(_)) => {
                    this.write_fut = None;
                }
                Poll::Ready(Err(e)) => {
                    this.write_fut = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(ref mut fut) = this.write_fut {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(_)) => this.write_fut = None,
                Poll::Ready(Err(e)) => {
                    this.write_fut = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if this.local_fin_sent {
            return Poll::Ready(Ok(()));
        }
        if this.shutdown_fut.is_none() {
            let used_bulk = this.used_bulk_tx.load(Ordering::Acquire);
            this.shutdown_fut = Some(Box::pin(
                Arc::clone(&this.conn).send_stream_fin(this.stream_id, used_bulk),
            ));
        }
        match this.shutdown_fut.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Ready(res) => {
                this.shutdown_fut = None;
                this.local_fin_sent = true;
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for NativeLaneStream {
    fn drop(&mut self) {
        self.conn.streams.lock().unwrap().remove(&self.stream_id);
        if self.promoted_bulk.load(Ordering::Acquire) {
            self.conn.bulk_streams.fetch_sub(1, Ordering::AcqRel);
        }
        self.conn.active_tcp_streams.fetch_sub(1, Ordering::AcqRel);
        let prev_active = self.conn.active_streams.fetch_sub(1, Ordering::AcqRel);
        let remaining_active = prev_active.saturating_sub(1);
        self.conn.touch_activity();

        if !self.local_fin_sent {
            self.cancelled.store(true, Ordering::Release);
        }
        let total_downstream = self
            .inbound_rx_bytes
            .saturating_add((self.read_cur.len() + self.inbound_buffered.load(Ordering::Relaxed)) as u64);
        let has_unconsumed_flood =
            !self.read_cur.is_empty() || self.inbound_buffered.load(Ordering::Acquire) > 0;
        let dirty_download_abort = !self.remote_fin_seen
            && total_downstream >= 64 * 1024
            && (!self.local_fin_sent || has_unconsumed_flood);

        if dirty_download_abort && !self.conn.is_closed() {
            if remaining_active > 0 {
                let _ = self.conn.ctrl_tx.send(Frame::rst(self.stream_id, 0));
            }
            self.conn.retire_dirty_download(remaining_active);
        } else if !(self.local_fin_sent && self.remote_fin_seen) && !self.conn.is_closed() {
            let _ = self.conn.ctrl_tx.send(Frame::rst(self.stream_id, 0));
        }
    }
}

pub enum LaneUdpSession {
    Native(NativeLaneUdpSession),
    Quic(crate::quic_udp::QuicLaneUdpSession),
    Legacy(Box<dyn crate::legacy::LegacyUdpBackend>),
}

impl LaneUdpSession {
    pub fn from_legacy(backend: Box<dyn crate::legacy::LegacyUdpBackend>) -> Self {
        Self::Legacy(backend)
    }

    pub fn transport_kind(&self) -> &'static str {
        match self {
            Self::Native(_) => "tcp_lane",
            Self::Quic(_) => "quic_udp",
            Self::Legacy(_) => "legacy",
        }
    }

    pub fn current_hop_port(&self) -> Option<u16> {
        match self {
            Self::Quic(q) => q.current_hop_port(),
            _ => None,
        }
    }

    pub fn lane_id(&self) -> usize {
        match self {
            Self::Native(u) => u.lane_id(),
            Self::Quic(_) => 0,
            Self::Legacy(_) => 0,
        }
    }

    pub async fn send_packet(&self, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Native(u) => u.send_packet(payload).await,
            Self::Quic(u) => u.send_packet(payload).await,
            Self::Legacy(u) => u.send_packet(payload).await,
        }
    }

    /// Sends a UDP datagram to an explicit destination on this session (Full-Cone NAT semantics).
    pub async fn send_packet_to(&self, target: TargetAddr, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Native(u) => u.send_packet_to(&target, payload).await,
            Self::Quic(u) => u.send_packet_to(&target, payload).await,
            Self::Legacy(u) => u.send_packet(payload).await,
        }
    }

    pub async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Native(u) => u.recv_packet(buf).await,
            Self::Quic(u) => u.recv_packet(buf).await,
            Self::Legacy(u) => u.recv_packet(buf).await,
        }
    }
}

pub struct NativeLaneUdpSession {
    conn: Arc<LaneConnection>,
    stream_id: u32,
    default_target: TargetAddr,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<InboundEvent>>,
    inbound_buffered: Arc<AtomicUsize>,
    consumed_unacked: AtomicUsize,
}

impl NativeLaneUdpSession {
    pub fn lane_id(&self) -> usize {
        self.conn.lane_id()
    }

    pub async fn send_packet(&self, payload: &[u8]) -> io::Result<()> {
        self.send_packet_to(&self.default_target, payload).await
    }

    pub async fn send_packet_to(&self, target: &TargetAddr, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_UDP_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP datagram exceeds 16KiB limit",
            ));
        }
        let mut wire = Vec::with_capacity(24 + payload.len());
        target.encode(&mut wire);
        wire.extend_from_slice(payload);
        let frame = Frame::new(KIND_DATA, self.stream_id, Bytes::from(wire));
        // Route small Express UDP (<= 512B, e.g. DNS) via priority ctrl_tx; larger UDP via data_tx
        if payload.len() <= 512 {
            self.conn
                .ctrl_tx
                .send(frame)
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "lane ctrl closed"))?;
        } else {
            let permit = self.conn.bulk_data_tx.reserve().await.map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "lane data closed")
            })?;
            let len = payload.len();
            self.conn.queued_bytes.fetch_add(len, Ordering::Relaxed);
            permit.send(OutboundDataItem {
                queued_len: len,
                frame,
                cancelled: None,
            });
        }
        Ok(())
    }

    pub async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        loop {
            match rx.recv().await {
                Some(InboundEvent::Data(bytes)) => {
                    let blen = bytes.len();
                    self.inbound_buffered.fetch_sub(blen, Ordering::Relaxed);
                    let prev = self.consumed_unacked.fetch_add(blen, Ordering::Relaxed) + blen;
                    if prev >= WINDOW_REPLENISH_THRESHOLD {
                        self.consumed_unacked.store(0, Ordering::Relaxed);
                        let _ = self
                            .conn
                            .ctrl_tx
                            .send(Frame::window_update(self.stream_id, prev as u32));
                    }
                    let Ok((from_target, hdr_len)) = TargetAddr::decode(&bytes) else {
                        continue;
                    };
                    let dgram = &bytes[hdr_len..];
                    let copy_len = buf.len().min(dgram.len());
                    buf[..copy_len].copy_from_slice(&dgram[..copy_len]);
                    return Ok((copy_len, from_target.to_socket_addr_lossy()));
                }
                Some(InboundEvent::Fin | InboundEvent::Rst(_)) | None => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "UDP session closed",
                    ));
                }
            }
        }
    }
}

impl Drop for NativeLaneUdpSession {
    fn drop(&mut self) {
        self.conn.streams.lock().unwrap().remove(&self.stream_id);
        self.conn.active_streams.fetch_sub(1, Ordering::AcqRel);
        self.conn.touch_activity();
        if !self.conn.is_closed() {
            let _ = self.conn.ctrl_tx.send(Frame::rst(self.stream_id, 0));
        }
    }
}
