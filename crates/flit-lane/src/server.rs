use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::sync::{Notify, mpsc, watch};
use tokio_rustls::TlsAcceptor;

use crate::config::ServerConfig;
use crate::conn::StreamSendWindow;
use crate::sockopt::tune_server_lane_tcp;
use crate::wire::{
    ALIGNED_DATA_CHUNK_LEN, AUTH_HEADER_LEN, FIRST_BURST_PRIO_BYTES, Frame, INITIAL_STREAM_WINDOW,
    INTERACTIVE_DATA_CHUNK_LEN, KIND_DATA, KIND_DATA_PAD, KIND_FIN, KIND_OPEN_TCP, KIND_OPEN_UDP,
    KIND_PING, KIND_RST, KIND_WINDOW_UPDATE, MAX_FRAME_PAYLOAD, MAX_UDP_DATAGRAM,
    RECORD_IDLE_RESET, ReplayGuard, TargetAddr, WINDOW_REPLENISH_THRESHOLD,
    build_server_ack_record, build_shaped_data_frame, dynamic_record_target, encode_frame_into,
    extract_data_payload, read_frame, verify_client_auth_header, write_record_chunks,
};

struct SharedServerState {
    acceptor: TlsAcceptor,
    tokens: Vec<[u8; 32]>,
    max_skew_secs: u64,
    fallback_addr: Option<SocketAddr>,
    replay: Arc<ReplayGuard>,
    enable_dscp_ef: bool,
}

enum ServerStreamEvent {
    Data(Bytes),
    Fin,
    Rst,
}

struct ServerStreamHandle {
    tx: mpsc::UnboundedSender<ServerStreamEvent>,
    send_window: Arc<StreamSendWindow>,
    inbound_buffered: Arc<AtomicUsize>,
    cancelled: Arc<AtomicBool>,
}

struct ServerDataItem {
    frame: Frame,
    cancelled: Option<Arc<AtomicBool>>,
}

const FAIR_BULK_MAX_PER_STREAM: usize = 4;

struct PerStreamBulkSlot {
    frames: VecDeque<ServerDataItem>,
    space_notify: Arc<Notify>,
}

impl Default for PerStreamBulkSlot {
    fn default() -> Self {
        Self {
            frames: VecDeque::with_capacity(FAIR_BULK_MAX_PER_STREAM),
            space_notify: Arc::new(Notify::new()),
        }
    }
}

struct FairBulkInner {
    slots: HashMap<u32, PerStreamBulkSlot>,
    active_ring: VecDeque<u32>,
    closed: bool,
}

#[derive(Clone)]
struct FairBulkQueue {
    inner: Arc<Mutex<FairBulkInner>>,
    has_data: Arc<Notify>,
}

impl FairBulkQueue {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(FairBulkInner {
                slots: HashMap::new(),
                active_ring: VecDeque::new(),
                closed: false,
            })),
            has_data: Arc::new(Notify::new()),
        }
    }

    async fn push(&self, stream_id: u32, item: ServerDataItem) -> Result<(), ()> {
        let mut item = Some(item);
        loop {
            let space_wait = {
                let mut inner = self.inner.lock().unwrap();
                if inner.closed {
                    return Err(());
                }
                let slot = inner.slots.entry(stream_id).or_default();
                if slot.frames.len() < FAIR_BULK_MAX_PER_STREAM {
                    let was_empty = slot.frames.is_empty();
                    slot.frames.push_back(item.take().unwrap());
                    if was_empty {
                        inner.active_ring.push_back(stream_id);
                        drop(inner);
                        self.has_data.notify_one();
                    }
                    return Ok(());
                }
                Arc::clone(&slot.space_notify)
            };
            let notified = space_wait.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let inner = self.inner.lock().unwrap();
                if inner.closed {
                    return Err(());
                }
                if inner
                    .slots
                    .get(&stream_id)
                    .is_none_or(|s| s.frames.len() < FAIR_BULK_MAX_PER_STREAM)
                {
                    continue;
                }
            }
            notified.await;
        }
    }

    fn try_pop(&self) -> Option<ServerDataItem> {
        let (item, space) = {
            let mut inner = self.inner.lock().unwrap();
            loop {
                let sid = inner.active_ring.pop_front()?;
                let Some(slot) = inner.slots.get_mut(&sid) else {
                    continue;
                };
                let Some(item) = slot.frames.pop_front() else {
                    inner.slots.remove(&sid);
                    continue;
                };
                let space = Arc::clone(&slot.space_notify);
                if slot.frames.is_empty() {
                    inner.slots.remove(&sid);
                } else {
                    inner.active_ring.push_back(sid);
                }
                break (item, space);
            }
        };
        space.notify_one();
        Some(item)
    }

    async fn recv(&self) -> Option<ServerDataItem> {
        loop {
            let notified = self.has_data.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(item) = self.try_pop() {
                return Some(item);
            }
            if self.inner.lock().unwrap().closed {
                return None;
            }
            notified.await;
        }
    }

    fn remove_stream(&self, stream_id: u32) {
        let removed = self.inner.lock().unwrap().slots.remove(&stream_id);
        if let Some(slot) = removed {
            slot.space_notify.notify_waiters();
        }
    }

    fn close(&self) {
        let waiters: Vec<Arc<Notify>> = {
            let mut inner = self.inner.lock().unwrap();
            inner.closed = true;
            inner
                .slots
                .values()
                .map(|s| Arc::clone(&s.space_notify))
                .collect()
        };
        self.has_data.notify_waiters();
        for w in waiters {
            w.notify_waiters();
        }
    }
}

pub const MAX_CONCURRENT_STREAMS_PER_LANE: usize = 512;
pub const MAX_LANE_INBOUND_BUFFERED: usize = 48 * 1024 * 1024;
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub async fn serve_with_shutdown(
    listener: TcpListener,
    cfg: ServerConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let (_reload_tx, reload_rx) = watch::channel(0u64);
    serve_with_shutdown_and_reload(listener, cfg, shutdown, reload_rx).await
}

pub async fn serve_with_shutdown_and_reload(
    listener: TcpListener,
    cfg: ServerConfig,
    mut shutdown: watch::Receiver<bool>,
    mut reload: watch::Receiver<u64>,
) -> Result<()> {
    let cert_resolver = cfg.build_cert_resolver()?;
    let acceptor = cfg.build_tls_acceptor_with_resolver(Arc::clone(&cert_resolver))?;
    let tokens = cfg.decoded_tokens()?;
    let replay = Arc::new(ReplayGuard::default());
    if cfg.enable_quic_udp {
        let cfg_q = cfg.clone();
        let res_q = Arc::clone(&cert_resolver);
        let toks_q = tokens.clone();
        let rep_q = Arc::clone(&replay);
        let shut_q = shutdown.clone();
        tokio::spawn(async move {
            if let Err(err) =
                crate::quic_udp::serve_quic_udp_with_resolver(cfg_q, res_q, toks_q, rep_q, shut_q)
                    .await
            {
                eprintln!("flit-lane-server QUIC/H3 UDP disabled due to error: {err}");
            }
        });
    }
    let state = Arc::new(SharedServerState {
        acceptor,
        tokens,
        max_skew_secs: cfg.max_skew_secs.max(30),
        fallback_addr: cfg.fallback_addr,
        replay,
        enable_dscp_ef: cfg.enable_dscp_ef,
    });

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            reloaded = reload.changed() => {
                if reloaded.is_ok() {
                    match cert_resolver.reload_now() {
                        Ok(true) => eprintln!("flit-lane-server reloaded TLS certificate (count={})", cert_resolver.reload_count()),
                        Ok(false) => {}
                        Err(err) => eprintln!("flit-lane-server cert reload failed (keeping previous cert): {err:#}"),
                    }
                }
            }
            accepted = listener.accept() => {
                let (tcp, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_client_socket(tcp, st).await;
                });
            }
        }
    }
}

fn looks_like_http_probe(buf: &[u8]) -> bool {
    const VERBS: &[&[u8]] = &[
        b"GET ",
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    VERBS.iter().any(|v| buf.starts_with(v)) || buf.windows(4).any(|w| w == b"\r\n\r\n")
}

async fn handle_client_socket(tcp: TcpStream, state: Arc<SharedServerState>) -> Result<()> {
    tune_server_lane_tcp(&tcp, false, state.enable_dscp_ef);
    let mut tls = match tokio::time::timeout(Duration::from_secs(10), state.acceptor.accept(tcp)).await {
        Ok(Ok(s)) => s,
        _ => return Ok(()),
    };

    // Read initial bytes to distinguish valid flit-lane client from browser / GFW active prober.
    // Match Nginx's default `client_header_timeout = 60s` so silent TLS probes see standard timing.
    let mut init_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    match tokio::time::timeout(Duration::from_secs(60), tls.read(&mut tmp)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Ok(()),
        Ok(Ok(n)) => init_buf.extend_from_slice(&tmp[..n]),
    }

    // Short HTTP requests (<59B) are forwarded to decoy immediately with zero artificial stall;
    // split flit-lane auth headers still get an 80ms coalesce read.
    while init_buf.len() < AUTH_HEADER_LEN && !looks_like_http_probe(&init_buf) {
        match tokio::time::timeout(Duration::from_millis(80), tls.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => init_buf.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }

    let Some(verified) = verify_client_auth_header(
        &init_buf,
        &state.tokens,
        state.max_skew_secs,
        &state.replay,
    ) else {
        return handle_transparent_fallback(tls, init_buf, state.fallback_addr).await;
    };

    tune_server_lane_tcp(
        tls.get_ref().0,
        verified.lane_role == 0,
        state.enable_dscp_ef,
    );

    // Read any remaining random padding bytes of the authenticated client auth record
    while init_buf.len() < verified.total_auth_len {
        let n = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut tmp)).await??;
        if n == 0 {
            return Ok(());
        }
        init_buf.extend_from_slice(&tmp[..n]);
    }
    let leftover = init_buf[verified.total_auth_len..].to_vec();

    let ack = build_server_ack_record(&verified.matched_token, &verified.nonce);
    tls.write_all(&ack).await?;
    tls.flush().await?;

    run_authenticated_lane(tls, leftover).await
}

async fn handle_transparent_fallback(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    initial_bytes: Vec<u8>,
    fallback_addr: Option<SocketAddr>,
) -> Result<()> {
    if let Some(fb) = fallback_addr {
        if let Ok(Ok(mut backend)) =
            tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(fb)).await
        {
            let _ = backend.set_nodelay(true);
            if !initial_bytes.is_empty() && backend.write_all(&initial_bytes).await.is_err() {
                return Ok(());
            }
            let (mut tr, mut tw) = tokio::io::split(tls);
            let (mut br, mut bw) = backend.into_split();
            let mut cbuf = [0u8; 16384];
            let mut bbuf = [0u8; 16384];
            let sleep = tokio::time::sleep(FALLBACK_IDLE_TIMEOUT);
            tokio::pin!(sleep);
            let mut c_eof = false;
            let mut b_eof = false;
            while !(c_eof && b_eof) {
                tokio::select! {
                    () = &mut sleep => break,
                    res = tr.read(&mut cbuf), if !c_eof => {
                        match res {
                            Ok(0) => {
                                c_eof = true;
                                let _ = bw.shutdown().await;
                            }
                            Ok(n) => {
                                if bw.write_all(&cbuf[..n]).await.is_err() {
                                    break;
                                }
                                sleep.as_mut().reset(tokio::time::Instant::now() + FALLBACK_IDLE_TIMEOUT);
                            }
                            Err(_) => break,
                        }
                    }
                    res = br.read(&mut bbuf), if !b_eof => {
                        match res {
                            Ok(0) => {
                                b_eof = true;
                                let _ = tw.shutdown().await;
                            }
                            Ok(n) => {
                                if tw.write_all(&bbuf[..n]).await.is_err() {
                                    break;
                                }
                                sleep.as_mut().reset(tokio::time::Instant::now() + FALLBACK_IDLE_TIMEOUT);
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            return Ok(());
        }
    }
    // Built-in standard Nginx-like HTTP decoy when no external fallback_addr is configured
    let body = b"<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tls.write_all(resp.as_bytes()).await;
    let _ = tls.write_all(body).await;
    let _ = tls.shutdown().await;
    Ok(())
}

pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(200);

/// RFC 8305 family interleaving: keeps the resolver's preferred address family in slot #0
/// (e.g. IPv6 `AAAA` from local Unbound) while alternating the opposite family in slot #1
/// so a broken IPv6 path falls back to IPv4 in 200ms instead of queueing behind 8 `AAAA` records.
pub fn interleave_happy_eyeballs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first) = addrs.first() else {
        return Vec::new();
    };
    let prefer_v6 = first.is_ipv6();
    let mut primary = Vec::with_capacity(addrs.len());
    let mut secondary = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if addr.is_ipv6() == prefer_v6 {
            if !primary.contains(&addr) {
                primary.push(addr);
            }
        } else if !secondary.contains(&addr) {
            secondary.push(addr);
        }
    }
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let mut p_it = primary.into_iter();
    let mut s_it = secondary.into_iter();
    loop {
        match (p_it.next(), s_it.next()) {
            (Some(p), Some(s)) => {
                out.push(p);
                out.push(s);
            }
            (Some(p), None) => {
                out.push(p);
                out.extend(p_it);
                break;
            }
            (None, Some(s)) => {
                out.push(s);
                out.extend(s_it);
                break;
            }
            (None, None) => break,
        }
    }
    out
}

pub async fn connect_happy_eyeballs_with<F, Fut, S>(
    candidates: &[SocketAddr],
    stagger: Duration,
    total_timeout: Duration,
    dial_fn: F,
) -> Result<S>
where
    F: Fn(SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = std::io::Result<S>> + Send + 'static,
    S: Send + 'static,
{
    if candidates.is_empty() {
        anyhow::bail!("no candidate addresses to connect");
    }
    if candidates.len() == 1 {
        let addr = candidates[0];
        let s = tokio::time::timeout(total_timeout, dial_fn(addr))
            .await
            .map_err(|_| anyhow::anyhow!("connect to {addr} timed out"))??;
        return Ok(s);
    }

    let dial_fn = Arc::new(dial_fn);
    let cand_vec = candidates.to_vec();
    tokio::time::timeout(total_timeout, async move {
        let mut set = tokio::task::JoinSet::new();
        let mut next_idx = 0usize;
        let mut last_err: Option<std::io::Error> = None;

        let df = Arc::clone(&dial_fn);
        let first_addr = cand_vec[0];
        next_idx += 1;
        set.spawn(async move { df(first_addr).await });

        let stagger_sleep = tokio::time::sleep(stagger);
        tokio::pin!(stagger_sleep);

        loop {
            tokio::select! {
                () = &mut stagger_sleep, if next_idx < cand_vec.len() => {
                    let df = Arc::clone(&dial_fn);
                    let addr = cand_vec[next_idx];
                    next_idx += 1;
                    set.spawn(async move { df(addr).await });
                    if next_idx < cand_vec.len() {
                        stagger_sleep.as_mut().reset(tokio::time::Instant::now() + stagger);
                    }
                }
                res = set.join_next() => {
                    match res {
                        Some(Ok(Ok(stream))) => {
                            set.abort_all();
                            return Ok(stream);
                        }
                        Some(Ok(Err(e))) => {
                            last_err = Some(e);
                            // Launch next candidate immediately on fast failure (e.g. ECONNREFUSED / ENETUNREACH)
                            if next_idx < cand_vec.len() {
                                let df = Arc::clone(&dial_fn);
                                let addr = cand_vec[next_idx];
                                next_idx += 1;
                                set.spawn(async move { df(addr).await });
                                if next_idx < cand_vec.len() {
                                    stagger_sleep.as_mut().reset(tokio::time::Instant::now() + stagger);
                                }
                            } else if set.is_empty() {
                                break;
                            }
                        }
                        Some(Err(_)) => {
                            if next_idx >= cand_vec.len() && set.is_empty() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        Err(anyhow::Error::from(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "all candidate addresses failed")
        })))
    })
    .await
    .map_err(|_| anyhow::anyhow!("Happy Eyeballs connect timed out"))?
}

pub async fn connect_happy_eyeballs(
    candidates: &[SocketAddr],
    total_timeout: Duration,
) -> Result<TcpStream> {
    connect_happy_eyeballs_with(candidates, HAPPY_EYEBALLS_DELAY, total_timeout, |addr| {
        TcpStream::connect(addr)
    })
    .await
}

pub(crate) async fn resolve_target_candidates(target: &TargetAddr) -> Result<Vec<SocketAddr>> {
    match target {
        TargetAddr::Socket(sa) => Ok(vec![*sa]),
        TargetAddr::Domain(host, port) => {
            let clean = host.trim().trim_matches(['[', ']']);
            let addrs: Vec<SocketAddr> = lookup_host((clean, *port)).await?.collect();
            if addrs.is_empty() {
                anyhow::bail!("DNS resolved zero addresses for {clean}:{port}");
            }
            Ok(interleave_happy_eyeballs(addrs))
        }
    }
}

pub(crate) async fn resolve_target(target: &TargetAddr) -> Result<SocketAddr> {
    resolve_target_candidates(target)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty target candidates"))
}

/// Binds a dual-stack UDP socket (`[::]:0` with `IPV6_V6ONLY = false`) so outbound UDP sessions
/// can reach both IPv6 and IPv4 targets from a single socket (Full-Cone + domain resolution).
/// Falls back to IPv4-only `0.0.0.0:0` on hosts without IPv6 support.
pub(crate) fn bind_outbound_dual_stack_udp() -> io::Result<(UdpSocket, bool)> {
    let try_v6 = (|| -> io::Result<UdpSocket> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        sock.set_only_v6(false)?;
        let addr: SocketAddr = "[::]:0".parse().unwrap();
        sock.bind(&addr.into())?;
        sock.set_nonblocking(true)?;
        UdpSocket::from_std(sock.into())
    })();
    if let Ok(sock) = try_v6 {
        return Ok((sock, true));
    }
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    Ok((UdpSocket::from_std(sock.into())?, false))
}

pub(crate) fn map_udp_target_for_socket(target: SocketAddr, socket_is_v6: bool) -> SocketAddr {
    match (target, socket_is_v6) {
        (SocketAddr::V4(v4), true) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => target,
    }
}

pub(crate) fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

async fn run_authenticated_lane(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    leftover: Vec<u8>,
) -> Result<()> {
    let (rd_raw, mut wr) = tokio::io::split(tls);
    let mut rd = tokio::io::AsyncReadExt::chain(std::io::Cursor::new(leftover), rd_raw);

    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Frame>();
    let (prio_data_tx, mut prio_data_rx) = mpsc::channel::<ServerDataItem>(256);
    let bulk_queue = FairBulkQueue::new();
    let bulk_queue_w = bulk_queue.clone();
    let (lane_closed_tx, mut lane_closed_rx) = watch::channel(false);
    let streams: Arc<Mutex<HashMap<u32, ServerStreamHandle>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let lane_inbound_buffered = Arc::new(AtomicUsize::new(0));

    // Coalescing 3-tier priority writer loop (`ctrl > prio_first_32k > bulk`)
    let streams_w = Arc::clone(&streams);
    let writer_task = tokio::spawn(async move {
        let mut ctrl_open = true;
        let mut prio_open = true;
        let mut bulk_open = true;
        let mut coalesce_buf = Vec::with_capacity(MAX_FRAME_PAYLOAD + 1024);
        let mut continuous_bytes: u64 = 0;
        let mut last_write_at: Option<Instant> = None;

        let is_cancelled = |item: &ServerDataItem| -> bool {
            matches!(item.frame.kind, KIND_DATA | KIND_DATA_PAD)
                && item
                    .cancelled
                    .as_ref()
                    .is_some_and(|ab| ab.load(Ordering::Acquire))
        };

        while (ctrl_open || prio_open || bulk_open) && !*lane_closed_rx.borrow() {
            coalesce_buf.clear();
            let mut has_prio_or_ctrl = false;

            tokio::select! {
                biased;
                _ = lane_closed_rx.changed() => break,
                mc = ctrl_rx.recv(), if ctrl_open => {
                    match mc {
                        Some(f) => {
                            has_prio_or_ctrl = true;
                            if encode_frame_into(&mut coalesce_buf, &f).is_err() {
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
                                continue;
                            }
                            has_prio_or_ctrl = true;
                            if encode_frame_into(&mut coalesce_buf, &item.frame).is_err() {
                                break;
                            }
                        }
                        None => {
                            prio_open = false;
                            continue;
                        }
                    }
                }
                mb = bulk_queue_w.recv(), if bulk_open => {
                    match mb {
                        Some(item) => {
                            if is_cancelled(&item) {
                                continue;
                            }
                            if encode_frame_into(&mut coalesce_buf, &item.frame).is_err() {
                                break;
                            }
                        }
                        None => {
                            bulk_open = false;
                            continue;
                        }
                    }
                }
            }

            let idle_elapsed = last_write_at
                .map(|t| t.elapsed())
                .unwrap_or(RECORD_IDLE_RESET);
            if idle_elapsed >= RECORD_IDLE_RESET {
                continuous_bytes = 0;
            }
            let mut record_target =
                dynamic_record_target(has_prio_or_ctrl, continuous_bytes, idle_elapsed);

            while coalesce_buf.len() < record_target && !*lane_closed_rx.borrow() {
                if ctrl_open {
                    match ctrl_rx.try_recv() {
                        Ok(f) => {
                            has_prio_or_ctrl = true;
                            record_target = dynamic_record_target(
                                has_prio_or_ctrl,
                                continuous_bytes,
                                idle_elapsed,
                            );
                            let _ = encode_frame_into(&mut coalesce_buf, &f);
                            continue;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => {}
                        Err(mpsc::error::TryRecvError::Disconnected) => ctrl_open = false,
                    }
                }
                if prio_open {
                    match prio_data_rx.try_recv() {
                        Ok(item) => {
                            if !is_cancelled(&item) {
                                has_prio_or_ctrl = true;
                                record_target = dynamic_record_target(
                                    has_prio_or_ctrl,
                                    continuous_bytes,
                                    idle_elapsed,
                                );
                                let _ = encode_frame_into(&mut coalesce_buf, &item.frame);
                            }
                            continue;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => {}
                        Err(mpsc::error::TryRecvError::Disconnected) => prio_open = false,
                    }
                }
                if bulk_open && coalesce_buf.len() < record_target {
                    if let Some(item) = bulk_queue_w.try_pop() {
                        if !is_cancelled(&item) {
                            let _ = encode_frame_into(&mut coalesce_buf, &item.frame);
                        }
                        continue;
                    }
                }
                break;
            }

            if coalesce_buf.is_empty() {
                continue;
            }
            if write_record_chunks(&mut wr, &coalesce_buf, record_target)
                .await
                .is_err()
            {
                close_all_server_streams(&streams_w);
                return;
            }
            continuous_bytes = continuous_bytes.saturating_add(coalesce_buf.len() as u64);
            last_write_at = Some(Instant::now());
        }
        let _ = wr.shutdown().await;
        close_all_server_streams(&streams_w);
    });

    loop {
        let frame = match read_frame(&mut rd).await {
            Ok(f) => f,
            Err(_) => break,
        };
        match frame.kind {
            KIND_PING => {
                let _ = ctrl_tx.send(Frame::new(crate::wire::KIND_PONG, 0, frame.payload));
            }
            KIND_WINDOW_UPDATE => {
                if frame.stream_id > 0 && frame.payload.len() == 4 {
                    let delta = u32::from_be_bytes(frame.payload[0..4].try_into().unwrap());
                    let win = streams
                        .lock()
                        .unwrap()
                        .get(&frame.stream_id)
                        .map(|s| Arc::clone(&s.send_window));
                    if let Some(w) = win {
                        w.add_credit(delta);
                    }
                }
            }
            KIND_OPEN_TCP => {
                let Ok((target, hdr_len)) = TargetAddr::decode(&frame.payload) else {
                    let _ = ctrl_tx.send(Frame::rst(frame.stream_id, 3));
                    continue;
                };
                let initial_data = frame.payload.slice(hdr_len..);
                let init_len = initial_data.len();
                let (tx, rx) = mpsc::unbounded_channel();
                let send_window = Arc::new(StreamSendWindow::new(INITIAL_STREAM_WINDOW));
                let inbound_buffered = Arc::new(AtomicUsize::new(init_len));
                let cancelled = Arc::new(AtomicBool::new(false));
                {
                    let mut map = streams.lock().unwrap();
                    if map.len() >= MAX_CONCURRENT_STREAMS_PER_LANE {
                        let _ = ctrl_tx.send(Frame::rst(frame.stream_id, 8));
                        continue;
                    }
                    if init_len > 0 {
                        let prev_lane = lane_inbound_buffered.fetch_add(init_len, Ordering::Relaxed);
                        if prev_lane + init_len > MAX_LANE_INBOUND_BUFFERED {
                            lane_inbound_buffered.fetch_sub(init_len, Ordering::Relaxed);
                            let _ = ctrl_tx.send(Frame::rst(frame.stream_id, 2));
                            continue;
                        }
                        let _ = tx.send(ServerStreamEvent::Data(initial_data));
                    }
                    map.insert(
                        frame.stream_id,
                        ServerStreamHandle {
                            tx,
                            send_window: Arc::clone(&send_window),
                            inbound_buffered: Arc::clone(&inbound_buffered),
                            cancelled: Arc::clone(&cancelled),
                        },
                    );
                }
                let streams_c = Arc::clone(&streams);
                let lane_buf_c = Arc::clone(&lane_inbound_buffered);
                let ctrl_c = ctrl_tx.clone();
                let prio_c = prio_data_tx.clone();
                let bulk_c = bulk_queue.clone();
                let sid = frame.stream_id;
                tokio::spawn(async move {
                    spawn_server_tcp_relay(
                        sid,
                        target,
                        rx,
                        send_window,
                        inbound_buffered,
                        lane_buf_c,
                        cancelled,
                        ctrl_c,
                        prio_c,
                        bulk_c,
                        streams_c,
                    )
                    .await;
                });
            }
            KIND_OPEN_UDP => {
                let Ok((target, _)) = TargetAddr::decode(&frame.payload) else {
                    let _ = ctrl_tx.send(Frame::rst(frame.stream_id, 3));
                    continue;
                };
                let (tx, rx) = mpsc::unbounded_channel();
                let send_window = Arc::new(StreamSendWindow::new(INITIAL_STREAM_WINDOW));
                let inbound_buffered = Arc::new(AtomicUsize::new(0));
                let cancelled = Arc::new(AtomicBool::new(false));
                {
                    let mut map = streams.lock().unwrap();
                    if map.len() >= MAX_CONCURRENT_STREAMS_PER_LANE {
                        let _ = ctrl_tx.send(Frame::rst(frame.stream_id, 8));
                        continue;
                    }
                    map.insert(
                        frame.stream_id,
                        ServerStreamHandle {
                            tx,
                            send_window,
                            inbound_buffered: Arc::clone(&inbound_buffered),
                            cancelled: Arc::clone(&cancelled),
                        },
                    );
                }
                let streams_c = Arc::clone(&streams);
                let lane_buf_c = Arc::clone(&lane_inbound_buffered);
                let ctrl_c = ctrl_tx.clone();
                let bulk_c = bulk_queue.clone();
                let sid = frame.stream_id;
                tokio::spawn(async move {
                    spawn_server_udp_relay(
                        sid,
                        target,
                        rx,
                        inbound_buffered,
                        lane_buf_c,
                        cancelled,
                        ctrl_c,
                        bulk_c,
                        streams_c,
                    )
                    .await;
                });
            }
            KIND_DATA | KIND_DATA_PAD => {
                let stream_id = frame.stream_id;
                let payload = match extract_data_payload(frame) {
                    Ok(Some(p)) => p,
                    Ok(None) => continue,
                    Err(_) => break,
                };
                let len = payload.len();
                let target = {
                    let map = streams.lock().unwrap();
                    map.get(&stream_id)
                        .map(|s| (s.tx.clone(), Arc::clone(&s.inbound_buffered)))
                };
                if let Some((tx, buffered)) = target {
                    let prev = buffered.fetch_add(len, Ordering::Relaxed);
                    let prev_lane = lane_inbound_buffered.fetch_add(len, Ordering::Relaxed);
                    if prev + len > (INITIAL_STREAM_WINDOW as usize) * 2
                        || prev_lane + len > MAX_LANE_INBOUND_BUFFERED
                    {
                        buffered.fetch_sub(len, Ordering::Relaxed);
                        lane_inbound_buffered.fetch_sub(len, Ordering::Relaxed);
                        if let Some(ent) = streams.lock().unwrap().remove(&stream_id) {
                            ent.cancelled.store(true, Ordering::Release);
                            ent.send_window.close();
                            let _ = ent.tx.send(ServerStreamEvent::Rst);
                        }
                        let _ = ctrl_tx.send(Frame::rst(stream_id, 2));
                    } else if tx.send(ServerStreamEvent::Data(payload)).is_err() {
                        buffered.fetch_sub(len, Ordering::Relaxed);
                        lane_inbound_buffered.fetch_sub(len, Ordering::Relaxed);
                        streams.lock().unwrap().remove(&stream_id);
                    }
                }
            }
            KIND_FIN => {
                let tx = streams
                    .lock()
                    .unwrap()
                    .get(&frame.stream_id)
                    .map(|s| s.tx.clone());
                if let Some(tx) = tx {
                    let _ = tx.send(ServerStreamEvent::Fin);
                }
            }
            KIND_RST => {
                bulk_queue.remove_stream(frame.stream_id);
                if let Some(ent) = streams.lock().unwrap().remove(&frame.stream_id) {
                    ent.cancelled.store(true, Ordering::Release);
                    ent.send_window.close();
                    let _ = ent.tx.send(ServerStreamEvent::Rst);
                }
            }
            _ => {}
        }
    }

    let _ = lane_closed_tx.send(true);
    close_all_server_streams(&streams);
    drop(ctrl_tx);
    drop(prio_data_tx);
    bulk_queue.close();
    let _ = writer_task.await;
    Ok(())
}

fn close_all_server_streams(streams: &Mutex<HashMap<u32, ServerStreamHandle>>) {
    let mut map = streams.lock().unwrap();
    for (_, ent) in map.drain() {
        ent.cancelled.store(true, Ordering::Release);
        ent.send_window.close();
        let _ = ent.tx.send(ServerStreamEvent::Rst);
    }
}

struct StreamInboundReleaseGuard {
    stream_buf: Arc<AtomicUsize>,
    lane_buf: Arc<AtomicUsize>,
}

impl Drop for StreamInboundReleaseGuard {
    fn drop(&mut self) {
        let rem = self.stream_buf.swap(0, Ordering::AcqRel);
        if rem > 0 {
            self.lane_buf.fetch_sub(rem, Ordering::Relaxed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_server_tcp_relay(
    stream_id: u32,
    target: TargetAddr,
    mut rx: mpsc::UnboundedReceiver<ServerStreamEvent>,
    send_window: Arc<StreamSendWindow>,
    inbound_buffered: Arc<AtomicUsize>,
    lane_inbound_buffered: Arc<AtomicUsize>,
    cancelled: Arc<AtomicBool>,
    ctrl_tx: mpsc::UnboundedSender<Frame>,
    prio_data_tx: mpsc::Sender<ServerDataItem>,
    bulk_queue: FairBulkQueue,
    streams: Arc<Mutex<HashMap<u32, ServerStreamHandle>>>,
) {
    let _inbound_guard = StreamInboundReleaseGuard {
        stream_buf: Arc::clone(&inbound_buffered),
        lane_buf: Arc::clone(&lane_inbound_buffered),
    };
    let candidates = match tokio::time::timeout(Duration::from_secs(6), resolve_target_candidates(&target)).await
    {
        Ok(Ok(c)) => c,
        _ => {
            streams.lock().unwrap().remove(&stream_id);
            let _ = ctrl_tx.send(Frame::rst(stream_id, 4));
            return;
        }
    };
    let upstream = match connect_happy_eyeballs(&candidates, Duration::from_secs(8)).await {
        Ok(s) => s,
        Err(_) => {
            streams.lock().unwrap().remove(&stream_id);
            let _ = ctrl_tx.send(Frame::rst(stream_id, 5));
            return;
        }
    };
    let _ = upstream.set_nodelay(true);
    let (mut tr, mut tw) = upstream.into_split();
    let (abort_tx, mut abort_down_rx) = watch::channel(false);
    let mut abort_up_rx = abort_tx.subscribe();

    let ctrl_up = ctrl_tx.clone();
    let abort_up = abort_tx.clone();
    let send_window_up = Arc::clone(&send_window);
    let inbound_up = Arc::clone(&inbound_buffered);
    let lane_buf_up = Arc::clone(&lane_inbound_buffered);
    let upload = async move {
        let mut unacked = 0usize;
        loop {
            let maybe_ev = tokio::select! {
                _ = abort_up_rx.changed() => return Err(()),
                ev = rx.recv() => ev,
            };
            let Some(ev) = maybe_ev else { break };
            match ev {
                ServerStreamEvent::Data(bytes) => {
                    let blen = bytes.len();
                    inbound_up.fetch_sub(blen, Ordering::Relaxed);
                    lane_buf_up.fetch_sub(blen, Ordering::Relaxed);
                    if tw.write_all(&bytes).await.is_err() {
                        send_window_up.close();
                        let _ = abort_up.send(true);
                        return Err(());
                    }
                    unacked += blen;
                    if unacked >= WINDOW_REPLENISH_THRESHOLD {
                        let delta = unacked as u32;
                        unacked = 0;
                        let _ = ctrl_up.send(Frame::window_update(stream_id, delta));
                    }
                }
                ServerStreamEvent::Fin => {
                    // Half-close write side ONLY; download half continues reading target to EOF!
                    let _ = tw.shutdown().await;
                    return Ok(());
                }
                ServerStreamEvent::Rst => {
                    send_window_up.close();
                    let _ = abort_up.send(true);
                    return Err(());
                }
            }
        }
        let _ = tw.shutdown().await;
        Ok(())
    };

    let prio_down = prio_data_tx;
    let bulk_down_cleanup = bulk_queue.clone();
    let bulk_down = bulk_queue;
    let abort_down = abort_tx.clone();
    let cancel_down = Arc::clone(&cancelled);
    let download = async move {
        let mut buf = vec![0u8; ALIGNED_DATA_CHUNK_LEN];
        let mut sent_bytes: u64 = 0;
        let mut frame_idx: u32 = 0;
        let mut used_bulk = false;
        loop {
            let n = tokio::select! {
                _ = abort_down_rx.changed() => return Err(()),
                r = tr.read(&mut buf) => match r {
                    Ok(0) => {
                        let fin_item = ServerDataItem {
                            frame: Frame::fin(stream_id),
                            cancelled: None,
                        };
                        if used_bulk {
                            tokio::select! {
                                _ = abort_down_rx.changed() => return Err(()),
                                _ = bulk_down.push(stream_id, fin_item) => {}
                            }
                        } else {
                            tokio::select! {
                                _ = abort_down_rx.changed() => return Err(()),
                                _ = prio_down.send(fin_item) => {}
                            }
                        }
                        return Ok(());
                    }
                    Ok(n) => n,
                    Err(_) => {
                        let _ = abort_down.send(true);
                        return Err(());
                    }
                }
            };
            let mut offset = 0usize;
            while offset < n {
                let want = if !used_bulk && sent_bytes < FIRST_BURST_PRIO_BYTES {
                    (n - offset).min(INTERACTIVE_DATA_CHUNK_LEN)
                } else {
                    n - offset
                };
                let grant = tokio::select! {
                    _ = abort_down_rx.changed() => return Err(()),
                    res = send_window.acquire(want) => match res {
                        Ok(g) => g,
                        Err(_) => {
                            let _ = abort_down.send(true);
                            return Err(());
                        }
                    }
                };
                let slice = Bytes::copy_from_slice(&buf[offset..offset + grant]);
                offset += grant;
                let frame = build_shaped_data_frame(stream_id, slice, sent_bytes, frame_idx);
                frame_idx = frame_idx.saturating_add(1);
                let use_prio = !used_bulk && sent_bytes < FIRST_BURST_PRIO_BYTES;
                if !use_prio {
                    used_bulk = true;
                }
                sent_bytes = sent_bytes.saturating_add(grant as u64);
                let item = ServerDataItem {
                    frame,
                    cancelled: Some(Arc::clone(&cancel_down)),
                };
                let send_ok = if use_prio {
                    tokio::select! {
                        _ = abort_down_rx.changed() => false,
                        r = prio_down.send(item) => r.is_ok(),
                    }
                } else {
                    tokio::select! {
                        _ = abort_down_rx.changed() => false,
                        r = bulk_down.push(stream_id, item) => r.is_ok(),
                    }
                };
                if !send_ok {
                    let _ = abort_down.send(true);
                    return Err(());
                }
            }
        }
    };

    let (up_res, down_res) = tokio::join!(upload, download);
    streams.lock().unwrap().remove(&stream_id);
    if up_res.is_err() || down_res.is_err() {
        cancelled.store(true, Ordering::Release);
        bulk_down_cleanup.remove_stream(stream_id);
        let _ = ctrl_tx.send(Frame::rst(stream_id, 6));
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_server_udp_relay(
    stream_id: u32,
    _initial_target: TargetAddr,
    mut rx: mpsc::UnboundedReceiver<ServerStreamEvent>,
    inbound_buffered: Arc<AtomicUsize>,
    lane_inbound_buffered: Arc<AtomicUsize>,
    cancelled: Arc<AtomicBool>,
    ctrl_tx: mpsc::UnboundedSender<Frame>,
    bulk_queue: FairBulkQueue,
    streams: Arc<Mutex<HashMap<u32, ServerStreamHandle>>>,
) {
    let _inbound_guard = StreamInboundReleaseGuard {
        stream_buf: Arc::clone(&inbound_buffered),
        lane_buf: Arc::clone(&lane_inbound_buffered),
    };
    let Ok((sock, socket_is_v6)) = bind_outbound_dual_stack_udp() else {
        streams.lock().unwrap().remove(&stream_id);
        let _ = ctrl_tx.send(Frame::rst(stream_id, 7));
        return;
    };

    let idle = Duration::from_secs(60);
    let sleep = tokio::time::sleep(idle);
    tokio::pin!(sleep);
    let mut rbuf = vec![0u8; MAX_UDP_DATAGRAM];
    let mut unacked = 0usize;

    loop {
        tokio::select! {
            () = &mut sleep => break,
            maybe_ev = rx.recv() => {
                match maybe_ev {
                    Some(ServerStreamEvent::Data(bytes)) => {
                        let blen = bytes.len();
                        inbound_buffered.fetch_sub(blen, Ordering::Relaxed);
                        lane_inbound_buffered.fetch_sub(blen, Ordering::Relaxed);
                        unacked += blen;
                        if unacked >= WINDOW_REPLENISH_THRESHOLD {
                            let delta = unacked as u32;
                            unacked = 0;
                            let _ = ctrl_tx.send(Frame::window_update(stream_id, delta));
                        }
                        let Ok((dst_target, hdr_len)) = TargetAddr::decode(&bytes) else { continue };
                        let Ok(dst_sa) = resolve_target(&dst_target).await else { continue };
                        let send_sa = map_udp_target_for_socket(dst_sa, socket_is_v6);
                        let _ = sock.send_to(&bytes[hdr_len..], send_sa).await;
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                    }
                    Some(ServerStreamEvent::Fin | ServerStreamEvent::Rst) | None => break,
                }
            }
            recv_res = sock.recv_from(&mut rbuf) => {
                match recv_res {
                    Ok((n, peer)) if n > 0 => {
                        let peer = canonical_socket_addr(peer);
                        let mut out = Vec::with_capacity(24 + n);
                        TargetAddr::Socket(peer).encode(&mut out);
                        out.extend_from_slice(&rbuf[..n]);
                        let frame = Frame::new(KIND_DATA, stream_id, Bytes::from(out));
                        if n <= 512 {
                            if ctrl_tx.send(frame).is_err() { break; }
                        } else if bulk_queue
                            .push(
                                stream_id,
                                ServerDataItem {
                                    frame,
                                    cancelled: Some(Arc::clone(&cancelled)),
                                },
                            )
                            .await
                            .is_err()
                        {
                            break;
                        }
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    }
    bulk_queue.remove_stream(stream_id);
    streams.lock().unwrap().remove(&stream_id);
}
