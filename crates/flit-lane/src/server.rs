use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;

use crate::config::ServerConfig;
use crate::conn::StreamSendWindow;
use crate::sockopt::tune_server_lane_tcp;
use crate::wire::{
    AUTH_HEADER_LEN, COALESCE_RECORD_TARGET, FIRST_BURST_PRIO_BYTES, Frame, INITIAL_STREAM_WINDOW,
    KIND_DATA, KIND_DATA_PAD, KIND_FIN, KIND_OPEN_TCP, KIND_OPEN_UDP, KIND_PING, KIND_RST,
    KIND_WINDOW_UPDATE, MAX_FRAME_PAYLOAD, MAX_UDP_DATAGRAM, ReplayGuard, TargetAddr,
    WINDOW_REPLENISH_THRESHOLD, build_server_ack_record, build_shaped_data_frame,
    encode_frame_into, extract_data_payload, read_frame, verify_client_auth_header,
};

struct SharedServerState {
    acceptor: TlsAcceptor,
    tokens: Vec<[u8; 32]>,
    max_skew_secs: u64,
    fallback_addr: Option<SocketAddr>,
    replay: ReplayGuard,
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

pub async fn serve_with_shutdown(
    listener: TcpListener,
    cfg: ServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let acceptor = cfg.build_tls_acceptor()?;
    let tokens = cfg.decoded_tokens()?;
    let state = Arc::new(SharedServerState {
        acceptor,
        tokens,
        max_skew_secs: cfg.max_skew_secs.max(30),
        fallback_addr: cfg.fallback_addr,
        replay: ReplayGuard::default(),
    });

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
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

async fn handle_client_socket(tcp: TcpStream, state: Arc<SharedServerState>) -> Result<()> {
    tune_server_lane_tcp(&tcp, false);
    let mut tls = match tokio::time::timeout(Duration::from_secs(10), state.acceptor.accept(tcp)).await {
        Ok(Ok(s)) => s,
        _ => return Ok(()),
    };

    // Read initial bytes to distinguish valid flit-lane client from browser / GFW active prober.
    let mut init_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    match tokio::time::timeout(Duration::from_secs(4), tls.read(&mut tmp)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Ok(()),
        Ok(Ok(n)) => init_buf.extend_from_slice(&tmp[..n]),
    }

    // If first TLS read was < 59 bytes (e.g. split record vs short HTTP GET), wait briefly (80ms)
    while init_buf.len() < AUTH_HEADER_LEN {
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

    tune_server_lane_tcp(tls.get_ref().0, verified.lane_role == 0);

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
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut backend).await;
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

async fn resolve_target(target: &TargetAddr) -> Result<SocketAddr> {
    match target {
        TargetAddr::Socket(sa) => Ok(*sa),
        TargetAddr::Domain(host, port) => {
            let clean = host.trim().trim_matches(['[', ']']);
            let mut addrs = lookup_host((clean, *port)).await?;
            addrs
                .next()
                .ok_or_else(|| anyhow::anyhow!("DNS resolved zero addresses for {clean}:{port}"))
        }
    }
}

async fn run_authenticated_lane(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    leftover: Vec<u8>,
) -> Result<()> {
    let (rd_raw, mut wr) = tokio::io::split(tls);
    let mut rd = tokio::io::AsyncReadExt::chain(std::io::Cursor::new(leftover), rd_raw);

    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Frame>();
    let (prio_data_tx, mut prio_data_rx) = mpsc::channel::<ServerDataItem>(256);
    let (bulk_data_tx, mut bulk_data_rx) = mpsc::channel::<ServerDataItem>(512);
    let (lane_closed_tx, mut lane_closed_rx) = watch::channel(false);
    let streams: Arc<Mutex<HashMap<u32, ServerStreamHandle>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Coalescing 3-tier priority writer loop (`ctrl > prio_first_32k > bulk`)
    let streams_w = Arc::clone(&streams);
    let writer_task = tokio::spawn(async move {
        let mut ctrl_open = true;
        let mut prio_open = true;
        let mut bulk_open = true;
        let mut coalesce_buf = Vec::with_capacity(MAX_FRAME_PAYLOAD + 1024);

        let is_cancelled = |item: &ServerDataItem| -> bool {
            matches!(item.frame.kind, KIND_DATA | KIND_DATA_PAD)
                && item
                    .cancelled
                    .as_ref()
                    .is_some_and(|ab| ab.load(Ordering::Acquire))
        };

        while (ctrl_open || prio_open || bulk_open) && !*lane_closed_rx.borrow() {
            coalesce_buf.clear();

            tokio::select! {
                biased;
                _ = lane_closed_rx.changed() => break,
                mc = ctrl_rx.recv(), if ctrl_open => {
                    match mc {
                        Some(f) => {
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
                mb = bulk_data_rx.recv(), if bulk_open => {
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

            while coalesce_buf.len() < COALESCE_RECORD_TARGET && !*lane_closed_rx.borrow() {
                if ctrl_open {
                    match ctrl_rx.try_recv() {
                        Ok(f) => {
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
                                let _ = encode_frame_into(&mut coalesce_buf, &item.frame);
                            }
                            continue;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => {}
                        Err(mpsc::error::TryRecvError::Disconnected) => prio_open = false,
                    }
                }
                if bulk_open && coalesce_buf.len() < 32 * 1024 {
                    match bulk_data_rx.try_recv() {
                        Ok(item) => {
                            if !is_cancelled(&item) {
                                let _ = encode_frame_into(&mut coalesce_buf, &item.frame);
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
            if wr.write_all(&coalesce_buf).await.is_err() || wr.flush().await.is_err() {
                close_all_server_streams(&streams_w);
                return;
            }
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
                let (tx, rx) = mpsc::unbounded_channel();
                let send_window = Arc::new(StreamSendWindow::new(INITIAL_STREAM_WINDOW));
                let inbound_buffered = Arc::new(AtomicUsize::new(initial_data.len()));
                let cancelled = Arc::new(AtomicBool::new(false));
                if !initial_data.is_empty() {
                    let _ = tx.send(ServerStreamEvent::Data(initial_data));
                }
                streams.lock().unwrap().insert(
                    frame.stream_id,
                    ServerStreamHandle {
                        tx,
                        send_window: Arc::clone(&send_window),
                        inbound_buffered: Arc::clone(&inbound_buffered),
                        cancelled: Arc::clone(&cancelled),
                    },
                );
                let streams_c = Arc::clone(&streams);
                let ctrl_c = ctrl_tx.clone();
                let prio_c = prio_data_tx.clone();
                let bulk_c = bulk_data_tx.clone();
                let sid = frame.stream_id;
                tokio::spawn(async move {
                    spawn_server_tcp_relay(
                        sid,
                        target,
                        rx,
                        send_window,
                        inbound_buffered,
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
                streams.lock().unwrap().insert(
                    frame.stream_id,
                    ServerStreamHandle {
                        tx,
                        send_window,
                        inbound_buffered: Arc::clone(&inbound_buffered),
                        cancelled: Arc::clone(&cancelled),
                    },
                );
                let streams_c = Arc::clone(&streams);
                let ctrl_c = ctrl_tx.clone();
                let bulk_c = bulk_data_tx.clone();
                let sid = frame.stream_id;
                tokio::spawn(async move {
                    spawn_server_udp_relay(
                        sid,
                        target,
                        rx,
                        inbound_buffered,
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
                    if prev + len > (INITIAL_STREAM_WINDOW as usize) * 2 {
                        streams.lock().unwrap().remove(&stream_id);
                        let _ = ctrl_tx.send(Frame::rst(stream_id, 2));
                    } else if tx.send(ServerStreamEvent::Data(payload)).is_err() {
                        buffered.fetch_sub(len, Ordering::Relaxed);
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
    drop(bulk_data_tx);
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

#[allow(clippy::too_many_arguments)]
async fn spawn_server_tcp_relay(
    stream_id: u32,
    target: TargetAddr,
    mut rx: mpsc::UnboundedReceiver<ServerStreamEvent>,
    send_window: Arc<StreamSendWindow>,
    inbound_buffered: Arc<AtomicUsize>,
    cancelled: Arc<AtomicBool>,
    ctrl_tx: mpsc::UnboundedSender<Frame>,
    prio_data_tx: mpsc::Sender<ServerDataItem>,
    bulk_data_tx: mpsc::Sender<ServerDataItem>,
    streams: Arc<Mutex<HashMap<u32, ServerStreamHandle>>>,
) {
    let sock_addr = match tokio::time::timeout(Duration::from_secs(6), resolve_target(&target)).await
    {
        Ok(Ok(a)) => a,
        _ => {
            streams.lock().unwrap().remove(&stream_id);
            let _ = ctrl_tx.send(Frame::rst(stream_id, 4));
            return;
        }
    };
    let upstream = match tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(sock_addr)).await
    {
        Ok(Ok(s)) => s,
        _ => {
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
                    inbound_buffered.fetch_sub(blen, Ordering::Relaxed);
                    if tw.write_all(&bytes).await.is_err() {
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
                    let _ = abort_up.send(true);
                    return Err(());
                }
            }
        }
        let _ = tw.shutdown().await;
        Ok(())
    };

    let prio_down = prio_data_tx;
    let bulk_down = bulk_data_tx;
    let abort_down = abort_tx.clone();
    let cancel_down = Arc::clone(&cancelled);
    let download = async move {
        let mut buf = vec![0u8; MAX_FRAME_PAYLOAD];
        let mut sent_bytes: u64 = 0;
        let mut frame_idx: u32 = 0;
        let mut used_bulk = false;
        loop {
            let n = tokio::select! {
                _ = abort_down_rx.changed() => return Err(()),
                r = tr.read(&mut buf) => match r {
                    Ok(0) => {
                        let fin_tx = if used_bulk { &bulk_down } else { &prio_down };
                        let _ = fin_tx
                            .send(ServerDataItem {
                                frame: Frame::fin(stream_id),
                                cancelled: None,
                            })
                            .await;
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
                let Ok(grant) = send_window.acquire(n - offset).await else {
                    let _ = abort_down.send(true);
                    return Err(());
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
                let target_tx = if use_prio { &prio_down } else { &bulk_down };
                if target_tx
                    .send(ServerDataItem {
                        frame,
                        cancelled: Some(Arc::clone(&cancel_down)),
                    })
                    .await
                    .is_err()
                {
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
        let _ = ctrl_tx.send(Frame::rst(stream_id, 6));
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_server_udp_relay(
    stream_id: u32,
    initial_target: TargetAddr,
    mut rx: mpsc::UnboundedReceiver<ServerStreamEvent>,
    inbound_buffered: Arc<AtomicUsize>,
    cancelled: Arc<AtomicBool>,
    ctrl_tx: mpsc::UnboundedSender<Frame>,
    data_tx: mpsc::Sender<ServerDataItem>,
    streams: Arc<Mutex<HashMap<u32, ServerStreamHandle>>>,
) {
    let bind_addr = match initial_target {
        TargetAddr::Socket(SocketAddr::V6(_)) => "[::]:0",
        _ => "0.0.0.0:0",
    };
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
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
                        unacked += blen;
                        if unacked >= WINDOW_REPLENISH_THRESHOLD {
                            let delta = unacked as u32;
                            unacked = 0;
                            let _ = ctrl_tx.send(Frame::window_update(stream_id, delta));
                        }
                        let Ok((dst_target, hdr_len)) = TargetAddr::decode(&bytes) else { continue };
                        let Ok(dst_sa) = resolve_target(&dst_target).await else { continue };
                        let _ = sock.send_to(&bytes[hdr_len..], dst_sa).await;
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                    }
                    Some(ServerStreamEvent::Fin | ServerStreamEvent::Rst) | None => break,
                }
            }
            recv_res = sock.recv_from(&mut rbuf) => {
                match recv_res {
                    Ok((n, peer)) if n > 0 => {
                        let mut out = Vec::with_capacity(24 + n);
                        TargetAddr::Socket(peer).encode(&mut out);
                        out.extend_from_slice(&rbuf[..n]);
                        let frame = Frame::new(KIND_DATA, stream_id, Bytes::from(out));
                        if n <= 512 {
                            if ctrl_tx.send(frame).is_err() { break; }
                        } else if data_tx
                            .send(ServerDataItem {
                                frame,
                                cancelled: Some(Arc::clone(&cancelled)),
                            })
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
    streams.lock().unwrap().remove(&stream_id);
}
