//! Native `flit-lane` HTTP/3 + QUIC UDP companion channel (BBR, RFC 9221 unreliable datagrams
//! with fragmentation/reassembly, zero-drop Port Hopping, active-probe Nginx fallback, and
//! automatic circuit-breaker fallback to TCP Express Lane 0).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{BufMut, Bytes, BytesMut};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ClientConfig, Connection, Endpoint, TransportConfig, UdpPoller};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

use crate::config::{FlitLaneNodeConfig, ServerConfig};
use crate::legacy::hy2::{
    h3_headers_frame, qpack_decode, qpack_encode_fields, random_ascii_pad, read_varint_quic,
    write_varint,
};
use crate::legacy::resolve_host_happy_eyeballs;
use crate::server::{
    bind_outbound_dual_stack_udp, canonical_socket_addr, connect_happy_eyeballs,
    map_udp_target_for_socket, resolve_target, resolve_target_candidates,
};
use crate::sockopt::{apply_dscp_ef_udp, configure_udp_socket_buffers};
use crate::wire::{
    MAX_UDP_DATAGRAM, ReplayGuard, TargetAddr, build_client_auth_record, build_server_ack_record,
    verify_client_auth_header, verify_server_ack_record,
};

const H3_STREAM_CONTROL: u64 = 0x00;
const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_SETTINGS_H3_DATAGRAM: u64 = 0x33;

const QUIC_AUTH_ROLE_UDP: u8 = 0xFE;
const QUIC_TCP_STREAM_MAGIC: [u8; 2] = [0xF1, 0x01];
const QUIC_CAP_TCP_STREAM: &str = "tcp-stream";
const MAX_CONCURRENT_QUIC_TCP_STREAMS: usize = 512;
const DGRAM_HEADER_LEN: usize = 8; // [session_id: u32][packet_id: u16][frag_id: u8][frag_count: u8]
const MAX_DGRAM_WIRE_SIZE: usize = 1200;
const MAX_FRAG_COUNT: usize = 32;
const MAX_PENDING_FRAG_PACKETS: usize = 256;
const FRAG_REASSEMBLY_TTL: Duration = Duration::from_secs(2);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const CIRCUIT_FAIL_THRESHOLD: u32 = 2;
const CIRCUIT_OPEN_DURATION: Duration = Duration::from_secs(60);
const QUIC_CONNECT_CAP: Duration = Duration::from_millis(2500);

fn has_tcp_stream_capability(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-flit-caps"))
        .is_some_and(|(_, v)| {
            v.split(',')
                .any(|cap| cap.trim().eq_ignore_ascii_case(QUIC_CAP_TCP_STREAM))
        })
}

fn h3_settings_preface() -> Vec<u8> {
    let mut settings = Vec::with_capacity(16);
    for (id, val) in [
        (0x01u64, 0u64),
        (0x07u64, 0u64),
        (H3_SETTINGS_H3_DATAGRAM, 1u64),
    ] {
        write_varint(&mut settings, id);
        write_varint(&mut settings, val);
    }
    let mut out = Vec::with_capacity(4 + settings.len());
    write_varint(&mut out, H3_STREAM_CONTROL);
    write_varint(&mut out, H3_FRAME_SETTINGS);
    write_varint(&mut out, settings.len() as u64);
    out.extend_from_slice(&settings);
    out
}

fn h3_data_frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + body.len());
    write_varint(&mut out, H3_FRAME_DATA);
    write_varint(&mut out, body.len() as u64);
    out.extend_from_slice(body);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedDatagram {
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    target: Option<TargetAddr>,
    chunk: Bytes,
}

fn encode_udp_datagrams(
    session_id: u32,
    packet_id: u16,
    target: &TargetAddr,
    payload: &[u8],
    max_dgram_size: usize,
) -> io::Result<Vec<Bytes>> {
    if payload.len() > MAX_UDP_DATAGRAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP datagram exceeds 16KiB limit",
        ));
    }
    let mut target_wire = Vec::with_capacity(24);
    target.encode(&mut target_wire);
    let prefix_len = DGRAM_HEADER_LEN + target_wire.len();
    let max_wire = max_dgram_size.min(MAX_DGRAM_WIRE_SIZE);
    if max_wire <= prefix_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC max datagram size too small for target header",
        ));
    }
    let max_chunk = max_wire - prefix_len;
    let total_frags = if payload.is_empty() {
        1
    } else {
        payload.len().div_ceil(max_chunk)
    };
    if total_frags > MAX_FRAG_COUNT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP datagram exceeds max fragment count",
        ));
    }

    let mut out = Vec::with_capacity(total_frags);
    for frag_id in 0..total_frags {
        let start = frag_id * max_chunk;
        let end = (start + max_chunk).min(payload.len());
        let chunk = &payload[start..end];
        let mut buf = BytesMut::with_capacity(prefix_len + chunk.len());
        buf.extend_from_slice(&session_id.to_be_bytes());
        buf.extend_from_slice(&packet_id.to_be_bytes());
        buf.put_u8(frag_id as u8);
        buf.put_u8(total_frags as u8);
        buf.extend_from_slice(&target_wire);
        buf.extend_from_slice(chunk);
        out.push(buf.freeze());
    }
    Ok(out)
}

fn encode_close_datagram(session_id: u32) -> Bytes {
    let mut buf = BytesMut::with_capacity(DGRAM_HEADER_LEN);
    buf.extend_from_slice(&session_id.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.put_u8(0);
    buf.put_u8(0); // frag_count == 0 -> close session hint
    buf.freeze()
}

fn decode_udp_datagram(buf: Bytes) -> Option<DecodedDatagram> {
    if buf.len() < DGRAM_HEADER_LEN {
        return None;
    }
    let session_id = u32::from_be_bytes(buf[0..4].try_into().ok()?);
    let packet_id = u16::from_be_bytes(buf[4..6].try_into().ok()?);
    let frag_id = buf[6];
    let frag_count = buf[7];
    if frag_count == 0 {
        return Some(DecodedDatagram {
            session_id,
            packet_id,
            frag_id,
            frag_count: 0,
            target: None,
            chunk: Bytes::new(),
        });
    }
    if usize::from(frag_count) > MAX_FRAG_COUNT || frag_id >= frag_count {
        return None;
    }
    let (target, tlen) = TargetAddr::decode(&buf[DGRAM_HEADER_LEN..]).ok()?;
    let chunk = buf.slice(DGRAM_HEADER_LEN + tlen..);
    Some(DecodedDatagram {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        target: Some(target),
        chunk,
    })
}

struct FragEntry {
    frag_count: u8,
    parts: Vec<Option<Bytes>>,
    target: TargetAddr,
    created_at: Instant,
}

#[derive(Default)]
struct DatagramReassembler {
    pending: HashMap<(u32, u16), FragEntry>,
}

impl DatagramReassembler {
    fn evict_stale(&mut self, now: Instant) {
        if self.pending.is_empty() {
            return;
        }
        self.pending
            .retain(|_, e| now.saturating_duration_since(e.created_at) < FRAG_REASSEMBLY_TTL);
        if self.pending.len() > MAX_PENDING_FRAG_PACKETS {
            self.pending.clear();
        }
    }

    fn push(&mut self, dgram: DecodedDatagram) -> Option<(u32, TargetAddr, Bytes)> {
        let target = dgram.target?;
        if dgram.frag_count == 1 {
            return Some((dgram.session_id, target, dgram.chunk));
        }
        let now = Instant::now();
        self.evict_stale(now);
        let key = (dgram.session_id, dgram.packet_id);
        let entry = self.pending.entry(key).or_insert_with(|| FragEntry {
            frag_count: dgram.frag_count,
            parts: vec![None; usize::from(dgram.frag_count)],
            target: target.clone(),
            created_at: now,
        });
        if entry.frag_count != dgram.frag_count || usize::from(dgram.frag_id) >= entry.parts.len() {
            self.pending.remove(&key);
            return None;
        }
        entry.parts[usize::from(dgram.frag_id)] = Some(dgram.chunk);
        if !entry.parts.iter().all(Option::is_some) {
            return None;
        }
        let finished = self.pending.remove(&key)?;
        let total_len: usize = finished
            .parts
            .iter()
            .filter_map(|p| p.as_ref().map(Bytes::len))
            .sum();
        let mut merged = BytesMut::with_capacity(total_len);
        for p in finished.parts.into_iter().flatten() {
            merged.extend_from_slice(&p);
        }
        Some((dgram.session_id, finished.target, merged.freeze()))
    }
}

fn pick_random_port(lo: u16, hi: u16) -> u16 {
    if lo >= hi {
        return lo;
    }
    let span = u32::from(hi - lo) + 1;
    let mut rnd = [0u8; 4];
    let _ = SystemRandom::new().fill(&mut rnd);
    lo + ((u32::from_le_bytes(rnd) % span) as u16)
}

#[derive(Debug)]
struct TokioUdpPoller {
    sock: Arc<tokio::net::UdpSocket>,
}

impl UdpPoller for TokioUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sock.poll_send_ready(cx)
    }
}

#[derive(Debug)]
pub(crate) struct HoppingUdpSocket {
    sock: Arc<tokio::net::UdpSocket>,
    remote_ip: IpAddr,
    logical_port: u16,
    hop_range: Option<(u16, u16)>,
    current_hop_port: Arc<AtomicU16>,
}

impl HoppingUdpSocket {
    fn new(
        sock: tokio::net::UdpSocket,
        remote: SocketAddr,
        hop_range: Option<(u16, u16)>,
        current_hop_port: Arc<AtomicU16>,
    ) -> Self {
        Self {
            sock: Arc::new(sock),
            remote_ip: remote.ip(),
            logical_port: remote.port(),
            hop_range,
            current_hop_port,
        }
    }

    fn rewrite_send_dest(&self, dst: SocketAddr) -> SocketAddr {
        if self.hop_range.is_some() && dst.ip() == self.remote_ip {
            SocketAddr::new(dst.ip(), self.current_hop_port.load(Ordering::Relaxed))
        } else {
            dst
        }
    }

    fn normalize_recv_src(&self, src: SocketAddr) -> SocketAddr {
        if let Some((lo, hi)) = self.hop_range
            && src.ip() == self.remote_ip
            && (src.port() == self.logical_port || (src.port() >= lo && src.port() <= hi))
        {
            SocketAddr::new(src.ip(), self.logical_port)
        } else {
            src
        }
    }
}

impl AsyncUdpSocket for HoppingUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TokioUdpPoller {
            sock: Arc::clone(&self.sock),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let dst = self.rewrite_send_dest(transmit.destination);
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for chunk in transmit.contents.chunks(seg_size) {
            self.sock.try_send_to(chunk, dst)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut rbuf = ReadBuf::new(&mut bufs[0]);
        match self.sock.poll_recv_from(cx, &mut rbuf) {
            Poll::Ready(Ok(addr)) => {
                let len = rbuf.filled().len();
                let addr = self.normalize_recv_src(addr);
                meta[0] = RecvMeta {
                    addr,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

const QUIC_UDP_SOCK_BUF_BYTES: usize = 4 * 1024 * 1024;

fn bind_client_udp_socket(remote: SocketAddr, dscp_ef: bool) -> Result<tokio::net::UdpSocket> {
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let domain = if remote.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    configure_udp_socket_buffers(&sock, QUIC_UDP_SOCK_BUF_BYTES);
    apply_dscp_ef_udp(&sock, remote.is_ipv6(), dscp_ef);
    sock.bind(&bind_addr.into())?;
    sock.set_nonblocking(true)?;
    Ok(tokio::net::UdpSocket::from_std(sock.into())?)
}

pub fn bind_dual_stack_udp_socket(addr: SocketAddr, dscp_ef: bool) -> io::Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = sock.set_only_v6(false);
    }
    let _ = sock.set_reuse_address(true);
    configure_udp_socket_buffers(&sock, QUIC_UDP_SOCK_BUF_BYTES);
    apply_dscp_ef_udp(&sock, addr.is_ipv6(), dscp_ef);
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

// --- Client side ---

struct QuicUdpActiveConn {
    conn: Connection,
    generation: u64,
    tcp_streams_supported: bool,
    _endpoint: Endpoint,
    _ctrl_uni: quinn::SendStream,
    hop_port: Arc<AtomicU16>,
    hop_enabled: bool,
    hop_stop: watch::Sender<bool>,
    sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<(Bytes, SocketAddr)>>>>,
    next_session_id: AtomicU32,
}

impl Drop for QuicUdpActiveConn {
    fn drop(&mut self) {
        let _ = self.hop_stop.send(true);
    }
}

pub struct QuicUdpCarrier {
    cfg: FlitLaneNodeConfig,
    active: tokio::sync::Mutex<Option<Arc<QuicUdpActiveConn>>>,
    next_gen: AtomicU64,
    fail_streak: AtomicU32,
    circuit_open_until: Mutex<Option<Instant>>,
    sessions_opened: AtomicU64,
    fallback_count: AtomicU64,
    tcp_streams_opened: AtomicU64,
    tcp_fallback_count: AtomicU64,
    last_hop_port: Arc<AtomicU16>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct QuicUdpStats {
    pub alive: bool,
    pub rtt_ms: Option<u32>,
    pub hop_port: Option<u16>,
    pub sessions: u64,
    pub fallbacks: u64,
    pub tcp_streams: u64,
    pub tcp_fallbacks: u64,
}

impl QuicUdpCarrier {
    pub fn new(cfg: FlitLaneNodeConfig) -> Self {
        Self {
            cfg,
            active: tokio::sync::Mutex::new(None),
            next_gen: AtomicU64::new(1),
            fail_streak: AtomicU32::new(0),
            circuit_open_until: Mutex::new(None),
            sessions_opened: AtomicU64::new(0),
            fallback_count: AtomicU64::new(0),
            tcp_streams_opened: AtomicU64::new(0),
            tcp_fallback_count: AtomicU64::new(0),
            last_hop_port: Arc::new(AtomicU16::new(0)),
        }
    }

    pub fn record_fallback(&self) {
        self.fallback_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_fallback(&self) {
        self.tcp_fallback_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stats(&self) -> QuicUdpStats {
        let active = self.active.try_lock().ok().and_then(|g| g.clone());
        let (alive, rtt_ms, hop_port) = match active {
            Some(ref a) if a.conn.close_reason().is_none() => {
                let hp = if a.hop_enabled {
                    let p = a.hop_port.load(Ordering::Relaxed);
                    (p > 0).then_some(p)
                } else {
                    None
                };
                (
                    true,
                    Some((a.conn.rtt().as_millis() as u32).max(1)),
                    hp,
                )
            }
            _ => {
                let p = self.last_hop_port.load(Ordering::Relaxed);
                (false, None, (p > 0 && self.cfg.udp_hop_ports.is_some()).then_some(p))
            }
        };
        QuicUdpStats {
            alive,
            rtt_ms,
            hop_port,
            sessions: self.sessions_opened.load(Ordering::Relaxed),
            fallbacks: self.fallback_count.load(Ordering::Relaxed),
            tcp_streams: self.tcp_streams_opened.load(Ordering::Relaxed),
            tcp_fallbacks: self.tcp_fallback_count.load(Ordering::Relaxed),
        }
    }

    pub async fn close(&self) {
        if let Some(a) = self.active.lock().await.take() {
            let _ = a.hop_stop.send(true);
            a.conn.close(0u32.into(), b"close");
        }
    }

    /// Drops the active QUIC connection and clears the circuit breaker after a network switch.
    pub async fn reset_on_network_change(&self) {
        self.close().await;
        self.record_success();
    }

    fn is_circuit_open(&self) -> bool {
        let mut guard = self.circuit_open_until.lock().unwrap();
        if let Some(until) = *guard {
            if Instant::now() < until {
                return true;
            }
            *guard = None;
        }
        false
    }

    fn record_failure(&self) {
        let streak = self.fail_streak.fetch_add(1, Ordering::Relaxed) + 1;
        if streak >= CIRCUIT_FAIL_THRESHOLD {
            *self.circuit_open_until.lock().unwrap() =
                Some(Instant::now() + CIRCUIT_OPEN_DURATION);
            self.fail_streak.store(0, Ordering::Relaxed);
        }
    }

    fn record_success(&self) {
        self.fail_streak.store(0, Ordering::Relaxed);
        *self.circuit_open_until.lock().unwrap() = None;
    }

    async fn get_or_connect_with_reused(
        &self,
        timeout: Duration,
    ) -> Result<(Arc<QuicUdpActiveConn>, bool)> {
        if self.is_circuit_open() {
            anyhow::bail!("flit-lane QUIC UDP circuit open");
        }
        let mut guard = self.active.lock().await;
        if let Some(ref cur) = *guard
            && cur.conn.close_reason().is_none()
        {
            return Ok((Arc::clone(cur), true));
        }
        let cap = timeout.min(QUIC_CONNECT_CAP);
        match tokio::time::timeout(cap, self.connect_once(cap)).await {
            Ok(Ok(conn)) => {
                self.record_success();
                let arc = Arc::new(conn);
                *guard = Some(Arc::clone(&arc));
                Ok((arc, false))
            }
            Ok(Err(e)) => {
                self.record_failure();
                Err(e)
            }
            Err(_) => {
                self.record_failure();
                anyhow::bail!("flit-lane QUIC UDP connect timed out after {cap:?}")
            }
        }
    }

    async fn get_or_connect(&self, timeout: Duration) -> Result<Arc<QuicUdpActiveConn>> {
        self.get_or_connect_with_reused(timeout)
            .await
            .map(|(c, _)| c)
    }

    pub async fn warm(&self, timeout: Duration) -> Result<()> {
        let _ = self.get_or_connect(timeout).await?;
        Ok(())
    }

    async fn connect_once(&self, total_budget: Duration) -> Result<QuicUdpActiveConn> {
        let candidates = resolve_host_happy_eyeballs(&self.cfg.host, self.cfg.port).await?;
        let attempt_list: Vec<SocketAddr> = candidates.into_iter().take(4).collect();
        ensure!(!attempt_list.is_empty(), "no resolved address for {}", self.cfg.host);

        let per_attempt = if attempt_list.len() > 1 {
            (total_budget / 2).max(Duration::from_millis(800))
        } else {
            total_budget
        };
        let mut last_err = None;
        for remote in attempt_list {
            match tokio::time::timeout(per_attempt, self.connect_to_addr(remote)).await {
                Ok(Ok(active)) => return Ok(active),
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {
                    last_err = Some(anyhow::anyhow!(
                        "flit-lane QUIC UDP handshake to {remote} timed out"
                    ))
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all QUIC UDP candidates failed")))
    }

    async fn connect_to_addr(&self, remote: SocketAddr) -> Result<QuicUdpActiveConn> {
        let hop_range = self.cfg.udp_hop_ports.filter(|(lo, hi)| lo < hi);
        let initial_hop_port = match hop_range {
            Some((lo, hi)) => pick_random_port(lo, hi),
            None => remote.port(),
        };
        let hop_port = Arc::new(AtomicU16::new(initial_hop_port));
        if hop_range.is_some() {
            self.last_hop_port.store(initial_hop_port, Ordering::Relaxed);
        }

        let raw_udp = bind_client_udp_socket(remote, self.cfg.dscp_ef)?;
        let custom_sock = Arc::new(HoppingUdpSocket::new(
            raw_udp,
            remote,
            hop_range,
            Arc::clone(&hop_port),
        ));
        let endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            custom_sock,
            Arc::new(quinn::TokioRuntime),
        )?;

        let rustls_cfg = self.cfg.build_quic_client_config()?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| anyhow::anyhow!("quinn client rustls config: {e}"))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
        let mut transport = TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        transport.max_concurrent_bidi_streams(256u32.into());
        transport.stream_receive_window((4 * 1024 * 1024u32).into());
        transport.receive_window((16 * 1024 * 1024u32).into());
        transport.send_window(16 * 1024 * 1024);
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        transport.datagram_send_buffer_size(4 * 1024 * 1024);
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        transport.max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
        client_cfg.transport_config(Arc::new(transport));

        let sni = self.cfg.sni.trim_matches(['[', ']']);
        let conn = endpoint
            .connect_with(client_cfg, remote, sni)?
            .await
            .with_context(|| format!("flit-lane QUIC handshake to {remote} failed"))?;

        // 1. Send HTTP/3 control preface advertising H3_SETTINGS_DATAGRAM = 1.
        let mut ctrl_uni = conn.open_uni().await?;
        ctrl_uni.write_all(&h3_settings_preface()).await?;

        // Drain server-initiated HTTP/3 unidirectional streams cleanly.
        let conn_uni = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = conn_uni.accept_uni().await {
                tokio::spawn(async move {
                    let mut sink = [0u8; 512];
                    while let Ok(Some(_)) = recv.read(&mut sink).await {}
                });
            }
        });

        // 2. Authenticate via HTTP/3 POST / with x-flit-auth HMAC record.
        let auth_rec = build_client_auth_record(&self.cfg.token, QUIC_AUTH_ROLE_UDP);
        let auth_b64 = URL_SAFE_NO_PAD.encode(&auth_rec.wire);
        let pad = random_ascii_pad(128, 384);
        let fields = qpack_encode_fields(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", sni),
            (":path", "/"),
            ("x-flit-auth", &auth_b64),
            ("x-flit-pad", &pad),
            ("content-length", "0"),
        ]);
        let (mut auth_send, mut auth_recv) = conn.open_bi().await?;
        auth_send.write_all(&h3_headers_frame(&fields)).await?;
        auth_send.finish()?;

        let resp_headers = loop {
            let ftype = read_varint_quic(&mut auth_recv).await?;
            let flen = read_varint_quic(&mut auth_recv).await?;
            ensure!(flen <= 65536, "flit-lane QUIC auth response frame too large");
            let mut body = vec![0u8; flen as usize];
            auth_recv.read_exact(&mut body).await?;
            if ftype == H3_FRAME_HEADERS {
                break qpack_decode(&body)?;
            }
        };
        let status = resp_headers
            .iter()
            .find(|(k, _)| k == ":status")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        ensure!(status == "200", "flit-lane QUIC auth rejected (status={status})");
        let ack_b64 = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-flit-ack"))
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("flit-lane QUIC auth missing x-flit-ack"))?;
        let ack_bytes = URL_SAFE_NO_PAD
            .decode(ack_b64.as_bytes())
            .context("invalid x-flit-ack base64")?;
        verify_server_ack_record(&ack_bytes, &self.cfg.token, &auth_rec.nonce)?;
        let tcp_streams_supported = has_tcp_stream_capability(&resp_headers);

        // 3. Background port hopping task (optional)
        let (hop_stop, mut hop_stop_rx) = watch::channel(false);
        if let Some((lo, hi)) = hop_range {
            let hop_port_bg = Arc::clone(&hop_port);
            let last_hop_bg = Arc::clone(&self.last_hop_port);
            let conn_bg = conn.clone();
            let base_secs = self.cfg.udp_hop_interval_secs.max(1);
            tokio::spawn(async move {
                loop {
                    let wait = if base_secs >= 45 {
                        let lo_s = base_secs.saturating_sub(base_secs / 4);
                        let hi_s = base_secs.saturating_add(base_secs / 2);
                        let mut rnd = [0u8; 4];
                        let _ = SystemRandom::new().fill(&mut rnd);
                        let span = (hi_s - lo_s).max(1);
                        Duration::from_secs(lo_s + (u64::from(u32::from_le_bytes(rnd)) % (span + 1)))
                    } else {
                        Duration::from_secs(base_secs)
                    };
                    tokio::select! {
                        changed = hop_stop_rx.changed() => {
                            if changed.is_err() || *hop_stop_rx.borrow() {
                                break;
                            }
                        }
                        () = tokio::time::sleep(wait) => {
                            if conn_bg.close_reason().is_some() {
                                break;
                            }
                            let cur = hop_port_bg.load(Ordering::Relaxed);
                            let mut next = pick_random_port(lo, hi);
                            if next == cur && hi > lo {
                                next = if cur < hi { cur + 1 } else { lo };
                            }
                            hop_port_bg.store(next, Ordering::Relaxed);
                            last_hop_bg.store(next, Ordering::Relaxed);
                        }
                    }
                }
            });
        }

        // 4. Background RFC 9221 datagram demuxer + reassembler
        let sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<(Bytes, SocketAddr)>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let sessions_rx = Arc::clone(&sessions);
        let conn_rx = conn.clone();
        tokio::spawn(async move {
            let mut reasm = DatagramReassembler::default();
            while let Ok(raw) = conn_rx.read_datagram().await {
                let Some(dgram) = decode_udp_datagram(raw) else {
                    continue;
                };
                if dgram.frag_count == 0 {
                    continue;
                }
                let Some((sid, from_target, payload)) = reasm.push(dgram) else {
                    continue;
                };
                let tx = sessions_rx.lock().unwrap().get(&sid).cloned();
                if let Some(tx) = tx {
                    let _ = tx.try_send((payload, from_target.to_socket_addr_lossy()));
                }
            }
            sessions_rx.lock().unwrap().clear();
        });

        Ok(QuicUdpActiveConn {
            conn,
            generation: self.next_gen.fetch_add(1, Ordering::Relaxed),
            tcp_streams_supported,
            _endpoint: endpoint,
            _ctrl_uni: ctrl_uni,
            hop_port,
            hop_enabled: hop_range.is_some(),
            hop_stop,
            sessions,
            next_session_id: AtomicU32::new(1),
        })
    }

    pub async fn open_tcp_stream(
        &self,
        target: TargetAddr,
        timeout: Duration,
    ) -> Result<(QuicLaneTcpStream, bool)> {
        let (mut active, mut reused) = self.get_or_connect_with_reused(timeout).await?;
        if !active.tcp_streams_supported {
            bail!("flit-lane server QUIC endpoint does not advertise tcp-stream capability");
        }
        let open_res = tokio::time::timeout(timeout, active.conn.open_bi()).await;
        let (mut send, recv) = match open_res {
            Ok(Ok(pair)) => pair,
            _ => {
                // Single transparent retry if cached QUIC connection raced with idle/reset close
                {
                    let mut guard = self.active.lock().await;
                    if guard.as_ref().is_some_and(|c| c.generation == active.generation) {
                        *guard = None;
                    }
                }
                let (fresh, _) = self.get_or_connect_with_reused(timeout).await?;
                if !fresh.tcp_streams_supported {
                    bail!("flit-lane server QUIC endpoint does not advertise tcp-stream capability");
                }
                active = fresh;
                reused = false;
                tokio::time::timeout(timeout, active.conn.open_bi())
                    .await
                    .map_err(|_| anyhow::anyhow!("QUIC open_bi timed out"))??
            }
        };

        let mut hdr = Vec::with_capacity(28);
        hdr.extend_from_slice(&QUIC_TCP_STREAM_MAGIC);
        target.encode(&mut hdr);
        tokio::time::timeout(timeout, send.write_all(&hdr))
            .await
            .map_err(|_| anyhow::anyhow!("QUIC TCP stream header write timed out"))??;

        self.tcp_streams_opened.fetch_add(1, Ordering::Relaxed);
        Ok((
            QuicLaneTcpStream {
                active,
                send,
                recv,
                local_fin_sent: false,
                remote_fin_seen: false,
            },
            reused,
        ))
    }

    pub async fn open_session(
        &self,
        target: TargetAddr,
        timeout: Duration,
    ) -> Result<QuicLaneUdpSession> {
        let active = self.get_or_connect(timeout).await?;
        let sid = active.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(256);
        active.sessions.lock().unwrap().insert(sid, tx);
        self.sessions_opened.fetch_add(1, Ordering::Relaxed);
        Ok(QuicLaneUdpSession {
            active,
            session_id: sid,
            next_pkt_id: AtomicU16::new(1),
            target,
            rx: tokio::sync::Mutex::new(rx),
        })
    }
}

pub struct QuicLaneTcpStream {
    active: Arc<QuicUdpActiveConn>,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    local_fin_sent: bool,
    remote_fin_seen: bool,
}

impl QuicLaneTcpStream {
    pub fn conn_generation(&self) -> u64 {
        self.active.generation
    }

    pub fn current_hop_port(&self) -> Option<u16> {
        self.active
            .hop_enabled
            .then(|| self.active.hop_port.load(Ordering::Relaxed))
    }
}

impl AsyncRead for QuicLaneTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.recv).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() == before {
            self.remote_fin_seen = true;
        }
        res
    }
}

impl AsyncWrite for QuicLaneTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = <quinn::SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx);
        if matches!(res, Poll::Ready(Ok(()))) {
            self.local_fin_sent = true;
        }
        res
    }
}

impl Drop for QuicLaneTcpStream {
    fn drop(&mut self) {
        if !self.local_fin_sent {
            let _ = self.send.reset(0u32.into());
        }
        if !self.remote_fin_seen {
            let _ = self.recv.stop(0u32.into());
        }
    }
}

pub struct QuicLaneUdpSession {
    active: Arc<QuicUdpActiveConn>,
    session_id: u32,
    next_pkt_id: AtomicU16,
    target: TargetAddr,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Bytes, SocketAddr)>>,
}

impl QuicLaneUdpSession {
    pub fn current_hop_port(&self) -> Option<u16> {
        self.active
            .hop_enabled
            .then(|| self.active.hop_port.load(Ordering::Relaxed))
    }

    pub fn rtt(&self) -> Duration {
        self.active.conn.rtt()
    }

    pub async fn send_packet(&self, payload: &[u8]) -> io::Result<()> {
        self.send_packet_to(&self.target, payload).await
    }

    pub async fn send_packet_to(&self, target: &TargetAddr, payload: &[u8]) -> io::Result<()> {
        let pid = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let max_dgram = self
            .active
            .conn
            .max_datagram_size()
            .unwrap_or(MAX_DGRAM_WIRE_SIZE);
        let frames = encode_udp_datagrams(self.session_id, pid, target, payload, max_dgram)?;
        for frame in frames {
            self.active
                .conn
                .send_datagram(frame)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("quic dgram: {e}")))?;
        }
        Ok(())
    }

    pub async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some((payload, peer)) => {
                let n = buf.len().min(payload.len());
                buf[..n].copy_from_slice(&payload[..n]);
                Ok((n, peer))
            }
            None => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "QUIC UDP session closed",
            )),
        }
    }
}

impl Drop for QuicLaneUdpSession {
    fn drop(&mut self) {
        self.active.sessions.lock().unwrap().remove(&self.session_id);
        let _ = self
            .active
            .conn
            .send_datagram(encode_close_datagram(self.session_id));
    }
}

// --- Server side ---

struct ServerUdpSession {
    tx: mpsc::Sender<(TargetAddr, Bytes)>,
    closed: Arc<AtomicBool>,
}

pub async fn serve_quic_udp(
    cfg: ServerConfig,
    tokens: Vec<[u8; 32]>,
    replay: Arc<ReplayGuard>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let resolver = cfg.build_cert_resolver()?;
    serve_quic_udp_with_resolver(cfg, resolver, tokens, replay, shutdown).await
}

pub async fn serve_quic_udp_with_resolver(
    cfg: ServerConfig,
    cert_resolver: Arc<crate::config::ReloadableCertResolver>,
    tokens: Vec<[u8; 32]>,
    replay: Arc<ReplayGuard>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let bind_addr = cfg.quic_udp_addr.unwrap_or(cfg.listen_addr);
    let quic_server_cfg = cfg.build_quic_server_config_with_resolver(cert_resolver)?;
    let std_udp = bind_dual_stack_udp_socket(bind_addr, cfg.enable_dscp_ef)
        .with_context(|| format!("bind QUIC UDP socket {bind_addr}"))?;
    let endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quic_server_cfg),
        std_udp,
        Arc::new(quinn::TokioRuntime),
    )?;
    let local = endpoint.local_addr()?;
    eprintln!(
        "flit-lane-server QUIC/H3 UDP listening on {local} (fallback={:?})",
        cfg.fallback_addr
    );

    let tokens = Arc::new(tokens);
    let max_skew = cfg.max_skew_secs.max(30);
    let fallback_addr = cfg.fallback_addr;

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    endpoint.close(0u32.into(), b"shutdown");
                    return Ok(());
                }
            }
            incoming = endpoint.accept() => {
                let Some(connecting) = incoming else {
                    return Ok(());
                };
                let toks = Arc::clone(&tokens);
                let rep = Arc::clone(&replay);
                tokio::spawn(async move {
                    if let Ok(conn) = connecting.await {
                        let _ = handle_quic_connection(conn, toks, max_skew, rep, fallback_addr).await;
                    }
                });
            }
        }
    }
}

async fn handle_quic_connection(
    conn: Connection,
    tokens: Arc<Vec<[u8; 32]>>,
    max_skew_secs: u64,
    replay: Arc<ReplayGuard>,
    fallback_addr: Option<SocketAddr>,
) -> Result<()> {
    // Open server H3 control stream advertising H3_SETTINGS_DATAGRAM = 1.
    let mut srv_ctrl = conn.open_uni().await?;
    let _ = srv_ctrl.write_all(&h3_settings_preface()).await;

    // Drain client H3 control uni stream(s) cleanly.
    let conn_uni = conn.clone();
    tokio::spawn(async move {
        while let Ok(mut recv) = conn_uni.accept_uni().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 512];
                while let Ok(Some(_)) = recv.read(&mut sink).await {}
            });
        }
    });

    // Wait for the client's HTTP/3 request stream to decide auth vs decoy.
    let authenticated = Arc::new(AtomicBool::new(false));
    let unauthed_streams = Arc::new(AtomicU32::new(0));
    let active_tcp_streams = Arc::new(AtomicUsize::new(0));
    let conn_bi = conn.clone();
    let auth_flag = Arc::clone(&authenticated);

    while let Ok((mut send, mut recv)) = conn_bi.accept_bi().await {
        if auth_flag.load(Ordering::Acquire) {
            let active_cnt = Arc::clone(&active_tcp_streams);
            tokio::spawn(async move {
                handle_authenticated_quic_bi_stream(send, recv, active_cnt).await;
            });
            continue;
        }
        if unauthed_streams.fetch_add(1, Ordering::Relaxed) >= 32 {
            conn_bi.close(0u32.into(), b"too many unauthenticated streams");
            break;
        }
        let toks = Arc::clone(&tokens);
        let rep = Arc::clone(&replay);
        let flag = Arc::clone(&auth_flag);
        let c = conn_bi.clone();
        tokio::spawn(async move {
            let hdrs = match read_h3_request_headers(&mut recv).await {
                Ok(h) => h,
                Err(_) => return,
            };
            let auth_hdr = hdrs
                .iter()
                .find(|(k, _)| {
                    k.eq_ignore_ascii_case("x-flit-auth")
                        || k.eq_ignore_ascii_case("x-session-token")
                })
                .map(|(_, v)| v.as_str());
            let verified = auth_hdr
                .and_then(|b64| URL_SAFE_NO_PAD.decode(b64.as_bytes()).ok())
                .and_then(|raw| {
                    let v = verify_client_auth_header(&raw, &toks, max_skew_secs, &rep)?;
                    (raw.len() == v.total_auth_len && v.lane_role == QUIC_AUTH_ROLE_UDP)
                        .then_some(v)
                });

            if let Some(v) = verified {
                // Flip authenticated BEFORE sending x-flit-ack so immediate client open_bi()
                // on localhost or low-RTT links is guaranteed to take the authenticated TCP path.
                let first = !flag.swap(true, Ordering::AcqRel);
                if first {
                    tokio::spawn(run_server_datagram_loop(c));
                }
                let ack = build_server_ack_record(&v.matched_token, &v.nonce);
                let ack_b64 = URL_SAFE_NO_PAD.encode(&ack);
                let pad = random_ascii_pad(64, 256);
                let resp = qpack_encode_fields(&[
                    (":status", "200"),
                    ("x-flit-ack", &ack_b64),
                    ("x-flit-caps", QUIC_CAP_TCP_STREAM),
                    ("x-flit-pad", &pad),
                ]);
                let _ = send.write_all(&h3_headers_frame(&resp)).await;
                let _ = send.finish();
            } else {
                let _ = serve_h3_decoy(&mut send, &hdrs, fallback_addr).await;
            }
        });
    }
    Ok(())
}

struct QuicTcpStreamCountGuard(Arc<AtomicUsize>);

impl Drop for QuicTcpStreamCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn read_target_addr_quic(recv: &mut quinn::RecvStream) -> Result<TargetAddr> {
    let mut tag = [0u8; 1];
    recv.read_exact(&mut tag).await?;
    match tag[0] {
        0x01 => {
            let mut b = [0u8; 6];
            recv.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        0x04 => {
            let mut b = [0u8; 18];
            recv.read_exact(&mut b).await?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(TargetAddr::Socket(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        0x03 => {
            let mut lb = [0u8; 1];
            recv.read_exact(&mut lb).await?;
            let dlen = usize::from(lb[0]);
            ensure!(dlen > 0, "empty QUIC TCP target domain");
            let mut buf = vec![0u8; dlen + 2];
            recv.read_exact(&mut buf).await?;
            let host = std::str::from_utf8(&buf[..dlen])?.to_string();
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            Ok(TargetAddr::Domain(host, port))
        }
        other => bail!("unknown QUIC TCP TargetAddr tag 0x{other:02x}"),
    }
}

async fn handle_authenticated_quic_bi_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    active_tcp_streams: Arc<AtomicUsize>,
) {
    let prev = active_tcp_streams.fetch_add(1, Ordering::AcqRel);
    let _guard = QuicTcpStreamCountGuard(active_tcp_streams);
    if prev >= MAX_CONCURRENT_QUIC_TCP_STREAMS {
        let _ = send.reset(8u32.into());
        let _ = recv.stop(8u32.into());
        return;
    }

    let target = match tokio::time::timeout(Duration::from_secs(5), async {
        let mut magic = [0u8; 2];
        recv.read_exact(&mut magic).await?;
        ensure!(magic == QUIC_TCP_STREAM_MAGIC, "invalid QUIC TCP stream magic");
        read_target_addr_quic(&mut recv).await
    })
    .await
    {
        Ok(Ok(t)) => t,
        _ => {
            let _ = send.reset(3u32.into());
            let _ = recv.stop(3u32.into());
            return;
        }
    };

    let candidates = match tokio::time::timeout(
        Duration::from_secs(6),
        resolve_target_candidates(&target),
    )
    .await
    {
        Ok(Ok(c)) => c,
        _ => {
            let _ = send.reset(4u32.into());
            let _ = recv.stop(4u32.into());
            return;
        }
    };
    let upstream = match connect_happy_eyeballs(&candidates, Duration::from_secs(8)).await {
        Ok(s) => s,
        Err(_) => {
            let _ = send.reset(5u32.into());
            let _ = recv.stop(5u32.into());
            return;
        }
    };
    let _ = upstream.set_nodelay(true);
    let (mut tr, mut tw) = upstream.into_split();
    let (abort_tx, mut abort_down_rx) = watch::channel(false);
    let mut abort_up_rx = abort_tx.subscribe();
    let abort_up = abort_tx.clone();
    let abort_down = abort_tx;

    let upload = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let rd = tokio::select! {
                _ = abort_up_rx.changed() => {
                    let _ = recv.stop(6u32.into());
                    return;
                }
                r = recv.read(&mut buf) => r,
            };
            match rd {
                Ok(Some(0)) => continue,
                Ok(Some(n)) => {
                    if tw.write_all(&buf[..n]).await.is_err() {
                        let _ = recv.stop(6u32.into());
                        let _ = abort_up.send(true);
                        return;
                    }
                }
                Ok(None) => {
                    let _ = tw.shutdown().await;
                    return;
                }
                Err(_) => {
                    let _ = abort_up.send(true);
                    return;
                }
            }
        }
    };

    let download = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let rd = tokio::select! {
                _ = abort_down_rx.changed() => {
                    let _ = send.reset(6u32.into());
                    return;
                }
                r = tr.read(&mut buf) => r,
            };
            match rd {
                Ok(0) => {
                    let _ = send.finish();
                    return;
                }
                Ok(n) => {
                    if send.write_all(&buf[..n]).await.is_err() {
                        let _ = send.reset(6u32.into());
                        let _ = abort_down.send(true);
                        return;
                    }
                }
                Err(_) => {
                    let _ = send.reset(6u32.into());
                    let _ = abort_down.send(true);
                    return;
                }
            }
        }
    };

    tokio::join!(upload, download);
}

async fn read_h3_request_headers(recv: &mut quinn::RecvStream) -> Result<Vec<(String, String)>> {
    loop {
        let ftype = tokio::time::timeout(Duration::from_secs(10), read_varint_quic(recv)).await??;
        let flen = tokio::time::timeout(Duration::from_secs(10), read_varint_quic(recv)).await??;
        ensure!(flen <= 65536, "H3 request frame too large");
        let mut body = vec![0u8; flen as usize];
        if flen > 0 {
            tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut body)).await??;
        }
        if ftype == H3_FRAME_HEADERS {
            return qpack_decode(&body);
        }
    }
}

async fn serve_h3_decoy(
    send: &mut quinn::SendStream,
    req_hdrs: &[(String, String)],
    fallback_addr: Option<SocketAddr>,
) -> Result<()> {
    let method = req_hdrs
        .iter()
        .find(|(k, _)| k == ":method")
        .map(|(_, v)| v.as_str())
        .unwrap_or("GET");
    let path = req_hdrs
        .iter()
        .find(|(k, _)| k == ":path")
        .map(|(_, v)| v.as_str())
        .unwrap_or("/");
    let authority = req_hdrs
        .iter()
        .find(|(k, _)| k == ":authority")
        .map(|(_, v)| v.as_str())
        .unwrap_or("localhost");

    let (status_str, content_type, body) = fetch_decoy_response(fallback_addr, method, path, authority).await;
    let resp_hdrs = qpack_encode_fields(&[
        (":status", &status_str),
        ("server", "nginx"),
        ("content-type", &content_type),
        ("alt-svc", "h3=\":443\"; ma=86400"),
    ]);
    send.write_all(&h3_headers_frame(&resp_hdrs)).await?;
    if !body.is_empty() && !method.eq_ignore_ascii_case("HEAD") {
        send.write_all(&h3_data_frame(&body)).await?;
    }
    let _ = send.finish();
    Ok(())
}

fn sanitize_http_token_or_path(raw: &str, require_leading_slash: bool, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .take_while(|&c| c.is_ascii() && c > ' ' && c != '\x7f')
        .take(512)
        .collect();
    if cleaned.is_empty() || (require_leading_slash && !cleaned.starts_with('/')) {
        fallback.to_string()
    } else {
        cleaned
    }
}

async fn fetch_decoy_response(
    fallback_addr: Option<SocketAddr>,
    method: &str,
    path: &str,
    authority: &str,
) -> (String, String, Vec<u8>) {
    if let Some(fb) = fallback_addr
        && let Ok(Ok(mut tcp)) =
            tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(fb)).await
    {
        let safe_method = if matches!(method, "GET" | "HEAD") {
            method
        } else {
            "GET"
        };
        let safe_path = sanitize_http_token_or_path(path, true, "/");
        let safe_authority = sanitize_http_token_or_path(authority, false, "localhost");
        // Use HTTP/1.0 so local Nginx never emits Transfer-Encoding: chunked into H3 DATA frames
        let req = format!(
            "{safe_method} {safe_path} HTTP/1.0\r\nHost: {safe_authority}\r\nConnection: close\r\n\r\n"
        );
        if tcp.write_all(req.as_bytes()).await.is_ok() {
            let mut raw = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while raw.len() < 256 * 1024 {
                match tokio::time::timeout_at(deadline, tcp.read(&mut tmp)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
                    Ok(Err(_)) => break,
                }
            }
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&raw[..pos]);
                let mut lines = head.split("\r\n");
                let status = lines
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .filter(|s| s.len() == 3 && s.chars().all(|c| c.is_ascii_digit()))
                    .unwrap_or("200")
                    .to_string();
                let mut ct = "text/html; charset=utf-8".to_string();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-type")
                    {
                        ct = v.trim().to_string();
                    }
                }
                let body = raw[pos + 4..].to_vec();
                return (status, ct, body);
            }
        }
    }
    (
        "200".to_string(),
        "text/html; charset=utf-8".to_string(),
        b"<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>".to_vec(),
    )
}

async fn run_server_datagram_loop(conn: Connection) {
    let sessions: Arc<Mutex<HashMap<u32, ServerUdpSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut reasm = DatagramReassembler::default();

    while let Ok(raw) = conn.read_datagram().await {
        let Some(dgram) = decode_udp_datagram(raw) else {
            continue;
        };
        if dgram.frag_count == 0 {
            if let Some(removed) = sessions.lock().unwrap().remove(&dgram.session_id) {
                removed.closed.store(true, Ordering::Release);
            }
            continue;
        }
        let Some((sid, target, payload)) = reasm.push(dgram) else {
            continue;
        };
        let tx = {
            let mut guard = sessions.lock().unwrap();
            if let Some(existing) = guard.get(&sid) {
                if !existing.closed.load(Ordering::Acquire) {
                    existing.tx.clone()
                } else {
                    guard.remove(&sid);
                    spawn_server_quic_udp_session(sid, &target, &conn, &sessions, &mut guard)
                }
            } else {
                if guard.len() >= 1024 {
                    continue;
                }
                spawn_server_quic_udp_session(sid, &target, &conn, &sessions, &mut guard)
            }
        };
        let _ = tx.try_send((target, payload));
    }

    let drained: Vec<_> = sessions.lock().unwrap().drain().collect();
    for (_, s) in drained {
        s.closed.store(true, Ordering::Release);
    }
}

fn spawn_server_quic_udp_session(
    sid: u32,
    initial_target: &TargetAddr,
    conn: &Connection,
    sessions: &Arc<Mutex<HashMap<u32, ServerUdpSession>>>,
    guard: &mut HashMap<u32, ServerUdpSession>,
) -> mpsc::Sender<(TargetAddr, Bytes)> {
    let (tx, mut rx) = mpsc::channel::<(TargetAddr, Bytes)>(256);
    let closed = Arc::new(AtomicBool::new(false));
    guard.insert(
        sid,
        ServerUdpSession {
            tx: tx.clone(),
            closed: Arc::clone(&closed),
        },
    );

    let _ = initial_target;
    let conn_bg = conn.clone();
    let sessions_bg = Arc::clone(sessions);
    let closed_bg = Arc::clone(&closed);

    tokio::spawn(async move {
        let Ok((sock, socket_is_v6)) = bind_outbound_dual_stack_udp() else {
            closed_bg.store(true, Ordering::Release);
            sessions_bg.lock().unwrap().remove(&sid);
            return;
        };

        let mut next_pid = 1u16;
        let mut rbuf = vec![0u8; MAX_UDP_DATAGRAM];
        let sleep = tokio::time::sleep(SESSION_IDLE_TIMEOUT);
        tokio::pin!(sleep);

        loop {
            if closed_bg.load(Ordering::Acquire) || conn_bg.close_reason().is_some() {
                break;
            }
            tokio::select! {
                () = &mut sleep => break,
                maybe_out = rx.recv() => {
                    let Some((dst, payload)) = maybe_out else { break; };
                    if let Ok(dst_sa) = resolve_target(&dst).await {
                        let send_sa = map_udp_target_for_socket(dst_sa, socket_is_v6);
                        let _ = sock.send_to(&payload, send_sa).await;
                    }
                    sleep.as_mut().reset(tokio::time::Instant::now() + SESSION_IDLE_TIMEOUT);
                }
                recv_res = sock.recv_from(&mut rbuf) => {
                    match recv_res {
                        Ok((n, peer)) if n > 0 => {
                            let peer = canonical_socket_addr(peer);
                            let max_dgram = conn_bg.max_datagram_size().unwrap_or(MAX_DGRAM_WIRE_SIZE);
                            let from = TargetAddr::Socket(peer);
                            let pid = next_pid;
                            next_pid = next_pid.wrapping_add(1);
                            if let Ok(frames) = encode_udp_datagrams(sid, pid, &from, &rbuf[..n], max_dgram) {
                                for frame in frames {
                                    if conn_bg.send_datagram(frame).is_err() {
                                        break;
                                    }
                                }
                            }
                            sleep.as_mut().reset(tokio::time::Instant::now() + SESSION_IDLE_TIMEOUT);
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
        closed_bg.store(true, Ordering::Release);
        sessions_bg.lock().unwrap().remove(&sid);
    });

    tx
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;
    use crate::config::{KeygenOptions, generate_server_bundle};
    use crate::pool::{LanePoolOptions, NodeLanePool};
    use crate::serve_with_shutdown;
    use crate::sockopt::bind_dual_stack_tcp_listener;

    async fn spawn_udp_echo() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_UDP_DATAGRAM];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        addr
    }

    #[test]
    fn hopping_socket_rewrites_send_and_normalizes_recv() {
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_udp.set_nonblocking(true).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let sock = tokio::net::UdpSocket::from_std(std_udp).unwrap();
            let remote: SocketAddr = "1.2.3.4:443".parse().unwrap();
            let hop_port = Arc::new(AtomicU16::new(24567));
            let hs = HoppingUdpSocket::new(sock, remote, Some((20000, 29999)), Arc::clone(&hop_port));

            assert_eq!(hs.rewrite_send_dest(remote), "1.2.3.4:24567".parse().unwrap());
            hop_port.store(28888, Ordering::Relaxed);
            assert_eq!(hs.rewrite_send_dest(remote), "1.2.3.4:28888".parse().unwrap());
            assert_eq!(
                hs.normalize_recv_src("1.2.3.4:28888".parse().unwrap()),
                remote
            );
            assert_eq!(
                hs.normalize_recv_src("1.2.3.4:443".parse().unwrap()),
                remote
            );
            assert_eq!(
                hs.normalize_recv_src("9.9.9.9:28888".parse().unwrap()),
                "9.9.9.9:28888".parse().unwrap()
            );
        });
    }

    #[test]
    fn datagram_fragment_roundtrip_and_reassembly() {
        let target = TargetAddr::Socket("8.8.8.8:53".parse().unwrap());
        let payload: Vec<u8> = (0..2400).map(|i| (i % 251) as u8).collect();
        let frames = encode_udp_datagrams(42, 7, &target, &payload, 1200).unwrap();
        assert!(frames.len() >= 3, "2400B must fragment across >=3 datagrams");
        let mut reasm = DatagramReassembler::default();
        let mut result = None;
        // Feed in reverse order to verify out-of-order reassembly.
        for f in frames.into_iter().rev() {
            let decoded = decode_udp_datagram(f).unwrap();
            if let Some(done) = reasm.push(decoded) {
                result = Some(done);
            }
        }
        let (sid, decoded_target, reassembled) = result.unwrap();
        assert_eq!(sid, 42);
        assert_eq!(decoded_target, target);
        assert_eq!(reassembled.as_ref(), payload.as_slice());
    }

    #[tokio::test]
    async fn quic_udp_echo_small_and_fragmented_plus_decoy_and_replay() {
        let echo_addr = spawn_udp_echo().await;
        let bundle = generate_server_bundle(&KeygenOptions {
            host: "127.0.0.1".to_string(),
            port: 443,
            sni: "localhost".to_string(),
            node_name: "test_quic".to_string(),
            lanes: 2,
        })
        .unwrap();

        let tcp_listener = bind_dual_stack_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let probe_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = probe_udp.local_addr().unwrap();
        drop(probe_udp);

        let mut scfg = bundle.server_config.clone();
        scfg.listen_addr = SocketAddr::new("127.0.0.1".parse().unwrap(), tcp_port);
        scfg.quic_udp_addr = Some(udp_addr);
        scfg.enable_quic_udp = true;
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = serve_with_shutdown(tcp_listener, scfg, rx).await;
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        let mut ccfg = FlitLaneNodeConfig::parse_share_link(&bundle.share_link).unwrap();
        ccfg.port = udp_addr.port();
        ccfg.udp_quic_enabled = true;
        ccfg.udp_hop_ports = None;

        let carrier = QuicUdpCarrier::new(ccfg.clone());
        let sess = carrier
            .open_session(TargetAddr::Socket(echo_addr), Duration::from_secs(5))
            .await
            .unwrap();

        // Small 64B UDP echo
        let small = vec![0x5au8; 64];
        sess.send_packet(&small).await.unwrap();
        let mut rbuf = vec![0u8; 4096];
        let (n, peer) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n], small.as_slice());
        assert_eq!(peer, echo_addr);

        // Large 2400B UDP echo (triggers RFC 9221 fragmentation & reassembly)
        let big: Vec<u8> = (0..2400).map(|i| (i * 3 % 256) as u8).collect();
        sess.send_packet(&big).await.unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n2], big.as_slice());

        // Unauthenticated HTTP/3 GET / probe returns decoy HTML 200 OK
        let probe_ep = {
            let mut ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let mut rcfg = ccfg.build_quic_client_config().unwrap();
            rcfg.alpn_protocols = vec![b"h3".to_vec()];
            let qc = quinn::crypto::rustls::QuicClientConfig::try_from(rcfg).unwrap();
            ep.set_default_client_config(ClientConfig::new(Arc::new(qc)));
            ep
        };
        let pconn = probe_ep
            .connect(udp_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut ps, mut pr) = pconn.open_bi().await.unwrap();
        let get_hdr = qpack_encode_fields(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/"),
        ]);
        ps.write_all(&h3_headers_frame(&get_hdr)).await.unwrap();
        ps.finish().unwrap();
        let mut saw_200 = false;
        let mut decoy_body = Vec::new();
        while let Ok(ft) = read_varint_quic(&mut pr).await {
            let fl = read_varint_quic(&mut pr).await.unwrap() as usize;
            let mut body = vec![0u8; fl];
            pr.read_exact(&mut body).await.unwrap();
            if ft == H3_FRAME_HEADERS {
                let hdrs = qpack_decode(&body).unwrap();
                saw_200 = hdrs.iter().any(|(k, v)| k == ":status" && v == "200");
                assert!(!hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-flit-ack")));
            } else if ft == H3_FRAME_DATA {
                decoy_body.extend_from_slice(&body);
            }
        }
        assert!(saw_200);
        assert!(String::from_utf8_lossy(&decoy_body).contains("It works!"));

        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn pool_dial_udp_falls_back_to_tcp_lane_when_quic_udp_closed() {
        let echo_addr = spawn_udp_echo().await;
        let bundle = generate_server_bundle(&KeygenOptions {
            host: "127.0.0.1".to_string(),
            port: 443,
            sni: "localhost".to_string(),
            node_name: "test_fallback".to_string(),
            lanes: 2,
        })
        .unwrap();
        let tcp_listener = bind_dual_stack_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let mut scfg = bundle.server_config.clone();
        scfg.enable_quic_udp = false; // Force UDP listener off to simulate ISP UDP block!
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = serve_with_shutdown(tcp_listener, scfg, rx).await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut ccfg = FlitLaneNodeConfig::parse_share_link(&bundle.share_link).unwrap();
        ccfg.port = tcp_port;
        ccfg.udp_quic_enabled = true;
        let pool = NodeLanePool::new(ccfg, LanePoolOptions::default());

        let sess = pool
            .dial_udp(echo_addr, None, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(sess.transport_kind(), "tcp_lane");
        let payload = b"fallback-ping";
        sess.send_packet(payload).await.unwrap();
        let mut rbuf = vec![0u8; 512];
        let (n, peer) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n], payload);
        assert_eq!(peer, echo_addr);
        assert!(pool.stats().quic_udp_fallbacks >= 1);

        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn quic_udp_decoy_sanitizes_crlf_and_uses_http10() {
        let fb_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_lis.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let cap_c = Arc::clone(&captured);
        tokio::spawn(async move {
            if let Ok((mut s, _)) = fb_lis.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                *cap_c.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = s
                    .write_all(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nCLEAN_DECOY")
                    .await;
            }
        });

        let (status, _ct, body) = fetch_decoy_response(
            Some(fb_addr),
            "GET",
            "/ok\r\nX-Injected: evil",
            "flit.wwa.im\r\nX-Evil: 1",
        )
        .await;
        assert_eq!(status, "200");
        assert_eq!(body, b"CLEAN_DECOY");
        let raw_req = captured.lock().unwrap().clone();
        assert!(
            raw_req.contains(" HTTP/1.0\r\n"),
            "decoy backend request must use HTTP/1.0 to avoid chunked encoding, got: {raw_req:?}"
        );
        assert!(
            !raw_req.contains("X-Injected") && !raw_req.contains("X-Evil"),
            "decoy backend request must sanitize CRLF header injection, got: {raw_req:?}"
        );
    }

    #[tokio::test]
    async fn quic_udp_auth_rejects_wrong_role_and_truncated_padding_and_accepts_alt_header() {
        let bundle = generate_server_bundle(&KeygenOptions {
            host: "127.0.0.1".to_string(),
            port: 443,
            sni: "localhost".to_string(),
            node_name: "test_qauth".to_string(),
            lanes: 2,
        })
        .unwrap();
        let tcp_listener = bind_dual_stack_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let probe_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = probe_udp.local_addr().unwrap();
        drop(probe_udp);

        let mut scfg = bundle.server_config.clone();
        scfg.listen_addr = tcp_listener.local_addr().unwrap();
        scfg.quic_udp_addr = Some(udp_addr);
        scfg.enable_quic_udp = true;
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = serve_with_shutdown(tcp_listener, scfg, rx).await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut ccfg = FlitLaneNodeConfig::parse_share_link(&bundle.share_link).unwrap();
        ccfg.port = udp_addr.port();

        let ep = {
            let mut ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let mut rcfg = ccfg.build_quic_client_config().unwrap();
            rcfg.alpn_protocols = vec![b"h3".to_vec()];
            let qc = quinn::crypto::rustls::QuicClientConfig::try_from(rcfg).unwrap();
            ep.set_default_client_config(ClientConfig::new(Arc::new(qc)));
            ep
        };
        let conn = ep.connect(udp_addr, "localhost").unwrap().await.unwrap();

        let send_auth = |hdr_name: &str, wire: &[u8]| {
            let c = conn.clone();
            let hname = hdr_name.to_string();
            let b64 = URL_SAFE_NO_PAD.encode(wire);
            async move {
                let (mut s, mut r) = c.open_bi().await.unwrap();
                let f = qpack_encode_fields(&[
                    (":method", "POST"),
                    (":scheme", "https"),
                    (":authority", "localhost"),
                    (":path", "/"),
                    (&hname, &b64),
                    ("content-length", "0"),
                ]);
                s.write_all(&h3_headers_frame(&f)).await.unwrap();
                s.finish().unwrap();
                loop {
                    let ft = read_varint_quic(&mut r).await.unwrap();
                    let fl = read_varint_quic(&mut r).await.unwrap() as usize;
                    let mut body = vec![0u8; fl];
                    r.read_exact(&mut body).await.unwrap();
                    if ft == H3_FRAME_HEADERS {
                        return qpack_decode(&body).unwrap();
                    }
                }
            }
        };

        // 1. Wrong lane_role (0 instead of 0xFE) must NOT authenticate
        let wrong_role = build_client_auth_record(&ccfg.token, 0);
        let h1 = send_auth("x-flit-auth", &wrong_role.wire).await;
        assert!(
            !h1.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-flit-ack")),
            "QUIC auth must reject non-UDP lane_role=0"
        );

        // 2. Truncated padding (raw.len() != total_auth_len) must NOT authenticate
        let trunc = build_client_auth_record(&ccfg.token, QUIC_AUTH_ROLE_UDP);
        let h2 = send_auth("x-flit-auth", &trunc.wire[..trunc.wire.len() - 4]).await;
        assert!(
            !h2.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-flit-ack")),
            "QUIC auth must reject truncated padding record"
        );

        // 3. Valid record sent via alternative generic header `x-session-token` must authenticate
        let ok_rec = build_client_auth_record(&ccfg.token, QUIC_AUTH_ROLE_UDP);
        let h3 = send_auth("x-session-token", &ok_rec.wire).await;
        let ack_b64 = h3
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-flit-ack"))
            .map(|(_, v)| v.as_str())
            .expect("x-session-token header must be accepted by server");
        let ack_bytes = URL_SAFE_NO_PAD.decode(ack_b64.as_bytes()).unwrap();
        verify_server_ack_record(&ack_bytes, &ccfg.token, &ok_rec.nonce).unwrap();

        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn quic_udp_session_supports_full_cone_dual_stack_and_circuit_reset_on_network_change() {
        let echo4 = spawn_udp_echo().await;
        let echo6_opt = match UdpSocket::bind("[::1]:0").await {
            Ok(s) => {
                let a = s.local_addr().unwrap();
                tokio::spawn(async move {
                    let mut b = vec![0u8; MAX_UDP_DATAGRAM];
                    while let Ok((n, peer)) = s.recv_from(&mut b).await {
                        let _ = s.send_to(&b[..n], peer).await;
                    }
                });
                Some(a)
            }
            Err(_) => None,
        };

        let bundle = generate_server_bundle(&KeygenOptions {
            host: "127.0.0.1".to_string(),
            port: 443,
            sni: "localhost".to_string(),
            node_name: "test_qcone".to_string(),
            lanes: 2,
        })
        .unwrap();
        let tcp_listener = bind_dual_stack_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let probe_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = probe_udp.local_addr().unwrap();
        drop(probe_udp);

        let mut scfg = bundle.server_config.clone();
        scfg.listen_addr = tcp_listener.local_addr().unwrap();
        scfg.quic_udp_addr = Some(udp_addr);
        scfg.enable_quic_udp = true;
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = serve_with_shutdown(tcp_listener, scfg, rx).await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut ccfg = FlitLaneNodeConfig::parse_share_link(&bundle.share_link).unwrap();
        ccfg.port = udp_addr.port();
        let carrier = QuicUdpCarrier::new(ccfg);

        // Trip circuit breaker, then verify reset_on_network_change clears it immediately
        carrier.record_failure();
        carrier.record_failure();
        assert!(carrier.is_circuit_open(), "2 failures must open QUIC circuit");
        carrier.reset_on_network_change().await;
        assert!(!carrier.is_circuit_open(), "reset_on_network_change must clear circuit breaker");

        // Open session with Domain initial_target and send to BOTH v6 (if available) and v4!
        let sess = carrier
            .open_session(
                TargetAddr::Domain("localhost".to_string(), echo4.port()),
                Duration::from_secs(4),
            )
            .await
            .unwrap();
        let mut rbuf = vec![0u8; 1024];
        if let Some(echo6) = echo6_opt {
            sess.send_packet_to(&TargetAddr::Socket(echo6), b"quic-v6")
                .await
                .unwrap();
            let (n6, p6) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
                .await
                .expect("QUIC dual-stack v6 echo timed out")
                .unwrap();
            assert_eq!(&rbuf[..n6], b"quic-v6");
            assert_eq!(p6, echo6);
        }
        sess.send_packet_to(&TargetAddr::Socket(echo4), b"quic-v4")
            .await
            .unwrap();
        let (n4, p4) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
            .await
            .expect("QUIC dual-stack v4 echo timed out")
            .unwrap();
        assert_eq!(&rbuf[..n4], b"quic-v4");
        assert_eq!(p4, echo4);

        let _ = tx.send(true);
    }

    #[test]
    fn quic_caps_parser_detects_tcp_stream_capability() {
        let old_hdrs = vec![
            (":status".to_string(), "200".to_string()),
            ("x-flit-ack".to_string(), "abc".to_string()),
        ];
        assert!(!has_tcp_stream_capability(&old_hdrs));

        let new_hdrs = vec![
            (":status".to_string(), "200".to_string()),
            ("x-flit-ack".to_string(), "abc".to_string()),
            ("x-flit-caps".to_string(), "dgram,tcp-stream".to_string()),
        ];
        assert!(has_tcp_stream_capability(&new_hdrs));
    }

    #[tokio::test]
    async fn quic_tcp_concurrent_streams_half_close_server_speaks_first_and_dirty_cancel() {
        // 1. Echo TCP server
        let echo_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_lis.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // 2. Server-speaks-first banner server (like SSH/SMTP)
        let banner_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let banner_addr = banner_lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = banner_lis.accept().await {
                tokio::spawn(async move {
                    let _ = s.write_all(b"SSH-2.0-FlitBanner\r\n").await;
                    let _ = s.shutdown().await;
                });
            }
        });

        // 3. Half-close large response server (waits for client FIN, then streams 256 KiB)
        let hc_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hc_addr = hc_lis.local_addr().unwrap();
        let hc_payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let hc_payload_srv = hc_payload.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = hc_lis.accept().await {
                let data = hc_payload_srv.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let _ = s.read_to_end(&mut req).await;
                    if req == b"GET /big" {
                        let _ = s.write_all(&data).await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        // 4. Firehose server for dirty-cancel isolation test
        let hose_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hose_addr = hose_lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = hose_lis.accept().await {
                tokio::spawn(async move {
                    let block = vec![0xCCu8; 32 * 1024];
                    for _ in 0..200 {
                        if s.write_all(&block).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let bundle = generate_server_bundle(&KeygenOptions {
            host: "127.0.0.1".to_string(),
            port: 443,
            sni: "localhost".to_string(),
            node_name: "test_qtcp".to_string(),
            lanes: 2,
        })
        .unwrap();
        let tcp_listener = bind_dual_stack_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let probe_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = probe_udp.local_addr().unwrap();
        drop(probe_udp);

        let mut scfg = bundle.server_config.clone();
        scfg.listen_addr = tcp_listener.local_addr().unwrap();
        scfg.quic_udp_addr = Some(udp_addr);
        scfg.enable_quic_udp = true;
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = serve_with_shutdown(tcp_listener, scfg, rx).await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut ccfg = FlitLaneNodeConfig::parse_share_link(&bundle.share_link).unwrap();
        ccfg.port = udp_addr.port();
        ccfg.udp_quic_enabled = true;
        ccfg.tcp_quic_enabled = true;
        let pool = NodeLanePool::new(ccfg, LanePoolOptions::default());

        // A. Server-speaks-first without client sending any payload first
        let mut bs = pool
            .dial_tcp(banner_addr, None, Duration::from_secs(4))
            .await
            .unwrap();
        assert_eq!(bs.transport_kind(), "quic_tcp");
        let mut banner = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), bs.read_to_end(&mut banner))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(banner, b"SSH-2.0-FlitBanner\r\n");

        // B. Half-close: client writes + shutdown(FIN), server streams 256 KiB cleanly
        let mut hs = pool
            .dial_tcp(hc_addr, None, Duration::from_secs(4))
            .await
            .unwrap();
        assert_eq!(hs.transport_kind(), "quic_tcp");
        hs.write_all(b"GET /big").await.unwrap();
        hs.shutdown().await.unwrap();
        let mut got_big = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), hs.read_to_end(&mut got_big))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_big.len(), hc_payload.len());
        assert_eq!(got_big, hc_payload);

        // C. Dirty cancel of firehose stream MUST NOT disrupt concurrent echo streams
        let mut hose = pool
            .dial_tcp(hose_addr, None, Duration::from_secs(4))
            .await
            .unwrap();
        let mut sample = [0u8; 4096];
        hose.read_exact(&mut sample).await.unwrap();
        drop(hose);

        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..6u8 {
            let p = pool.clone();
            tasks.spawn(async move {
                let mut s = p
                    .dial_tcp(echo_addr, None, Duration::from_secs(4))
                    .await
                    .unwrap();
                assert_eq!(s.transport_kind(), "quic_tcp");
                let msg = vec![0x40 + i; 16 * 1024];
                s.write_all(&msg).await.unwrap();
                let mut out = vec![0u8; msg.len()];
                s.read_exact(&mut out).await.unwrap();
                assert_eq!(out, msg);
                s.shutdown().await.unwrap();
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }

        let st = pool.stats();
        assert!(st.quic_udp_alive);
        assert!(st.quic_tcp_streams >= 9, "expected >=9 quic_tcp_streams, got {}", st.quic_tcp_streams);
        assert_eq!(st.quic_tcp_fallbacks, 0);

        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn pool_dial_tcp_falls_back_to_tcp_lane_when_quic_udp_closed() {
        let echo_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_lis.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let bundle = generate_server_bundle(&KeygenOptions {
            host: "127.0.0.1".to_string(),
            port: 443,
            sni: "localhost".to_string(),
            node_name: "test_qtcp_fb".to_string(),
            lanes: 2,
        })
        .unwrap();
        let tcp_listener = bind_dual_stack_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let mut scfg = bundle.server_config.clone();
        scfg.enable_quic_udp = false;
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = serve_with_shutdown(tcp_listener, scfg, rx).await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut ccfg = FlitLaneNodeConfig::parse_share_link(&bundle.share_link).unwrap();
        ccfg.port = tcp_port;
        ccfg.tcp_quic_enabled = true;
        let pool = NodeLanePool::new(ccfg, LanePoolOptions::default());

        let mut s = pool
            .dial_tcp(echo_addr, None, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(s.transport_kind(), "tcp_lane");
        s.write_all(b"tcp-fallback-ok").await.unwrap();
        let mut r = [0u8; 15];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"tcp-fallback-ok");
        assert!(pool.stats().quic_tcp_fallbacks >= 1);

        let _ = tx.send(true);
    }
}
