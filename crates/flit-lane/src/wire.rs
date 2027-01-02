use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FRAME_HEADER_LEN: usize = 7;
pub const MAX_FRAME_PAYLOAD: usize = 32 * 1024;
/// Payload chunk size aligned so `FRAME_HEADER_LEN + ALIGNED_DATA_CHUNK_LEN == 32 KiB`
/// (exact 2x16 KiB TLS 1.3 records), eliminating 7-byte trailing TLS stub records while
/// staying 100% wire-compatible with `MAX_FRAME_PAYLOAD` decoders.
pub const ALIGNED_DATA_CHUNK_LEN: usize = MAX_FRAME_PAYLOAD - FRAME_HEADER_LEN;
pub const MAX_UDP_DATAGRAM: usize = 16 * 1024;
pub const INITIAL_STREAM_WINDOW: i64 = 16 * 1024 * 1024;
pub const WINDOW_REPLENISH_THRESHOLD: usize = 4 * 1024 * 1024;
pub const BULK_PROMOTION_BYTES: u64 = 256 * 1024;

pub const AUTH_HEADER_LEN: usize = 59;
pub const AUTH_MAX_PAD_LEN: usize = 512;
pub const SERVER_ACK_HEADER_LEN: usize = 34;

pub const KIND_OPEN_TCP: u8 = 0x01;
pub const KIND_OPEN_UDP: u8 = 0x02;
pub const KIND_DATA: u8 = 0x03;
pub const KIND_FIN: u8 = 0x04;
pub const KIND_RST: u8 = 0x05;
pub const KIND_PING: u8 = 0x06;
pub const KIND_PONG: u8 = 0x07;
pub const KIND_WINDOW_UPDATE: u8 = 0x08;
pub const KIND_DATA_PAD: u8 = 0x09;

pub const FIRST_BURST_PRIO_BYTES: u64 = 32 * 1024;
pub const EARLY_SHAPING_MAX_BYTES: u64 = 8 * 1024;
pub const EARLY_SHAPING_MAX_FRAMES: u32 = 4;
pub const COALESCE_RECORD_TARGET: usize = 16 * 1024;
/// Compact outer TLS 1.3 record target (~2 MSS) for interactive/post-idle bursts under loss.
pub const INTERACTIVE_RECORD_TARGET: usize = 2_760;
/// Intermediate outer TLS 1.3 record target (~4 MSS) during throughput ramp-up.
pub const MEDIUM_RECORD_TARGET: usize = 5_520;
pub const INTERACTIVE_DATA_CHUNK_LEN: usize = INTERACTIVE_RECORD_TARGET - FRAME_HEADER_LEN;
pub const RECORD_RAMP_LOW_BYTES: u64 = 32 * 1024;
pub const RECORD_RAMP_HIGH_BYTES: u64 = 128 * 1024;
pub const RECORD_IDLE_RESET: Duration = Duration::from_secs(2);

/// Computes dynamic outer TLS 1.3 record size (Cloudflare/Nginx style) without changing
/// wire framing: interactive/control/post-idle flights stay compact (~2 MSS) to prevent
/// single-packet loss from stalling 16 KiB TLS decryption, expanding to 16 KiB on bulk.
pub fn dynamic_record_target(
    has_prio_or_ctrl: bool,
    continuous_bytes: u64,
    idle_elapsed: Duration,
) -> usize {
    if has_prio_or_ctrl || idle_elapsed >= RECORD_IDLE_RESET || continuous_bytes < RECORD_RAMP_LOW_BYTES {
        INTERACTIVE_RECORD_TARGET
    } else if continuous_bytes < RECORD_RAMP_HIGH_BYTES {
        MEDIUM_RECORD_TARGET
    } else {
        COALESCE_RECORD_TARGET
    }
}

/// Writes `buf` in chunks capped at `max_record_len` so each write maps cleanly to a bounded
/// outer TLS 1.3 record, followed by a single flush.
pub async fn write_record_chunks<W>(
    writer: &mut W,
    buf: &[u8],
    max_record_len: usize,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let step = max_record_len.clamp(512, COALESCE_RECORD_TARGET);
    for chunk in buf.chunks(step) {
        writer.write_all(chunk).await?;
    }
    writer.flush().await
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn from_addr_and_domain(addr: SocketAddr, domain: Option<&str>) -> Self {
        if let Some(d) = domain.map(str::trim).filter(|d| !d.is_empty() && d.len() <= 253)
            && d.parse::<IpAddr>().is_err()
        {
            return Self::Domain(d.to_string(), addr.port());
        }
        Self::Socket(addr)
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Socket(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn to_socket_addr_lossy(&self) -> SocketAddr {
        match self {
            Self::Socket(sa) => *sa,
            Self::Domain(_, port) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), *port),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Socket(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Socket(SocketAddr::V6(v6)) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            Self::Domain(host, port) => {
                let bytes = host.as_bytes();
                let len = bytes.len().min(255);
                out.push(0x03);
                out.push(len as u8);
                out.extend_from_slice(&bytes[..len]);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }

    pub fn decode(buf: &[u8]) -> Result<(Self, usize)> {
        ensure!(!buf.is_empty(), "empty TargetAddr");
        match buf[0] {
            0x01 => {
                ensure!(buf.len() >= 7, "truncated IPv4 TargetAddr");
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            0x04 => {
                ensure!(buf.len() >= 19, "truncated IPv6 TargetAddr");
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(oct);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::Socket(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            0x03 => {
                ensure!(buf.len() >= 2, "truncated Domain TargetAddr");
                let dlen = buf[1] as usize;
                ensure!(dlen > 0 && buf.len() >= 2 + dlen + 2, "invalid Domain TargetAddr len");
                let host = std::str::from_utf8(&buf[2..2 + dlen])?.to_string();
                let port = u16::from_be_bytes([buf[2 + dlen], buf[2 + dlen + 1]]);
                Ok((Self::Domain(host, port), 4 + dlen))
            }
            other => bail!("unknown TargetAddr tag 0x{other:02x}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientAuthRecord {
    pub wire: Vec<u8>,
    pub nonce: [u8; 16],
    pub lane_role: u8,
}

fn compute_c2s_auth_input(ts_secs: u64, nonce: &[u8; 16], lane_role: u8, pad_len: u16) -> [u8; 43] {
    let mut msg = [0u8; 43];
    msg[0..16].copy_from_slice(b"flit-lane-v1-c2s");
    msg[16..24].copy_from_slice(&ts_secs.to_be_bytes());
    msg[24..40].copy_from_slice(nonce);
    msg[40] = lane_role;
    msg[41..43].copy_from_slice(&pad_len.to_be_bytes());
    msg
}

fn compute_s2c_ack_input(nonce: &[u8; 16]) -> [u8; 32] {
    let mut msg = [0u8; 32];
    msg[0..16].copy_from_slice(b"flit-lane-v1-s2c");
    msg[16..32].copy_from_slice(nonce);
    msg
}

pub fn build_client_auth_record(token: &[u8; 32], lane_role: u8) -> ClientAuthRecord {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 16];
    let _ = rng.fill(&mut nonce);
    let mut pick = [0u8; 1];
    let _ = rng.fill(&mut pick);
    // Low-entropy 16B-stepped H2-modal auth record size in [160..=320] (11 discrete steps, avoids uniform-noise entropy signature)
    let target_total = 160 + ((pick[0] as usize) % 11) * 16;
    let pad_len = (target_total - AUTH_HEADER_LEN) as u16;
    let ts_secs = unix_now_secs();

    let key = hmac::Key::new(hmac::HMAC_SHA256, token);
    let auth_input = compute_c2s_auth_input(ts_secs, &nonce, lane_role, pad_len);
    let tag = hmac::sign(&key, &auth_input);

    let mut wire = Vec::with_capacity(AUTH_HEADER_LEN + pad_len as usize);
    wire.extend_from_slice(tag.as_ref());
    wire.extend_from_slice(&ts_secs.to_be_bytes());
    wire.extend_from_slice(&nonce);
    wire.push(lane_role);
    wire.extend_from_slice(&pad_len.to_be_bytes());
    let old_len = wire.len();
    wire.resize(old_len + pad_len as usize, 0);
    let _ = rng.fill(&mut wire[old_len..]);

    ClientAuthRecord {
        wire,
        nonce,
        lane_role,
    }
}

pub fn build_server_ack_record(token: &[u8; 32], nonce: &[u8; 16]) -> Vec<u8> {
    let rng = SystemRandom::new();
    let mut pick = [0u8; 1];
    let _ = rng.fill(&mut pick);
    // Low-entropy 16B-stepped H2-modal server ACK size in [96..=224] (9 discrete steps)
    let target_total = 96 + ((pick[0] as usize) % 9) * 16;
    let pad_len = (target_total - SERVER_ACK_HEADER_LEN) as u16;

    let key = hmac::Key::new(hmac::HMAC_SHA256, token);
    let ack_input = compute_s2c_ack_input(nonce);
    let tag = hmac::sign(&key, &ack_input);

    let mut out = Vec::with_capacity(SERVER_ACK_HEADER_LEN + pad_len as usize);
    out.extend_from_slice(tag.as_ref());
    out.extend_from_slice(&pad_len.to_be_bytes());
    let old_len = out.len();
    out.resize(old_len + pad_len as usize, 0);
    let _ = rng.fill(&mut out[old_len..]);
    out
}

pub async fn read_and_verify_server_ack<S>(
    stream: &mut S,
    token: &[u8; 32],
    nonce: &[u8; 16],
) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut hdr = [0u8; SERVER_ACK_HEADER_LEN];
    stream.read_exact(&mut hdr).await?;
    let pad_len = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
    ensure!(pad_len <= AUTH_MAX_PAD_LEN, "server ack pad_len {pad_len} exceeds max");
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        stream.read_exact(&mut pad).await?;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, token);
    let ack_input = compute_s2c_ack_input(nonce);
    hmac::verify(&key, &ack_input, &hdr[0..32])
        .map_err(|_| anyhow::anyhow!("server ack HMAC verification failed"))?;
    Ok(())
}

pub fn verify_server_ack_record(bytes: &[u8], token: &[u8; 32], nonce: &[u8; 16]) -> Result<()> {
    ensure!(
        bytes.len() >= SERVER_ACK_HEADER_LEN,
        "server ack record truncated ({} < {SERVER_ACK_HEADER_LEN})",
        bytes.len()
    );
    let pad_len = u16::from_be_bytes([bytes[32], bytes[33]]) as usize;
    ensure!(
        pad_len <= AUTH_MAX_PAD_LEN && bytes.len() == SERVER_ACK_HEADER_LEN + pad_len,
        "server ack pad_len {pad_len} invalid for len {}",
        bytes.len()
    );
    let key = hmac::Key::new(hmac::HMAC_SHA256, token);
    let ack_input = compute_s2c_ack_input(nonce);
    hmac::verify(&key, &ack_input, &bytes[0..32])
        .map_err(|_| anyhow::anyhow!("server ack HMAC verification failed"))?;
    Ok(())
}

const MAX_REPLAY_ENTRIES: usize = 16_384;

#[derive(Default)]
pub struct ReplayGuard {
    inner: Mutex<(HashMap<[u8; 16], u64>, VecDeque<([u8; 16], u64)>)>,
}

impl ReplayGuard {
    pub fn check_and_record(&self, nonce: [u8; 16], now_secs: u64, window_secs: u64) -> bool {
        let mut guard = self.inner.lock().unwrap();
        let cutoff = now_secs.saturating_sub(window_secs);
        while let Some(&(old_nonce, ts)) = guard.1.front() {
            if ts < cutoff || guard.0.len() >= MAX_REPLAY_ENTRIES {
                guard.1.pop_front();
                if guard.0.get(&old_nonce).copied() == Some(ts) {
                    guard.0.remove(&old_nonce);
                }
            } else {
                break;
            }
        }
        if guard.0.contains_key(&nonce) {
            return false;
        }
        guard.0.insert(nonce, now_secs);
        guard.1.push_back((nonce, now_secs));
        true
    }
}

pub struct VerifiedClientHeader {
    pub matched_token: [u8; 32],
    pub nonce: [u8; 16],
    pub lane_role: u8,
    pub total_auth_len: usize,
}

/// Inspects the first 59 bytes of a client connection. Returns `Some` ONLY if
/// timestamp is within `±max_skew_secs`, HMAC matches an authorized token, AND
/// `nonce` has never been seen in `ReplayGuard`. Never mutates `ReplayGuard` on
/// invalid HMAC so active probers cannot evict valid nonces.
pub fn verify_client_auth_header(
    hdr59: &[u8],
    tokens: &[[u8; 32]],
    max_skew_secs: u64,
    replay: &ReplayGuard,
) -> Option<VerifiedClientHeader> {
    if hdr59.len() < AUTH_HEADER_LEN {
        return None;
    }
    let tag = &hdr59[0..32];
    let ts_secs = u64::from_be_bytes(hdr59[32..40].try_into().ok()?);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&hdr59[40..56]);
    let lane_role = hdr59[56];
    let pad_len = u16::from_be_bytes([hdr59[57], hdr59[58]]);
    if usize::from(pad_len) > AUTH_MAX_PAD_LEN {
        return None;
    }
    let now = unix_now_secs();
    if now.abs_diff(ts_secs) > max_skew_secs {
        return None;
    }
    let auth_input = compute_c2s_auth_input(ts_secs, &nonce, lane_role, pad_len);
    let mut matched = None;
    for tok in tokens {
        let key = hmac::Key::new(hmac::HMAC_SHA256, tok);
        if hmac::verify(&key, &auth_input, tag).is_ok() {
            matched = Some(*tok);
            break;
        }
    }
    let matched_token = matched?;
    if !replay.check_and_record(nonce, now, max_skew_secs.saturating_mul(2).max(60)) {
        return None;
    }
    Some(VerifiedClientHeader {
        matched_token,
        nonce,
        lane_role,
        total_auth_len: AUTH_HEADER_LEN + usize::from(pad_len),
    })
}

#[derive(Debug, Clone)]
pub struct Frame {
    pub kind: u8,
    pub stream_id: u32,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(kind: u8, stream_id: u32, payload: impl Into<Bytes>) -> Self {
        Self {
            kind,
            stream_id,
            payload: payload.into(),
        }
    }

    pub fn fin(stream_id: u32) -> Self {
        Self::new(KIND_FIN, stream_id, Bytes::new())
    }

    pub fn rst(stream_id: u32, reason: u8) -> Self {
        Self::new(KIND_RST, stream_id, Bytes::copy_from_slice(&[reason]))
    }

    pub fn ping(mono_ns: u64) -> Self {
        Self::new(KIND_PING, 0, Bytes::copy_from_slice(&mono_ns.to_be_bytes()))
    }

    pub fn pong(mono_ns: u64) -> Self {
        Self::new(KIND_PONG, 0, Bytes::copy_from_slice(&mono_ns.to_be_bytes()))
    }

    pub fn window_update(stream_id: u32, delta: u32) -> Self {
        Self::new(KIND_WINDOW_UPDATE, stream_id, Bytes::copy_from_slice(&delta.to_be_bytes()))
    }
}

pub fn build_shaped_data_frame(
    stream_id: u32,
    slice: Bytes,
    prior_stream_bytes: u64,
    frame_idx: u32,
) -> Frame {
    if frame_idx < EARLY_SHAPING_MAX_FRAMES
        && prior_stream_bytes < EARLY_SHAPING_MAX_BYTES
        && !slice.is_empty()
        && slice.len() < 1360
    {
        let base = 1 + slice.len();
        let aligned = (base + 31) & !31;
        let extra = if ((stream_id ^ frame_idx) & 1) == 1 {
            32
        } else {
            0
        };
        let total = (aligned + extra).min(MAX_FRAME_PAYLOAD).min(base + 96);
        let pad_len = (total - base).min(255) as u8;
        let mut out = Vec::with_capacity(base + usize::from(pad_len));
        out.push(pad_len);
        out.extend_from_slice(&slice);
        out.resize(base + usize::from(pad_len), 0);
        Frame::new(KIND_DATA_PAD, stream_id, Bytes::from(out))
    } else {
        Frame::new(KIND_DATA, stream_id, slice)
    }
}

pub fn extract_data_payload(frame: Frame) -> io::Result<Option<Bytes>> {
    match frame.kind {
        KIND_DATA => {
            if frame.payload.is_empty() {
                Ok(None)
            } else {
                Ok(Some(frame.payload))
            }
        }
        KIND_DATA_PAD => {
            if frame.payload.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty KIND_DATA_PAD payload",
                ));
            }
            let pad_len = usize::from(frame.payload[0]);
            if 1 + pad_len > frame.payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "KIND_DATA_PAD pad_len exceeds payload length",
                ));
            }
            let end = frame.payload.len() - pad_len;
            if end <= 1 {
                Ok(None)
            } else {
                Ok(Some(frame.payload.slice(1..end)))
            }
        }
        _ => Ok(None),
    }
}

pub fn encode_frame_into(buf: &mut Vec<u8>, frame: &Frame) -> io::Result<usize> {
    if frame.payload.len() > MAX_FRAME_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame payload exceeds MAX_FRAME_PAYLOAD",
        ));
    }
    let len_u16 = frame.payload.len() as u16;
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    hdr[0] = frame.kind;
    hdr[1..5].copy_from_slice(&frame.stream_id.to_be_bytes());
    hdr[5..7].copy_from_slice(&len_u16.to_be_bytes());
    buf.reserve(FRAME_HEADER_LEN + frame.payload.len());
    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(&frame.payload);
    Ok(FRAME_HEADER_LEN + frame.payload.len())
}

pub async fn write_frame<W>(writer: &mut W, frame: &Frame) -> io::Result<usize>
where
    W: AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + frame.payload.len());
    let n = encode_frame_into(&mut buf, frame)?;
    writer.write_all(&buf).await?;
    Ok(n)
}

pub async fn read_frame<R>(reader: &mut R) -> io::Result<Frame>
where
    R: AsyncRead + Unpin,
{
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    let kind = hdr[0];
    let stream_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
    if len > MAX_FRAME_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame payload len {len} > {MAX_FRAME_PAYLOAD}"),
        ));
    }
    let payload = if len == 0 {
        Bytes::new()
    } else {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        Bytes::from(buf)
    };
    Ok(Frame {
        kind,
        stream_id,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    struct RecordingWriter {
        chunks: Vec<usize>,
        flushes: usize,
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.chunks.push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn dynamic_record_target_ramps_up_and_resets_after_idle_or_priority() {
        assert_eq!(
            dynamic_record_target(true, 1024 * 1024, Duration::ZERO),
            INTERACTIVE_RECORD_TARGET
        );
        assert_eq!(
            dynamic_record_target(false, 0, Duration::ZERO),
            INTERACTIVE_RECORD_TARGET
        );
        assert_eq!(
            dynamic_record_target(false, 64 * 1024, Duration::from_millis(50)),
            MEDIUM_RECORD_TARGET
        );
        assert_eq!(
            dynamic_record_target(false, 256 * 1024, Duration::from_millis(50)),
            COALESCE_RECORD_TARGET
        );
        assert_eq!(
            dynamic_record_target(false, 256 * 1024, Duration::from_secs(3)),
            INTERACTIVE_RECORD_TARGET
        );
    }

    #[tokio::test]
    async fn write_record_chunks_caps_each_tls_write_to_record_target() {
        let mut wr = RecordingWriter {
            chunks: Vec::new(),
            flushes: 0,
        };
        let buf = vec![0xABu8; 10_000];
        write_record_chunks(&mut wr, &buf, INTERACTIVE_RECORD_TARGET)
            .await
            .unwrap();
        assert_eq!(wr.chunks, vec![2760, 2760, 2760, 1720]);
        assert_eq!(wr.flushes, 1);
    }
}
