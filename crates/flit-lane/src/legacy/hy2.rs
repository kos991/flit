//! 100% Pure-Rust Hysteria2 (`hy2://` / `hysteria2://`) client over `quinn` (`rustls-ring`),
//! including Salamander `BLAKE2b-256` UDP obfuscation, port hopping, HTTP/3 QPACK/Huffman
//! `POST https://hysteria/auth` (`233`), `0x401` TCP bi-streams, and fragmented QUIC UDP datagrams.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use bytes::{Buf, Bytes, BytesMut};
use honk_config::node::Node;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ClientConfig, Connection, Endpoint, TransportConfig, UdpPoller, VarInt};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use super::{AsyncStream, LegacyUdpBackend, build_rustls_client_config, resolve_host_happy_eyeballs};
use crate::wire::TargetAddr;

const FRAME_TCP_REQ: u64 = 0x401;
const STATUS_AUTH_OK: &str = "233";
const SALAMANDER_SALT_LEN: usize = 8;
const MAX_HY2_UDP_PAYLOAD: usize = 16384;
const HY2_FRAG_REASSEMBLY_TTL: Duration = Duration::from_secs(2);
const HY2_MAX_PENDING_FRAGS: usize = 256;

struct Hy2FragEntry {
    ftot: u8,
    parts: Vec<Option<Bytes>>,
    _peer: SocketAddr,
    created_at: Instant,
}

#[derive(Default)]
pub struct Hy2FragmentReassembler {
    pending: HashMap<(u32, u16), Hy2FragEntry>,
}

impl Hy2FragmentReassembler {
    fn evict_stale(&mut self, now: Instant) {
        if self.pending.is_empty() {
            return;
        }
        self.pending
            .retain(|_, e| now.saturating_duration_since(e.created_at) < HY2_FRAG_REASSEMBLY_TTL);
        if self.pending.len() >= HY2_MAX_PENDING_FRAGS {
            // Drop oldest entry only rather than wiping all healthy in-flight packets
            if let Some(oldest_key) = self
                .pending
                .iter()
                .min_by_key(|(_, e)| e.created_at)
                .map(|(&k, _)| k)
            {
                self.pending.remove(&oldest_key);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push_at(
        &mut self,
        sid: u32,
        pid: u16,
        fid: u8,
        ftot: u8,
        peer: SocketAddr,
        payload: Bytes,
        now: Instant,
    ) -> Option<Bytes> {
        if ftot == 1 {
            return Some(payload);
        }
        if ftot == 0 || fid >= ftot {
            return None;
        }
        self.evict_stale(now);
        let key = (sid, pid);
        let entry = self.pending.entry(key).or_insert_with(|| Hy2FragEntry {
            ftot,
            parts: vec![None; usize::from(ftot)],
            _peer: peer,
            created_at: now,
        });
        if entry.ftot != ftot || usize::from(fid) >= entry.parts.len() {
            self.pending.remove(&key);
            return None;
        }
        entry.parts[usize::from(fid)] = Some(payload);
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
        Some(merged.freeze())
    }

    pub fn push(
        &mut self,
        sid: u32,
        pid: u16,
        fid: u8,
        ftot: u8,
        peer: SocketAddr,
        payload: Bytes,
    ) -> Option<Bytes> {
        self.push_at(sid, pid, fid, ftot, peer, payload, Instant::now())
    }
}

// --- Pure-Rust RFC 7693 BLAKE2b-256 for Hysteria2 Salamander UDP obfuscation ---

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn blake2b_compress(h: &mut [u64; 8], m: &[u64; 16], t: u128, last: bool) {
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for round in &BLAKE2B_SIGMA {
        #[inline(always)]
        fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        }
        g(&mut v, 0, 4, 8, 12, m[round[0]], m[round[1]]);
        g(&mut v, 1, 5, 9, 13, m[round[2]], m[round[3]]);
        g(&mut v, 2, 6, 10, 14, m[round[4]], m[round[5]]);
        g(&mut v, 3, 7, 11, 15, m[round[6]], m[round[7]]);
        g(&mut v, 0, 5, 10, 15, m[round[8]], m[round[9]]);
        g(&mut v, 1, 6, 11, 12, m[round[10]], m[round[11]]);
        g(&mut v, 2, 7, 8, 13, m[round[12]], m[round[13]]);
        g(&mut v, 3, 4, 9, 14, m[round[14]], m[round[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn blake2b256(data: &[u8]) -> [u8; 32] {
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0020;
    let mut t = 0u128;
    let full = data.len() / 128;
    let head_len = if data.len().is_multiple_of(128) && full > 0 {
        (full - 1) * 128
    } else {
        full * 128
    };
    let (head, tail) = data.split_at(head_len);
    for chunk in head.chunks_exact(128) {
        let mut m = [0u64; 16];
        for (i, w) in chunk.chunks_exact(8).enumerate() {
            m[i] = u64::from_le_bytes(w.try_into().unwrap());
        }
        t += 128;
        blake2b_compress(&mut h, &m, t, false);
    }
    let mut last_blk = [0u8; 128];
    last_blk[..tail.len()].copy_from_slice(tail);
    let mut m = [0u64; 16];
    for (i, w) in last_blk.chunks_exact(8).enumerate() {
        m[i] = u64::from_le_bytes(w.try_into().unwrap());
    }
    t += tail.len() as u128;
    blake2b_compress(&mut h, &m, t, true);
    let mut out = [0u8; 32];
    for (i, word) in h[..4].iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[derive(Clone)]
struct SalamanderCipher {
    psk: Arc<[u8]>,
}

impl std::fmt::Debug for SalamanderCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderCipher").finish()
    }
}

impl SalamanderCipher {
    fn new(password: &str) -> Self {
        Self {
            psk: Arc::from(password.as_bytes()),
        }
    }

    fn key(&self, salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(self.psk.len() + SALAMANDER_SALT_LEN);
        buf.extend_from_slice(&self.psk);
        buf.extend_from_slice(salt);
        blake2b256(&buf)
    }

    fn seal(&self, data: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        let _ = SystemRandom::new().fill(&mut salt);
        let k = self.key(&salt);
        let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + data.len());
        out.extend_from_slice(&salt);
        for (i, &b) in data.iter().enumerate() {
            out.push(b ^ k[i & 31]);
        }
        out
    }

    fn open_in_place(&self, pkt: &mut [u8]) -> Option<usize> {
        if pkt.len() <= SALAMANDER_SALT_LEN {
            return None;
        }
        let salt: [u8; SALAMANDER_SALT_LEN] = pkt[..SALAMANDER_SALT_LEN].try_into().ok()?;
        let k = self.key(&salt);
        let plain_len = pkt.len() - SALAMANDER_SALT_LEN;
        for i in 0..plain_len {
            pkt[i] = pkt[i + SALAMANDER_SALT_LEN] ^ k[i & 31];
        }
        Some(plain_len)
    }
}

#[derive(Debug)]
struct HopState {
    ports: Vec<u16>,
    interval: Duration,
    current_port: u16,
    last_hop: Instant,
}

impl HopState {
    fn parse(spec: &str, interval_secs: Option<u64>) -> Option<Self> {
        let mut ports = Vec::new();
        for part in spec.split(',') {
            let part = part.trim();
            if let Some((a, b)) = part.split_once('-') {
                let lo: u16 = a.trim().parse().ok()?;
                let hi: u16 = b.trim().parse().ok()?;
                if lo <= hi {
                    for p in lo..=hi {
                        ports.push(p);
                        if ports.len() >= 16384 {
                            break;
                        }
                    }
                }
            } else if let Ok(p) = part.parse::<u16>() {
                ports.push(p);
            }
        }
        if ports.is_empty() {
            return None;
        }
        let mut rnd = [0u8; 4];
        let _ = SystemRandom::new().fill(&mut rnd);
        let idx = (u32::from_le_bytes(rnd) as usize) % ports.len();
        Some(Self {
            current_port: ports[idx],
            ports,
            interval: Duration::from_secs(interval_secs.unwrap_or(30).max(5)),
            last_hop: Instant::now(),
        })
    }

    fn target_addr(&mut self, orig: SocketAddr) -> SocketAddr {
        if self.last_hop.elapsed() >= self.interval {
            let mut rnd = [0u8; 4];
            let _ = SystemRandom::new().fill(&mut rnd);
            let idx = (u32::from_le_bytes(rnd) as usize) % self.ports.len();
            self.current_port = self.ports[idx];
            self.last_hop = Instant::now();
        }
        SocketAddr::new(orig.ip(), self.current_port)
    }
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
struct Hy2UdpSocket {
    sock: Arc<tokio::net::UdpSocket>,
    obfs: Option<SalamanderCipher>,
    hop: Option<Mutex<HopState>>,
    canonical_remote: Option<SocketAddr>,
}

impl AsyncUdpSocket for Hy2UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TokioUdpPoller {
            sock: Arc::clone(&self.sock),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut dst = transmit.destination;
        if let Some(ref hop_mu) = self.hop {
            dst = hop_mu.lock().unwrap().target_addr(dst);
        }
        let seg_size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        for chunk in transmit.contents.chunks(seg_size) {
            if let Some(ref obfs) = self.obfs {
                let sealed = obfs.seal(chunk);
                self.sock.try_send_to(&sealed, dst)?;
            } else {
                self.sock.try_send_to(chunk, dst)?;
            }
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
        loop {
            let mut rbuf = ReadBuf::new(&mut bufs[0]);
            match self.sock.poll_recv_from(cx, &mut rbuf) {
                Poll::Ready(Ok(mut addr)) => {
                    let mut len = rbuf.filled().len();
                    if let Some(ref obfs) = self.obfs {
                        match obfs.open_in_place(&mut bufs[0][..len]) {
                            Some(plain_len) => len = plain_len,
                            None => continue, // drop invalid obfs packet and keep polling
                        }
                    }
                    if let Some(canon) = self.canonical_remote
                        && addr.ip() == canon.ip()
                    {
                        addr = canon;
                    }
                    meta[0] = RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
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

// --- QUIC Varint + Minimal HTTP/3 QPACK & HPACK Huffman Codec for Hysteria2 Auth ---

pub(crate) fn write_varint(out: &mut Vec<u8>, v: u64) {
    if v <= 63 {
        out.push(v as u8);
    } else if v <= 16383 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v <= 1_073_741_823 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn varint_len(v: u64) -> usize {
    if v <= 63 {
        1
    } else if v <= 16383 {
        2
    } else if v <= 1_073_741_823 {
        4
    } else {
        8
    }
}

pub(crate) async fn read_varint_quic(recv: &mut quinn::RecvStream) -> Result<u64> {
    let mut b0 = [0u8; 1];
    recv.read_exact(&mut b0).await?;
    let n = 1usize << (b0[0] >> 6);
    let mut val = (b0[0] & 0x3f) as u64;
    if n > 1 {
        let mut tail = [0u8; 8];
        recv.read_exact(&mut tail[..n - 1]).await?;
        for &b in &tail[..n - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(val)
}

fn write_prefixed_int(out: &mut Vec<u8>, prefix_bits: u32, flags: u8, mut val: u64) {
    let max = (1u64 << prefix_bits) - 1;
    if val < max {
        out.push(flags | (val as u8));
        return;
    }
    out.push(flags | (max as u8));
    val -= max;
    while val >= 0x80 {
        out.push(((val as u8) & 0x7f) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn read_prefixed_int(cur: &mut &[u8], first: u8, prefix_bits: u32) -> Result<u64> {
    let mask = (1u64 << prefix_bits) - 1;
    let mut val = (first as u64) & mask;
    if val < mask {
        return Ok(val);
    }
    let mut shift = 0u32;
    loop {
        ensure!(!cur.is_empty(), "truncated QPACK integer");
        let b = cur[0];
        *cur = &cur[1..];
        val += ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        ensure!(shift <= 56, "QPACK integer overflow");
    }
}

const HUFFMAN_TABLE: [(u32, u8); 257] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28),
    (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28),
    (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0x1ff9, 13),
    (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8),
    (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6),
    (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8), (0x7ffc, 15), (0x20, 6),
    (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7),
    (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7),
    (0x6a, 7), (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6), (0x27, 6),
    (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7),
    (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7), (0x79, 7), (0x7a, 7), (0x7b, 7),
    (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22),
    (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23),
    (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23),
    (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21),
    (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23),
    (0x7fffe9, 23), (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
    (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21),
    (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22),
    (0x3fffe6, 22), (0x7ffff1, 23), (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19),
    (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26),
    (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26),
    (0x7ffffe2, 27), (0xfffff2, 24), (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24),
    (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24),
    (0x3ffffea, 26), (0x7ffff4, 23), (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26),
    (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28),
    (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
    (0x3fffffff, 30),
];

static HUFFMAN_TREE: LazyLock<Vec<[u16; 2]>> = LazyLock::new(|| {
    let mut tree = vec![[0u16; 2]];
    for (sym, &(code, len)) in HUFFMAN_TABLE.iter().enumerate() {
        let mut node = 0usize;
        for i in 0..len {
            let bit = ((code >> (len - 1 - i)) & 1) as usize;
            if i == len - 1 {
                tree[node][bit] = 0x8000 | (sym as u16);
            } else {
                if tree[node][bit] == 0 {
                    tree.push([0; 2]);
                    tree[node][bit] = (tree.len() - 1) as u16;
                }
                node = tree[node][bit] as usize;
            }
        }
    }
    tree
});

fn huffman_decode(data: &[u8]) -> Option<Vec<u8>> {
    let tree = &*HUFFMAN_TREE;
    let mut out = Vec::with_capacity(data.len());
    let mut node = 0usize;
    let mut pending = 0u32;
    let mut pending_len = 0u8;
    for &byte in data {
        for i in 0..8 {
            let bit = ((byte >> (7 - i)) & 1) as usize;
            pending = (pending << 1) | (bit as u32);
            pending_len += 1;
            let next = tree[node][bit];
            if next == 0 {
                return None;
            }
            if (next & 0x8000) != 0 {
                let sym = next & 0x7fff;
                if sym == 256 {
                    return None;
                }
                out.push(sym as u8);
                node = 0;
                pending = 0;
                pending_len = 0;
            } else {
                node = next as usize;
            }
        }
    }
    if pending_len >= 8 || pending != (1u32 << pending_len) - 1 {
        return None;
    }
    Some(out)
}

const QPACK_STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""), ("content-length", "0"),
    ("cookie", ""), ("date", ""), ("etag", ""), ("if-modified-since", ""), ("if-none-match", ""),
    ("last-modified", ""), ("link", ""), ("location", ""), ("referer", ""), ("set-cookie", ""),
    (":method", "CONNECT"), (":method", "DELETE"), (":method", "GET"), (":method", "HEAD"),
    (":method", "OPTIONS"), (":method", "POST"), (":method", "PUT"), (":scheme", "http"),
    (":scheme", "https"), (":status", "103"), (":status", "200"), (":status", "304"), (":status", "404"),
    (":status", "503"), ("accept", "*/*"), ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"), ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"), ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"), ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"), ("cache-control", "no-cache"), ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"), ("content-encoding", "br"), ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"), ("content-type", "application/javascript"),
    ("content-type", "application/json"), ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"), ("content-type", "image/jpeg"), ("content-type", "image/png"),
    ("content-type", "text/css"), ("content-type", "text/html; charset=utf-8"), ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"), ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"), ("vary", "origin"), ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"), (":status", "100"), (":status", "204"), (":status", "206"),
    (":status", "302"), (":status", "400"), (":status", "403"), (":status", "421"), (":status", "425"),
    (":status", "500"), ("accept-language", ""), ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"), ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"), ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"), ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"), ("access-control-request-method", "get"),
    ("access-control-request-method", "post"), ("alt-svc", "clear"), ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"), ("expect-ct", ""), ("forwarded", ""), ("if-range", ""), ("origin", ""),
    ("purpose", "prefetch"), ("server", ""), ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"), ("user-agent", ""), ("x-forwarded-for", ""),
    ("x-frame-options", "deny"), ("x-frame-options", "sameorigin"),
];

fn read_qpack_str(cur: &mut &[u8]) -> Result<String> {
    ensure!(!cur.is_empty(), "short QPACK string");
    let first = cur[0];
    *cur = &cur[1..];
    let len = read_prefixed_int(cur, first, 7)? as usize;
    ensure!(cur.len() >= len, "truncated QPACK string");
    let raw = &cur[..len];
    *cur = &cur[len..];
    let bytes = if (first & 0x80) != 0 {
        huffman_decode(raw).ok_or_else(|| anyhow!("invalid QPACK Huffman string"))?
    } else {
        raw.to_vec()
    };
    Ok(String::from_utf8(bytes)?)
}

pub(crate) fn qpack_decode(buf: &[u8]) -> Result<Vec<(String, String)>> {
    let mut cur = buf;
    ensure!(cur.len() >= 2, "short QPACK header prefix");
    let f0 = cur[0];
    cur = &cur[1..];
    let _ = read_prefixed_int(&mut cur, f0, 8)?;
    ensure!(!cur.is_empty(), "short QPACK delta base");
    let f1 = cur[0];
    cur = &cur[1..];
    let _ = read_prefixed_int(&mut cur, f1, 7)?;

    let mut out = Vec::new();
    while !cur.is_empty() {
        let b = cur[0];
        cur = &cur[1..];
        if (b & 0x80) != 0 {
            ensure!((b & 0x40) != 0, "QPACK dynamic table unexpected");
            let idx = read_prefixed_int(&mut cur, b, 6)? as usize;
            let &(k, v) = QPACK_STATIC_TABLE
                .get(idx)
                .ok_or_else(|| anyhow!("QPACK static index {idx} OOB"))?;
            out.push((k.to_string(), v.to_string()));
        } else if (b & 0x40) != 0 {
            ensure!((b & 0x10) != 0, "QPACK dynamic name ref unexpected");
            let idx = read_prefixed_int(&mut cur, b, 4)? as usize;
            let k = QPACK_STATIC_TABLE
                .get(idx)
                .ok_or_else(|| anyhow!("QPACK static index {idx} OOB"))?
                .0;
            let v = read_qpack_str(&mut cur)?;
            out.push((k.to_string(), v));
        } else if (b & 0x20) != 0 {
            let nlen = read_prefixed_int(&mut cur, b, 3)? as usize;
            ensure!(cur.len() >= nlen, "truncated QPACK literal name");
            let nraw = &cur[..nlen];
            cur = &cur[nlen..];
            let nbytes = if (b & 0x08) != 0 {
                huffman_decode(nraw).ok_or_else(|| anyhow!("invalid Huffman header name"))?
            } else {
                nraw.to_vec()
            };
            let k = String::from_utf8(nbytes)?;
            let v = read_qpack_str(&mut cur)?;
            out.push((k, v));
        } else {
            bail!("unsupported QPACK post-base field");
        }
    }
    Ok(out)
}

pub(crate) fn qpack_encode_fields(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00];
    for &(k, v) in fields {
        match (k, v) {
            (":method", "POST") => write_prefixed_int(&mut out, 6, 0xc0, 20),
            (":scheme", "https") => write_prefixed_int(&mut out, 6, 0xc0, 23),
            ("content-length", "0") => write_prefixed_int(&mut out, 6, 0xc0, 4),
            (":authority", _) => {
                write_prefixed_int(&mut out, 4, 0x50, 0);
                write_prefixed_int(&mut out, 7, 0x00, v.len() as u64);
                out.extend_from_slice(v.as_bytes());
            }
            (":path", _) => {
                write_prefixed_int(&mut out, 4, 0x50, 1);
                write_prefixed_int(&mut out, 7, 0x00, v.len() as u64);
                out.extend_from_slice(v.as_bytes());
            }
            _ => {
                write_prefixed_int(&mut out, 3, 0x20, k.len() as u64);
                out.extend_from_slice(k.as_bytes());
                write_prefixed_int(&mut out, 7, 0x00, v.len() as u64);
                out.extend_from_slice(v.as_bytes());
            }
        }
    }
    out
}

fn h3_client_preface() -> Vec<u8> {
    // Do NOT advertise H3_SETTINGS_DATAGRAM (matches official Hysteria2 client so quic-go http3
    // does not swallow Hysteria2 UDP datagrams).
    let mut settings = Vec::new();
    for (id, val) in [(0x01u64, 0u64), (0x07, 0), (0x08, 1)] {
        write_varint(&mut settings, id);
        write_varint(&mut settings, val);
    }
    let mut out = Vec::with_capacity(16);
    write_varint(&mut out, 0x00); // H3_STREAM_CONTROL
    write_varint(&mut out, 0x04); // H3_FRAME_SETTINGS
    write_varint(&mut out, settings.len() as u64);
    out.extend_from_slice(&settings);
    out
}

pub(crate) fn h3_headers_frame(section: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + section.len());
    write_varint(&mut out, 0x01); // H3_FRAME_HEADERS
    write_varint(&mut out, section.len() as u64);
    out.extend_from_slice(section);
    out
}

pub(crate) fn random_ascii_pad(min: usize, max: usize) -> String {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut seed = [0u8; 2];
    let _ = SystemRandom::new().fill(&mut seed);
    let span = max.saturating_sub(min).max(1);
    let len = min + ((u16::from_le_bytes(seed) as usize) % span);
    let mut raw = vec![0u8; len];
    let _ = SystemRandom::new().fill(&mut raw);
    raw.into_iter()
        .map(|b| ALPHA[(b as usize) % ALPHA.len()] as char)
        .collect()
}

fn format_hy2_target(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Socket(sa) => sa.to_string(),
        TargetAddr::Domain(host, port) => {
            if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
    }
}

struct Hy2ActiveConn {
    conn: Connection,
    _endpoint: Endpoint,
    _ctrl_uni: quinn::SendStream,
    udp_supported: bool,
    sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<(Bytes, SocketAddr)>>>>,
    next_session_id: AtomicU32,
}

impl Hy2ActiveConn {
    fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

pub struct Hy2ClientPool {
    node: Node,
    active: tokio::sync::Mutex<Option<Arc<Hy2ActiveConn>>>,
}

impl Hy2ClientPool {
    pub fn new(node: Node) -> Self {
        Self {
            node,
            active: tokio::sync::Mutex::new(None),
        }
    }

    async fn get_or_connect(&self, timeout: Duration) -> Result<Arc<Hy2ActiveConn>> {
        let mut guard = self.active.lock().await;
        if let Some(ref c) = *guard
            && c.is_alive()
        {
            return Ok(Arc::clone(c));
        }
        let fresh = tokio::time::timeout(timeout, self.connect_once())
            .await
            .map_err(|_| anyhow!("Hysteria2 connect timed out"))??;
        let arc = Arc::new(fresh);
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }

    async fn connect_once(&self) -> Result<Hy2ActiveConn> {
        let hy2 = match &self.node.outbound {
            honk_config::node::OutboundConfig::Hysteria2(c) => c,
            _ => bail!("node '{}' is not Hysteria2", self.node.name),
        };
        let remote_addrs = resolve_host_happy_eyeballs(&self.node.host, self.node.port).await?;
        let remote = remote_addrs[0];

        let bind_str = if remote.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let udp_sock = tokio::net::UdpSocket::bind(bind_str).await?;
        let obfs = hy2
            .obfs
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(SalamanderCipher::new);
        let hop = hy2
            .port_hopping
            .as_deref()
            .and_then(|s| HopState::parse(s, hy2.hop_interval))
            .map(Mutex::new);

        let custom_sock = Arc::new(Hy2UdpSocket {
            sock: Arc::new(udp_sock),
            obfs,
            hop,
            canonical_remote: Some(remote),
        });

        let endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            custom_sock,
            Arc::new(quinn::TokioRuntime),
        )?;

        let mut tls_opts = hy2.quic.tls.clone();
        if tls_opts.alpn.is_empty() {
            tls_opts.alpn = vec!["h3".to_string()];
        }
        let rustls_cfg = build_rustls_client_config(&tls_opts, true)?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| anyhow!("quinn rustls config: {e}"))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));

        let mut transport = TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        transport.datagram_send_buffer_size(4 * 1024 * 1024);
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        if let Some(sw) = hy2.init_stream_recv_window.and_then(|v| VarInt::from_u64(v).ok()) {
            transport.stream_receive_window(sw);
        }
        if let Some(cw) = hy2.init_conn_recv_window.and_then(|v| VarInt::from_u64(v).ok()) {
            transport.receive_window(cw);
        }
        client_cfg.transport_config(Arc::new(transport));

        let sni = tls_opts
            .sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.node.host);
        let conn = endpoint
            .connect_with(client_cfg, remote, sni)?
            .await
            .with_context(|| format!("Hysteria2 QUIC handshake to {remote} failed"))?;

        // 1. Send HTTP/3 control stream preface (keep `_ctrl_uni` alive on Hy2ActiveConn;
        //    dropping it sends FIN and triggers H3_CLOSED_CRITICAL_STREAM on official hysteria!).
        let mut ctrl_uni = conn.open_uni().await?;
        ctrl_uni.write_all(&h3_client_preface()).await?;

        // Drain server-initiated HTTP/3 unidirectional streams cleanly without resetting them.
        let conn_uni = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = conn_uni.accept_uni().await {
                tokio::spawn(async move {
                    let mut sink = [0u8; 1024];
                    while let Ok(Some(_)) = recv.read(&mut sink).await {}
                });
            }
        });

        // 2. Authenticate via HTTP/3 POST https://hysteria/auth
        let (mut auth_send, mut auth_recv) = conn.open_bi().await?;
        let pw = hy2.auth.as_deref().unwrap_or("");
        let rx_bps = u64::from(hy2.down_mbps.unwrap_or(0)) * 1_000_000 / 8;
        let pad = random_ascii_pad(256, 1024);
        let rx_str = rx_bps.to_string();
        let fields = qpack_encode_fields(&[
            (":authority", "hysteria"),
            (":method", "POST"),
            (":path", "/auth"),
            (":scheme", "https"),
            ("hysteria-auth", pw),
            ("hysteria-cc-rx", &rx_str),
            ("hysteria-padding", &pad),
            ("content-length", "0"),
        ]);
        auth_send.write_all(&h3_headers_frame(&fields)).await?;
        auth_send.finish()?;

        let resp_headers = loop {
            let ftype = read_varint_quic(&mut auth_recv).await?;
            let flen = read_varint_quic(&mut auth_recv).await?;
            ensure!(flen <= 65536, "Hysteria2 auth frame too large");
            let mut body = vec![0u8; flen as usize];
            auth_recv.read_exact(&mut body).await?;
            if ftype == 0x01 {
                break qpack_decode(&body)?;
            }
        };
        let status = resp_headers
            .iter()
            .find(|(k, _)| k == ":status")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        ensure!(
            status == STATUS_AUTH_OK,
            "Hysteria2 authentication rejected (status='{status}', expected 233)"
        );
        let udp_supported = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-udp"))
            .is_none_or(|(_, v)| v.eq_ignore_ascii_case("true") || v == "1");

        // Spawn background QUIC datagram demuxer + TTL-evicting fragment reassembler
        let sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<(Bytes, SocketAddr)>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let sessions_rx = Arc::clone(&sessions);
        let conn_rx = conn.clone();
        tokio::spawn(async move {
            let mut reasm = Hy2FragmentReassembler::default();
            while let Ok(dgram) = conn_rx.read_datagram().await {
                let Some((sid, pid, fid, ftot, peer, payload)) = decode_hy2_udp_datagram(dgram) else {
                    continue;
                };
                let Some(full_payload) = reasm.push(sid, pid, fid, ftot, peer, payload) else {
                    continue;
                };
                let tx = sessions_rx.lock().unwrap().get(&sid).cloned();
                if let Some(tx) = tx {
                    let _ = tx.try_send((full_payload, peer));
                }
            }
        });

        Ok(Hy2ActiveConn {
            conn,
            _endpoint: endpoint,
            _ctrl_uni: ctrl_uni,
            udp_supported,
            sessions,
            next_session_id: AtomicU32::new(1),
        })
    }

    pub async fn dial_tcp(&self, target: TargetAddr, timeout: Duration) -> Result<Box<dyn AsyncStream>> {
        self.dial_tcp_with_rtt(target, timeout).await.map(|(s, _)| s)
    }

    pub async fn dial_tcp_with_rtt(
        &self,
        target: TargetAddr,
        timeout: Duration,
    ) -> Result<(Box<dyn AsyncStream>, Duration)> {
        let mut active = self.get_or_connect(timeout).await?;
        let (mut send, recv) = match active.conn.open_bi().await {
            Ok(bi) => bi,
            Err(_) => {
                *self.active.lock().await = None;
                active = self.get_or_connect(timeout).await?;
                active.conn.open_bi().await?
            }
        };
        let addr_str = format_hy2_target(&target);
        let pad = random_ascii_pad(64, 256);
        let mut req = Vec::with_capacity(16 + addr_str.len() + pad.len());
        write_varint(&mut req, FRAME_TCP_REQ);
        write_varint(&mut req, addr_str.len() as u64);
        req.extend_from_slice(addr_str.as_bytes());
        write_varint(&mut req, pad.len() as u64);
        req.extend_from_slice(pad.as_bytes());
        send.write_all(&req).await?;

        let rtt = active.conn.rtt();
        Ok((
            Box::new(Hy2TcpStream {
                send,
                recv,
                hdr_parsed: false,
                hdr_buf: BytesMut::with_capacity(512),
                _owner: active,
            }),
            rtt,
        ))
    }

    pub async fn dial_udp(
        &self,
        target: TargetAddr,
        timeout: Duration,
    ) -> Result<Box<dyn LegacyUdpBackend>> {
        let active = self.get_or_connect(timeout).await?;
        ensure!(active.udp_supported, "Hysteria2 server does not enable UDP");
        let sid = active.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(256);
        active.sessions.lock().unwrap().insert(sid, tx);
        Ok(Box::new(Hy2UdpSession {
            active,
            session_id: sid,
            next_pkt_id: AtomicU16::new(1),
            addr_str: format_hy2_target(&target),
            rx: tokio::sync::Mutex::new(rx),
        }))
    }
}

fn try_consume_varint(cur: &mut &[u8]) -> Option<u64> {
    if cur.is_empty() {
        return None;
    }
    let len = 1usize << (cur[0] >> 6);
    if cur.len() < len {
        return None;
    }
    let mut v = (cur[0] & 0x3f) as u64;
    for &b in &cur[1..len] {
        v = (v << 8) | (b as u64);
    }
    *cur = &cur[len..];
    Some(v)
}

struct Hy2TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    hdr_parsed: bool,
    hdr_buf: BytesMut,
    _owner: Arc<Hy2ActiveConn>,
}

impl Hy2TcpStream {
    fn try_parse_tcp_response(&mut self) -> io::Result<Option<Bytes>> {
        // Format: [status: u8][varint msg_len][msg][varint pad_len][pad][remaining data...]
        if self.hdr_buf.len() < 3 {
            return Ok(None);
        }
        let status = self.hdr_buf[0];
        let mut cur = &self.hdr_buf[1..];
        let Some(mlen) = try_consume_varint(&mut cur) else {
            return Ok(None);
        };
        if mlen > 4096 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Hy2 msg too long"));
        }
        if cur.len() < mlen as usize {
            return Ok(None);
        }
        let msg_bytes = &cur[..mlen as usize];
        cur = &cur[mlen as usize..];
        let Some(plen) = try_consume_varint(&mut cur) else {
            return Ok(None);
        };
        if plen > 8192 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Hy2 pad too long"));
        }
        if cur.len() < plen as usize {
            return Ok(None);
        }
        if status != 0x00 {
            let msg = String::from_utf8_lossy(msg_bytes);
            return Err(io::Error::other(format!("Hysteria2 TCP dial rejected: {msg}")));
        }
        let consumed = self.hdr_buf.len() - (cur.len() - plen as usize);
        self.hdr_buf.advance(consumed);
        self.hdr_parsed = true;
        Ok(Some(self.hdr_buf.split().freeze()))
    }
}

impl AsyncRead for Hy2TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.hdr_parsed {
            loop {
                if let Some(rem) = this.try_parse_tcp_response()? {
                    if !rem.is_empty() {
                        let n = buf.remaining().min(rem.len());
                        buf.put_slice(&rem[..n]);
                        if n < rem.len() {
                            this.hdr_buf.extend_from_slice(&rem[n..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    break;
                }
                let mut tmp = [0u8; 2048];
                let mut rbuf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut this.recv).poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        if filled.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF before Hysteria2 TCP response header",
                            )));
                        }
                        this.hdr_buf.extend_from_slice(filled);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        if !this.hdr_buf.is_empty() {
            let n = buf.remaining().min(this.hdr_buf.len());
            buf.put_slice(&this.hdr_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.get_mut().send.finish();
        Poll::Ready(Ok(()))
    }
}

fn decode_hy2_udp_datagram(mut data: Bytes) -> Option<(u32, u16, u8, u8, SocketAddr, Bytes)> {
    if data.len() < 9 {
        return None;
    }
    let sid = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let pid = u16::from_be_bytes(data[4..6].try_into().ok()?);
    let fid = data[6];
    let ftot = data[7];
    if ftot == 0 || fid >= ftot {
        return None;
    }
    let mut cur = &data[8..];
    let alen = try_consume_varint(&mut cur)? as usize;
    if cur.len() <= alen {
        return None;
    }
    let addr_str = std::str::from_utf8(&cur[..alen]).ok()?;
    let peer: SocketAddr = addr_str
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let hdr_bytes = data.len() - (cur.len() - alen);
    data.advance(hdr_bytes);
    Some((sid, pid, fid, ftot, peer, data))
}

fn encode_hy2_udp_fragments(
    sid: u32,
    pid: u16,
    addr: &str,
    payload: &[u8],
    max_dgram: usize,
) -> io::Result<Vec<Bytes>> {
    let hdr_len = 8 + varint_len(addr.len() as u64) + addr.len();
    let max_chunk = max_dgram.saturating_sub(hdr_len).max(256);
    let total = payload.len().div_ceil(max_chunk).max(1);
    if total > 255 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Hy2 UDP too many fragments"));
    }
    let ftot = total as u8;
    let mut out = Vec::with_capacity(total);
    for fid in 0..ftot {
        let start = (fid as usize) * max_chunk;
        let end = (start + max_chunk).min(payload.len());
        let piece = &payload[start..end];
        let mut buf = Vec::with_capacity(hdr_len + piece.len());
        buf.extend_from_slice(&sid.to_be_bytes());
        buf.extend_from_slice(&pid.to_be_bytes());
        buf.push(fid);
        buf.push(ftot);
        write_varint(&mut buf, addr.len() as u64);
        buf.extend_from_slice(addr.as_bytes());
        buf.extend_from_slice(piece);
        out.push(Bytes::from(buf));
    }
    Ok(out)
}

struct Hy2UdpSession {
    active: Arc<Hy2ActiveConn>,
    session_id: u32,
    next_pkt_id: AtomicU16,
    addr_str: String,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Bytes, SocketAddr)>>,
}

impl Drop for Hy2UdpSession {
    fn drop(&mut self) {
        self.active.sessions.lock().unwrap().remove(&self.session_id);
    }
}

impl LegacyUdpBackend for Hy2UdpSession {
    fn send_packet<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if payload.len() > MAX_HY2_UDP_PAYLOAD {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "Hy2 UDP exceeds 16KiB"));
            }
            let max_dgram = self.active.conn.max_datagram_size().unwrap_or(1200).min(1200);
            let pid = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
            for frag in encode_hy2_udp_fragments(self.session_id, pid, &self.addr_str, payload, max_dgram)? {
                self.active
                    .conn
                    .send_datagram(frag)
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
            }
            Ok(())
        })
    }

    fn recv_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (bytes, peer) = rx
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "Hy2 UDP closed"))?;
            let n = buf.len().min(bytes.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            Ok((n, peer))
        })
    }
}

/// Spawns an in-process pure-Rust Hysteria2 QUIC server (with optional Salamander obfs) for E2E tests.
#[doc(hidden)]
pub async fn spawn_mock_hy2_server(
    expected_auth: &str,
    salamander_psk: Option<&str>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let cert = rcgen::generate_simple_self_signed(vec!["hy2.wwa.im".to_string()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(crate::pqc::pqc_ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_srv_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap();
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv_crypto));
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    srv_cfg.transport_config(Arc::new(transport));

    let udp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp_sock.local_addr().unwrap();
    let custom_sock = Arc::new(Hy2UdpSocket {
        sock: Arc::new(udp_sock),
        obfs: salamander_psk.map(SalamanderCipher::new),
        hop: None,
        canonical_remote: None,
    });
    let endpoint = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(srv_cfg),
        custom_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();

    let exp_pw = expected_auth.to_string();
    let handle = tokio::spawn(async move {
        while let Some(inc) = endpoint.accept().await {
            let pw = exp_pw.clone();
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                let authed = Arc::new(AtomicBool::new(false));

                // Assert client's HTTP/3 control stream stays open (RFC 9114 §6.2.1).
                let conn_c = conn.clone();
                tokio::spawn(async move {
                    let Ok(mut uni) = conn_c.accept_uni().await else { return };
                    let mut tmp = [0u8; 128];
                    let Ok(Some(n)) = uni.read(&mut tmp).await else { return };
                    assert!(n > 0 && tmp[0] == 0x00, "expected H3 control stream type 0x00");
                    if let Ok(Some(0)) = uni.read(&mut tmp).await {
                        // Only acceptable once the QUIC connection itself is closing.
                        assert!(
                            conn_c.close_reason().is_some(),
                            "Hysteria2 client closed critical HTTP/3 control stream prematurely!"
                        );
                    }
                });

                // Spawn UDP datagram relay loop
                let conn_u = conn.clone();
                let auth_u = Arc::clone(&authed);
                tokio::spawn(async move {
                    let mut frags: HashMap<(u32, u16), (u8, Vec<Option<Bytes>>, SocketAddr)> =
                        HashMap::new();
                    while let Ok(dgram) = conn_u.read_datagram().await {
                        if !auth_u.load(Ordering::Acquire) {
                            continue;
                        }
                        let Some((sid, pid, fid, ftot, peer, payload)) =
                            decode_hy2_udp_datagram(dgram)
                        else {
                            continue;
                        };
                        let full = if ftot == 1 {
                            payload
                        } else {
                            let ent = frags
                                .entry((sid, pid))
                                .or_insert_with(|| (ftot, vec![None; ftot as usize], peer));
                            ent.1[fid as usize] = Some(payload);
                            if ent.1.iter().all(Option::is_some) {
                                let (_, parts, _) = frags.remove(&(sid, pid)).unwrap();
                                let mut m = BytesMut::new();
                                for p in parts.into_iter().flatten() {
                                    m.extend_from_slice(&p);
                                }
                                m.freeze()
                            } else {
                                continue;
                            }
                        };
                        let Ok(usock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
                            continue;
                        };
                        if usock.send_to(&full, peer).await.is_ok() {
                            let mut rbuf = vec![0u8; 4096];
                            if let Ok((n, rpeer)) = usock.recv_from(&mut rbuf).await {
                                let addr_s = rpeer.to_string();
                                if let Ok(out_frags) =
                                    encode_hy2_udp_fragments(sid, pid, &addr_s, &rbuf[..n], 1100)
                                {
                                    for f in out_frags {
                                        let _ = conn_u.send_datagram(f);
                                    }
                                }
                            }
                        }
                    }
                });

                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let pw = pw.clone();
                    let auth_flag = Arc::clone(&authed);
                    tokio::spawn(async move {
                        let Ok(first_v) = read_varint_quic(&mut recv).await else { return };
                        if first_v == 0x01 {
                            // HTTP/3 HEADERS auth request
                            let Ok(flen) = read_varint_quic(&mut recv).await else { return };
                            let mut body = vec![0u8; flen as usize];
                            if recv.read_exact(&mut body).await.is_err() {
                                return;
                            }
                            let Ok(hdrs) = qpack_decode(&body) else { return };
                            let got_pw = hdrs
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-auth"))
                                .map(|(_, v)| v.as_str())
                                .unwrap_or("");
                            let status = if got_pw == pw {
                                auth_flag.store(true, Ordering::Release);
                                "233"
                            } else {
                                "403"
                            };
                            let resp_sec = qpack_encode_fields(&[
                                (":status", status),
                                ("hysteria-udp", "true"),
                                ("hysteria-cc-rx", "0"),
                            ]);
                            let _ = send.write_all(&h3_headers_frame(&resp_sec)).await;
                            let _ = send.finish();
                        } else if first_v == FRAME_TCP_REQ && auth_flag.load(Ordering::Acquire) {
                            let Ok(alen) = read_varint_quic(&mut recv).await else { return };
                            let mut abuf = vec![0u8; alen as usize];
                            if recv.read_exact(&mut abuf).await.is_err() {
                                return;
                            }
                            let Ok(plen) = read_varint_quic(&mut recv).await else { return };
                            let mut pbuf = vec![0u8; plen as usize];
                            if recv.read_exact(&mut pbuf).await.is_err() {
                                return;
                            }
                            let Ok(addr_str) = std::str::from_utf8(&abuf) else { return };
                            let Ok(mut upstream) = tokio::net::TcpStream::connect(addr_str).await
                            else {
                                let _ = send.write_all(&[0x01, 0x00, 0x00]).await;
                                return;
                            };
                            // [status=0][msg_len=0][pad_len=0]
                            if send.write_all(&[0x00, 0x00, 0x00]).await.is_err() {
                                return;
                            }
                            let (mut ur, mut uw) = upstream.split();
                            let c2s = tokio::io::copy(&mut recv, &mut uw);
                            let s2c = tokio::io::copy(&mut ur, &mut send);
                            let _ = tokio::join!(c2s, s2c);
                            let _ = send.finish();
                        }
                    });
                }
            });
        }
    });

    (addr, handle)
}
