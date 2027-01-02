//! Pure-Rust VLESS v0 client (`TCP` & native `UDP`, `TLS` / `REALITY` / `WebSocket` / `TCP`,
//! with lazy 2-byte response header stripping and optional `xtls-rprx-vision` framing).
//! Deliberately uses 1-stream-per-connection (`cmd = 0x01` / `0x02`), never Xray `Mux.Cool`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use bytes::{Buf, BytesMut};
use honk_config::node::Node;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{AsyncStream, LegacyUdpBackend, connect_node_transport, connect_node_transport_with_bypass};
use crate::wire::TargetAddr;

const VLESS_CMD_TCP: u8 = 0x01;
const VLESS_CMD_UDP: u8 = 0x02;

const VISION_ADDON_WIRE: &[u8] = b"\x0a\x10xtls-rprx-vision";

pub fn encode_vless_address(target: &TargetAddr, out: &mut Vec<u8>) {
    out.extend_from_slice(&target.port().to_be_bytes());
    match target {
        TargetAddr::Socket(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
        }
        TargetAddr::Domain(host, _) => {
            if let Ok(ip) = host.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        out.push(0x01);
                        out.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        out.push(0x03);
                        out.extend_from_slice(&v6.octets());
                    }
                }
            } else {
                let b = host.as_bytes();
                let len = b.len().min(255);
                out.push(0x02);
                out.push(len as u8);
                out.extend_from_slice(&b[..len]);
            }
        }
        TargetAddr::Socket(SocketAddr::V6(v6)) => {
            out.push(0x03);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
}

fn build_vless_request_header(
    uuid_bytes: &[u8; 16],
    is_vision: bool,
    cmd: u8,
    target: &TargetAddr,
) -> Vec<u8> {
    let addons = if is_vision && cmd == VLESS_CMD_TCP {
        VISION_ADDON_WIRE
    } else {
        &[]
    };
    let mut hdr = Vec::with_capacity(24 + addons.len() + 32);
    hdr.push(0x00); // VLESS v0
    hdr.extend_from_slice(uuid_bytes);
    hdr.push(addons.len() as u8);
    hdr.extend_from_slice(addons);
    hdr.push(cmd);
    encode_vless_address(target, &mut hdr);
    hdr
}

pub async fn dial_vless_tcp(
    node: &Node,
    target: TargetAddr,
    timeout: Duration,
) -> Result<(Box<dyn AsyncStream>, Duration)> {
    let vcfg = node
        .vless()
        .ok_or_else(|| anyhow!("node '{}' missing VLESS config", node.name))?;
    if vcfg.is_encrypted() {
        anyhow::bail!("node '{}': VLESS custom post-encryption not supported; use encryption=none or flit://", node.name);
    }
    let uuid = uuid::Uuid::parse_str(vcfg.uuid.as_deref().unwrap_or(""))
        .with_context(|| format!("node '{}': invalid VLESS UUID", node.name))?;
    let uuid_bytes = *uuid.as_bytes();
    let is_vision = vcfg.is_vision();

    let (carrier, tcp_rtt, rx_direct_bypass) =
        connect_node_transport_with_bypass(node, timeout).await?;
    let req_hdr = build_vless_request_header(&uuid_bytes, is_vision, VLESS_CMD_TCP, &target);

    Ok((
        Box::new(VlessClientStream::new(
            carrier,
            req_hdr,
            uuid_bytes,
            is_vision,
            rx_direct_bypass,
        )),
        tcp_rtt,
    ))
}

pub async fn dial_vless_udp(
    node: &Node,
    target: TargetAddr,
    timeout: Duration,
) -> Result<Box<dyn LegacyUdpBackend>> {
    let vcfg = node
        .vless()
        .ok_or_else(|| anyhow!("node '{}' missing VLESS config", node.name))?;
    let uuid = uuid::Uuid::parse_str(vcfg.uuid.as_deref().unwrap_or(""))
        .with_context(|| format!("node '{}': invalid VLESS UUID", node.name))?;
    let uuid_bytes = *uuid.as_bytes();

    let mut carrier = connect_node_transport(node, timeout).await?;
    let req_hdr = build_vless_request_header(&uuid_bytes, false, VLESS_CMD_UDP, &target);
    carrier.write_all(&req_hdr).await?;
    carrier.flush().await?;

    let default_sa = target.to_socket_addr_lossy();
    Ok(Box::new(VlessUdpSession::new(carrier, default_sa)))
}

enum RxHdrState {
    NeedVer,
    NeedAddons(usize),
    Done,
}

pub struct VlessClientStream {
    inner: Box<dyn AsyncStream>,
    tx_buf: BytesMut,
    rx_hdr: RxHdrState,
    rx_raw: BytesMut,
    rx_plain: BytesMut,
    // Vision padding state (`flow = xtls-rprx-vision`)
    vision_enabled: bool,
    user_uuid: [u8; 16],
    vision_first_tx: bool,
    vision_first_rx: bool,
    vision_tx_padding: bool,
    vision_rx_padding: bool,
    vision_tx_packets: u8,
    rx_direct_bypass: Option<Arc<AtomicBool>>,
}

impl VlessClientStream {
    pub fn new(
        inner: Box<dyn AsyncStream>,
        req_hdr: Vec<u8>,
        user_uuid: [u8; 16],
        vision_enabled: bool,
        rx_direct_bypass: Option<Arc<AtomicBool>>,
    ) -> Self {
        let mut tx_buf = BytesMut::with_capacity(req_hdr.len() + 16384);
        tx_buf.extend_from_slice(&req_hdr);
        Self {
            inner,
            tx_buf,
            rx_hdr: RxHdrState::NeedVer,
            rx_raw: BytesMut::with_capacity(16384),
            rx_plain: BytesMut::with_capacity(16384),
            vision_enabled,
            user_uuid,
            vision_first_tx: true,
            vision_first_rx: vision_enabled,
            vision_tx_padding: vision_enabled,
            vision_rx_padding: vision_enabled,
            vision_tx_packets: 0,
            rx_direct_bypass,
        }
    }

    fn poll_drain_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS carrier write 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn encode_vision_chunk(&mut self, data: &[u8]) {
        if !self.vision_tx_padding {
            self.tx_buf.extend_from_slice(data);
            return;
        }
        self.vision_tx_packets = self.vision_tx_packets.saturating_add(1);
        // Stop padding once inner TLS ApplicationData (0x17 0x03 0x03) starts or after 8 packets
        let end_padding =
            (data.len() >= 5 && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03)
                || self.vision_tx_packets >= 8;
        let cmd = if end_padding {
            self.vision_tx_padding = false;
            0x01u8 // COMMAND_PADDING_END
        } else {
            0x00u8 // COMMAND_PADDING_CONTINUE
        };
        let mut rnd = [0u8; 1];
        let _ = SystemRandom::new().fill(&mut rnd);
        let pad_len = if data.len() < 900 {
            (900 - data.len()).min(256) + (rnd[0] as usize % 64)
        } else {
            (rnd[0] as usize) % 32
        };

        if self.vision_first_tx {
            self.tx_buf.extend_from_slice(&self.user_uuid);
            self.vision_first_tx = false;
        }
        self.tx_buf.extend_from_slice(&[cmd]);
        self.tx_buf
            .extend_from_slice(&(data.len() as u16).to_be_bytes());
        self.tx_buf
            .extend_from_slice(&(pad_len as u16).to_be_bytes());
        self.tx_buf.extend_from_slice(data);
        if pad_len > 0 {
            let cur = self.tx_buf.len();
            self.tx_buf.resize(cur + pad_len, 0);
        }
    }

    fn try_decode_rx(&mut self) -> io::Result<bool> {
        // 1. Strip 2-byte (+ addons) VLESS response header
        match self.rx_hdr {
            RxHdrState::NeedVer => {
                if self.rx_raw.len() < 2 {
                    return Ok(false);
                }
                let addons_len = self.rx_raw[1] as usize;
                self.rx_raw.advance(2);
                if addons_len == 0 {
                    self.rx_hdr = RxHdrState::Done;
                } else {
                    self.rx_hdr = RxHdrState::NeedAddons(addons_len);
                    return Ok(true);
                }
            }
            RxHdrState::NeedAddons(rem) => {
                if self.rx_raw.len() < rem {
                    return Ok(false);
                }
                self.rx_raw.advance(rem);
                self.rx_hdr = RxHdrState::Done;
            }
            RxHdrState::Done => {}
        }

        if !self.vision_rx_padding {
            if self.rx_raw.is_empty() {
                return Ok(false);
            }
            self.rx_plain.extend_from_slice(&self.rx_raw.split());
            return Ok(true);
        }

        // Vision inbound frame: 16B UUID prefix ONLY on the very first frame, then [cmd: u8][clen: u16][plen: u16][content][pad]
        let uuid_prefix = if self.vision_first_rx {
            if self.rx_raw.len() < 16 {
                return Ok(false);
            }
            if self.rx_raw[..16] == self.user_uuid {
                16usize
            } else {
                0usize
            }
        } else {
            0usize
        };

        if self.rx_raw.len() < uuid_prefix + 5 {
            return Ok(false);
        }
        let cmd = self.rx_raw[uuid_prefix];
        let clen = u16::from_be_bytes([self.rx_raw[uuid_prefix + 1], self.rx_raw[uuid_prefix + 2]])
            as usize;
        let plen = u16::from_be_bytes([self.rx_raw[uuid_prefix + 3], self.rx_raw[uuid_prefix + 4]])
            as usize;
        let total = uuid_prefix + 5 + clen + plen;
        if self.rx_raw.len() < total {
            return Ok(false);
        }
        self.vision_first_rx = false;
        self.rx_raw.advance(uuid_prefix + 5);
        let content = self.rx_raw.split_to(clen);
        self.rx_raw.advance(plen);
        self.rx_plain.extend_from_slice(&content);
        if cmd == 0x01 || cmd == 0x02 {
            self.vision_rx_padding = false;
            if cmd == 0x02
                && let Some(ref flag) = self.rx_direct_bypass
            {
                flag.store(true, Ordering::Release);
            }
            if !self.rx_raw.is_empty() {
                self.rx_plain.extend_from_slice(&self.rx_raw.split());
            }
        }
        Ok(true)
    }
}

impl AsyncRead for VlessClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Ensure initial VLESS request header is flushed if caller reads before writing
        if !this.tx_buf.is_empty() {
            let _ = this.poll_drain_tx(cx);
        }
        loop {
            if !this.rx_plain.is_empty() {
                let n = buf.remaining().min(this.rx_plain.len());
                buf.put_slice(&this.rx_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.try_decode_rx()? {
                continue;
            }
            // Fast path once VLESS header & vision padding are done
            if matches!(this.rx_hdr, RxHdrState::Done)
                && !this.vision_rx_padding
                && this.rx_raw.is_empty()
            {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            let mut tmp = [0u8; 16384];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_raw.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for VlessClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Coalesce initial payload with queued VLESS request header on first write!
        let has_only_initial_hdr = !this.tx_buf.is_empty() && this.tx_buf.len() <= 300;
        if !this.tx_buf.is_empty() && !has_only_initial_hdr {
            match this.poll_drain_tx(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = if this.vision_enabled && this.vision_tx_padding {
            buf.len().min(8192)
        } else {
            buf.len().min(16384)
        };
        if this.vision_enabled && this.vision_tx_padding {
            this.encode_vision_chunk(&buf[..n]);
        } else {
            this.tx_buf.extend_from_slice(&buf[..n]);
        }
        let _ = this.poll_drain_tx(cx);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

struct VlessUdpSession {
    rd: tokio::sync::Mutex<VlessUdpReader>,
    wr: tokio::sync::Mutex<tokio::io::WriteHalf<Box<dyn AsyncStream>>>,
    default_peer: SocketAddr,
}

struct VlessUdpReader {
    stream: tokio::io::ReadHalf<Box<dyn AsyncStream>>,
    resp_stripped: bool,
}

impl VlessUdpSession {
    fn new(stream: Box<dyn AsyncStream>, default_peer: SocketAddr) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            rd: tokio::sync::Mutex::new(VlessUdpReader {
                stream: rd,
                resp_stripped: false,
            }),
            wr: tokio::sync::Mutex::new(wr),
            default_peer,
        }
    }
}

impl LegacyUdpBackend for VlessUdpSession {
    fn send_packet<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if payload.len() > 65535 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP datagram too large"));
            }
            let mut frame = Vec::with_capacity(2 + payload.len());
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            frame.extend_from_slice(payload);
            let mut g = self.wr.lock().await;
            g.write_all(&frame).await?;
            g.flush().await
        })
    }

    fn recv_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.rd.lock().await;
            if !g.resp_stripped {
                let mut h = [0u8; 2];
                g.stream.read_exact(&mut h).await?;
                let alen = h[1] as usize;
                if alen > 0 {
                    let mut a = vec![0u8; alen];
                    g.stream.read_exact(&mut a).await?;
                }
                g.resp_stripped = true;
            }
            let mut lb = [0u8; 2];
            g.stream.read_exact(&mut lb).await?;
            let plen = u16::from_be_bytes(lb) as usize;
            let mut pkt = vec![0u8; plen];
            g.stream.read_exact(&mut pkt).await?;
            let n = buf.len().min(plen);
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.default_peer))
        })
    }
}
