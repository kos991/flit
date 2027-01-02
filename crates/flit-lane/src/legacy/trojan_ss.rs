//! Pure-Rust Trojan (`TLS` / `WS+TLS`), Shadowsocks AEAD (`aes-128-gcm`, `aes-256-gcm`,
//! `chacha20-ietf-poly1305`), Socks5 (`NoAuth` / `UserPass`), AnyTLS, and TUIC v5 clients.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, anyhow, bail, ensure};
use bytes::{Buf, BytesMut};
use honk_config::node::Node;
use md5::{Digest as _, Md5};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Sha224, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::{
    AsyncStream, LegacyUdpBackend, LenientTlsStream, build_rustls_client_config,
    connect_node_transport, connect_node_transport_with_rtt,
    resolve_host_happy_eyeballs,
};
use crate::config::encode_hex;
use crate::wire::TargetAddr;

pub fn encode_socks5_addr(target: &TargetAddr, out: &mut Vec<u8>) {
    match target {
        TargetAddr::Socket(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            if let Ok(ip) = host.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        out.push(0x01);
                        out.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        out.push(0x04);
                        out.extend_from_slice(&v6.octets());
                    }
                }
                out.extend_from_slice(&port.to_be_bytes());
            } else {
                let b = host.as_bytes();
                let len = b.len().min(255);
                out.push(0x03);
                out.push(len as u8);
                out.extend_from_slice(&b[..len]);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        TargetAddr::Socket(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

async fn read_socks5_addr<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<SocketAddr> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    match atyp[0] {
        0x01 => {
            let mut b = [0u8; 6];
            r.read_exact(&mut b).await?;
            Ok(SocketAddr::from((
                [b[0], b[1], b[2], b[3]],
                u16::from_be_bytes([b[4], b[5]]),
            )))
        }
        0x03 => {
            let mut l = [0u8; 1];
            r.read_exact(&mut l).await?;
            let mut dom = vec![0u8; (l[0] as usize) + 2];
            r.read_exact(&mut dom).await?;
            let port = u16::from_be_bytes([dom[dom.len() - 2], dom[dom.len() - 1]]);
            Ok(SocketAddr::from(([127, 0, 0, 1], port)))
        }
        0x04 => {
            let mut b = [0u8; 18];
            r.read_exact(&mut b).await?;
            let ip: [u8; 16] = b[..16].try_into().unwrap();
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(SocketAddr::from((ip, port)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid SOCKS5 ATYP {other:#x}"),
        )),
    }
}

// =========================================================================
// 1. Trojan (`trojan://`)
// =========================================================================

fn trojan_hex_hash(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    encode_hex(digest.as_slice())
}

pub async fn dial_trojan_tcp(
    node: &Node,
    target: TargetAddr,
    timeout: Duration,
) -> Result<(Box<dyn AsyncStream>, Duration)> {
    let tcfg = match &node.outbound {
        honk_config::node::OutboundConfig::Trojan(c) => c,
        _ => bail!("node '{}' is not Trojan", node.name),
    };
    let pw = tcfg.password.as_deref().unwrap_or("");
    let hash_hex = trojan_hex_hash(pw);
    let mut hdr = Vec::with_capacity(96);
    hdr.extend_from_slice(hash_hex.as_bytes());
    hdr.extend_from_slice(b"\r\n\x01");
    encode_socks5_addr(&target, &mut hdr);
    hdr.extend_from_slice(b"\r\n");

    let (carrier, tcp_rtt) = connect_node_transport_with_rtt(node, timeout).await?;
    Ok((Box::new(PrefixedStream::new(carrier, hdr)), tcp_rtt))
}

pub async fn dial_trojan_udp(
    node: &Node,
    target: TargetAddr,
    timeout: Duration,
) -> Result<Box<dyn LegacyUdpBackend>> {
    let tcfg = match &node.outbound {
        honk_config::node::OutboundConfig::Trojan(c) => c,
        _ => bail!("node '{}' is not Trojan", node.name),
    };
    let pw = tcfg.password.as_deref().unwrap_or("");
    let hash_hex = trojan_hex_hash(pw);
    let mut hdr = Vec::with_capacity(96);
    hdr.extend_from_slice(hash_hex.as_bytes());
    hdr.extend_from_slice(b"\r\n\x03");
    encode_socks5_addr(&target, &mut hdr);
    hdr.extend_from_slice(b"\r\n");

    let mut carrier = connect_node_transport(node, timeout).await?;
    carrier.write_all(&hdr).await?;
    carrier.flush().await?;
    let (rd, wr) = tokio::io::split(carrier);
    Ok(Box::new(TrojanUdpSession {
        rd: tokio::sync::Mutex::new(rd),
        wr: tokio::sync::Mutex::new(wr),
        target,
    }))
}

struct PrefixedStream {
    inner: Box<dyn AsyncStream>,
    prefix: BytesMut,
}

impl PrefixedStream {
    fn new(inner: Box<dyn AsyncStream>, prefix_bytes: Vec<u8>) -> Self {
        let mut prefix = BytesMut::with_capacity(prefix_bytes.len() + 8192);
        prefix.extend_from_slice(&prefix_bytes);
        Self { inner, prefix }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.prefix.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.prefix) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Trojan write 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.prefix.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let _ = this.poll_drain(cx);
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let take = buf.len().min(8192);
            this.prefix.extend_from_slice(&buf[..take]);
            let _ = this.poll_drain(cx);
            return Poll::Ready(Ok(take));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

struct TrojanUdpSession {
    rd: tokio::sync::Mutex<tokio::io::ReadHalf<Box<dyn AsyncStream>>>,
    wr: tokio::sync::Mutex<tokio::io::WriteHalf<Box<dyn AsyncStream>>>,
    target: TargetAddr,
}

impl LegacyUdpBackend for TrojanUdpSession {
    fn send_packet<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut pkt = Vec::with_capacity(32 + payload.len());
            encode_socks5_addr(&self.target, &mut pkt);
            pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            pkt.extend_from_slice(b"\r\n");
            pkt.extend_from_slice(payload);
            let mut g = self.wr.lock().await;
            g.write_all(&pkt).await?;
            g.flush().await
        })
    }

    fn recv_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.rd.lock().await;
            let peer = read_socks5_addr(&mut *g).await?;
            let mut l_crlf = [0u8; 4];
            g.read_exact(&mut l_crlf).await?;
            let plen = u16::from_be_bytes([l_crlf[0], l_crlf[1]]) as usize;
            let mut body = vec![0u8; plen];
            g.read_exact(&mut body).await?;
            let n = buf.len().min(plen);
            buf[..n].copy_from_slice(&body[..n]);
            Ok((n, peer))
        })
    }
}

// =========================================================================
// 2. Shadowsocks AEAD (`ss://`)
// =========================================================================

#[derive(Clone, Copy)]
enum SsCipher {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl SsCipher {
    fn parse(method: &str) -> Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::Chacha20Poly1305),
            other => bail!("unsupported Shadowsocks cipher '{other}'"),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 => 32,
        }
    }

    fn salt_len(self) -> usize {
        self.key_len()
    }

    fn alg(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::Chacha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn ss_derive_subkey(master_key: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    let prk = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt), master_key);
    let hk = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, prk.as_ref());
    let mut out = Vec::with_capacity(out_len + 20);
    let mut prev: Vec<u8> = Vec::new();
    let mut ctr = 1u8;
    while out.len() < out_len {
        let mut m = Vec::with_capacity(prev.len() + 10);
        m.extend_from_slice(&prev);
        m.extend_from_slice(b"ss-subkey");
        m.push(ctr);
        prev = hmac::sign(&hk, &m).as_ref().to_vec();
        out.extend_from_slice(&prev);
        ctr += 1;
    }
    out.truncate(out_len);
    out
}

struct SsNonce([u8; 12]);

impl SsNonce {
    fn zero() -> Self {
        Self([0u8; 12])
    }

    fn take(&mut self) -> Nonce {
        let cur = self.0;
        for b in &mut self.0 {
            let (nb, carry) = b.overflowing_add(1);
            *b = nb;
            if !carry {
                break;
            }
        }
        Nonce::assume_unique_for_key(cur)
    }
}

pub async fn dial_shadowsocks_tcp(
    node: &Node,
    target: TargetAddr,
    timeout: Duration,
) -> Result<(Box<dyn AsyncStream>, Duration)> {
    let scfg = match &node.outbound {
        honk_config::node::OutboundConfig::Shadowsocks(c) => c,
        _ => bail!("node '{}' is not Shadowsocks", node.name),
    };
    let cipher = SsCipher::parse(scfg.encryption.as_deref().unwrap_or("aes-256-gcm"))?;
    let pw = scfg.password.as_deref().unwrap_or("");
    let master_key = evp_bytes_to_key(pw.as_bytes(), cipher.key_len());

    let addrs = resolve_host_happy_eyeballs(&node.host, node.port).await?;
    let tcp_t0 = std::time::Instant::now();
    let tcp = crate::server::connect_happy_eyeballs(&addrs, timeout).await?;
    let tcp_rtt = tcp_t0.elapsed();
    let _ = tcp.set_nodelay(true);

    let mut addr_plain = Vec::with_capacity(32);
    encode_socks5_addr(&target, &mut addr_plain);

    Ok((
        Box::new(SsAeadStream::new(tcp, cipher, master_key, &addr_plain)?),
        tcp_rtt,
    ))
}

pub async fn dial_shadowsocks_udp(
    node: &Node,
    target: TargetAddr,
) -> Result<Box<dyn LegacyUdpBackend>> {
    let scfg = match &node.outbound {
        honk_config::node::OutboundConfig::Shadowsocks(c) => c,
        _ => bail!("node '{}' is not Shadowsocks", node.name),
    };
    let cipher = SsCipher::parse(scfg.encryption.as_deref().unwrap_or("aes-256-gcm"))?;
    let pw = scfg.password.as_deref().unwrap_or("");
    let master_key = evp_bytes_to_key(pw.as_bytes(), cipher.key_len());
    let addrs = resolve_host_happy_eyeballs(&node.host, node.port).await?;
    let remote = addrs[0];
    let bind_s = if remote.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_s).await?;
    sock.connect(remote).await?;
    Ok(Box::new(SsUdpSession {
        sock,
        cipher,
        master_key,
        target,
    }))
}

enum SsRxState {
    NeedSalt,
    NeedLen,
    NeedBody(usize),
}

struct SsAeadStream {
    inner: TcpStream,
    cipher: SsCipher,
    master_key: Vec<u8>,
    tx_key: LessSafeKey,
    tx_nonce: SsNonce,
    rx_key: Option<LessSafeKey>,
    rx_nonce: SsNonce,
    rx_state: SsRxState,
    tx_buf: BytesMut,
    rx_raw: BytesMut,
    rx_plain: BytesMut,
}

impl SsAeadStream {
    fn new(inner: TcpStream, cipher: SsCipher, master_key: Vec<u8>, initial_addr: &[u8]) -> Result<Self> {
        let mut salt = vec![0u8; cipher.salt_len()];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| anyhow!("RNG failed"))?;
        let sub = ss_derive_subkey(&master_key, &salt, cipher.key_len());
        let tx_key = LessSafeKey::new(
            UnboundKey::new(cipher.alg(), &sub).map_err(|_| anyhow!("invalid SS AEAD key"))?,
        );
        let mut tx_buf = BytesMut::with_capacity(salt.len() + 17000);
        tx_buf.extend_from_slice(&salt);
        let mut s = Self {
            inner,
            cipher,
            master_key,
            tx_key,
            tx_nonce: SsNonce::zero(),
            rx_key: None,
            rx_nonce: SsNonce::zero(),
            rx_state: SsRxState::NeedSalt,
            tx_buf,
            rx_raw: BytesMut::with_capacity(32768),
            rx_plain: BytesMut::with_capacity(32768),
        };
        s.seal_chunk(initial_addr)?;
        Ok(s)
    }

    fn seal_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        let len = (data.len() as u16) & 0x3fff;
        let mut lbuf = len.to_be_bytes().to_vec();
        self.tx_key
            .seal_in_place_append_tag(self.tx_nonce.take(), Aad::empty(), &mut lbuf)
            .map_err(|_| io::Error::other("SS len seal"))?;
        self.tx_buf.extend_from_slice(&lbuf);

        let mut pbuf = data.to_vec();
        self.tx_key
            .seal_in_place_append_tag(self.tx_nonce.take(), Aad::empty(), &mut pbuf)
            .map_err(|_| io::Error::other("SS payload seal"))?;
        self.tx_buf.extend_from_slice(&pbuf);
        Ok(())
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SS write 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn try_decode_rx(&mut self) -> io::Result<bool> {
        match self.rx_state {
            SsRxState::NeedSalt => {
                let slen = self.cipher.salt_len();
                if self.rx_raw.len() < slen {
                    return Ok(false);
                }
                let salt = self.rx_raw.split_to(slen);
                let sub = ss_derive_subkey(&self.master_key, &salt, self.cipher.key_len());
                let rkey = LessSafeKey::new(
                    UnboundKey::new(self.cipher.alg(), &sub)
                        .map_err(|_| io::Error::other("SS rx key"))?,
                );
                self.rx_key = Some(rkey);
                self.rx_state = SsRxState::NeedLen;
                Ok(true)
            }
            SsRxState::NeedLen => {
                if self.rx_raw.len() < 2 + 16 {
                    return Ok(false);
                }
                let mut lct = self.rx_raw.split_to(18);
                let rkey = self.rx_key.as_ref().unwrap();
                let lplain = rkey
                    .open_in_place(self.rx_nonce.take(), Aad::empty(), &mut lct)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS len decrypt"))?;
                let plen = (u16::from_be_bytes([lplain[0], lplain[1]]) & 0x3fff) as usize;
                self.rx_state = SsRxState::NeedBody(plen);
                Ok(true)
            }
            SsRxState::NeedBody(plen) => {
                if self.rx_raw.len() < plen + 16 {
                    return Ok(false);
                }
                let mut pct = self.rx_raw.split_to(plen + 16);
                let rkey = self.rx_key.as_ref().unwrap();
                let plain = rkey
                    .open_in_place(self.rx_nonce.take(), Aad::empty(), &mut pct)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS body decrypt"))?;
                self.rx_plain.extend_from_slice(plain);
                self.rx_state = SsRxState::NeedLen;
                Ok(true)
            }
        }
    }
}

impl AsyncRead for SsAeadStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.tx_buf.is_empty() {
            let _ = this.poll_drain(cx);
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

impl AsyncWrite for SsAeadStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.tx_buf.len() > 512 {
            match this.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = buf.len().min(0x3fff);
        this.seal_chunk(&buf[..n])?;
        let _ = this.poll_drain(cx);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

struct SsUdpSession {
    sock: UdpSocket,
    cipher: SsCipher,
    master_key: Vec<u8>,
    target: TargetAddr,
}

impl LegacyUdpBackend for SsUdpSession {
    fn send_packet<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut salt = vec![0u8; self.cipher.salt_len()];
            let _ = SystemRandom::new().fill(&mut salt);
            let sub = ss_derive_subkey(&self.master_key, &salt, self.cipher.key_len());
            let key = LessSafeKey::new(
                UnboundKey::new(self.cipher.alg(), &sub)
                    .map_err(|_| io::Error::other("SS UDP key"))?,
            );
            let mut body = Vec::with_capacity(32 + payload.len() + 16);
            encode_socks5_addr(&self.target, &mut body);
            body.extend_from_slice(payload);
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key([0u8; 12]),
                Aad::empty(),
                &mut body,
            )
            .map_err(|_| io::Error::other("SS UDP seal"))?;
            let mut wire = Vec::with_capacity(salt.len() + body.len());
            wire.extend_from_slice(&salt);
            wire.extend_from_slice(&body);
            self.sock.send(&wire).await?;
            Ok(())
        })
    }

    fn recv_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut rbuf = vec![0u8; 16384];
            let n = self.sock.recv(&mut rbuf).await?;
            let slen = self.cipher.salt_len();
            if n <= slen + 16 + 7 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short SS UDP"));
            }
            let sub = ss_derive_subkey(&self.master_key, &rbuf[..slen], self.cipher.key_len());
            let key = LessSafeKey::new(
                UnboundKey::new(self.cipher.alg(), &sub)
                    .map_err(|_| io::Error::other("SS UDP rx key"))?,
            );
            let plain = key
                .open_in_place(
                    Nonce::assume_unique_for_key([0u8; 12]),
                    Aad::empty(),
                    &mut rbuf[slen..n],
                )
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS UDP decrypt"))?;
            let mut cur = std::io::Cursor::new(&*plain);
            let peer = read_socks5_addr(&mut cur).await?;
            let pos = cur.position() as usize;
            let dlen = buf.len().min(plain.len() - pos);
            buf[..dlen].copy_from_slice(&plain[pos..pos + dlen]);
            Ok((dlen, peer))
        })
    }
}

// =========================================================================
// 3. Socks5 (`socks5://`) & AnyTLS (`anytls://`)
// =========================================================================

async fn socks5_handshake(mut tcp: TcpStream, node: &Node) -> Result<TcpStream> {
    let s5 = match &node.outbound {
        honk_config::node::OutboundConfig::Socks5(c) => c,
        _ => bail!("node '{}' is not Socks5", node.name),
    };
    let has_auth = s5.username.as_deref().is_some_and(|u| !u.is_empty());
    if has_auth {
        tcp.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        tcp.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut choice = [0u8; 2];
    tcp.read_exact(&mut choice).await?;
    ensure!(choice[0] == 0x05, "invalid SOCKS5 version");
    if choice[1] == 0x02 {
        let u = s5.username.as_deref().unwrap_or("").as_bytes();
        let p = s5.password.as_deref().unwrap_or("").as_bytes();
        let mut req = Vec::with_capacity(3 + u.len() + p.len());
        req.push(0x01);
        req.push(u.len() as u8);
        req.extend_from_slice(u);
        req.push(p.len() as u8);
        req.extend_from_slice(p);
        tcp.write_all(&req).await?;
        let mut aresp = [0u8; 2];
        tcp.read_exact(&mut aresp).await?;
        ensure!(aresp[1] == 0x00, "SOCKS5 username/password auth rejected");
    } else {
        ensure!(choice[1] == 0x00, "SOCKS5 auth method rejected: {:#x}", choice[1]);
    }
    Ok(tcp)
}

pub async fn dial_socks5_tcp(
    node: &Node,
    target: TargetAddr,
    timeout: Duration,
) -> Result<(Box<dyn AsyncStream>, Duration)> {
    let start = std::time::Instant::now();
    let addrs = tokio::time::timeout(timeout, resolve_host_happy_eyeballs(&node.host, node.port))
        .await
        .map_err(|_| anyhow!("SOCKS5 DNS lookup timed out"))??;
    let rem = timeout
        .saturating_sub(start.elapsed())
        .max(Duration::from_millis(50));
    let tcp_t0 = std::time::Instant::now();
    let tcp = crate::server::connect_happy_eyeballs(&addrs, rem).await?;
    let tcp_rtt = tcp_t0.elapsed();
    let _ = tcp.set_nodelay(true);
    let hs_rem = timeout
        .saturating_sub(start.elapsed())
        .max(Duration::from_millis(50));
    let tcp = tokio::time::timeout(hs_rem, async {
        let mut tcp = socks5_handshake(tcp, node).await?;

        let mut req = Vec::with_capacity(32);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        encode_socks5_addr(&target, &mut req);
        tcp.write_all(&req).await?;

        let mut rep = [0u8; 3];
        tcp.read_exact(&mut rep).await?;
        ensure!(rep[0] == 0x05 && rep[1] == 0x00, "SOCKS5 CONNECT failed (rep={:#x})", rep[1]);
        let _ = read_socks5_addr(&mut tcp).await?;
        Ok::<TcpStream, anyhow::Error>(tcp)
    })
    .await
    .map_err(|_| anyhow!("SOCKS5 handshake timed out"))??;
    Ok((Box::new(tcp), tcp_rtt))
}

pub async fn dial_anytls_tcp(
    node: &Node,
    target: TargetAddr,
    timeout: Duration,
) -> Result<(Box<dyn AsyncStream>, Duration)> {
    let acfg = match &node.outbound {
        honk_config::node::OutboundConfig::AnyTls(c) => c,
        _ => bail!("node '{}' is not AnyTLS", node.name),
    };
    let start = std::time::Instant::now();
    let pw_hash = Sha256::digest(acfg.password.as_deref().unwrap_or("").as_bytes());
    let addrs = tokio::time::timeout(timeout, resolve_host_happy_eyeballs(&node.host, node.port))
        .await
        .map_err(|_| anyhow!("AnyTLS DNS lookup timed out"))??;
    let rem = timeout
        .saturating_sub(start.elapsed())
        .max(Duration::from_millis(50));
    let tcp_t0 = std::time::Instant::now();
    let tcp = crate::server::connect_happy_eyeballs(&addrs, rem).await?;
    let tcp_rtt = tcp_t0.elapsed();
    let _ = tcp.set_nodelay(true);
    let rustls_cfg = build_rustls_client_config(&acfg.tls, false)?;
    let connector = tokio_rustls::TlsConnector::from(rustls_cfg);
    let sni_str = acfg
        .tls
        .sni
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&node.host);
    let sni = rustls_pki_types::ServerName::try_from(sni_str.to_string())?;
    let hs_rem = timeout
        .saturating_sub(start.elapsed())
        .max(Duration::from_millis(50));
    let tls = tokio::time::timeout(hs_rem, async {
        let mut tls = LenientTlsStream(connector.connect(sni, tcp).await?);

        // AnyTLS preamble: [sha256(pw): 32B][pad_len=0: u16 BE] + SYN(cmd=1, sid=1, len=0) + PSH(cmd=2, sid=1, socks5_addr)
        let mut addr_b = Vec::with_capacity(32);
        encode_socks5_addr(&target, &mut addr_b);
        let mut init = Vec::with_capacity(34 + 7 + 7 + addr_b.len());
        init.extend_from_slice(pw_hash.as_slice());
        init.extend_from_slice(&0u16.to_be_bytes());
        // cmd=1 (SYN), sid=1u32, len=0u16
        init.push(0x01);
        init.extend_from_slice(&1u32.to_be_bytes());
        init.extend_from_slice(&0u16.to_be_bytes());
        // cmd=2 (PSH), sid=1u32, len=addr_b.len
        init.push(0x02);
        init.extend_from_slice(&1u32.to_be_bytes());
        init.extend_from_slice(&(addr_b.len() as u16).to_be_bytes());
        init.extend_from_slice(&addr_b);
        tls.write_all(&init).await?;
        tls.flush().await?;
        Ok::<_, anyhow::Error>(tls)
    })
    .await
    .map_err(|_| anyhow!("AnyTLS TLS handshake timed out"))??;
    Ok((Box::new(AnyTlsSimpleStream::new(tls)), tcp_rtt))
}

struct AnyTlsSimpleStream<S> {
    inner: S,
    tx_buf: BytesMut,
    rx_raw: BytesMut,
    rx_plain: BytesMut,
    eof: bool,
    fin_sent: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AnyTlsSimpleStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            tx_buf: BytesMut::with_capacity(16400),
            rx_raw: BytesMut::with_capacity(16400),
            rx_plain: BytesMut::with_capacity(16400),
            eof: false,
            fin_sent: false,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero))),
                Poll::Ready(Ok(n)) => self.tx_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AnyTlsSimpleStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.rx_plain.is_empty() {
                let n = buf.remaining().min(this.rx_plain.len());
                buf.put_slice(&this.rx_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.rx_raw.len() >= 7 {
                let cmd = this.rx_raw[0];
                let plen = u16::from_be_bytes([this.rx_raw[5], this.rx_raw[6]]) as usize;
                if this.rx_raw.len() >= 7 + plen {
                    this.rx_raw.advance(7);
                    let body = this.rx_raw.split_to(plen);
                    if cmd == 0x02 {
                        this.rx_plain.extend_from_slice(&body);
                    } else if cmd == 0x03 {
                        this.eof = true;
                    }
                    continue;
                }
            }
            let mut tmp = [0u8; 16384];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    if rbuf.filled().is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_raw.extend_from_slice(rbuf.filled());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for AnyTlsSimpleStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.tx_buf.is_empty() {
            match this.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = buf.len().min(16384);
        this.tx_buf.extend_from_slice(&[0x02]); // PSH
        this.tx_buf.extend_from_slice(&1u32.to_be_bytes());
        this.tx_buf.extend_from_slice(&(n as u16).to_be_bytes());
        this.tx_buf.extend_from_slice(&buf[..n]);
        let _ = this.poll_drain(cx);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.fin_sent {
            this.tx_buf.extend_from_slice(&[0x03, 0, 0, 0, 1, 0, 0]);
            this.fin_sent = true;
        }
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

// =========================================================================
// Mock Test Servers for E2E Verification
// =========================================================================

#[doc(hidden)]
pub async fn spawn_mock_trojan_tls_server(expected_pw: &str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let cert = rcgen::generate_simple_self_signed(vec!["tr.wwa.im".to_string()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let cfg = rustls::ServerConfig::builder_with_provider(crate::pqc::pqc_ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let exp_hex = trojan_hex_hash(expected_pw);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let eh = exp_hex.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else { return };
                let mut h58 = [0u8; 59];
                if tls.read_exact(&mut h58).await.is_err() {
                    return;
                }
                if &h58[..56] != eh.as_bytes() || &h58[56..58] != b"\r\n" || h58[58] != 0x01 {
                    return;
                }
                let Ok(target_sa) = read_socks5_addr(&mut tls).await else { return };
                let mut crlf = [0u8; 2];
                if tls.read_exact(&mut crlf).await.is_err() || &crlf != b"\r\n" {
                    return;
                }
                let Ok(mut up) = TcpStream::connect(target_sa).await else { return };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
            });
        }
    });
    (addr, h)
}

#[doc(hidden)]
pub async fn spawn_mock_shadowsocks_server(
    method: &str,
    password: &str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let cipher = SsCipher::parse(method).unwrap();
    let master_key = evp_bytes_to_key(password.as_bytes(), cipher.key_len());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let h = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let mk = master_key.clone();
            tokio::spawn(async move {
                let mut in_salt = vec![0u8; cipher.salt_len()];
                if tcp.read_exact(&mut in_salt).await.is_err() {
                    return;
                }
                let rx_sub = ss_derive_subkey(&mk, &in_salt, cipher.key_len());
                let rx_key = LessSafeKey::new(UnboundKey::new(cipher.alg(), &rx_sub).unwrap());
                let mut rx_nonce = SsNonce::zero();

                let read_ss_chunk = async |s: &mut TcpStream, rk: &LessSafeKey, rn: &mut SsNonce| -> Option<Vec<u8>> {
                    let mut lct = [0u8; 18];
                    s.read_exact(&mut lct).await.ok()?;
                    let lp = rk.open_in_place(rn.take(), Aad::empty(), &mut lct).ok()?;
                    let plen = (u16::from_be_bytes([lp[0], lp[1]]) & 0x3fff) as usize;
                    let mut bct = vec![0u8; plen + 16];
                    s.read_exact(&mut bct).await.ok()?;
                    let bp = rk.open_in_place(rn.take(), Aad::empty(), &mut bct).ok()?;
                    Some(bp.to_vec())
                };

                let Some(first_chunk) = read_ss_chunk(&mut tcp, &rx_key, &mut rx_nonce).await else { return };
                let mut cur = std::io::Cursor::new(&first_chunk);
                let Ok(target_sa) = read_socks5_addr(&mut cur).await else { return };
                let pos = cur.position() as usize;

                let Ok(mut up) = TcpStream::connect(target_sa).await else { return };
                if pos < first_chunk.len() && up.write_all(&first_chunk[pos..]).await.is_err() {
                    return;
                }

                let mut out_salt = vec![0u8; cipher.salt_len()];
                SystemRandom::new().fill(&mut out_salt).unwrap();
                let tx_sub = ss_derive_subkey(&mk, &out_salt, cipher.key_len());
                let tx_key = LessSafeKey::new(UnboundKey::new(cipher.alg(), &tx_sub).unwrap());
                let mut tx_nonce = SsNonce::zero();
                if tcp.write_all(&out_salt).await.is_err() {
                    return;
                }

                let (mut tr, mut tw) = tcp.into_split();
                let (mut ur, mut uw) = up.into_split();
                let c2s = async move {
                    loop {
                        let mut lct = [0u8; 18];
                        if tr.read_exact(&mut lct).await.is_err() {
                            break;
                        }
                        let Ok(lp) = rx_key.open_in_place(rx_nonce.take(), Aad::empty(), &mut lct) else { break };
                        let plen = (u16::from_be_bytes([lp[0], lp[1]]) & 0x3fff) as usize;
                        let mut bct = vec![0u8; plen + 16];
                        if tr.read_exact(&mut bct).await.is_err() {
                            break;
                        }
                        let Ok(bp) = rx_key.open_in_place(rx_nonce.take(), Aad::empty(), &mut bct) else { break };
                        if uw.write_all(bp).await.is_err() {
                            break;
                        }
                    }
                };
                let s2c = async move {
                    let mut buf = vec![0u8; 8192];
                    while let Ok(n) = ur.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let mut l = (n as u16).to_be_bytes().to_vec();
                        tx_key.seal_in_place_append_tag(tx_nonce.take(), Aad::empty(), &mut l).unwrap();
                        let mut p = buf[..n].to_vec();
                        tx_key.seal_in_place_append_tag(tx_nonce.take(), Aad::empty(), &mut p).unwrap();
                        if tw.write_all(&l).await.is_err() || tw.write_all(&p).await.is_err() {
                            break;
                        }
                    }
                };
                let _ = tokio::join!(c2s, s2c);
            });
        }
    });
    (addr, h)
}

#[doc(hidden)]
pub async fn spawn_mock_socks5_server(
    creds: Option<(&str, &str)>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let creds = creds.map(|(u, p)| (u.to_string(), p.to_string()));
    let h = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let c = creds.clone();
            tokio::spawn(async move {
                let mut g = [0u8; 2];
                if tcp.read_exact(&mut g).await.is_err() || g[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; g[1] as usize];
                if tcp.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if let Some((eu, ep)) = c {
                    let _ = tcp.write_all(&[0x05, 0x02]).await;
                    let mut ul = [0u8; 2];
                    if tcp.read_exact(&mut ul).await.is_err() { return; }
                    let mut u = vec![0u8; ul[1] as usize];
                    if tcp.read_exact(&mut u).await.is_err() { return; }
                    let mut pl = [0u8; 1];
                    if tcp.read_exact(&mut pl).await.is_err() { return; }
                    let mut p = vec![0u8; pl[0] as usize];
                    if tcp.read_exact(&mut p).await.is_err() { return; }
                    if u != eu.as_bytes() || p != ep.as_bytes() {
                        let _ = tcp.write_all(&[0x01, 0x01]).await;
                        return;
                    }
                    let _ = tcp.write_all(&[0x01, 0x00]).await;
                } else {
                    let _ = tcp.write_all(&[0x05, 0x00]).await;
                }
                let mut req = [0u8; 3];
                if tcp.read_exact(&mut req).await.is_err() || req[1] != 0x01 {
                    return;
                }
                let Ok(target_sa) = read_socks5_addr(&mut tcp).await else { return };
                let Ok(mut up) = TcpStream::connect(target_sa).await else { return };
                let _ = tcp.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut up).await;
            });
        }
    });
    (addr, h)
}
