//! Self-contained pure-Rust RFC 6455 WebSocket async byte-stream adapter (`WsStream<S>`).
//! Supports both client mode (4-byte random masking) and server mode (for in-process E2E tests).

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine as _;
use bytes::{Buf, BytesMut};
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME_LEN: usize = 4 * 1024 * 1024;
const WRITE_CHUNK_CAP: usize = 32 * 1024;

fn compute_accept_key(sec_key_b64: &str) -> String {
    let mut input = Vec::with_capacity(sec_key_b64.len() + WS_GUID.len());
    input.extend_from_slice(sec_key_b64.trim().as_bytes());
    input.extend_from_slice(WS_GUID);
    let d = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    base64::engine::general_purpose::STANDARD.encode(d.as_ref())
}

pub async fn client_handshake<S>(
    mut stream: S,
    host: &str,
    path: &str,
    extra_headers: &BTreeMap<String, String>,
) -> io::Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut nonce = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("RNG failed for Sec-WebSocket-Key"))?;
    let sec_key = base64::engine::general_purpose::STANDARD.encode(nonce);
    let expected_accept = compute_accept_key(&sec_key);

    let req_path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };

    let mut req = format!(
        "GET {req_path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {sec_key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    for (k, v) in extra_headers {
        if !k.eq_ignore_ascii_case("host")
            && !k.eq_ignore_ascii_case("upgrade")
            && !k.eq_ignore_ascii_case("connection")
            && !k.eq_ignore_ascii_case("sec-websocket-key")
            && !k.eq_ignore_ascii_case("sec-websocket-version")
        {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut hdr_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    let hdr_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF during WebSocket HTTP 101 handshake",
            ));
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if hdr_buf.len() > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket HTTP response headers exceeded 16KiB",
            ));
        }
    };

    let hdr_str = std::str::from_utf8(&hdr_buf[..hdr_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 WebSocket 101 header"))?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("WebSocket upgrade rejected: {status_line}"),
        ));
    }
    let mut accept_ok = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
            && v.trim() == expected_accept
        {
            accept_ok = true;
        }
    }
    if !accept_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket 101 missing valid Sec-WebSocket-Accept",
        ));
    }

    let mut raw_rx = BytesMut::new();
    if hdr_end < hdr_buf.len() {
        raw_rx.extend_from_slice(&hdr_buf[hdr_end..]);
    }
    Ok(WsStream::new(stream, true, raw_rx))
}

pub async fn server_handshake<S>(mut stream: S, expected_path: Option<&str>) -> io::Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut hdr_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    let hdr_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF in WS server handshake"));
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if hdr_buf.len() > 16384 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "WS req too large"));
        }
    };
    let hdr_str = std::str::from_utf8(&hdr_buf[..hdr_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad utf8"))?;
    let mut lines = hdr_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    if let Some(exp) = expected_path {
        let got_path = req_line.split_whitespace().nth(1).unwrap_or("");
        if got_path != exp {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unexpected WS path {got_path}, expected {exp}"),
            ));
        }
    }
    let mut sec_key = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("sec-websocket-key")
        {
            sec_key = Some(v.trim().to_string());
        }
    }
    let sec_key = sec_key.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no Sec-WebSocket-Key"))?;
    let accept = compute_accept_key(&sec_key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    let mut raw_rx = BytesMut::new();
    if hdr_end < hdr_buf.len() {
        raw_rx.extend_from_slice(&hdr_buf[hdr_end..]);
    }
    Ok(WsStream::new(stream, false, raw_rx))
}

pub struct WsStream<S> {
    inner: S,
    mask_tx: bool,
    raw_rx: BytesMut,
    decoded_rx: BytesMut,
    tx_buf: BytesMut,
    tx_plain_pending: usize,
    eof: bool,
    close_queued: bool,
}

impl<S> WsStream<S> {
    pub fn new(inner: S, mask_tx: bool, raw_rx: BytesMut) -> Self {
        Self {
            inner,
            mask_tx,
            raw_rx,
            decoded_rx: BytesMut::with_capacity(32768),
            tx_buf: BytesMut::with_capacity(33000),
            tx_plain_pending: 0,
            eof: false,
            close_queued: false,
        }
    }

    fn encode_frame(&mut self, opcode: u8, payload: &[u8]) {
        self.tx_buf.extend_from_slice(&[0x80 | (opcode & 0x0f)]);
        let mask_bit = if self.mask_tx { 0x80u8 } else { 0x00u8 };
        let len = payload.len();
        if len < 126 {
            self.tx_buf.extend_from_slice(&[mask_bit | (len as u8)]);
        } else if len <= 65535 {
            self.tx_buf.extend_from_slice(&[mask_bit | 126]);
            self.tx_buf.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.tx_buf.extend_from_slice(&[mask_bit | 127]);
            self.tx_buf.extend_from_slice(&(len as u64).to_be_bytes());
        }
        if self.mask_tx {
            let mut mask = [0u8; 4];
            let _ = SystemRandom::new().fill(&mut mask);
            self.tx_buf.extend_from_slice(&mask);
            let start = self.tx_buf.len();
            self.tx_buf.extend_from_slice(payload);
            for (i, b) in self.tx_buf[start..].iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        } else {
            self.tx_buf.extend_from_slice(payload);
        }
    }

    fn try_decode_next_frame(&mut self) -> io::Result<bool> {
        if self.raw_rx.len() < 2 {
            return Ok(false);
        }
        let b0 = self.raw_rx[0];
        let b1 = self.raw_rx[1];
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        let mut hdr_len = 2usize;
        let payload_len = match b1 & 0x7f {
            126 => {
                if self.raw_rx.len() < 4 {
                    return Ok(false);
                }
                hdr_len = 4;
                u16::from_be_bytes([self.raw_rx[2], self.raw_rx[3]]) as usize
            }
            127 => {
                if self.raw_rx.len() < 10 {
                    return Ok(false);
                }
                hdr_len = 10;
                let len64 = u64::from_be_bytes(self.raw_rx[2..10].try_into().unwrap());
                if len64 > MAX_WS_FRAME_LEN as u64 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "WS frame exceeds limit"));
                }
                len64 as usize
            }
            n => n as usize,
        };
        if payload_len > MAX_WS_FRAME_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "WS frame exceeds limit"));
        }
        let mask_len = if masked { 4 } else { 0 };
        let total = hdr_len + mask_len + payload_len;
        if self.raw_rx.len() < total {
            return Ok(false);
        }

        self.raw_rx.advance(hdr_len);
        let mask = if masked {
            let m = [self.raw_rx[0], self.raw_rx[1], self.raw_rx[2], self.raw_rx[3]];
            self.raw_rx.advance(4);
            Some(m)
        } else {
            None
        };
        let mut body = self.raw_rx.split_to(payload_len);
        if let Some(m) = mask {
            for (i, b) in body.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }

        match opcode {
            0x0 | 0x1 | 0x2 => {
                self.decoded_rx.extend_from_slice(&body);
            }
            0x8 => {
                self.eof = true;
            }
            0x9 => {
                // Ping -> queue Pong
                if self.tx_buf.len() < 65536 {
                    self.encode_frame(0xA, &body);
                }
            }
            0xA => {}
            _ => {}
        }
        Ok(true)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn poll_drain_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WS inner write 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.tx_buf.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_plain_pending = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.decoded_rx.is_empty() {
                let n = buf.remaining().min(this.decoded_rx.len());
                buf.put_slice(&this.decoded_rx.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.try_decode_next_frame()? {
                let _ = this.poll_drain_tx(cx);
                continue;
            }
            let mut tmp = [0u8; 16384];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_rx.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.tx_buf.is_empty() {
            match this.poll_drain_tx(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let take_len = buf.len().min(WRITE_CHUNK_CAP);
        this.encode_frame(0x2, &buf[..take_len]);
        this.tx_plain_pending = take_len;
        let _ = this.poll_drain_tx(cx);
        Poll::Ready(Ok(take_len))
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
        if !this.close_queued {
            this.encode_frame(0x8, &[]);
            this.close_queued = true;
        }
        match this.poll_drain_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}
