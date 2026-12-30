//! Pure-Rust VMess AEAD client (`alterId = 0`, `AES-128-GCM` & `ChaCha20-Poly1305`,
//! `ChunkStream | ChunkMasking` with `SHAKE128` size masks and `ring::aead` AES-NI chunks)
//! supporting `TCP`, `TLS`, and `WebSocket + TLS` (`dmit` / `bwg`), both TCP (`0x01`) and UDP (`0x02`).

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as _};
use anyhow::{Context as _, Result, anyhow, bail};
use bytes::{Buf, BytesMut};
use honk_config::node::Node;
use md5::{Digest as _, Md5};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Sha256;
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;

use super::vless::encode_vless_address;
use super::{AsyncStream, LegacyUdpBackend, connect_node_transport, connect_node_transport_with_rtt};
use crate::wire::TargetAddr;

const VMESS_VERSION: u8 = 0x01;
const OPT_CHUNK_STREAM_MASKING: u8 = 0x01 | 0x04;
const SEC_AES128_GCM: u8 = 0x03;
const SEC_CHACHA20_POLY1305: u8 = 0x04;
const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;

const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const KDF_SALT_SEED: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HEADER_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";

const GCM_TAG_LEN: usize = 16;
const CHUNK_MAX_PLAIN: usize = 16384 - GCM_TAG_LEN - 2;

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, msg).as_ref().try_into().unwrap()
}

fn hmac_pads(key: &[u8]) -> ([u8; 64], [u8; 64]) {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().take(64).enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    (ipad, opad)
}

fn chain_hash(chain: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    if let &[seed] = chain {
        return hmac_sha256(seed, msg);
    }
    let (rest, last) = chain.split_at(chain.len() - 1);
    let (ipad, opad) = hmac_pads(last[0]);
    let mut inner_in = Vec::with_capacity(64 + msg.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(msg);
    let inner = chain_hash(rest, &inner_in);
    let mut outer_in = Vec::with_capacity(96);
    outer_in.extend_from_slice(&opad);
    outer_in.extend_from_slice(&inner);
    chain_hash(rest, &outer_in)
}

fn vmess_kdf(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 32] {
    let mut chain = Vec::with_capacity(2 + extra.len());
    chain.push(KDF_SALT_SEED);
    chain.push(salt);
    chain.extend_from_slice(extra);
    chain_hash(&chain, key)
}

fn kdf16(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 16] {
    vmess_kdf(key, salt, extra)[..16].try_into().unwrap()
}

fn kdf12(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 12] {
    vmess_kdf(key, salt, extra)[..12].try_into().unwrap()
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn derive_cmd_key(uuid_bytes: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    md5::Digest::update(&mut h, uuid_bytes);
    md5::Digest::update(&mut h, CMD_KEY_SUFFIX);
    h.finalize().into()
}

fn create_auth_id(cmd_key: &[u8; 16], ts: u64, rand4: [u8; 4]) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..8].copy_from_slice(&ts.to_be_bytes());
    block[8..12].copy_from_slice(&rand4);
    let crc = crc32_ieee(&block[..12]);
    block[12..].copy_from_slice(&crc.to_be_bytes());
    let key = kdf16(cmd_key, KDF_SALT_AUTH_ID, &[]);
    let cipher = Aes128::new_from_slice(&key).unwrap();
    cipher.encrypt_block((&mut block).into());
    block
}

fn aes128_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Vec<u8> {
    let k = LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, key).unwrap());
    let mut out = Vec::with_capacity(plain.len() + GCM_TAG_LEN);
    out.extend_from_slice(plain);
    k.seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut out)
        .expect("aes128-gcm seal");
    out
}

fn aes128_gcm_open(key: &[u8; 16], nonce: &[u8; 12], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let k = LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, key).unwrap());
    let mut buf = ct.to_vec();
    let plain = k
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buf)
        .map_err(|_| anyhow!("VMess AES-128-GCM decrypt failed"))?;
    Ok(plain.to_vec())
}

fn expand_chacha_key(key16: &[u8; 16]) -> [u8; 32] {
    let first: [u8; 16] = Md5::digest(key16).into();
    let second: [u8; 16] = Md5::digest(first).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

#[derive(Clone)]
struct VmessSession {
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_header: u8,
    security: u8,
}

impl VmessSession {
    fn generate(security: u8) -> Result<Self> {
        let rng = SystemRandom::new();
        let mut req_key = [0u8; 16];
        let mut req_iv = [0u8; 16];
        let mut rh = [0u8; 1];
        rng.fill(&mut req_key).map_err(|_| anyhow!("RNG failed"))?;
        rng.fill(&mut req_iv).map_err(|_| anyhow!("RNG failed"))?;
        rng.fill(&mut rh).map_err(|_| anyhow!("RNG failed"))?;
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().unwrap();
        Ok(Self {
            req_key,
            req_iv,
            resp_key,
            resp_iv,
            resp_header: rh[0],
            security,
        })
    }
}

fn build_sealed_vmess_request(
    uuid_bytes: &[u8; 16],
    session: &VmessSession,
    cmd: u8,
    target: &TargetAddr,
) -> Result<Vec<u8>> {
    let cmd_key = derive_cmd_key(uuid_bytes);
    let rng = SystemRandom::new();
    let mut rand4 = [0u8; 4];
    let mut conn_nonce = [0u8; 8];
    let mut pad_seed = [0u8; 16];
    rng.fill(&mut rand4).map_err(|_| anyhow!("RNG failed"))?;
    rng.fill(&mut conn_nonce).map_err(|_| anyhow!("RNG failed"))?;
    rng.fill(&mut pad_seed).map_err(|_| anyhow!("RNG failed"))?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let auth_id = create_auth_id(&cmd_key, ts, rand4);
    let pad_len = (pad_seed[0] & 0x0f) as usize;
    let padding = &pad_seed[1..1 + pad_len];

    let mut plain = Vec::with_capacity(96);
    plain.push(VMESS_VERSION);
    plain.extend_from_slice(&session.req_iv);
    plain.extend_from_slice(&session.req_key);
    plain.push(session.resp_header);
    plain.push(OPT_CHUNK_STREAM_MASKING);
    plain.push(((pad_len as u8) << 4) | session.security);
    plain.push(0x00);
    plain.push(cmd);
    encode_vless_address(target, &mut plain);
    plain.extend_from_slice(padding);
    let csum = fnv1a32(&plain);
    plain.extend_from_slice(&csum.to_be_bytes());

    let extra: [&[u8]; 2] = [&auth_id, &conn_nonce];
    let len_key = kdf16(&cmd_key, KDF_SALT_HEADER_LEN_KEY, &extra);
    let len_iv = kdf12(&cmd_key, KDF_SALT_HEADER_LEN_IV, &extra);
    let hdr_key = kdf16(&cmd_key, KDF_SALT_HEADER_KEY, &extra);
    let hdr_iv = kdf12(&cmd_key, KDF_SALT_HEADER_IV, &extra);

    let enc_len = aes128_gcm_seal(&len_key, &len_iv, &(plain.len() as u16).to_be_bytes(), &auth_id);
    let enc_hdr = aes128_gcm_seal(&hdr_key, &hdr_iv, &plain, &auth_id);

    let mut wire = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&enc_len);
    wire.extend_from_slice(&conn_nonce);
    wire.extend_from_slice(&enc_hdr);
    Ok(wire)
}

struct ChunkCoder {
    key: LessSafeKey,
    iv: [u8; 16],
    xof: <Shake128 as ExtendableOutput>::Reader,
    count: u16,
}

impl ChunkCoder {
    fn new(key16: &[u8; 16], iv16: &[u8; 16], security: u8) -> Self {
        let key = if security == SEC_CHACHA20_POLY1305 {
            let k32 = expand_chacha_key(key16);
            LessSafeKey::new(UnboundKey::new(&aead::CHACHA20_POLY1305, &k32).unwrap())
        } else {
            LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, key16).unwrap())
        };
        let mut h = Shake128::default();
        h.update(iv16);
        Self {
            key,
            iv: *iv16,
            xof: h.finalize_xof(),
            count: 0,
        }
    }

    fn next_mask(&mut self) -> [u8; 2] {
        let mut m = [0u8; 2];
        self.xof.read(&mut m);
        m
    }

    fn next_nonce(&mut self) -> Nonce {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&self.count.to_be_bytes());
        n[2..12].copy_from_slice(&self.iv[2..12]);
        self.count = self.count.wrapping_add(1);
        Nonce::assume_unique_for_key(n)
    }

    fn seal_chunk(&mut self, payload: &[u8], out: &mut BytesMut) -> io::Result<()> {
        let size = (payload.len() + GCM_TAG_LEN) as u16;
        let mask = self.next_mask();
        let sb = size.to_be_bytes();
        out.extend_from_slice(&[sb[0] ^ mask[0], sb[1] ^ mask[1]]);
        let start = out.len();
        out.extend_from_slice(payload);
        let nonce = self.next_nonce();
        let mut body = out.split_off(start);
        let mut vec_body = body.to_vec();
        self.key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut vec_body)
            .map_err(|_| io::Error::other("VMess chunk seal failed"))?;
        body.clear();
        out.extend_from_slice(&vec_body);
        Ok(())
    }

    fn decode_len(&mut self, raw: [u8; 2]) -> usize {
        let mask = self.next_mask();
        u16::from_be_bytes([raw[0] ^ mask[0], raw[1] ^ mask[1]]) as usize
    }

    fn open_chunk<'a>(&mut self, buf: &'a mut [u8]) -> io::Result<&'a [u8]> {
        let nonce = self.next_nonce();
        self.key
            .open_in_place(nonce, Aad::empty(), buf)
            .map(|s| &*s)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess chunk decrypt failed"))
    }
}

fn select_vmess_security(enc: Option<&str>) -> Result<u8> {
    match enc.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "auto" | "aes-128-gcm") => Ok(SEC_AES128_GCM),
        Some("chacha20-poly1305") => Ok(SEC_CHACHA20_POLY1305),
        Some(other) => bail!("unsupported VMess encryption '{other}' (expected auto/aes-128-gcm/chacha20-poly1305)"),
    }
}

pub async fn dial_vmess_tcp(
    node: &Node,
    target: TargetAddr,
    timeout: Duration,
) -> Result<(Box<dyn AsyncStream>, Duration)> {
    let vcfg = node
        .vmess()
        .ok_or_else(|| anyhow!("node '{}' missing VMess config", node.name))?;
    let uuid = uuid::Uuid::parse_str(vcfg.uuid.as_deref().unwrap_or(""))
        .with_context(|| format!("node '{}': invalid VMess UUID", node.name))?;
    let security = select_vmess_security(vcfg.encryption.as_deref())?;
    let session = VmessSession::generate(security)?;
    let req_wire = build_sealed_vmess_request(uuid.as_bytes(), &session, CMD_TCP, &target)?;

    let (carrier, tcp_rtt) = connect_node_transport_with_rtt(node, timeout).await?;
    Ok((
        Box::new(VmessClientStream::new(carrier, req_wire, session)),
        tcp_rtt,
    ))
}

pub async fn dial_vmess_udp(
    node: &Node,
    target: TargetAddr,
    timeout: Duration,
) -> Result<Box<dyn LegacyUdpBackend>> {
    let vcfg = node
        .vmess()
        .ok_or_else(|| anyhow!("node '{}' missing VMess config", node.name))?;
    let uuid = uuid::Uuid::parse_str(vcfg.uuid.as_deref().unwrap_or(""))
        .with_context(|| format!("node '{}': invalid VMess UUID", node.name))?;
    let security = select_vmess_security(vcfg.encryption.as_deref())?;
    let session = VmessSession::generate(security)?;
    let req_wire = build_sealed_vmess_request(uuid.as_bytes(), &session, CMD_UDP, &target)?;

    let carrier = connect_node_transport(node, timeout).await?;
    let stream = VmessClientStream::new(carrier, req_wire, session);
    let (rd, wr) = tokio::io::split(stream);
    Ok(Box::new(VmessUdpSession {
        rd: tokio::sync::Mutex::new(rd),
        wr: tokio::sync::Mutex::new(wr),
        peer: target.to_socket_addr_lossy(),
    }))
}

enum RespState {
    NeedLen,
    NeedHdr(usize),
    Body { pending_chunk_len: Option<usize> },
    Eof,
}

pub struct VmessClientStream {
    inner: Box<dyn AsyncStream>,
    session: VmessSession,
    tx_coder: ChunkCoder,
    rx_coder: ChunkCoder,
    tx_buf: BytesMut,
    rx_raw: BytesMut,
    rx_plain: BytesMut,
    resp_state: RespState,
    eof_chunk_queued: bool,
}

impl VmessClientStream {
    fn new(inner: Box<dyn AsyncStream>, initial_header: Vec<u8>, session: VmessSession) -> Self {
        let tx_coder = ChunkCoder::new(&session.req_key, &session.req_iv, session.security);
        let rx_coder = ChunkCoder::new(&session.resp_key, &session.resp_iv, session.security);
        let mut tx_buf = BytesMut::with_capacity(initial_header.len() + 16600);
        tx_buf.extend_from_slice(&initial_header);
        Self {
            inner,
            session,
            tx_coder,
            rx_coder,
            tx_buf,
            rx_raw: BytesMut::with_capacity(32768),
            rx_plain: BytesMut::with_capacity(32768),
            resp_state: RespState::NeedLen,
            eof_chunk_queued: false,
        }
    }

    fn poll_drain_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess carrier write 0",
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
        match self.resp_state {
            RespState::NeedLen => {
                if self.rx_raw.len() < 2 + GCM_TAG_LEN {
                    return Ok(false);
                }
                let ct = self.rx_raw.split_to(2 + GCM_TAG_LEN);
                let lkey = kdf16(&self.session.resp_key, KDF_SALT_RESP_LEN_KEY, &[]);
                let liv = kdf12(&self.session.resp_iv, KDF_SALT_RESP_LEN_IV, &[]);
                let lplain = aes128_gcm_open(&lkey, &liv, &ct, &[])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                let hdr_len = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;
                if !(4..=256).contains(&hdr_len) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid VMess response header len {hdr_len}"),
                    ));
                }
                self.resp_state = RespState::NeedHdr(hdr_len);
                Ok(true)
            }
            RespState::NeedHdr(hdr_len) => {
                if self.rx_raw.len() < hdr_len + GCM_TAG_LEN {
                    return Ok(false);
                }
                let ct = self.rx_raw.split_to(hdr_len + GCM_TAG_LEN);
                let hkey = kdf16(&self.session.resp_key, KDF_SALT_RESP_KEY, &[]);
                let hiv = kdf12(&self.session.resp_iv, KDF_SALT_RESP_IV, &[]);
                let hplain = aes128_gcm_open(&hkey, &hiv, &ct, &[])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                if hplain[0] != self.session.resp_header {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess response header tag mismatch",
                    ));
                }
                self.resp_state = RespState::Body {
                    pending_chunk_len: None,
                };
                Ok(true)
            }
            RespState::Body {
                ref mut pending_chunk_len,
            } => {
                let clen = match *pending_chunk_len {
                    Some(l) => l,
                    None => {
                        if self.rx_raw.len() < 2 {
                            return Ok(false);
                        }
                        let raw_len = [self.rx_raw[0], self.rx_raw[1]];
                        self.rx_raw.advance(2);
                        let l = self.rx_coder.decode_len(raw_len);
                        *pending_chunk_len = Some(l);
                        l
                    }
                };
                if clen < GCM_TAG_LEN || clen > CHUNK_MAX_PLAIN + GCM_TAG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid VMess chunk len {clen}"),
                    ));
                }
                if self.rx_raw.len() < clen {
                    return Ok(false);
                }
                let mut chunk = self.rx_raw.split_to(clen);
                *pending_chunk_len = None;
                let plain = self.rx_coder.open_chunk(&mut chunk)?;
                if plain.is_empty() {
                    self.resp_state = RespState::Eof;
                    return Ok(true);
                }
                self.rx_plain.extend_from_slice(plain);
                Ok(true)
            }
            RespState::Eof => Ok(false),
        }
    }
}

impl AsyncRead for VmessClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.tx_buf.is_empty() {
            let _ = this.poll_drain_tx(cx);
        }
        loop {
            if !this.rx_plain.is_empty() {
                let n = buf.remaining().min(this.rx_plain.len());
                buf.put_slice(&this.rx_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if matches!(this.resp_state, RespState::Eof) {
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
                        this.resp_state = RespState::Eof;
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

impl AsyncWrite for VmessClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Coalesce first body chunk with initial VMess AEAD request header in a single WS/TLS write!
        let only_req_hdr = !this.tx_buf.is_empty() && this.tx_coder.count == 0;
        if !this.tx_buf.is_empty() && !only_req_hdr {
            match this.poll_drain_tx(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = buf.len().min(CHUNK_MAX_PLAIN);
        this.tx_coder.seal_chunk(&buf[..n], &mut this.tx_buf)?;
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
        if !this.eof_chunk_queued {
            this.tx_coder.seal_chunk(&[], &mut this.tx_buf)?;
            this.eof_chunk_queued = true;
        }
        match this.poll_drain_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

struct VmessUdpSession {
    rd: tokio::sync::Mutex<tokio::io::ReadHalf<VmessClientStream>>,
    wr: tokio::sync::Mutex<tokio::io::WriteHalf<VmessClientStream>>,
    peer: SocketAddr,
}

impl LegacyUdpBackend for VmessUdpSession {
    fn send_packet<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.wr.lock().await;
            g.write_all(payload).await?;
            g.flush().await
        })
    }

    fn recv_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.rd.lock().await;
            let n = g.read(buf).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "VMess UDP EOF"));
            }
            Ok((n, self.peer))
        })
    }
}

/// Spawns an in-process VMess AEAD + WebSocket + TLS 1.3 test server for E2E verification.
#[doc(hidden)]
pub async fn spawn_mock_vmess_ws_tls_server(
    expected_uuid_str: &str,
    expected_ws_path: &str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let cert = rcgen::generate_simple_self_signed(vec!["dmit.wwa.im".to_string()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let srv_tls_cfg = rustls::ServerConfig::builder_with_provider(crate::pqc::pqc_ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));
    let cmd_key = derive_cmd_key(uuid::Uuid::parse_str(expected_uuid_str).unwrap().as_bytes());
    let ws_path = expected_ws_path.to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let path = ws_path.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else { return };
                let Ok(mut ws) = super::ws::server_handshake(tls, Some(&path)).await else { return };

                // Read VMess AEAD request header: 16B auth_id + 18B enc_len + 8B nonce + enc_hdr
                let mut prefix = [0u8; 16 + 18 + 8];
                if ws.read_exact(&mut prefix).await.is_err() {
                    return;
                }
                let auth_id: [u8; 16] = prefix[..16].try_into().unwrap();
                let mut auth_blk = auth_id;
                let akey = kdf16(&cmd_key, KDF_SALT_AUTH_ID, &[]);
                Aes128::new_from_slice(&akey)
                    .unwrap()
                    .decrypt_block((&mut auth_blk).into());
                if crc32_ieee(&auth_blk[..12]) != u32::from_be_bytes(auth_blk[12..16].try_into().unwrap()) {
                    return;
                }
                let conn_nonce: [u8; 8] = prefix[34..42].try_into().unwrap();
                let extra: [&[u8]; 2] = [&auth_id, &conn_nonce];
                let lkey = kdf16(&cmd_key, KDF_SALT_HEADER_LEN_KEY, &extra);
                let liv = kdf12(&cmd_key, KDF_SALT_HEADER_LEN_IV, &extra);
                let Ok(lplain) = aes128_gcm_open(&lkey, &liv, &prefix[16..34], &auth_id) else { return };
                let hlen = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;

                let mut enc_hdr = vec![0u8; hlen + GCM_TAG_LEN];
                if ws.read_exact(&mut enc_hdr).await.is_err() {
                    return;
                }
                let hkey = kdf16(&cmd_key, KDF_SALT_HEADER_KEY, &extra);
                let hiv = kdf12(&cmd_key, KDF_SALT_HEADER_IV, &extra);
                let Ok(hdr) = aes128_gcm_open(&hkey, &hiv, &enc_hdr, &auth_id) else { return };
                if hdr.len() < 41 || hdr[0] != 1 {
                    return;
                }
                let req_iv: [u8; 16] = hdr[1..17].try_into().unwrap();
                let req_key: [u8; 16] = hdr[17..33].try_into().unwrap();
                let resp_v = hdr[33];
                let sec = hdr[35] & 0x0f;
                let cmd = hdr[37];
                if cmd != CMD_TCP {
                    return;
                }
                let port = u16::from_be_bytes([hdr[38], hdr[39]]);
                let target_sa = match hdr[40] {
                    1 => SocketAddr::from(([hdr[41], hdr[42], hdr[43], hdr[44]], port)),
                    2 => SocketAddr::from(([127, 0, 0, 1], port)),
                    _ => return,
                };

                let Ok(upstream) = tokio::net::TcpStream::connect(target_sa).await else { return };
                let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
                let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().unwrap();

                // Send VMess AEAD response header [resp_v, 0, 0, 0]
                let rh_plain = [resp_v, 0u8, 0u8, 0u8];
                let rl_ct = aes128_gcm_seal(
                    &kdf16(&resp_key, KDF_SALT_RESP_LEN_KEY, &[]),
                    &kdf12(&resp_iv, KDF_SALT_RESP_LEN_IV, &[]),
                    &4u16.to_be_bytes(),
                    &[],
                );
                let rh_ct = aes128_gcm_seal(
                    &kdf16(&resp_key, KDF_SALT_RESP_KEY, &[]),
                    &kdf12(&resp_iv, KDF_SALT_RESP_IV, &[]),
                    &rh_plain,
                    &[],
                );
                let mut out_init = BytesMut::new();
                out_init.extend_from_slice(&rl_ct);
                out_init.extend_from_slice(&rh_ct);
                if ws.write_all(&out_init).await.is_err() {
                    return;
                }

                let mut rx_c = ChunkCoder::new(&req_key, &req_iv, sec);
                let mut tx_c = ChunkCoder::new(&resp_key, &resp_iv, sec);
                let (mut ws_r, mut ws_w) = tokio::io::split(ws);
                let (mut up_r, mut up_w) = upstream.into_split();

                let c2s = async move {
                    loop {
                        let mut lb = [0u8; 2];
                        if ws_r.read_exact(&mut lb).await.is_err() {
                            break;
                        }
                        let clen = rx_c.decode_len(lb);
                        let mut cb = vec![0u8; clen];
                        if ws_r.read_exact(&mut cb).await.is_err() {
                            break;
                        }
                        let Ok(p) = rx_c.open_chunk(&mut cb) else { break };
                        if p.is_empty() {
                            let _ = up_w.shutdown().await;
                            break;
                        }
                        if up_w.write_all(p).await.is_err() {
                            break;
                        }
                    }
                };
                let s2c = async move {
                    let mut buf = vec![0u8; 8192];
                    let mut out = BytesMut::new();
                    loop {
                        match up_r.read(&mut buf).await {
                            Ok(0) | Err(_) => {
                                out.clear();
                                let _ = tx_c.seal_chunk(&[], &mut out);
                                let _ = ws_w.write_all(&out).await;
                                let _ = ws_w.shutdown().await;
                                break;
                            }
                            Ok(n) => {
                                out.clear();
                                if tx_c.seal_chunk(&buf[..n], &mut out).is_err() {
                                    break;
                                }
                                if ws_w.write_all(&out).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                };
                let _ = tokio::join!(c2s, s2c);
            });
        }
    });

    (addr, handle)
}
