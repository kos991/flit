//! 100% Pure-Rust TLS 1.3 REALITY client handshake & AEAD record stream (`RealityTlsStream`).
//!
//! Zero `boring-sys` / zero C++ dependencies: implements RFC 8446 TLS 1.3 client handshake
//! (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`)
//! offering both post-quantum `X25519MLKEM768 (0x11ec)` and `X25519 (0x001d)` key shares,
//! sealing the Xray-core `reality.go` `session_id` over the zeroed-`session_id` ClientHello AAD,
//! and enforcing fail-closed Ed25519 `HMAC-SHA512(auth_key, ed25519_raw_pub)` server authentication.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail, ensure};
use base64::Engine as _;
use bytes::{Buf, BytesMut};
use honk_config::node::Node;
use libcrux_ml_kem::mlkem768::{MlKem768Ciphertext, decapsulate, generate_key_pair};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256, Sha384};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

const HKDF_INFO_REALITY: &[u8] = b"REALITY";
const SESSION_ID_OFFSET: usize = 39;
const SESSION_ID_LEN: usize = 32;
const MAX_TLS_PLAINTEXT: usize = 16384;

#[derive(Clone, Debug)]
pub struct RealityConfig {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: String,
    pub alpn: Vec<String>,
}

pub fn decode_reality_public_key(encoded: &str) -> Option<[u8; 32]> {
    let gp = &base64::engine::general_purpose::URL_SAFE_NO_PAD;
    for engine in [
        gp,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::STANDARD,
    ] {
        if let Ok(bytes) = engine.decode(encoded.trim())
            && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Some(arr);
        }
    }
    None
}

pub fn parse_reality_short_id(s: &str) -> Option<[u8; 8]> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || s.len() > 16 {
        return None;
    }
    let mut out = [0u8; 8];
    for (i, slot) in out.iter_mut().enumerate().take(s.len() / 2) {
        *slot = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

pub fn parse_node_reality_config(node: &Node) -> Result<Option<RealityConfig>> {
    let Some(tls) = node.tls() else {
        return Ok(None);
    };
    let Some(encoded) = tls.effective_reality_public_key().map_err(anyhow::Error::msg)? else {
        return Ok(None);
    };
    let public_key = decode_reality_public_key(encoded).ok_or_else(|| {
        anyhow!("node '{}': invalid reality_public_key", node.name)
    })?;
    let short_id = parse_reality_short_id(tls.reality_short_id.as_deref().unwrap_or(""))
        .ok_or_else(|| anyhow!("node '{}': invalid reality_short_id", node.name))?;
    let server_name = tls
        .sni
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| node.host.clone());
    Ok(Some(RealityConfig {
        public_key,
        short_id,
        server_name,
        alpn: tls.alpn.clone(),
    }))
}

/// Computes `(session_id, auth_key)` matching Xray-core `reality.go`.
/// `aad_zeroed_ch` is the TLS handshake `ClientHello` message (`0x01 ...`) with `session_id` zeroed.
pub fn reality_session_id(
    eph_priv: &[u8; 32],
    server_pub: &[u8; 32],
    client_random: &[u8; 32],
    short_id: &[u8; 8],
    timestamp: u32,
    aad_zeroed_ch: &[u8],
) -> Option<([u8; 32], [u8; 32])> {
    let sec = X25519Secret::from(*eph_priv);
    let peer = X25519Public::from(*server_pub);
    let shared = sec.diffie_hellman(&peer);
    if shared.as_bytes().iter().all(|&b| b == 0) {
        return None;
    }

    let prk = hkdf_extract_sha256(&client_random[..20], shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hkdf_expand_raw_sha256(&prk, HKDF_INFO_REALITY, &mut auth_key);

    let mut plain_and_tag = Vec::with_capacity(32);
    plain_and_tag.extend_from_slice(&[1, 3, 3, 0]);
    plain_and_tag.extend_from_slice(&timestamp.to_be_bytes());
    plain_and_tag.extend_from_slice(short_id);

    let key = LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &auth_key).ok()?);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&client_random[20..32]);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad_zeroed_ch),
        &mut plain_and_tag,
    )
    .ok()?;
    let session_id: [u8; 32] = plain_and_tag.as_slice().try_into().ok()?;
    Some((session_id, auth_key))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Suite {
    Aes128GcmSha256,
    Chacha20Poly1305Sha256,
    Aes256GcmSha384,
}

impl Suite {
    fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1303 => Some(Self::Chacha20Poly1305Sha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            _ => None,
        }
    }

    fn aead_alg(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Chacha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Chacha20Poly1305Sha256 | Self::Aes256GcmSha384 => 32,
        }
    }

    fn hash_transcript(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256GcmSha384 => Sha384::digest(data).to_vec(),
            _ => Sha256::digest(data).to_vec(),
        }
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        let alg = match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            _ => hmac::HMAC_SHA256,
        };
        let actual_salt = if salt.is_empty() {
            vec![0u8; self.hash_len()]
        } else {
            salt.to_vec()
        };
        let s_key = hmac::Key::new(alg, &actual_salt);
        hmac::sign(&s_key, ikm).as_ref().to_vec()
    }

    fn hkdf_expand(self, prk: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
        let alg = match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            _ => hmac::HMAC_SHA256,
        };
        let key = hmac::Key::new(alg, prk);
        let mut out = Vec::with_capacity(out_len);
        let mut prev = Vec::new();
        let mut counter = 1u8;
        while out.len() < out_len {
            let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
            msg.extend_from_slice(&prev);
            msg.extend_from_slice(info);
            msg.push(counter);
            prev = hmac::sign(&key, &msg).as_ref().to_vec();
            let take = (out_len - out.len()).min(prev.len());
            out.extend_from_slice(&prev[..take]);
            counter = counter.checked_add(1).expect("hkdf counter");
        }
        out
    }

    fn hkdf_expand_label(self, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let full_label_len = 6 + label.len();
        let mut info = Vec::with_capacity(4 + full_label_len + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(full_label_len as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        self.hkdf_expand(secret, &info, len)
    }

    fn derive_secret(self, secret: &[u8], label: &[u8], transcript_bytes: &[u8]) -> Vec<u8> {
        let th = self.hash_transcript(transcript_bytes);
        self.hkdf_expand_label(secret, label, &th, self.hash_len())
    }

    fn verify_finished(self, base_key: &[u8], transcript_bytes: &[u8]) -> Vec<u8> {
        let fk = self.hkdf_expand_label(base_key, b"finished", &[], self.hash_len());
        let th = self.hash_transcript(transcript_bytes);
        let alg = match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            _ => hmac::HMAC_SHA256,
        };
        hmac::sign(&hmac::Key::new(alg, &fk), &th).as_ref().to_vec()
    }
}

fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    hmac::sign(&key, ikm).as_ref().try_into().unwrap()
}

fn hkdf_expand_raw_sha256(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let v = Suite::Aes128GcmSha256.hkdf_expand(prk, info, out.len());
    out.copy_from_slice(&v);
}

struct RecordCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    suite: Suite,
    base_secret: Vec<u8>,
}

impl RecordCipher {
    fn from_traffic_secret(suite: Suite, secret: Vec<u8>) -> Result<Self> {
        let key_bytes = suite.hkdf_expand_label(&secret, b"key", &[], suite.key_len());
        let iv_vec = suite.hkdf_expand_label(&secret, b"iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        let key = LessSafeKey::new(
            UnboundKey::new(suite.aead_alg(), &key_bytes)
                .map_err(|_| anyhow!("invalid TLS 1.3 AEAD key"))?,
        );
        Ok(Self {
            key,
            iv,
            seq: 0,
            suite,
            base_secret: secret,
        })
    }

    fn next_nonce(&mut self) -> Nonce {
        let mut n = self.iv;
        let sb = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= sb[i];
        }
        self.seq = self.seq.wrapping_add(1);
        Nonce::assume_unique_for_key(n)
    }

    fn update_traffic_key(&mut self) -> Result<()> {
        let next_secret =
            self.suite
                .hkdf_expand_label(&self.base_secret, b"traffic upd", &[], self.suite.hash_len());
        *self = Self::from_traffic_secret(self.suite, next_secret)?;
        Ok(())
    }

    fn seal_record(&mut self, inner_type: u8, plaintext: &[u8], out: &mut BytesMut) -> io::Result<()> {
        let encrypted_len = plaintext.len() + 1 + 16;
        let header = [
            0x17u8,
            0x03,
            0x03,
            (encrypted_len >> 8) as u8,
            encrypted_len as u8,
        ];
        let nonce = self.next_nonce();
        let mut body = Vec::with_capacity(encrypted_len);
        body.extend_from_slice(plaintext);
        body.push(inner_type);
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(&header), &mut body)
            .map_err(|_| io::Error::other("TLS 1.3 record seal failed"))?;
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        Ok(())
    }

    fn open_record<'a>(&mut self, header: &[u8; 5], ciphertext: &'a mut [u8]) -> io::Result<(u8, &'a [u8])> {
        let nonce = self.next_nonce();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(header), ciphertext)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 record decrypt failed"))?;
        let pos = plain
            .iter()
            .rposition(|&b| b != 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 empty inner content type"))?;
        Ok((plain[pos], &plain[..pos]))
    }
}

fn push_ext(exts: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    exts.extend_from_slice(&ext_type.to_be_bytes());
    exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
    exts.extend_from_slice(body);
}

#[allow(clippy::too_many_arguments)]
fn build_reality_client_hello(
    cfg: &RealityConfig,
    client_random: &[u8; 32],
    eph_priv: &[u8; 32],
    x25519_pub: &[u8; 32],
    hybrid_pub: Option<&[u8]>,
    timestamp: u32,
) -> Result<(Vec<u8>, [u8; 32])> {
    let mut exts = Vec::with_capacity(1536);

    // 1. server_name (0x0000)
    if cfg.server_name.parse::< std::net::IpAddr >().is_err() && !cfg.server_name.is_empty() {
        let host = cfg.server_name.as_bytes();
        let mut sni = Vec::with_capacity(5 + host.len());
        sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni.push(0x00);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        push_ext(&mut exts, 0x0000, &sni);
    }

    // 2. extended_master_secret (0x0017) & renegotiation_info (0xff01) for Chrome TLS look
    push_ext(&mut exts, 0x0017, &[]);
    push_ext(&mut exts, 0xff01, &[0x00]);

    // 3. supported_groups (0x000a): [X25519MLKEM768 (0x11ec), X25519 (0x001d), secp256r1 (0x0017)]
    if hybrid_pub.is_some() {
        push_ext(&mut exts, 0x000a, &[0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17]);
    } else {
        push_ext(&mut exts, 0x000a, &[0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    }

    // 4. ec_point_formats (0x000b)
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);

    // 5. ALPN (0x0010)
    let alpn_list: Vec<&str> = if cfg.alpn.is_empty() {
        vec!["h2", "http/1.1"]
    } else {
        cfg.alpn.iter().map(String::as_str).collect()
    };
    let mut alpn_entries = Vec::new();
    for proto in alpn_list {
        let b = proto.as_bytes();
        if !b.is_empty() && b.len() <= 255 {
            alpn_entries.push(b.len() as u8);
            alpn_entries.extend_from_slice(b);
        }
    }
    if !alpn_entries.is_empty() {
        let mut alpn_ext = Vec::with_capacity(2 + alpn_entries.len());
        alpn_ext.extend_from_slice(&(alpn_entries.len() as u16).to_be_bytes());
        alpn_ext.extend_from_slice(&alpn_entries);
        push_ext(&mut exts, 0x0010, &alpn_ext);
    }

    // 6. signature_algorithms (0x000d) — MUST include Ed25519 (0x0807) for REALITY!
    let sig_algs: &[u16] = &[
        0x0807, // ed25519
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0806, // rsa_pss_rsae_sha512
    ];
    let mut sig_body = Vec::with_capacity(2 + sig_algs.len() * 2);
    sig_body.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for &sa in sig_algs {
        sig_body.extend_from_slice(&sa.to_be_bytes());
    }
    push_ext(&mut exts, 0x000d, &sig_body);

    // 7. supported_versions (0x002b): TLS 1.3 (0x0304)
    push_ext(&mut exts, 0x002b, &[0x02, 0x03, 0x04]);

    // 8. psk_key_exchange_modes (0x002d): psk_dhe_ke (0x01)
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 9. key_share (0x0033): optional X25519MLKEM768 first + mandatory standalone X25519
    let mut shares = Vec::with_capacity(1300);
    if let Some(hpub) = hybrid_pub {
        shares.extend_from_slice(&0x11ecu16.to_be_bytes());
        shares.extend_from_slice(&(hpub.len() as u16).to_be_bytes());
        shares.extend_from_slice(hpub);
    }
    shares.extend_from_slice(&0x001du16.to_be_bytes());
    shares.extend_from_slice(&32u16.to_be_bytes());
    shares.extend_from_slice(x25519_pub);
    let mut ks_body = Vec::with_capacity(2 + shares.len());
    ks_body.extend_from_slice(&(shares.len() as u16).to_be_bytes());
    ks_body.extend_from_slice(&shares);
    push_ext(&mut exts, 0x0033, &ks_body);

    // Assemble ClientHello handshake message with zeroed 32B session_id
    let ciphers: &[u16] = &[0x1301, 0x1302, 0x1303];
    let body_len = 2 + 32 + 1 + 32 + 2 + ciphers.len() * 2 + 2 + 2 + exts.len();
    let mut ch = Vec::with_capacity(4 + body_len);
    ch.push(0x01); // ClientHello
    ch.extend_from_slice(&(body_len as u32).to_be_bytes()[1..4]);
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(client_random);
    ch.push(SESSION_ID_LEN as u8);
    ch.extend_from_slice(&[0u8; SESSION_ID_LEN]);
    ch.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for &c in ciphers {
        ch.extend_from_slice(&c.to_be_bytes());
    }
    ch.extend_from_slice(&[0x01, 0x00]); // null compression
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let (sid, auth_key) = reality_session_id(
        eph_priv,
        &cfg.public_key,
        client_random,
        &cfg.short_id,
        timestamp,
        &ch,
    )
    .ok_or_else(|| anyhow!("REALITY session_id derivation failed"))?;
    ch[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN].copy_from_slice(&sid);
    Ok((ch, auth_key))
}

async fn read_raw_tls_record<S: AsyncRead + Unpin>(stream: &mut S) -> Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    ensure!(len <= 18432, "TLS record length {len} exceeds 18KiB limit");
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok((hdr, body))
}

const TLS13_HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

fn parse_server_hello(sh: &[u8]) -> Result<(Suite, u16, Vec<u8>)> {
    ensure!(sh.len() >= 4 + 38, "ServerHello too short");
    ensure!(sh[0] == 0x02, "expected ServerHello (0x02), got {:#x}", sh[0]);
    let sh_len = ((sh[1] as usize) << 16) | ((sh[2] as usize) << 8) | (sh[3] as usize);
    ensure!(sh.len() == 4 + sh_len, "ServerHello length mismatch");
    let server_random = &sh[6..38];
    if server_random == TLS13_HRR_RANDOM {
        bail!("REALITY server requested HelloRetryRequest (unsupported reseal)");
    }
    let sid_len = sh[38] as usize;
    let pos = 39 + sid_len;
    ensure!(sh.len() >= pos + 5, "truncated ServerHello");
    let suite_id = u16::from_be_bytes([sh[pos], sh[pos + 1]]);
    let suite = Suite::from_u16(suite_id)
        .ok_or_else(|| anyhow!("unsupported TLS 1.3 cipher suite {suite_id:#06x}"))?;
    let exts_len = u16::from_be_bytes([sh[pos + 3], sh[pos + 4]]) as usize;
    let mut cur = &sh[pos + 5..];
    ensure!(cur.len() == exts_len, "ServerHello extensions length mismatch");

    let mut is_tls13 = false;
    let mut ks_group = None;
    let mut ks_bytes = Vec::new();
    while cur.len() >= 4 {
        let et = u16::from_be_bytes([cur[0], cur[1]]);
        let el = u16::from_be_bytes([cur[2], cur[3]]) as usize;
        ensure!(cur.len() >= 4 + el, "truncated ServerHello extension");
        let eb = &cur[4..4 + el];
        cur = &cur[4 + el..];
        match et {
            0x002b => {
                ensure!(eb == [0x03, 0x04], "ServerHello did not select TLS 1.3");
                is_tls13 = true;
            }
            0x0033 => {
                ensure!(eb.len() >= 4, "short key_share in ServerHello");
                let grp = u16::from_be_bytes([eb[0], eb[1]]);
                let klen = u16::from_be_bytes([eb[2], eb[3]]) as usize;
                ensure!(eb.len() == 4 + klen, "key_share length mismatch");
                ks_group = Some(grp);
                ks_bytes = eb[4..].to_vec();
            }
            _ => {}
        }
    }
    ensure!(is_tls13, "ServerHello missing TLS 1.3 supported_versions");
    let grp = ks_group.ok_or_else(|| anyhow!("ServerHello missing key_share"))?;
    Ok((suite, grp, ks_bytes))
}

// Minimal DER reader to extract Ed25519 SubjectPublicKeyInfo (OID 1.3.101.112 = 06 03 2B 65 70)
// and trailing X.509 BIT STRING signature from a REALITY leaf certificate.
fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    ensure!(input.len() >= 2, "DER truncated");
    let tag = input[0];
    let b1 = input[1];
    let (hdr_len, len) = if (b1 & 0x80) == 0 {
        (2usize, b1 as usize)
    } else {
        let nbytes = (b1 & 0x7f) as usize;
        ensure!(nbytes >= 1 && nbytes <= 3 && input.len() >= 2 + nbytes, "invalid DER length");
        let mut l = 0usize;
        for &b in &input[2..2 + nbytes] {
            l = (l << 8) | (b as usize);
        }
        (2 + nbytes, l)
    };
    ensure!(input.len() >= hdr_len + len, "DER value truncated");
    Ok((tag, &input[hdr_len..hdr_len + len], &input[hdr_len + len..]))
}

fn verify_reality_ed25519_certificate(cert_der: &[u8], auth_key: &[u8; 32]) -> Result<[u8; 32]> {
    let (t_cert, cert_seq, rest_outer) = read_der_tlv(cert_der)?;
    ensure!(t_cert == 0x30 && rest_outer.is_empty(), "invalid X.509 Certificate outer SEQUENCE");
    let (t_tbs, tbs_seq, after_tbs) = read_der_tlv(cert_seq)?;
    ensure!(t_tbs == 0x30, "invalid TBSCertificate SEQUENCE");
    let (_t_alg, _sig_alg, after_alg) = read_der_tlv(after_tbs)?;
    let (t_sig, sig_bits, rest_cert) = read_der_tlv(after_alg)?;
    ensure!(
        t_sig == 0x03 && rest_cert.is_empty() && sig_bits.len() == 65 && sig_bits[0] == 0x00,
        "REALITY server presented non-Ed25519 certificate signature (mask cert / MITM)"
    );
    let cert_sig = &sig_bits[1..65];

    // Walk TBSCertificate fields: [0] version (optional), serial, sigAlg, issuer, validity, subject, SPKI
    let mut cur = tbs_seq;
    let (first_tag, _, after_first) = read_der_tlv(cur)?;
    if first_tag == 0xa0 {
        cur = after_first; // skip explicit [0] version
    }
    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(cur)?;
        cur = next;
    }
    let (t_spki, spki_body, _) = read_der_tlv(cur)?;
    ensure!(t_spki == 0x30, "invalid SPKI SEQUENCE");
    let (t_spki_alg, spki_alg_body, spki_pub_rest) = read_der_tlv(spki_body)?;
    ensure!(
        t_spki_alg == 0x30 && spki_alg_body.starts_with(&[0x06, 0x03, 0x2b, 0x65, 0x70]),
        "REALITY server presented non-Ed25519 public key (mask cert / MITM)"
    );
    let (t_pk, pk_bits, _) = read_der_tlv(spki_pub_rest)?;
    ensure!(
        t_pk == 0x03 && pk_bits.len() == 33 && pk_bits[0] == 0x00,
        "invalid Ed25519 SPKI BIT STRING"
    );
    let mut raw_pub = [0u8; 32];
    raw_pub.copy_from_slice(&pk_bits[1..33]);

    // Fail-closed REALITY proof: cert signature MUST equal HMAC-SHA512(auth_key, raw_pub)
    let mac_key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    hmac::verify(&mac_key, &raw_pub, cert_sig)
        .map_err(|_| anyhow!("REALITY certificate HMAC-SHA512 authentication failed (mask cert / MITM)"))?;
    Ok(raw_pub)
}

pub async fn reality_connect<S>(mut stream: S, cfg: &RealityConfig) -> Result<RealityTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let rng = SystemRandom::new();
    let mut client_random = [0u8; 32];
    let mut eph_priv = [0u8; 32];
    let mut pq_seed = [0u8; 64];
    rng.fill(&mut client_random).map_err(|_| anyhow!("RNG failed"))?;
    rng.fill(&mut eph_priv).map_err(|_| anyhow!("RNG failed"))?;
    rng.fill(&mut pq_seed).map_err(|_| anyhow!("RNG failed"))?;

    let x_sec = X25519Secret::from(eph_priv);
    let x_pub = X25519Public::from(&x_sec);

    let pq_kp = generate_key_pair(pq_seed);
    let mut hybrid_share = Vec::with_capacity(1184 + 32);
    hybrid_share.extend_from_slice(pq_kp.public_key().as_ref());
    hybrid_share.extend_from_slice(x_pub.as_bytes());

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;

    let (ch_msg, auth_key) = build_reality_client_hello(
        cfg,
        &client_random,
        &eph_priv,
        x_pub.as_bytes(),
        Some(&hybrid_share),
        ts,
    )?;

    let mut rec_out = Vec::with_capacity(5 + ch_msg.len());
    rec_out.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec_out.extend_from_slice(&(ch_msg.len() as u16).to_be_bytes());
    rec_out.extend_from_slice(&ch_msg);
    stream.write_all(&rec_out).await?;
    stream.flush().await?;

    let mut transcript = Vec::with_capacity(4096);
    transcript.extend_from_slice(&ch_msg);

    // Read ServerHello (skipping any middlebox ChangeCipherSpec)
    let sh_body = loop {
        let (hdr, body) = read_raw_tls_record(&mut stream).await?;
        if hdr[0] == 0x14 {
            continue;
        }
        ensure!(hdr[0] == 0x16, "expected TLS Handshake ServerHello, got {:#x}", hdr[0]);
        break body;
    };
    let (suite, grp, srv_share) = parse_server_hello(&sh_body)?;
    transcript.extend_from_slice(&sh_body);

    let ecdhe_secret: Vec<u8> = match grp {
        0x001d => {
            let peer_bytes: [u8; 32] = srv_share
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("invalid X25519 server share"))?;
            let sh = x_sec.diffie_hellman(&X25519Public::from(peer_bytes));
            ensure!(!sh.as_bytes().iter().all(|&b| b == 0), "invalid zero X25519 shared secret");
            sh.as_bytes().to_vec()
        }
        0x11ec => {
            ensure!(srv_share.len() == 1088 + 32, "invalid X25519MLKEM768 server share length");
            let ct = MlKem768Ciphertext::try_from(&srv_share[..1088])
                .map_err(|_| anyhow!("invalid MLKEM768 ciphertext"))?;
            let pq_ss = decapsulate(pq_kp.private_key(), &ct);
            let peer_x: [u8; 32] = srv_share[1088..1120].try_into().unwrap();
            let cl_ss = x_sec.diffie_hellman(&X25519Public::from(peer_x));
            ensure!(!cl_ss.as_bytes().iter().all(|&b| b == 0), "invalid zero X25519 shared secret");
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(pq_ss.as_ref());
            combined.extend_from_slice(cl_ss.as_bytes());
            combined
        }
        other => bail!("unsupported ServerHello key_share group {other:#06x}"),
    };

    // RFC 8446 §7.1 TLS 1.3 Key Schedule
    let zero_ikm = vec![0u8; suite.hash_len()];
    let early_secret = suite.hkdf_extract(&[], &zero_ikm);
    let derived_early = suite.derive_secret(&early_secret, b"derived", &[]);
    let handshake_secret = suite.hkdf_extract(&derived_early, &ecdhe_secret);

    let c_hs_secret = suite.derive_secret(&handshake_secret, b"c hs traffic", &transcript);
    let s_hs_secret = suite.derive_secret(&handshake_secret, b"s hs traffic", &transcript);
    let mut s_hs_cipher = RecordCipher::from_traffic_secret(suite, s_hs_secret.clone())?;
    let mut c_hs_cipher = RecordCipher::from_traffic_secret(suite, c_hs_secret.clone())?;

    // Read encrypted server handshake messages: EncryptedExtensions(8), Certificate(11), CertificateVerify(15), Finished(20)
    let mut hs_buf = BytesMut::with_capacity(4096);
    let mut got_ee = false;
    let mut server_ed25519_pub: Option<[u8; 32]> = None;
    let mut got_cv = false;
    let mut got_fin = false;

    while !got_fin {
        while hs_buf.len() >= 4 {
            let msg_type = hs_buf[0];
            let msg_len = ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            ensure!(msg_len <= 65536, "handshake message too large");
            if hs_buf.len() < 4 + msg_len {
                break;
            }
            let msg = hs_buf.split_to(4 + msg_len);
            let body = &msg[4..];
            match msg_type {
                0x08 => {
                    ensure!(!got_ee, "duplicate EncryptedExtensions");
                    got_ee = true;
                    transcript.extend_from_slice(&msg);
                }
                0x0b => {
                    ensure!(got_ee && server_ed25519_pub.is_none(), "unexpected Certificate order");
                    ensure!(body.len() >= 4, "short Certificate message");
                    let ctx_len = body[0] as usize;
                    ensure!(body.len() >= 1 + ctx_len + 3, "truncated Certificate list");
                    let mut list = &body[1 + ctx_len + 3..];
                    ensure!(list.len() >= 3, "empty Certificate list");
                    let leaf_len = ((list[0] as usize) << 16) | ((list[1] as usize) << 8) | (list[2] as usize);
                    ensure!(list.len() >= 3 + leaf_len, "truncated leaf Certificate");
                    let leaf_der = &list[3..3 + leaf_len];
                    list = &list[3 + leaf_len..];
                    let _ = list;
                    let pub_key = verify_reality_ed25519_certificate(leaf_der, &auth_key)?;
                    server_ed25519_pub = Some(pub_key);
                    transcript.extend_from_slice(&msg);
                }
                0x0f => {
                    let ed_pub = server_ed25519_pub
                        .ok_or_else(|| anyhow!("CertificateVerify before REALITY Certificate"))?;
                    ensure!(!got_cv && body.len() >= 4, "invalid CertificateVerify");
                    let scheme = u16::from_be_bytes([body[0], body[1]]);
                    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                    ensure!(scheme == 0x0807 && body.len() == 4 + sig_len, "expected Ed25519 CertificateVerify");
                    let th = suite.hash_transcript(&transcript);
                    let mut signed = Vec::with_capacity(64 + 33 + 1 + th.len());
                    signed.resize(64, 0x20);
                    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                    signed.extend_from_slice(&th);
                    UnparsedPublicKey::new(&ED25519, ed_pub)
                        .verify(&signed, &body[4..])
                        .map_err(|_| anyhow!("REALITY Ed25519 CertificateVerify signature invalid"))?;
                    got_cv = true;
                    transcript.extend_from_slice(&msg);
                }
                0x14 => {
                    ensure!(got_cv, "Server Finished before CertificateVerify");
                    let expected = suite.verify_finished(&s_hs_secret, &transcript);
                    ensure!(
                        super::ct_eq(&expected, body),
                        "REALITY Server Finished MAC mismatch"
                    );
                    transcript.extend_from_slice(&msg);
                    got_fin = true;
                    break;
                }
                other => bail!("unexpected TLS 1.3 handshake message {other:#x}"),
            }
        }
        if got_fin {
            break;
        }
        let (hdr, mut rec) = read_raw_tls_record(&mut stream).await?;
        if hdr[0] == 0x14 {
            continue;
        }
        ensure!(hdr[0] == 0x17, "expected encrypted TLS 1.3 handshake record, got {:#x}", hdr[0]);
        let (ctype, plain) = s_hs_cipher.open_record(&hdr, &mut rec)?;
        ensure!(ctype == 0x16, "expected inner handshake content type 0x16, got {ctype:#x}");
        hs_buf.extend_from_slice(plain);
    }

    // Derive Application Traffic Secrets at Server Finished transcript boundary
    let derived_hs = suite.derive_secret(&handshake_secret, b"derived", &[]);
    let master_secret = suite.hkdf_extract(&derived_hs, &zero_ikm);
    let c_ap_secret = suite.derive_secret(&master_secret, b"c ap traffic", &transcript);
    let s_ap_secret = suite.derive_secret(&master_secret, b"s ap traffic", &transcript);

    // Send dummy ChangeCipherSpec + encrypted Client Finished
    let c_fin_verify = suite.verify_finished(&c_hs_secret, &transcript);
    let mut c_fin_msg = Vec::with_capacity(4 + c_fin_verify.len());
    c_fin_msg.push(0x14);
    c_fin_msg.extend_from_slice(&(c_fin_verify.len() as u32).to_be_bytes()[1..4]);
    c_fin_msg.extend_from_slice(&c_fin_verify);

    let mut out_flight = BytesMut::with_capacity(128);
    out_flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    c_hs_cipher.seal_record(0x16, &c_fin_msg, &mut out_flight)?;
    stream.write_all(&out_flight).await?;
    stream.flush().await?;

    let mut rx_plain = BytesMut::with_capacity(32768);
    // Preserve any post-Finished bytes if server coalesced NewSessionTicket into same record
    let c_app = RecordCipher::from_traffic_secret(suite, c_ap_secret)?;
    let s_app = RecordCipher::from_traffic_secret(suite, s_ap_secret)?;

    Ok(RealityTlsStream {
        inner: stream,
        tx_cipher: c_app,
        rx_cipher: s_app,
        raw_rx: BytesMut::with_capacity(32768),
        plain_rx: {
            let _ = &mut rx_plain;
            rx_plain
        },
        hs_rx: hs_buf,
        tx_buf: BytesMut::with_capacity(32768),
        eof: false,
        sent_close_notify: false,
        rx_direct: Arc::new(AtomicBool::new(false)),
    })
}

pub struct RealityTlsStream<S> {
    inner: S,
    tx_cipher: RecordCipher,
    rx_cipher: RecordCipher,
    raw_rx: BytesMut,
    plain_rx: BytesMut,
    hs_rx: BytesMut,
    tx_buf: BytesMut,
    eof: bool,
    sent_close_notify: bool,
    rx_direct: Arc<AtomicBool>,
}

impl<S> RealityTlsStream<S> {
    /// Returns the shared flag used by VLESS `xtls-rprx-vision` when the server sends
    /// `COMMAND_PADDING_DIRECT (0x02)` and switches Server->Client to raw TCP passthrough.
    pub fn rx_direct_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.rx_direct)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> RealityTlsStream<S> {
    fn poll_drain_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn process_post_handshake_messages(&mut self) -> io::Result<()> {
        while self.hs_rx.len() >= 4 {
            let msg_type = self.hs_rx[0];
            let msg_len = ((self.hs_rx[1] as usize) << 16)
                | ((self.hs_rx[2] as usize) << 8)
                | (self.hs_rx[3] as usize);
            if self.hs_rx.len() < 4 + msg_len {
                break;
            }
            let msg = self.hs_rx.split_to(4 + msg_len);
            match msg_type {
                0x04 => {} // NewSessionTicket: ignore cleanly
                0x18 => {
                    // KeyUpdate
                    let req_peer = msg.get(4).copied().unwrap_or(0) == 1;
                    self.rx_cipher
                        .update_traffic_key()
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    if req_peer {
                        let ku = [0x18u8, 0x00, 0x00, 0x01, 0x00];
                        self.tx_cipher.seal_record(0x16, &ku, &mut self.tx_buf)?;
                        self.tx_cipher
                            .update_traffic_key()
                            .map_err(|e| io::Error::other(e.to_string()))?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn try_decrypt_next_record(&mut self) -> io::Result<bool> {
        if self.raw_rx.len() < 5 {
            return Ok(false);
        }
        let rec_type = self.raw_rx[0];
        let rec_len = u16::from_be_bytes([self.raw_rx[3], self.raw_rx[4]]) as usize;
        if rec_len > 18432 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 record overflow"));
        }
        if self.raw_rx.len() < 5 + rec_len {
            return Ok(false);
        }
        let hdr: [u8; 5] = self.raw_rx[..5].try_into().unwrap();
        self.raw_rx.advance(5);
        let mut body = self.raw_rx.split_to(rec_len);
        if rec_type == 0x14 {
            return Ok(true);
        }
        if rec_type == 0x15 {
            self.eof = true;
            return Ok(true);
        }
        if rec_type != 0x17 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected TLS record type {rec_type:#x}"),
            ));
        }
        let (ctype, plain) = self.rx_cipher.open_record(&hdr, &mut body)?;
        match ctype {
            0x17 => self.plain_rx.extend_from_slice(plain),
            0x16 => {
                self.hs_rx.extend_from_slice(plain);
                self.process_post_handshake_messages()?;
            }
            0x15 => {
                if plain.len() >= 2 && plain[1] == 0 {
                    self.eof = true;
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "TLS 1.3 fatal alert",
                    ));
                }
            }
            _ => {}
        }
        Ok(true)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.plain_rx.is_empty() {
                let n = buf.remaining().min(this.plain_rx.len());
                buf.put_slice(&this.plain_rx.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.rx_direct.load(Ordering::Acquire) {
                if !this.raw_rx.is_empty() {
                    let n = buf.remaining().min(this.raw_rx.len());
                    buf.put_slice(&this.raw_rx.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.try_decrypt_next_record()? {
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<S> {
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
        let n = buf.len().min(MAX_TLS_PLAINTEXT);
        this.tx_cipher.seal_record(0x17, &buf[..n], &mut this.tx_buf)?;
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
        if !this.sent_close_notify {
            let _ = this.tx_cipher.seal_record(0x15, &[0x01, 0x00], &mut this.tx_buf);
            this.sent_close_notify = true;
        }
        match this.poll_drain_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 255 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(content);
    out
}

/// Spawns an in-process pure-Rust Xray-compatible REALITY + VLESS test server for E2E verification.
/// When `forge_mask_cert` is true, signs the Ed25519 cert with non-HMAC bytes to test fail-closed rejection.
#[doc(hidden)]
pub async fn spawn_mock_reality_vless_server(
    expected_uuid_str: &str,
    expected_sid_hex: &str,
    forge_mask_cert: bool,
) -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
    let mut srv_priv_bytes = [0u8; 32];
    SystemRandom::new().fill(&mut srv_priv_bytes).unwrap();
    let srv_sec = X25519Secret::from(srv_priv_bytes);
    let srv_pub = X25519Public::from(&srv_sec);
    let pbk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pub.as_bytes());
    let exp_sid = parse_reality_short_id(expected_sid_hex).unwrap();
    let exp_uuid = *uuid::Uuid::parse_str(expected_uuid_str).unwrap().as_bytes();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let srv_sec = X25519Secret::from(srv_priv_bytes);
            tokio::spawn(async move {
                let Ok((hdr, ch)) = read_raw_tls_record(&mut tcp).await else { return };
                if hdr[0] != 0x16 || ch.len() < SESSION_ID_OFFSET + SESSION_ID_LEN || ch[0] != 0x01 {
                    return;
                }
                let mut client_random = [0u8; 32];
                client_random.copy_from_slice(&ch[6..38]);
                let mut recv_sid = [0u8; 32];
                recv_sid.copy_from_slice(&ch[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN]);
                let mut zeroed_ch = ch.clone();
                zeroed_ch[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN].fill(0);

                // Parse client X25519 key_share from ClientHello extensions
                let cslen = u16::from_be_bytes([ch[71], ch[72]]) as usize;
                let comp_len = ch[73 + cslen] as usize;
                let ext_pos = 74 + cslen + comp_len;
                let exts_len = u16::from_be_bytes([ch[ext_pos], ch[ext_pos + 1]]) as usize;
                let mut cur = &ch[ext_pos + 2..ext_pos + 2 + exts_len];
                let mut client_x25519: Option<[u8; 32]> = None;
                while cur.len() >= 4 {
                    let et = u16::from_be_bytes([cur[0], cur[1]]);
                    let el = u16::from_be_bytes([cur[2], cur[3]]) as usize;
                    let eb = &cur[4..4 + el];
                    cur = &cur[4 + el..];
                    if et == 0x0033 && eb.len() >= 2 {
                        let mut ks = &eb[2..];
                        while ks.len() >= 4 {
                            let grp = u16::from_be_bytes([ks[0], ks[1]]);
                            let kl = u16::from_be_bytes([ks[2], ks[3]]) as usize;
                            if grp == 0x001d && kl == 32 {
                                client_x25519 = Some(ks[4..36].try_into().unwrap());
                            }
                            ks = &ks[4 + kl..];
                        }
                    }
                }
                let Some(cli_pub) = client_x25519 else { return };
                let shared_auth = srv_sec.diffie_hellman(&X25519Public::from(cli_pub));
                let prk = hkdf_extract_sha256(&client_random[..20], shared_auth.as_bytes());
                let mut auth_key = [0u8; 32];
                hkdf_expand_raw_sha256(&prk, HKDF_INFO_REALITY, &mut auth_key);

                let aead_key = LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &auth_key).unwrap());
                let mut sid_buf = recv_sid;
                let mut n12 = [0u8; 12];
                n12.copy_from_slice(&client_random[20..32]);
                let Ok(plain_sid) = aead_key.open_in_place(
                    Nonce::assume_unique_for_key(n12),
                    Aad::from(&zeroed_ch),
                    &mut sid_buf,
                ) else {
                    return;
                };
                if plain_sid[8..16] != exp_sid {
                    return;
                }

                // Server ephemeral X25519 for TLS 1.3 ServerHello
                let mut s_eph = [0u8; 32];
                SystemRandom::new().fill(&mut s_eph).unwrap();
                let s_eph_sec = X25519Secret::from(s_eph);
                let s_eph_pub = X25519Public::from(&s_eph_sec);
                let ecdhe = s_eph_sec.diffie_hellman(&X25519Public::from(cli_pub));

                let mut sh_exts = Vec::new();
                push_ext(&mut sh_exts, 0x002b, &[0x03, 0x04]);
                let mut ks = Vec::with_capacity(36);
                ks.extend_from_slice(&0x001du16.to_be_bytes());
                ks.extend_from_slice(&32u16.to_be_bytes());
                ks.extend_from_slice(s_eph_pub.as_bytes());
                push_ext(&mut sh_exts, 0x0033, &ks);

                let mut s_rand = [0u8; 32];
                SystemRandom::new().fill(&mut s_rand).unwrap();
                let sh_body_len = 2 + 32 + 1 + 32 + 2 + 1 + 2 + sh_exts.len();
                let mut sh = Vec::with_capacity(4 + sh_body_len);
                sh.push(0x02);
                sh.extend_from_slice(&(sh_body_len as u32).to_be_bytes()[1..4]);
                sh.extend_from_slice(&[0x03, 0x03]);
                sh.extend_from_slice(&s_rand);
                sh.push(32);
                sh.extend_from_slice(&recv_sid);
                sh.extend_from_slice(&0x1301u16.to_be_bytes());
                sh.push(0x00);
                sh.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh.extend_from_slice(&sh_exts);

                let mut out_sh = Vec::with_capacity(5 + sh.len());
                out_sh.extend_from_slice(&[0x16, 0x03, 0x03]);
                out_sh.extend_from_slice(&(sh.len() as u16).to_be_bytes());
                out_sh.extend_from_slice(&sh);
                if tcp.write_all(&out_sh).await.is_err() {
                    return;
                }

                let suite = Suite::Aes128GcmSha256;
                let mut transcript = Vec::new();
                transcript.extend_from_slice(&ch);
                transcript.extend_from_slice(&sh);

                let zero_ikm = vec![0u8; 32];
                let early = suite.hkdf_extract(&[], &zero_ikm);
                let d_early = suite.derive_secret(&early, b"derived", &[]);
                let hs_sec = suite.hkdf_extract(&d_early, ecdhe.as_bytes());
                let c_hs = suite.derive_secret(&hs_sec, b"c hs traffic", &transcript);
                let s_hs = suite.derive_secret(&hs_sec, b"s hs traffic", &transcript);
                let mut s_hs_c = RecordCipher::from_traffic_secret(suite, s_hs.clone()).unwrap();
                let mut c_hs_c = RecordCipher::from_traffic_secret(suite, c_hs.clone()).unwrap();

                // EncryptedExtensions
                let ee = vec![0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
                transcript.extend_from_slice(&ee);

                // Generate Ed25519 keypair + minimal DER X.509 certificate with REALITY HMAC-SHA512 signature
                use ring::signature::{Ed25519KeyPair, KeyPair};
                let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
                let ed_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
                let raw_pub = ed_kp.public_key().as_ref();

                let ed_alg = der_wrap(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
                let mut pk_bits = Vec::with_capacity(33);
                pk_bits.push(0x00);
                pk_bits.extend_from_slice(raw_pub);
                let mut spki_inner = ed_alg.clone();
                spki_inner.extend_from_slice(&der_wrap(0x03, &pk_bits));
                let spki = der_wrap(0x30, &spki_inner);

                let empty_seq = der_wrap(0x30, &[]);
                let mut tbs_inner = Vec::new();
                tbs_inner.extend_from_slice(&der_wrap(0x02, &[0x01])); // serial
                tbs_inner.extend_from_slice(&ed_alg); // signature alg
                tbs_inner.extend_from_slice(&empty_seq); // issuer
                tbs_inner.extend_from_slice(&empty_seq); // validity
                tbs_inner.extend_from_slice(&empty_seq); // subject
                tbs_inner.extend_from_slice(&spki);
                let tbs = der_wrap(0x30, &tbs_inner);

                let mut sig_val = vec![0x00u8];
                if forge_mask_cert {
                    sig_val.extend_from_slice(&[0xABu8; 64]);
                } else {
                    let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &auth_key), raw_pub);
                    sig_val.extend_from_slice(mac.as_ref());
                }
                let mut cert_inner = tbs;
                cert_inner.extend_from_slice(&ed_alg);
                cert_inner.extend_from_slice(&der_wrap(0x03, &sig_val));
                let cert_der = der_wrap(0x30, &cert_inner);

                let mut cert_entry = Vec::with_capacity(5 + cert_der.len());
                cert_entry.extend_from_slice(&(cert_der.len() as u32).to_be_bytes()[1..4]);
                cert_entry.extend_from_slice(&cert_der);
                cert_entry.extend_from_slice(&[0x00, 0x00]); // cert extensions
                let mut cert_body = Vec::with_capacity(4 + cert_entry.len());
                cert_body.push(0x00); // req context
                cert_body.extend_from_slice(&(cert_entry.len() as u32).to_be_bytes()[1..4]);
                cert_body.extend_from_slice(&cert_entry);
                let mut cert_msg = Vec::with_capacity(4 + cert_body.len());
                cert_msg.push(0x0b);
                cert_msg.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..4]);
                cert_msg.extend_from_slice(&cert_body);
                transcript.extend_from_slice(&cert_msg);

                // CertificateVerify
                let th_cv = suite.hash_transcript(&transcript);
                let mut to_sign = vec![0x20u8; 64];
                to_sign.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                to_sign.extend_from_slice(&th_cv);
                let cv_sig = ed_kp.sign(&to_sign);
                let mut cv_body = Vec::with_capacity(4 + 64);
                cv_body.extend_from_slice(&0x0807u16.to_be_bytes());
                cv_body.extend_from_slice(&64u16.to_be_bytes());
                cv_body.extend_from_slice(cv_sig.as_ref());
                let mut cv_msg = Vec::with_capacity(4 + cv_body.len());
                cv_msg.push(0x0f);
                cv_msg.extend_from_slice(&(cv_body.len() as u32).to_be_bytes()[1..4]);
                cv_msg.extend_from_slice(&cv_body);
                transcript.extend_from_slice(&cv_msg);

                // Server Finished
                let s_fin_v = suite.verify_finished(&s_hs, &transcript);
                let mut s_fin_msg = Vec::with_capacity(4 + s_fin_v.len());
                s_fin_msg.push(0x14);
                s_fin_msg.extend_from_slice(&(s_fin_v.len() as u32).to_be_bytes()[1..4]);
                s_fin_msg.extend_from_slice(&s_fin_v);
                transcript.extend_from_slice(&s_fin_msg);

                let d_hs = suite.derive_secret(&hs_sec, b"derived", &[]);
                let master = suite.hkdf_extract(&d_hs, &zero_ikm);
                let c_ap = suite.derive_secret(&master, b"c ap traffic", &transcript);
                let s_ap = suite.derive_secret(&master, b"s ap traffic", &transcript);

                let mut hs_flight = BytesMut::new();
                let mut all_hs = Vec::new();
                all_hs.extend_from_slice(&ee);
                all_hs.extend_from_slice(&cert_msg);
                all_hs.extend_from_slice(&cv_msg);
                all_hs.extend_from_slice(&s_fin_msg);
                s_hs_c.seal_record(0x16, &all_hs, &mut hs_flight).unwrap();
                if tcp.write_all(&hs_flight).await.is_err() {
                    return;
                }

                // Read Client Finished
                loop {
                    let Ok((rh, mut rb)) = read_raw_tls_record(&mut tcp).await else { return };
                    if rh[0] == 0x14 {
                        continue;
                    }
                    let Ok((ct, pl)) = c_hs_c.open_record(&rh, &mut rb) else { return };
                    if ct == 0x16 && pl.first() == Some(&0x14) {
                        break;
                    }
                }

                let mut tls_srv = RealityTlsStream {
                    inner: tcp,
                    tx_cipher: RecordCipher::from_traffic_secret(suite, s_ap).unwrap(),
                    rx_cipher: RecordCipher::from_traffic_secret(suite, c_ap).unwrap(),
                    raw_rx: BytesMut::new(),
                    plain_rx: BytesMut::new(),
                    hs_rx: BytesMut::new(),
                    tx_buf: BytesMut::new(),
                    eof: false,
                    sent_close_notify: false,
                    rx_direct: Arc::new(AtomicBool::new(false)),
                };

                // Minimal VLESS v0 server handler forwarding to target TCP
                let mut vhdr = [0u8; 18];
                if tls_srv.read_exact(&mut vhdr).await.is_err() {
                    return;
                }
                if vhdr[0] != 0 || vhdr[1..17] != exp_uuid {
                    return;
                }
                let addons_len = vhdr[17] as usize;
                let mut addons = vec![0u8; addons_len];
                if addons_len > 0 && tls_srv.read_exact(&mut addons).await.is_err() {
                    return;
                }
                let mut cmd_port_atyp = [0u8; 4];
                if tls_srv.read_exact(&mut cmd_port_atyp).await.is_err() || cmd_port_atyp[0] != 0x01 {
                    return;
                }
                let port = u16::from_be_bytes([cmd_port_atyp[1], cmd_port_atyp[2]]);
                let target_sa = match cmd_port_atyp[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if tls_srv.read_exact(&mut ip).await.is_err() { return; }
                        SocketAddr::from((ip, port))
                    }
                    0x02 => {
                        let mut dl = [0u8; 1];
                        if tls_srv.read_exact(&mut dl).await.is_err() { return; }
                        let mut dom = vec![0u8; dl[0] as usize];
                        if tls_srv.read_exact(&mut dom).await.is_err() { return; }
                        // In test echo_addr is on 127.0.0.1:port
                        SocketAddr::from(([127, 0, 0, 1], port))
                    }
                    0x03 => {
                        let mut ip = [0u8; 16];
                        if tls_srv.read_exact(&mut ip).await.is_err() { return; }
                        SocketAddr::from((ip, port))
                    }
                    _ => return,
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect(target_sa).await else { return };
                if tls_srv.write_all(&[0x00, 0x00]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut tls_srv, &mut upstream).await;
            });
        }
    });

    (addr, pbk_b64, handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reality_tls_stream_rx_direct_flushes_raw_rx_and_passes_through_unencrypted() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let secret = vec![0x42u8; 32];
        let mut rtls = RealityTlsStream {
            inner: client_io,
            tx_cipher: RecordCipher::from_traffic_secret(Suite::Aes128GcmSha256, secret.clone()).unwrap(),
            rx_cipher: RecordCipher::from_traffic_secret(Suite::Aes128GcmSha256, secret).unwrap(),
            raw_rx: BytesMut::from(&b"BUFFERED_RAW:"[..]),
            plain_rx: BytesMut::from(&b"LAST_PLAIN:"[..]),
            hs_rx: BytesMut::new(),
            tx_buf: BytesMut::new(),
            eof: false,
            sent_close_notify: false,
            rx_direct: Arc::new(AtomicBool::new(false)),
        };
        let flag = rtls.rx_direct_flag();
        flag.store(true, Ordering::Release);

        server_io.write_all(b"LIVE_RAW").await.unwrap();
        server_io.shutdown().await.unwrap();

        let mut got = Vec::new();
        rtls.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"LAST_PLAIN:BUFFERED_RAW:LIVE_RAW");
    }
}
