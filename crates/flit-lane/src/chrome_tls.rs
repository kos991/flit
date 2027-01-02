//! Pure-Rust Chrome 131+ TLS 1.3 client (`t13d1516h2` JA4 with GREASE, extension shuffling,
//! ALPS, compress_certificate, ECH GREASE, and hybrid post-quantum `X25519MLKEM768`).
//!
//! Zero C/C++ dependencies: reuses `ring`, `sha2`, `libcrux-ml-kem`, `x25519-dalek`,
//! `rustls-webpki`, and `webpki-roots`.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{Result, anyhow, bail, ensure};
use bytes::{Buf, BytesMut};
use libcrux_ml_kem::mlkem768::{MlKem768Ciphertext, decapsulate, generate_key_pair};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use rustls_pki_types::{CertificateDer, ServerName, SignatureVerificationAlgorithm, UnixTime};
use sha2::{Digest, Sha256, Sha384};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use crate::config::FlitLaneNodeConfig;
use crate::legacy::ct_eq;

const MAX_TLS_PLAINTEXT: usize = 16 * 1024;
const TLS13_HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

const CHROME131_CIPHER_SUITES: [u16; 15] = [
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

const CHROME131_SIG_ALGS: [u16; 8] = [
    0x0403, // ecdsa_secp256r1_sha256
    0x0804, // rsa_pss_rsae_sha256
    0x0401, // rsa_pkcs1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0805, // rsa_pss_rsae_sha384
    0x0501, // rsa_pkcs1_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0601, // rsa_pkcs1_sha512
];

#[derive(Clone, Copy, Debug)]
enum Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    Chacha20Poly1305Sha256,
}

impl Suite {
    fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::Chacha20Poly1305Sha256),
            _ => None,
        }
    }

    fn aead_alg(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
            Self::Chacha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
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
            Self::Aes256GcmSha384 | Self::Chacha20Poly1305Sha256 => 32,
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
        let key = hmac::Key::new(alg, &actual_salt);
        hmac::sign(&key, ikm).as_ref().to_vec()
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
            counter = counter.checked_add(1).expect("hkdf counter overflow");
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

    fn open_record<'a>(
        &mut self,
        header: &[u8; 5],
        ciphertext: &'a mut [u8],
    ) -> io::Result<(u8, &'a [u8])> {
        let nonce = self.next_nonce();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(header), ciphertext)
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 record decrypt failed")
            })?;
        let pos = plain
            .iter()
            .rposition(|&b| b != 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty TLS 1.3 record"))?;
        Ok((plain[pos], &plain[..pos]))
    }
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn pick_grease(rng: &SystemRandom) -> Result<[u16; 6]> {
    let mut rnd = [0u8; 8];
    rng.fill(&mut rnd).map_err(|_| anyhow!("CSPRNG failed"))?;
    let mut out = [0u16; 6];
    for i in 0..6 {
        out[i] = GREASE_VALUES[usize::from(rnd[i] & 0x0f)];
    }
    // Keep leading and trailing GREASE extension types distinct per Chrome BoringSSL behavior.
    if out[0] == out[1] {
        out[1] = GREASE_VALUES[(usize::from(rnd[1] & 0x0f) + 1) & 0x0f];
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_chrome131_client_hello(
    sni_host: &str,
    client_random: &[u8; 32],
    legacy_sid: &[u8; 32],
    key_shares: &[(u16, &[u8])],
    include_grease_key_share: bool,
    hrr_cookie: Option<&[u8]>,
    rng: &SystemRandom,
) -> Result<Vec<u8>> {
    let g = pick_grease(rng)?;
    let grease_ext_lead = g[0];
    let grease_ext_tail = g[1];
    let grease_cs = g[2];
    let grease_grp = g[3];
    let grease_ks = g[4];
    let grease_ver = g[5];

    let mut interior: Vec<(u16, Vec<u8>)> = Vec::with_capacity(17);

    // 1. server_name (0x0000) when SNI is a domain name (not literal IP)
    let clean_sni = sni_host.trim().trim_matches(['[', ']']);
    if !clean_sni.is_empty() && clean_sni.parse::<IpAddr>().is_err() {
        let host = clean_sni.as_bytes();
        let mut sni = Vec::with_capacity(5 + host.len());
        sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni.push(0x00);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        interior.push((0x0000, sni));
    }

    // 2. extended_master_secret (0x0017)
    interior.push((0x0017, Vec::new()));

    // 3. renegotiation_info (0xff01)
    interior.push((0xff01, vec![0x00]));

    // 4. supported_groups (0x000a): GREASE + X25519MLKEM768 + X25519 + P-256 + P-384
    let mut grp_body = Vec::with_capacity(12);
    grp_body.extend_from_slice(&10u16.to_be_bytes());
    for grp in [grease_grp, 0x11ec, 0x001d, 0x0017, 0x0018] {
        grp_body.extend_from_slice(&grp.to_be_bytes());
    }
    interior.push((0x000a, grp_body));

    // 5. ec_point_formats (0x000b)
    interior.push((0x000b, vec![0x01, 0x00]));

    // 6. session_ticket (0x0023)
    interior.push((0x0023, Vec::new()));

    // 7. application_layer_protocol_negotiation (0x0010): ["h2", "http/1.1"]
    interior.push((
        0x0010,
        vec![
            0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ],
    ));

    // 8. status_request (0x0005)
    interior.push((0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]));

    // 9. signature_algorithms (0x000d)
    let mut sig_body = Vec::with_capacity(2 + CHROME131_SIG_ALGS.len() * 2);
    sig_body.extend_from_slice(&((CHROME131_SIG_ALGS.len() * 2) as u16).to_be_bytes());
    for sa in CHROME131_SIG_ALGS {
        sig_body.extend_from_slice(&sa.to_be_bytes());
    }
    interior.push((0x000d, sig_body));

    // 10. signed_certificate_timestamp (0x0012)
    interior.push((0x0012, Vec::new()));

    // 11. key_share (0x0033): optional GREASE (1B) + caller-supplied key_shares
    let mut shares = Vec::with_capacity(1264);
    if include_grease_key_share {
        shares.extend_from_slice(&grease_ks.to_be_bytes());
        shares.extend_from_slice(&1u16.to_be_bytes());
        shares.push(0x00);
    }
    for &(grp, pub_bytes) in key_shares {
        shares.extend_from_slice(&grp.to_be_bytes());
        shares.extend_from_slice(&(pub_bytes.len() as u16).to_be_bytes());
        shares.extend_from_slice(pub_bytes);
    }
    let mut ks_body = Vec::with_capacity(2 + shares.len());
    ks_body.extend_from_slice(&(shares.len() as u16).to_be_bytes());
    ks_body.extend_from_slice(&shares);
    interior.push((0x0033, ks_body));

    // Optional cookie (0x002c) echoed from HelloRetryRequest
    if let Some(cookie) = hrr_cookie {
        interior.push((0x002c, cookie.to_vec()));
    }

    // 12. psk_key_exchange_modes (0x002d)
    interior.push((0x002d, vec![0x01, 0x01]));

    // 13. supported_versions (0x002b): GREASE + TLS 1.3 + TLS 1.2
    let mut sv_body = Vec::with_capacity(7);
    sv_body.push(6);
    for v in [grease_ver, 0x0304, 0x0303] {
        sv_body.extend_from_slice(&v.to_be_bytes());
    }
    interior.push((0x002b, sv_body));

    // 14. compress_certificate (0x001b): brotli (0x0002)
    interior.push((0x001b, vec![0x02, 0x00, 0x02]));

    // 15. application_settings (0x44cd, ALPS): ["h2"]
    interior.push((0x44cd, vec![0x00, 0x03, 0x02, b'h', b'2']));

    // 16. encrypted_client_hello (0xfe0d) GREASE outer payload
    let mut ech_rand = [0u8; 1 + 32 + 144];
    rng.fill(&mut ech_rand)
        .map_err(|_| anyhow!("CSPRNG failed"))?;
    let mut ech_body = Vec::with_capacity(1 + 4 + 1 + 2 + 32 + 2 + 144);
    ech_body.push(0x00); // outer
    ech_body.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    ech_body.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    ech_body.push(ech_rand[0]); // config_id
    ech_body.extend_from_slice(&32u16.to_be_bytes());
    ech_body.extend_from_slice(&ech_rand[1..33]); // enc
    ech_body.extend_from_slice(&144u16.to_be_bytes());
    ech_body.extend_from_slice(&ech_rand[33..177]); // payload
    interior.push((0xfe0d, ech_body));

    // Fisher-Yates shuffle interior extensions using CSPRNG (Chrome 110+ extension permutation)
    let mut shuf = vec![0u8; interior.len()];
    rng.fill(&mut shuf).map_err(|_| anyhow!("CSPRNG failed"))?;
    for i in (1..interior.len()).rev() {
        let j = usize::from(shuf[i]) % (i + 1);
        interior.swap(i, j);
    }

    let mut exts = Vec::with_capacity(1792);
    push_ext(&mut exts, grease_ext_lead, &[]);
    for (et, body) in &interior {
        push_ext(&mut exts, *et, body);
    }
    push_ext(&mut exts, grease_ext_tail, &[0x00]);

    let cipher_count = 1 + CHROME131_CIPHER_SUITES.len();
    let body_len = 2 + 32 + 1 + 32 + 2 + cipher_count * 2 + 2 + 2 + exts.len();
    let mut ch = Vec::with_capacity(4 + body_len);
    ch.push(0x01); // ClientHello
    ch.extend_from_slice(&(body_len as u32).to_be_bytes()[1..4]);
    ch.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    ch.extend_from_slice(client_random);
    ch.push(32);
    ch.extend_from_slice(legacy_sid);
    ch.extend_from_slice(&((cipher_count * 2) as u16).to_be_bytes());
    ch.extend_from_slice(&grease_cs.to_be_bytes());
    for cs in CHROME131_CIPHER_SUITES {
        ch.extend_from_slice(&cs.to_be_bytes());
    }
    ch.extend_from_slice(&[0x01, 0x00]); // null compression
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);
    Ok(ch)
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

enum ServerHelloParsed {
    ServerHello {
        suite: Suite,
        group: u16,
        server_share: Vec<u8>,
    },
    HelloRetryRequest {
        suite: Suite,
        selected_group: u16,
        cookie: Option<Vec<u8>>,
    },
}

fn parse_server_hello(sh: &[u8]) -> Result<ServerHelloParsed> {
    ensure!(sh.len() >= 4 + 38, "ServerHello too short");
    ensure!(sh[0] == 0x02, "expected ServerHello (0x02), got {:#x}", sh[0]);
    let sh_len = ((sh[1] as usize) << 16) | ((sh[2] as usize) << 8) | (sh[3] as usize);
    ensure!(sh.len() == 4 + sh_len, "ServerHello length mismatch");
    let is_hrr = &sh[6..38] == TLS13_HRR_RANDOM.as_slice();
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
    let mut cookie = None;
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
            0x002c if is_hrr => {
                cookie = Some(eb.to_vec());
            }
            0x0033 => {
                if is_hrr {
                    ensure!(eb.len() == 2, "invalid HelloRetryRequest key_share len");
                    ks_group = Some(u16::from_be_bytes([eb[0], eb[1]]));
                } else {
                    ensure!(eb.len() >= 4, "short key_share in ServerHello");
                    let grp = u16::from_be_bytes([eb[0], eb[1]]);
                    let klen = u16::from_be_bytes([eb[2], eb[3]]) as usize;
                    ensure!(eb.len() == 4 + klen, "key_share length mismatch");
                    ks_group = Some(grp);
                    ks_bytes = eb[4..].to_vec();
                }
            }
            _ => {}
        }
    }
    ensure!(is_tls13, "ServerHello missing TLS 1.3 supported_versions");
    let grp = ks_group.ok_or_else(|| anyhow!("ServerHello missing key_share"))?;
    if is_hrr {
        Ok(ServerHelloParsed::HelloRetryRequest {
            suite,
            selected_group: grp,
            cookie,
        })
    } else {
        Ok(ServerHelloParsed::ServerHello {
            suite,
            group: grp,
            server_share: ks_bytes,
        })
    }
}

fn parse_certificate_chain<'a>(body: &'a [u8]) -> Result<Vec<CertificateDer<'a>>> {
    ensure!(body.len() >= 4, "short Certificate message");
    let ctx_len = body[0] as usize;
    ensure!(body.len() >= 1 + ctx_len + 3, "truncated Certificate list header");
    let list_start = 1 + ctx_len;
    let list_len = ((body[list_start] as usize) << 16)
        | ((body[list_start + 1] as usize) << 8)
        | (body[list_start + 2] as usize);
    let list_end = list_start + 3 + list_len;
    ensure!(body.len() >= list_end, "truncated Certificate list body");
    let mut cur = &body[list_start + 3..list_end];
    let mut certs = Vec::new();
    while !cur.is_empty() {
        ensure!(cur.len() >= 3, "truncated Certificate entry length");
        let clen = ((cur[0] as usize) << 16) | ((cur[1] as usize) << 8) | (cur[2] as usize);
        cur = &cur[3..];
        ensure!(cur.len() >= clen + 2, "truncated Certificate DER entry");
        certs.push(CertificateDer::from(&cur[..clen]));
        cur = &cur[clen..];
        let ext_len = u16::from_be_bytes([cur[0], cur[1]]) as usize;
        cur = &cur[2..];
        ensure!(cur.len() >= ext_len, "truncated Certificate entry extensions");
        cur = &cur[ext_len..];
    }
    ensure!(!certs.is_empty(), "server sent empty Certificate chain");
    Ok(certs)
}

fn verify_server_cert_chain(
    certs: &[CertificateDer<'_>],
    cfg: &FlitLaneNodeConfig,
    server_name: &ServerName<'_>,
) -> Result<()> {
    let leaf = &certs[0];
    if let Some(expected_pin) = cfg.pin_sha256 {
        let actual: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
        ensure!(
            ct_eq(&actual, &expected_pin),
            "certificate SHA-256 pin mismatch"
        );
        return Ok(());
    }
    if cfg.skip_cert_verify {
        return Ok(());
    }
    let end_entity = webpki::EndEntityCert::try_from(leaf)
        .map_err(|e| anyhow!("invalid server leaf certificate: {e:?}"))?;
    let intermediates = &certs[1..];
    end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            webpki_roots::TLS_SERVER_ROOTS,
            intermediates,
            UnixTime::now(),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| anyhow!("WebPKI certificate chain verification failed: {e:?}"))?;
    end_entity
        .verify_is_valid_for_subject_name(server_name)
        .map_err(|e| anyhow!("certificate hostname verification failed: {e:?}"))?;
    Ok(())
}

pub async fn connect_chrome_tls<S>(
    stream: S,
    cfg: &FlitLaneNodeConfig,
) -> Result<ChromeTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_chrome_tls_with_early_app_data(stream, cfg, &[]).await
}

/// Connects using the Chrome 131+ TLS 1.3 fingerprint, supports RFC 8446 `HelloRetryRequest`
/// (including `SECP256R1`), and optionally coalesces `early_app_data` as an independent
/// encrypted ApplicationData record inside the same TCP flight as `Client Finished`.
pub async fn connect_chrome_tls_with_early_app_data<S>(
    mut stream: S,
    cfg: &FlitLaneNodeConfig,
    early_app_data: &[u8],
) -> Result<ChromeTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let rng = SystemRandom::new();
    let mut client_random = [0u8; 32];
    let mut legacy_sid = [0u8; 32];
    let mut eph_priv = [0u8; 32];
    let mut pq_seed = [0u8; 64];
    rng.fill(&mut client_random)
        .map_err(|_| anyhow!("CSPRNG failed"))?;
    rng.fill(&mut legacy_sid)
        .map_err(|_| anyhow!("CSPRNG failed"))?;
    rng.fill(&mut eph_priv)
        .map_err(|_| anyhow!("CSPRNG failed"))?;
    rng.fill(&mut pq_seed)
        .map_err(|_| anyhow!("CSPRNG failed"))?;

    let x_sec = X25519Secret::from(eph_priv);
    let x_pub = X25519Public::from(&x_sec);
    let pq_kp = generate_key_pair(pq_seed);
    let mut hybrid_share = Vec::with_capacity(1184 + 32);
    hybrid_share.extend_from_slice(pq_kp.public_key().as_ref());
    hybrid_share.extend_from_slice(x_pub.as_bytes());
    let mut p256_priv: Option<EphemeralPrivateKey> = None;

    let sni_clean = cfg.sni.trim().trim_matches(['[', ']']).to_string();
    let server_name = ServerName::try_from(sni_clean.clone())
        .map_err(|_| anyhow!("invalid TLS ServerName '{sni_clean}'"))?;

    let ch_msg = build_chrome131_client_hello(
        &sni_clean,
        &client_random,
        &legacy_sid,
        &[(0x11ec, &hybrid_share), (0x001d, x_pub.as_bytes())],
        true,
        None,
        &rng,
    )?;

    let mut rec_out = Vec::with_capacity(5 + ch_msg.len());
    rec_out.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec_out.extend_from_slice(&(ch_msg.len() as u16).to_be_bytes());
    rec_out.extend_from_slice(&ch_msg);
    stream.write_all(&rec_out).await?;
    stream.flush().await?;

    let mut transcript = Vec::with_capacity(8192);
    transcript.extend_from_slice(&ch_msg);

    let read_sh = async |s: &mut S| -> Result<Vec<u8>> {
        loop {
            let (hdr, body) = read_raw_tls_record(s).await?;
            if hdr[0] == 0x14 {
                continue;
            }
            ensure!(
                hdr[0] == 0x16,
                "expected TLS Handshake ServerHello, got {:#x}",
                hdr[0]
            );
            return Ok(body);
        }
    };

    let sh_body = read_sh(&mut stream).await?;
    let (suite, grp, srv_share) = match parse_server_hello(&sh_body)? {
        ServerHelloParsed::ServerHello {
            suite,
            group,
            server_share,
        } => {
            transcript.extend_from_slice(&sh_body);
            (suite, group, server_share)
        }
        ServerHelloParsed::HelloRetryRequest {
            suite: hrr_suite,
            selected_group,
            cookie,
        } => {
            // RFC 8446 §4.4.1: replace CH1 in transcript with synthetic message_hash(CH1)
            let ch1_hash = hrr_suite.hash_transcript(&ch_msg);
            transcript.clear();
            transcript.push(0xfe);
            transcript.extend_from_slice(&[0x00, 0x00, ch1_hash.len() as u8]);
            transcript.extend_from_slice(&ch1_hash);
            transcript.extend_from_slice(&sh_body);

            let retry_share_bytes: Vec<u8> = match selected_group {
                0x11ec => hybrid_share.clone(),
                0x001d => x_pub.as_bytes().to_vec(),
                0x0017 => {
                    let priv_k = EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
                        .map_err(|_| anyhow!("P-256 ephemeral keygen failed"))?;
                    let pub_k = priv_k
                        .compute_public_key()
                        .map_err(|_| anyhow!("P-256 public key derivation failed"))?;
                    let bytes = pub_k.as_ref().to_vec();
                    p256_priv = Some(priv_k);
                    bytes
                }
                other => bail!("HelloRetryRequest selected unsupported group {other:#06x}"),
            };

            let ch2_msg = build_chrome131_client_hello(
                &sni_clean,
                &client_random,
                &legacy_sid,
                &[(selected_group, retry_share_bytes.as_slice())],
                false,
                cookie.as_deref(),
                &rng,
            )?;

            let mut ch2_flight = Vec::with_capacity(6 + 5 + ch2_msg.len());
            ch2_flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
            ch2_flight.extend_from_slice(&[0x16, 0x03, 0x03]);
            ch2_flight.extend_from_slice(&(ch2_msg.len() as u16).to_be_bytes());
            ch2_flight.extend_from_slice(&ch2_msg);
            stream.write_all(&ch2_flight).await?;
            stream.flush().await?;
            transcript.extend_from_slice(&ch2_msg);

            let sh2_body = read_sh(&mut stream).await?;
            match parse_server_hello(&sh2_body)? {
                ServerHelloParsed::ServerHello {
                    suite: s2,
                    group: g2,
                    server_share,
                } => {
                    ensure!(
                        s2.aead_alg() == hrr_suite.aead_alg() && s2.hash_len() == hrr_suite.hash_len(),
                        "ServerHello2 cipher suite mismatch after HelloRetryRequest"
                    );
                    ensure!(
                        g2 == selected_group,
                        "ServerHello2 key_share group {g2:#06x} != HRR selected_group {selected_group:#06x}"
                    );
                    transcript.extend_from_slice(&sh2_body);
                    (s2, g2, server_share)
                }
                ServerHelloParsed::HelloRetryRequest { .. } => {
                    bail!("server sent second HelloRetryRequest")
                }
            }
        }
    };

    let ecdhe_secret: Vec<u8> = match grp {
        0x0017 => {
            let priv_k = p256_priv
                .take()
                .ok_or_else(|| anyhow!("ServerHello selected P-256 without HRR"))?;
            let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &srv_share);
            agreement::agree_ephemeral(priv_k, &peer, |k| k.to_vec())
                .map_err(|_| anyhow!("P-256 ECDHE key agreement failed"))?
        }
        0x001d => {
            let peer_bytes: [u8; 32] = srv_share
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("invalid X25519 server share"))?;
            let sh = x_sec.diffie_hellman(&X25519Public::from(peer_bytes));
            ensure!(
                !sh.as_bytes().iter().all(|&b| b == 0),
                "invalid zero X25519 shared secret"
            );
            sh.as_bytes().to_vec()
        }
        0x11ec => {
            ensure!(
                srv_share.len() == 1088 + 32,
                "invalid X25519MLKEM768 server share length"
            );
            let ct = MlKem768Ciphertext::try_from(&srv_share[..1088])
                .map_err(|_| anyhow!("invalid MLKEM768 ciphertext"))?;
            let pq_ss = decapsulate(pq_kp.private_key(), &ct);
            let peer_x: [u8; 32] = srv_share[1088..1120].try_into().unwrap();
            let cl_ss = x_sec.diffie_hellman(&X25519Public::from(peer_x));
            ensure!(
                !cl_ss.as_bytes().iter().all(|&b| b == 0),
                "invalid zero X25519 shared secret"
            );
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

    let mut hs_buf = BytesMut::with_capacity(8192);
    let mut got_ee = false;
    let mut leaf_cert_der: Option<CertificateDer<'static>> = None;
    let mut got_cv = false;
    let mut got_fin = false;

    while !got_fin {
        while hs_buf.len() >= 4 {
            let msg_type = hs_buf[0];
            let msg_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            ensure!(msg_len <= 128 * 1024, "handshake message too large");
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
                    ensure!(got_ee && leaf_cert_der.is_none(), "unexpected Certificate order");
                    let chain = parse_certificate_chain(body)?;
                    verify_server_cert_chain(&chain, cfg, &server_name)?;
                    leaf_cert_der = Some(chain[0].clone().into_owned());
                    transcript.extend_from_slice(&msg);
                }
                0x0f => {
                    let leaf = leaf_cert_der
                        .as_ref()
                        .ok_or_else(|| anyhow!("CertificateVerify before Certificate"))?;
                    ensure!(!got_cv && body.len() >= 4, "invalid CertificateVerify");
                    let scheme_u16 = u16::from_be_bytes([body[0], body[1]]);
                    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                    ensure!(body.len() == 4 + sig_len, "CertificateVerify length mismatch");
                    let th = suite.hash_transcript(&transcript);
                    let mut signed = Vec::with_capacity(64 + 33 + 1 + th.len());
                    signed.resize(64, 0x20);
                    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                    signed.extend_from_slice(&th);
                    let alg: &dyn SignatureVerificationAlgorithm = match scheme_u16 {
                        0x0403 => webpki::ring::ECDSA_P256_SHA256,
                        0x0503 => webpki::ring::ECDSA_P384_SHA384,
                        0x0804 => webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                        0x0805 => webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
                        0x0806 => webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
                        0x0807 => webpki::ring::ED25519,
                        other => bail!("unsupported TLS 1.3 CertificateVerify scheme {other:#06x}"),
                    };
                    let ee = webpki::EndEntityCert::try_from(leaf)
                        .map_err(|e| anyhow!("invalid leaf cert for CertificateVerify: {e:?}"))?;
                    ee.verify_signature(alg, &signed, &body[4..])
                        .map_err(|e| anyhow!("TLS 1.3 CertificateVerify failed: {e:?}"))?;
                    got_cv = true;
                    transcript.extend_from_slice(&msg);
                }
                0x14 => {
                    ensure!(got_cv, "Server Finished before CertificateVerify");
                    let expected = suite.verify_finished(&s_hs_secret, &transcript);
                    ensure!(ct_eq(&expected, body), "Server Finished MAC mismatch");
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
        ensure!(
            hdr[0] == 0x17,
            "expected encrypted TLS 1.3 handshake record, got {:#x}",
            hdr[0]
        );
        let (ctype, plain) = s_hs_cipher.open_record(&hdr, &mut rec)?;
        ensure!(
            ctype == 0x16,
            "expected inner handshake content type 0x16, got {ctype:#x}"
        );
        hs_buf.extend_from_slice(plain);
    }

    // Derive Application Traffic Secrets at Server Finished boundary
    let derived_hs = suite.derive_secret(&handshake_secret, b"derived", &[]);
    let master_secret = suite.hkdf_extract(&derived_hs, &zero_ikm);
    let c_ap_secret = suite.derive_secret(&master_secret, b"c ap traffic", &transcript);
    let s_ap_secret = suite.derive_secret(&master_secret, b"s ap traffic", &transcript);

    let mut tx_cipher = RecordCipher::from_traffic_secret(suite, c_ap_secret)?;
    let rx_cipher = RecordCipher::from_traffic_secret(suite, s_ap_secret)?;

    // Send dummy ChangeCipherSpec + encrypted Client Finished (+ optional coalesced early app record)
    let c_fin_verify = suite.verify_finished(&c_hs_secret, &transcript);
    let mut c_fin_msg = Vec::with_capacity(4 + c_fin_verify.len());
    c_fin_msg.push(0x14);
    c_fin_msg.extend_from_slice(&(c_fin_verify.len() as u32).to_be_bytes()[1..4]);
    c_fin_msg.extend_from_slice(&c_fin_verify);

    let mut out_flight = BytesMut::with_capacity(128 + early_app_data.len() + 32);
    out_flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    c_hs_cipher.seal_record(0x16, &c_fin_msg, &mut out_flight)?;
    for chunk in early_app_data.chunks(MAX_TLS_PLAINTEXT) {
        tx_cipher.seal_record(0x17, chunk, &mut out_flight)?;
    }
    stream.write_all(&out_flight).await?;
    stream.flush().await?;

    Ok(ChromeTlsStream {
        inner: stream,
        tx_cipher,
        rx_cipher,
        raw_rx: BytesMut::with_capacity(32768),
        plain_rx: BytesMut::with_capacity(32768),
        hs_rx: hs_buf,
        tx_buf: BytesMut::with_capacity(32768),
        eof: false,
        sent_close_notify: false,
    })
}

pub struct ChromeTlsStream<S> {
    inner: S,
    tx_cipher: RecordCipher,
    rx_cipher: RecordCipher,
    raw_rx: BytesMut,
    plain_rx: BytesMut,
    hs_rx: BytesMut,
    tx_buf: BytesMut,
    eof: bool,
    sent_close_notify: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ChromeTlsStream<S> {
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 record overflow",
            ));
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ChromeTlsStream<S> {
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ChromeTlsStream<S> {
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
        this.tx_cipher
            .seal_record(0x17, &buf[..n], &mut this.tx_buf)?;
        if let Poll::Ready(Err(e)) = this.poll_drain_tx(cx) {
            return Poll::Ready(Err(e));
        }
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
