use std::{
    collections::BTreeMap,
    fmt,
    num::NonZeroU32,
    sync::atomic::{Ordering, compiler_fence},
};

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};

pub const BACKUP_MAGIC: [u8; 8] = *b"FLITBAK1";
pub const BACKUP_FORMAT_VERSION: u8 = 1;
pub const BACKUP_DEFAULT_ITERATIONS: u32 = 600_000;
pub const BACKUP_MIN_ITERATIONS: u32 = 100_000;
pub const BACKUP_MAX_ITERATIONS: u32 = 5_000_000;
pub const BACKUP_SALT_LEN: usize = 32;
pub const BACKUP_NONCE_LEN: usize = 12;
pub const BACKUP_TAG_LEN: usize = 16;
pub const BACKUP_HEADER_LEN: usize = 8 + 1 + 4 + BACKUP_SALT_LEN + BACKUP_NONCE_LEN;

#[derive(Debug)]
pub enum BackupError {
    EmptyPassphrase,
    InvalidFormat,
    UnsupportedVersion(u8),
    InvalidIterations(u32),
    AuthenticationFailed,
    Serialization(String),
    InvalidBase64,
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPassphrase => write!(f, "backup passphrase must not be empty"),
            Self::InvalidFormat => write!(f, "invalid .flitbak archive format"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported .flitbak format version: {v}"),
            Self::InvalidIterations(n) => write!(f, "invalid PBKDF2 iteration count: {n}"),
            Self::AuthenticationFailed => {
                write!(f, "backup authentication failed (wrong passphrase or corrupted file)")
            }
            Self::Serialization(msg) => write!(f, "backup serialization error: {msg}"),
            Self::InvalidBase64 => write!(f, "invalid base64 payload"),
        }
    }
}

impl std::error::Error for BackupError {}

struct ZeroizeKey([u8; 32]);

impl Drop for ZeroizeKey {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlitBackupBundle {
    pub version: u32,
    pub created_unix: u64,
    pub vault_files: BTreeMap<String, Vec<u8>>,
    pub protection_policy: Option<Vec<u8>>,
    pub panel_state: BTreeMap<String, Vec<u8>>,
    pub admin_db: Option<Vec<u8>>,
}

pub fn seal_bundle(passphrase: &str, bundle: &FlitBackupBundle) -> Result<Vec<u8>, BackupError> {
    seal_bundle_with_iterations(passphrase, bundle, BACKUP_DEFAULT_ITERATIONS)
}

pub fn seal_bundle_with_iterations(
    passphrase: &str,
    bundle: &FlitBackupBundle,
    iterations: u32,
) -> Result<Vec<u8>, BackupError> {
    if passphrase.is_empty() {
        return Err(BackupError::EmptyPassphrase);
    }
    if !(BACKUP_MIN_ITERATIONS..=BACKUP_MAX_ITERATIONS).contains(&iterations) {
        return Err(BackupError::InvalidIterations(iterations));
    }

    let rng = SystemRandom::new();
    let mut salt = [0u8; BACKUP_SALT_LEN];
    let mut nonce_bytes = [0u8; BACKUP_NONCE_LEN];
    rng.fill(&mut salt).map_err(|_| BackupError::InvalidFormat)?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| BackupError::InvalidFormat)?;

    let mut key_buf = ZeroizeKey([0u8; 32]);
    let iter = NonZeroU32::new(iterations).ok_or(BackupError::InvalidIterations(iterations))?;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        &salt,
        passphrase.as_bytes(),
        &mut key_buf.0,
    );

    let mut header = Vec::with_capacity(BACKUP_HEADER_LEN);
    header.extend_from_slice(&BACKUP_MAGIC);
    header.push(BACKUP_FORMAT_VERSION);
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);
    debug_assert_eq!(header.len(), BACKUP_HEADER_LEN);

    let mut payload =
        serde_json::to_vec(bundle).map_err(|e| BackupError::Serialization(e.to_string()))?;

    let unbound = UnboundKey::new(&AES_256_GCM, &key_buf.0).map_err(|_| BackupError::InvalidFormat)?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    key.seal_in_place_append_tag(nonce, Aad::from(&header[..]), &mut payload)
        .map_err(|_| BackupError::InvalidFormat)?;

    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn open_bundle(passphrase: &str, raw: &[u8]) -> Result<FlitBackupBundle, BackupError> {
    if passphrase.is_empty() {
        return Err(BackupError::EmptyPassphrase);
    }
    if raw.len() < BACKUP_HEADER_LEN + BACKUP_TAG_LEN {
        return Err(BackupError::InvalidFormat);
    }
    let header = &raw[..BACKUP_HEADER_LEN];
    if header[..8] != BACKUP_MAGIC {
        return Err(BackupError::InvalidFormat);
    }
    let version = header[8];
    if version != BACKUP_FORMAT_VERSION {
        return Err(BackupError::UnsupportedVersion(version));
    }
    let iterations = u32::from_be_bytes(header[9..13].try_into().unwrap());
    if !(BACKUP_MIN_ITERATIONS..=BACKUP_MAX_ITERATIONS).contains(&iterations) {
        return Err(BackupError::InvalidIterations(iterations));
    }
    let salt = &header[13..13 + BACKUP_SALT_LEN];
    let nonce_bytes: [u8; BACKUP_NONCE_LEN] = header
        [13 + BACKUP_SALT_LEN..BACKUP_HEADER_LEN]
        .try_into()
        .unwrap();

    let mut key_buf = ZeroizeKey([0u8; 32]);
    let iter = NonZeroU32::new(iterations).ok_or(BackupError::InvalidIterations(iterations))?;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        salt,
        passphrase.as_bytes(),
        &mut key_buf.0,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &key_buf.0).map_err(|_| BackupError::InvalidFormat)?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut buf = raw[BACKUP_HEADER_LEN..].to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::from(header), &mut buf)
        .map_err(|_| BackupError::AuthenticationFailed)?;
    serde_json::from_slice(plaintext).map_err(|e| BackupError::Serialization(e.to_string()))
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode_b64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn decode_b64(input: &str) -> Result<Vec<u8>, BackupError> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if clean.len() % 4 != 0 {
        return Err(BackupError::InvalidBase64);
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (i, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = i + 1 == clean.len() / 4;
        let v0 = b64_val(chunk[0]).ok_or(BackupError::InvalidBase64)? as u32;
        let v1 = b64_val(chunk[1]).ok_or(BackupError::InvalidBase64)? as u32;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if pad2 && !pad3 {
            return Err(BackupError::InvalidBase64);
        }
        if (pad2 || pad3) && !is_last {
            return Err(BackupError::InvalidBase64);
        }
        let v2 = if pad2 {
            0
        } else {
            b64_val(chunk[2]).ok_or(BackupError::InvalidBase64)? as u32
        };
        let v3 = if pad3 {
            0
        } else {
            b64_val(chunk[3]).ok_or(BackupError::InvalidBase64)? as u32
        };
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_aad_integrity() {
        let mut vault_files = BTreeMap::new();
        vault_files.insert("config.dae".to_owned(), b"global {}".to_vec());
        let bundle = FlitBackupBundle {
            version: 1,
            created_unix: 1_700_000_000,
            vault_files,
            protection_policy: Some(br#"{"enabled":true}"#.to_vec()),
            panel_state: BTreeMap::new(),
            admin_db: None,
        };
        let sealed = seal_bundle("correct-horse-battery-staple", &bundle).unwrap();
        assert_eq!(&sealed[..8], &BACKUP_MAGIC);
        assert_eq!(sealed[8], BACKUP_FORMAT_VERSION);
        assert_eq!(
            u32::from_be_bytes(sealed[9..13].try_into().unwrap()),
            BACKUP_DEFAULT_ITERATIONS
        );

        let opened = open_bundle("correct-horse-battery-staple", &sealed).unwrap();
        assert_eq!(opened, bundle);

        assert!(matches!(
            open_bundle("wrong-pass", &sealed),
            Err(BackupError::AuthenticationFailed)
        ));

        // Flip header byte -> AAD check must fail.
        let mut tampered_hdr = sealed.clone();
        tampered_hdr[20] ^= 0x01;
        assert!(matches!(
            open_bundle("correct-horse-battery-staple", &tampered_hdr),
            Err(BackupError::AuthenticationFailed)
        ));

        // Flip empty passphrase / low iterations.
        assert!(matches!(
            seal_bundle("", &bundle),
            Err(BackupError::EmptyPassphrase)
        ));
        assert!(matches!(
            seal_bundle_with_iterations("secret", &bundle, 1000),
            Err(BackupError::InvalidIterations(1000))
        ));
    }

    #[test]
    fn base64_roundtrip() {
        for raw in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0, 255, 128, 64, 31, 7],
        ] {
            let enc = encode_b64(raw);
            let dec = decode_b64(&enc).unwrap();
            assert_eq!(dec, raw);
        }
        assert!(decode_b64("abc").is_err());
        assert!(decode_b64("ab=c").is_err());
    }
}
