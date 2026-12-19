use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{Ordering, compiler_fence},
};

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, KeyType, Salt},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};

pub const VAULT_MAGIC: [u8; 8] = *b"FLITVLT1";
pub const VAULT_VERSION: u16 = 1;
pub const VAULT_FLAGS: u16 = 0;
pub const VAULT_SALT_LEN: usize = 32;
pub const VAULT_NONCE_LEN: usize = 12;
pub const VAULT_TAG_LEN: usize = 16;
pub const VAULT_HEADER_LEN: usize = 8 + 2 + 2 + VAULT_SALT_LEN + VAULT_NONCE_LEN;
const VAULT_SCHEMA_VERSION: u32 = 1;
const VAULT_HKDF_INFO: &[u8] = b"flit-vault-v1";

#[derive(Debug)]
pub enum VaultError {
    Io(std::io::Error),
    MissingMachineId,
    InvalidFormat,
    AuthenticationFailed,
    Serialization(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "vault io error: {err}"),
            Self::MissingMachineId => write!(f, "host machine-id is missing or empty"),
            Self::InvalidFormat => write!(f, "invalid vault frame format"),
            Self::AuthenticationFailed => write!(f, "vault authentication failed"),
            Self::Serialization(msg) => write!(f, "vault serialization error: {msg}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<std::io::Error> for VaultError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

struct ZeroizeOnDrop(Vec<u8>);

impl ZeroizeOnDrop {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizeOnDrop {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

struct Aes256KeyType;

impl KeyType for Aes256KeyType {
    fn len(&self) -> usize {
        AES_256_GCM.key_len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPayload {
    pub schema_version: u32,
    pub revision: u64,
    pub files: BTreeMap<String, Vec<u8>>,
}

pub struct Vault {
    vault_path: PathBuf,
    lock_path: PathBuf,
    last_good_path: PathBuf,
    root_material: ZeroizeOnDrop,
}

impl Vault {
    pub fn open_at(
        vault_path: &Path,
        lock_path: &Path,
        root_material: &[u8],
    ) -> Result<Self, VaultError> {
        let mut last_good = vault_path.as_os_str().to_os_string();
        last_good.push(".last_good");
        Ok(Self {
            vault_path: vault_path.to_path_buf(),
            lock_path: lock_path.to_path_buf(),
            last_good_path: PathBuf::from(last_good),
            root_material: ZeroizeOnDrop(root_material.to_vec()),
        })
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    pub fn last_good_path(&self) -> &Path {
        &self.last_good_path
    }

    pub fn read_with_machine_id(&self, machine_id: &[u8]) -> Result<VaultPayload, VaultError> {
        let mid = normalize_machine_id(machine_id)?;
        let _lock = self.acquire_lock()?;
        self.read_unlocked(&self.vault_path, mid)
    }

    pub fn seal_with_machine_id(
        &self,
        machine_id: &[u8],
        files: BTreeMap<String, Vec<u8>>,
        mark_last_good: bool,
    ) -> Result<u64, VaultError> {
        let mid = normalize_machine_id(machine_id)?;
        let _lock = self.acquire_lock()?;
        let next_revision = match self.read_unlocked(&self.vault_path, mid) {
            Ok(existing) => existing.revision.checked_add(1).unwrap_or(existing.revision),
            Err(VaultError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => 1,
            Err(err) => return Err(err),
        };
        let payload = VaultPayload {
            schema_version: VAULT_SCHEMA_VERSION,
            revision: next_revision,
            files,
        };
        let frame = self.encrypt_payload(&payload, mid)?;
        atomic_write_private(&self.vault_path, &frame)?;
        if mark_last_good {
            let lg_frame = self.encrypt_payload(&payload, mid)?;
            atomic_write_private(&self.last_good_path, &lg_frame)?;
        }
        Ok(next_revision)
    }

    pub fn restore_last_good(&self, machine_id: &[u8]) -> Result<VaultPayload, VaultError> {
        let mid = normalize_machine_id(machine_id)?;
        let _lock = self.acquire_lock()?;
        let payload = self.read_unlocked(&self.last_good_path, mid)?;
        let frame = self.encrypt_payload(&payload, mid)?;
        atomic_write_private(&self.vault_path, &frame)?;
        Ok(payload)
    }

    fn read_unlocked(&self, path: &Path, mid: &[u8]) -> Result<VaultPayload, VaultError> {
        let raw = fs::read(path)?;
        self.decrypt_frame(&raw, mid)
    }

    fn derive_key(&self, salt: &[u8], mid: &[u8]) -> Result<LessSafeKey, VaultError> {
        let mut ikm = Vec::with_capacity(self.root_material.as_slice().len() + mid.len());
        ikm.extend_from_slice(self.root_material.as_slice());
        ikm.extend_from_slice(mid);
        let ikm_guard = ZeroizeOnDrop(ikm);

        let prk = Salt::new(HKDF_SHA256, salt).extract(ikm_guard.as_slice());
        let okm = prk
            .expand(&[VAULT_HKDF_INFO], Aes256KeyType)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let mut key_bytes = [0u8; 32];
        okm.fill(&mut key_bytes)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| VaultError::AuthenticationFailed);
        zeroize_slice(&mut key_bytes);
        Ok(LessSafeKey::new(unbound?))
    }

    fn encrypt_payload(&self, payload: &VaultPayload, mid: &[u8]) -> Result<Vec<u8>, VaultError> {
        let rng = SystemRandom::new();
        let mut salt = [0u8; VAULT_SALT_LEN];
        let mut nonce_bytes = [0u8; VAULT_NONCE_LEN];
        rng.fill(&mut salt)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        rng.fill(&mut nonce_bytes)
            .map_err(|_| VaultError::AuthenticationFailed)?;

        let mut header = [0u8; VAULT_HEADER_LEN];
        header[0..8].copy_from_slice(&VAULT_MAGIC);
        header[8..10].copy_from_slice(&VAULT_VERSION.to_le_bytes());
        header[10..12].copy_from_slice(&VAULT_FLAGS.to_le_bytes());
        header[12..44].copy_from_slice(&salt);
        header[44..56].copy_from_slice(&nonce_bytes);

        let key = self.derive_key(&salt, mid)?;
        let mut buf = serde_json::to_vec(payload)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        key.seal_in_place_append_tag(nonce, Aad::from(&header), &mut buf)
            .map_err(|_| VaultError::AuthenticationFailed)?;

        let mut frame = Vec::with_capacity(VAULT_HEADER_LEN + buf.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&buf);
        Ok(frame)
    }

    fn decrypt_frame(&self, raw: &[u8], mid: &[u8]) -> Result<VaultPayload, VaultError> {
        if raw.len() < VAULT_HEADER_LEN + VAULT_TAG_LEN {
            return Err(VaultError::InvalidFormat);
        }
        let header = &raw[..VAULT_HEADER_LEN];
        if &header[0..8] != &VAULT_MAGIC {
            return Err(VaultError::InvalidFormat);
        }
        let version = u16::from_le_bytes([header[8], header[9]]);
        let flags = u16::from_le_bytes([header[10], header[11]]);
        if version != VAULT_VERSION || flags != VAULT_FLAGS {
            return Err(VaultError::InvalidFormat);
        }
        let salt = &header[12..44];
        let mut nonce_bytes = [0u8; VAULT_NONCE_LEN];
        nonce_bytes.copy_from_slice(&header[44..56]);

        let key = self.derive_key(salt, mid)?;
        let mut buf = raw[VAULT_HEADER_LEN..].to_vec();
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let plaintext = key
            .open_in_place(nonce, Aad::from(header), &mut buf)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let parsed = serde_json::from_slice::<VaultPayload>(plaintext)
            .map_err(|err| VaultError::Serialization(err.to_string()));
        zeroize_slice(&mut buf);
        parsed
    }

    fn acquire_lock(&self) -> Result<File, VaultError> {
        if let Some(parent) = self.lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_private_dir(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&self.lock_path)?;
        file.lock()?;
        Ok(file)
    }
}

fn normalize_machine_id(raw: &[u8]) -> Result<&[u8], VaultError> {
    let mut start = 0;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if start == end {
        return Err(VaultError::MissingMachineId);
    }
    Ok(&raw[start..end])
}

pub fn host_machine_id() -> Result<Vec<u8>, VaultError> {
    const MACHINE_ID: &str = "/etc/machine-id";
    if let Some(id) = read_non_empty_id(Path::new(MACHINE_ID)) {
        return Ok(id);
    }
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } == 0 {
            let _ = std::process::Command::new("systemd-machine-id-setup").status();
            if let Some(id) = read_non_empty_id(Path::new(MACHINE_ID)) {
                return Ok(id);
            }
        }
    }
    for fallback in [
        "/var/lib/dbus/machine-id",
        "/sys/class/dmi/id/product_uuid",
    ] {
        if let Some(id) = read_non_empty_id(Path::new(fallback)) {
            return Ok(id);
        }
    }
    Err(VaultError::MissingMachineId)
}

fn read_non_empty_id(path: &Path) -> Option<Vec<u8>> {
    let data = fs::read(path).ok()?;
    let trimmed = normalize_machine_id(&data).ok()?;
    Some(trimmed.to_vec())
}

fn ensure_private_dir(dir: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        if !dir.exists() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let mut staged = tempfile::Builder::new()
        .prefix(".vault-")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    staged.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    staged.as_file().sync_all()?;
    staged
        .persist(path)
        .map_err(|err| VaultError::Io(err.error))?;
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_read_roundtrip_increments_revision_and_rotates_salt_nonce() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.bin");
        let lock_path = dir.path().join("vault.lock");
        let vault = Vault::open_at(&vault_path, &lock_path, b"test-root-material-32-bytes-0001")
            .unwrap();
        let mid = b"0123456789abcdef0123456789abcdef";

        let mut files = BTreeMap::new();
        files.insert("config.dae".to_owned(), b"global { log_level: info }\n".to_vec());
        let rev1 = vault.seal_with_machine_id(mid, files.clone(), true).unwrap();
        assert_eq!(rev1, 1);

        let raw1 = fs::read(&vault_path).unwrap();
        assert!(raw1.len() > VAULT_HEADER_LEN + VAULT_TAG_LEN);
        assert_eq!(&raw1[0..8], &VAULT_MAGIC);
        assert_eq!(u16::from_le_bytes([raw1[8], raw1[9]]), VAULT_VERSION);
        assert_eq!(u16::from_le_bytes([raw1[10], raw1[11]]), 0);
        let salt1 = raw1[12..44].to_vec();
        let nonce1 = raw1[44..56].to_vec();

        let loaded1 = vault.read_with_machine_id(mid).unwrap();
        assert_eq!(loaded1.schema_version, 1);
        assert_eq!(loaded1.revision, 1);
        assert_eq!(loaded1.files, files);

        files.insert("link-profile".to_owned(), b"de-gwd\n".to_vec());
        let rev2 = vault.seal_with_machine_id(mid, files.clone(), false).unwrap();
        assert_eq!(rev2, 2);

        let raw2 = fs::read(&vault_path).unwrap();
        let salt2 = raw2[12..44].to_vec();
        let nonce2 = raw2[44..56].to_vec();
        assert_ne!(salt1, salt2);
        assert_ne!(nonce1, nonce2);

        let loaded2 = vault.read_with_machine_id(mid).unwrap();
        assert_eq!(loaded2.revision, 2);
        assert_eq!(loaded2.files, files);
    }

    #[test]
    fn tampered_or_wrong_machine_id_fails_without_overwriting_and_recovers_last_good() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.bin");
        let lock_path = dir.path().join("vault.lock");
        let vault = Vault::open_at(&vault_path, &lock_path, b"test-root-material-32-bytes-0002")
            .unwrap();
        let mid = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        let mut good_files = BTreeMap::new();
        good_files.insert("config.dae".to_owned(), b"good".to_vec());
        vault.seal_with_machine_id(mid, good_files.clone(), true).unwrap();

        let mut next_files = good_files.clone();
        next_files.insert("config.dae".to_owned(), b"bad-draft".to_vec());
        vault.seal_with_machine_id(mid, next_files, false).unwrap();

        // Wrong machine-id must fail authentication without altering vault.bin.
        let before = fs::read(&vault_path).unwrap();
        assert!(matches!(
            vault.read_with_machine_id(b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            Err(VaultError::AuthenticationFailed)
        ));
        assert_eq!(fs::read(&vault_path).unwrap(), before);

        // Tampered ciphertext byte must fail authentication without altering vault.bin.
        let mut tampered = before.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        fs::write(&vault_path, &tampered).unwrap();
        assert!(matches!(
            vault.read_with_machine_id(mid),
            Err(VaultError::AuthenticationFailed)
        ));
        assert_eq!(fs::read(&vault_path).unwrap(), tampered);

        // Tampered header byte (AAD mismatch) also fails authentication.
        let mut hdr_tampered = before;
        hdr_tampered[10] ^= 0x01;
        fs::write(&vault_path, &hdr_tampered).unwrap();
        assert!(matches!(
            vault.read_with_machine_id(mid),
            Err(VaultError::InvalidFormat)
        ));

        // Restoring last_good recovers the previously verified payload.
        let recovered = vault.restore_last_good(mid).unwrap();
        assert_eq!(recovered.revision, 1);
        assert_eq!(recovered.files, good_files);
        assert_eq!(vault.read_with_machine_id(mid).unwrap().files, good_files);
    }

    #[test]
    fn empty_machine_id_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::open_at(
            &dir.path().join("vault.bin"),
            &dir.path().join("vault.lock"),
            b"root-key",
        )
        .unwrap();
        assert!(matches!(
            vault.seal_with_machine_id(b"", BTreeMap::new(), false),
            Err(VaultError::MissingMachineId)
        ));
        assert!(matches!(
            vault.read_with_machine_id(b"   \n"),
            Err(VaultError::MissingMachineId)
        ));
    }
}
