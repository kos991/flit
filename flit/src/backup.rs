use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Component as PathComponent, Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use flit_config::backup::{FlitBackupBundle, open_bundle, seal_bundle};
use flit_config::vault::{Vault, host_machine_id};
use serde::{Deserialize, Serialize};

use crate::obf::{assets::OBF_ROOT_MATERIAL, decode_zeroizing};

pub const PANEL_STATE_FILES: &[&str] = &[
    "ui-meta.json",
    "device-aliases.json",
    "adblock-subs.json",
    "dns-prefs.json",
];

const PROTECTION_POLICY_FILE: &str = "protection-policy.json";
const ADMIN_DB_FILE: &str = "flit.db";

#[derive(Debug, Clone)]
pub struct BackupPaths {
    pub runtime_dir: PathBuf,
    pub vault_path: PathBuf,
    pub vault_lock_path: PathBuf,
    pub state_dir: PathBuf,
    pub panel_state_dir: PathBuf,
}

impl BackupPaths {
    pub fn system_default() -> Self {
        Self {
            runtime_dir: PathBuf::from("/run/flit/runtime"),
            vault_path: PathBuf::from("/var/lib/flit/vault.bin"),
            vault_lock_path: PathBuf::from("/var/lib/flit/vault.lock"),
            state_dir: PathBuf::from("/var/lib/flit/state"),
            panel_state_dir: PathBuf::from("/var/lib/flit-panel"),
        }
    }

    pub fn is_system_default(&self) -> bool {
        self.vault_path == Path::new("/var/lib/flit/vault.bin")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOutcome {
    pub vault_files_restored: usize,
    pub panel_files_restored: usize,
    pub admin_db_restored: bool,
}

fn is_safe_relative_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return false;
    }
    let path = Path::new(rel);
    !path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, PathComponent::Normal(_)))
}

fn ensure_no_symlink_under(root: &Path, rel: &str) -> Result<PathBuf> {
    ensure!(is_safe_relative_path(rel), "unsafe backup path: {rel}");
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        let PathComponent::Normal(seg) = comp else {
            bail!("unsafe backup path component: {rel}");
        };
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            ensure!(
                !meta.file_type().is_symlink(),
                "symlink forbidden in restore path: {rel}"
            );
        }
    }
    Ok(cur)
}

fn atomic_write_private(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest.parent().context("missing destination parent")?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dest).map_err(|e| e.error)?;
    Ok(())
}

fn collect_dir_files(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_dir_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
            if is_safe_relative_path(&rel) {
                out.insert(rel, fs::read(&path)?);
            }
        }
    }
    Ok(())
}

fn collect_vault_files(paths: &BackupPaths) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    collect_dir_files(&paths.runtime_dir, &paths.runtime_dir, &mut files)?;
    if !files.is_empty() {
        return Ok(files);
    }
    if paths.vault_path.is_file() {
        let root_key = decode_zeroizing(OBF_ROOT_MATERIAL);
        let mid = host_machine_id().context("resolve host machine-id")?;
        let vault = Vault::open_at(&paths.vault_path, &paths.vault_lock_path, root_key.as_bytes())?;
        let payload = vault
            .read_with_machine_id(&mid)
            .context("unseal vault for backup")?;
        return Ok(payload.files);
    }
    Ok(files)
}

pub fn export_encrypted_bytes(
    passphrase: &str,
    include_admin_db: bool,
    paths: &BackupPaths,
) -> Result<Vec<u8>> {
    ensure!(!passphrase.is_empty(), "backup passphrase must not be empty");
    let vault_files = collect_vault_files(paths)?;
    let policy_path = paths.state_dir.join(PROTECTION_POLICY_FILE);
    let protection_policy = if policy_path.is_file() {
        Some(fs::read(&policy_path)?)
    } else {
        None
    };

    let mut panel_state = BTreeMap::new();
    for name in PANEL_STATE_FILES {
        let p = paths.panel_state_dir.join(name);
        if p.is_file() {
            panel_state.insert((*name).to_owned(), fs::read(&p)?);
        }
    }

    let admin_db = if include_admin_db {
        let db_path = paths.state_dir.join(ADMIN_DB_FILE);
        if db_path.is_file() {
            Some(fs::read(&db_path)?)
        } else {
            None
        }
    } else {
        None
    };

    let created_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let bundle = FlitBackupBundle {
        version: 1,
        created_unix,
        vault_files,
        protection_policy,
        panel_state,
        admin_db,
    };
    seal_bundle(passphrase, &bundle).map_err(|e| anyhow::anyhow!("{e}"))
}

pub fn export_encrypted(
    passphrase: &str,
    include_admin_db: bool,
    paths: &BackupPaths,
    out_file: &Path,
) -> Result<()> {
    let raw = export_encrypted_bytes(passphrase, include_admin_db, paths)?;
    atomic_write_private(out_file, &raw)
}

pub fn import_encrypted_bytes(
    passphrase: &str,
    paths: &BackupPaths,
    raw: &[u8],
) -> Result<ImportOutcome> {
    let bundle = open_bundle(passphrase, raw).map_err(|e| anyhow::anyhow!("{e}"))?;

    // Validate ALL paths before writing anything to disk.
    for rel in bundle.vault_files.keys() {
        let _ = ensure_no_symlink_under(&paths.runtime_dir, rel)?;
    }
    for name in bundle.panel_state.keys() {
        ensure!(
            PANEL_STATE_FILES.contains(&name.as_str()),
            "forbidden panel state file in backup: {name}"
        );
        let _ = ensure_no_symlink_under(&paths.panel_state_dir, name)?;
    }
    if bundle.protection_policy.is_some() {
        let _ = ensure_no_symlink_under(&paths.state_dir, PROTECTION_POLICY_FILE)?;
    }
    if bundle.admin_db.is_some() {
        let _ = ensure_no_symlink_under(&paths.state_dir, ADMIN_DB_FILE)?;
    }

    let mut vault_files_restored = 0usize;
    for (rel, bytes) in &bundle.vault_files {
        let dest = ensure_no_symlink_under(&paths.runtime_dir, rel)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        atomic_write_private(&dest, bytes)?;
        vault_files_restored += 1;
    }

    // Seal restored vault files into vault.bin when machine-id is available.
    if !bundle.vault_files.is_empty()
        && let Ok(mid) = host_machine_id()
    {
        if let Some(parent) = paths.vault_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let root_key = decode_zeroizing(OBF_ROOT_MATERIAL);
        let vault = Vault::open_at(&paths.vault_path, &paths.vault_lock_path, root_key.as_bytes())?;
        let _ = vault.seal_with_machine_id(&mid, bundle.vault_files.clone(), true)?;
    }

    if let Some(policy) = &bundle.protection_policy {
        let dest = ensure_no_symlink_under(&paths.state_dir, PROTECTION_POLICY_FILE)?;
        atomic_write_private(&dest, policy)?;
    }

    let mut panel_files_restored = 0usize;
    for (name, bytes) in &bundle.panel_state {
        let dest = ensure_no_symlink_under(&paths.panel_state_dir, name)?;
        atomic_write_private(&dest, bytes)?;
        panel_files_restored += 1;
    }

    let admin_db_restored = if let Some(db_bytes) = &bundle.admin_db {
        let dest = ensure_no_symlink_under(&paths.state_dir, ADMIN_DB_FILE)?;
        atomic_write_private(&dest, db_bytes)?;
        true
    } else {
        false
    };

    Ok(ImportOutcome {
        vault_files_restored,
        panel_files_restored,
        admin_db_restored,
    })
}

pub fn import_encrypted(
    passphrase: &str,
    paths: &BackupPaths,
    in_file: &Path,
) -> Result<ImportOutcome> {
    let raw = fs::read(in_file).with_context(|| format!("read {}", in_file.display()))?;
    import_encrypted_bytes(passphrase, paths, &raw)
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub fn factory_reset(confirm: bool, paths: &BackupPaths) -> Result<()> {
    ensure!(confirm, "factory-reset aborted: confirmation required");
    if paths.is_system_default() && cfg!(target_os = "linux") {
        let _ = Command::new("systemctl")
            .args(["stop", crate::CORE_UNIT])
            .status();
    }

    let mut last_good = paths.vault_path.as_os_str().to_os_string();
    last_good.push(".last_good");
    remove_if_exists(&paths.vault_path)?;
    remove_if_exists(Path::new(&last_good))?;
    remove_if_exists(&paths.vault_lock_path)?;
    remove_if_exists(&paths.state_dir.join(ADMIN_DB_FILE))?;
    remove_if_exists(&paths.state_dir.join(PROTECTION_POLICY_FILE))?;
    for name in PANEL_STATE_FILES {
        remove_if_exists(&paths.panel_state_dir.join(name))?;
    }
    Ok(())
}

pub fn uninstall_all(confirm: bool) -> Result<()> {
    ensure!(confirm, "uninstall aborted: confirmation required");
    ensure!(cfg!(target_os = "linux"), "uninstall requires Debian Linux");

    // Stop flitd first so cleanup does not race with the active supervisor.
    let _ = Command::new("systemctl")
        .args(["disable", "--now", crate::CORE_UNIT])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let _ = crate::network::run(&["recover".to_owned()]);
    let _ = Command::new("/usr/lib/flit/flit-core")
        .arg("cleanup-gateway-route")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    // Delete ONLY Flit-owned nftables tables; never flush the full ruleset.
    #[cfg(target_os = "linux")]
    {
        use crate::daemon::nft::NftTable;
        for table in [NftTable::Packets, NftTable::Quic, NftTable::Nat] {
            let _ = Command::new("nft")
                .args(["delete", "table", "inet", table.name()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    for fam in ["-6", "-4"] {
        let _ = Command::new("ip")
            .args([fam, "rule", "del", "priority", "177"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    remove_if_exists(Path::new("/etc/sysctl.d/99-flit-tcp.conf"))?;

    for dir in [
        "/var/lib/flit",
        "/var/lib/flit-panel",
        "/run/flit",
        "/var/log/flit-netwatch",
    ] {
        let p = Path::new(dir);
        match fs::remove_dir_all(p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("remove {dir}")),
        }
    }
    Ok(())
}

fn read_passphrase(confirm: bool) -> Result<String> {
    if let Ok(env_pass) = std::env::var("FLIT_BACKUP_PASSPHRASE")
        && !env_pass.is_empty()
    {
        return Ok(env_pass);
    }
    let pass = rpassword::prompt_password("Backup passphrase: ")?;
    ensure!(!pass.is_empty(), "backup passphrase must not be empty");
    if confirm {
        let check = rpassword::prompt_password("Confirm passphrase: ")?;
        ensure!(pass == check, "passphrases do not match");
    }
    Ok(pass)
}

pub fn run_cli(args: &[String]) -> Result<()> {
    let paths = BackupPaths::system_default();
    match args {
        [action, file] if action == "export" => {
            let pass = read_passphrase(true)?;
            export_encrypted(&pass, false, &paths, Path::new(file))?;
            println!("Encrypted backup written to {file}");
        }
        [action, file, flag] if action == "export" && flag == "--with-admin" => {
            let pass = read_passphrase(true)?;
            export_encrypted(&pass, true, &paths, Path::new(file))?;
            println!("Encrypted backup (with admin credentials) written to {file}");
        }
        [action, file] if action == "import" => {
            let pass = read_passphrase(false)?;
            let outcome = import_encrypted(&pass, &paths, Path::new(file))?;
            println!(
                "Restored {} vault files, {} panel state files (admin_db_restored={})",
                outcome.vault_files_restored,
                outcome.panel_files_restored,
                outcome.admin_db_restored
            );
        }
        _ => bail!("usage: flit backup export <file.flitbak> [--with-admin] | import <file.flitbak>"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_paths(root: &Path) -> BackupPaths {
        let runtime_dir = root.join("runtime");
        let state_dir = root.join("state");
        let panel_state_dir = root.join("panel");
        fs::create_dir_all(runtime_dir.join("oxidns")).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&panel_state_dir).unwrap();
        BackupPaths {
            runtime_dir,
            vault_path: root.join("vault.bin"),
            vault_lock_path: root.join("vault.lock"),
            state_dir,
            panel_state_dir,
        }
    }

    #[test]
    fn pbkdf2_flitbak_roundtrip_and_wrong_passphrase_rejected() {
        let src_dir = tempfile::tempdir().unwrap();
        let src = test_paths(src_dir.path());
        fs::write(src.runtime_dir.join("config.dae"), b"global { lan_interface: eth0 }\n").unwrap();
        fs::write(src.runtime_dir.join("oxidns/custom_allow.txt"), b"ok.example\n").unwrap();
        fs::write(src.state_dir.join(PROTECTION_POLICY_FILE), br#"{"mode":"strict"}"#).unwrap();
        fs::write(src.panel_state_dir.join("ui-meta.json"), br#"{"console_title":"Lab"}"#).unwrap();

        let archive = src_dir.path().join("gw.flitbak");
        export_encrypted("StrongPass!2026", false, &src, &archive).unwrap();

        let raw = fs::read(&archive).unwrap();
        assert_eq!(&raw[..8], b"FLITBAK1");
        assert_eq!(u32::from_be_bytes(raw[9..13].try_into().unwrap()), 600_000);

        let dst_dir = tempfile::tempdir().unwrap();
        let dst = test_paths(dst_dir.path());
        fs::write(dst.runtime_dir.join("config.dae"), b"sentinel").unwrap();

        // Wrong passphrase must fail without modifying target paths.
        assert!(import_encrypted("WrongPass", &dst, &archive).is_err());
        assert_eq!(fs::read(dst.runtime_dir.join("config.dae")).unwrap(), b"sentinel");
        assert!(!dst.panel_state_dir.join("ui-meta.json").exists());

        let outcome = import_encrypted("StrongPass!2026", &dst, &archive).unwrap();
        assert_eq!(outcome.vault_files_restored, 2);
        assert_eq!(outcome.panel_files_restored, 1);
        assert!(!outcome.admin_db_restored);
        assert_eq!(
            fs::read_to_string(dst.runtime_dir.join("config.dae")).unwrap(),
            "global { lan_interface: eth0 }\n"
        );
        assert_eq!(
            fs::read_to_string(dst.panel_state_dir.join("ui-meta.json")).unwrap(),
            r#"{"console_title":"Lab"}"#
        );
    }

    #[test]
    fn import_without_admin_preserves_uninitialized_or_existing_auth() {
        let src_dir = tempfile::tempdir().unwrap();
        let src = test_paths(src_dir.path());
        fs::write(src.runtime_dir.join("config.dae"), b"global {}\n").unwrap();
        fs::write(src.state_dir.join(ADMIN_DB_FILE), b"source-admin-db").unwrap();

        let bak_no_admin = src_dir.path().join("no-admin.flitbak");
        let bak_with_admin = src_dir.path().join("with-admin.flitbak");
        export_encrypted("Pass#1234", false, &src, &bak_no_admin).unwrap();
        export_encrypted("Pass#1234", true, &src, &bak_with_admin).unwrap();

        // Case 1: Fresh box without flit.db stays uninitialized (ready for wizard).
        let fresh_dir = tempfile::tempdir().unwrap();
        let fresh = test_paths(fresh_dir.path());
        let o1 = import_encrypted("Pass#1234", &fresh, &bak_no_admin).unwrap();
        assert!(!o1.admin_db_restored);
        assert!(!fresh.state_dir.join(ADMIN_DB_FILE).exists());

        // Case 2: Initialized box keeps existing flit.db when importing without admin.
        let init_dir = tempfile::tempdir().unwrap();
        let init = test_paths(init_dir.path());
        fs::write(init.state_dir.join(ADMIN_DB_FILE), b"existing-admin-db").unwrap();
        let o2 = import_encrypted("Pass#1234", &init, &bak_no_admin).unwrap();
        assert!(!o2.admin_db_restored);
        assert_eq!(fs::read(init.state_dir.join(ADMIN_DB_FILE)).unwrap(), b"existing-admin-db");

        // Case 3: Backup with admin DB overwrites flit.db.
        let o3 = import_encrypted("Pass#1234", &init, &bak_with_admin).unwrap();
        assert!(o3.admin_db_restored);
        assert_eq!(fs::read(init.state_dir.join(ADMIN_DB_FILE)).unwrap(), b"source-admin-db");
    }

    #[test]
    fn factory_reset_requires_confirmation_and_clears_state() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        fs::write(&paths.vault_path, b"v").unwrap();
        fs::write(paths.state_dir.join(ADMIN_DB_FILE), b"db").unwrap();
        fs::write(paths.panel_state_dir.join("ui-meta.json"), b"{}").unwrap();

        assert!(factory_reset(false, &paths).is_err());
        assert!(paths.vault_path.exists());

        factory_reset(true, &paths).unwrap();
        assert!(!paths.vault_path.exists());
        assert!(!paths.state_dir.join(ADMIN_DB_FILE).exists());
        assert!(!paths.panel_state_dir.join("ui-meta.json").exists());
    }
}
