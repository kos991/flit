use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use flit_config::vault::{Vault, VaultError};

pub struct MigrationPaths {
    pub vault_path: PathBuf,
    pub vault_lock: PathBuf,
    pub legacy_backup_vault: PathBuf,
    pub legacy_etc: PathBuf,
    pub upgrade_lock: PathBuf,
}

pub fn rewrite_oxidns_paths(yaml: &str) -> String {
    yaml.replace("/etc/flit/oxidns", "/run/flit/runtime/oxidns")
}

struct UpgradeLock {
    _file: File,
}

impl UpgradeLock {
    fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating lock dir {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("opening upgrade lock {}", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(anyhow!(
                "flock({}) failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { _file: file })
    }
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("reading {}: {e}", path.display())),
    }
}

fn collect_ext_dir(
    dir: &Path,
    prefix: &str,
    ext: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some(ext)
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            let bytes =
                fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            out.insert(format!("{prefix}/{name}"), bytes);
        }
    }
    Ok(())
}

fn collect_legacy_files(
    legacy_etc: &Path,
    rewrite_oxidns: bool,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    if let Some(bytes) = read_optional(&legacy_etc.join("config.dae"))? {
        files.insert("config.dae".to_owned(), bytes);
    }
    collect_ext_dir(&legacy_etc.join("config.d"), "config.d", "dae", &mut files)?;
    if let Some(bytes) = read_optional(&legacy_etc.join("oxidns.yaml"))? {
        if rewrite_oxidns {
            let text = String::from_utf8(bytes)
                .map_err(|_| anyhow!("oxidns.yaml is not valid UTF-8"))?;
            files.insert("oxidns.yaml".to_owned(), rewrite_oxidns_paths(&text).into_bytes());
        } else {
            files.insert("oxidns.yaml".to_owned(), bytes);
        }
    }
    collect_ext_dir(&legacy_etc.join("oxidns"), "oxidns", "txt", &mut files)?;
    for name in [
        "gateway.env",
        "qos.yaml",
        "link-profile",
        "single-arm-nat.nft",
    ] {
        if let Some(bytes) = read_optional(&legacy_etc.join(name))? {
            files.insert(name.to_owned(), bytes);
        }
    }
    Ok(files)
}

fn write_staged(stage: &Path, files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    for (rel, bytes) in files {
        let dest = stage.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let mut f = File::create(&dest).with_context(|| format!("creating {}", dest.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("writing {}", dest.display()))?;
    }
    Ok(())
}

fn seal_vault(
    vault_path: &Path,
    lock_path: &Path,
    root_material: &[u8],
    machine_id: &[u8],
    files: BTreeMap<String, Vec<u8>>,
    mark_last_good: bool,
) -> Result<()> {
    if let Some(parent) = vault_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let vault = Vault::open_at(vault_path, lock_path, root_material)
        .map_err(|e: VaultError| anyhow!("opening vault {}: {e}", vault_path.display()))?;
    vault
        .seal_with_machine_id(machine_id, files, mark_last_good)
        .map_err(|e: VaultError| anyhow!("sealing vault {}: {e}", vault_path.display()))?;
    Ok(())
}

fn remove_legacy_entries(legacy_etc: &Path) -> Result<()> {
    let mut targets = Vec::new();
    for name in [
        "config.dae",
        "oxidns.yaml",
        "gateway.env",
        "qos.yaml",
        "link-profile",
        "single-arm-nat.nft",
    ] {
        targets.push(legacy_etc.join(name));
    }
    for (sub, ext) in [("config.d", "dae"), ("oxidns", "txt")] {
        let dir = legacy_etc.join(sub);
        if dir.is_dir() {
            for entry in fs::read_dir(&dir)? {
                let path = entry?.path();
                if path.extension().and_then(|e| e.to_str()) == Some(ext) {
                    targets.push(path);
                }
            }
        }
    }
    for path in targets {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow!("removing {}: {e}", path.display())),
        }
    }
    for sub in ["config.d", "oxidns"] {
        let dir = legacy_etc.join(sub);
        if dir.is_dir() {
            let _ = fs::remove_dir(&dir);
        }
    }
    let _ = fs::remove_dir(legacy_etc);
    Ok(())
}

pub fn run_if_needed<F>(
    paths: &MigrationPaths,
    root_material: &[u8],
    machine_id: &[u8],
    extras_json: &[u8],
    validate_staged: F,
) -> Result<bool>
where
    F: FnOnce(&Path) -> Result<()>,
{
    if paths.vault_path.exists() || !paths.legacy_etc.join("config.dae").exists() {
        return Ok(false);
    }

    let _lock = UpgradeLock::acquire(&paths.upgrade_lock)?;
    if paths.vault_path.exists() || !paths.legacy_etc.join("config.dae").exists() {
        return Ok(false);
    }

    let mut files = collect_legacy_files(&paths.legacy_etc, true)?;
    files.insert("extras.json".to_owned(), extras_json.to_vec());

    let stage = tempfile::tempdir().context("creating staging directory")?;
    write_staged(stage.path(), &files)?;

    // Validation gate: abort completely intact if check-config / oxidns check fails.
    validate_staged(stage.path())?;

    // Seal original un-rewritten legacy backup BEFORE committing primary vault.
    let backup_files = collect_legacy_files(&paths.legacy_etc, false)?;
    let backup_lock = paths.legacy_backup_vault.with_extension("lock");
    seal_vault(
        &paths.legacy_backup_vault,
        &backup_lock,
        root_material,
        machine_id,
        backup_files,
        false,
    )?;

    seal_vault(
        &paths.vault_path,
        &paths.vault_lock,
        root_material,
        machine_id,
        files,
        true,
    )?;

    if let Err(err) = remove_legacy_entries(&paths.legacy_etc) {
        eprintln!("flitd: warning: failed to remove some legacy /etc/flit files: {err:#}");
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_paths(root: &Path) -> MigrationPaths {
        MigrationPaths {
            vault_path: root.join("vault/vault.bin"),
            vault_lock: root.join("vault/vault.lock"),
            legacy_backup_vault: root.join("vault/legacy-migration.vault"),
            legacy_etc: root.join("etc/flit"),
            upgrade_lock: root.join("run/upgrade.lock"),
        }
    }

    fn seed_legacy(legacy_etc: &Path) {
        fs::create_dir_all(legacy_etc.join("config.d")).unwrap();
        fs::create_dir_all(legacy_etc.join("oxidns")).unwrap();
        fs::write(legacy_etc.join("config.dae"), b"global {}\n").unwrap();
        fs::write(legacy_etc.join("config.d/extra.dae"), b"routing {}\n").unwrap();
        fs::write(
            legacy_etc.join("oxidns.yaml"),
            b"files:\n  - /etc/flit/oxidns/custom_allow.txt\n  - dir: /etc/flit/oxidns\n",
        )
        .unwrap();
        fs::write(legacy_etc.join("oxidns/custom_allow.txt"), b"example.com\n").unwrap();
        fs::write(legacy_etc.join("gateway.env"), b"FLIT_LAN_INTERFACE=eth0\n").unwrap();
    }

    #[test]
    fn legacy_migration_aborts_intact_when_config_validation_fails() {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        seed_legacy(&paths.legacy_etc);

        let result = run_if_needed(
            &paths,
            b"root-material",
            b"machine-id",
            b"{\"cake\":false}",
            |_| Err(anyhow!("oxidns check failed")),
        );
        assert!(result.is_err());
        assert!(!paths.vault_path.exists());
        assert!(!paths.legacy_backup_vault.exists());
        assert!(paths.legacy_etc.join("config.dae").exists());
        assert!(paths.legacy_etc.join("oxidns.yaml").exists());
        assert!(paths.legacy_etc.join("oxidns/custom_allow.txt").exists());
    }

    #[test]
    fn legacy_migration_rewrites_oxidns_paths_and_records_extras() {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        seed_legacy(&paths.legacy_etc);

        let migrated = run_if_needed(
            &paths,
            b"root-material",
            b"machine-id",
            b"{\"quic_reject\":true}",
            |stage| {
                let staged_yaml = fs::read_to_string(stage.join("oxidns.yaml")).unwrap();
                assert!(staged_yaml.contains("/run/flit/runtime/oxidns/custom_allow.txt"));
                assert!(staged_yaml.contains("- dir: /run/flit/runtime/oxidns\n"));
                assert!(!staged_yaml.contains("/etc/flit/oxidns"));
                let extras = fs::read_to_string(stage.join("extras.json")).unwrap();
                assert_eq!(extras, "{\"quic_reject\":true}");
                Ok(())
            },
        )
        .unwrap();
        assert!(migrated);
        assert!(paths.vault_path.exists());
        assert!(paths.legacy_backup_vault.exists());
        assert!(!paths.legacy_etc.join("config.dae").exists());
        assert!(!paths.legacy_etc.join("oxidns.yaml").exists());
        assert!(!paths.legacy_etc.exists());

        let again = run_if_needed(&paths, b"root-material", b"machine-id", b"{}", |_| Ok(()))
            .unwrap();
        assert!(!again);
    }
}
