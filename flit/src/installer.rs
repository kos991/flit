use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    process::Command,
};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

const MAGIC: [u8; 16] = *b"FLIT-DEB-BUNDLE1";
const FOOTER: usize = 16 + 8 + 32;

pub fn wrap(executable: &Path, package: &Path, output: &Path) -> Result<()> {
    let mut runnable = File::open(executable)?;
    let mut magic = [0_u8; 4];
    runnable.read_exact(&mut magic)?;
    ensure!(
        magic == *b"\x7fELF",
        "installer stub must be the Linux Flit executable"
    );
    runnable.rewind()?;
    let mut package = File::open(package)?;
    let mut header = [0_u8; 8];
    package.read_exact(&mut header)?;
    ensure!(
        header == *b"!<arch>\n",
        "installer payload must be a Debian archive"
    );
    package.rewind()?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    std::io::copy(&mut runnable, &mut staged)?;
    let (bytes, sha) = copy_payload(&mut package, &mut staged)?;
    staged.write_all(&MAGIC)?;
    staged.write_all(&bytes.to_le_bytes())?;
    staged.write_all(&sha)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))?;
    }
    staged.as_file().sync_all()?;
    staged.persist_noclobber(output)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallAction {
    FreshInstall,
    Upgrade,
    MigrateLegacy,
}

pub fn plan_install_action(installed_deb_exists: bool, legacy_etc_exists: bool) -> InstallAction {
    if legacy_etc_exists {
        InstallAction::MigrateLegacy
    } else if installed_deb_exists {
        InstallAction::Upgrade
    } else {
        InstallAction::FreshInstall
    }
}

pub fn install(args: &[String]) -> Result<()> {
    ensure!(
        cfg!(target_os = "linux"),
        "the bundled Flit installer requires Debian Linux"
    );
    crate::setup::parse_setup_args(args)?;
    let mut executable = File::open(std::env::current_exe()?)?;
    let staging = tempfile::Builder::new().prefix("flit-install-").tempdir()?;
    let path = staging.path().join("flit-gateway.deb");
    extract(&mut executable, &mut File::create(&path)?)?;

    let action = plan_install_action(
        Path::new(crate::upgrade::INSTALLED).exists(),
        Path::new("/etc/flit/config.dae").exists(),
    );
    match action {
        InstallAction::Upgrade => {
            let sha = crate::upgrade::package_digest(&path)?;
            let status = Command::new("/usr/bin/flit")
                .args(["upgrade", "apply"])
                .arg(&path)
                .arg(&sha)
                .status()
                .context("invoke flit upgrade apply for existing installation")?;
            ensure!(status.success(), "Flit upgrade failed with {status}");
            return Ok(());
        }
        InstallAction::MigrateLegacy => {
            install_deb_via_apt(&path)?;
            crate::upgrade::remember_installed(&path)?;
            let status = Command::new("systemctl")
                .args(["restart", crate::CORE_UNIT])
                .status()
                .context("start flitd.service for legacy /etc/flit migration")?;
            ensure!(status.success(), "flitd.service restart failed with {status}");
            return Ok(());
        }
        InstallAction::FreshInstall => {
            install_deb_via_apt(&path)?;
            crate::upgrade::remember_installed(&path)?;
            let status = Command::new("/usr/bin/flit")
                .arg("setup")
                .args(args)
                .status()
                .context("configure the installed Flit gateway")?;
            ensure!(status.success(), "Flit setup failed with {status}");
        }
    }
    Ok(())
}

fn install_deb_via_apt(path: &Path) -> Result<()> {
    if apt_lists_empty(Path::new("/var/lib/apt/lists")) {
        let update = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["update", "-qq"])
            .status()
            .context("refresh apt package index before installation")?;
        ensure!(update.success(), "apt-get update failed with {update}");
    }
    let status = Command::new("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["install", "-y", "--no-install-recommends"])
        .arg(path)
        .status()
        .context("install the bundled Debian package")?;
    ensure!(
        status.success(),
        "Debian package installation failed with {status}"
    );
    Ok(())
}

fn extract(executable: &mut File, output: &mut File) -> Result<()> {
    let length = executable.metadata()?.len();
    ensure!(
        length > FOOTER as u64,
        "this Flit executable has no bundled package"
    );
    executable.seek(SeekFrom::End(-(FOOTER as i64)))?;
    let mut footer = [0_u8; FOOTER];
    executable.read_exact(&mut footer)?;
    ensure!(
        footer[..16] == MAGIC,
        "this Flit executable has no bundled package"
    );
    let payload = u64::from_le_bytes(footer[16..24].try_into()?);
    ensure!(
        payload > 0 && payload < length - FOOTER as u64,
        "invalid installer package length"
    );
    executable.seek(SeekFrom::Start(length - FOOTER as u64 - payload))?;
    let (written, hash) = copy_payload(&mut executable.take(payload), output)?;
    ensure!(
        written == payload && hash == footer[24..],
        "bundled package checksum mismatch"
    );
    output.sync_all()?;
    Ok(())
}

fn apt_lists_empty(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return true;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == "lock" || name == "partial" {
            continue;
        }
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            return false;
        }
    }
    true
}

fn copy_payload(reader: &mut impl Read, writer: &mut impl Write) -> Result<(u64, [u8; 32])> {
    let mut count = 0;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        hash.update(chunk);
        writer.write_all(chunk)?;
        count += read as u64;
    }
    Ok((count, hash.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapper_extracts_only_verified_payloads() {
        let stage = tempfile::tempdir().unwrap();
        let executable = stage.path().join("flit");
        let package = stage.path().join("flit.deb");
        let output = stage.path().join("flit-gateway-install");
        std::fs::write(&executable, b"\x7fELF test stub").unwrap();
        let bytes = b"!<arch>\nmock";
        std::fs::write(&package, bytes).unwrap();
        wrap(&executable, &package, &output).unwrap();
        let result = stage.path().join("extracted.deb");
        extract(
            &mut File::open(&output).unwrap(),
            &mut File::create(&result).unwrap(),
        )
        .unwrap();
        assert_eq!(std::fs::read(&result).unwrap(), bytes);
        let mut altered = std::fs::read(&output).unwrap();
        altered[std::fs::metadata(&executable).unwrap().len() as usize] ^= 1;
        std::fs::write(&output, altered).unwrap();
        assert!(
            extract(
                &mut File::open(&output).unwrap(),
                &mut File::create(result).unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn detects_missing_or_empty_apt_lists_safely() {
        let stage = tempfile::tempdir().unwrap();
        assert!(apt_lists_empty(&stage.path().join("missing")));
        assert!(apt_lists_empty(stage.path()));
        std::fs::write(stage.path().join("lock"), b"").unwrap();
        std::fs::create_dir(stage.path().join("partial")).unwrap();
        assert!(apt_lists_empty(stage.path()));
        std::fs::write(stage.path().join("deb.debian.org_debian_dists_trixie_InRelease"), b"ok")
            .unwrap();
        assert!(!apt_lists_empty(stage.path()));
    }

    #[test]
    fn plans_fresh_upgrade_and_legacy_migration_actions() {
        assert_eq!(plan_install_action(false, false), InstallAction::FreshInstall);
        assert_eq!(plan_install_action(true, false), InstallAction::Upgrade);
        assert_eq!(plan_install_action(false, true), InstallAction::MigrateLegacy);
        assert_eq!(plan_install_action(true, true), InstallAction::MigrateLegacy);
    }
}
