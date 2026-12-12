use std::{
    fs,
    fs::File,
    io::{Read, Seek},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use sha2::{Digest, Sha256};

const DIRECTORY: &str = "/var/lib/flit/packages";
const INSTALLED: &str = "/var/lib/flit/packages/installed.deb";
const PREVIOUS: &str = "/var/lib/flit/packages/previous.deb";
const PACKAGE: &str = "flit-gateway";
const SERVICES: [&str; 4] = [
    "flit-core.service",
    "flit-oxidns.service",
    "flit-panel.service",
    "flit-netwatch.service",
];

pub fn run(args: &[String]) -> Result<()> {
    ensure!(
        cfg!(target_os = "linux"),
        "Flit upgrades require Debian Linux"
    );
    match args {
        [status] if status == "status" => {
            let version = installed_version().ok();
            println!(
                "{}",
                json!({
                    "installed": version,
                    "can_rollback": Path::new(PREVIOUS).is_file(),
                    "has_recovery_package": Path::new(INSTALLED).is_file(),
                })
            );
        }
        [apply, archive, sha256] if apply == "apply" => {
            let package = verified_copy(Path::new(archive), sha256)?;
            upgrade(package.path(), false)?;
        }
        [rollback] if rollback == "rollback" => {
            let expected = package_digest(Path::new(PREVIOUS))?;
            let package = verified_copy(Path::new(PREVIOUS), &expected)?;
            upgrade(package.path(), true)?;
        }
        _ => bail!("upgrade status | apply <package.deb> <sha256> | rollback"),
    }
    Ok(())
}

pub fn remember_installed(package: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(DIRECTORY)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(DIRECTORY)?;
    copy_to(package, Path::new(INSTALLED))
}

fn verified_copy(source: &Path, expected: &str) -> Result<tempfile::NamedTempFile> {
    ensure!(
        expected.len() == 64 && expected.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid SHA-256 digest"
    );
    let mut file = File::open(source)?;
    ensure!(
        file.metadata()?.is_file() && file.metadata()?.len() <= 512 * 1024 * 1024,
        "invalid package size"
    );
    let mut copy = tempfile::Builder::new()
        .prefix("flit-upgrade-")
        .suffix(".deb")
        .tempfile()?;
    std::io::copy(&mut file, &mut copy)?;
    copy.as_file().sync_all()?;
    ensure!(
        package_digest(copy.path())?.eq_ignore_ascii_case(expected),
        "package SHA-256 mismatch"
    );
    Ok(copy)
}

fn package_digest(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let len = file.read(&mut buffer)?;
        if len == 0 {
            break;
        }
        hash.update(&buffer[..len]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn upgrade(package: &Path, downgrade: bool) -> Result<()> {
    let install_lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(Path::new(DIRECTORY).join("upgrade.lock"))?;
    install_lock.lock()?;
    let current = installed_version()?;
    let recovery = Path::new(INSTALLED);
    ensure!(
        metadata(recovery, "Version")? == current,
        "the recovery package must match the currently installed version"
    );
    ensure!(
        metadata(package, "Package")? == PACKAGE,
        "archive is not a Flit gateway package"
    );
    let architecture = text(Command::new("dpkg").arg("--print-architecture"))?;
    ensure!(
        metadata(package, "Architecture")? == architecture,
        "Debian package architecture does not match"
    );
    let next = metadata(package, "Version")?;
    let comparison = if downgrade { "lt" } else { "gt" };
    ensure!(
        Command::new("dpkg")
            .args(["--compare-versions", &next, comparison, &current])
            .status()?
            .success(),
        "package version {next} does not qualify for this operation"
    );
    let active: Vec<_> = SERVICES
        .into_iter()
        .filter(|unit| {
            Command::new("systemctl")
                .args(["is-active", "--quiet", unit])
                .status()
                .is_ok_and(|status| status.success())
        })
        .collect();
    let attempt = install_package(package, downgrade).and_then(|()| restart(&active));
    if let Err(error) = attempt {
        install_package(recovery, true)
            .and_then(|()| restart(&active))
            .with_context(|| format!("automatic rollback after {error:#} did not complete"))?;
        return Err(error.context("previous version restored"));
    }
    if downgrade {
        // The displaced package is newer and cannot be a rollback target.
        remember_installed(package)?;
        fs::remove_file(PREVIOUS)?;
    } else {
        copy_to(recovery, Path::new(PREVIOUS))?;
        remember_installed(package)?;
    }
    println!("Flit {next} is installed");
    Ok(())
}

fn installed_version() -> Result<String> {
    text(Command::new("dpkg-query").args(["-W", "-f=${Version}", PACKAGE]))
}

fn metadata(path: &Path, field: &str) -> Result<String> {
    text(Command::new("dpkg-deb").arg("--field").arg(path).arg(field))
}

fn text(command: &mut Command) -> Result<String> {
    let result = command
        .output()
        .with_context(|| format!("run {command:?}"))?;
    ensure!(result.status.success(), "{command:?} did not succeed");
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}

fn install_package(package: &Path, downgrade: bool) -> Result<()> {
    let mut command = Command::new("apt-get");
    command.args(["install", "-y", "--no-install-recommends"]);
    if downgrade {
        command.arg("--allow-downgrades");
    }
    let status = command.arg(package).status()?;
    ensure!(status.success(), "apt could not install the Flit package");
    Ok(())
}

fn restart(active: &[&str]) -> Result<()> {
    if active.is_empty() {
        return Ok(());
    }
    ensure!(
        Command::new("systemctl")
            .arg("restart")
            .args(active)
            .status()?
            .success(),
        "could not restart the Flit services"
    );
    if active.contains(&"flit-core.service") {
        let http = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;
        crate::setup::wait_for_http(&http, "http://127.0.0.1:9526/stats", |response| {
            response
                .json::<serde_json::Value>()
                .is_ok_and(|stats| stats["datapath_ready"] == true)
        })?;
    }
    let http = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()?;
    if active.contains(&"flit-panel.service") {
        crate::setup::wait_for_http(&http, "http://127.0.0.1/login", |_| true)?;
    }
    if active.contains(&"flit-oxidns.service") {
        crate::setup::wait_for_http(&http, "http://127.0.0.1:9099/api/readyz", |_| true)?;
    }
    Ok(())
}

fn copy_to(source: &Path, destination: &Path) -> Result<()> {
    let root = destination
        .parent()
        .context("invalid package destination")?;
    let mut copy = tempfile::NamedTempFile::new_in(root)?;
    let mut original = File::open(source)?;
    original.rewind()?;
    std::io::copy(&mut original, &mut copy)?;
    copy.as_file().sync_all()?;
    copy.persist(PathBuf::from(destination))?;
    Ok(())
}
