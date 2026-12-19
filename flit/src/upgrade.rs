use std::{
    fs::{self, File},
    io::{Read, Seek},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

pub const DIRECTORY: &str = "/var/lib/flit/packages";
pub const INSTALLED: &str = "/var/lib/flit/packages/installed.deb";
pub const PREVIOUS: &str = "/var/lib/flit/packages/previous.deb";
pub const STAGED: &str = "/var/lib/flit/packages/staged.deb";
pub const PENDING_UPGRADE: &str = "/var/lib/flit/packages/pending-upgrade.json";
pub const LAST_RESULT: &str = "/var/lib/flit/packages/last-upgrade-result.json";
pub const UPLOAD_DIR: &str = "/var/lib/flit-panel/uploads";
const VAULT_PATH: &str = "/var/lib/flit/vault.bin";
const VAULT_LAST_GOOD: &str = "/var/lib/flit/vault.bin.last_good";
const PACKAGE: &str = "flit-gateway";
const UNIT: &str = "flitd.service";
const HEALTH_GATE_TIMEOUT: Duration = Duration::from_secs(30);
const HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct UpgradePaths {
    pub directory: PathBuf,
    pub installed_deb: PathBuf,
    pub previous_deb: PathBuf,
    pub staged_deb: PathBuf,
    pub pending_upgrade: PathBuf,
    pub last_result: PathBuf,
    pub upgrade_lock: PathBuf,
    pub vault_path: PathBuf,
    pub vault_last_good: PathBuf,
}

impl UpgradePaths {
    pub fn system_default() -> Self {
        Self {
            directory: PathBuf::from(DIRECTORY),
            installed_deb: PathBuf::from(INSTALLED),
            previous_deb: PathBuf::from(PREVIOUS),
            staged_deb: PathBuf::from(STAGED),
            pending_upgrade: PathBuf::from(PENDING_UPGRADE),
            last_result: PathBuf::from(LAST_RESULT),
            upgrade_lock: Path::new(DIRECTORY).join("upgrade.lock"),
            vault_path: PathBuf::from(VAULT_PATH),
            vault_last_good: PathBuf::from(VAULT_LAST_GOOD),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpgrade {
    pub previous_version: String,
    pub target_sha256: String,
    pub started_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthCheckResult {
    pub datapath_ready: bool,
    pub dns_ready: bool,
    pub panel_ready: bool,
}

impl HealthCheckResult {
    pub fn is_healthy(self) -> bool {
        self.datapath_ready && self.dns_ready && self.panel_ready
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeOutcome {
    Applied { version: String },
    RolledBack { reason: String },
}

pub trait PackageInstaller {
    fn current_version(&self) -> Result<String>;
    fn validate_target(&self, deb: &Path, downgrade: bool) -> Result<String>;
    fn install_deb(&self, deb: &Path, downgrade: bool) -> Result<()>;
    fn restart_flitd(&self) -> Result<()>;
}

pub trait HealthProber {
    fn check_health(&self) -> HealthCheckResult;
}

pub fn run(args: &[String]) -> Result<()> {
    ensure!(
        cfg!(target_os = "linux"),
        "Flit upgrades require Debian Linux"
    );
    let paths = UpgradePaths::system_default();
    match args {
        [status] if status == "status" => {
            let version = installed_version().ok();
            let pending = read_pending_upgrade(&paths);
            let last_result: Option<serde_json::Value> = fs::read_to_string(&paths.last_result)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok());
            println!(
                "{}",
                json!({
                    "installed": version,
                    "can_rollback": paths.previous_deb.is_file(),
                    "has_recovery_package": paths.installed_deb.is_file(),
                    "pending_upgrade": pending,
                    "last_result": last_result,
                })
            );
        }
        [apply, archive, sha256] if apply == "apply" => {
            apply_detached(Path::new(archive), sha256)?;
            println!(
                "{}",
                json!({ "queued": true, "unit": "flit-upgrade-worker" })
            );
        }
        [worker, archive, sha256] if worker == "worker" => {
            let installer = SystemPackageInstaller;
            let prober = LocalHealthProber::new()?;
            match run_worker_with_gate(
                &paths,
                Path::new(archive),
                sha256,
                HEALTH_GATE_TIMEOUT,
                HEALTH_POLL_INTERVAL,
                &installer,
                &prober,
            )? {
                UpgradeOutcome::Applied { version } => {
                    println!("Flit {version} is installed and healthy");
                }
                UpgradeOutcome::RolledBack { reason } => {
                    bail!("upgrade rolled back to previous version: {reason}");
                }
            }
        }
        [rollback] if rollback == "rollback" => {
            let expected = package_digest(&paths.previous_deb)?;
            let package = verified_copy(&paths.previous_deb, &expected)?;
            let installer = SystemPackageInstaller;
            rollback_direct(&paths, package.path(), &installer)?;
        }
        _ => bail!(
            "upgrade status | apply <package.deb> <sha256> | worker <package.deb> <sha256> | rollback"
        ),
    }
    Ok(())
}

pub fn apply_detached(deb: &Path, sha256: &str) -> Result<()> {
    let paths = UpgradePaths::system_default();
    ensure_private_dir(&paths.directory)?;
    let verified = verified_copy(deb, sha256)?;
    copy_to(verified.path(), &paths.staged_deb)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&paths.staged_deb, fs::Permissions::from_mode(0o600));
    }

    let status = Command::new("systemd-run")
        .args([
            "--no-block",
            "--unit=flit-upgrade-worker",
            "--property=Type=oneshot",
            "--collect",
            "/usr/bin/flit",
            "upgrade",
            "worker",
            STAGED,
            sha256,
        ])
        .status()
        .context("launch detached flit-upgrade-worker via systemd-run")?;
    ensure!(
        status.success(),
        "failed to launch flit-upgrade-worker (status {status})"
    );
    Ok(())
}

pub fn rollback_detached() -> Result<()> {
    let paths = UpgradePaths::system_default();
    ensure!(
        paths.previous_deb.is_file(),
        "no previous package available for rollback"
    );
    let status = Command::new("systemd-run")
        .args([
            "--no-block",
            "--unit=flit-upgrade-rollback",
            "--property=Type=oneshot",
            "--collect",
            "/usr/bin/flit",
            "upgrade",
            "rollback",
        ])
        .status()
        .context("launch detached flit-upgrade-rollback via systemd-run")?;
    ensure!(
        status.success(),
        "failed to launch flit-upgrade-rollback (status {status})"
    );
    Ok(())
}

pub fn read_pending_upgrade(paths: &UpgradePaths) -> Option<PendingUpgrade> {
    fs::read_to_string(&paths.pending_upgrade)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

pub fn remember_installed(package: &Path) -> Result<()> {
    let paths = UpgradePaths::system_default();
    ensure_private_dir(&paths.directory)?;
    copy_to(package, &paths.installed_deb)
}

pub fn run_worker_with_gate<I: PackageInstaller, P: HealthProber>(
    paths: &UpgradePaths,
    deb: &Path,
    sha256: &str,
    gate_timeout: Duration,
    poll_interval: Duration,
    installer: &I,
    prober: &P,
) -> Result<UpgradeOutcome> {
    ensure_private_dir(&paths.directory)?;
    let install_lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&paths.upgrade_lock)?;
    install_lock.lock()?;

    let verified = verified_copy(deb, sha256)?;
    let current = installer.current_version()?;
    let next = installer.validate_target(verified.path(), false)?;

    // Snapshot previous package & vault before mutating anything.
    if paths.installed_deb.is_file() {
        copy_to(&paths.installed_deb, &paths.previous_deb)?;
    }
    if paths.vault_path.is_file() {
        copy_to(&paths.vault_path, &paths.vault_last_good)?;
    }

    let pending = PendingUpgrade {
        previous_version: current.clone(),
        target_sha256: sha256.to_ascii_lowercase(),
        started_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };
    write_json_atomic(&paths.pending_upgrade, &pending)?;

    let attempt = installer
        .install_deb(verified.path(), false)
        .and_then(|()| installer.restart_flitd())
        .and_then(|()| wait_for_health_gate(prober, gate_timeout, poll_interval));

    match attempt {
        Ok(()) => {
            copy_to(verified.path(), &paths.installed_deb)?;
            let _ = write_json_atomic(
                &paths.last_result,
                &json!({ "status": "applied", "version": next, "previous_version": current }),
            );
            let _ = fs::remove_file(&paths.pending_upgrade);
            let _ = fs::remove_file(&paths.staged_deb);
            Ok(UpgradeOutcome::Applied { version: next })
        }
        Err(err) => {
            let reason = format!("{err:#}");
            if paths.previous_deb.is_file() {
                installer
                    .install_deb(&paths.previous_deb, true)
                    .context("downgrade to previous.deb during automatic rollback")?;
            }
            if paths.vault_last_good.is_file() {
                copy_to(&paths.vault_last_good, &paths.vault_path)
                    .context("restore vault.bin.last_good during automatic rollback")?;
            }
            let _ = installer.restart_flitd();
            let _ = write_json_atomic(
                &paths.last_result,
                &json!({ "status": "rolled_back", "reason": reason, "previous_version": current }),
            );
            let _ = fs::remove_file(&paths.pending_upgrade);
            let _ = fs::remove_file(&paths.staged_deb);
            Ok(UpgradeOutcome::RolledBack { reason })
        }
    }
}

fn rollback_direct<I: PackageInstaller>(
    paths: &UpgradePaths,
    previous_deb: &Path,
    installer: &I,
) -> Result<()> {
    ensure_private_dir(&paths.directory)?;
    let install_lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&paths.upgrade_lock)?;
    install_lock.lock()?;
    let prev_ver = installer.validate_target(previous_deb, true)?;
    installer.install_deb(previous_deb, true)?;
    if paths.vault_last_good.is_file() {
        copy_to(&paths.vault_last_good, &paths.vault_path)?;
    }
    installer.restart_flitd()?;
    copy_to(previous_deb, &paths.installed_deb)?;
    let _ = fs::remove_file(&paths.previous_deb);
    let _ = fs::remove_file(&paths.pending_upgrade);
    println!("Rolled back Flit to {prev_ver}");
    Ok(())
}

fn wait_for_health_gate<P: HealthProber>(
    prober: &P,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let last = prober.check_health();
        if last.is_healthy() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "health gate timed out after {}s (datapath={}, dns={}, panel={})",
                timeout.as_secs(),
                last.datapath_ready,
                last.dns_ready,
                last.panel_ready
            );
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        thread::sleep(poll_interval.min(remain));
    }
}

pub fn package_digest(path: &Path) -> Result<String> {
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

fn verified_copy(source: &Path, expected: &str) -> Result<tempfile::NamedTempFile> {
    ensure!(
        expected.len() == 64 && expected.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid SHA-256 digest"
    );
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(source)
        .with_context(|| format!("open package (symlinks forbidden): {}", source.display()))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 512 * 1024 * 1024,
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

fn ensure_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;
    Ok(())
}

fn write_json_atomic<T: Serialize>(dest: &Path, value: &T) -> Result<()> {
    let parent = dest.parent().context("invalid json destination")?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    let bytes = serde_json::to_vec_pretty(value)?;
    std::io::Write::write_all(&mut tmp, &bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dest).map_err(|e| e.error)?;
    Ok(())
}

fn copy_to(source: &Path, destination: &Path) -> Result<()> {
    let root = destination
        .parent()
        .context("invalid package destination")?;
    fs::create_dir_all(root)?;
    let mut copy = tempfile::NamedTempFile::new_in(root)?;
    let mut original = File::open(source)?;
    original.rewind()?;
    std::io::copy(&mut original, &mut copy)?;
    copy.as_file().sync_all()?;
    copy.persist(PathBuf::from(destination)).map_err(|e| e.error)?;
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

struct SystemPackageInstaller;

impl PackageInstaller for SystemPackageInstaller {
    fn current_version(&self) -> Result<String> {
        installed_version()
    }

    fn validate_target(&self, deb: &Path, downgrade: bool) -> Result<String> {
        ensure!(
            metadata(deb, "Package")? == PACKAGE,
            "archive is not a Flit gateway package"
        );
        let architecture = text(Command::new("dpkg").arg("--print-architecture"))?;
        ensure!(
            metadata(deb, "Architecture")? == architecture,
            "Debian package architecture does not match"
        );
        let current = installed_version()?;
        let next = metadata(deb, "Version")?;
        let comparison = if downgrade { "lt" } else { "gt" };
        ensure!(
            Command::new("dpkg")
                .args(["--compare-versions", &next, comparison, &current])
                .status()?
                .success(),
            "package version {next} does not qualify for this operation (current={current})"
        );
        Ok(next)
    }

    fn install_deb(&self, deb: &Path, downgrade: bool) -> Result<()> {
        let mut command = Command::new("apt-get");
        command.args(["install", "-y", "--no-install-recommends"]);
        if downgrade {
            command.arg("--allow-downgrades");
        }
        let status = command.arg(deb).status()?;
        ensure!(status.success(), "apt could not install the Flit package");
        Ok(())
    }

    fn restart_flitd(&self) -> Result<()> {
        ensure!(
            Command::new("systemctl")
                .args(["restart", UNIT])
                .status()?
                .success(),
            "could not restart {UNIT}"
        );
        Ok(())
    }
}

struct LocalHealthProber {
    http: reqwest::blocking::Client,
}

impl LocalHealthProber {
    fn new() -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;
        Ok(Self { http })
    }
}

impl HealthProber for LocalHealthProber {
    fn check_health(&self) -> HealthCheckResult {
        let datapath_ready = self
            .http
            .get("http://127.0.0.1:9526/stats")
            .send()
            .ok()
            .filter(|r| r.status().is_success())
            .and_then(|r| r.json::<serde_json::Value>().ok())
            .is_some_and(|v| v["datapath_ready"] == true);
        let dns_ready = self
            .http
            .get("http://127.0.0.1:9099/api/readyz")
            .send()
            .is_ok_and(|r| r.status().is_success());
        let panel_ready = self
            .http
            .get("http://127.0.0.1/sys/health")
            .send()
            .is_ok_and(|r| r.status().is_success());
        HealthCheckResult {
            datapath_ready,
            dns_ready,
            panel_ready,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct MockInstaller {
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl PackageInstaller for MockInstaller {
        fn current_version(&self) -> Result<String> {
            Ok("0.1.0-alpha.2".to_owned())
        }

        fn validate_target(&self, _deb: &Path, downgrade: bool) -> Result<String> {
            Ok(if downgrade {
                "0.1.0-alpha.2".to_owned()
            } else {
                "0.2.0".to_owned()
            })
        }

        fn install_deb(&self, deb: &Path, downgrade: bool) -> Result<()> {
            let name = deb.file_name().unwrap_or_default().to_string_lossy();
            self.calls
                .lock()
                .unwrap()
                .push(format!("install:{downgrade}:{name}"));
            Ok(())
        }

        fn restart_flitd(&self) -> Result<()> {
            self.calls.lock().unwrap().push("restart".to_owned());
            Ok(())
        }
    }

    struct StaticProber(HealthCheckResult);

    impl HealthProber for StaticProber {
        fn check_health(&self) -> HealthCheckResult {
            self.0
        }
    }

    fn test_paths(dir: &Path) -> UpgradePaths {
        let pkg = dir.join("packages");
        fs::create_dir_all(&pkg).unwrap();
        UpgradePaths {
            installed_deb: pkg.join("installed.deb"),
            previous_deb: pkg.join("previous.deb"),
            staged_deb: pkg.join("staged.deb"),
            pending_upgrade: pkg.join("pending-upgrade.json"),
            last_result: pkg.join("last-upgrade-result.json"),
            upgrade_lock: pkg.join("upgrade.lock"),
            directory: pkg,
            vault_path: dir.join("vault.bin"),
            vault_last_good: dir.join("vault.bin.last_good"),
        }
    }

    #[test]
    fn upgrade_worker_rolls_back_when_health_gate_fails_for_30s() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        fs::write(&paths.installed_deb, b"!<arch>\nold-deb").unwrap();
        fs::write(&paths.vault_path, b"good-vault-bytes").unwrap();

        let target_deb = dir.path().join("new.deb");
        fs::write(&target_deb, b"!<arch>\nbroken-deb").unwrap();
        let sha = package_digest(&target_deb).unwrap();

        let installer = MockInstaller::default();
        let failing_prober = StaticProber(HealthCheckResult {
            datapath_ready: false,
            dns_ready: true,
            panel_ready: true,
        });

        let outcome = run_worker_with_gate(
            &paths,
            &target_deb,
            &sha,
            Duration::from_millis(60),
            Duration::from_millis(15),
            &installer,
            &failing_prober,
        )
        .unwrap();

        assert!(matches!(outcome, UpgradeOutcome::RolledBack { .. }));
        assert!(!paths.pending_upgrade.exists());
        let last: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&paths.last_result).unwrap()).unwrap();
        assert_eq!(last["status"], "rolled_back");
        assert_eq!(fs::read(&paths.vault_path).unwrap(), b"good-vault-bytes");
        assert_eq!(fs::read(&paths.installed_deb).unwrap(), b"!<arch>\nold-deb");
        let calls = installer.calls.lock().unwrap().clone();
        assert!(calls.iter().any(|c| c == "install:true:previous.deb"));
        assert_eq!(calls.iter().filter(|c| c.as_str() == "restart").count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn verified_copy_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.deb");
        let link = dir.path().join("link.deb");
        fs::write(&real, b"!<arch>\nreal").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let sha = package_digest(&real).unwrap();
        assert!(verified_copy(&link, &sha).is_err());
    }

    #[test]
    fn upgrade_worker_succeeds_when_health_gate_passes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        fs::write(&paths.installed_deb, b"!<arch>\nold-deb").unwrap();
        fs::write(&paths.vault_path, b"good-vault-bytes").unwrap();

        let target_deb = dir.path().join("new.deb");
        fs::write(&target_deb, b"!<arch>\nnew-good-deb").unwrap();
        let sha = package_digest(&target_deb).unwrap();

        let installer = MockInstaller::default();
        let ok_prober = StaticProber(HealthCheckResult {
            datapath_ready: true,
            dns_ready: true,
            panel_ready: true,
        });

        let outcome = run_worker_with_gate(
            &paths,
            &target_deb,
            &sha,
            Duration::from_millis(60),
            Duration::from_millis(15),
            &installer,
            &ok_prober,
        )
        .unwrap();

        assert_eq!(
            outcome,
            UpgradeOutcome::Applied {
                version: "0.2.0".to_owned()
            }
        );
        assert!(!paths.pending_upgrade.exists());
        assert_eq!(fs::read(&paths.previous_deb).unwrap(), b"!<arch>\nold-deb");
        assert_eq!(
            fs::read(&paths.installed_deb).unwrap(),
            b"!<arch>\nnew-good-deb"
        );
    }
}
