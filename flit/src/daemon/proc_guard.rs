use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcIdentity {
    pub pid: u32,
    pub starttime_ticks: u64,
    pub exe_path: PathBuf,
}

/// Parses field 22 (`starttime`) of `/proc/<pid>/stat` by splitting at the LAST `')'`.
pub fn parse_stat_starttime(stat: &str) -> Result<u64> {
    let close = stat
        .rfind(')')
        .ok_or_else(|| anyhow!("malformed stat: missing ')'"))?;
    let rest = &stat[close + 1..];
    let starttime = rest
        .split_whitespace()
        .nth(19)
        .ok_or_else(|| anyhow!("malformed stat: missing starttime field"))?;
    starttime
        .parse::<u64>()
        .with_context(|| format!("invalid starttime value: {starttime}"))
}

pub fn capture_identity(pid: u32, proc_root: &Path) -> Result<ProcIdentity> {
    let stat_path = proc_root.join(pid.to_string()).join("stat");
    let stat = fs::read_to_string(&stat_path)
        .with_context(|| format!("reading {}", stat_path.display()))?;
    let starttime_ticks = parse_stat_starttime(&stat)?;
    let exe_link = proc_root.join(pid.to_string()).join("exe");
    let exe_path = fs::read_link(&exe_link)
        .with_context(|| format!("reading {}", exe_link.display()))?;
    Ok(ProcIdentity {
        pid,
        starttime_ticks,
        exe_path,
    })
}

pub fn verify_identity(id: &ProcIdentity, proc_root: &Path) -> bool {
    match capture_identity(id.pid, proc_root) {
        Ok(current) => {
            current.starttime_ticks == id.starttime_ticks && current.exe_path == id.exe_path
        }
        Err(_) => false,
    }
}

#[cfg(unix)]
fn pid_exists(pid: u32) -> bool {
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EPERM))
}

#[cfg(unix)]
pub fn safe_terminate(id: &ProcIdentity, proc_root: &Path, timeout: Duration) -> Result<()> {
    if !verify_identity(id, proc_root) {
        return Err(anyhow!(
            "refusing to terminate pid {}: identity mismatch",
            id.pid
        ));
    }
    let rc = unsafe { libc::kill(id.pid as libc::pid_t, libc::SIGTERM) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        return Err(anyhow!("kill(SIGTERM) failed: {err}"));
    }

    let deadline = Instant::now() + timeout;
    loop {
        if !pid_exists(id.pid) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    if !verify_identity(id, proc_root) {
        return Err(anyhow!(
            "refusing to SIGKILL pid {}: identity changed",
            id.pid
        ));
    }
    let rc = unsafe { libc::kill(id.pid as libc::pid_t, libc::SIGKILL) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(anyhow!("kill(SIGKILL) failed: {err}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn parse_stat_starttime_handles_spaces_and_parens_in_comm() {
        let stat =
            "1234 (weird (name) with spaces) S 1 1234 1234 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0";
        assert_eq!(parse_stat_starttime(stat).unwrap(), 987654);
    }

    #[test]
    fn verify_identity_rejects_reused_pid_with_different_starttime_or_exe() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path();
        let pid = 4242u32;
        let pid_dir = proc_root.join(pid.to_string());
        fs::create_dir_all(&pid_dir).unwrap();

        let exe_target = dir.path().join("real-exe");
        fs::write(&exe_target, b"binary").unwrap();
        symlink(&exe_target, pid_dir.join("exe")).unwrap();

        let stat_v1 = format!(
            "{pid} (flit) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 111111 0 0"
        );
        fs::write(pid_dir.join("stat"), &stat_v1).unwrap();

        let id = capture_identity(pid, proc_root).unwrap();
        assert_eq!(id.starttime_ticks, 111111);
        assert!(verify_identity(&id, proc_root));

        let stat_v2 = format!(
            "{pid} (flit) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 222222 0 0"
        );
        fs::write(pid_dir.join("stat"), &stat_v2).unwrap();
        assert!(!verify_identity(&id, proc_root));

        fs::write(pid_dir.join("stat"), &stat_v1).unwrap();
        let other_exe = dir.path().join("other-exe");
        fs::write(&other_exe, b"other").unwrap();
        fs::remove_file(pid_dir.join("exe")).unwrap();
        symlink(&other_exe, pid_dir.join("exe")).unwrap();
        assert!(!verify_identity(&id, proc_root));
    }
}
