#![cfg(target_os = "linux")]

use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use anyhow::{Context, Result, anyhow};

const CAP_NET_BIND_SERVICE: u32 = 10;
const CAP_NET_RAW: u32 = 13;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[repr(C)]
struct CapUserDataArray {
    data: [CapUserData; 2],
}

fn cstr_from_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("path contains interior NUL byte: {}", path.display()))
}

fn last_os_error(context: &str) -> anyhow::Error {
    anyhow!("{context}: {}", io::Error::last_os_error())
}

pub fn enter_private_tmpfs(mount_point: &Path, size_mb: usize) -> Result<()> {
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNS) };
    if rc != 0 {
        return Err(last_os_error("unshare(CLONE_NEWNS)"));
    }

    let root = c"/";
    let rc = unsafe {
        libc::mount(
            ptr::null(),
            root.as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        )
    };
    if rc != 0 {
        return Err(last_os_error("mount(MS_REC|MS_PRIVATE)"));
    }

    if !mount_point.exists() {
        std::fs::create_dir_all(mount_point)
            .with_context(|| format!("creating mount point {}", mount_point.display()))?;
    }
    let mp_c = cstr_from_path(mount_point)?;
    let rc = unsafe { libc::chmod(mp_c.as_ptr(), 0o700) };
    if rc != 0 {
        return Err(last_os_error("chmod(mount_point, 0700)"));
    }

    let options = CString::new(format!("size={size_mb}m,mode=0700"))
        .map_err(|_| anyhow!("invalid tmpfs options"))?;
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    let rc = unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            mp_c.as_ptr(),
            c"tmpfs".as_ptr(),
            flags,
            options.as_ptr().cast(),
        )
    };
    if rc != 0 {
        return Err(last_os_error("mount(tmpfs)"));
    }
    Ok(())
}

#[allow(dead_code)]
pub fn unmount_lazy(mount_point: &Path) -> io::Result<()> {
    let mp_c = CString::new(mount_point.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let rc = unsafe { libc::umount2(mp_c.as_ptr(), libc::MNT_DETACH) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or(0);
        if raw != libc::EINVAL && raw != libc::ENOENT {
            return Err(err);
        }
    }
    Ok(())
}

/// Strictly async-signal-safe for `CommandExt::pre_exec`: no allocation, no
/// panics, no `getpwnam`. Resolves user IDs before spawning via `lookup_user_ids`.
pub unsafe fn detach_and_drop_privileges_for_panel(
    mount_point_cstr: &CStr,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    // Give flit-panel its own private mount namespace before detaching tmpfs so
    // the parent daemon, flit-core, and oxidns keep seeing /run/flit/runtime.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe {
        libc::mount(
            ptr::null(),
            c"/".as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    let rc = unsafe { libc::umount2(mount_point_cstr.as_ptr(), libc::MNT_DETACH) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or(0);
        if raw != libc::EINVAL && raw != libc::ENOENT {
            return Err(err);
        }
    }

    if unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::setgroups(0, ptr::null()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::setgid(gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::setuid(uid) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = CapUserDataArray {
        data: [CapUserData::default(); 2],
    };
    for cap in [CAP_NET_BIND_SERVICE, CAP_NET_RAW] {
        let idx = (cap / 32) as usize;
        let bit = 1u32 << (cap % 32);
        data.data[idx].effective |= bit;
        data.data[idx].permitted |= bit;
        data.data[idx].inheritable |= bit;
    }

    let rc = unsafe {
        libc::syscall(
            libc::SYS_capset,
            &mut header as *mut CapUserHeader,
            &mut data as *mut CapUserDataArray,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    for cap in [CAP_NET_BIND_SERVICE, CAP_NET_RAW] {
        let rc = unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_RAISE,
                cap as libc::c_ulong,
                0,
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn lookup_user_ids(username: &str) -> Result<(u32, u32)> {
    let name = CString::new(username).map_err(|_| anyhow!("username contains NUL"))?;
    let pw = unsafe { libc::getpwnam(name.as_ptr()) };
    if pw.is_null() {
        return Err(anyhow!("user not found: {username}"));
    }
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    Ok((uid, gid))
}
