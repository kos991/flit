//! Runtime capability probing for batched `bpf()` map commands.
//!
//! Aya does not expose `BPF_MAP_LOOKUP_BATCH` (Linux 5.6+), so
//! `ebpf::map_snapshot` issues it as a raw syscall. Availability is detected at runtime instead of
//! relying on kernel version parsing. On capability failure the storage adapter
//! either selects its proven-safe fallback or returns an explicit unsupported
//! error. An already-in-flight successful call can still record support later.
//!
//! Keep separate observations for plain and BPF_F_LOCK batch copies: support
//! for ordinary hashes does not prove support for locked flow values. Request
//! enumeration requires plain batch support rather than an unsafe fallback.

use std::ffi::c_long;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;

/// Dual-layer Linux kernel capability summary (`6.12 LTS` full-feature floor +
/// `6.13+ / 7.x` enhanced runtime activation).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KernelCapabilities {
    pub release: String,
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    /// `"enhanced_7x"` | `"enhanced_6_13_plus"` | `"baseline_6_12_lts"` | `"legacy"`
    pub tier: &'static str,
    pub btf_available: bool,
    pub exit_bypass_guard: bool,
    pub quadrant_health_lease: bool,
    pub bpf_arena_supported: bool,
    pub bpf_wq_supported: bool,
    pub udp_gso_supported: bool,
    pub tcp_congestion_control: String,
    pub bbr_v3_detected: bool,
}

pub fn parse_kernel_release(release: &str) -> (u32, u32, u32) {
    let core = release
        .trim()
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()
        .unwrap_or("");
    let mut parts = core.split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor, patch)
}

pub fn classify_kernel_tier(major: u32, minor: u32) -> &'static str {
    if major >= 7 {
        "enhanced_7x"
    } else if (major, minor) >= (6, 13) {
        "enhanced_6_13_plus"
    } else if (major, minor) >= (6, 12) {
        "baseline_6_12_lts"
    } else {
        "legacy"
    }
}

#[cfg(target_os = "linux")]
fn probe_udp_gso_support() -> bool {
    const UDP_SEGMENT: libc::c_int = 103;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return false;
    }
    let seg: libc::c_int = 1200;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_UDP,
            UDP_SEGMENT,
            (&seg as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    unsafe {
        libc::close(fd);
    }
    rc == 0
}

#[cfg(not(target_os = "linux"))]
fn probe_udp_gso_support() -> bool {
    false
}

/// Probe host kernel capabilities without failing on older or restricted hosts.
pub fn probe_kernel_capabilities() -> KernelCapabilities {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .or_else(|| {
            std::fs::read_to_string("/proc/version")
                .ok()
                .and_then(|v| v.split_whitespace().nth(2).map(str::to_string))
        })
        .unwrap_or_default();
    let (major, minor, patch) = parse_kernel_release(&release);
    let tier = classify_kernel_tier(major, minor);
    let btf_available = Path::new("/sys/kernel/btf/vmlinux").exists();
    let baseline_ok = (major, minor) >= (6, 12);
    let enhanced_ok = (major, minor) >= (6, 13);
    let tcp_congestion_control =
        std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
    let lower_rel = release.to_ascii_lowercase();
    let bbr_v3_detected = tcp_congestion_control.eq_ignore_ascii_case("bbr")
        && (lower_rel.contains("xanmod") || major >= 7);

    KernelCapabilities {
        release,
        major,
        minor,
        patch,
        tier,
        btf_available,
        exit_bypass_guard: baseline_ok && btf_available,
        quadrant_health_lease: baseline_ok,
        bpf_arena_supported: enhanced_ok && btf_available,
        bpf_wq_supported: enhanced_ok && btf_available,
        udp_gso_supported: probe_udp_gso_support(),
        tcp_congestion_control,
        bbr_v3_detected,
    }
}

/// Errno values that mean "this bpf() command (for this map type) is not
/// available on the running kernel":
/// - `EINVAL`: the command number is unknown (pre-5.6 kernels have no
///   batch commands);
/// - `EOPNOTSUPP` (== `ENOTSUP` on Linux): the map type provides no
///   implementation for the command;
/// - `EPERM`: bpf() is restricted (e.g. `kernel.unprivileged_bpf_disabled`
///   without the required capabilities);
/// - `ENOSYS`: the bpf() syscall is missing entirely.
pub fn is_capability_errno(errno: c_long) -> bool {
    errno == libc::EINVAL as c_long
        || errno == libc::EOPNOTSUPP as c_long
        || errno == libc::EPERM as c_long
        || errno == libc::ENOSYS as c_long
}

/// Unknown and supported have the same fallback behavior. Keep only whether
/// the latest decisive observation reported an unsupported command.
#[derive(Debug)]
pub struct BatchCapability(AtomicBool);

impl Default for BatchCapability {
    fn default() -> Self {
        Self::new()
    }
}

impl BatchCapability {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Check whether subsequent attempts should use the per-element fallback.
    pub fn is_unsupported(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// Consume successful/missing results and real errors normally. Preserve
    /// observation order: a late success or `ENOENT` can replace a failure.
    pub fn observe(&self, result: Result<(), c_long>) -> bool {
        match result {
            result if result.is_ok() || result == Err(libc::ENOENT as c_long) => {
                self.0.store(false, Ordering::Relaxed);
                true
            }
            Err(error) if is_capability_errno(error) => {
                self.0.store(true, Ordering::Relaxed);
                false
            }
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_misses_and_runtime_errors_keep_the_command_usable() {
        let cap = BatchCapability::new();
        for result in [
            Ok(()),
            Err(libc::ENOENT as c_long),
            Err(libc::EFAULT as c_long),
            Err(libc::E2BIG as c_long),
        ] {
            assert!(cap.observe(result));
            assert!(!cap.is_unsupported());
        }
    }

    #[test]
    fn capability_results_preserve_observation_order() {
        for errno in [libc::EINVAL, libc::EOPNOTSUPP, libc::EPERM, libc::ENOSYS] {
            let cap = BatchCapability::new();
            for supported in [Ok(()), Err(libc::ENOENT as c_long)] {
                assert!(cap.observe(supported));
                assert!(!cap.observe(Err(errno as c_long)));
                assert!(cap.is_unsupported());
                assert!(cap.observe(Err(libc::EFAULT as c_long)));
                assert!(cap.is_unsupported());
                assert!(cap.observe(supported));
                assert!(!cap.is_unsupported());
            }
        }
    }

    #[test]
    fn kernel_tier_classifies_6_12_lts_and_7_x_correctly() {
        assert_eq!(parse_kernel_release("7.3.3-x64v3-xanmod1"), (7, 3, 3));
        assert_eq!(parse_kernel_release("6.12.27-amd64"), (6, 12, 27));
        assert_eq!(classify_kernel_tier(7, 3), "enhanced_7x");
        assert_eq!(classify_kernel_tier(6, 13), "enhanced_6_13_plus");
        assert_eq!(classify_kernel_tier(6, 12), "baseline_6_12_lts");
        assert_eq!(classify_kernel_tier(6, 6), "legacy");
    }
}
