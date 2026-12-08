//! Kernel-level `SIGKILL` / crash bypass failsafe.
//!
//! Attached to `sched:sched_process_exit` (natively supported on Linux 6.12 LTS
//! and Linux 7.x). When the armed `honk-core` thread-group leader (`tgid == tid`)
//! terminates without graceful userspace disarm, immediately clears
//! `DATAPATH_STATE_MAP[0] = 0` so TC ingress/egress hooks switch to direct
//! `TC_ACT_UNSPEC` pass-through in microseconds.

use aya_ebpf::macros::tracepoint;
use aya_ebpf::programs::TracePointContext;
use aya_ebpf_bindings::helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns};

use crate::maps::{DATAPATH_STATE_MAP, EXIT_GUARD_STATE_MAP};

#[tracepoint(category = "sched", name = "sched_process_exit")]
pub fn honk_exit_bypass_guard(_ctx: TracePointContext) -> u32 {
    let armed_pid = match EXIT_GUARD_STATE_MAP.get(0) {
        Some(pid) if *pid != 0 => *pid as u32,
        _ => return 0,
    };
    let pid_tgid = unsafe { bpf_get_current_pid_tgid() };
    let tgid = (pid_tgid >> 32) as u32;
    let tid = (pid_tgid & 0xffff_ffff) as u32;
    if tgid == armed_pid && tid == armed_pid {
        if let Some(state) = DATAPATH_STATE_MAP.get_ptr_mut(0) {
            unsafe {
                *state = 0;
            }
        }
        if let Some(ts) = EXIT_GUARD_STATE_MAP.get_ptr_mut(1) {
            unsafe {
                *ts = bpf_ktime_get_ns();
            }
        }
    }
    0
}
