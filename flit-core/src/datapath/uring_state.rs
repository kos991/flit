//! Pure-`std` `io_uring` relay v2 policy and per-connection recv state machine.
//!
//! Kept free of OS-specific (`libc` / `std::os::fd`) dependencies so unit tests
//! can run cleanly on any host toolchain as well as inside Linux CI.

use std::sync::atomic::{AtomicUsize, Ordering};

pub const URING_SLAB_BUF_SIZE: usize = 64 * 1024;
pub const URING_PBUF_SIZE: u32 = 16 * 1024;
pub const URING_ZC_THRESHOLD: usize = 16 * 1024;
pub const URING_DEFAULT_MAX_INFLIGHT_RECV: u8 = 4;

/// `ENOBUFS` on Linux (x86_64/aarch64/generic).
pub const LINUX_ENOBUFS: i32 = 105;
/// `ECANCELED` on Linux (x86_64/aarch64/generic).
pub const LINUX_ECANCELED: i32 = 125;

/// Default-off opt-in gate: `FLIT_ENABLE_URING=1` enables the pool, while
/// `FLIT_DISABLE_URING=1` acts as a hard kill switch overriding it.
pub fn parse_uring_enable_env(enable_val: Option<&str>, disable_val: Option<&str>) -> bool {
    enable_val == Some("1") && disable_val != Some("1")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UringPoolConfig {
    pub shards: usize,
    pub send_slots_per_shard: u32,
    pub pbuf_count_per_shard: u32,
    pub pbuf_size: u32,
    pub ring_entries: u32,
    pub max_inflight_recv_per_conn: u8,
}

impl UringPoolConfig {
    pub fn from_mem_mb(workers: usize, mem_mb: Option<u64>) -> Self {
        let shards = workers.clamp(1, 4);
        if mem_mb.is_some_and(|m| m < 1536) {
            Self {
                shards,
                send_slots_per_shard: 8,
                pbuf_count_per_shard: 64,
                pbuf_size: URING_PBUF_SIZE,
                ring_entries: 512,
                max_inflight_recv_per_conn: URING_DEFAULT_MAX_INFLIGHT_RECV,
            }
        } else {
            Self {
                shards,
                send_slots_per_shard: 16,
                pbuf_count_per_shard: 128,
                pbuf_size: URING_PBUF_SIZE,
                ring_entries: 1024,
                max_inflight_recv_per_conn: URING_DEFAULT_MAX_INFLIGHT_RECV,
            }
        }
    }
}

pub(crate) fn select_round_robin_shard(counter: &AtomicUsize, shard_count: usize) -> usize {
    if shard_count <= 1 {
        return 0;
    }
    counter.fetch_add(1, Ordering::Relaxed) % shard_count
}

pub(crate) fn should_use_send_zc(zc_enabled: bool, len: usize) -> bool {
    zc_enabled && len >= URING_ZC_THRESHOLD
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecvAction {
    None,
    PauseCancelActive,
    PauseWaitBuffers,
    WaitForBuffer,
    Rearm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecvCqeOutcome {
    Eof,
    Error(i32),
    WaitEnobufs,
    CancelledRearm,
    CancelledNoop,
}

#[derive(Clone, Debug)]
pub(crate) struct ConnRecvState {
    pub armed: bool,
    pub cancelling_for_fairness: bool,
    pub waiting_enobufs: bool,
    pub closed: bool,
    pub inflight: u8,
    pub max_inflight: u8,
}

impl ConnRecvState {
    pub fn new(max_inflight: u8) -> Self {
        Self {
            armed: false,
            cancelling_for_fairness: false,
            waiting_enobufs: false,
            closed: false,
            inflight: 0,
            max_inflight: max_inflight.max(1),
        }
    }

    pub fn mark_armed(&mut self) {
        if !self.closed {
            self.armed = true;
            self.waiting_enobufs = false;
            self.cancelling_for_fairness = false;
        }
    }

    pub fn mark_closed(&mut self) {
        self.closed = true;
        self.armed = false;
        self.cancelling_for_fairness = false;
        self.waiting_enobufs = false;
    }

    /// Process a data-bearing recv CQE (`res > 0`).
    pub fn on_data_received(&mut self, has_more: bool) -> RecvAction {
        if !has_more {
            self.armed = false;
            self.cancelling_for_fairness = false;
        }
        self.inflight = self.inflight.saturating_add(1);
        if self.closed {
            return RecvAction::None;
        }
        if self.inflight >= self.max_inflight {
            if self.armed && !self.cancelling_for_fairness {
                self.cancelling_for_fairness = true;
                return RecvAction::PauseCancelActive;
            }
            return RecvAction::PauseWaitBuffers;
        }
        if !self.armed {
            return RecvAction::Rearm;
        }
        RecvAction::None
    }

    /// Process a non-positive recv CQE (`res <= 0`).
    pub fn on_cqe_terminated(&mut self, res: i32) -> RecvCqeOutcome {
        self.armed = false;
        let was_fairness_cancel = self.cancelling_for_fairness;
        self.cancelling_for_fairness = false;
        if res == 0 {
            self.mark_closed();
            return RecvCqeOutcome::Eof;
        }
        if res == -LINUX_ENOBUFS {
            if !self.closed {
                self.waiting_enobufs = true;
            }
            return RecvCqeOutcome::WaitEnobufs;
        }
        if res == -LINUX_ECANCELED && was_fairness_cancel {
            if !self.closed && self.inflight < self.max_inflight {
                return RecvCqeOutcome::CancelledRearm;
            }
            return RecvCqeOutcome::CancelledNoop;
        }
        if res == -LINUX_ECANCELED {
            return RecvCqeOutcome::CancelledNoop;
        }
        self.mark_closed();
        RecvCqeOutcome::Error(-res)
    }

    /// Process a `PbufChunk` buffer return from userspace.
    pub fn on_buf_returned(&mut self) -> RecvAction {
        self.inflight = self.inflight.saturating_sub(1);
        if !self.closed && !self.armed && !self.cancelling_for_fairness && self.inflight < self.max_inflight
        {
            self.waiting_enobufs = false;
            return RecvAction::Rearm;
        }
        if self.waiting_enobufs {
            return RecvAction::WaitForBuffer;
        }
        RecvAction::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uring_enable_env_defaults_off_and_honors_disable_override() {
        assert!(!parse_uring_enable_env(None, None));
        assert!(!parse_uring_enable_env(Some("0"), None));
        assert!(!parse_uring_enable_env(Some(""), None));
        assert!(parse_uring_enable_env(Some("1"), None));
        assert!(parse_uring_enable_env(Some("1"), Some("0")));
        assert!(!parse_uring_enable_env(Some("1"), Some("1")));
        assert!(!parse_uring_enable_env(None, Some("1")));
    }

    #[test]
    fn pool_config_respects_16mib_budget_and_low_mem_halving() {
        let normal = UringPoolConfig::from_mem_mb(4, Some(4096));
        assert_eq!(normal.shards, 4);
        assert_eq!(normal.send_slots_per_shard, 16);
        assert_eq!(normal.pbuf_count_per_shard, 128);
        assert_eq!(normal.pbuf_size, 16 * 1024);
        assert_eq!(normal.ring_entries, 1024);
        let data_bytes = (normal.shards as u64)
            * ((normal.send_slots_per_shard as u64) * (URING_SLAB_BUF_SIZE as u64)
                + (normal.pbuf_count_per_shard as u64) * (normal.pbuf_size as u64));
        assert_eq!(data_bytes, 12 * 1024 * 1024);

        let low = UringPoolConfig::from_mem_mb(8, Some(1024));
        assert_eq!(low.shards, 4);
        assert_eq!(low.send_slots_per_shard, 8);
        assert_eq!(low.pbuf_count_per_shard, 64);
        assert_eq!(low.ring_entries, 512);
        assert!(low.pbuf_count_per_shard.is_power_of_two());
    }

    #[test]
    fn round_robin_shard_assignment_is_balanced_across_4_shards() {
        let counter = AtomicUsize::new(0);
        let mut counts = [0usize; 4];
        for _ in 0..100 {
            counts[select_round_robin_shard(&counter, 4)] += 1;
        }
        assert_eq!(counts, [25, 25, 25, 25]);
    }

    #[test]
    fn send_zc_threshold_gates_at_16kib() {
        assert!(!should_use_send_zc(true, 16_383));
        assert!(should_use_send_zc(true, 16_384));
        assert!(should_use_send_zc(true, 65_536));
        assert!(!should_use_send_zc(false, 65_536));
    }

    #[test]
    fn conn_recv_state_enforces_k4_cap_and_rearms_after_return() {
        let mut st = ConnRecvState::new(4);
        st.mark_armed();
        assert_eq!(st.on_data_received(true), RecvAction::None);
        assert_eq!(st.on_data_received(true), RecvAction::None);
        assert_eq!(st.on_data_received(true), RecvAction::None);
        assert_eq!(st.on_data_received(true), RecvAction::PauseCancelActive);
        assert_eq!(st.inflight, 4);

        // Fairness cancel arrives while inflight == 4 -> stay paused.
        assert_eq!(
            st.on_cqe_terminated(-LINUX_ECANCELED),
            RecvCqeOutcome::CancelledNoop
        );
        // Returning 1 buffer drops inflight to 3 -> re-arm.
        assert_eq!(st.on_buf_returned(), RecvAction::Rearm);
        st.mark_armed();
        // While already armed, further buffer returns do not double-arm.
        assert_eq!(st.on_buf_returned(), RecvAction::None);

        // If kernel drops F_MORE early with inflight < K, re-arm immediately.
        assert_eq!(st.on_data_received(false), RecvAction::Rearm);
    }

    #[test]
    fn conn_recv_state_treats_enobufs_as_pending_rearm_not_eof() {
        let mut st = ConnRecvState::new(4);
        st.mark_armed();
        assert_eq!(
            st.on_cqe_terminated(-LINUX_ENOBUFS),
            RecvCqeOutcome::WaitEnobufs
        );
        assert!(!st.closed);
        assert!(st.waiting_enobufs);
        assert_eq!(st.on_buf_returned(), RecvAction::Rearm);
        assert!(!st.waiting_enobufs);

        st.mark_armed();
        assert_eq!(st.on_cqe_terminated(0), RecvCqeOutcome::Eof);
        assert!(st.closed);
        assert_eq!(st.on_buf_returned(), RecvAction::None);

        let mut st2 = ConnRecvState::new(4);
        st2.mark_armed();
        assert_eq!(st2.on_cqe_terminated(-104), RecvCqeOutcome::Error(104));
        assert!(st2.closed);
    }
}
