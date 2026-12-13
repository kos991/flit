//! Active L1 DNS invalidation sink.
//!
//! `ProjectionEventV2` is allowed to *revoke* an in-kernel L1 DNS answer
//! (`NXDOMAIN`, `TTL=0`, `Flush`, `Invalidate`, DNSSEC `Bogus`, or a
//! `policy_generation` change).  The projection engine never writes the arena
//! directly for those signals: it hands them to an [`ArenaL1Sink`], so the
//! datapath owner (M1/Codex) can plug in the dedicated seqlock-aware
//! `ArenaView::invalidate_l1_dns` entry point without touching this module.
//!
//! [`ArenaViewL1Sink`] is the default adapter for today's frozen `ArenaView`.
//! It performs the same volatile slot touch as `ArenaView::upsert_dns_l1`, only
//! clearing `valid` after verifying the slot still belongs to the requested
//! qname (FNV hash + wire length + wire bytes).  When M1 lands the seqlock
//! invalidation helper, swapping the adapter is a one-line change:
//!
//! ```ignore
//! bridge.with_l1_sink(Arc::new(M1ArenaSeqlockL1Sink::new(arena)));
//! ```

use std::sync::Arc;
use std::sync::atomic::{Ordering, fence};

use crate::arena::{
    ArenaView, CORE7_DNS_L1_MASK, CORE7_DNS_L1_SLOTS, encode_dns_wire_qname, fnv1a_64_lower,
};

/// Active invalidation channel from the projection layer into the L1 DNS cache.
///
/// Implementations must be cheap, non-blocking and safe to call while the
/// projection engine lock is held.  They must not call back into
/// [`super::event::ProjectionEventEngine`].
pub trait ArenaL1Sink: Send + Sync {
    /// Drop the cached L1 answer for `domain`.
    ///
    /// Returns `true` when a live entry was actually removed.
    fn invalidate_l1_dns(&self, domain: &str) -> bool;

    /// Drop every cached L1 answer (policy-generation change / `Flush`).
    ///
    /// Returns the number of live entries that were removed.
    fn flush_l1_dns(&self) -> usize;
}

/// Sink that discards invalidations; useful before the arena is mapped and in
/// unit tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopL1Sink;

impl ArenaL1Sink for NoopL1Sink {
    fn invalidate_l1_dns(&self, _domain: &str) -> bool {
        false
    }

    fn flush_l1_dns(&self) -> usize {
        0
    }
}

/// Default [`ArenaL1Sink`] backed by the current zero-copy [`ArenaView`].
///
/// The kernel reads `core7_dns_l1[slot].valid` before serving an in-kernel
/// UDP:53 reply, so clearing `valid` with a release fence is immediately
/// effective for every new packet while leaving the rest of the slot (qname,
/// hit counters) readable by diagnostics.
pub struct ArenaViewL1Sink {
    arena: Arc<ArenaView>,
}

impl std::fmt::Debug for ArenaViewL1Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArenaViewL1Sink").finish_non_exhaustive()
    }
}

impl ArenaViewL1Sink {
    pub fn new(arena: Arc<ArenaView>) -> Self {
        Self { arena }
    }
}

impl ArenaL1Sink for ArenaViewL1Sink {
    fn invalidate_l1_dns(&self, domain: &str) -> bool {
        let Some(wire) = encode_dns_wire_qname(domain) else {
            return false;
        };
        let hash = fnv1a_64_lower(&wire);
        let slot = (hash as usize) & CORE7_DNS_L1_MASK;
        let ptr = self.arena.raw_ptr();
        // SAFETY: `raw_ptr` points at a live `MAP_SHARED` arena mapping and
        // `slot` is masked into `[0, CORE7_DNS_L1_SLOTS)`.  The volatile write
        // matches `ArenaView::upsert_dns_l1` and is ordered by the release
        // fence so the eBPF datapath observes the cleared `valid` byte.
        unsafe {
            let entry = &mut (*ptr).dns_l1[slot];
            let live = entry.valid != 0
                && entry.qname_hash == hash
                && entry.qname_wire_len as usize == wire.len()
                && entry.qname_wire[..wire.len()] == wire[..];
            if live {
                std::ptr::write_volatile(&mut entry.valid, 0u8);
                fence(Ordering::Release);
            }
            live
        }
    }

    fn flush_l1_dns(&self) -> usize {
        let ptr = self.arena.raw_ptr();
        let mut removed = 0usize;
        // SAFETY: same invariants as `invalidate_l1_dns`; the loop stays inside
        // the fixed-size L1 slot array.
        unsafe {
            for slot in 0..CORE7_DNS_L1_SLOTS {
                let entry = &mut (*ptr).dns_l1[slot];
                if entry.valid != 0 {
                    std::ptr::write_volatile(&mut entry.valid, 0u8);
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            fence(Ordering::Release);
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingSink {
        invalidated: Mutex<Vec<String>>,
        flushed: Mutex<usize>,
    }

    impl ArenaL1Sink for RecordingSink {
        fn invalidate_l1_dns(&self, domain: &str) -> bool {
            self.invalidated.lock().unwrap().push(domain.to_string());
            true
        }

        fn flush_l1_dns(&self) -> usize {
            *self.flushed.lock().unwrap() += 1;
            7
        }
    }

    #[test]
    fn noop_sink_is_inert() {
        let sink = NoopL1Sink;
        assert!(!sink.invalidate_l1_dns("example.cn"));
        assert_eq!(sink.flush_l1_dns(), 0);
    }

    #[test]
    fn trait_object_works_behind_arc() {
        let sink: Arc<dyn ArenaL1Sink> = Arc::new(RecordingSink::default());
        assert!(sink.invalidate_l1_dns("a.example"));
        assert_eq!(sink.flush_l1_dns(), 7);
    }
}
