//! `ProjectionEventV2` ordering, de-duplication and active L1 invalidation.
//!
//! The engine is transport agnostic: the loopback HTTP `:9526` compatibility
//! endpoint (`POST /projection`) and the future binary UDS projection entry
//! both feed the same [`ProjectionEventEngine`].  It owns three pieces of
//! state that must never drift apart:
//!
//! * a per-`producer_id` `(epoch, sequence)` cursor so replayed / reordered
//!   events can never roll an answer back,
//! * the `policy_generation` watermark; any change sweeps the whole L1 DNS
//!   cache before the new generation is admitted,
//! * the last accepted answer per qname, so negative answers and TTL=0
//!   revocations have something concrete to invalidate.
//!
//! Active revocation is delegated to an [`ArenaL1Sink`] instead of poking the
//! arena here, keeping the M1 seqlock invalidation swap local to the adapter.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use serde::Serialize;

use crate::contracts::{DnssecState, ProjectionEventV2, ProjectionOp};

use super::sink::{ArenaL1Sink, NoopL1Sink};

/// Wire-form rcodes are sometimes spelled `NO_ERROR` / `noerror`; normalise
/// before classifying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RcodeClass {
    NoError,
    NxDomain,
    Other,
}

pub fn classify_rcode(rcode: &str) -> RcodeClass {
    let compact: String = rcode
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '_')
        .collect::<String>()
        .to_ascii_uppercase();
    match compact.as_str() {
        "" | "0" | "NOERROR" => RcodeClass::NoError,
        "3" | "NXDOMAIN" => RcodeClass::NxDomain,
        _ => RcodeClass::Other,
    }
}

/// Lowercase, dot-terminated-stripped qname form used by the arena and the
/// legacy `:9526` bridge.
pub fn normalize_qname(qname: &str) -> String {
    qname.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Why an event was rejected by the `(epoch, sequence)` gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleReason {
    OlderEpoch,
    DuplicateSequence,
    OutOfOrderSequence,
}

/// Why an accepted event did not produce a cached answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreReason {
    EmptyQname,
    NonCacheableRcode,
    /// Refused by the local-domain / no-silent-downgrade protection guard.
    DegradationBlocked,
}

/// Why an L1 entry was actively revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidateReason {
    OpInvalidate,
    OpFlush,
    NxDomain,
    NoData,
    TtlZero,
    DnssecBogus,
}

/// A positive answer admitted into the V2 projection state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppliedAnswer {
    pub producer_id: String,
    pub epoch: u64,
    pub sequence: u64,
    pub qname: String,
    pub scope_id: String,
    pub policy_generation: u64,
    pub rrset: Vec<IpAddr>,
    pub remaining_ttl: u32,
    pub dnssec_state: DnssecState,
    /// The event was accepted under a brand-new `policy_generation`, so the
    /// caller must treat previously projected entries as revoked.
    pub generation_changed: bool,
}

/// An active revocation (one qname, or the whole L1 cache).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Invalidation {
    /// `None` when the whole cache was swept.
    pub qname: Option<String>,
    pub flush_all: bool,
    pub reason: InvalidateReason,
    pub l1_entries_removed: usize,
    pub generation_changed: bool,
    pub policy_generation: u64,
}

/// Result of feeding one event into the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum EventOutcome {
    Applied(AppliedAnswer),
    Invalidated(Invalidation),
    Stale {
        producer_id: String,
        epoch: u64,
        sequence: u64,
        reason: StaleReason,
    },
    Ignored {
        qname: String,
        reason: IgnoreReason,
    },
}

/// Last accepted answer for one qname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedAnswer {
    pub qname: String,
    pub scope_id: String,
    pub policy_generation: u64,
    pub rrset: Vec<IpAddr>,
    pub remaining_ttl: u32,
    pub rcode: String,
    pub dnssec_state: DnssecState,
    pub producer_id: String,
    pub epoch: u64,
    pub sequence: u64,
}

/// Ordering cursor of one projection producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProducerCursor {
    pub epoch: u64,
    pub last_sequence: u64,
}

/// Monotonic counters surfaced by `/stats` and diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventStats {
    pub accepted: u64,
    pub applied: u64,
    pub invalidated: u64,
    pub stale: u64,
    pub ignored: u64,
    pub duplicate_sequences: u64,
    pub out_of_order_sequences: u64,
    pub older_epoch_events: u64,
    pub generation_flushes: u64,
    pub l1_invalidations: u64,
    pub l1_flush_sweeps: u64,
}

#[derive(Default)]
struct EngineState {
    cursor: HashMap<String, ProducerCursor>,
    policy_generation: Option<u64>,
    domains: HashMap<String, CachedAnswer>,
    stats: EventStats,
}

/// Thread-safe `ProjectionEventV2` applier.
pub struct ProjectionEventEngine {
    sink: Arc<dyn ArenaL1Sink>,
    inner: Mutex<EngineState>,
}

impl std::fmt::Debug for ProjectionEventEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("ProjectionEventEngine")
            .field("producers", &inner.cursor.len())
            .field("domains", &inner.domains.len())
            .field("policy_generation", &inner.policy_generation)
            .field("stats", &inner.stats)
            .finish()
    }
}

impl ProjectionEventEngine {
    pub fn new(sink: Arc<dyn ArenaL1Sink>) -> Self {
        Self {
            sink,
            inner: Mutex::new(EngineState::default()),
        }
    }

    /// Engine without an arena; used before the datapath is mapped and by
    /// tests that do not care about L1 revocation side effects.
    pub fn with_noop_sink() -> Self {
        Self::new(Arc::new(NoopL1Sink))
    }

    /// Feed one event.  Never panics on poisoned state.
    pub fn apply(&self, event: &ProjectionEventV2) -> EventOutcome {
        let qname = normalize_qname(&event.qname);
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);

        // 1. Ordering gate: stale epochs, replays and out-of-order sequences
        //    are rejected before they can touch generation or L1 state.
        if let Some(cursor) = inner.cursor.get(&event.producer_id).copied() {
            if event.epoch < cursor.epoch {
                inner.stats.stale += 1;
                inner.stats.older_epoch_events += 1;
                return EventOutcome::Stale {
                    producer_id: event.producer_id.clone(),
                    epoch: event.epoch,
                    sequence: event.sequence,
                    reason: StaleReason::OlderEpoch,
                };
            }
            if event.epoch == cursor.epoch {
                if event.sequence < cursor.last_sequence {
                    inner.stats.stale += 1;
                    inner.stats.out_of_order_sequences += 1;
                    return EventOutcome::Stale {
                        producer_id: event.producer_id.clone(),
                        epoch: event.epoch,
                        sequence: event.sequence,
                        reason: StaleReason::OutOfOrderSequence,
                    };
                }
                if event.sequence == cursor.last_sequence {
                    inner.stats.stale += 1;
                    inner.stats.duplicate_sequences += 1;
                    return EventOutcome::Stale {
                        producer_id: event.producer_id.clone(),
                        epoch: event.epoch,
                        sequence: event.sequence,
                        reason: StaleReason::DuplicateSequence,
                    };
                }
            }
        }
        inner.cursor.insert(
            event.producer_id.clone(),
            ProducerCursor {
                epoch: event.epoch,
                last_sequence: event.sequence,
            },
        );
        inner.stats.accepted += 1;

        // 2. A policy generation change invalidates every in-kernel answer of
        //    the previous generation before the new event is interpreted.
        let mut generation_changed = false;
        if inner
            .policy_generation
            .is_some_and(|current| current != event.policy_generation)
        {
            let removed = self.sink.flush_l1_dns();
            inner.domains.clear();
            inner.stats.generation_flushes += 1;
            inner.stats.l1_flush_sweeps += 1;
            inner.stats.l1_invalidations += removed as u64;
            generation_changed = true;
        }
        inner.policy_generation = Some(event.policy_generation);

        // 3. Interpret the operation with the L1 sink.
        match event.operation {
            ProjectionOp::Flush => self.invalidate(
                &mut inner,
                None,
                true,
                InvalidateReason::OpFlush,
                generation_changed,
                event.policy_generation,
            ),
            ProjectionOp::Invalidate => {
                if qname.is_empty() {
                    inner.stats.ignored += 1;
                    return EventOutcome::Ignored {
                        qname,
                        reason: IgnoreReason::EmptyQname,
                    };
                }
                inner.domains.remove(&qname);
                self.invalidate(
                    &mut inner,
                    Some(qname),
                    false,
                    InvalidateReason::OpInvalidate,
                    generation_changed,
                    event.policy_generation,
                )
            }
            ProjectionOp::Upsert => {
                if qname.is_empty() {
                    inner.stats.ignored += 1;
                    return EventOutcome::Ignored {
                        qname,
                        reason: IgnoreReason::EmptyQname,
                    };
                }
                match classify_rcode(&event.rcode) {
                    RcodeClass::NxDomain => {
                        inner.domains.remove(&qname);
                        self.invalidate(
                            &mut inner,
                            Some(qname),
                            false,
                            InvalidateReason::NxDomain,
                            generation_changed,
                            event.policy_generation,
                        )
                    }
                    RcodeClass::Other => {
                        inner.stats.ignored += 1;
                        EventOutcome::Ignored {
                            qname,
                            reason: IgnoreReason::NonCacheableRcode,
                        }
                    }
                    RcodeClass::NoError => {
                        if event.dnssec_state == DnssecState::Bogus {
                            inner.domains.remove(&qname);
                            return self.invalidate(
                                &mut inner,
                                Some(qname),
                                false,
                                InvalidateReason::DnssecBogus,
                                generation_changed,
                                event.policy_generation,
                            );
                        }
                        if event.remaining_ttl == 0 {
                            // RFC 2308: TTL=0 must not be cached and any cached
                            // copy must be expired immediately.
                            inner.domains.remove(&qname);
                            return self.invalidate(
                                &mut inner,
                                Some(qname),
                                false,
                                InvalidateReason::TtlZero,
                                generation_changed,
                                event.policy_generation,
                            );
                        }
                        if event.rrset.is_empty() {
                            // NOERROR/NODATA: never-positive, revoke any
                            // previously projected A/AAAA answer.
                            inner.domains.remove(&qname);
                            return self.invalidate(
                                &mut inner,
                                Some(qname),
                                false,
                                InvalidateReason::NoData,
                                generation_changed,
                                event.policy_generation,
                            );
                        }
                        inner.domains.insert(
                            qname.clone(),
                            CachedAnswer {
                                qname: qname.clone(),
                                scope_id: event.scope_id.clone(),
                                policy_generation: event.policy_generation,
                                rrset: event.rrset.clone(),
                                remaining_ttl: event.remaining_ttl,
                                rcode: event.rcode.clone(),
                                dnssec_state: event.dnssec_state,
                                producer_id: event.producer_id.clone(),
                                epoch: event.epoch,
                                sequence: event.sequence,
                            },
                        );
                        inner.stats.applied += 1;
                        EventOutcome::Applied(AppliedAnswer {
                            producer_id: event.producer_id.clone(),
                            epoch: event.epoch,
                            sequence: event.sequence,
                            qname,
                            scope_id: event.scope_id.clone(),
                            policy_generation: event.policy_generation,
                            rrset: event.rrset.clone(),
                            remaining_ttl: event.remaining_ttl,
                            dnssec_state: event.dnssec_state,
                            generation_changed,
                        })
                    }
                }
            }
        }
    }

    fn invalidate(
        &self,
        inner: &mut EngineState,
        qname: Option<String>,
        flush_all: bool,
        reason: InvalidateReason,
        generation_changed: bool,
        policy_generation: u64,
    ) -> EventOutcome {
        let removed = if flush_all {
            inner.domains.clear();
            self.sink.flush_l1_dns()
        } else if let Some(domain) = qname.as_deref() {
            usize::from(self.sink.invalidate_l1_dns(domain))
        } else {
            0
        };
        inner.stats.invalidated += 1;
        inner.stats.l1_invalidations += removed as u64;
        if flush_all {
            inner.stats.l1_flush_sweeps += 1;
        }
        EventOutcome::Invalidated(Invalidation {
            qname,
            flush_all,
            reason,
            l1_entries_removed: usize::from(removed),
            generation_changed,
            policy_generation,
        })
    }

    pub fn stats(&self) -> EventStats {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stats
    }

    pub fn policy_generation(&self) -> Option<u64> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .policy_generation
    }

    pub fn cursor(&self, producer_id: &str) -> Option<ProducerCursor> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cursor
            .get(producer_id)
            .copied()
    }

    pub fn last_sequence(&self, producer_id: &str) -> Option<u64> {
        self.cursor(producer_id).map(|cursor| cursor.last_sequence)
    }

    /// Revoke a cached V2 answer and its in-kernel L1 entry without touching the
    /// producer cursor.
    ///
    /// Protection guards reject an event *before* it is ordered (so the stale
    /// cursor is deliberately left alone); this is the explicit L1 invalidation
    /// the caller must perform instead of applying downgraded data.
    pub fn invalidate_cached_domain(&self, domain: &str) -> bool {
        let qname = normalize_qname(domain);
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.domains.remove(&qname);
        self.sink.invalidate_l1_dns(&qname)
    }

    /// Last accepted answer for `qname`.
    pub fn domain(&self, qname: &str) -> Option<CachedAnswer> {
        let qname = normalize_qname(qname);
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .domains
            .get(&qname)
            .cloned()
    }

    /// Deterministically ordered snapshot of every live V2 answer.
    pub fn domains(&self) -> Vec<CachedAnswer> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut rows: Vec<CachedAnswer> = inner.domains.values().cloned().collect();
        rows.sort_by(|left, right| left.qname.cmp(&right.qname));
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct RecordingSink {
        invalidated: Mutex<Vec<String>>,
        flush_calls: AtomicUsize,
        flush_result: AtomicUsize,
    }

    impl ArenaL1Sink for RecordingSink {
        fn invalidate_l1_dns(&self, domain: &str) -> bool {
            self.invalidated.lock().unwrap().push(domain.to_string());
            true
        }

        fn flush_l1_dns(&self) -> usize {
            self.flush_calls.fetch_add(1, Ordering::Relaxed);
            self.flush_result.load(Ordering::Relaxed)
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    fn event(sequence: u64) -> ProjectionEventV2 {
        ProjectionEventV2 {
            version: 2,
            producer_id: "oxidns-main".to_string(),
            epoch: 7,
            sequence,
            operation: ProjectionOp::Upsert,
            qname: "www.example.cn.".to_string(),
            qtype: 1,
            scope_id: "global".to_string(),
            policy_generation: 3,
            rrset: vec![ip(1)],
            rcode: "NOERROR".to_string(),
            remaining_ttl: 300,
            dnssec_state: DnssecState::Secure,
            upstream_id: Some("dot-cn".to_string()),
        }
    }

    #[test]
    fn upsert_normalises_qname_and_records_answer() {
        let sink = Arc::new(RecordingSink::default());
        let engine = ProjectionEventEngine::new(sink.clone());
        let outcome = engine.apply(&event(0));
        let EventOutcome::Applied(applied) = outcome else {
            panic!("expected applied, got {outcome:?}");
        };
        assert_eq!(applied.qname, "www.example.cn");
        assert_eq!(applied.rrset, vec![ip(1)]);
        assert!(!applied.generation_changed);
        assert_eq!(engine.domain("WWW.Example.CN").unwrap().remaining_ttl, 300);
        assert_eq!(engine.policy_generation(), Some(3));
        assert!(sink.invalidated.lock().unwrap().is_empty());
    }

    #[test]
    fn duplicate_and_out_of_order_sequences_are_stale() {
        let engine = ProjectionEventEngine::with_noop_sink();
        assert!(matches!(engine.apply(&event(5)), EventOutcome::Applied(_)));
        assert_eq!(
            engine.apply(&event(5)),
            EventOutcome::Stale {
                producer_id: "oxidns-main".to_string(),
                epoch: 7,
                sequence: 5,
                reason: StaleReason::DuplicateSequence,
            }
        );
        assert_eq!(
            engine.apply(&event(3)),
            EventOutcome::Stale {
                producer_id: "oxidns-main".to_string(),
                epoch: 7,
                sequence: 3,
                reason: StaleReason::OutOfOrderSequence,
            }
        );
        assert!(matches!(engine.apply(&event(6)), EventOutcome::Applied(_)));
        assert_eq!(engine.last_sequence("oxidns-main"), Some(6));
        let stats = engine.stats();
        assert_eq!(stats.duplicate_sequences, 1);
        assert_eq!(stats.out_of_order_sequences, 1);
        assert_eq!(stats.accepted, 2);
        assert_eq!(stats.stale, 2);
    }

    #[test]
    fn newer_epoch_resets_sequence_and_older_epoch_is_stale() {
        let engine = ProjectionEventEngine::with_noop_sink();
        let mut first = event(100);
        first.epoch = 1;
        assert!(matches!(engine.apply(&first), EventOutcome::Applied(_)));

        let mut second = event(1);
        second.epoch = 2;
        assert!(matches!(engine.apply(&second), EventOutcome::Applied(_)));
        assert_eq!(
            engine.cursor("oxidns-main"),
            Some(ProducerCursor {
                epoch: 2,
                last_sequence: 1
            })
        );

        let mut replay = event(101);
        replay.epoch = 1;
        assert_eq!(
            engine.apply(&replay),
            EventOutcome::Stale {
                producer_id: "oxidns-main".to_string(),
                epoch: 1,
                sequence: 101,
                reason: StaleReason::OlderEpoch,
            }
        );
        assert_eq!(engine.stats().older_epoch_events, 1);
    }

    #[test]
    fn multi_ip_rrset_keeps_every_address() {
        let engine = ProjectionEventEngine::with_noop_sink();
        let mut ev = event(0);
        ev.rrset = vec![ip(2), ip(3), ip(4)];
        let EventOutcome::Applied(applied) = engine.apply(&ev) else {
            panic!("expected applied");
        };
        assert_eq!(applied.rrset.len(), 3);
        let cached = engine.domain("www.example.cn").unwrap();
        assert_eq!(cached.rrset, vec![ip(2), ip(3), ip(4)]);
    }

    #[test]
    fn ttl_zero_actively_invalidates_l1_and_state() {
        let sink = Arc::new(RecordingSink::default());
        let engine = ProjectionEventEngine::new(sink.clone());
        assert!(matches!(engine.apply(&event(0)), EventOutcome::Applied(_)));

        let mut zero = event(1);
        zero.remaining_ttl = 0;
        let EventOutcome::Invalidated(invalidation) = engine.apply(&zero) else {
            panic!("expected invalidation");
        };
        assert_eq!(invalidation.reason, InvalidateReason::TtlZero);
        assert_eq!(invalidation.qname.as_deref(), Some("www.example.cn"));
        assert!(!invalidation.flush_all);
        assert_eq!(invalidation.l1_entries_removed, 1);
        assert_eq!(
            sink.invalidated.lock().unwrap().clone(),
            vec!["www.example.cn".to_string()]
        );
        assert!(engine.domain("www.example.cn").is_none());
    }

    #[test]
    fn nxdomain_actively_invalidates_l1() {
        let sink = Arc::new(RecordingSink::default());
        let engine = ProjectionEventEngine::new(sink.clone());
        assert!(matches!(engine.apply(&event(0)), EventOutcome::Applied(_)));

        let mut nx = event(1);
        nx.rcode = "NXDOMAIN".to_string();
        nx.rrset.clear();
        let EventOutcome::Invalidated(invalidation) = engine.apply(&nx) else {
            panic!("expected invalidation");
        };
        assert_eq!(invalidation.reason, InvalidateReason::NxDomain);
        assert_eq!(sink.invalidated.lock().unwrap().len(), 1);
        assert!(engine.domain("www.example.cn").is_none());
    }

    #[test]
    fn other_rcodes_are_ignored_without_evicting() {
        let sink = Arc::new(RecordingSink::default());
        let engine = ProjectionEventEngine::new(sink.clone());
        assert!(matches!(engine.apply(&event(0)), EventOutcome::Applied(_)));

        let mut servfail = event(1);
        servfail.rcode = "SERVFAIL".to_string();
        assert_eq!(
            engine.apply(&servfail),
            EventOutcome::Ignored {
                qname: "www.example.cn".to_string(),
                reason: IgnoreReason::NonCacheableRcode,
            }
        );
        assert!(sink.invalidated.lock().unwrap().is_empty());
        assert!(engine.domain("www.example.cn").is_some());
    }

    #[test]
    fn dnssec_bogus_is_not_projected() {
        let sink = Arc::new(RecordingSink::default());
        let engine = ProjectionEventEngine::new(sink.clone());
        let mut bogus = event(0);
        bogus.dnssec_state = DnssecState::Bogus;
        let EventOutcome::Invalidated(invalidation) = engine.apply(&bogus) else {
            panic!("expected invalidation");
        };
        assert_eq!(invalidation.reason, InvalidateReason::DnssecBogus);
        assert!(engine.domains().is_empty());
    }

    #[test]
    fn invalidate_and_flush_operations_hit_the_sink() {
        let sink = Arc::new(RecordingSink::default());
        sink.flush_result.store(9, Ordering::Relaxed);
        let engine = ProjectionEventEngine::new(sink.clone());
        assert!(matches!(engine.apply(&event(0)), EventOutcome::Applied(_)));

        let mut invalidate = event(1);
        invalidate.operation = ProjectionOp::Invalidate;
        let EventOutcome::Invalidated(invalidation) = engine.apply(&invalidate) else {
            panic!("expected invalidation");
        };
        assert_eq!(invalidation.reason, InvalidateReason::OpInvalidate);

        let mut flush = event(2);
        flush.operation = ProjectionOp::Flush;
        let EventOutcome::Invalidated(invalidation) = engine.apply(&flush) else {
            panic!("expected flush");
        };
        assert!(invalidation.flush_all);
        assert_eq!(invalidation.reason, InvalidateReason::OpFlush);
        assert_eq!(invalidation.l1_entries_removed, 9);
        assert_eq!(sink.flush_calls.load(Ordering::Relaxed), 1);
        assert!(engine.domains().is_empty());
    }

    #[test]
    fn policy_generation_change_sweeps_l1_before_admitting() {
        let sink = Arc::new(RecordingSink::default());
        sink.flush_result.store(4, Ordering::Relaxed);
        let engine = ProjectionEventEngine::new(sink.clone());

        let mut gen3 = event(0);
        gen3.policy_generation = 3;
        assert!(matches!(engine.apply(&gen3), EventOutcome::Applied(_)));
        assert_eq!(sink.flush_calls.load(Ordering::Relaxed), 0);

        let mut gen4 = event(1);
        gen4.policy_generation = 4;
        let EventOutcome::Applied(applied) = engine.apply(&gen4) else {
            panic!("expected applied");
        };
        assert!(applied.generation_changed);
        assert_eq!(sink.flush_calls.load(Ordering::Relaxed), 1);
        let stats = engine.stats();
        assert_eq!(stats.generation_flushes, 1);
        assert_eq!(stats.l1_flush_sweeps, 1);
        assert_eq!(stats.l1_invalidations, 4);
        assert_eq!(engine.policy_generation(), Some(4));
    }

    #[test]
    fn empty_qname_and_empty_rrset_are_handled_safely() {
        let engine = ProjectionEventEngine::with_noop_sink();
        let mut empty = event(0);
        empty.qname = " . ".to_string();
        assert_eq!(
            engine.apply(&empty),
            EventOutcome::Ignored {
                qname: String::new(),
                reason: IgnoreReason::EmptyQname,
            }
        );

        let mut no_data = event(1);
        no_data.rrset.clear();
        let EventOutcome::Invalidated(invalidation) = engine.apply(&no_data) else {
            panic!("expected invalidation");
        };
        assert_eq!(invalidation.reason, InvalidateReason::NoData);
    }

    #[test]
    fn concurrent_writers_keep_state_monotonic_and_never_corrupt() {
        const WRITERS: u64 = 16;
        let engine = Arc::new(ProjectionEventEngine::with_noop_sink());
        let barrier = Arc::new(std::sync::Barrier::new(WRITERS as usize));
        let mut handles = Vec::new();
        for sequence in 0..WRITERS {
            let engine = Arc::clone(&engine);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut ev = event(sequence);
                ev.remaining_ttl = sequence as u32 + 1;
                engine.apply(&ev)
            }));
        }
        let outcomes: Vec<EventOutcome> =
            handles.into_iter().map(|handle| handle.join().unwrap()).collect();
        assert_eq!(outcomes.len(), WRITERS as usize);
        assert!(
            outcomes.iter().any(|outcome| matches!(outcome, EventOutcome::Applied(_))),
            "at least the highest sequence must be applied"
        );
        // The highest sequence always wins regardless of thread interleaving.
        assert_eq!(engine.last_sequence("oxidns-main"), Some(WRITERS - 1));
        let cached = engine.domain("www.example.cn").expect("highest sequence cached");
        assert_eq!(cached.sequence, WRITERS - 1);
        assert_eq!(cached.remaining_ttl, WRITERS as u32);
        let stats = engine.stats();
        assert_eq!(stats.accepted, stats.applied);
        assert_eq!(stats.accepted + stats.stale, WRITERS);
    }

    #[test]
    fn rcode_classification_accepts_wire_aliases() {
        assert_eq!(classify_rcode("NOERROR"), RcodeClass::NoError);
        assert_eq!(classify_rcode("no_error"), RcodeClass::NoError);
        assert_eq!(classify_rcode("0"), RcodeClass::NoError);
        assert_eq!(classify_rcode("NXDOMAIN"), RcodeClass::NxDomain);
        assert_eq!(classify_rcode("3"), RcodeClass::NxDomain);
        assert_eq!(classify_rcode("SERVFAIL"), RcodeClass::Other);
    }
}
