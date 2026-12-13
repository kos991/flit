//! Independent four-quadrant (`tcp4` / `tcp6` / `udp4` / `udp6`) health state
//! machine with consecutive-success / consecutive-failure debounce hysteresis.
//!
//! Each quadrant is a completely separate machine: a successful TCP/4 connect
//! can only ever move the `tcp4` machine.  This is the property the M1
//! "four-quadrant independent fault injection" gate checks, and it is enforced
//! structurally here — there is no shared "last probe" field that a success
//! from one transport could leak into another.
//!
//! Hysteresis ladder (defaults):
//!
//! * `Unknown` --failure--> `Degraded` --failure--> `Failed` (3 consecutive)
//! * `Failed` --success--> `Degraded` --success--> `Healthy` (2 consecutive)
//! * any `Healthy` --> `Degraded` on the first failure (loud degradation)
//!
//! Consecutive counters reset on the opposite outcome, so an alternating
//! success/failure stream can never promote a quadrant to `Healthy` and can
//! never drive it to `Failed`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::contracts::{QuadrantHealthSnapshot, QuadrantState};

/// One address-family / transport quadrant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Quadrant {
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}

impl Quadrant {
    pub const ALL: [Quadrant; 4] = [
        Quadrant::Tcp4,
        Quadrant::Tcp6,
        Quadrant::Udp4,
        Quadrant::Udp6,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp4 => "tcp4",
            Self::Tcp6 => "tcp6",
            Self::Udp4 => "udp4",
            Self::Udp6 => "udp6",
        }
    }

    pub const fn is_tcp(self) -> bool {
        matches!(self, Self::Tcp4 | Self::Tcp6)
    }

    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::Tcp6 | Self::Udp6)
    }
}

impl std::str::FromStr for Quadrant {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "tcp4" | "tcp/4" => Ok(Self::Tcp4),
            "tcp6" | "tcp/6" => Ok(Self::Tcp6),
            "udp4" | "udp/4" => Ok(Self::Udp4),
            "udp6" | "udp/6" => Ok(Self::Udp6),
            _ => Err(()),
        }
    }
}

/// Outcome of one connectivity probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Success,
    Failure,
}

/// Consecutive-count thresholds for the hysteresis ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DebounceConfig {
    /// Consecutive successes required (from `Unknown`/`Degraded`/`Failed`).
    pub healthy_after_successes: u32,
    /// Consecutive failures that demote a quadrant to `Degraded`.
    pub degraded_after_failures: u32,
    /// Consecutive failures that demote a quadrant to `Failed`.
    pub failed_after_failures: u32,
}

impl Default for DebounceConfig {
    fn default() -> Self {
        Self {
            healthy_after_successes: 2,
            degraded_after_failures: 1,
            failed_after_failures: 3,
        }
    }
}

impl DebounceConfig {
    /// Clamp nonsensical thresholds instead of panicking on bad runtime config.
    pub fn sanitized(self) -> Self {
        let degraded = self.degraded_after_failures.max(1);
        Self {
            healthy_after_successes: self.healthy_after_successes.max(1),
            degraded_after_failures: degraded,
            failed_after_failures: self.failed_after_failures.max(degraded),
        }
    }
}

/// Observability counters of one quadrant machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuadrantCounters {
    pub consecutive_successes: u32,
    pub consecutive_failures: u32,
    pub total_successes: u64,
    pub total_failures: u64,
    pub transitions: u64,
}

/// The state machine of exactly one quadrant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuadrantMachine {
    state: QuadrantState,
    counters: QuadrantCounters,
}

impl QuadrantMachine {
    pub const fn new() -> Self {
        Self {
            state: QuadrantState::Unknown,
            counters: QuadrantCounters {
                consecutive_successes: 0,
                consecutive_failures: 0,
                total_successes: 0,
                total_failures: 0,
                transitions: 0,
            },
        }
    }

    pub const fn state(&self) -> QuadrantState {
        self.state
    }

    pub const fn counters(&self) -> QuadrantCounters {
        self.counters
    }

    /// Feed one probe result and return the (possibly unchanged) state.
    pub fn observe(&mut self, outcome: ProbeOutcome, config: &DebounceConfig) -> QuadrantState {
        let config = config.sanitized();
        match outcome {
            ProbeOutcome::Success => {
                self.counters.consecutive_successes =
                    self.counters.consecutive_successes.saturating_add(1);
                self.counters.consecutive_failures = 0;
                self.counters.total_successes = self.counters.total_successes.saturating_add(1);
                let next = if self.state == QuadrantState::Healthy {
                    QuadrantState::Healthy
                } else if self.counters.consecutive_successes >= config.healthy_after_successes {
                    QuadrantState::Healthy
                } else if self.state == QuadrantState::Failed {
                    // Recovering: never jump straight back to Healthy.
                    QuadrantState::Degraded
                } else {
                    self.state
                };
                self.transition_to(next)
            }
            ProbeOutcome::Failure => {
                self.counters.consecutive_failures =
                    self.counters.consecutive_failures.saturating_add(1);
                self.counters.consecutive_successes = 0;
                self.counters.total_failures = self.counters.total_failures.saturating_add(1);
                let next = if self.counters.consecutive_failures >= config.failed_after_failures {
                    QuadrantState::Failed
                } else if self.counters.consecutive_failures >= config.degraded_after_failures {
                    QuadrantState::Degraded
                } else {
                    self.state
                };
                self.transition_to(next)
            }
        }
    }

    fn transition_to(&mut self, next: QuadrantState) -> QuadrantState {
        if next != self.state {
            self.state = next;
            self.counters.transitions = self.counters.transitions.saturating_add(1);
        }
        self.state
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

/// All four independent machines of one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuadrantHealth {
    config: DebounceConfig,
    tcp4: QuadrantMachine,
    tcp6: QuadrantMachine,
    udp4: QuadrantMachine,
    udp6: QuadrantMachine,
    updated_at_unix: u64,
}

impl Default for QuadrantHealth {
    fn default() -> Self {
        Self::new(DebounceConfig::default())
    }
}

impl QuadrantHealth {
    pub fn new(config: DebounceConfig) -> Self {
        Self {
            config: config.sanitized(),
            tcp4: QuadrantMachine::new(),
            tcp6: QuadrantMachine::new(),
            udp4: QuadrantMachine::new(),
            udp6: QuadrantMachine::new(),
            updated_at_unix: 0,
        }
    }

    pub const fn config(&self) -> DebounceConfig {
        self.config
    }

    pub const fn updated_at_unix(&self) -> u64 {
        self.updated_at_unix
    }

    pub fn machine(&self, quadrant: Quadrant) -> &QuadrantMachine {
        match quadrant {
            Quadrant::Tcp4 => &self.tcp4,
            Quadrant::Tcp6 => &self.tcp6,
            Quadrant::Udp4 => &self.udp4,
            Quadrant::Udp6 => &self.udp6,
        }
    }

    fn machine_mut(&mut self, quadrant: Quadrant) -> &mut QuadrantMachine {
        match quadrant {
            Quadrant::Tcp4 => &mut self.tcp4,
            Quadrant::Tcp6 => &mut self.tcp6,
            Quadrant::Udp4 => &mut self.udp4,
            Quadrant::Udp6 => &mut self.udp6,
        }
    }

    pub fn state(&self, quadrant: Quadrant) -> QuadrantState {
        self.machine(quadrant).state()
    }

    pub fn counters(&self, quadrant: Quadrant) -> QuadrantCounters {
        self.machine(quadrant).counters()
    }

    /// Record one probe result for one quadrant only.
    pub fn observe(
        &mut self,
        quadrant: Quadrant,
        outcome: ProbeOutcome,
        now_unix: u64,
    ) -> QuadrantState {
        let config = self.config;
        let state = self.machine_mut(quadrant).observe(outcome, &config);
        self.updated_at_unix = now_unix;
        state
    }

    pub fn snapshot(&self) -> QuadrantHealthSnapshot {
        QuadrantHealthSnapshot {
            tcp4: self.tcp4.state(),
            tcp6: self.tcp6.state(),
            udp4: self.udp4.state(),
            udp6: self.udp6.state(),
            updated_at_unix: self.updated_at_unix,
        }
    }

    /// Number of quadrants currently `Healthy`.
    pub fn healthy_quadrants(&self) -> usize {
        Quadrant::ALL
            .iter()
            .filter(|quadrant| self.state(**quadrant) == QuadrantState::Healthy)
            .count()
    }

    /// True only when every quadrant independently reached `Healthy`.
    pub fn all_healthy(&self) -> bool {
        self.healthy_quadrants() == Quadrant::ALL.len()
    }

    /// Reset all four machines (e.g. after a node address change).
    pub fn reset(&mut self, now_unix: u64) {
        self.tcp4.reset();
        self.tcp6.reset();
        self.udp4.reset();
        self.udp6.reset();
        self.updated_at_unix = now_unix;
    }
}

/// Per-node registry of independent four-quadrant machines.
#[derive(Debug, Clone)]
pub struct QuadrantHealthRegistry {
    config: DebounceConfig,
    nodes: HashMap<String, QuadrantHealth>,
}

impl Default for QuadrantHealthRegistry {
    fn default() -> Self {
        Self::new(DebounceConfig::default())
    }
}

impl QuadrantHealthRegistry {
    pub fn new(config: DebounceConfig) -> Self {
        Self {
            config: config.sanitized(),
            nodes: HashMap::new(),
        }
    }

    pub const fn config(&self) -> DebounceConfig {
        self.config
    }

    /// Feed one probe into one quadrant of one node.
    pub fn observe(
        &mut self,
        node_id: &str,
        quadrant: Quadrant,
        outcome: ProbeOutcome,
        now_unix: u64,
    ) -> QuadrantState {
        let config = self.config;
        self.nodes
            .entry(node_id.to_string())
            .or_insert_with(|| QuadrantHealth::new(config))
            .observe(quadrant, outcome, now_unix)
    }

    pub fn node(&self, node_id: &str) -> Option<&QuadrantHealth> {
        self.nodes.get(node_id)
    }

    pub fn node_mut(&mut self, node_id: &str) -> Option<&mut QuadrantHealth> {
        self.nodes.get_mut(node_id)
    }

    pub fn snapshot(&self, node_id: &str) -> Option<QuadrantHealthSnapshot> {
        self.nodes.get(node_id).map(QuadrantHealth::snapshot)
    }

    pub fn snapshots(&self) -> Vec<(String, QuadrantHealthSnapshot)> {
        let mut rows: Vec<(String, QuadrantHealthSnapshot)> = self
            .nodes
            .iter()
            .map(|(node, health)| (node.clone(), health.snapshot()))
            .collect();
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        rows
    }

    pub fn node_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self.nodes.keys().map(String::as_str).collect();
        ids.sort_unstable();
        ids
    }

    pub fn remove(&mut self, node_id: &str) -> bool {
        self.nodes.remove(node_id).is_some()
    }
}

/// `Arc<Mutex<...>>` wrapper for shareable prober / API use.
#[derive(Debug, Clone, Default)]
pub struct SharedQuadrantHealthRegistry {
    inner: Arc<Mutex<QuadrantHealthRegistry>>,
}

impl SharedQuadrantHealthRegistry {
    pub fn new(config: DebounceConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(QuadrantHealthRegistry::new(config))),
        }
    }

    fn lock(&self) -> MutexGuard<'_, QuadrantHealthRegistry> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn observe(
        &self,
        node_id: &str,
        quadrant: Quadrant,
        outcome: ProbeOutcome,
        now_unix: u64,
    ) -> QuadrantState {
        self.lock().observe(node_id, quadrant, outcome, now_unix)
    }

    pub fn snapshot(&self, node_id: &str) -> Option<QuadrantHealthSnapshot> {
        self.lock().snapshot(node_id)
    }

    pub fn snapshots(&self) -> Vec<(String, QuadrantHealthSnapshot)> {
        self.lock().snapshots()
    }

    pub fn node_ids(&self) -> Vec<String> {
        self.lock().node_ids().into_iter().map(str::to_owned).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> DebounceConfig {
        // Single-success promotion makes the isolation assertions sharp.
        DebounceConfig {
            healthy_after_successes: 1,
            degraded_after_failures: 1,
            failed_after_failures: 1,
        }
    }

    #[test]
    fn single_tcp4_success_never_greens_other_quadrants() {
        let mut health = QuadrantHealth::new(fast());
        assert_eq!(
            health.observe(Quadrant::Tcp4, ProbeOutcome::Success, 100),
            QuadrantState::Healthy
        );
        assert_eq!(health.state(Quadrant::Tcp4), QuadrantState::Healthy);
        assert_eq!(health.state(Quadrant::Tcp6), QuadrantState::Unknown);
        assert_eq!(health.state(Quadrant::Udp4), QuadrantState::Unknown);
        assert_eq!(health.state(Quadrant::Udp6), QuadrantState::Unknown);
        assert_eq!(
            health.snapshot(),
            QuadrantHealthSnapshot {
                tcp4: QuadrantState::Healthy,
                tcp6: QuadrantState::Unknown,
                udp4: QuadrantState::Unknown,
                udp6: QuadrantState::Unknown,
                updated_at_unix: 100,
            }
        );
    }

    #[test]
    fn default_threshold_requires_consecutive_successes() {
        let mut health = QuadrantHealth::default();
        assert_eq!(
            health.observe(Quadrant::Tcp4, ProbeOutcome::Success, 1),
            QuadrantState::Unknown
        );
        assert_ne!(health.state(Quadrant::Tcp4), QuadrantState::Healthy);
        assert_eq!(
            health.observe(Quadrant::Tcp4, ProbeOutcome::Success, 2),
            QuadrantState::Healthy
        );
    }

    #[test]
    fn independent_quadrant_matrix() {
        for quadrant in Quadrant::ALL {
            let mut health = QuadrantHealth::default();
            assert_eq!(
                health.observe(quadrant, ProbeOutcome::Success, 10),
                QuadrantState::Unknown
            );
            assert_eq!(
                health.observe(quadrant, ProbeOutcome::Success, 20),
                QuadrantState::Healthy
            );
            for other in Quadrant::ALL {
                let expected = if other == quadrant {
                    QuadrantState::Healthy
                } else {
                    QuadrantState::Unknown
                };
                assert_eq!(health.state(other), expected, "{other:?} after {quadrant:?}");
            }
            assert_eq!(health.healthy_quadrants(), 1);
            assert!(!health.all_healthy());
        }
    }

    #[test]
    fn failure_hysteresis_ladder() {
        let mut health = QuadrantHealth::default();
        assert_eq!(
            health.observe(Quadrant::Udp6, ProbeOutcome::Failure, 1),
            QuadrantState::Degraded
        );
        assert_eq!(
            health.observe(Quadrant::Udp6, ProbeOutcome::Failure, 2),
            QuadrantState::Degraded
        );
        assert_eq!(
            health.observe(Quadrant::Udp6, ProbeOutcome::Failure, 3),
            QuadrantState::Failed
        );
        // Other quadrants remain untouched.
        for other in [Quadrant::Tcp4, Quadrant::Tcp6, Quadrant::Udp4] {
            assert_eq!(health.state(other), QuadrantState::Unknown);
        }
        assert_eq!(health.counters(Quadrant::Udp6).consecutive_failures, 3);
    }

    #[test]
    fn interleaved_outcomes_never_promote_or_fail() {
        let mut health = QuadrantHealth::default();
        for round in 0..10u64 {
            health.observe(Quadrant::Tcp6, ProbeOutcome::Success, round * 2);
            health.observe(Quadrant::Tcp6, ProbeOutcome::Failure, round * 2 + 1);
        }
        // Alternating results reset both streaks: never Healthy, never Failed.
        assert_eq!(health.state(Quadrant::Tcp6), QuadrantState::Degraded);
        let counters = health.counters(Quadrant::Tcp6);
        assert_eq!(counters.consecutive_successes, 0);
        assert_eq!(counters.consecutive_failures, 1);
    }

    #[test]
    fn failed_recovery_goes_through_degraded() {
        let mut health = QuadrantHealth::default();
        for tick in 0..3 {
            health.observe(Quadrant::Udp4, ProbeOutcome::Failure, tick);
        }
        assert_eq!(health.state(Quadrant::Udp4), QuadrantState::Failed);
        assert_eq!(
            health.observe(Quadrant::Udp4, ProbeOutcome::Success, 10),
            QuadrantState::Degraded,
            "a single success must not jump straight back to Healthy"
        );
        assert_eq!(
            health.observe(Quadrant::Udp4, ProbeOutcome::Success, 11),
            QuadrantState::Healthy
        );
        assert_eq!(health.state(Quadrant::Tcp4), QuadrantState::Unknown);
    }

    #[test]
    fn per_node_registry_keeps_nodes_isolated() {
        let mut registry = QuadrantHealthRegistry::default();
        registry.observe("node-a", Quadrant::Tcp4, ProbeOutcome::Success, 1);
        registry.observe("node-a", Quadrant::Tcp4, ProbeOutcome::Success, 2);
        assert_eq!(
            registry.snapshot("node-a").unwrap().tcp4,
            QuadrantState::Healthy
        );
        assert_eq!(
            registry.snapshot("node-a").unwrap().tcp6,
            QuadrantState::Unknown
        );
        // Node B was never probed: it must not inherit node A's health.
        assert!(registry.snapshot("node-b").is_none());
        registry.observe("node-b", Quadrant::Udp6, ProbeOutcome::Failure, 3);
        assert_eq!(
            registry.snapshot("node-b").unwrap().udp6,
            QuadrantState::Degraded
        );
        assert_eq!(
            registry.snapshot("node-b").unwrap().tcp4,
            QuadrantState::Unknown
        );
        assert_eq!(registry.node_ids(), vec!["node-a", "node-b"]);
    }

    #[test]
    fn updated_at_tracks_observations_per_node() {
        let mut registry = QuadrantHealthRegistry::default();
        registry.observe("node-a", Quadrant::Udp4, ProbeOutcome::Success, 42);
        assert_eq!(registry.snapshot("node-a").unwrap().updated_at_unix, 42);
        registry.observe("node-a", Quadrant::Udp4, ProbeOutcome::Failure, 77);
        assert_eq!(registry.snapshot("node-a").unwrap().updated_at_unix, 77);
    }

    #[test]
    fn shared_registry_is_usable_and_isolated() {
        let shared = SharedQuadrantHealthRegistry::default();
        shared.observe("node-a", Quadrant::Tcp4, ProbeOutcome::Success, 1);
        shared.observe("node-a", Quadrant::Tcp4, ProbeOutcome::Success, 2);
        assert_eq!(
            shared.snapshot("node-a").unwrap().tcp4,
            QuadrantState::Healthy
        );
        assert_eq!(
            shared.snapshot("node-a").unwrap().udp4,
            QuadrantState::Unknown
        );
        assert_eq!(shared.node_ids(), vec!["node-a".to_string()]);
    }

    #[test]
    fn snapshot_round_trips_through_the_frozen_contract() {
        let mut health = QuadrantHealth::new(fast());
        health.observe(Quadrant::Tcp4, ProbeOutcome::Success, 5);
        health.observe(Quadrant::Udp6, ProbeOutcome::Failure, 6);
        let snapshot = health.snapshot();
        let json = serde_json::to_string(&snapshot).unwrap();
        let back: QuadrantHealthSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, snapshot);
        assert_eq!(back.tcp4, QuadrantState::Healthy);
        assert_eq!(back.udp6, QuadrantState::Failed);
    }

    #[test]
    fn config_sanitization_and_quadrant_parsing() {
        let config = DebounceConfig {
            healthy_after_successes: 0,
            degraded_after_failures: 0,
            failed_after_failures: 0,
        }
        .sanitized();
        assert_eq!(config.healthy_after_successes, 1);
        assert_eq!(config.degraded_after_failures, 1);
        assert_eq!(config.failed_after_failures, 1);
        assert_eq!("tcp4".parse::<Quadrant>(), Ok(Quadrant::Tcp4));
        assert_eq!("UDP/6".parse::<Quadrant>(), Ok(Quadrant::Udp6));
        assert!("icmp".parse::<Quadrant>().is_err());
    }
}
