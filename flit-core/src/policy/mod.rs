//! DeepSeek-owned policy IR compiler and determinism equivalence checks.
//!
//! * [`compiler`] lowers the public Honk routing IR into the frozen
//!   [`crate::contracts::FastPathPlan`] contract (per-device / per-CIDR
//!   `Direct` / `Block` / `Proxy` / `Userspace`).
//! * [`equivalence`] is the table-driven differential harness that proves the
//!   supported subset matches `Router::route_action` with zero deviation.

// Exported for M1 integration and the differential tests.
#![allow(unused_imports)]

pub mod compiler;
pub mod equivalence;

pub use compiler::{
    CIDR_DEVICE_PREFIX, FastPathDevice, GLOBAL_DEVICE_KEY, LiteNet, MAC_DEVICE_PREFIX,
    MAX_FASTPATH_OVERRIDES, compile_fast_path_plan, decision_for_outbound, device_overrides,
    normalize_mac, resolve_plan_decision,
};
pub use equivalence::{
    Deviation, EquivalenceProbe, EquivalenceReport, Transport, differential_check, router_decision,
};
