//! DeepSeek-owned dual-stack, DNS leak, and egress hygiene diagnostics.
//!
//! * [`dualstack`] compares IPv4/IPv6 egress exits and classifies leaks/splits.
//! * [`dns_leak`] evaluates resolver probe evidence without inventing results.
//! * [`egress`] cross-checks independent providers, caches the latest report for
//!   60s, and enforces the hard `auto_ban_allowed == false` invariant.

// Re-exported for the M3 API/panel wiring.
#![allow(unused_imports)]

pub mod dns_leak;
pub mod dualstack;
pub mod egress;

pub use dns_leak::{DnsProbeObservation, evaluate_dns_leak};
pub use dualstack::{EgressEndpoint, evaluate_dual_stack};
pub use egress::{
    DIAGNOSTICS_CACHE_TTL, EgressHygieneInput, SharedDiagnosticsEngine, evaluate_egress_hygiene,
};
