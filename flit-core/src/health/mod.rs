//! DeepSeek-owned independent 4-quadrant health state machine and scoring.
//!
//! [`quadrant`] keeps `tcp4 / tcp6 / udp4 / udp6` as four structurally
//! separate machines per node, with consecutive-success / consecutive-failure
//! debounce hysteresis.  A success in one quadrant can never promote another.

// Exported for M1 integration and the independence tests.
#![allow(unused_imports)]

pub mod quadrant;

pub use quadrant::{
    DebounceConfig, ProbeOutcome, Quadrant, QuadrantCounters, QuadrantHealth, QuadrantHealthRegistry,
    QuadrantMachine, SharedQuadrantHealthRegistry,
};
