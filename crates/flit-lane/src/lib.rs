//! Pure-Rust dual-end 5-lane TLS 1.3 outbound protocol & server (`flit-lane`).

pub mod chrome_tls;
pub mod config;
pub mod conn;
pub mod legacy;
pub mod pool;
pub mod pqc;
pub mod quic_udp;
pub mod server;
pub mod sockopt;
pub mod wire;

pub use config::{
    FlitLaneNodeConfig, GeneratedServerBundle, KeygenOptions, ReloadableCertResolver, ServerConfig,
    decode_hex_32, encode_hex, generate_server_bundle,
};
pub use conn::{LaneConnection, LaneStream, LaneUdpSession};
pub use pool::{LanePoolOptions, LanePoolRegistry, LanePoolStats, NodeLanePool};
pub use server::{serve_with_shutdown, serve_with_shutdown_and_reload};
