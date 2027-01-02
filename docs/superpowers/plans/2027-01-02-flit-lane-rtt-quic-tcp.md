# Flit Lane RTT / Loss Resistance & QUIC Multi-Stream TCP Plan

> **For agentic workers:** Follow strict TDD (write failing test -> watch fail -> minimal production code -> full suite green) and surgical minimal diff.

**Goal:** Eliminate cross-stream TCP Head-of-Line blocking and reduce RTT tail latency on lossy trans-Pacific routes (measured 16%–34% evening TCP loss on China Telecom 163 / PCCW vs 0% UDP QUIC loss on `45.77.126.92:443`).

**Background (Measured 2027-01-02):**
- Stage 1 deployed `fq` qdisc + persistent sysctl + `7d328d5` to VPS `45.77.126.92` and `tcp_mtu_probing=1` / `tcp_reordering=10` to `192.168.0.138`.
- Even with `fq`, evening 163 return path still suffers 16%–34% TCP packet loss while UDP `:443` QUIC tests 10/10 (0% loss, 186–188ms RTT).

---

## Scope & Files

### Task 1: Opt-in Public `DSCP EF` (`dscp_ef` defaults to `false`)
- `crates/flit-lane/src/sockopt.rs`:
  - Add `dscp_ef_default_enabled()` reading `FLIT_LANE_DSCP_EF` (default `false`).
  - Update `tune_lane_tcp` / `tune_server_lane_tcp` / `apply_dscp_ef_udp` so public sockets do NOT set `DSCP EF (184)` unless explicitly enabled via `dscp_ef: bool` (default `false`, opt-in via `FLIT_LANE_DSCP_EF=1` or `ServerConfig.enable_dscp_ef`).
  - Add `configure_udp_socket_buffers(sock, 4 MiB)` to both client & server QUIC UDP sockets to prevent `UdpRcvbufErrors`.
- `crates/flit-lane/src/config.rs`:
  - Add `dscp_ef: bool` to `FlitLaneNodeConfig` (default `false`, env `FLIT_LANE_DSCP_EF=1`).
  - Add `#[serde(default)] pub enable_dscp_ef: bool` to `ServerConfig` (default `false`).
  - Update `crates/flit-lane/src/bin/flit-lane-server.rs` `ServerConfig` struct literal.

### Task 2: Dynamic Outer TLS Record Sizing (100% Wire-Compatible)
- `crates/flit-lane/src/wire.rs`:
  - Add constants `INTERACTIVE_RECORD_TARGET = 2_760` (~2 MSS), `MEDIUM_RECORD_TARGET = 5_520` (~4 MSS), `RECORD_RAMP_LOW_BYTES = 32 * 1024`, `RECORD_RAMP_HIGH_BYTES = 128 * 1024`, `RECORD_IDLE_RESET = Duration::from_secs(2)`.
  - Add pure function `dynamic_record_target(has_prio_or_ctrl: bool, continuous_bytes: u64, idle_elapsed: Duration) -> usize`.
- `crates/flit-lane/src/conn.rs` & `crates/flit-lane/src/server.rs`:
  - Track `continuous_bytes` & `last_write_at` in both client and server coalescing writer loops; reset `continuous_bytes = 0` after `>= 2s` idle gap.
  - Coalesce up to `record_target = dynamic_record_target(...)` and emit writes in `chunks(record_target)` before single `flush()` so outer TLS 1.3 records stay compact (~2.76 KiB) during interactive/post-idle flights and expand to 16 KiB only during sustained bulk transfer.
  - Cap interactive first-burst `DATA` frames (`sent_bytes < FIRST_BURST_PRIO_BYTES`) to `INTERACTIVE_RECORD_TARGET - FRAME_HEADER_LEN` so interactive responses split cleanly across small TLS records.

### Task 3: QUIC Multi-Stream TCP Carrier (`quic_tcp`) with Capability Negotiation & Auto-Fallback
- `honk-core/crates/honk-config/src/node/protocol.rs`, `wire.rs`, `share_link/options.rs`, `tests.rs`:
  - Add optional `pub tcp_quic: Option<bool>` to `FlitConfig` (URI `?quic_tcp=1|0` / `?tcp_quic=1|0`, wire field `flit_tcp_quic`, only included in `dial_shape_fingerprint` when `Some`, preserving all existing node UUIDs).
- `crates/flit-lane/src/config.rs`:
  - Add `pub tcp_quic_enabled: bool` to `FlitLaneNodeConfig` (`flit.tcp_quic.unwrap_or_else(default_tcp_quic_enabled)`, env `FLIT_LANE_QUIC_TCP=1`, default `false`).
  - Tune QUIC `TransportConfig` on both client & server (`max_concurrent_bidi_streams(256)`, `stream_receive_window(4 MiB)`, `receive_window(16 MiB)`, `send_window(16 MiB)`, `max_idle_timeout(60s)`, `keep_alive_interval(15s)`).
- `crates/flit-lane/src/quic_udp.rs`:
  - Server auth response: flip `authenticated` BEFORE sending `200` + `x-flit-ack` (fixes localhost race) and advertise `x-flit-caps: tcp-stream`.
  - Authenticated server `accept_bi()`: detect 2-byte prefix `[0xF1, 0x01]` (`QUIC_TCP_STREAM_MAGIC`), decode `TargetAddr`, enforce `MAX_CONCURRENT_QUIC_TCP_STREAMS = 512`, dial via `resolve_target_candidates` + `connect_happy_eyeballs`, relay with full TCP half-close semantics and instant `RESET_STREAM`/`STOP_SENDING` cancellation.
  - Client `QuicUdpCarrier::open_tcp_stream(target, timeout) -> Result<(QuicLaneTcpStream, bool)>`:
    - Reuses authenticated QUIC/H3 connection (with Port Hopping if configured).
    - Checks negotiated `tcp_streams_supported` (old servers cleanly fail over to TCP lanes without tripping UDP circuit breaker).
    - Opens independent QUIC bi-stream, writes `[0xF1, 0x01, TargetAddr]` immediately (0-RTT + server-speaks-first safe), wraps `(send, recv)` in `QuicLaneTcpStream` implementing `AsyncRead` + `AsyncWrite` + `Drop` (`reset`/`stop`).
  - Extend `QuicUdpStats` with `tcp_streams: u64` and `tcp_fallbacks: u64`.
- `crates/flit-lane/src/conn.rs`, `pool.rs`, `flit-core/src/api.rs`, `crates/flit-android-core/src/engine.rs`:
  - Add `LaneStream::Quic(QuicLaneTcpStream)` + `LaneStream::transport_kind(&self)`.
  - In `NodeLanePool::dial_tcp_with_source`: when `cfg.tcp_quic_enabled`, attempt `quic_udp.open_tcp_stream` first, recording fallback and seamlessly dialing warm TCP lanes on error.
  - In `NodeLanePool::warm_all`: when `cfg.tcp_quic_enabled`, best-effort pre-warm QUIC carrier concurrently.
  - Expose `quic_tcp_streams` and `quic_tcp_fallbacks` in `LanePoolStats` and `/api/status`.

---

## Verification & Rollout
1. **TDD**: Write failing unit tests first for every task (`dynamic_record_target`, `dscp_ef` opt-in default, `honk-config` `?quic_tcp` roundtrip, `quic_tcp` echo + half-close + concurrent multi-stream + dirty cancel + fallback when UDP blocked or server lacks cap).
2. **Local Suites**: `cargo test` for `honk-config`, `flit-lane`, `flit-android-core`, and `cargo clippy` check.
3. **GitHub Actions `flit-ci`**: Commit, push to `feat/flit-lane-outbound`, verify 100% green CI & download release artifacts (`flit`, `flit-core`, `flit-lane-server`).
4. **Live Rollout & Measurement**:
   - Upgrade VPS `45.77.126.92` `/opt/flit-test/flit-lane-server` (atomic with backup/rollback).
   - Upgrade `192.168.0.138` `/usr/bin/flit` & `/usr/lib/flit/flit-core` (atomic with backup/rollback) + enable `FLIT_LANE_QUIC_TCP=1` & `FLIT_LANE_UDP_HOP_PORTS=20000-29999` via `/etc/systemd/system/flitd.service.d/quic-tcp.conf` (instant rollback by removing drop-in).
   - Verify live QUIC/H3 TCP streams + port hopping + X connectivity + zero `code=255` bursts.
