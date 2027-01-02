# Flit-Lane Protocol Hardening & Capability Upgrades Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix all 7 audited protocol/transport/legacy bugs and add the 4 `v1`-compatible capabilities (`flit://` QUIC/hop config, zero-downtime cert reload, Chrome TLS HRR + Finished/Auth coalescing, network-change recovery) plus server OOM guards and Full-Cone UDP send API.

**Architecture:** All changes preserve 100% `flit-lane-v1` wire compatibility with deployed servers and clients. Configuration flows cleanly from `honk-config` -> `flit-lane` -> `flit-core` / `flit-android-core`; every bug fix and new capability follows strict Red-Green-Refactor TDD verified by `cargo test` across `honk-config`, `flit-lane`, and `flit-android-core`.

**Tech Stack:** Rust 2024, `tokio`, `rustls` (`ring`), `libcrux-ml-kem`, `x25519-dalek`, `quinn`, `socket2`, `honk-config`.

**Spec:** `docs/superpowers/specs/2027-01-02-flit-lane-protocol-hardening-design.md`

## Global Constraints
- 100% `flit-lane-v1` wire backwards-compatibility (no breaking changes to 59B auth header, 7B frame header, or `MAX_FRAME_PAYLOAD = 32768` decoder ceiling).
- Preserve `ClientAuth` as an independent `160..320B` 16B-stepped TLS ApplicationData record (do not merge `OPEN_TCP` into auth record).
- Zero C/C++ TLS dependencies; all tests must run natively on Windows via `cargo test`.
- Never bump release versions or push to release mirrors.

## Review Focus
- `flit://` link without `quic`/`hop`/`hop_interval` must parse identically to before and fall back to env vars / defaults (`lanes = 8`, `udp_quic_enabled = true`, `udp_hop_ports = None`).
- Corrupt or half-written `cert_file` during hot reload must never crash the server or overwrite the active valid `CertifiedKey`.
- Cancelling an in-flight upload future while `bulk_data_tx` (cap 8) is saturated must leave `conn.queued_bytes() == 0` so the lane stays eligible for 0-RTT reuse.
- Server UDP relay receiving `TargetAddr::Domain` that resolves to IPv6 (or mixed IPv4+IPv6 destinations on one session) must deliver and receive packets without `EAFNOSUPPORT` drops.
- `ChromeTlsStream` encountering an RFC 8446 `HelloRetryRequest` (e.g. server requesting `X25519` or `P-256`) must recompute `message_hash` transcript and complete TLS 1.3 handshake cleanly.

---

### Task 1: Native `FlitConfig` QUIC UDP & Port-Hopping Parameters in `honk-config`

**Files:**
- Modify: `honk-core/crates/honk-config/src/node/protocol.rs`
- Modify: `honk-core/crates/honk-config/src/node/wire.rs`
- Modify: `honk-core/crates/honk-config/src/node/validation.rs`
- Modify: `honk-core/crates/honk-config/src/share_link/options.rs`
- Test: `honk-core/crates/honk-config/src/node/tests.rs`

**Interfaces:**
- Produces on `honk_config::node::FlitConfig`:
  - `pub udp_quic: Option<bool>`
  - `pub hop_ports: Option<String>`
  - `pub hop_interval: Option<u64>`
  - `pub fn parse_hop_range(&self) -> Option<(u16, u16)>`
- JSON wire fields on `FlatNode` / `NodeWire`: `flit_udp_quic: Option<bool>`, `flit_hop_ports: Option<&str>`, `flit_hop_interval: Option<u64>`.
- `flit://` query keys: `quic` / `udp_quic` (`0`/`1`/`true`/`false`), `hop` / `mport` (`LO-HI` with `1 <= LO <= HI`), `hop_interval` (`1..=3600`).

- [ ] **Step 1: Write failing unit tests in `honk-core/crates/honk-config/src/node/tests.rs`**
  - Test parsing `flit://...?lanes=8&quic=0&hop=20000-29999&hop_interval=45`, JSON roundtrip, fingerprint sensitivity, and rejecting invalid `hop=30000-20000`, `hop=0-100`, `hop_interval=0`, `quic=maybe`.
- [ ] **Step 2: Run `cargo test` in `honk-core/crates/honk-config` to verify RED**
- [ ] **Step 3: Implement `FlitConfig` fields, `FlatNode`/`NodeWire` serde, `apply_protocol` query parsing, and `validate_fields`**
- [ ] **Step 4: Run `cargo test` in `honk-core/crates/honk-config` to verify GREEN**
- [ ] **Step 5: Commit Task 1**

---

### Task 2: `flit-lane` Wire Alignment, Cancel-Safe `queued_bytes`, Happy Eyeballs TCP Connect, and Network-Change Recovery

**Files:**
- Modify: `crates/flit-lane/src/wire.rs`
- Modify: `crates/flit-lane/src/conn.rs`
- Modify: `crates/flit-lane/src/pool.rs`
- Test: `crates/flit-lane/tests/e2e_lane.rs`

**Interfaces:**
- Produces:
  - `wire::ALIGNED_DATA_CHUNK_LEN: usize = MAX_FRAME_PAYLOAD - FRAME_HEADER_LEN` (`32761`)
  - `LaneUdpSession::send_packet_to(&self, target: TargetAddr, payload: &[u8]) -> io::Result<()>`
  - `NodeLanePool::on_network_change(&self)` (async)
  - `LanePoolRegistry::on_network_change(&self)` (async)

- [ ] **Step 1: Write failing tests in `crates/flit-lane/tests/e2e_lane.rs`**
  - `aligned_bulk_frame_fits_exact_tls13_records_without_7b_tail` (assert `ALIGNED_DATA_CHUNK_LEN + FRAME_HEADER_LEN == 32768` and bulk upload/download emits zero 7-byte tail frames).
  - `cancelled_upload_under_backpressure_never_leaks_queued_bytes` (saturate `bulk_data_tx`, drop/cancel upload future, assert `conn.queued_bytes() == 0` after drain).
  - `network_change_evicts_warm_lanes_and_allows_immediate_reconnect` (verify `on_network_change()` clears live lanes & resets QUIC circuit breaker, next dial succeeds on new generation).
- [ ] **Step 2: Run targeted `cargo test` to verify RED**
- [ ] **Step 3: Implement `ALIGNED_DATA_CHUNK_LEN`, `reserve().await` cancel-safe `queued_bytes`, Happy Eyeballs TCP connect in `LaneConnection::connect`, `send_packet_to`, and `on_network_change()`**
- [ ] **Step 4: Run `cargo test` in `crates/flit-lane` to verify GREEN**
- [ ] **Step 5: Commit Task 2**

---

### Task 3: Chrome 131+ TLS 1.3 Coalesced `Finished+Auth`, RFC 8446 `HelloRetryRequest (HRR)`, and `poll_write` Error Propagation

**Files:**
- Modify: `crates/flit-lane/src/chrome_tls.rs`
- Modify: `crates/flit-lane/src/conn.rs`
- Test: `crates/flit-lane/tests/e2e_lane.rs`

**Interfaces:**
- Produces:
  - `chrome_tls::connect_chrome_tls_with_early_app_data<S>(stream: S, cfg: &FlitLaneNodeConfig, early_app_data: &[u8]) -> Result<ChromeTlsStream<S>>`
  - Existing `connect_chrome_tls` preserved as thin wrapper passing `&[]`.
  - RFC 8446 HRR support for groups `0x11ec` (`X25519MLKEM768`), `0x001d` (`X25519`), and `0x0017` (`secp256r1` via `ring::agreement::ECDH_P256`).

- [ ] **Step 1: Write failing tests in `crates/flit-lane/tests/e2e_lane.rs`**
  - `chrome_tls_handles_hello_retry_request_for_p256_server` (spin up a `rustls` server restricted to `SECP256R1` so it emits real RFC 8446 HRR; verify `connect_chrome_tls` succeeds and transfers data).
  - `chrome_tls_coalesces_client_finished_and_auth_preserving_modal_record_len` (verify `ClientAuth` travels in its own encrypted 160..320B ApplicationData record coalesced behind Client Finished).
- [ ] **Step 2: Run targeted `cargo test` to verify RED**
- [ ] **Step 3: Implement HRR handling (`message_hash` + P-256 ECDHE + cookie forwarding), `connect_chrome_tls_with_early_app_data`, and `poll_write` error propagation; wire `LaneConnection::connect` to send `auth.wire` via early_app_data**
- [ ] **Step 4: Run `cargo test` in `crates/flit-lane` to verify GREEN**
- [ ] **Step 5: Commit Task 3**

---

### Task 4: Server Relay Deadlock Fix, Dual-Stack UDP, OOM Guards, Fallback Timeout, and Zero-Downtime Certificate Hot Reload

**Files:**
- Modify: `crates/flit-lane/src/config.rs`
- Modify: `crates/flit-lane/src/server.rs`
- Modify: `crates/flit-lane/src/bin/flit-lane-server.rs`
- Test: `crates/flit-lane/tests/e2e_lane.rs`

**Interfaces:**
- Produces:
  - `config::ReloadableCertResolver` (implements `rustls::server::ResolvesServerCert`, `pub fn reload_now(&self) -> Result<()>`, mtime+len 30s debounced auto-reload, retains prior cert on failure).
  - `ServerConfig::build_cert_resolver(&self) -> Result<Arc<ReloadableCertResolver>>`
  - `server::serve_with_shutdown_and_reload(...)` (and existing `serve_with_shutdown` preserved).
  - `server::MAX_CONCURRENT_STREAMS_PER_LANE: usize = 512`, `server::MAX_LANE_INBOUND_BUFFERED: usize = 48 * 1024 * 1024`, `FALLBACK_IDLE_TIMEOUT = 60s`.
  - `FlitLaneNodeConfig::from_honk_node` consumes `FlitConfig.{udp_quic, hop_ports, hop_interval}` with env-var fallback.
  - `KeygenOptions` + `flit-lane-server keygen` supports `--hop <LO-HI>` and `--hop-interval <SECS>`.

- [ ] **Step 1: Write failing tests in `crates/flit-lane/tests/e2e_lane.rs`**
  - `server_tcp_relay_does_not_deadlock_when_upload_aborts_under_exhausted_send_window`
  - `server_udp_relay_handles_domain_resolving_to_ipv6_and_mixed_full_cone_targets`
  - `server_cert_hot_reloads_on_file_update_and_keeps_old_cert_on_corrupt_file`
  - `server_enforces_max_concurrent_streams_per_lane`
- [ ] **Step 2: Run targeted `cargo test` to verify RED**
- [ ] **Step 3: Implement `ReloadableCertResolver`, server deadlock fix, dual-stack UDP socket helper, OOM/stream limits, fallback idle timeout, `FlitLaneNodeConfig` URI param consumption, and `SIGHUP` + `keygen --hop` CLI**
- [ ] **Step 4: Run `cargo test` in `crates/flit-lane` to verify GREEN**
- [ ] **Step 5: Commit Task 4**

---

### Task 5: QUIC/H3 UDP Companion Hardening (Dual-Stack Fallback, Dual-Stack Server UDP, Decoy CRLF/HTTP1.0, Auth Validation, Full-Cone `send_packet_to`, Cert Reload)

**Files:**
- Modify: `crates/flit-lane/src/quic_udp.rs`
- Modify: `crates/flit-lane/src/config.rs`

**Interfaces:**
- Produces:
  - `QuicUdpCarrier::reset_on_network_change(&self)` (async)
  - `QuicLaneUdpSession::send_packet_to(&self, target: TargetAddr, payload: &[u8]) -> io::Result<()>`
  - `ServerConfig::build_quic_server_config_with_resolver(&self, resolver: Arc<ReloadableCertResolver>) -> Result<quinn::ServerConfig>`

- [ ] **Step 1: Write failing tests in `crates/flit-lane/src/quic_udp.rs` unit tests**
  - `quic_udp_decoy_sanitizes_crlf_and_uses_http10_no_chunked`
  - `quic_udp_auth_rejects_wrong_role_and_truncated_padding_and_accepts_alt_header`
  - `quic_udp_session_send_packet_to_supports_multiple_targets_and_dual_stack`
  - `quic_udp_client_falls_back_to_second_candidate_address_and_resets_circuit_on_network_change`
- [ ] **Step 2: Run targeted `cargo test` to verify RED**
- [ ] **Step 3: Implement all QUIC/H3 fixes and wire shared `ReloadableCertResolver`**
- [ ] **Step 4: Run `cargo test` in `crates/flit-lane` to verify GREEN**
- [ ] **Step 5: Commit Task 5**

---

### Task 6: Legacy Protocol Bug Fixes (`VLESS`, `Shadowsocks`, `Socks5`, `AnyTLS`, `Hysteria2`)

**Files:**
- Modify: `crates/flit-lane/src/legacy/vless.rs`
- Modify: `crates/flit-lane/src/legacy/trojan_ss.rs`
- Modify: `crates/flit-lane/src/legacy/hy2.rs`
- Test: `crates/flit-lane/tests/legacy_protocols.rs`

- [ ] **Step 1: Write failing tests in `crates/flit-lane/tests/legacy_protocols.rs`**
  - `vless_response_header_with_addons_strips_addons_cleanly_without_leaking`
  - `shadowsocks_rejects_ss2022_cipher_explicitly`
  - `socks5_and_anytls_respect_handshake_timeout`
  - `hy2_udp_reassembler_evicts_stale_fragments_without_dropping_fresh_packets`
- [ ] **Step 2: Run targeted `cargo test` to verify RED**
- [ ] **Step 3: Implement minimal fixes in `vless.rs`, `trojan_ss.rs`, `hy2.rs`**
- [ ] **Step 4: Run `cargo test` in `crates/flit-lane` to verify GREEN**
- [ ] **Step 5: Commit Task 6**

---

### Task 7: Sync `flit-android-core` & End-to-End Verification

**Files:**
- Modify: `crates/flit-android-core/src/engine.rs`
- Modify: `crates/flit-android-core/src/sub.rs`
- Modify: `crates/flit-android-core/src/lib.rs`

- [ ] **Step 1: Write/update tests in `crates/flit-android-core`**
  - Verify `AndroidStartConfig::default().udp_hop_ports` is empty (opt-in), `flit://` link `?hop=` & `?quic=0` flow from `honk-config` directly into `FlitLaneNodeConfig`, and `AndroidVpnEngine::on_network_change()` compiles and runs cleanly.
- [ ] **Step 2: Run `cargo test` in `crates/flit-android-core` to verify RED**
- [ ] **Step 3: Update `engine.rs`, `sub.rs`, and `lib.rs` (add `Java_im_wwa_flit_core_FlitNative_nativeOnNetworkChange`)**
- [ ] **Step 4: Run full test suites across `honk-core/crates/honk-config`, `crates/flit-lane`, and `crates/flit-android-core` + check `git diff --stat`**
- [ ] **Step 5: Commit Task 7**
