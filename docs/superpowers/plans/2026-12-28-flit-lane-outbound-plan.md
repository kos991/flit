# Flit-Lane Outbound & `honk-outbound` Removal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Sever `honk-outbound`, `honk-core`, `boring-sys`, and `quinn` from `flit-core` and replace them with a pure-Rust (`tokio-rustls` + `ring`) dual-end 5-lane protocol (`crates/flit-lane` + `flit-lane-server`) and standalone routing crate (`crates/flit-routing`), verified end-to-end in CI and live on `192.168.0.128`.

**Architecture:** Extract pure `.dae` route evaluation into `crates/flit-routing`, add `flit://` node config support to `honk-config` and `honk-panel`, and implement `crates/flit-lane` providing TLS 1.3 + SHA-256 cert pinning/WebPKI + replay-guarded HMAC auth with transparent active-probe HTTP fallback, an 8-frame multiplexer (0-RTT `OPEN_TCP`, `OPEN_UDP`, `DATA`, half-close `FIN`, `RST`, `PING`, `PONG`, per-stream `WINDOW_UPDATE`), a 5-lane Express/Bulk pool with Make-Before-Break rotation, and the standalone `flit-lane-server` binary.

**Tech Stack:** Rust 2024, `tokio`, `tokio-rustls` (`ring`), `webpki-roots`, `rcgen`, `ring` (HMAC-SHA256 / CSPRNG), `socket2`, Vue 3 (`honk-panel`), Linux 7.x eBPF (`core7`).

**Spec:** `docs/superpowers/specs/2026-12-28-flit-lane-outbound-design.md`

## Global Constraints

- Do NOT bump `0.2.0~alpha.1-11` `.deb` package version and do NOT publish anything to `192.168.0.111` unless explicitly instructed by the user.
- Do NOT overwrite `/usr/lib/flit/flit-core` on production gateway `192.168.0.138` before `flit-lane-server` is deployed on the user's remote VPSes; perform all live Linux 7.x kernel and end-to-end multi-lane tests on `192.168.0.128`.
- Zero `boring-sys`, zero `cmake`, zero `quinn`, zero `honk-outbound`, and zero `honk-core` dependencies in `flit-core/Cargo.toml`.
- Legacy non-`flit://` node URLs in `.dae` files must still parse cleanly in `honk-config` without crashing daemon boot or Vault load; `flit-core` skips non-`flit://` proxy nodes with a warning.
- Do NOT touch pre-existing untracked `scripts/stress/flit-loss-bench.sh`.

## Review Focus

1. **Replay & active-probe fallback on auth failure**: Replaying a captured valid client handshake packet or sending an HTTP `GET / HTTP/1.1` probe over TLS must never authenticate and must transparently forward exact initial + subsequent bytes to `fallback_addr` (or serve decoy HTTP 200 when `fallback_addr` is unset).
2. **Half-close (`FIN`) asymmetry**: When client shuts down its write half (`shutdown().await`), server must half-close target TCP write without closing target TCP read so multi-megabyte server responses stream to EOF without premature reset.
3. **Single-stream stall isolation (`WINDOW_UPDATE`)**: If Stream A stops reading after opening a large download on Lane 1, Stream A blocks once its `512 KiB` window is exhausted while Stream B on the exact same Lane 1 continues transferring multiple megabytes unblocked.
4. **Make-Before-Break (`MBB`) rotation under load**: When a lane crosses `roll_bytes` while Stream A is mid-transfer, a replacement `LaneConnection` takes new Stream B while Stream A completes losslessly on the `draining` connection before it closes.
5. **Graceful handling of legacy `.dae` configs**: Loading a `.dae` config containing legacy `vless://` or `vmess://` nodes alongside or without `flit://` nodes must never panic or fail config reload; legacy proxy nodes are skipped with a clear log line.

---

### Task 1: Add `NodeProtocol::Flit` & `flit://` Share-Link Support to `honk-config`

**Files:**
- Modify: `honk-core/crates/honk-config/src/types.rs`
- Modify: `honk-core/crates/honk-config/src/node.rs`
- Modify: `honk-core/crates/honk-config/src/node/protocol.rs`
- Modify: `honk-core/crates/honk-config/src/node/validation.rs`
- Modify: `honk-core/crates/honk-config/src/node/wire.rs`
- Modify: `honk-core/crates/honk-config/src/share_link.rs`
- Modify: `honk-core/crates/honk-config/src/share_link/options.rs`

**Interfaces:**
- Produces:
  - `honk_config::types::NodeProtocol::Flit` (`as_str() == "flit"`, `FromStr` `"flit"`)
  - `honk_config::node::FlitConfig { pub token: Option<String>, pub lanes: u8, pub tls: TlsOptions }`
  - `honk_config::node::OutboundConfig::Flit(FlitConfig)` and `Node::flit(&self) -> Option<&FlitConfig>`
  - `Node::from_share_link("flit://<64-hex>@host:443?sni=a.example.com&lanes=5&pin=<64-hex>&insecure=0#bwg")`

- [ ] **Step 1: Write failing unit tests in `honk-core/crates/honk-config/src/node/tests.rs`**
  Test parsing valid `flit://` share links (default 5 lanes, custom `lanes=4`, `sni`, `pin`, `insecure=1`, fragment remark, `.dae` `node {}` loading) and rejecting malformed tokens (non-64-hex) or `lanes=0` / `lanes=9`.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --manifest-path crates/flit-config/Cargo.toml` and `cargo test --manifest-path honk-core/Cargo.toml -p honk-config flit`
  Expected: FAIL (missing `NodeProtocol::Flit` / `OutboundConfig::Flit`).
- [ ] **Step 3: Implement `NodeProtocol::Flit` and `FlitConfig` across `honk-config`**
  Validate 64-char hex `token`, `lanes` in `1..=8` (default `5`), optional 64-char hex `tls.pin_sha256`, `tls.sni`, `tls.skip_cert_verify`, and wire serde roundtrip.
- [ ] **Step 4: Run `honk-config` and `flit-config` test suites**
  Run: `cargo test --manifest-path honk-core/Cargo.toml -p honk-config` and `cargo test --manifest-path crates/flit-config/Cargo.toml`
  Expected: PASS (0 failures).
- [ ] **Step 5: Commit Task 1**

---

### Task 2: Extract Standalone `crates/flit-routing` Crate

**Files:**
- Create: `crates/flit-routing/Cargo.toml`
- Create: `crates/flit-routing/src/lib.rs` (and submodules lifted cleanly from `honk-core/crates/honk-core/src/routing/`)

**Interfaces:**
- Consumes: `honk_config::routing::{RoutingCondition, RoutingConfig, RoutingOutbound, RoutingRule}`, `honk_ebpf_common`
- Produces: `flit_routing::{ConnectionInfo, Router, RouteAction, CompiledRoute, CompiledPredicate, PortRange, DirectMark, find_geosite_dat, protocol_value, geo::GeoSourceSet}` with zero dependency on `honk-core` or `honk-outbound`.

- [ ] **Step 1: Create `crates/flit-routing` with unit & golden tests**
  Include a dedicated test verifying `flit://` outbound group routing, `mac(...)` LPM specificity, `geosite` / `geoip` matching, and `DirectMark` (`NonZeroU32`).
- [ ] **Step 2: Run `cargo test --manifest-path crates/flit-routing/Cargo.toml`**
  Expected: PASS on Windows in seconds with zero C/C++ dependencies.
- [ ] **Step 3: Commit Task 2**

---

### Task 3: Implement `crates/flit-lane` Library & `flit-lane-server` Binary

**Files:**
- Create: `crates/flit-lane/Cargo.toml`
- Create: `crates/flit-lane/src/lib.rs`
- Create: `crates/flit-lane/src/config.rs`
- Create: `crates/flit-lane/src/wire.rs`
- Create: `crates/flit-lane/src/sockopt.rs`
- Create: `crates/flit-lane/src/conn.rs`
- Create: `crates/flit-lane/src/pool.rs`
- Create: `crates/flit-lane/src/server.rs`
- Create: `crates/flit-lane/src/bin/flit-lane-server.rs`
- Test: `crates/flit-lane/tests/e2e_lane.rs`

**Interfaces:**
- Produces:
  - `FlitLaneNodeConfig` (`from_honk_node(&honk_config::node::Node) -> Result<Self>`, `parse_share_link(&str) -> Result<Self>`)
  - `LaneStream` (`AsyncRead + AsyncWrite + Unpin + Send`, `pub fn carrier_fd(&self) -> Option<i32>`)
  - `LaneUdpSession` (`pub async fn send_packet(&self, payload: &[u8]) -> io::Result<()>`, `pub async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>`)
  - `LanePoolStats { pub floor: usize, pub live: usize, pub idle: usize, pub busy: usize, pub rotations: u64, pub ewma_rtt_ms: Option<u32> }`
  - `NodeLanePool` (`dial_tcp`, `dial_udp`, `probe_ping`, `warm_all`, `release_warm`, `stats`)
  - `LanePoolRegistry` (`from_nodes`, `get`, `dial_tcp`, `dial_udp`, `probe_node`, `warm_node`, `retire_all`)
  - `ServerConfig`, `LaneServer::serve(listener, cfg, shutdown)`, `keygen::generate_server_bundle(...)`
  - Binary `flit-lane-server` (`run` and `keygen` subcommands)

- [ ] **Step 1: Write failing tests in `crates/flit-lane/tests/e2e_lane.rs` covering all 7 core behaviors & Review Focus items**
  1. `keygen_and_cert_pinning_accepts_pinned_cert_and_rejects_wrong_pin`
  2. `unauthenticated_http_probe_and_replayed_handshake_transparently_fallback_to_decoy_server`
  3. `half_close_fin_allows_server_to_finish_streaming_large_response`
  4. `per_stream_window_flow_control_prevents_stalled_reader_from_blocking_sibling_stream_on_same_lane`
  5. `five_lane_scheduler_isolates_express_udp_and_steers_new_tcp_away_from_active_bulk_lane`
  6. `make_before_break_rotation_drains_inflight_stream_without_loss`
  7. `udp_session_relays_bidirectional_datagrams_over_express_lane`
- [ ] **Step 2: Run `cargo test --manifest-path crates/flit-lane/Cargo.toml` to watch RED failure**
- [ ] **Step 3: Implement `config.rs`, `wire.rs`, `sockopt.rs`, `conn.rs`, `pool.rs`, `server.rs`, and `bin/flit-lane-server.rs`**
- [ ] **Step 4: Run `cargo test --manifest-path crates/flit-lane/Cargo.toml` until all unit & E2E tests pass 100%**
- [ ] **Step 5: Commit Task 3**

---

### Task 4: Sever `honk-outbound` & `honk-core` from `flit-core`, Update Panel & CI

**Files:**
- Modify: `flit-core/Cargo.toml`
- Modify: `flit-core/src/outbound.rs`
- Modify: `flit-core/src/api.rs`
- Modify: `flit-core/src/main.rs`
- Modify: `flit-core/src/providers.rs`
- Modify: `flit-core/src/connections.rs`
- Modify: `flit-core/src/datapath/qos_classifier.rs`
- Modify: `flit-core/src/policy/compiler.rs`
- Modify: `flit-core/src/policy/equivalence.rs`
- Modify: `honk-panel/src/utils/nodePresentation.js`
- Modify: `honk-panel/src/views/Nodes.vue`
- Modify: `honk-panel/src/views/Login.vue`
- Modify: `honk-panel/tests/` (add `flit://` presentation & validation unit test)
- Modify: `.github/workflows/flit-ci.yml`

**Interfaces:**
- Consumes: `flit_lane::{LanePoolRegistry, LaneStream, LaneUdpSession, FlitLaneNodeConfig}`, `flit_routing::*`, `honk_config::*`
- Produces:
  - `flit-core` binary with zero `honk-outbound` / `honk-core` / `boring-sys` / `quinn` dependencies
  - `flit-lane-server` Linux release binary packaged in `flit-ci` artifact `flit-release-amd64`
  - `honk-panel` displaying `Flit Lane` (`flit://`) nodes cleanly

- [ ] **Step 1: Update `honk-panel` with failing unit test first (`npm test`), implement `flit://` support, verify `npm test` & `npm run build` pass**
- [ ] **Step 2: Replace all `honk_outbound` and `honk_core` usages in `flit-core` with `flit_lane` and `flit_routing` (including pure-Rust group selector & HTTPS subscription fetcher in `providers.rs`, plus graceful skip test for legacy non-`flit://` nodes)**
- [ ] **Step 3: Update `.github/workflows/flit-ci.yml` to test `flit-routing` + `flit-lane` and build `flit-lane-server` in `out-release/`**
- [ ] **Step 4: Verify `cargo tree --manifest-path flit-core/Cargo.toml` contains ZERO `honk-outbound`, `honk-core`, `boring-sys`, or `quinn`**
- [ ] **Step 5: Commit Task 4**

---

### Task 5: Full CI Run + Live Linux 7.x Kernel & Multi-Lane Stress Verification on `192.168.0.128`

**Files:**
- Verification scripts in scratch directory only (no `.deb` version bump, no `192.168.0.111` publish, no `192.168.0.138` modification).

- [ ] **Step 1: Push `feat/flit-lane-outbound` and run `flit-ci` (`gh run watch --exit-status`)**
  Expected: Both `Vue panel unit tests` and `Rust fmt / clippy / unit tests` pass 100%; download `flit-release-amd64` (`flit`, `flit-core`, `flit-core-tests`, `flit-lane-server`, `SHA256SUMS`).
- [ ] **Step 2: Execute privileged Linux 7.x kernel test binary `flit-core-tests` on `192.168.0.128`**
  Expected: All unit + privileged `tcx`, `io_uring`, and `sockmap` tests pass.
- [ ] **Step 3: Run live `flit-core` <-> `flit-lane-server` end-to-end verification on `192.168.0.128`**
  Verify:
  1. `flit-lane-server keygen` generates working config + pinned `flit://` share link.
  2. Unauthenticated HTTPS request (`curl -k`) hits transparent decoy fallback `200 OK`.
  3. `flit-core` loads `flit://` node, `warm_pool` reports `mode: "flit-lane"`, `floor: 5`, `live: 5`, `ewma_rtt_ms` populated via in-band `PING/PONG`.
  4. Multi-MB TCP download matches exact SHA-256 while concurrent interactive HTTP probe achieves low latency on non-bulk lanes.
  5. Half-close TCP stream and UDP DNS/datagram relay succeed 100%.
  6. Restore `128`'s pre-test runtime state cleanly and verify `systemctl is-active flitd == active`.
