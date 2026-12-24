# Flit Terminal List Layout 1B & Bidirectional Traffic Impulse Plan

**Goal:** Upgrade the terminal device lists in `Rules.vue` and `DeviceServiceDrawer.vue` to the approved **Layout `1B`** (two split sections, aligned 5-column table without fake Wi-Fi/AP columns) with real, monotonic bidirectional (`↑` blue / `↓` green) traffic accounting covering both eBPF direct-forwarded and userspace-proxied traffic.

**Approved:** 2026-12-24 (`1B 2可以` on `flit-terminal-impulse-preview.html`).

## Constraints
- Keep `bpf_arena` ABI at v7 (add `flit_lan_traffic` as a separate `BPF_MAP_TYPE_LRU_PERCPU_HASH` map, 512 entries).
- Zero edits to `honk-core/crates/**` or `oxidns`.
- No new Cargo or npm dependencies.
- Keep existing CSS/test hooks (`rl-dev-card`, `rl-lan-row`, `rl-wave-svg`, `buildSparklinePaths`, `formatRate`).
- Clean-room Vue 3 + Rust implementation; omit `接入上联` and `信号体验` columns (not measurable by standalone L1 gateway).

## Tasks
- **Task B1 (eBPF per-CPU `flit_lan_traffic`)**:
  - `flit-core/ebpf/core7_shared.h`: define `struct flit_lan_traffic_val { tx_bytes, rx_bytes }` outside `core7_arena_layout`.
  - `flit-core/ebpf/core7.bpf.c`: add `flit_lan_traffic` (`BPF_MAP_TYPE_LRU_PERCPU_HASH`, 512), `skb_acct_l3_bytes`, account LAN→WAN (`tx_bytes`) in `core7_netkit_peer`, account WAN→LAN (`rx_bytes`) in `core7_egress_qos` (before `CORE7_FEAT_PKT_QOS` check) and new `SEC("tcx/egress") core7_lan_egress` for dual-arm gateways.
  - `flit-core/csrc/core7_native.c`, `flit-core/src/bpf_ffi.rs`, `flit-core/src/main.rs`: attach `core7_lan_egress` when `ingress_ifidx != egress_ifidx`, add `dump_lan_traffic()` and `lookup_lan_mac()`, add privileged kernel test `tcx_lan_traffic_accounts_bidirectional_bytes_without_double_count`.
- **Task B2 (Userspace monotonic totals & API)**:
  - `flit-core/src/connections.rs`: monotonic per-IP / per-MAC `ClientTrafficCounter` surviving `MAX_RECENT_FLOWS = 300` eviction + unit test.
  - `flit-core/src/api.rs`: authenticated `GET /api/v1/devices/traffic` merging eBPF `dump_lan_traffic()` + `lookup_lan_mac()` with userspace `snapshot_client_traffic()` (taking `max` per direction, filtering loopback/gateway/multicast).
  - `flit/src/panel/sysapi/trace_devices.rs`: fetch `/api/v1/devices/traffic` in parallel and attach `upload_bytes` / `download_bytes` to each device entry.
- **Task B3 (Telemetry helpers & API client)**:
  - `honk-panel/src/appTelemetry.js` + `honk-panel/tests/appTelemetry.test.js`: TDD `buildBidirectionalImpulseBars`, `formatCompactRate`, `formatCompactBytes`.
  - `honk-panel/src/api/honk.js`: export `getDeviceTraffic()`.
- **Task B4 (Layout 1B UI & dist sync)**:
  - `honk-panel/src/views/Rules.vue`: `1.5s` single-flight `getDeviceTraffic()` polling, 28-bar mirrored blue↑/green↓ impulse bars, 5-column aligned Layout `1B` split sections (`已配置专属分流设备` / `局域网在线终端`), responsive `< 860px` mobile card reflow.
  - `honk-panel/src/components/DeviceServiceDrawer.vue`: wide 36-bar mirrored impulse chart and compact `↑ / ↓` rate + total readout.
  - Unit tests, `npm test`, `npm run build`, sync `honk-panel/dist/` into `flit/webui/dist/`.
