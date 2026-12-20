# Flit Linux 7.x Native Kernel Datapath Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Activate four untapped Linux 7.3 kernel capabilities in production across `flit-core`, `honk-outbound`, and `flit` (`flitd`/`flit-panel`) in two independently verifiable phases: (Phase 1) full Linux 7.3 BTF `vmlinux.h` build chain with `bpf-qdisc`, `sockops` + `bpf_arena` sub-millisecond carrier degradation eviction & anti-flap failover, race-free `BPF_MAP_TYPE_SOCKHASH` direct TCP splicing by default, and pure eBPF (`BPF_TCX` + `BPF_LINK_TYPE_NETFILTER`) replacement of `flit_quic` and `flit_packets` `nftables` tables; (Phase 2) single-issuer `Core7UringReactor` (`IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN` + registered fixed-buffer `SEND_ZC`) production proxy TCP datapath, deployed and verified live on `192.168.0.128`.

**Spec:** [2026-12-20-flit-linux7-kernel-datapath-design.md](file:///d:/项目工程/flit/docs/superpowers/specs/2026-12-20-flit-linux7-kernel-datapath-design.md)
**Branch:** `rust-gateway` in `d:\项目工程\flit`
**Build Environment:** WSL `FlitBuild` (`clang 19.1.7`, `libbpf 1.5.0`, `liburing 2.9`, `/root/.cargo/bin/cargo`)
**Live Verification Target:** `192.168.0.128` (`root`, port `22`, Debian 13 `amd64`, Linux `7.3.9-x64v3-xanmod1`). NEVER touch `192.168.0.222` (ESXi) or `192.168.0.142`. NEVER stage/commit untracked `scripts/stress/flit-loss-bench.sh`.

## Global Constraints
- No Fake-IP, no `nft flush ruleset`, no IPv6 expansion, no `sched_ext`, no TC `bpf_crypto` proxy offload, do NOT replace production `CAKE` qdisc with `core7_qdisc` by default, do NOT merge `flit-panel` into `flitd`.
- `flit-core` is a binary crate (`src/main.rs`, no `src/lib.rs`): unit tests run via `cargo test --manifest-path flit-core/Cargo.toml --bin flit-core`, integration C/ABI tests via `--test datapath`.
- NEVER call `bpf_get_current_pid_tgid()` inside `sockops` callbacks (`RTT_CB`, `RETRANS_CB`, `STATE_CB`).
- NEVER touch an `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN` ring from migrating Tokio worker threads, and NEVER recycle a `SEND_ZC` buffer slot or close its `OwnedFd` before `IORING_CQE_F_NOTIF` arrives (`pin_count == 0`).

## Phase 1: Linux 7.3 BTF Build + `sockops` Carrier Eviction + `SOCKHASH` Splice + Pure eBPF Netfilter/QoS

- [ ] **Task 1: Vendor Linux 7.3 BTF `vmlinux.h` & Restore Default `bpf-qdisc` Build**
  - Create: `flit-core/ebpf/vmlinux/x86_64/vmlinux.h` (from `192.168.0.128:/sys/kernel/btf/vmlinux` via `bpftool`)
  - Modify: `flit-core/build.rs`, `flit-core/ebpf/core7_qdisc.bpf.c`
  - Default `st->rate_ns_per_byte = 0;` and `skb->priority == 7U` -> Band 0 (`hi`).
  - Verify: `cargo test --manifest-path flit-core/Cargo.toml --bin flit-core && cargo test --manifest-path flit-core/Cargo.toml --test datapath` (default features, no `--no-default-features`).

- [ ] **Task 2: Upgrade `bpf_arena` Shared ABI to v6 (`472,440` bytes)**
  - Modify: `flit-core/ebpf/core7_shared.h`, `flit-core/src/arena.rs`, `flit-core/tests/datapath.c`
  - `CORE7_ARENA_VERSION = 6`, `feature_flags`, `ebpf_datapath_flags`, `routing_mode`, `quic_icmp_rejects`, `nf_quic_drops`, `egress_qos_hi_pkts`, `carrier_retrans_events`, `carrier_degraded_evictions`, `uring_zc_tx_bytes`, `uring_zc_sends`, `uring_regular_sends`, `uring_rx_bytes`.
  - `carriers[1024]` (`sizeof(struct core7_carrier_entry) == 64`, `sizeof(struct core7_arena_header) == 360`, `offsetof(devices) == 405880`, `offsetof(carriers) == 406904`, `sizeof(core7_arena_layout) == 472440`).
  - Helpers: `core7_device_action_raw`, `core7_eval_carrier_rtt_degraded`, `core7_eval_carrier_retrans_degraded`.

- [ ] **Task 3: Weapon 1 Kernel Side — `SEC("sockops")` Multi-Callback Carrier Telemetry**
  - Modify: `flit-core/ebpf/core7.bpf.c`, `flit-core/csrc/core7_native.c`
  - Bounded 8-slot linear probe `carrier_slot_lookup`, arm `RETRANS|RTT|STATE` callbacks exclusively on `core7_bypass_ip4_map` matches during `ACTIVE_ESTABLISHED_CB`.
  - Mark `CORE7_ATTACHED_SOCKOPS` on attach.

- [ ] **Task 4: Weapon 1 Userspace Side — `honk-outbound` `SO_COOKIE` Hook + Active-Traffic Node Failover + 300s Anti-Flap**
  - Modify: `honk-core/crates/honk-outbound/src/runtime.rs`, `transport_quality/tcp.rs`, `proxy/vless/cool.rs`, `proxy/vless/mux.rs`, `proxy/transport/xhttp/session.rs`
  - Modify: `flit-core/src/outbound.rs`, `flit-core/src/api.rs`, `flit-core/src/main.rs`
  - 3s active-traffic window, `>= 2` active & `>= 75%` degraded for `3` ticks (`1.5s`) -> graceful drain failover + `300s` `AutoSelector::L7_REJECT_BACKOFF`.
  - Sync `arena.set_routing_mode(...)` in `main.rs` and `PUT /api/v1/x-flit/runtime/mode`.

- [ ] **Task 5: Weapon 2 — Race-Free `BPF_MAP_TYPE_SOCKHASH` Direct TCP Splice by Default**
  - Modify: `flit-core/src/outbound.rs`, `flit-core/src/main.rs`, `flit-core/csrc/core7_native.c`
  - `sockmap_enabled()` defaults `true` (kill-switch `FLIT_DISABLE_SOCKMAP=1`).
  - Double `FIONREAD == 0` quiescence check before & after `splice_pair` with immediate `unsplice_pair` fallback to `Pipe`.

- [ ] **Task 6: Weapon 3 Kernel Side — Pure eBPF `quic_reject` (TCX L2 ICMP Fast-Reply + `SEC("netfilter")` Guard) & `SEC("tcx/egress")` QoS**
  - Modify: `flit-core/ebpf/core7.bpf.c`, `flit-core/csrc/core7_native.c`, `flit-core/src/bpf_ffi.rs`, `flit-core/src/main.rs`
  - `should_reject_quic_v4` using `routing_mode` + `core7_device_action_raw` + strict `core7_cn_ip4_lpm`.
  - Per-CPU `core7_quic_scratch` ICMP Type 3 Code 3 fast-reply in `core7_netkit_peer`.
  - `SEC("tcx/egress") core7_egress_qos` setting `skb->priority = 7U`.
  - `SEC("netfilter") core7_nf_quic_guard` using `bpf_dynptr_from_skb_rdonly` on `NFPROTO_IPV4`/`NFPROTO_IPV6` `NF_INET_FORWARD`.

- [ ] **Task 7: Weapon 3 Control Plane — Remove `flit_quic` & `flit_packets` `nft` Tables from `flitd` & Sync Live Toggles**
  - Modify: `flit-core/src/api.rs`, `flit/src/daemon/mod.rs`, `flit/src/daemon/rpc.rs`, `flit/src/panel/sysapi/tune.rs`
  - `POST /api/v1/datapath/features`, delete legacy `flit_packets`/`flit_quic` tables on startup (keep `flit_nat`), report `ebpf-core7` in `/sys/tune/status`.

- [ ] **Task 8: Phase 1 Live Checkpoint on `192.168.0.128`**
  - Run `./scripts/build-blackbox.sh`, upload release `flit-core` + test binary to `/tmp/`, verify `check-gateway-load`, `check-qdisc-load`, `selftest`, and all kernel tests (`tcx_quic_`, `tcx_egress_qos_`, `sockmap_direct_relay_`).

## Phase 2: Linux 7.x `io_uring` (`SINGLE_ISSUER + DEFER_TASKRUN + SEND_ZC`) Production Proxy Datapath

- [ ] **Task 9: Dedicated Single-Issuer `Core7UringPool`**
  - Modify: `flit-core/csrc/core7_native.c`, `flit-core/src/datapath/mod.rs`
  - Create: `flit-core/src/datapath/uring_relay.rs`
  - Sharded OS threads with `SINGLE_ISSUER | DEFER_TASKRUN`, `eventfd` wakeup, page-aligned `64 KiB` registered slab (`128` slots; `32` if `< 1536 MB`), `SEND_ZC` for `>= 16 KiB` with `IORING_CQE_F_NOTIF` pin tracking, cancellation + `Arc<OwnedFd>` drain safety.

- [ ] **Task 10: Wire `Core7UringPool` into Production Proxied TCP Relay**
  - Modify: `flit-core/src/outbound.rs`, `flit-core/src/main.rs`
  - `copy_bidirectional_uring` wired into `handle_client` & `handle_socks5_client` with clean fallback to `copy_bidirectional_counted`.

- [ ] **Task 11: Blackbox `.deb` Packaging, Live Deployment & Verification on `192.168.0.128` + Release Relay Publish**
  - Strict `scripts/build-blackbox.sh`, package `0.1.0~alpha.2-39`, `flit upgrade apply` on `.128`, verify zero `flit_quic`/`flit_packets` in `nft list ruleset`, `bpftool link show`, `ebpf_datapath_flags == 0x3f`, live counters (`egress_qos_hi_pkts`, `quic_icmp_rejects`, `sockmap_redirect_bytes`, `uring_zc_tx_bytes`), Panel/OxiDNS health, publish via `scripts/publish-release.sh`, and verify HTTPS relay SHA-256.
