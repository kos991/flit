# Flit Linux 7.x Native Kernel Datapath Phase 1 & Phase 2 Design Specification

- **Date**: 2026-12-20
- **Status**: Ready for User Approval (Builder Check Completed & Resolved)
- **Target Kernel Baseline**: Linux `7.3.9-x64v3-xanmod1` (Debian 13 `trixie` `amd64`, verified on `192.168.0.128`)
- **Scope**: Two-phase production activation of untapped Linux 7.x kernel capabilities in `flit-core` and `flit` (`flitd` / `flit-panel`), explicitly excluding IPv6 expansion, Fake-IP, `sched_ext`, TC `bpf_crypto` proxy replacement, and replacing `CAKE` by default.

---

## 1. Intent & Why

Live probing (`flit-core probe` + `/stats`) on `192.168.0.128` (`7.3.9-x64v3-xanmod1`) confirmed all 13 Linux 7.3 kernel capability flags are enabled (`bpf_arena`, `bpf_arena_non_sleepable`, `bpf_dynptr_from_skb`, `bpf_sock_destroy`, `bpf_qdisc`, `netkit`, `io_uring`, `io_uring_zcrx`, `io_uring_bpf_ops`, `netfilter_bpf_link`, `sched_ext`), yet four high-leverage capabilities remain either disabled behind experimental flags, restricted to `bench-relay` benchmarks, stripped out during WSL builds (`--no-default-features`), or unimplemented:

1. **Outbound Carrier Degradation Blindness**: `SEC("sockops")` is attached to `/sys/fs/cgroup` (`core7_sockops_track`), but only listens to `BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB` for local port mapping. When an outbound Mux/Reality/TLS TCP carrier suffers ISP packet-loss throttling, retransmit bursts, RTT inflation, `snd_cwnd` collapse, or `CLOSE_WAIT` half-close, userspace keeps scheduling new streams onto the degraded carrier until a coarse periodic probe or 5s I/O timeout fires.
2. **Direct TCP Zero-Copy Splice Disabled**: `SEC("sk_skb/stream_verdict") core7_sockmap_verdict` (`BPF_MAP_TYPE_SOCKHASH`) is compiled into `core7.bpf.o`, but gated off behind `FLIT_EXPERIMENTAL_SOCKMAP=1` (`sockmap_redirect_pkts = 0` in production) due to an unguarded handoff ordering race between draining `sk_receive_queue` and inserting into `core7_splice_sockhash`.
3. **Plaintext `nftables` Policy Tables (`flit_quic`, `flit_packets`) Still Exposed on Host**: Despite `netfilter_bpf_link: true` and TCX ingress/egress availability, `flitd` still forks `nft -f -` to install `table inet flit_quic` and `table inet flit_packets`. Both tables are visible in `nft list ruleset` on the host and cannot consult `bpf_arena` dynamic `CORE7_OUT_DIRECT` domain projections.
4. **Userspace Double-Copy Proxy Relay & Stripped `bpf-qdisc` Build Chain**: Production proxied TCP streams (`copy_bidirectional_counted`) still copy 128 KiB buffers through `tokio::epoll` + `write_all` syscalls instead of Linux 7.x `io_uring` (`IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN` + `IORING_OP_SEND_ZC` fixed buffers), and WSL builds drop `bpf-qdisc` (`core7_qdisc.bpf.c`) because WSL2's 6.6 kernel lacks Linux 7.3 BTF `Qdisc_ops` types.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Phase 1 (7.x Kernel Core Triad + Full 7.3 BTF Build)**:
  1. **Vendor Linux 7.3 BTF `vmlinux.h` Build Support**: Export `vmlinux.h` from `7.3.9-x64v3-xanmod1` `/sys/kernel/btf/vmlinux` so `flit-core` compiles with full default features (`bpf-qdisc` enabled) in WSL and CI without requiring the build host itself to run Linux 7.3; fix `core7_qdisc.bpf.c` default `rate_ns_per_byte` from hardcoded `80` (100 Mbps demo cap) to `0` (unshaped line-rate unless explicitly configured).
  2. **`sockops` + `bpf_arena` Sub-Millisecond Carrier Degradation Eviction**: Enable `BPF_SOCK_OPS_RETRANS_CB_FLAG | BPF_SOCK_OPS_RTT_CB_FLAG | BPF_SOCK_OPS_STATE_CB_FLAG` exclusively on outbound proxy carrier sockets (`dst_ip4` in `core7_bypass_ip4_map`), streaming zero-copy TCP kernel metrics (`srtt_us`, `min_rtt_us`, `total_retrans`, `snd_cwnd`, `mss_cache`, `state`, `degraded_flags`) into `bpf_arena.carriers[64]`; wire zero-syscall arena lookup into `honk-outbound` session checkout/janitor and `flit-core` node failover.
  3. **Race-Free `BPF_MAP_TYPE_SOCKHASH` Direct TCP Splice by Default**: Guard initial payload drain and `core7_splice_sockhash` registration with `FIONREAD` queue verification and clean half-close (`FIN`/`RST`) drain so direct-routed TPROXY TCP connections run zero-userspace in-kernel splicing by default (with `FLIT_DISABLE_SOCKMAP=1` emergency kill-switch).
  4. **Pure eBPF Replacement of `flit_quic` and `flit_packets` (`BPF_TCX` + `BPF_LINK_TYPE_NETFILTER`)**:
     - Replace `table inet flit_quic` with: (a) ~150ns L2 ICMP Type 3 Code 3 (`Destination Port Unreachable`) fast-reply in `SEC("tcx/ingress") core7_netkit_peer` for proxy-bound LAN IPv4 UDP:443 (exempting `core7_cn_ip4_lpm`, `bpf_arena` `CORE7_OUT_DIRECT` domains, and direct-mode devices), plus (b) `SEC("netfilter")` (`BPF_LINK_TYPE_NETFILTER`, `NF_INET_FORWARD` + `NF_INET_LOCAL_IN` for IPv4 & IPv6) defense-in-depth `NF_DROP` leak guard using `bpf_dynptr_from_skb_rdonly`.
     - Replace `table inet flit_packets` with `SEC("tcx/egress") core7_egress_qos` attached via `BPF_TCX_EGRESS` on `lan_if`, setting `skb->priority = 7` (`0:7` high-priority band for `fq`/`cake`) on DNS (`:53`), ICMP/ICMPv6, TCP `SYN|FIN|RST`, TCP `<= 128B` ACKs, and TLS handshake packets `<= 512B`.
     - Drive `quic_reject` and `pkt_qos` toggles dynamically via `bpf_arena.hdr.feature_flags` (`0ms`, zero `nft` forks) and purge `flit_quic` / `flit_packets` tables from the host `nftables` ruleset.
- **Phase 2 (Linux 7.x `io_uring` Zero-Copy Production Proxy Datapath)**:
  5. **Dedicated Single-Issuer `Core7UringReactor` for Proxied TCP Bulk Relay**: Introduce a sharded OS-thread `io_uring` reactor pool initialized with `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`, page-aligned registered fixed-buffer slabs (`io_uring_register_buffers`), `SO_ZEROCOPY` + `io_uring_prep_send_zc_fixed` / `io_uring_prep_send_zc` for bulk socket writes (`>= 16 KiB`) with strict `IORING_CQE_F_NOTIF` completion refcounting, regular `io_uring_prep_send` for `< 16 KiB` interactive frames, `io_uring_prep_recv` on the client socket side, automatic graceful fallback to Tokio `epoll` if `io_uring` setup is unavailable, and live `bpf_arena` zero-copy counters.

### Non-Goals
- **No IPv6 feature expansion**: User explicitly declined IPv6 rollout (`算了还是不弄ipv6了`). Keep existing IPv4-first OxiDNS `AAAA -> block_nodata` behavior intact; only keep IPv6 non-local UDP:443 covered in `SEC("netfilter")` QUIC leak guard for parity with existing `quic.nft`.
- **No `sched_ext` CPU scheduler replacement** and **no TC `bpf_crypto` proxy protocol offload**.
- **No default replacement of `CAKE` qdisc** by `core7_qdisc` (`core7_qdisc` is compiled, verified via `check-qdisc-load`/`selftest`, and kept opt-in while `CAKE` remains the production SQM qdisc).

### Anti-Goals (Failure Conditions Even If Tests Pass)
- **NEVER introduce Fake-IP** (strictly preserve Real-IP + OxiDNS DoH + `bpf_arena` projection).
- **NEVER emit `nft flush ruleset`** (`flit_nat` remains isolated and atomic; `flit_quic` and `flit_packets` are deleted strictly by table name `delete table inet flit_quic` / `flit_packets`).
- **NEVER merge `flit-panel` into the root `flitd` daemon process** or break private MountNS `/run/flit/runtime` isolation.
- **NEVER call `bpf_get_current_pid_tgid()` inside `sockops` RX/timer callbacks (`RTT_CB`, `RETRANS_CB`, `STATE_CB`)** (softirq context has arbitrary `current`).
- **NEVER touch `io_uring` SQ/CQ rings from migrating Tokio worker threads** when `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN` is set, and **NEVER recycle a `SEND_ZC` slab buffer before its matching `IORING_CQE_F_NOTIF` CQE arrives**.
- **NEVER deploy or test on `192.168.0.222` (ESXi) or `192.168.0.142`**; all live verification runs on `192.168.0.128` (`7.3.9-x64v3-xanmod1`).

---

## 3. Approaches Considered

1. **Approach A — Phase 1 Only (Kernel BPF Triad without `io_uring` datapath)**:
   - *Pros*: Lower userspace complexity; keeps Tokio `epoll` copy loop untouched.
   - *Cons*: Leaves Linux 7.x `io_uring` (`SINGLE_ISSUER + DEFER_TASKRUN + SEND_ZC`) unused in real proxy traffic despite already linking `liburing 2.9`.
2. **Approach B — Two-Phase Full Linux 7.x Kernel Activation (Selected by User)**:
   - *Phase 1*: 7.3 BTF `vmlinux.h` build chain + `sockops`/`bpf_arena` carrier degradation eviction + race-free `SOCKHASH` direct splice + pure eBPF `BPF_TCX`/`BPF_NETFILTER` replacement of `flit_quic` & `flit_packets`, verified live on `.128`.
   - *Phase 2*: Dedicated single-issuer `Core7UringReactor` (`DEFER_TASKRUN + SEND_ZC` fixed-buffer slab) wired into production `outbound.rs` client-socket relay, verified with SHA-256 stress & CPU/throughput telemetry on `.128`, followed by blackbox `.deb` packaging and deployment.
   - *Why Selected*: Delivers every high-ROI Linux 7.x kernel capability in two independently verifiable, rollback-safe milestones.
3. **Approach C — Full Async Runtime Replacement (`tokio-uring` replacing `tokio` across `honk-outbound`)**:
   - *Rejected*: Requires rewriting `tokio_boring`, `quinn`, and `honk-outbound` traits (`!Send` thread-per-core futures), high regression risk for zero extra kernel gain over a dedicated single-issuer `Core7UringReactor` driving raw client/carrier FDs.

---

## 4. Detailed Architecture & Contracts

### 4.1 Build Chain: Vendored Linux 7.3 BTF Header (`flit-core/ebpf/vmlinux_7_3.h`)
- Extract `vmlinux.h` directly from `192.168.0.128:/sys/kernel/btf/vmlinux` (`7.3.9-x64v3-xanmod1`) via `bpftool btf dump file ... format c` and commit/store compressed or canonical header at `flit-core/ebpf/vmlinux/x86_64/vmlinux.h` (with `FLIT_VMLINUX_H` override preserved in `flit-core/build.rs`).
- Update `flit-core/build.rs` fallback order for `x86_64`:
  1. `FLIT_VMLINUX_H` / `CORE7_VMLINUX_H` env var if set;
  2. `ebpf/vmlinux/x86_64/vmlinux.h` in repo (guarantees deterministic Linux 7.3 BTF types including `struct Qdisc_ops`, `struct bpf_sk_buff_ptr`, `struct bpf_nf_ctx`, `bpf_dynptr_from_skb_rdonly` across WSL2 6.6 and Debian build hosts);
  3. `/root/core7-build/vmlinux.h`;
  4. Host `/sys/kernel/btf/vmlinux`.
- Update `flit-core/ebpf/core7_qdisc.bpf.c`: set default `st->rate_ns_per_byte = 0` in `core7_prio_init` (no artificial 100 Mbps cap unless configured via `core7_q_state_map`) and classify `skb->priority == 7` into Band 0 (`hi`) so `core7_egress_qos` markings compose cleanly when `core7_qdisc` is opted in.
- Remove `--no-default-features` workaround from WSL/release build commands (`scripts/build-blackbox.sh` already builds default features for `flit-core`).

### 4.2 Shared `bpf_arena` ABI v6 (`core7_shared.h` & `flit-core/src/arena.rs`)
Bump `CORE7_ARENA_VERSION` from `5` to `6`. All structs stay `#[repr(C)]` with explicit compile-time `_Static_assert` / Rust size assertions, fitting well inside existing `CORE7_ARENA_ALLOC_PAGES` (`128 * 4096 = 524,288` bytes).

#### Feature Flags in `core7_arena_header.feature_flags` (`u32`)
- `CORE7_FEAT_QUIC_REJECT = 1 << 0` (default ON when `extras.json` `quic_reject != false`)
- `CORE7_FEAT_PKT_QOS     = 1 << 1` (default ON when `extras.json` `pkt_qos != false`)
- `CORE7_FEAT_SOCKMAP     = 1 << 2` (default ON unless `FLIT_DISABLE_SOCKMAP=1`)
- `CORE7_FEAT_URING_RELAY = 1 << 3` (default ON in Phase 2 unless `FLIT_DISABLE_URING=1`)

#### New Header Telemetry & Policy Fields (`core7_arena_header`)
- `feature_flags: u32`, `ebpf_datapath_flags: u32` (bitmask reporting active kernel attachments: `ATTACHED_TCX_INGRESS=1`, `ATTACHED_TCX_EGRESS=2`, `ATTACHED_NF_QUIC=4`, `ATTACHED_SOCKMAP=8`, `ATTACHED_SOCKOPS=16`, `ACTIVE_URING=32`)
- `routing_mode: u32` (**Builder Call**: `0 = Rule`, `1 = Direct`, `2 = GlobalProxy`, synced directly from `Core7Outbound::mode` so kernel QUIC exemptions never confuse `Rule Mode` + custom groups (`userspace_policy == 1`) with `GlobalProxy` mode), `reserved_abi_pad: u32`
- `quic_icmp_rejects: u64` (TCX L2 fast ICMP Port Unreachable replies sent)
- `nf_quic_drops: u64` (`SEC("netfilter")` QUIC guard drops)
- `egress_qos_hi_pkts: u64` (`SEC("tcx/egress")` high-priority `0:7` packets marked)
- `carrier_retrans_events: u64`, `carrier_degraded_evictions: u64`
- `uring_zc_tx_bytes: u64`, `uring_zc_sends: u64`, `uring_regular_sends: u64`, `uring_rx_bytes: u64`

#### Carrier Telemetry Table (`CORE7_CARRIER_SLOTS = 1024`)
**Builder Call**: Sized to `1024` slots (`1024 * 64 = 65,536` bytes = `64 KiB`, bringing total `core7_arena_layout` to ~`472.5 KiB`, well inside existing `CORE7_ARENA_ALLOC_PAGES = 128` [`524,288` bytes] with zero extra pages) so Flit's default `de-gwd` (`LossTolerant`) profile (`mux1` 1-stream-per-carrier + non-pooled VLESS Reality Vision sockets + 12 warm standby sockets + periodic probe sockets) handles 500+ concurrent flows without hash eviction.
```c
#define CORE7_CARRIER_SLOTS 1024U
#define CORE7_CARRIER_MASK  (CORE7_CARRIER_SLOTS - 1U)

#define CARRIER_DEG_CLOSE_WAIT    (1U << 0)
#define CARRIER_DEG_RETRANS_BURST (1U << 1)
#define CARRIER_DEG_RTT_COLLAPSE  (1U << 2)

struct core7_carrier_entry {
    unsigned long long cookie;          /* 0 = empty; socket cookie (offset 0, 8B) */
    unsigned int dst_ip4_be;            /* proxy server IPv4 (offset 8, 4B) */
    unsigned short dst_port_host;       /* proxy server port (offset 12, 2B) */
    unsigned char tcp_state;            /* BPF_TCP_* (offset 14, 1B) */
    unsigned char degraded_flags;       /* CARRIER_DEG_* bitmask (offset 15, 1B) */
    unsigned int srtt_us;               /* smoothed RTT in us, skops->srtt_us >> 3 (offset 16, 4B) */
    unsigned int min_rtt_us;            /* observed minimum srtt_us (offset 20, 4B) */
    unsigned int snd_cwnd;              /* current congestion window in pkts (offset 24, 4B) */
    unsigned int mss_cache;             /* current effective MSS (offset 28, 4B) */
    unsigned int total_retrans;         /* cumulative TCP retransmits (offset 32, 4B) */
    unsigned int window_retrans;        /* retransmits inside active 2s window (offset 36, 4B) */
    unsigned int acked_lo32;            /* low 32 bits of skops->bytes_acked (offset 40, 4B) */
    unsigned int reserved_pad;          /* explicit alignment pad (offset 44, 4B) */
    unsigned long long window_start_ns; /* start ktime_ns of 2s retransmit window (offset 48, 8B) */
    unsigned long long last_active_ns;  /* ktime_ns of last real ACK advance or retrans (offset 56, 8B) */
};
```
`sizeof(struct core7_carrier_entry) == 64` bytes (`1024 * 64 = 65,536` bytes total). Slot selection uses open-addressing `(cookie ^ (cookie >> 32)) & CORE7_CARRIER_MASK` with linear probe up to 8 slots (evicting closed or oldest inactive slot on collision).

### 4.3 Weapon 1: `SEC("sockops")` + `bpf_arena` Carrier Degradation Engine

#### Kernel Side (`flit-core/ebpf/core7.bpf.c`)
Extend `core7_sockops_track(struct bpf_sock_ops *skops)`:
1. **`BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB`** (`skops->family == AF_INET`):
   - Keep existing `core7_cookie_dst_map -> core7_sport_dst_map` handoff for `cgroup/connect4` redirected host sockets.
   - Check if `dst_ip = skops->remote_ip4` exists in `core7_bypass_ip4_map` (all active & candidate proxy server IPv4s are already inserted into `core7_bypass_ip4_map` at startup, reload, and DNS refresh).
   - If matched:
     - Enable callbacks on this socket ONLY:
       `bpf_sock_ops_cb_flags_set(skops, skops->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_RETRANS_CB_FLAG | BPF_SOCK_OPS_RTT_CB_FLAG | BPF_SOCK_OPS_STATE_CB_FLAG);`
     - Initialize its `core7_carrier_entry` in `a->carriers[]` (`cookie = bpf_get_socket_cookie(skops)`, `tcp_state = BPF_TCP_ESTABLISHED`, `srtt_us = skops->srtt_us >> 3`, `min_rtt_us = srtt_us`, `snd_cwnd = skops->snd_cwnd`, `mss_cache = skops->mss_cache`, `degraded_flags = 0`).
2. **`BPF_SOCK_OPS_RTT_CB`**:
   - Lookup `core7_carrier_entry` by `cookie`. Update `srtt_us = skops->srtt_us >> 3`, `min_rtt_us` (if non-zero and smaller), `snd_cwnd = skops->snd_cwnd`, `mss_cache = skops->mss_cache`.
   - **Real Traffic Activity Stamp (Builder Call)**: Only update `last_active_ns = now_ns` when `(unsigned int)skops->bytes_acked != entry->acked_lo32` (advancing `acked_lo32`). Idle warm standby carriers in `de-gwd` (`mux_warm_carriers`) keep `last_active_ns == 0` (or stale) so idle warm sockets never dilute the active-traffic degradation ratio.
   - **RTT + Cwnd Collapse Detection**: If `min_rtt_us > 0`, `srtt_us > 450000` (`450ms`), `srtt_us > min_rtt_us * 4`, AND (`snd_cwnd <= 2` or `mss_cache < 536`) while `window_retrans >= 2`, set `CARRIER_DEG_RTT_COLLAPSE`. If subsequent `RTT_CB` recovers (`srtt_us < min_rtt_us * 2 + 50000` and `snd_cwnd >= 6`), clear transient `RTT_COLLAPSE`.
3. **`BPF_SOCK_OPS_RETRANS_CB`**:
   - Lookup `core7_carrier_entry` by `cookie`; increment `a->hdr.carrier_retrans_events`; stamp `last_active_ns = now_ns`.
   - Maintain 2-second tumbling window (`now_ns - window_start_ns > 2_000_000_000ULL` resets `window_start_ns = now_ns, window_retrans = 1`, else `window_retrans++`).
   - Update `total_retrans = skops->total_retrans`, `snd_cwnd = skops->snd_cwnd`.
   - **Retransmit Burst Detection**: If `window_retrans >= 4` within 2 seconds AND (`snd_cwnd <= 3` or `srtt_us > 350000`), set `CARRIER_DEG_RETRANS_BURST`.
4. **`BPF_SOCK_OPS_STATE_CB`**:
   - `new_state = skops->args[1]`.
   - If `new_state == BPF_TCP_CLOSE_WAIT`: set `tcp_state = new_state`, `degraded_flags |= CARRIER_DEG_CLOSE_WAIT` (immediate dead-stream eviction, subsuming `honk #585` in kernel!).
   - If `new_state == BPF_TCP_CLOSE`: clear `cookie = 0` (free slot) after stamping `tcp_state = BPF_TCP_CLOSE`.

#### Userspace Side (`honk-outbound` + `flit-core`)
- In `honk-core/crates/honk-outbound/src/runtime.rs` (minimal surgical hook):
  - Register a global lock-free callback `set_carrier_health_checker(fn(u64) -> bool)` returning `false` when `cookie != 0` is marked degraded in `bpf_arena`.
  - Capture `SO_COOKIE` (`u64`) from the underlying `TcpStream` before TLS/Reality wrapping in `honk-outbound/src/proxy/transport/` (`tcp_connect` / `VlessCoolSession` / `AnyTlsSession` / `VmessCoolSession`) via task-local or transport metadata, storing `carrier_cookie: u64` on pooled sessions.
  - In `ManagedSession::state(&self)`: if current state is `SessionState::Active` and `is_carrier_cookie_degraded(self.carrier_cookie)` returns `true`, atomically transition the session to `SessionState::Draining` (existing active streams finish without abrupt mid-chunk truncation unless `CLOSE_WAIT` with 0 streams, **zero new streams are scheduled onto the degraded carrier**, and `SessionPool` immediately dials/uses a fresh carrier).
- In `flit-core/src/main.rs`, `outbound.rs` & `api.rs`:
  - Register the arena-backed `carrier_health_checker` at startup (`0` syscalls — direct `mmap` read from `ArenaView::is_carrier_degraded(cookie)`).
  - **Active-Traffic Node Failover & Anti-Flap Cooldown (Builder Call)**:
    - In the 500ms heartbeat task, `ArenaView::active_node_carrier_summary(&ips, now_ns)` filters `a->carriers[1024]` exclusively to **recently active carriers** (`last_active_ns > 0 && now_ns - last_active_ns <= 3_000_000_000ULL`), ignoring idle warm standby sockets. This covers both pooled `mux1`/`Mux.Cool`/`AnyTLS` and non-pooled `VLESS Reality Vision` (`1 flow = 1 TCP socket`) carriers uniformly.
    - If `active_carriers >= 2` and **>= 75% (at least 2) of active carriers** have `CARRIER_DEG_RETRANS_BURST | CARRIER_DEG_RTT_COLLAPSE` simultaneously for `3` consecutive ticks (`1.5s`) while `!manual_pinned`, trigger `ob.failover_from_degraded(active_id)` and increment `carrier_degraded_evictions`.
    - **Graceful Drain + 300s Penalty Cooldown**: Degradation failover switches the active node immediately for new flows and retires/drains pooled warm sessions **without** calling `bpf_sock_destroy` on still-open active flows (preserving in-flight video buffers under `de-gwd`, while `CLOSE_WAIT` dead sockets are evicted immediately), and applies a **300-second (`5 min`) degradation hold-down penalty** on `active_id` in `ControlPlane` auto-selector so unloaded 8s health probes do not flap back to the throttled node after 60s.

### 4.4 Weapon 2: Race-Free `BPF_MAP_TYPE_SOCKHASH` Direct TCP Splice (`relay_direct`)

#### Root Cause of Prior Experimental Gate
In Linux `net/ipv4/tcp_bpf.c`, inserting `fd` into `BPF_MAP_TYPE_SOCKHASH` intercepts *future* incoming `sk_buff`s in `sk_skb/stream_verdict`, while any bytes *already* queued in `sk_receive_queue` remain waiting for userspace `recv()`. If userspace installs `splice_pair` while unread bytes sit in `client`'s `sk_receive_queue`, a subsequent packet redirected by `core7_sockmap_verdict` overtakes the queued bytes.

#### Exact Handoff Protocol in `flit-core/src/outbound.rs` (`relay_direct`)
1. Attach `core7_sockmap_verdict` unconditionally during gateway startup (`bpf.attach_sockmap()?` when `CORE7_FEAT_SOCKMAP` is enabled, setting `ATTACHED_SOCKMAP` in `ebpf_datapath_flags`).
2. When a TCP flow resolves to `direct` and `client` + `upstream` are both `AF_INET` (or `AF_INET6` TCP):
   - **Step A (Pre-Drain)**: Loop `client.try_read(&mut drain_buf)` -> `upstream.write_all(...)` until `WouldBlock` (handles peeked/initial ClientHello or HTTP request before `upstream` can reply). If `Ok(0)` (client already sent `FIN`), half-close via `Pipe` and return.
   - **Step B (Quiescent Check & Registration)**: Check `fionread(client_fd) == 0 && fionread(upstream_fd) == 0`. Call `bpf.splice_pair(client_fd, upstream_fd)`.
   - **Step C (Post-Insert Race Audit)**: Immediately check `fionread(client_fd)` and `fionread(upstream_fd)` once more:
     - If both are `0`, **zero bytes sit in `sk_receive_queue` ahead of `stream_verdict`** — in-order kernel splicing is 100% mathematically guaranteed from byte 0 onward!
     - If either `> 0` (rare sub-microsecond arrival during `bpf_map_update_elem` before `stream_verdict` hook activation), drain those exact residual bytes synchronously (`MSG_DONTWAIT`) before returning to the supervision loop (or if `write_all` would block while more kernel packets could race, `unsplice_pair` immediately and fall back to `Pipe`).
   - **Step D (Half-Close & Accounting Supervision Loop)**:
     - Keep `SockmapGuard` (RAII `unsplice_pair` on drop).
     - Poll `cancel`, 500ms byte-counter sync (`bpf.splice_bytes(cookie)` -> `ConnectionGuard` + `direct_tx_bytes`/`direct_rx_bytes`), and `client.readable()` / `upstream.readable()` for `EOF` (`FIN`) or socket error (`RST`).
     - On `EOF` from one side, `unsplice_pair` first, propagate `shutdown(SHUT_WR)` to the peer, and drain remaining in-flight bytes on the opposite half via `drain_half_with_pipe` so trailing HTTP responses after client `FIN` are never truncated.

### 4.5 Weapon 3: Pure eBPF Replacement of `flit_quic` & `flit_packets`

#### A. Egress Packet QoS (`SEC("tcx/egress") core7_egress_qos` in `core7.bpf.c`)
- Attached to `lan_if` (`ifidx`) via `bpf_program__attach_tcx` (`BPF_TCX_EGRESS`), pinned alongside ingress or lifecycle-bound to `flit-core` (detaches automatically on exit).
- Fast path check: if `!a || !a->hdr.datapath_ready || !(a->hdr.feature_flags & CORE7_FEAT_PKT_QOS)` -> `return TCX_NEXT;`.
- Uses `bpf_dynptr_from_skb` to inspect Ethernet + IPv4/IPv6 + L4 header without copying:
  - Marks `skb->priority = 7U` (`0:7`, `TC_PRIO_CONTROL` high-priority band for `fq` / `cake` / `core7_qdisc`) and increments `egress_qos_hi_pkts` when ANY of the exact `packets.nft` conditions match:
    1. `ICMP` (`proto == 1`) or `ICMPv6` (`proto == 58`);
    2. `UDP` or `TCP` with `sport == 53 || dport == 53`;
    3. `TCP` with `(flags & (SYN | FIN | RST)) != 0`;
    4. `TCP` with L3 packet length `<= 128` (pure ACKs & tiny interactive frames);
    5. `TCP` with L3 packet length `<= 512` and TLS handshake record byte `0x16` (or `dport == 443 || sport == 443` control burst).
- Returns `TCX_NEXT`.

#### B. QUIC Reject & Leak Guard (`SEC("tcx/ingress")` L2 ICMP Fast-Reply + `SEC("netfilter")` Guard)
**Builder Call — Mode-Exact QUIC Exemption Matrix (`routing_mode` Decoupled from `userspace_policy`)**:
Because `a->hdr.userspace_policy` becomes `1` in normal `Rule Mode` whenever `30-routing.dae` defines custom groups or ad-block rules, QUIC classification MUST consult `a->hdr.routing_mode` + strict `core7_cn_ip4_lpm` + raw per-device selector (`DEVICE_DIRECT` / `DEVICE_PROXY`) rather than `is_cn_ip4(dst_ip, a)` (which returns `0` when `userspace_policy == 1`):
- `routing_mode == 1` (**Direct Mode**) or `!(feature_flags & CORE7_FEAT_QUIC_REJECT)`: **Allow all QUIC** (`TCX_NEXT` / `NF_ACCEPT`).
- `routing_mode == 2` (**Global Proxy Mode**): Exempt only private/LAN/bypass IPs and explicit `DEVICE_DIRECT` devices; **reject all other UDP:443** (including CN IPs and `CORE7_OUT_DIRECT` projections) so browsers fall back to TCP and enter the global proxy.
- `routing_mode == 0` (**Rule Mode**, regardless of `userspace_policy`):
  - Explicit `DEVICE_DIRECT` device -> **Allow QUIC**;
  - Explicit `DEVICE_PROXY` device -> **Reject QUIC** (force TCP fallback into device proxy);
  - Other devices -> **Allow QUIC** if `dst_ip` is private/bypass, matches `core7_cn_ip4_lpm` (strict LPM lookup), or `projection_action(a, dst_ip) == CORE7_OUT_DIRECT`; **Reject QUIC** otherwise.

1. **LAN Ingress ~150ns L2 ICMP Port Unreachable (`try_quic_icmp_unreach_reply` in `core7_netkit_peer`)**:
   - In `core7_netkit_peer` (IPv4 branch, `proto == IPPROTO_UDP_VAL && port == 443`):
     - Evaluate the Mode-Exact QUIC Exemption Matrix above. If allowed, return `TCX_NEXT`.
     - Otherwise (proxy-bound UDP:443): call `try_quic_icmp_unreach_reply(skb, a, l3_off, ihl)`:
       - Save original IPv4 header (`ihl` bytes, max 60) + first 8 bytes of UDP header (`sport, dport, len, check`).
       - Resize skb to `sizeof(struct ethhdr) + sizeof(struct iphdr) + 8 + ihl + 8` via `bpf_skb_change_tail`.
       - Swap Ethernet `h_source <-> h_dest`; write clean 20-byte outer IPv4 header (`saddr = orig_daddr`, `daddr = orig_saddr`, `ttl = 64`, `protocol = IPPROTO_ICMP`, `tot_len`, `calc_ipv4_csum`); write 8-byte ICMP header (`type = 3 [DEST_UNREACH]`, `code = 3 [PORT_UNREACH]`, `checksum` over `8 + ihl + 8` bytes); append saved `orig_iph + orig_udp8`.
       - Increment `a->hdr.quic_icmp_rejects` and `return bpf_redirect(skb->ifindex, 0);` -> sub-microsecond RFC 792 Port Unreachable straight back to LAN client (<1ms browser TCP fallback!).
2. **Linux 7.x `SEC("netfilter")` Defense-in-Depth Guard (`core7_nf_quic_guard`)**:
   - Attached via `bpf_program__attach_netfilter` (`struct bpf_netfilter_opts`) at:
     - `NFPROTO_IPV4`, `NF_INET_FORWARD`, `priority = 0`
     - `NFPROTO_IPV6`, `NF_INET_FORWARD`, `priority = 0`
   - Uses `extern int bpf_dynptr_from_skb_rdonly(struct sk_buff *skb, __u64 flags, struct bpf_dynptr *ptr) __ksym;` on `ctx->skb`.
   - Applies the same `routing_mode` QUIC Exemption Matrix (`NF_ACCEPT` when allowed; otherwise increments `a->hdr.nf_quic_drops` and returns `NF_DROP`).
   - For IPv6 UDP `dport == 443`: when `routing_mode != 1` and `CORE7_FEAT_QUIC_REJECT` is set, if destination is not ULA/link-local/loopback (`fc00::/7`, `fe80::/10`, `::1`) -> increment `a->hdr.nf_quic_drops` and `return NF_DROP;`.

#### C. `flitd` & `flit-panel` Synchronization (`flit/src/daemon/` & `flit/src/panel/sysapi/tune.rs`)
- `flit-core` reads initial `pkt_qos` and `quic_reject` booleans from `<config_dir>/extras.json` (in `/run/flit/runtime/extras.json`) on startup and exposes `POST /api/v1/datapath/features` on `127.0.0.1:9527` (plus automatic reload in `sync_watch`) to toggle `CORE7_FEAT_QUIC_REJECT` and `CORE7_FEAT_PKT_QOS` in `bpf_arena` live.
- In `flit/src/daemon/mod.rs` (`apply_extras_startup`) and `rpc.rs` (`host.extras`):
  - Delete any legacy `table inet flit_packets` and `table inet flit_quic` on startup (`nft::delete_table`), **stop calling `nft::apply_stdin` for `NftTable::Packets` and `NftTable::Quic`** (keep `NftTable::Nat` for `single_arm_nat` only!), and push live updates to `127.0.0.1:9527/api/v1/datapath/features` when `host.extras` changes `pkt_qos` or `quic_reject`.
- In `flit/src/panel/sysapi/tune.rs` (`collect_stack_extras`):
  - Read live `ebpf_datapath_flags` and `feature_flags` from `127.0.0.1:19529/stats` (plus `extras.json` via supervisor) so `quic_reject` and `pkt_qos` accurately report `{"active": true, "service_state": "ebpf-core7"}` in the Web UI.

### 4.6 Phase 2 (Weapon 4): Linux 7.x `io_uring` Production Proxy Relay (`Core7UringReactor`)

#### Design Invariants
1. **Strict Single-Thread Ring Ownership**:
   - Spawn `N` dedicated OS reactor threads (`N = workers.clamp(1, 4)`, named `core7-uring-0..N`), each owning its own `struct io_uring` initialized with `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN` (with fallback to `0` flags if `EINVAL` on older test kernels) and an `eventfd` registered on the ring to wake `io_uring_submit_and_wait` when Tokio enqueues new work.
   - A TCP client `RawFd` is hashed deterministically (`fd as usize % N`) to one shard for its entire lifetime; no other thread ever touches that `io_uring` instance.
2. **Registered Page-Aligned Slab & `SEND_ZC` Lifecycle Safety**:
   - Each shard allocates a contiguous page-aligned (`4096B`) slab of `128` buffers × `64 KiB` (`8 MiB` per shard; scaled to `32` × `64 KiB` = `2 MiB` on `< 1536 MB` low-mem hosts) and registers the `iovec` array once via `io_uring_register_buffers`.
   - When `r_to_c` (proxy stream -> LAN/host `client` `RawFd`) writes decrypted chunks:
     - Decrypts directly into an acquired slab buffer `slot_id` (or copies once from TLS record buffer into slab slot, eliminating the second userspace->kernel socket copy on `SEND_ZC`).
     - If `len >= 16384` (`16 KiB`) and `SO_ZEROCOPY` succeeded on `client_fd`: submits `io_uring_prep_send_zc_fixed(sqe, client_fd, ptr, len, MSG_NOSIGNAL, 0, slot_id)`!
       - Slab slot sets `pin_count = 1` (+1 when primary CQE has `IORING_CQE_F_MORE`), and is **only** returned to the free-list once the notification CQE (`IORING_CQE_F_NOTIF`) decrements `pin_count` to `0`!
       - Partial writes (`0 < cqe->res < len`) advance `offset` on the same pinned slot and resubmit the remainder cleanly before completing the caller's oneshot/future.
     - If `len < 16384` (interactive SSH/HTTP headers/small frames): submits standard `io_uring_prep_send(sqe, client_fd, ptr, len, MSG_NOSIGNAL)` on the same ring (avoids page-pin notification overhead on small packets).
   - On the `c_to_r` path (`client` `RawFd` -> proxy stream): submits `io_uring_prep_recv` into a shard slab buffer and yields `(SlabSlice, len)` back to the async task to feed `ps.stream.write_all(...)`.
   - Updates `a->hdr.uring_zc_tx_bytes`, `uring_zc_sends`, `uring_regular_sends`, and `uring_rx_bytes` atomically in `bpf_arena`.
3. **Socket Lifetime & Cancellation Safety**:
   - Duplicate/hold an `OwnedFd` (`dup` or `Arc<OwnedFd>`) inside the shard until all in-flight SQEs and pending `IORING_CQE_F_NOTIF` notifications for that `fd` drain (on Tokio task cancellation, enqueue `IORING_OP_ASYNC_CANCEL` + `shutdown(SHUT_RDWR)` and wait for `pin_count == 0` before closing `fd` or freeing slab slots — zero use-after-free!).

---

## 5. What Is Left to the Builder

- Exact internal helper decomposition inside `flit-core/csrc/core7_native.c` vs a new `flit-core/src/datapath/uring_relay.rs` module wrapping `liburing` FFI functions.
- Exact JSON key naming inside `/stats` (`127.0.0.1:19529/stats`) for new counters as long as all existing keys remain 100% backward-compatible.
- Exact threshold tuning constants in unit tests (provided production defaults match Section 4: `2s` window, `>= 4` retransmits + `cwnd <= 3` or `srtt > 350ms`; `16 KiB` `SEND_ZC` threshold).

---

## 6. Verification Gates (Phase 1 & Phase 2)

1. **Automated Unit & Kernel Prog Tests (WSL `FlitBuild` + `.128`)**:
   - Full `cargo test` across `crates/flit-config`, `flit`, and `flit-core` **WITH default features (`bpf-qdisc` enabled — no `--no-default-features`!)**.
   - BPF verifier & `BPF_PROG_TEST_RUN` unit tests covering:
     - `try_quic_icmp_unreach_reply` (validates Ethernet/IPv4/ICMP Type 3 Code 3 checksums, CN bypass, and `bpf_arena` `CORE7_OUT_DIRECT` exemption);
     - `core7_egress_qos` (`skb->priority == 7` for DNS/ICMP/SYN/<=128B ACK/<=512B TLS ClientHello, `0` for 1400B bulk data);
     - `core7_arena_layout` ABI v6 C-vs-Rust size/offset parity and carrier degradation state transitions;
     - `SOCKHASH` bidirectional multi-megabyte SHA-256 integrity, pipelined initial bytes, and half-close `FIN` drain;
     - `Core7UringReactor` multi-stream concurrent `SEND_ZC` (`64 KiB`–`16 MiB`), partial send handling, mid-transfer cancellation (`IORING_CQE_F_NOTIF` drain), and `< 16 KiB` small-packet path.
2. **Live Verification & Deployment on `192.168.0.128` (`7.3.9-x64v3-xanmod1`)**:
   - `flit-core check-gateway-load`, `flit-core check-qdisc-load`, and `flit-core selftest` all pass 100%.
   - `nft list ruleset` on `.128` shows **ZERO `flit_quic` and ZERO `flit_packets` tables** while `quic_icmp_rejects` and `egress_qos_hi_pkts` increment live in `:19529/stats`.
   - Direct TCP traffic through transparent proxy increments `sockmap_redirect_pkts` / `sockmap_redirect_bytes` > 0 with verified SHA-256 integrity.
   - Proxied TCP bulk transfer increments `uring_zc_tx_bytes` / `uring_zc_sends` > 0 with verified SHA-256 integrity and `datapath_ready == 1`.
   - Strict `scripts/build-blackbox.sh` passes all 5 `strings` checks + `.deb` upgrade on `.128` passes 30s health gate (`flitd.service` active, OxiDNS `:9099` 200, Panel `:80` 200).
