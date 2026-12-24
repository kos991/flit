# Flit io_uring Relay v2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eliminate the `Core7UringPool` 512-slot exhaustion deadlock, make `io_uring` default-off for immediate production safety, and rebuild the relay on provided buffer rings + multishot recv + coalesced conditional `SEND_ZC` + Tokio fallback so it beats Tokio on `192.168.0.128` without cliffing up to 5,000 concurrent connections.

**Architecture:** Task 1 ships an isolated Phase 0 safety stopgap (`FLIT_ENABLE_URING=1` opt-in, runtime `is_available()` fallback). Tasks 2–4 replace the fixed-slot recv/send reactor with a per-shard `io_uring_setup_buf_ring` (16 KiB buffers, `multishot recv`, fairness cap `K=4`, `ENOBUFS` re-arm), `mmap` fixed send slab (`16 × 64 KiB/shard`, non-zero-filled), atomic round-robin shard assignment, `AtomicBool`-deduplicated `eventfd` wakeups, non-blocking upstream read coalescing up to 64 KiB, and non-blocking Tokio `write_all` fallback when send slots are full. Tasks 5–6 add privileged live-kernel tests, CI test-binary artifact upload, and an automated same-day A/B + concurrency-sweep gate script for `192.168.0.128`.

**Tech Stack:** Rust 2024 (`flit-core`), C (`core7_native.c`), `liburing` 2.9 (`liburing2` on Debian trixie), Linux 7.x, Tokio, Bash/Python gate scripts, GitHub Actions (`rust:1.100.1-trixie`).

**Spec:** [2026-12-24-flit-uring-relay-v2-design.md](../specs/2026-12-24-flit-uring-relay-v2-design.md)

## Global Constraints

- Target runtime: Linux 7.x, Debian trixie, `liburing` 2.9 (`rust:1.100.1-trixie` + `liburing-dev` in CI).
- Zero new Cargo dependencies (only `std`, `tokio`, `libc`, existing C shim).
- Total added `io_uring` resident memory **≤ 16 MiB** (incl. data buffers, SQ/CQ rings, `buf_ring` descriptors, metadata; halved on `mem_mb < 1536`). Never `memset` send slabs; note non-sparse `io_uring_register_buffers()` pins send slab pages at registration time (`4 × 16 × 64 KiB = 4 MiB` data + `4 × 128 × 16 KiB = 8 MiB` recv = `12 MiB` data, `4 MiB` headroom).
- Keep `flit-core/Cargo.toml` `[profile.release] panic = "abort"` unchanged; runtime fallback via `is_available()` handles ring init failure and non-panic fatal shard errors only.
- Keep `FLIT_DISABLE_URING=1` as a hard kill switch overriding `FLIT_ENABLE_URING=1`.
- Zero edits under `honk-core/crates/**` or `oxidns`; keep `bpf_arena` ABI at v7 (new `/stats` fields are pure userspace).
- Do NOT touch `192.168.0.138`, `192.168.0.222`, or `192.168.0.142`; do NOT stage `scripts/stress/flit-loss-bench.sh`.

## Review Focus

1. **Provided-buffer use-after-return / pool-shutdown race**: If a `PbufChunk` outlives a shard destroy or `buf_id` is returned twice, the kernel corrupts memory. Pin with `Arc<MmapRegion>` shared by shard and `PbufChunk`, plus `Drop`-time single return (Task 3).
2. **Interleaved Tokio fallback `write_all` vs `io_uring` send ordering**: If a fallback write runs while a prior `io_uring` send on the same `TcpStream` is still in flight, bytes reorder. Pin with atomic send-slot reservation (`try_acquire_send_slot`) and strictly sequential awaited writes in `r_to_c` (Tasks 3 & 4; slow-reader SHA-256 test in Task 5).
3. **`ENOBUFS` / `K=4` fairness cancel mistaken for EOF, or `IORING_CQE_F_BUFFER` attached on `res <= 0`**: Treating non-`F_MORE` termination as EOF drops live connections; dropping a buffer ID attached to a failed CQE leaks the ring. Pin with `ConnRecvState` state machine + recycle on `IORING_CQE_F_BUFFER` regardless of `res` (Task 3 unit test + Task 5 `pbuf_count=8` test).
4. **SQ ring `-EAGAIN` under 2,000–5,000 concurrent connections**: Undersized SQ drops multishot submits under burst. Pin with `entries=1024` (`512` low-mem), immediate `core7_uring_submit` + retry once, and `FullFallback` on send SQ full (Tasks 2 & 3; 2,000-idle-conn test in Task 5).
5. **Upstream read coalescing adding latency to interactive small packets**: Waiting for 64 KiB on a quiet SSH/HTTP response stalls interactive traffic. Pin with 1 awaited `read` followed by non-blocking `poll_read` (no-op waker) up to 64 KiB, flushing immediately on `Poll::Pending` (Task 4 mock `AsyncRead` unit test).

---

### Task 1: Phase 0 Default-Off Stopgap & Runtime Availability Check

**Files:**
- Modify: `flit-core/src/datapath/uring_relay.rs`
- Modify: `flit-core/src/outbound.rs`
- Modify: `flit-core/src/main.rs`

**Interfaces:**
- Produces:
  - `pub fn parse_uring_enable_env(enable_val: Option<&str>, disable_val: Option<&str>) -> bool` in `uring_relay.rs`
  - `pub fn Core7UringPool::enabled() -> bool` (calls `parse_uring_enable_env`)
  - `pub fn Core7UringPool::is_available(&self) -> bool` in `uring_relay.rs` (reads `!self.shutting_down.load(Ordering::Acquire) && self.available.load(Ordering::Acquire)`)
  - `pub(crate) fn mark_unavailable(&self)` in `uring_relay.rs` (sets `available` to `false`)
- Consumes: existing `Core7UringPool` and `Core7Outbound::uring_pool()`.

- [ ] **Step 1: Write failing unit test in `flit-core/src/datapath/uring_relay.rs`**

Add a non-privileged `#[cfg(test)] mod pure_tests` (runs in CI Docker without `io_uring_setup`):
```rust
#[test]
fn parse_uring_enable_env_defaults_off_and_honors_disable_override() {
    assert!(!parse_uring_enable_env(None, None));
    assert!(!parse_uring_enable_env(Some("0"), None));
    assert!(!parse_uring_enable_env(Some(""), None));
    assert!(parse_uring_enable_env(Some("1"), None));
    assert!(parse_uring_enable_env(Some("1"), Some("0")));
    assert!(!parse_uring_enable_env(Some("1"), Some("1")));
    assert!(!parse_uring_enable_env(None, Some("1")));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked --manifest-path flit-core/Cargo.toml parse_uring_enable_env` (or in CI if running locally without Linux toolchain).
Expected: FAIL — `parse_uring_enable_env` not found.

- [ ] **Step 3: Implement default-off gate, `available: AtomicBool`, and startup log**

- In `uring_relay.rs`: add `parse_uring_enable_env(enable_val, disable_val) -> bool` returning `enable_val == Some("1") && disable_val != Some("1")`; add `available: AtomicBool` initialized to `true` on `Core7UringPool`; implement `is_available(&self) -> bool` and `mark_unavailable(&self)`.
- In `outbound.rs` (`L1177` and `L1508`): change `if let Some(pool) = outbound.uring_pool()` to `if let Some(pool) = outbound.uring_pool().filter(|p| p.is_available())`.
- In `main.rs` (`L1056`): print `flit-core: io_uring relay: enabled (FLIT_ENABLE_URING=1)` when enabled, and `flit-core: io_uring relay: disabled (default)` (or `disabled (FLIT_DISABLE_URING=1)` when disabled explicitly) when off.

- [ ] **Step 4: Run test to verify it passes**

Expected: `parse_uring_enable_env_defaults_off_and_honors_disable_override` PASSES.

- [ ] **Step 5: Commit**

```bash
git add flit-core/src/datapath/uring_relay.rs flit-core/src/outbound.rs flit-core/src/main.rs
git commit -m "fix(core7): default io_uring relay off behind FLIT_ENABLE_URING=1 and add runtime availability check"
```

---

### Task 2: C Shim v2 (`mmap` Send Slab + Provided Buffer Ring + Multishot Recv)

**Files:**
- Modify: `flit-core/csrc/core7_native.c`

**Interfaces:**
- Produces (exact C ABI used by Task 3):
  - `struct core7_uring_shard *core7_uring_shard_create_v2(uint32_t entries, uint32_t send_buf_count, uint32_t send_buf_size, uint32_t pbuf_count, uint32_t pbuf_size, uint16_t pbuf_bgid, uint32_t *flags_out, uint8_t **pbuf_base_out, size_t *pbuf_len_out)`
  - `void core7_uring_shard_destroy_v2(struct core7_uring_shard *s)` (unregisters fixed bufs, calls `io_uring_free_buf_ring`, `io_uring_queue_exit`, `munmap` send slab; caller owns `pbuf_base_out` via `Arc<MmapRegion>` so C does **not** `munmap` it while `PbufChunk`s may still exist)
  - `int core7_uring_pbuf_enabled(struct core7_uring_shard *s)`
  - `int core7_uring_prep_recv_multishot_pbuf(struct core7_uring_shard *s, int fd, uint16_t bgid, uint64_t user_data)`
  - `void core7_uring_pbuf_return(struct core7_uring_shard *s, uint16_t buf_id)` (adds buffer back to `buf_ring` and calls `io_uring_buf_ring_advance`)
  - `uint8_t *core7_uring_pbuf_ptr(struct core7_uring_shard *s, uint16_t buf_id)`
  - Keep existing `core7_uring_prep_send_zc_fixed`, `core7_uring_prep_send`, `core7_uring_prep_poll_in`, `core7_uring_prep_cancel`, `core7_uring_submit`, `core7_uring_wait_and_drain`, `core7_uring_set_zerocopy`.

- [ ] **Step 1: Implement `mmap` send slab (no `memset`) and `io_uring_setup_buf_ring` in `flit-core/csrc/core7_native.c`**

- Allocate send slab with `mmap(NULL, slab_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)` (no `memset`); release with `munmap`.
- Require `pbuf_count` to be a power of 2 (validate `(pbuf_count & (pbuf_count - 1)) == 0 && pbuf_count > 0`) for `io_uring_setup_buf_ring`.
- Allocate `pbuf_base` via `mmap(NULL, pbuf_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)` (no `memset`), register via `io_uring_setup_buf_ring(&s->ring, pbuf_count, pbuf_bgid, 0, &br_ret)`, populate entries with `io_uring_buf_ring_add` + `io_uring_buf_ring_advance(br, pbuf_count)`. Return `pbuf_base` and `pbuf_bytes` via `pbuf_base_out` / `pbuf_len_out`.
- In `core7_uring_prep_recv_multishot_pbuf`: call `io_uring_prep_recv_multishot(sqe, fd, NULL, 0, 0)`, set `sqe->flags |= IOSQE_BUFFER_SELECT`, `sqe->buf_group = bgid`, `io_uring_sqe_set_data64(sqe, user_data)`.
- Note: if `io_uring_setup_buf_ring` fails, free resources and return `NULL` so Rust falls back cleanly to Tokio (`is_available() == false`).
- Keep legacy `core7_uring_shard_create` untouched until Task 3 replaces its caller, then remove dead shim functions in Task 3.

- [ ] **Step 2: Compile C shim on Debian trixie / CI**

Run: `cargo check --locked --manifest-path flit-core/Cargo.toml` (via CI or Linux host).
Expected: PASS with zero compiler warnings in `core7_native.c`.

- [ ] **Step 3: Commit**

```bash
git add flit-core/csrc/core7_native.c
git commit -m "feat(core7): add mmap send slab, provided buffer ring, and multishot recv to C shim"
```

---

### Task 3: `Core7UringPool` & Shard Reactor v2

**Files:**
- Modify: `flit-core/src/datapath/uring_relay.rs`

**Interfaces:**
- Consumes: Task 2 C ABI (`core7_uring_shard_create_v2`, etc.).
- Produces:
  - `pub struct UringPoolConfig { pub shards: usize, pub send_slots_per_shard: u32, pub pbuf_count_per_shard: u32, pub pbuf_size: u32, pub ring_entries: u32, pub max_inflight_recv_per_conn: u8 }`
    - Defaults from `mem_mb`:
      - `mem_mb >= 1536` (or `None`): `send_slots_per_shard = 16`, `pbuf_count_per_shard = 128`, `pbuf_size = 16 * 1024`, `ring_entries = 1024`, `max_inflight_recv_per_conn = 4`.
      - `mem_mb < 1536`: `send_slots_per_shard = 8`, `pbuf_count_per_shard = 64`, `pbuf_size = 16 * 1024`, `ring_entries = 512`, `max_inflight_recv_per_conn = 4`.
  - `pub fn Core7UringPool::with_config(cfg: UringPoolConfig, arena: Option<Arc<ArenaView>>) -> Result<Arc<Self>>`
  - `pub fn Core7UringPool::register_conn(&self, fd: Arc<OwnedFd>) -> io::Result<UringConnHandle>`
  - `pub struct UringConnHandle` (`shard_idx`, `conn_id`, `rx: tokio::sync::mpsc::Receiver<RecvItem>`, `drop` sends `UnregisterConn` to shard)
  - `pub enum RecvItem { Data(PbufChunk), Eof, Err(io::Error) }`
  - `pub struct PbufChunk` (implements `Deref<Target = [u8]>`, holds `Arc<MmapRegion>` + `buf_id: u16` + `len: usize`, `Drop` queues `ReturnBuf { buf_id, conn_id }` on shard)
  - `pub enum SendAttempt { SentViaUring(io::Result<usize>), FullFallback(Vec<u8>) }`
  - `pub async fn Core7UringPool::try_send_chunk(&self, shard_idx: usize, fd: Arc<OwnedFd>, data: Vec<u8>, zc_enabled: bool) -> SendAttempt`
  - `pub struct UringMetricsSnapshot` extended with: `pbuf_bufs_total: u64`, `pbuf_bufs_inflight: u64`, `pbuf_enobufs: u64`, `fallback_sends: u64`, `active_conns_per_shard: Vec<u64>`, plus existing `zc_tx_bytes`, `zc_sends`, `regular_sends`, `rx_bytes`, `active_pinned_slots`.
  - Pure testable helpers:
    - `pub(crate) fn select_round_robin_shard(counter: &AtomicUsize, shard_count: usize) -> usize`
    - `pub(crate) fn should_use_send_zc(zc_enabled: bool, len: usize) -> bool`
    - `pub(crate) struct ConnRecvState` with `on_data_received() -> RecvAction`, `on_enobufs() -> RecvAction`, `on_buf_returned() -> RecvAction`, `on_cqe_terminated(has_more: bool, res: i32) -> RecvEvent`

- [ ] **Step 1: Write failing pure-Rust unit tests in `uring_relay.rs` `pure_tests`**

Test:
1. `round_robin_shard_assignment_is_balanced_across_4_shards`: 100 calls distribute 25 each across shards 0..4 (no odd-fd skew).
2. `conn_recv_state_enforces_k4_cap_and_rearms_after_return`: 4 data CQEs trigger `RecvAction::PauseForFairness` at `inflight == 4`; returning 1 buffer transitions `inflight` to 3 and emits `RecvAction::Rearm`.
3. `conn_recv_state_treats_enobufs_as_pending_rearm_not_eof`: `on_enobufs()` returns `WaitForBuffer` (never EOF) and subsequent `on_buf_returned()` triggers `Rearm`; `res == 0` emits `Eof`; `res < 0 && res != -libc::ENOBUFS && !cancelled` emits `Error`.
4. `send_zc_threshold_gates_at_16kib`: `should_use_send_zc(true, 16_383) == false`, `should_use_send_zc(true, 16_384) == true`, `should_use_send_zc(false, 65_536) == false`.

- [ ] **Step 2: Run pure tests to verify they fail**

Expected: FAIL — missing helpers.

- [ ] **Step 3: Implement v2 shard reactor, `MmapRegion`, `PbufChunk`, `AtomicBool` eventfd wake dedup, atomic send-slot reservation, and `is_available()` error signaling**

Key invariants:
- `eventfd` wakeup uses `wakeup_pending: AtomicBool` (`swap(true, Ordering::AcqRel) == false` before `write(event_fd, 1)` on push; shard sets `store(false, Ordering::Release)` right before draining `queue`, then re-checks `!queue.is_empty()` once).
- `try_send_chunk` reserves a slot via `send_slots_free: AtomicUsize` CAS loop (`fetch_update` checking `> 0`); if `0`, immediately returns `SendAttempt::FullFallback(data)` and increments `fallback_sends` without touching the mutex or waiting. On shard SQ `-EAGAIN`, shard returns the buffer via `oneshot` error or retries once after `core7_uring_submit(raw)` before returning `FullFallback`.
- On any CQE with `IORING_CQE_F_BUFFER` (`1 << 0`), extract `buf_id = (cqe.flags >> 16) as u16`; if `cqe.res <= 0`, **immediately** return `buf_id` via `core7_uring_pbuf_return` before handling EOF/ENOBUFS/Error.
- Whenever any buffer is returned (`ReturnBuf`), decrement `pbuf_bufs_inflight`, call `core7_uring_pbuf_return`, then drain `enobufs_waiters` (FIFO `VecDeque<u64>`) and `fairness_paused` connections whose `inflight < K`, resubmitting `core7_uring_prep_recv_multishot_pbuf`.
- `UnregisterConn` cancels any active multishot SQE, decrements `active_conns_per_shard[idx]`, and cleans maps. Any unreturned `PbufChunk` still returns its `buf_id` safely because `MmapRegion` is held by `Arc` until the last `PbufChunk` and the shard both drop.
- Fatal non-panic shard error (e.g. `core7_uring_wait_and_drain` returns unrecoverable error repeatedly) calls `available.store(false, Ordering::Release)` and exits cleanly.
- Remove legacy `core7_uring_shard_create` / `core7_uring_prep_recv` call sites and any dead code warnings.

- [ ] **Step 4: Run pure tests to verify they pass**

Expected: All `pure_tests` PASS.

- [ ] **Step 5: Commit**

```bash
git add flit-core/src/datapath/uring_relay.rs flit-core/csrc/core7_native.c
git commit -m "feat(core7): rebuild Core7UringPool on provided buffer ring, multishot recv, and fallback send"
```

---

### Task 4: Wire `copy_bidirectional_uring` v2, Read Coalescing & `/stats` Fields

**Files:**
- Modify: `flit-core/src/outbound.rs`
- Modify: `flit-core/src/main.rs`

**Interfaces:**
- Consumes: Task 3 `Core7UringPool::register_conn`, `UringConnHandle`, `RecvItem`, `PbufChunk`, `try_send_chunk`, `SendAttempt`, `UringMetricsSnapshot`.
- Produces:
  - `pub(crate) async fn coalesce_ready_reads<R: AsyncRead + Unpin>(reader: &mut R, dst: &mut Vec<u8>, max_len: usize) -> std::io::Result<usize>` in `outbound.rs`
  - Updated `copy_bidirectional_uring` in `outbound.rs`
  - 7 new JSON fields on `127.0.0.1:19529/stats` in `main.rs`:
    `uring_enabled`, `uring_shards`, `uring_pbuf_bufs_total`, `uring_pbuf_bufs_inflight`, `uring_pbuf_enobufs`, `uring_fallback_sends`, `uring_active_conns_per_shard` (JSON array).

- [ ] **Step 1: Write failing unit test for `coalesce_ready_reads` in `outbound.rs`**

Add a mock `AsyncRead` returning three consecutive `4096`-byte `Poll::Ready` chunks followed by `Poll::Pending`, and a second mock returning one `1024`-byte chunk followed by `Poll::Pending`:
- First call fills `dst` to `12_288` bytes and returns immediately without awaiting again.
- Second call fills `dst` to `1_024` bytes and returns immediately on `Poll::Pending` (zero added delay).
- A third mock returning `64 KiB + 4 KiB` stops strictly at `65_536` bytes.

- [ ] **Step 2: Run test to verify it fails**

Expected: FAIL — `coalesce_ready_reads` not defined.

- [ ] **Step 3: Implement `coalesce_ready_reads`, rewrite `copy_bidirectional_uring`, and add `/stats` fields**

- `coalesce_ready_reads`: await one `reader.read(&mut dst[..max_len])` (returns `0` on EOF); while `len < max_len`, poll `Pin::new(&mut *reader).poll_read(&mut Context::from_waker(Waker::noop()), &mut ReadBuf::new(&mut dst[len..max_len]))`; stop immediately on `Poll::Pending`, `Ok(0)`, or `Err`.
- `copy_bidirectional_uring`:
  - Call `let (client_read, mut client_write) = client.into_split();` and `let mut conn = pool.register_conn(Core7UringPool::dup_fd(client_read.as_raw_fd())?)?;` (on `Err`, fall back to `copy_bidirectional_counted` directly).
  - `c_to_r`: loop `conn.rx.recv().await`; on `RecvItem::Data(chunk)` inspect first chunk (up to 4096 B), call `bw.write_all(&chunk).await?`, then `drop(chunk)` (returns `buf_id` **after** upstream TLS write completes — natural backpressure, zero deadlock). On `RecvItem::Eof`, `bw.shutdown().await`.
  - `r_to_c`: loop `coalesce_ready_reads(&mut br, &mut buf, URING_SLAB_BUF_SIZE).await?`; if `0`, call `client_write.shutdown().await` and return; else match `pool.try_send_chunk(conn.shard_idx, Arc::clone(&send_fd), buf[..n].to_vec(), zc_ok).await`:
    - `SendAttempt::SentViaUring(res)` => `res?`;
    - `SendAttempt::FullFallback(bytes)` => `client_write.write_all(&bytes).await?`.
    Strictly one awaited write at a time guarantees byte ordering.
  - Note: keep `client_read` alive until relay exits so the fd stays open; preserve 15s half-close timeout.
- `main.rs` `/stats`: pull snapshot from `stats_ob.uring_pool()` (or zeros/empty array when disabled) and emit all 7 new fields without touching `bpf_arena` ABI.

- [ ] **Step 4: Run `coalesce_ready_reads` unit test to verify it passes**

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add flit-core/src/outbound.rs flit-core/src/main.rs
git commit -m "feat(core7): wire uring relay v2 into outbound copy loop and expose /stats metrics"
```

---

### Task 5: Privileged Kernel Tests & CI Test-Binary Artifact

**Files:**
- Modify: `flit-core/src/datapath/uring_relay.rs`
- Modify: `flit-core/src/outbound.rs`
- Modify: `.github/workflows/flit-ci.yml`

**Interfaces:**
- Consumes: Tasks 2–4 v2 pool & `copy_bidirectional_uring`.
- Produces: 4 new privileged live-kernel tests + `flit-core-tests` executable bundled in `flit-release-amd64` GitHub Actions artifact for running on `192.168.0.128`.

- [ ] **Step 1: Add the 4 privileged tests (plus update existing 3 `uring_relay` tests to `with_config`)**

1. `uring_2000_idle_keepalive_plus_active_streams_no_stall` (`uring_relay.rs`): register 2,000 idle TCP sockets, verify `pbuf_bufs_inflight == 0`, then send/recv 64 KiB across 20 active streams concurrently; assert zero stall, exact bytes, and `active_pinned_slots == 0`.
2. `uring_enobufs_recovery_and_sha256_integrity` (`uring_relay.rs`): `with_config(UringPoolConfig { pbuf_count_per_shard: 8, .. })`, hold 8 chunks briefly across 16 streams to force `ENOBUFS`, release, assert `pbuf_enobufs > 0`, exact SHA-256 on all streams, and `pbuf_bufs_inflight == 0`.
3. `uring_slow_reader_triggers_send_fallback_sha256_integrity` (`outbound.rs`): `send_slots_per_shard: 2`, push 8 × 2 MiB concurrent streams with throttled readers; assert `fallback_sends > 0`, exact SHA-256 on all 8 streams, zero reordering.
4. `copy_bidirectional_uring_16mib_sha256_and_half_close` (`outbound.rs`): update/add 16 MiB bidirectional SHA-256 + half-close test through v2 `copy_bidirectional_uring`.

- [ ] **Step 2: Update `.github/workflows/flit-ci.yml`**

- Add the new privileged test names to the `--skip` list in `cargo test (flit-core)`.
- Add a step compiling `flit-core` test binary without running:
  `cargo test --locked --no-run --manifest-path flit-core/Cargo.toml --message-format=json` → extract the `flit-core` lib/bin test executable path and copy to `out-release/flit-core-tests`, included in the `flit-release-amd64` artifact.

- [ ] **Step 3: Push, watch `flit-ci`, download artifact, and run `flit-core-tests` on `192.168.0.128`**

Run on `128`:
`./flit-core-tests --test-threads=1 datapath::uring_relay::tests outbound::tests::copy_bidirectional_uring`
Expected: ALL privileged tests PASS with 0 leaked slots/buffers.

- [ ] **Step 4: Commit**

```bash
git add flit-core/src/datapath/uring_relay.rs flit-core/src/outbound.rs .github/workflows/flit-ci.yml
git commit -m "test(core7,ci): add v2 io_uring privileged stress tests and upload test binary artifact"
```

---

### Task 6: Same-Day A/B & 200→5,000 Concurrency Sweep Gate Script

**Files:**
- Create: `scripts/stress/flit-uring-gate.sh` (pure LF, `CR=0`)

**Interfaces:**
- Consumes: `/opt/bench-peers/flit-peer-bench.sh` (v0.2-adapted) on `192.168.0.128`.
- Produces: JSON verdict report comparing Tokio (default off) vs `FLIT_ENABLE_URING=1` on the same day, exiting `0` iff all spec §6.2 gates pass.

- [ ] **Step 1: Write `scripts/stress/flit-uring-gate.sh`**

- Runs `setup-lab` once, then:
  1. `Tokio` run (`FLIT_DISABLE_URING=1` / unset): `run-peer flit` + concurrency sweep `200 400 700 1000 2000 5000` (using `wrk -t2 -c$c -d10s`).
  2. `uring v2` run (`FLIT_ENABLE_URING=1`): `run-peer flit` + same sweep `200 400 700 1000 2000 5000`, capturing new `/stats` fields (`uring_pbuf_enobufs`, `uring_fallback_sends`, `uring_zc_sends`, `uring_active_conns_per_shard`).
  3. Python gate evaluator enforcing spec §6.2 verbatim:
     - `proxy_1s`, `proxy_4s`, `wrk_1000c`: none `< -3%` vs Tokio, and at least one `>= +5%`.
     - Sweep `200..5000`: every tier `rps >= 0.70 * prev_tier_rps` and `>= 0.97 * same_tier_tokio_rps`.
     - Peak RSS: `uring_peak_mib <= tokio_peak_mib + 16.0`.
     - `direct_1s`, `direct_4s`, `udp_600m`: within `±3%` of Tokio.
  4. Always calls `teardown-lab` and restores `flitd`.

- [ ] **Step 2: Syntax-check on `192.168.0.128` (`CR=0` + `bash -n`) and run the gate**

Expected: Exit `0` (all gates pass) → report results to user and ask whether to flip default-on as a separate decision. If exit `!= 0` → keep `FLIT_ENABLE_URING=1` default-off per spec §6.2 stop-loss rule and report exact numbers.

- [ ] **Step 3: Commit**

```bash
git add scripts/stress/flit-uring-gate.sh
git commit -m "chore(bench): add same-day A/B and 200-5000 sweep gate for uring relay v2"
```
