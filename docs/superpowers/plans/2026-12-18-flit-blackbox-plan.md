# Flit L1 Blackbox Gateway Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn `flit` into a single-entrypoint (`flitd.service`) L1 software blackbox gateway for Debian/Ubuntu/Armbian (`amd64`/`arm64`) with zero plaintext config on disk, zero-ops onboarding/backup/auto-rollback upgrades, and self-hosted artifact delivery via `192.168.0.111` + Alma Relay.

**Architecture:** `/usr/bin/flit` becomes a multi-call binary (`daemon`, `panel`, CLI). `flit daemon` (`flitd`) unshares a private mount namespace with a `16m` `tmpfs` at `/run/flit/runtime`, decrypts `/var/lib/flit/vault.bin` (`AES-256-GCM` + `HKDF-SHA256` via `ring = "0.17"`), supervises `flit-core`, `oxidns`, and unprivileged `flit-panel` (whose child view detaches `/run/flit/runtime` via `umount2(..., MNT_DETACH)`), internalizes all `.nft`/CAKE/`route_tune`/`netwatch`/AdGuard timers, and exposes `/run/flit/supervisor.sock` as the sole Vault sealer and privileged host controller.

**Tech Stack:** Rust 2024 (`flit`, `flit-core`, `crates/flit-config`, `crates/flit-auth`), Tokio, Axum, `ring = "0.17"`, `libc`, `nftables` (`nft -f -`), Vue 3 / Vite (`honk-panel` built into `flit/webui/dist`), POSIX `sh`, WSL `FlitBuild` Linux Rust toolchain.

**Spec:** [2026-12-18-flit-blackbox-design.md](file:///d:/项目工程/flit/docs/superpowers/specs/2026-12-18-flit-blackbox-design.md)

---

## Global Constraints

- **NEVER modify `honk-core/crates/**`** and **NEVER modify `oxidns` source code**.
- **NEVER run `nft flush ruleset`**; all nftables mutations are strictly scoped to `table inet flit_packets`, `table inet flit_quic`, `table inet flit_nat`.
- **NEVER merge `flit-panel` into the privileged root process**; keep `flit-panel` user isolation (`umount2(MNT_DETACH)` over `/run/flit/runtime`) and zero-downtime datapath restarts.
- **NEVER introduce Fake-IP**; keep pure Real-IP + OxiDNS DoH (`matches: rcode 3` fast accept in `seq_cn_verified`).
- **Keep `opt-level = 3` on `flit-core`** (never trade eBPF/datapath throughput for binary size).
- **No root workspace `Cargo.toml`**: build and test each crate manifest explicitly (`crates/flit-config/Cargo.toml`, `flit/Cargo.toml`, `flit-core/Cargo.toml`) in WSL `FlitBuild` (`wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/...`).
- **Do NOT touch `192.168.0.142` or `192.168.0.128`** during verification; run destructive/migration tests only on disposable VM `192.168.0.222` (and release sync tests on `192.168.0.111` once path/relay are supplied).
- **Wizard & Hosting Boundaries (1A + 2A)**: first-boot wizard configures only IP/gateway/`lan_interface`/`wan_interface` + `flit_nat` masquerade toggle (no PPPoE, WAN DHCP, or LAN DHCP server); upgrade/install supports both local `.deb`/bundle and configurable HTTPS (`Alma Relay`) / LAN (`192.168.0.111`) `release.json` manifest with mandatory SHA-256 verification.

## Review Focus

1. Corrupted/tampered/wrong-`machine-id` `/var/lib/flit/vault.bin` must return `VaultError::AuthenticationFailed`, never overwrite `vault.bin`, and fall back cleanly when `vault.bin.last_good` is requested (pinned in Task 2).
2. `restore_under` inside an active `tmpfs` mountpoint root (`/run/flit/runtime`) must NOT call `renameat2(RENAME_EXCHANGE)` on the mountpoint root; it must validate in `.restore-stage`, replace files atomically in place, and leave live files untouched if validation fails (pinned in Task 3).
3. Stale PID reused by an unrelated process during `flitd` shutdown/restart must be rejected by `/proc/<pid>/stat` starttime + `/proc/<pid>/exe` verification without sending `SIGTERM`/`SIGKILL` (pinned in Task 5).
4. Legacy in-place migration (`/etc/flit` → `vault.bin`) failing `flit-core check-config` or `oxidns check` must abort before touching `/etc/flit` or stopping legacy systemd units (pinned in Task 9).
5. Detached `flit-upgrade-worker` failing the 30-second post-restart health gate (`datapath_ready=false`, DNS failure, or panel non-200) must downgrade to `previous.deb`, restore `vault.bin.last_good`, restart `flitd.service`, and clear `pending-upgrade.json` (pinned in Task 11).

---

## File Structure Map

- **Baseline & Build Hardening (M1)**
  - `flit/src/setup.rs`, `flit/src/panel/sysapi/managed.rs`, `flit/systemd/quic.nft`: bake `-37` & `.138` defaults (`mux_warm_carriers: 16`, `matches: rcode 3`, `@cn_v4` QUIC exemption).
  - `crates/flit-config/Cargo.toml`, `crates/flit-config/src/{vault.rs,lib.rs,restore.rs}`: `ring`-backed `FLITVLT1` Vault, `vault.lock`, `tmpfs`-safe `restore_under`, `supervisor.sock` seal notifier.
  - `flit/Cargo.toml`, `flit-core/Cargo.toml`, `crates/flit-*/Cargo.toml`, `flit/build.rs`, `honk-panel/vite.config.js`, `scripts/build-blackbox.sh`: Release LTO/strip/abort/remap-path-prefix hardening + compile-time XOR obfuscation for embedded templates/root material + Vite `sourcemap: false`.
- **Single-Entrypoint `flitd` & Migration (M2)**
  - `flit/src/daemon/{mod.rs,mountns.rs,proc_guard.rs}`: `flit daemon` supervisor, `CLONE_NEWNS` + `16m tmpfs`, `MNT_DETACH` + privilege drop for `flit-panel`, `proc_guard` PID identity checks, `sd_notify`.
  - `flit/src/daemon/{nft.rs,route_tune.rs,netwatch.rs,scheduler.rs}`: internalized `flit_packets`/`flit_quic`/`flit_nat`, `route_tune`, CAKE bridge, Rust `netwatch`, daily AdGuard refresh scheduler.
  - `flit/src/daemon/{rpc.rs,sync_watch.rs,migrate_legacy.rs}` & `crates/flit-config/src/supervisor.rs`: `/run/flit/supervisor.sock` server/client, `oxidns` runtime writeback watcher, legacy `/etc/flit` -> `vault.bin` migration.
  - `flit/src/panel/{host.rs,sysapi.rs,sysapi/dns.rs,sysapi/admin.rs,sysapi/doctor.rs}`, `flit/src/{reload.rs,network.rs}`, `flit-core/src/api.rs`: decouple systemd/direct `/etc/flit` edits via `supervisor.sock`.
  - `flit/systemd/flitd.service`, `flit/src/package.rs`: single-unit `.deb` keeping `/usr/bin/flit`, `/usr/lib/flit/{flit-core,oxidns,nexttrace}`, `/usr/share/flit/*.dat`, dropping 10 legacy units/polkit/scripts.
- **Zero-Ops Delivery, Backup, Upgrade & Verification (M3)**
  - `flit/src/backup.rs`, `flit/src/main.rs`: portable `.flitbak` (`PBKDF2-HMAC-SHA256` 600,000 + `AES-256-GCM`), `factory-reset`, `uninstall`, minimal CLI.
  - `flit/src/upgrade.rs`, `flit/src/panel/sysapi.rs`: detached `flit-upgrade-worker`, 30s health gate auto-rollback, `/sys/updater/{check,upgrade,upload}`.
  - `scripts/install.sh`, `scripts/publish-release.sh`, `flit/src/installer.rs`, `honk-panel/src/views/{Login.vue,Settings.vue}`, `honk-panel/src/components/UpgradeCenterDrawer.vue`, `honk-panel/src/api/updater.js`: HTTPS/LAN manifest + SHA-256 installer, `192.168.0.111` release publisher, Web first-boot wizard & backup/upgrade UI.

---

## M1: Baseline, Encrypted Vault & L1 Hardening

### Task 1: Commit Verified `-37` & `.138` Default Baseline

**Files:**
- Modify: `flit/src/setup.rs`
- Modify: `flit/src/panel/sysapi/managed.rs`
- Modify: `flit/systemd/quic.nft`
- Commit existing verified changes: `flit/src/panel/sysapi.rs`, `flit/src/panel/sysapi/app_fp.rs`, `flit/src/panel/sysapi/device_fp.rs`, `honk-panel/src/views/Rules.vue`, `flit/webui/dist/`

**Interfaces:**
- Produces: `setup::render_default_config_tree` emitting `mux_warm_carriers: 16` in `config.dae` and `matches: rcode 3` in `oxidns.yaml` (`seq_cn_verified`); `managed::ensure` emitting `matches: rcode 3` in `seq_cn_verified`; `quic.nft` containing `@cn_v4` exemption placeholder for `nft::render_quic`.

- [ ] **Step 1: Add baseline assertions to unit tests**

In `flit/src/setup.rs` (`#[cfg(test)] mod tests`) and `flit/src/panel/sysapi/managed.rs` (`#[cfg(test)]`):
```rust
#[test]
fn default_templates_include_verified_138_baseline() {
    // assert rendered config.dae contains "mux_warm_carriers: 16"
    // assert rendered oxidns.yaml contains "tag: seq_cn_verified" with "- exec: accept\n    matches: rcode 3" before "$cn_ip_selector"
}
```
```rust
#[test]
fn ensure_cn_ip_guard_includes_nxdomain_fast_accept() {
    // call ensure(&mut plugins, &json!({"cn_ip_guard": true})) and assert step {"matches": "rcode 3", "exec": "accept"} exists in seq_cn_verified
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml default_templates_include_verified_138_baseline`
Expected: FAIL because `setup.rs:452` currently emits `mux_warm_carriers: 8` and omits `matches: rcode 3`.

- [ ] **Step 3: Update defaults in `flit/src/setup.rs`, `flit/src/panel/sysapi/managed.rs`, and `flit/systemd/quic.nft`**

- `flit/src/setup.rs`: set `mux_warm_carriers: 16` in `config.dae` template and insert `- exec: accept` + `matches: rcode 3` right after `- exec: $forward_cn` inside `seq_cn_verified`.
- `flit/src/panel/sysapi/managed.rs`: insert `{"matches":"rcode 3","exec":"accept"}` right after `{"exec":"$forward_cn"}` inside `seq_cn_verified` (`managed::ensure`).
- `flit/systemd/quic.nft`: add `set cn_v4 { type ipv4_addr; flags interval; }` and exempt `ip daddr != @cn_v4` on `udp dport 443` rules (populated at runtime by `flitd` from `geoip.dat` / `cn_ip.txt`).

- [ ] **Step 4: Run full `flit` test suite to verify baseline passes**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml`
Expected: PASS (`68+ passed; 0 failed`).

- [ ] **Step 5: Commit verified `-37` + `.138` baseline**

```bash
git add -- flit/src/setup.rs flit/src/panel/sysapi/managed.rs flit/systemd/quic.nft flit/src/panel/sysapi.rs flit/src/panel/sysapi/app_fp.rs flit/src/panel/sysapi/device_fp.rs honk-panel/src/views/Rules.vue flit/webui/dist
git commit -m "feat: bake -37 device fingerprinting and .138 baseline defaults"
```

---

### Task 2: Implement Encrypted Vault Engine (`crates/flit-config/src/vault.rs`)

**Files:**
- Modify: `crates/flit-config/Cargo.toml`
- Create: `crates/flit-config/src/vault.rs`
- Modify: `crates/flit-config/src/lib.rs` (export `pub mod vault;`)

**Interfaces:**
- Consumes: `ring` (`aead`, `hkdf`, `rand`), existing `serde`, `anyhow`, `libc` (for `flock`).
- Produces:
  - `pub enum VaultError { Io(std::io::Error), MissingMachineId, InvalidFormat, AuthenticationFailed, Serialization(String) }`
  - `pub struct VaultPayload { pub schema_version: u32, pub revision: u64, pub files: BTreeMap<String, Vec<u8>> }`
  - `pub struct Vault { ... }`
  - `pub fn Vault::open_at(vault_path: &Path, lock_path: &Path, root_material: &[u8]) -> Result<Self, VaultError>`
  - `pub fn Vault::read_with_machine_id(&self, machine_id: &[u8]) -> Result<VaultPayload, VaultError>`
  - `pub fn Vault::seal_with_machine_id(&self, machine_id: &[u8], files: BTreeMap<String, Vec<u8>>, mark_last_good: bool) -> Result<u64, VaultError>`
  - `pub fn Vault::restore_last_good(&self, machine_id: &[u8]) -> Result<VaultPayload, VaultError>`
  - `pub fn host_machine_id() -> Result<Vec<u8>, VaultError>`

- [ ] **Step 1: Add `ring = "0.17"` and `serde_json = "1"` to `crates/flit-config/Cargo.toml`, write failing unit tests in `crates/flit-config/src/vault.rs`**

Include tests covering:
1. `seal_and_read_roundtrip_increments_revision_and_rotates_salt_nonce`: verifies header magic `FLITVLT1` (8B) + version `1` (`u16`) + `32B` salt + `12B` nonce + tag, and confirms two consecutive seals produce distinct salt/nonce and monotonic `revision`.
2. `tampered_or_wrong_machine_id_fails_without_overwriting_and_recovers_last_good` (**Review Focus #1**): flips a ciphertext byte and tests wrong `machine_id`, asserting `Err(VaultError::AuthenticationFailed)`, file unchanged on disk, and `restore_last_good` recovers the prior verified `VaultPayload`.

- [ ] **Step 2: Run test to verify it fails**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/crates/flit-config/Cargo.toml vault`
Expected: FAIL (`module vault not found`).

- [ ] **Step 3: Implement `crates/flit-config/src/vault.rs`**

- Frame format: `FLITVLT1` (`8B`) || `version: u16 LE` (`1`) || `flags: u16 LE` (`0`) || `salt: [u8; 32]` || `nonce: [u8; 12]` || `AES-256-GCM` ciphertext+tag bound with header AAD.
- Key derivation: `HKDF-SHA256` with `IKM = root_material || machine_id`, header `salt`, and `info = b"flit-vault-v1"`.
- `host_machine_id()`: reads `/etc/machine-id`; if empty/missing invokes `systemd-machine-id-setup` (on Linux as root) and retries, falling back to `/var/lib/dbus/machine-id` then `/sys/class/dmi/id/product_uuid`, returning `Err(VaultError::MissingMachineId)` if all empty.
- Concurrency & atomicity: acquires exclusive `flock` on `lock_path`, writes `vault.bin.tmp` (`0600`), `sync_all()`, atomic `rename` over `vault.bin`, `sync_all()` on parent dir, and optionally writes `vault.bin.last_good` via same atomic temp+rename flow.

- [ ] **Step 4: Run tests to verify they pass**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/crates/flit-config/Cargo.toml`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- crates/flit-config/Cargo.toml crates/flit-config/src/lib.rs crates/flit-config/src/vault.rs
git commit -m "feat(flit-config): add AES-256-GCM encrypted vault with HKDF and flock"
```

---

### Task 3: Make `restore.rs` `tmpfs`-Safe and Hook `vault.seal` into `ConfigFiles`

**Files:**
- Modify: `crates/flit-config/src/lib.rs`
- Modify: `crates/flit-config/src/restore.rs`

**Interfaces:**
- Consumes: `ConfigFiles`, `Backup`, `Source`, `EditError`.
- Produces:
  - `pub type SealCallback = Arc<dyn Fn() -> Result<(), EditError> + Send + Sync>;`
  - `pub fn ConfigFiles::with_seal_hook(self, hook: SealCallback) -> Self`
  - `pub fn ConfigFiles::restore_at(&self, root: &Path, backup: &Backup, expected: &str) -> Result<(), EditError>` (called by `restore_managed` using `self.entry.parent()` rather than hardcoded `/etc/flit`, delegating persistence cleanly).

- [ ] **Step 1: Write failing tests in `crates/flit-config/src/restore.rs` and `lib.rs`**

1. `restore_under_mountpoint_root_succeeds_without_rename_exchange` (**Review Focus #2**): verifies `restore_at` succeeds when `root` cannot be `renameat2(RENAME_EXCHANGE)`'d with its parent (simulated via read-only parent directory around a writable `root` dir, proving staging happens inside `root/.restore-stage` and updates files in-place atomically), AND fails cleanly leaving original files untouched when a candidate backup has invalid DAE syntax.
2. `write_checked_invokes_seal_hook_only_on_success`: verifies `SealCallback` runs after `persist` succeeds and does NOT run on validation/conflict failure.

- [ ] **Step 2: Run tests to verify they fail**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/crates/flit-config/Cargo.toml restore`
Expected: FAIL (`restore_at` / `with_seal_hook` not defined).

- [ ] **Step 3: Refactor `crates/flit-config/src/restore.rs` and `lib.rs`**

- Remove hardcoded `Path::new("/etc/flit")` from `restore_managed` (derive `root` from `self.entry.parent()`) and from `lock_for_write` (use `/run/flit/config.lock` when under `/run/flit/runtime`, else `config.join(".flit-config.lock")`).
- Replace `exchange(root, stage.path())` (`renameat2(RENAME_EXCHANGE)`) in `restore_under`: create `.restore-stage` inside `root`, copy existing `.dae` files excluding `.restore-stage`, apply `backup.sources`, validate via `ConfigFiles::open(&stage.join("config.dae"))?.read()`, then atomically `persist()` each changed `.dae` file in `root` and remove `.restore-stage`.
- Invoke optional `SealCallback` in both `ConfigFiles::write_checked` and `restore_under` after file persistence succeeds.

- [ ] **Step 4: Run `crates/flit-config` tests**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/crates/flit-config/Cargo.toml`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- crates/flit-config/src/lib.rs crates/flit-config/src/restore.rs
git commit -m "fix(flit-config): make restore_under tmpfs-safe and add post-write seal hook"
```

---

### Task 4: L1 Release Hardening, Path Remapping & Compile-Time Template Obfuscation

**Files:**
- Modify: `flit/Cargo.toml`
- Modify: `flit-core/Cargo.toml`
- Modify: `crates/flit-config/Cargo.toml`
- Modify: `crates/flit-auth/Cargo.toml`
- Modify: `flit/build.rs`
- Create: `flit/src/obf.rs`
- Modify: `honk-panel/vite.config.js`
- Create: `scripts/build-blackbox.sh`

**Interfaces:**
- Consumes: `flit/systemd/packets.nft`, `flit/systemd/quic.nft`, default template bytes.
- Produces:
  - `OUT_DIR/obf_assets.rs` generated by `flit/build.rs` with per-build random XOR-masked arrays (`OBF_MASK`, `OBF_PACKETS_NFT`, `OBF_QUIC_NFT`, `OBF_SINGLE_ARM_NFT`, `OBF_ROOT_MATERIAL`).
  - `pub fn obf::decode_zeroizing(cipher: &[u8]) -> ZeroizingVec` (`Drop` zeroes memory buffer on drop).

- [ ] **Step 1: Write test verifying obfuscated constants do not match raw plaintext in binary image**

In `flit/src/obf.rs`:
```rust
#[test]
fn obfuscated_assets_roundtrip_without_exposing_plaintext_slices() {
    let raw = super::decode_zeroizing(super::assets::OBF_PACKETS_NFT);
    assert!(raw.as_str().unwrap().contains("table inet flit_packets"));
    assert!(!super::assets::OBF_PACKETS_NFT.windows(12).any(|w| w == b"flit_packets"));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml obf`
Expected: FAIL (`module obf not found`).

- [ ] **Step 3: Add `[profile.release]` hardening, `build.rs` XOR generator, `obf.rs`, Vite `sourcemap: false`, and `scripts/build-blackbox.sh`**

- All Cargo manifests `[profile.release]`: `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`.
- `flit/build.rs`: derive a build-time 32-byte mask via OS randomness/hash seed (or deterministic env override for reproducible test builds), XOR-encode `packets.nft`, `quic.nft`, single-arm NAT nft template, and Vault root material into `OUT_DIR/obf_assets.rs`.
- `flit/src/obf.rs`: `ZeroizingBytes(Vec<u8>)` wiping slice with `std::ptr::write_volatile` on `Drop`, plus `decode_zeroizing(cipher: &[u8])`.
- `honk-panel/vite.config.js`: explicitly set `build.sourcemap = false`, `minify = 'esbuild'`.
- `scripts/build-blackbox.sh`: compiles `honk-panel`, exports `RUSTFLAGS="--remap-path-prefix=$ROOT=/s --remap-path-prefix=$CARGO_HOME=/c --remap-path-prefix=$RUSTUP_HOME=/r"`, builds `flit` and `flit-core` `--release`, and asserts `strings target/release/flit` contains zero raw `项目工程`, `flit_packets`, or DoH template literals.

- [ ] **Step 4: Run `cargo test` and verify `strings` check via `scripts/build-blackbox.sh --verify-only`**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml obf`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- flit/Cargo.toml flit-core/Cargo.toml crates/flit-config/Cargo.toml crates/flit-auth/Cargo.toml flit/build.rs flit/src/obf.rs honk-panel/vite.config.js scripts/build-blackbox.sh
git commit -m "build: add L1 release hardening, path remapping, and asset obfuscation"
```

---

## M2: Single-Entrypoint `flitd`, Private MountNS & Legacy Migration

### Task 5: Implement `flitd` Core Supervisor, Private MountNS & `proc_guard`

**Files:**
- Create: `flit/src/daemon/mod.rs`
- Create: `flit/src/daemon/mountns.rs`
- Create: `flit/src/daemon/proc_guard.rs`
- Modify: `flit/Cargo.toml` (add `libc = "0.2"` on Linux target)
- Modify: `flit/src/main.rs` (wire `flit daemon` & `flit daemon cleanup`)

**Interfaces:**
- Consumes: `flit_config::vault::{Vault, host_machine_id}`, `obf::decode_zeroizing`.
- Produces:
  - `pub struct ProcIdentity { pub pid: u32, pub starttime_ticks: u64, pub exe_path: PathBuf }`
  - `pub fn proc_guard::capture_identity(pid: u32, proc_root: &Path) -> Result<ProcIdentity>`
  - `pub fn proc_guard::verify_identity(id: &ProcIdentity, proc_root: &Path) -> bool`
  - `pub fn proc_guard::safe_terminate(id: &ProcIdentity, timeout: Duration) -> Result<()>`
  - `pub fn mountns::enter_private_tmpfs(mount_point: &Path, size_mb: usize) -> Result<()>`
  - `pub unsafe fn mountns::detach_for_child(mount_point: &Path) -> io::Result<()>` (safe for `CommandExt::pre_exec`, calls `umount2(..., MNT_DETACH)`)
  - `pub fn daemon::run(args: &[String]) -> Result<()>`

- [ ] **Step 1: Write unit tests for `proc_guard` PID-reuse rejection (**Review Focus #3**)**

In `flit/src/daemon/proc_guard.rs` using a `tempdir` mock `/proc/<pid>/`:
```rust
#[test]
fn verify_identity_rejects_reused_pid_with_different_starttime_or_exe() {
    // create fake proc_root/<pid>/stat with starttime=1000 and symlink proc_root/<pid>/exe -> /usr/lib/flit/flit-core
    // capture identity -> verify true
    // rewrite stat starttime=9999 -> verify_identity returns false
    // restore starttime=1000, repoint exe -> /usr/bin/sleep -> verify_identity returns false
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml proc_guard`
Expected: FAIL (`module daemon not found`).

- [ ] **Step 3: Implement `mountns.rs`, `proc_guard.rs`, and `daemon/mod.rs`**

- `mountns.rs`: before spawning any Tokio runtime (`main.rs` dispatches `flit daemon` synchronously first!), call `libc::unshare(CLONE_NEWNS)` → `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)` → create `/run/flit/runtime` (`0700`) → `mount("tmpfs", "/run/flit/runtime", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=16m,mode=0700")`.
- `daemon/mod.rs`: decrypt `/var/lib/flit/vault.bin` into `/run/flit/runtime`, spawn Tokio runtime, supervise `flit-core` (`/usr/lib/flit/flit-core`), `oxidns` (`/usr/lib/flit/oxidns -c /run/flit/runtime/oxidns.yaml -d /var/lib/flit/oxidns`), and `flit-panel` (`pre_exec` calls `umount2("/run/flit/runtime", MNT_DETACH)` then drops UID/GID to `flit-panel` keeping `CAP_NET_BIND_SERVICE | CAP_NET_RAW`). Auto-restart crashed children with backoff; emit systemd `sd_notify` `READY=1` and `WATCHDOG=1`.

- [ ] **Step 4: Run `cargo test` in WSL**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml daemon`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- flit/Cargo.toml flit/src/main.rs flit/src/daemon/mod.rs flit/src/daemon/mountns.rs flit/src/daemon/proc_guard.rs
git commit -m "feat(flitd): add single-entrypoint supervisor, private mountns, and proc_guard"
```

---

### Task 6: Internalize Firewall, `route_tune`, `CAKE`, `netwatch`, and AdGuard Scheduler

**Files:**
- Create: `flit/src/daemon/nft.rs`
- Create: `flit/src/daemon/route_tune.rs`
- Create: `flit/src/daemon/netwatch.rs`
- Create: `flit/src/daemon/scheduler.rs`
- Modify: `flit/src/daemon/mod.rs`
- Modify: `flit/src/qos.rs` (expose `pub fn apply_yaml_str(&str) -> Result<()>` helper for memory-loaded `qos.yaml`)

**Interfaces:**
- Consumes: `obf::decode_zeroizing`, `qos.rs`, `/var/lib/flit/geoip.dat` / `cn_ip.txt`.
- Produces:
  - `pub enum NftTable { Packets, Quic, Nat }` (`table inet flit_packets`, `flit_quic`, `flit_nat`)
  - `pub fn nft::render_ruleset(table: NftTable, cn_cidrs: &[String], single_arm_cidr: Option<&str>, lan_if: Option<&str>) -> Result<String>`
  - `pub fn nft::apply_stdin(rules: &str) -> Result<()>` / `pub fn nft::delete_flit_tables() -> Result<()>` (never runs `flush ruleset`)
  - `pub fn route_tune::apply(state: &mut RouteTuneState) -> Result<()>` / `restore(state: &RouteTuneState) -> Result<()>`
  - `pub async fn netwatch::run_loop(cancel: CancellationToken, stats_url: String)`
  - `pub async fn scheduler::run_adblock_loop(cancel: CancellationToken, rpc_trigger: ...)`

- [ ] **Step 1: Write unit tests for `nft::render_ruleset` and `netwatch` probe classification**

Verify:
1. `render_quic_ruleset_contains_cn_v4_exemption_and_no_flush_ruleset`: output declares `table inet flit_quic`, includes parsed `@cn_v4` CIDRs, exempts `ip daddr != @cn_v4`, and NEVER contains `flush ruleset`.
2. `netwatch_status_detects_degraded_probe`: pure helper `evaluate_health(dns_ok, captive_ok, proxy_ok, core_stats_json) -> Vec<&'static str>` accurately flags failures without shelling out to `dig`/`python3`/`jq`.

- [ ] **Step 2: Run tests to verify failure**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml nft`
Expected: FAIL.

- [ ] **Step 3: Implement `nft.rs`, `route_tune.rs`, `netwatch.rs`, `scheduler.rs`, and hook startup/teardown into `daemon/mod.rs`**

- `nft.rs`: decodes obfuscated templates, loads CN IPv4 CIDRs (from `oxidns/cn_ip.txt` or fallback embedded set) into `set cn_v4`, pipes via `nft -f -` stdin (`delete table inet flit_X` ignored if absent before recreate).
- `route_tune.rs`: Rust port of `systemd/extra` `route` case (`ip -4 route show default`, saves original/applied in memory, applies `quickack 1 fastopen_no_cookie 1`).
- `netwatch.rs`: pure Rust async loop (5s probe interval, 60s heartbeat log + 60s rate-limited incident snapshots up to 200 files + 5MB rotation in `/var/log/flit-netwatch/`).
- `scheduler.rs`: calculates duration until `04:05` local time + random `0..120s` jitter and invokes internal AdGuard subscription compiler writing `adguard_subs.txt` and sealing `vault.bin`.

- [ ] **Step 4: Run `cargo test` in WSL**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- flit/src/daemon/nft.rs flit/src/daemon/route_tune.rs flit/src/daemon/netwatch.rs flit/src/daemon/scheduler.rs flit/src/daemon/mod.rs flit/src/qos.rs
git commit -m "feat(flitd): internalize nftables, route_tune, CAKE, netwatch, and adblock scheduler"
```

---

### Task 7: Implement `/run/flit/supervisor.sock` RPC & OxiDNS Writeback Watcher

**Files:**
- Create: `crates/flit-config/src/supervisor.rs`
- Modify: `crates/flit-config/src/lib.rs` (export `pub mod supervisor;`)
- Create: `flit/src/daemon/rpc.rs`
- Create: `flit/src/daemon/sync_watch.rs`
- Modify: `flit/src/daemon/mod.rs`

**Interfaces:**
- Consumes: `Vault`, `daemon::proc_guard`, `daemon::nft`.
- Produces:
  - `pub const SUPERVISOR_SOCK_PATH: &str = "/run/flit/supervisor.sock";`
  - `pub fn supervisor::call(sock: &Path, method: &str, params: serde_json::Value) -> anyhow::Result<serde_json::Value>` (newline/length-delimited JSON RPC client over `UnixStream`)
  - Supported server RPC methods in `rpc.rs`: `service.status`, `service.logs`, `service.restart`, `vault.read_file`, `vault.write_file`, `vault.seal`, `host.network`, `host.admin_op`, `host.extras`, `host.adblock_refresh`, `system.backup_export`, `system.backup_import`, `system.upgrade_apply`, `system.upgrade_rollback`, `system.factory_reset`.
  - `sync_watch::spawn(runtime_dir: PathBuf, vault_seal_tx: mpsc::Sender<()>)`: polls/inotifies `/run/flit/runtime/oxidns/{learned_cn.txt,cn_ip.txt}` + `oxidns.yaml` hashes (500ms debounce) so OxiDNS plugin writes are auto-sealed to `vault.bin`.

- [ ] **Step 1: Write round-trip integration tests for `supervisor.sock` RPC & `sync_watch` debounce**

In `crates/flit-config/src/supervisor.rs` & `flit/src/daemon/sync_watch.rs`:
1. Bind temp UDS server, send `vault.read_file` / `vault.write_file`, assert path traversal (`../secret`) returns error and valid path updates runtime + returns revision.
2. Mutate `learned_cn.txt` in tempdir, verify `sync_watch` triggers seal signal once within debounce window.

- [ ] **Step 2: Run tests to verify failure**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/crates/flit-config/Cargo.toml supervisor`
Expected: FAIL.

- [ ] **Step 3: Implement `crates/flit-config/src/supervisor.rs`, `flit/src/daemon/rpc.rs`, `flit/src/daemon/sync_watch.rs`**

- Socket ownership `root:flit-panel` mode `0660` created before launching `flit-panel`.
- Enforce strict path allowlist on `vault.read_file` / `vault.write_file` (only valid `.dae`, `oxidns.yaml`, `oxidns/*.txt`, `gateway.env`, `qos.yaml`, `link-profile`, `extras.json`, `single-arm-nat.json`).

- [ ] **Step 4: Run tests across `flit-config` and `flit`**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/crates/flit-config/Cargo.toml; wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml sync_watch`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- crates/flit-config/src/supervisor.rs crates/flit-config/src/lib.rs flit/src/daemon/rpc.rs flit/src/daemon/sync_watch.rs flit/src/daemon/mod.rs
git commit -m "feat(flitd): add supervisor.sock RPC and oxidns runtime writeback watcher"
```

---

### Task 8: Decouple `flit-panel`, `flit-core/src/api.rs`, `reload.rs`, `network.rs` from Systemd & `/etc/flit`

**Files:**
- Modify: `flit-core/src/api.rs`
- Modify: `flit/src/reload.rs`
- Modify: `flit/src/network.rs`
- Modify: `flit/src/panel/host.rs`
- Modify: `flit/src/panel/sysapi.rs`
- Modify: `flit/src/panel/sysapi/{dns.rs,admin.rs,doctor.rs}`

**Interfaces:**
- Consumes: `flit_config::supervisor::call`, `ConfigFiles::with_seal_hook`.
- Produces: blackbox-aware path resolution (`runtime_root()` returning `/run/flit/runtime` when `supervisor.sock` exists, else `/etc/flit` in unit tests) and zero direct `systemctl` / `systemd-run` / `polkit` / `/etc/flit/oxidns/*.txt` calls in `flitd` runtime mode.

- [ ] **Step 1: Add/update unit tests covering `supervisor.sock` routing in `reload.rs` and `sysapi/admin.rs`**

Assert that when `FLIT_SUPERVISOR_SOCK` points to a mock UDS listener:
1. `reload::run(true)` sends `service.restart {"component":"flit-core"}` over UDS instead of running `systemctl`.
2. `host::service_logs` and `dns::stage_adblock_list` proxy over UDS without reading `/etc/flit`.

- [ ] **Step 2: Run targeted tests to verify they fail**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml reload`
Expected: FAIL.

- [ ] **Step 3: Refactor `flit-core/src/api.rs`, `flit/src/{reload.rs,network.rs}`, and `flit/src/panel/**`**

- In `flit-core/src/api.rs`: wrap `ConfigFiles::open` with `.with_seal_hook(...)` calling `supervisor::call(..., "vault.seal", ...)` when `SUPERVISOR_SOCK_PATH` exists; route `queue_restart`, `network_request`, and `admin_operation` through `supervisor.sock` (`service.restart`, `host.network`, `host.admin_op`) instead of `systemd-run`/`systemctl`/`/usr/bin/flit`.
- In `flit/src/panel/{host.rs,sysapi.rs,sysapi/dns.rs,sysapi/admin.rs,sysapi/doctor.rs}`: route service status, journal/ring logs, OxiDNS `.txt` read/write/adblock compilation, and extras toggles through `supervisor.sock` (`host::call_supervisor`). Note: `PUT http://127.0.0.1:9099/api/config` on `oxidns` remains supported; `engine.rs` calls `vault.seal` after `save_dns_config` + reload succeeds.
- In `flit/src/network.rs`: read/write `gateway.env` and `single-arm-nat.json` via `/run/flit/runtime` (plus `vault.seal`) when in `flitd` context, apply `flit_nat` via `daemon::nft`, and remove `systemctl try-restart flit-core.service`.

- [ ] **Step 4: Run `cargo test` for both `flit` and `flit-core`**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit-core/Cargo.toml; wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- flit-core/src/api.rs flit/src/reload.rs flit/src/network.rs flit/src/panel/host.rs flit/src/panel/sysapi.rs flit/src/panel/sysapi/dns.rs flit/src/panel/sysapi/admin.rs flit/src/panel/sysapi/doctor.rs
git commit -m "refactor: route panel and flit-core host control through supervisor.sock"
```

---

### Task 9: Legacy In-Place Migration & Single-Unit `.deb` Packaging

**Files:**
- Create: `flit/src/daemon/migrate_legacy.rs`
- Create: `flit/systemd/flitd.service`
- Modify: `flit/src/package.rs`
- Modify: `flit/src/setup.rs`
- Remove obsolete files only after updating `package.rs`: legacy `.service`/`.timer`/`49-flit-panel.rules`/`prepare-panel`/`extra`/`flit-netwatch.sh` (keep `quic.nft` / `packets.nft` only if included at build time by `build.rs` — do NOT break `build.rs`!).

**Interfaces:**
- Consumes: `Vault`, legacy `/etc/flit/` layout.
- Produces:
  - `pub fn migrate_legacy::run_if_needed(vault_dir: &Path, legacy_etc: &Path, check_fn: ...) -> Result<bool>`
  - Single-unit `.deb` installing only `/usr/lib/systemd/system/flitd.service`, `/usr/bin/flit`, `/usr/lib/flit/{flit-core,oxidns,nexttrace}`, `/usr/share/flit/{geoip.dat,geosite.dat}`.

- [ ] **Step 1: Write failing tests for legacy migration gate (**Review Focus #4**) and `.deb` manifest verification**

1. `legacy_migration_aborts_intact_when_config_validation_fails`: stage a mock `/etc/flit` tree with valid `config.dae` + broken `oxidns.yaml`; call `migrate_legacy::run_if_needed` with injected validation runner; assert `Err`, `/etc/flit` untouched, and `vault.bin` NOT created.
2. `legacy_migration_rewrites_oxidns_paths_and_records_extras`: stage valid `/etc/flit`, assert imported `oxidns.yaml` maps `/etc/flit/oxidns/` → `/run/flit/runtime/oxidns/`, generates `vault.bin`, writes `/var/lib/flit/legacy-migration.vault`, and cleans mock `/etc/flit`.

- [ ] **Step 2: Run tests to verify failure**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml migrate_legacy`
Expected: FAIL.

- [ ] **Step 3: Implement `migrate_legacy.rs`, create `flitd.service`, update `package.rs` & `setup.rs`**

- `migrate_legacy.rs`: follows §3.5 exact 7-step atomic flow (`upgrade.lock` → import files & unit states into `extras.json` → rewrite `/etc/flit/oxidns/` paths → stage decrypt & run `flit-core check-config` + `oxidns check` → disable/stop 10 legacy units & remove polkit/unit files → start `flitd` & verify health → encrypt `/etc/flit` into `legacy-migration.vault`, unlink plaintext `/etc/flit`, refresh `vault.bin.last_good`).
- `flitd.service`: `Type=notify`, `WatchdogSec=30s`, `LimitMEMLOCK=infinity`, `UMask=0077`, `ExecStartPre=/usr/bin/flit network recover`, `ExecStart=/usr/bin/flit daemon`, `ExecStopPost=-/usr/bin/flit daemon cleanup`.
- `package.rs`: `postinst` reloads systemd, creates `flit-panel` system user, migrates/enables `flitd.service`; `payload` contains ONLY `/usr/bin/flit`, `/usr/lib/flit/{flit-core,oxidns,nexttrace}`, `/usr/share/flit/*.dat`, `/usr/lib/systemd/system/flitd.service` (remove old unit/script packaging; `Depends` drops `polkitd`/`bind9-dnsutils`).

- [ ] **Step 4: Run `cargo test` in WSL**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- flit/src/daemon/migrate_legacy.rs flit/systemd/flitd.service flit/src/package.rs flit/src/setup.rs flit/src/daemon/mod.rs
git commit -m "feat(m2): add legacy /etc/flit migration and single-unit flitd.service deb package"
```

---

## M3: Zero-Ops Delivery, Backup, Upgrade Auto-Rollback & Verification

### Task 10: Portable `.flitbak` Backup/Restore, `factory-reset`, `uninstall` & Minimal CLI

**Files:**
- Create: `flit/src/backup.rs`
- Modify: `flit/src/main.rs`
- Modify: `flit/src/daemon/rpc.rs` (wire `system.backup_export`, `system.backup_import`, `system.factory_reset`)

**Interfaces:**
- Consumes: `ring::pbkdf2`, `ring::aead::AES_256_GCM`, `Vault`, `flit_auth`.
- Produces:
  - `pub fn backup::export_encrypted(passphrase: &str, include_admin_db: bool, paths: &BackupPaths, out_file: &Path) -> Result<()>`
  - `pub fn backup::import_encrypted(passphrase: &str, paths: &BackupPaths, in_file: &Path) -> Result<ImportOutcome>`
  - `pub fn factory_reset(confirm: bool) -> Result<()>`
  - `pub fn uninstall_all() -> Result<()>`
  - CLI subcommands: `flit status | doctor | reset-password <user> | upgrade ... | backup <export|import> <file.flitbak> [--with-admin] | factory-reset | uninstall`.

- [ ] **Step 1: Write unit tests for `.flitbak` portability & conditional `flit.db` restore**

Verify:
1. `pbkdf2_flitbak_roundtrip_and_wrong_passphrase_rejected`: `600,000` PBKDF2-HMAC-SHA256 iterations + `AES-256-GCM`; wrong passphrase fails without altering target paths.
2. `import_without_admin_preserves_uninitialized_or_existing_auth`: importing `.flitbak` without `flit.db` leaves fresh uninitialized state ready for first-boot wizard, while `include_admin_db = true` overwrites `flit.db`.

- [ ] **Step 2: Run tests to verify failure**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml backup`
Expected: FAIL.

- [ ] **Step 3: Implement `backup.rs` & minimal CLI cleanup in `main.rs`**

- Bundle Vault payload + `protection-policy.json` + `/var/lib/flit-panel/{ui-meta,device-aliases,adblock-subs,dns-prefs}.json` + optional `flit.db`.
- `uninstall`: deletes `flit_packets`/`flit_quic`/`flit_nat` nft tables, runs route recovery, removes `/etc/sysctl.d/99-flit-tcp.conf`, disables/stops `flitd.service`, deletes `/var/lib/flit` & `/var/lib/flit-panel`.

- [ ] **Step 4: Run `cargo test`**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- flit/src/backup.rs flit/src/main.rs flit/src/daemon/rpc.rs
git commit -m "feat(m3): add PBKDF2 .flitbak backup/restore, factory-reset, uninstall, and clean CLI"
```

---

### Task 11: Detached `flit-upgrade-worker`, 30s Health Gate Auto-Rollback & Panel Updater API

**Files:**
- Modify: `flit/src/upgrade.rs`
- Modify: `flit/src/panel/sysapi.rs` (update `/sys/updater/check`, `/sys/updater/upgrade`, add `/sys/updater/upload`, plus `/sys/backup/{export,import}` and `/sys/factory-reset` proxied via `supervisor.sock`)

**Interfaces:**
- Consumes: `supervisor::call`, `installed.deb`, `previous.deb`, `vault.bin.last_good`.
- Produces:
  - `/var/lib/flit/packages/pending-upgrade.json` schema (`previous_version`, `target_sha256`, `started_unix`)
  - `pub fn upgrade::apply_detached(deb: &Path, sha256: &str) -> Result<()>` (launches `systemd-run --unit=flit-upgrade-worker /usr/bin/flit upgrade worker <deb> <sha256>`)
  - `pub fn upgrade::run_worker_with_gate<P: HealthProber>(deb: &Path, sha256: &str, prober: &P) -> Result<UpgradeOutcome>`
  - Panel endpoints: `GET /sys/updater/check` (reads configurable `manifest_url` for Alma Relay / `192.168.0.111` `release.json`), `POST /sys/updater/upload` (multipart `.deb` + SHA-256 verification), `POST /sys/updater/upgrade`.

- [ ] **Step 1: Write test for 30-second health-gate auto-rollback (**Review Focus #5**)**

In `flit/src/upgrade.rs`:
```rust
#[test]
fn upgrade_worker_rolls_back_when_health_gate_fails_for_30s() {
    // inject mock PackageInstaller + HealthProber returning datapath_ready=false
    // assert apply path triggers downgrade_to_previous(), restores vault.bin.last_good, restarts flitd, and deletes pending-upgrade.json
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml upgrade_worker_rolls_back`
Expected: FAIL.

- [ ] **Step 3: Implement detached worker + 30s gate in `upgrade.rs` and updater/backup endpoints in `sysapi.rs`**

- `release.json` manifest schema parsed by `/sys/updater/check`:
  `{"version": "<ver>", "published_at": "<iso8601>", "arch": {"amd64": {"deb_url": "...", "deb_sha256": "...", "bundle_url": "...", "bundle_sha256": "..."}, "arm64": {...}}}`
- Support saving configurable `manifest_url` (for Alma Relay HTTPS or LAN `http://192.168.0.111/...`) in panel settings / Vault `extras.json`.
- `/sys/updater/upload` computes SHA-256 on uploaded bytes before delegating to `supervisor.sock` (`system.upgrade_apply`).

- [ ] **Step 4: Run `cargo test` in WSL**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- flit/src/upgrade.rs flit/src/panel/sysapi.rs
git commit -m "feat(upgrade): add detached flit-upgrade-worker, 30s rollback gate, and updater endpoints"
```

---

### Task 12: `install.sh`, `192.168.0.111` Release Publisher, Web First-Boot Wizard & Maintenance UI

**Files:**
- Create: `scripts/install.sh`
- Create: `scripts/publish-release.sh`
- Modify: `flit/src/installer.rs` (auto-detect existing `installed.deb` or `/etc/flit/config.dae` and route cleanly into upgrade/migration rather than aborting)
- Modify: `honk-panel/src/api/updater.js` (remove hardcoded `daeuniverse/honk` fallback; talk to Flit `/sys/updater/{check,upload,upgrade}` & `manifest_url`)
- Modify: `honk-panel/src/views/Login.vue` (multi-step first-boot wizard: Admin Password → Network IP/Gateway/`lan_interface`/`wan_interface` + `flit_nat` toggle (2A) → First Subscription / Node)
- Modify: `honk-panel/src/views/Settings.vue` & `honk-panel/src/components/UpgradeCenterDrawer.vue` (`.flitbak` export/import, factory reset, `manifest_url` setting for Alma Relay / `192.168.0.111`, local `.deb` upload)
- Rebuild: `flit/webui/dist/` via `npm run build` in `honk-panel`

**Interfaces:**
- Consumes: Task 10 `.flitbak`/CLI, Task 11 `/sys/updater/*` & `/sys/backup/*`.
- Produces: POSIX `scripts/install.sh` (`--manifest-url <url>` / `--bundle <file>` / `--iface` / `--ip`), `scripts/publish-release.sh <version> <target-192.168.0.111-ssh-or-dir>`, rebuilt `flit/webui/dist`.

- [ ] **Step 1: Add installer unit test for existing-installation upgrade handoff and `updater.js` SemVer/manifest check test**

In `flit/src/installer.rs`: test `plan_install_action(installed_deb_exists, legacy_etc_exists)` returns `InstallAction::Upgrade` vs `MigrateLegacy` vs `FreshInstall`.
In `honk-panel`: verify `npm run build` + unit test for `updater.js` manifest parsing without falling back to `github.com/daeuniverse/honk`.

- [ ] **Step 2: Run installer test & check current `honk-panel` build**

Run: `wsl -d FlitBuild cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml installer`
Expected: FAIL (`plan_install_action` not defined).

- [ ] **Step 3: Implement `scripts/install.sh`, `scripts/publish-release.sh`, `flit/src/installer.rs`, and `honk-panel` UI changes + build `dist`**

- `scripts/install.sh`: POSIX `sh`, validates root + Debian/Ubuntu/Armbian + `amd64`/`arm64`, fetches `release.json` over HTTPS (default placeholder `FLIT_MANIFEST_URL` filled once user provides Alma Relay URL, overridable via `--manifest-url`), verifies `sha256sum`, downloads `bundle`, verifies `bundle_sha256`, executes `--auto` (seamlessly upgrading/migrating if already installed), prints `http://<LAN_IP>`.
- `scripts/publish-release.sh`: packages `amd64`/`arm64` `.deb` & bundles, computes `sha256sum`, generates `release.json`, syncs to `192.168.0.111` release root.
- Copy `honk-panel/dist` output cleanly into `flit/webui/dist` (removing stale hashed assets first).

- [ ] **Step 4: Run `cargo test` (`flit`), `npm run build` (`honk-panel`), and `sh -n scripts/*.sh`**

Run: `wsl -d FlitBuild bash -c "sh -n /mnt/d/项目工程/flit/scripts/install.sh /mnt/d/项目工程/flit/scripts/publish-release.sh && cd /mnt/d/项目工程/flit/honk-panel && npm run build && cargo test --manifest-path /mnt/d/项目工程/flit/flit/Cargo.toml"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -- scripts/install.sh scripts/publish-release.sh flit/src/installer.rs honk-panel/ flit/webui/dist/
git commit -m "feat(m3): add install.sh, 192.168.0.111 publisher, first-boot wizard, and upgrade UI"
```

---

### Task 13: End-to-End Blackbox Verification on Disposable Test VM (`192.168.0.222`) & Release Relay

**Files:**
- Verify only (no code edits unless fixing a discovered bug via red/green test)

- [ ] **Step 1: Build hardened Release binaries & `.deb` in `FlitBuild` and audit `strings`**

Run: `wsl -d FlitBuild bash /mnt/d/项目工程/flit/scripts/build-blackbox.sh`
Expected: PASS, 0 leaked dev workspace paths, 0 plaintext nft/DoH rule templates in `strings`.

- [ ] **Step 2: Publish test release to `192.168.0.111` & verify Alma Relay `release.json` + `.deb` download with SHA-256**

Expected: `curl` against `192.168.0.111` and Alma Relay HTTPS URL returns valid `release.json` matching local `sha256sum`.

- [ ] **Step 3: Verify clean install, runtime secrecy & wizard on disposable VM `192.168.0.222` (NEVER touch `.142`/`.128`)**

Verify on `192.168.0.222`:
1. `systemctl list-units 'flit*'` shows ONLY `flitd.service` (`active (running)`).
2. Host SSH session `ls /run/flit` sees ONLY `supervisor.sock` (no plaintext `.dae`/`oxidns.yaml` inside `/run/flit/runtime`), and `/etc/flit` does not exist.
3. First-boot Web wizard sets password + IP/gateway/`lan_interface`/`flit_nat` + test node, and passes DNS + proxy 204 health check.

- [ ] **Step 4: Verify legacy migration, `.flitbak` portability, 30s upgrade auto-rollback, and clean `flit uninstall`**

1. Install legacy `-35`/`-37` mock `.deb` → run `install.sh` / upgrade → verify zero-loss migration into `vault.bin` + `/var/lib/flit/legacy-migration.vault` + `/etc/flit` removed.
2. Export `.flitbak`, run `flit factory-reset`, import `.flitbak`, verify full config restored.
3. Upload/apply deliberately broken `.deb` (e.g., failing health gate) → verify `flit-upgrade-worker` automatically rolls back to `previous.deb` + `vault.bin.last_good` within ~30s and restores passing health check.
4. Run `flit uninstall` → verify `nft list tables` has no `flit_*` tables, `/etc/sysctl.d/99-flit-tcp.conf` removed, and host networking remains healthy.
