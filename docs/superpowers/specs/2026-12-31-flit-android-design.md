# Flit Android APK Design (FlClash-Inspired, Pure-Rust `flit-lane` Core)

## 1. Architecture Summary
- **UI / Platform**: Native Android Kotlin + Jetpack Compose + Material 3 (`minSdk 26`, `targetSdk 35`, `arm64-v8a`), modeled after FlClash's adaptive card dashboard, 2-column proxy grid, live traffic graph, quick settings tile, and per-app access control.
- **Core (`crates/flit-android-core`)**: 100% pure-Rust `cdylib` (`libflit_android_core.so`) reusing `crates/flit-lane` (8-lane PQC Chrome 131 JA4 TLS 1.3 TCP + QUIC/H3 UDP companion + Port Hopping + `VLESS+REALITY+Vision` / `VMess` / `Hysteria2` / `Trojan` / `SS` / `Socks5` / `AnyTLS`) + `honk-config` + `ipstack 1.1` userspace TUN TCP/UDP stack + `jni 0.21`.
- **Loop Prevention**: `VpnService.Builder.addDisallowedApplication(packageName)` excludes the Flit app's own UID from the VPN TUN so all Rust outbound sockets automatically use the underlying physical Wi-Fi/5G network with zero JNI `protect()` overhead.
- **Build & Delivery**: Dedicated GitHub Actions workflow `.github/workflows/flit-android.yml` builds `aarch64-linux-android` via `cargo-ndk` + Gradle `assembleRelease` (signed with APK v2/v3 keystore for direct sideload installation) and uploads `flit-android-arm64.apk` + `SHA256SUMS`.

## 2. Core Capabilities
1. **TUN Datapath (`ipstack` + `flit-lane`)**:
   - Captures IPv4/IPv6 TCP & UDP from Android `VpnService` TUN FD (`172.19.0.1/30`, DNS `172.19.0.2`, MTU `1500`).
   - Built-in DNS hijacker on `:53` (routes CN domains to domestic DNS `223.5.5.5`, overseas domains over active proxy node to `1.1.1.1`, records `IP -> Domain` mapping for rule evaluation).
   - TLS SNI & HTTP Host peek on TCP `:443` / `:80`.
   - RFC 5389 STUN anti-leak (forces STUN UDP through proxy in Rule/Global mode).
   - 3 instant-switch routing modes: `rule`, `global`, `direct`.
   - Zero-disconnect hot node switching & batch node latency testing.
2. **FlClash-Inspired Android UI (4 Tabs)**:
   - **仪表盘 (Dashboard)**: Exit node hero card (protocol badge, QUIC UDP & hop port status, live latency), animated connect/disconnect FAB, Canvas live up/down speed chart, 3-segment mode switcher (`规则` / `全局` / `直连`), channel health & access control quick cards.
   - **节点 (Proxies)**: Protocol filter chips, one-tap batch latency test, 2-column latency-badged node grid, `+` import dialog (paste share links, fetch subscription URL including Base64/Clash YAML, or import directly from home `192.168.0.138` Flit gateway).
   - **连接 (Connections)**: Live connection log (domain/IP, protocol, action, node, bytes) with search and clear.
   - **设置 (Settings)**: Per-App Access Control (installed app picker with bypass/allowlist modes), `flit-lane` QUIC UDP & Port Hopping (`20000-29999`), WebRTC STUN anti-leak toggle, Material You theme, Quick Settings Tile.

## 3. Untouched Scope
- Does NOT modify `flit-core`, `flit`, `crates/flit-lane`, `honk-panel`, `.deb` version, `scripts/stress/flit-loss-bench.sh`, `192.168.0.111`, `192.168.0.138`, or `45.77.126.92`.
