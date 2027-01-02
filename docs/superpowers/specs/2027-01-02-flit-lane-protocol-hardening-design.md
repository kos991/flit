# Flit-Lane 协议加固、Bug 修复与能力补齐设计文档

- **日期**：2027-01-02
- **分支**：`feat/flit-lane-outbound`
- **状态**：Approved（用户拍板方案 A 并确认继续落盘施工）
- **前置设计**：`docs/superpowers/specs/2026-12-28-flit-lane-outbound-design.md`

---

## 1. 背景与目标（Intent & Why）

在完成 `flit-lane` 双端多车道 TLS 1.3 + Chrome 131+ JA4 + QUIC/H3 UDP 伴生通道 + 纯 Rust `legacy` 兼容层以及 Android 核心接入后，全量源码审计发现 7 项影响稳定性、吞吐形态、双栈互通与安全回落的真实 Bug，以及 4 项影响多端统一配置、零停机运维与弱网恢复的能力短板。

本次更新目标是在 **100% 保持 `flit-lane-v1` 线协议向后兼容** 的前提下，一次性清零上述 Bug 并补齐关键能力与低成本服务端防 OOM / Full-Cone UDP 基础能力，确保现网已部署的 `flit-lane-server`、网关 `flit-core` 与 Android 端可平滑独立升级。

---

## 2. 约束与非目标（Constraints, Non-Goals & Anti-Goals）

1. **线协议 100% 向后兼容 `v1`**：不破坏 59B 客户端鉴权头布局、不破坏 7B 帧头与 `MAX_FRAME_PAYLOAD = 32768` 解码上限；新客户端可无痛直连老 `flit-lane-server`，新服务端可无痛兼容老客户端。
2. **严守抗 DPI 分布不变量**：保持客户端 `ClientAuth` 独立的 `160..320B` 16B 步进低熵 TLS 记录（禁止把 `OPEN_TCP` 拼进鉴权记录破坏 H2 模态特征）。
3. **零 C/C++ TLS 依赖**：延续纯 Rust `ring` + `libcrux-ml-kem` + `rustls` + `quinn` 工具链，保证 Windows 本机秒级 `cargo test`。
4. **发版纪律**：严禁修改包版本号或触发推送发布源，全部通过本地单元测试与集成测试闭环验证。
5. **非目标（留入后续演进路线图）**：本次不引入 `flit-lane-v2` 新帧类型、不做 Linux `TCP_INFO` 内核拥塞感知评分或 CAKE 车道动态降级（留待后续网关实机阶段推进）。

---

## 3. 方案比选（Approaches Considered）

| 方案 | 简述 | 权衡与结论 |
| :--- | :--- | :--- |
| **A. `v1` 兼容全量清障 + 4 项能力补齐 + 低成本架构加固** | 修全 7 项 Bug，补 `flit://` QUIC/hop 参数、服务端证书热重载、Chrome TLS HRR + Finished/Auth 同飞、切网恢复、服务端防 OOM 上限与 Full-Cone UDP 发送接口 | **采用**。对现网 100% 兼容，改动覆盖 `honk-config` / `flit-lane` / `flit-android-core`，本机可全量 TDD 验证 |
| **B. 最小止血（仅修 7 项 Bug）** | 仅改 `crates/flit-lane` Bug，不动 `FlitConfig`、证书热重载与切网恢复 | 放弃。网关/Android 链接配置割裂、证书续期断流、切网僵死等痛点仍遗留 |
| **C. 直接升级 `flit-lane-v2` 线协议** | 重定义带版本/能力位的鉴权头并维护双轨状态机 | 放弃（不建议）。现阶段无刚需新帧，提前升版本只会增加双版本回归与回落测试复杂度 |

---

## 4. 详细设计

### 4.1 7 项 Bug 修复设计
1. **消除 32 KiB 满帧 7B TLS 尾巴锯齿**（`wire.rs`, `conn.rs`, `server.rs`）：
   - 新增常量 `ALIGNED_DATA_CHUNK_LEN: usize = MAX_FRAME_PAYLOAD - FRAME_HEADER_LEN`（`32761` 字节），使得单条满帧 `7 + 32761 = 32768 = 2 × 16384` 严丝合缝对齐 2 条完整 TLS 1.3 16 KiB 记录，彻底消除 7B 尾记录；解码端仍允许 `<= MAX_FRAME_PAYLOAD (32768)`。
2. **修复客户端 `queued_bytes` 异步取消泄漏**（`conn.rs`）：
   - `send_stream_chunk` 与 `NativeLaneUdpSession::send_packet` 改用 `target_tx.reserve().await` 获取 `OwnedPermit`/`Permit` 后，再同步 `queued_bytes.fetch_add(len)` 并 `permit.send(item)`，确保 Future 被 cancel/Drop 时绝不泄漏 `queued_bytes`。
3. **修复服务端 TCP 中继写窗口耗尽死锁**（`server.rs`）：
   - `upload` 分支在写上游失败或收到 `RST` 时调用 `send_window.close()` 并触发 `abort_up.send(true)`；
   - `download` 分支在 `send_window.acquire(...)`、`prio_down.send(...)` 及 `FIN` 入队等全部阻塞点均通过 `tokio::select!` 监听 `abort_down_rx.changed()`，避免 `tokio::join!` 永久挂起。
4. **修复双端双栈建连与 UDP 异栈丢包**（`conn.rs`, `quic_udp.rs`, `server.rs`）：
   - 客户端 TCP `LaneConnection::connect` 改用 `resolve_host_happy_eyeballs` + `connect_happy_eyeballs`；
   - 客户端 QUIC UDP `QuicUdpCarrier::connect_once` 依次尝试交错后的双栈候选地址（例如 IPv6 失败立即切换 IPv4）后再计入失败/熔断；
   - 服务端 TCP 车道 `spawn_server_udp_relay` 与 QUIC UDP `spawn_server_quic_udp_session` 改为绑定双栈 UDP socket（`[::]:0` + `set_only_v6(false)`，不支持 IPv6 时降级 `0.0.0.0:0`），向 IPv4 发送时自动转为 IPv4-mapped IPv6，收包时 `to_canonical()` 还原标准 `IpAddr`。
5. **修复 QUIC/H3 服务端回落与鉴权漏洞**（`quic_udp.rs`）：
   - `fetch_decoy_response` 严格过滤 `path` / `authority` 中的 `\r`/`\n`/控制字符（防止本地回落 CRLF 注入），并改用 `HTTP/1.0` 请求本地 Nginx（杜绝 `Transfer-Encoding: chunked` 污染 H3 DATA 帧）；
   - `handle_quic_connection` 鉴权校验 `raw.len() == v.total_auth_len` 与 `v.lane_role == QUIC_AUTH_ROLE_UDP`，同时服务端向后兼容接受 `x-flit-auth` 与普通备用头 `x-session-token`（客户端维持发送 `x-flit-auth` 兼容老服务端）；
   - 客户端端口跳跃后台任务每次换端口同步更新 `last_hop_port`。
6. **修复 Legacy VLESS 响应头带 addons 时状态机穿透**（`legacy/vless.rs`）：
   - `RxHdrState::NeedVer` 切入 `NeedAddons(addons_len)` 后立即 `return Ok(true)` 回到状态机处理 addons 剥离，避免穿透泄露原始字节。
7. **修复 Legacy 边界隐患**（`legacy/trojan_ss.rs`, `legacy/hy2.rs`）：
   - `SsCipher::parse` 显式拒绝 `2022-blake3-*` 并返回清晰报错，避免误按传统 AEAD 加密；
   - `dial_socks5_tcp` 与 `dial_anytls_tcp` 握手/TLS 建连全程纳入 `tokio::time::timeout(timeout, ...)`；
   - `Hy2ClientPool` UDP 分片重组表引入 2 秒 TTL 淘汰，避免单个丢包半帧导致整表清空误伤正常流。

### 4.2 4 项能力短板与低成本架构加固
1. **`flit://` 原生支持 QUIC UDP 与端口跳跃参数**（`honk-config`, `flit-lane`, `flit-lane-server`, `flit-android-core`）：
   - `FlitConfig` 新增：`udp_quic: Option<bool>`、`hop_ports: Option<String>`（`LO-HI`）、`hop_interval: Option<u64>`（秒，范围 `1..=3600`）；
   - `flit://` URI 查询参数支持：`quic` / `udp_quic`（`1/0/true/false`）、`hop` / `mport`（`LO-HI`）、`hop_interval`（秒），接入 `FlatNode` JSON 编解码、`validate_fields` 与节点指纹；
   - `FlitLaneNodeConfig::from_honk_node` 优先取节点配置，未指定时回退环境变量；
   - `flit-lane-server keygen` 支持 `--hop <LO-HI>`、`--hop-interval <SECS>`；
   - `flit-android-core` 修正 `AndroidStartConfig::default().udp_hop_ports` 为空字符串 `""`（防未配 DNAT 的 VPS 默认跳端口必超时熔断），并直接消费 `FlitConfig` 字段。
2. **服务端证书零停机热重载**（`config.rs`, `server.rs`, `bin/flit-lane-server.rs`）：
   - 新增 `ReloadableCertResolver` 实现 `rustls::server::ResolvesServerCert`：缓存 `Arc<CertifiedKey>` 及 `cert_file` / `key_file` 的 `(modified, len)`，按 30 秒防抖间隔自动检查变更，同时暴露 `reload_now()` 供 Unix `SIGHUP` 信号立即触发；重载出错时记录错误日志并保留旧证书不断服；TCP TLS 与 QUIC/H3 共享同一 resolver 实例。
3. **Chrome 131+ TLS 1.3 客户端增强**（`chrome_tls.rs`, `conn.rs`）：
   - 新增 `connect_chrome_tls_with_early_app_data`：将 `CCS + Client Finished` 与首个独立加密的 `ClientAuth` ApplicationData 记录合并在同一次 `write_all + flush` 发出（减少拆包、保持 160..320B 独立记录长度不变）；
   - 按 RFC 8446 §4.4.1 支持 `HelloRetryRequest (HRR)`（解析 `TLS13_HRR_RANDOM`、用 `message_hash` 重构 transcript、按服务端选中组 `0x11ec` / `0x001d` / `0x0017` 重发 ClientHello2，新增 `P-256` 临时密钥交换能力）；
   - `ChromeTlsStream::poll_write` 在 `poll_drain_tx` 返回 `Err` 时立即向上返回错误不再静默丢弃。
4. **切网快速恢复 + 服务端防 OOM 上限 + Full-Cone UDP API**（`pool.rs`, `quic_udp.rs`, `conn.rs`, `server.rs`, `flit-android-core`）：
   - 新增 `QuicUdpCarrier::reset_on_network_change()`、`NodeLanePool::on_network_change()`、`LanePoolRegistry::on_network_change()`、`AndroidVpnEngine::on_network_change()` 及 JNI `nativeOnNetworkChange`：立即关闭旧网络句柄车道、断开旧 QUIC 载体并清零熔断计数/冷却窗；
   - 服务端单连接增加 `MAX_CONCURRENT_STREAMS_PER_LANE = 512`（超限直接回 `RST`）与车道级入站总缓冲上限 `MAX_LANE_INBOUND_BUFFERED = 48 MiB`；`handle_transparent_fallback` 增加 `60s` 空闲超时防止慢速探测占满 FD；
   - `LaneUdpSession` / `NativeLaneUdpSession` / `QuicLaneUdpSession` 新增 `send_packet_to(target: TargetAddr, payload: &[u8])` 方法，不改任何线协议即可支持单 UDP 会话多目标 Full-Cone 发送。

---

## 5. 后续架构演进路线图（本次不做，留作下阶段参考）
- **Linux `TCP_INFO` 内核拥塞感知选道**：读取每条车道的 `tcpi_rtt` / `tcpi_lost` / `tcpi_retrans` / `tcpi_snd_cwnd`，丢包或 ECMP 劣化路径自动降权与提前 MBB 换血。
- **车道级 CAKE `diffserv4` 闭环映射**：让短交互 TCP 也能安全复用 Express `Lane 0` (`DSCP EF`)，纯大流车道动态降标 `CS1 (Bulk)`。
- **接收端 BDP 自适应窗口调优**：单流初始 `2~4 MiB`，高速流按需放大至 `16 MiB`。
- **HTTP/2 (`h2`) 真 ALPN 回落代理** 与 **`flit-lane-v2` 能力协商演进**（利用 `lane_role` 高位或双域串平滑升级）。
