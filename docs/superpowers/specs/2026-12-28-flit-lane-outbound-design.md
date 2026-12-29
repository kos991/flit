# Flit-Lane 自研双端多车道出站协议与拔除 `honk-outbound` 设计文档

- **日期**：2026-12-28
- **分支**：`feat/flit-lane-outbound`
- **状态**：Approved（用户拍板路线 A 并指示直接构建并完成全链路测试）

---

## 1. 背景与意图（Intent & Why）

当前 `flit-core` 依赖 `honk-outbound`（157,168 行）及 `honk-core`（286,839 行，强耦合 `honk-outbound`、`boring-sys` C++/CMake 与魔改 `quinn`），总计引入 **44.4 万行** 通用代理历史包袱：

1. **双层状态机失控**：`flit-core` 的 `AutoSelector` 与 `honk-outbound` 内部的 `SessionPool / Mux.Cool / TlsWarmPool / H2MUX / QuicClient` 各自维护重试、暖池和 backoff，导致视频流半关闭卡死、切节点并发 12 路握手打爆 VPS、健康探测绕过生产连接池“假绿”。
2. **构建缓慢且跨平台受阻**：BoringSSL CMake + 44 万行依赖导致每次 CI 编译耗时 23+ 分钟，Windows 开发机无法直接跑出站核心单测。
3. **实际需求极度聚焦**：网关仅连接用户自有 VPS（如 `bwg` / `dmit`）与自有域名（`*.wwa.im`），无需背负十余种第三方机场协议。

本设计彻底从 `flit-core` 构建图中拔除 `honk-outbound`、`honk-core`、`boring-sys` 与 `quinn`，替换为纯 Rust（`tokio-rustls` + `ring`）自研双端单层多车道协议 **`flit-lane`**（网关内置客户端 + VPS 单文件服务端 `flit-lane-server`）。

---

## 2. 全局工程红线与约束（Constraints & Anti-Amnesia Rules）

1. **发版纪律红线（防遗忘固化）**：
   - 日常功能开发、修 Bug 与测试验证**严禁**“一修一发版”：禁止擅自递增 `0.2.0~alpha.1-N` 版本号、禁止未经明确发版指令推送 `192.168.0.111` 发布源。
   - 测试验证走本地 `cargo test` + CI 编译 + `192.168.0.128` 测试网关直接替换/运行二进制实机压测。
2. **主力网关接入与一键互切红线（2026-12-29 用户更新）**：
   - `192.168.0.138` 现网存有 `VLESS+REALITY`（`bwg_vless`）、`VMess+WS+TLS`（`dmit` / `bwg`）及日常使用的 `Hysteria2 (hy2://)` 等节点；严禁把 `honk-outbound`、`boring-sys` 或 `Mux.Cool` 旧包袱引回 `flit-core`，必须直接在 `crates/flit-lane` 内以 **100% 纯 Rust** 原生实现上述旧协议直拨兼容（旧协议走 1 流 1 连接无复用或原生 QUIC，`flit://` 走 8 车道后量子池），确保面板内新旧节点同屏测活、毫秒级一键互切与按应用混跑。
   - 先在 `192.168.0.128` 完成 `flit://` + `VLESS+REALITY` + `VMess+WS+TLS` + `Hysteria2` 多协议互操作实测，再带完整备份（`/opt/flit-backup-pre-lane/`）更新接入 `192.168.0.138` 供晚高峰实测。
3. **零 C/C++ TLS 依赖**：
   - 统一采用 `tokio-rustls` + `ring` + 纯 Rust `quinn`（`rustls-ring`），零 `cmake` / `boring-sys`，支持 Windows 本机秒级 `cargo test` 与 Linux 极速编译。
4. **平滑全协议兼容与服务端双栈 / 伪装页红线**：
   - 保留 `.dae` 路由语法与 Vault 存取（`crates/flit-routing`）；`LanePoolRegistry` 统一纳管 `flit://` 多车道池与纯 Rust 原生兼容协议（`VLESS+REALITY/TLS/WS/TCP`、`VMess AEAD+WS/TLS/TCP`、`Hysteria2`、`Trojan`、`Shadowsocks AEAD`、`Socks5`、`TUIC v5`、`AnyTLS`）。
   - `flit-lane-server` 出站域名解析配合 VPS 本机 Unbound 双栈输出，必须实现 **Happy Eyeballs 双栈竞速回退**（`IPv6/IPv4` 交错，首地址 `200ms` 未连通立即并发拨备用协议栈地址）。
   - `flit.wwa.im` 伪装回落页采用无任何 `Decoy / Proxy / Edge / Flit` 敏感字样的真实可玩 HTML5 单页街机小游戏（键鼠 + 手机触屏双适配）。

---

## 3. 方案比选（Approaches Considered）

| 方案 | 简述 | 取舍结论 |
| :--- | :--- | :--- |
| **A. 自研双端 L4 多车道 `flit-lane`（标准 TLS 1.3 + 主动探测透明回落 + 单层 5 车道池）** | 网关保持 Linux 7.x `tcx` + `io_uring` 透明终结与分流；出站用纯 `rustls` TLS 1.3 承载 5 条长连接车道（1 快车道 + 4 数据车道，大流自动隔离、显式半关闭、窗口流控、定量无损换血） | **采用**。代码 ~2,500 行，无 TUN MTU/分片坑，零 C++ 依赖，状态机 100% 由 `flit-core` 单层掌控 |
| **B. 自写精简版 VLESS/REALITY 客户端** | 不改 VPS 服务端，仅重写客户端 | 放弃。仍受限于 Xray `Mux.Cool` 协议缺陷或单流建连开销 |
| **C. 类 DirectL3 的 L3 IP 包隧道** | 透传原始 IP 包至远端 TUN + NAT | 放弃。引入 `MTU 1380` 分片/MSS 黑洞与服务端 TUN/SNAT 运维负担 |

---

## 4. `flit-lane` 协议与架构详细设计

### 4.1 节点链接格式（Share Link）
```text
flit://<64-hex-token>@<host>:<port>?sni=<server_name>&lanes=5&pin=<optional-64-hex-cert-sha256>&insecure=0#<name>
```
- `token`：32 字节预共享密钥（64 位十六进制）。
- `sni`：TLS 1.3 SNI（默认等于 `<host>`）。
- `lanes`：车道总数，默认 `8`（范围 `1..=8`；当 `lanes >= 2` 时，`Lane 0` 为 Express 专道，`Lane 1..7` 为 7 条常驻数据流车道）。
- `pin`：可选服务端证书 DER 的 `SHA-256` 指纹（64 位十六进制）。配置 `pin` 时走公钥证书强绑定校验；未配置 `pin` 时走标准 `webpki-roots` 公信 CA 校验（**铁律：严禁偷他人域名/SNI/伪 Reality，线上固定采用自持真域名如 `flit.wwa.im` + Let's Encrypt 真证书 + 真 Nginx 回落站**）。

### 4.2 后量子混合密钥交换、低熵抗 DPI 伪装与主动探测透明回落
1. **外层纯 TLS 1.3 + 后量子 `X25519MLKEM768 (0x11ec)`**：
   - 双端强制纯 TLS 1.3（拒绝 TLS 1.2 及以下），密钥交换组按优先级启用 `[X25519MLKEM768 (0x11ec, FIPS 203 ML-KEM-768 + X25519), X25519, SECP256R1]`（纯 Rust `libcrux-ml-kem` + `ring`，零 C/C++ 依赖）。既防止录包后量子破解，又与现代 Chrome 131+ `ClientHello` JA4 指纹对齐；普通仅支持 `X25519` 的探测器/客户端访问 `:443` 亦可正常握手回落至伪装站。
2. **低熵 H2 模态步进鉴权（Client ↔ Server，禁高熵白噪声随机）**：
   ```text
   [c2s_hmac: 32B] [unix_ts_secs: 8B BE] [nonce: 16B] [lane_role: 1B] [pad_len: 2B BE] [random_pad: pad_len B]
   ```
   - **严禁大范围均匀纯随机填充**（避免高包长信息熵触发 GFW 机器学习混淆流量分类器）：客户端首包总长对齐至 `160..320B`（`16B` 步进模态，模拟真实 H2 Preface+SETTINGS+HEADERS 首帧分布），服务端 ACK 总长对齐至 `96..224B`（`16B` 步进模态）。
   - `c2s_hmac = HMAC-SHA256(token, "flit-lane-v1-c2s" || unix_ts_secs || nonce || lane_role || pad_len)`。
3. **服务端校验与零特征回落**：
   - 校验条件：① `|now - unix_ts_secs| <= 120s`；② 常量时间匹配任一授权 `token`；③ `nonce` 未出现在 240s 滑动防重放窗口（容量 16,384，仅在 HMAC 通过后登记以防恶意灌满）。
   - **回落机制**：若首包超时、字节不足（如 HTTP `GET / HTTP/1.1\r\n...`）、时间超窗、重放或 HMAC 不匹配，服务端**不发任何自定义错误码或立即 RST**：
     - 若配置了 `fallback_addr`（如本机 `127.0.0.1:8080` Nginx）：连接 `fallback_addr`，先把已读出的首包字节完整写入，再双向透明转发后续字节，外部探测看到的完全就是真实 Web 站点。
     - 若未配置 `fallback_addr`：返回标准 HTTP/1.1 `200 OK` 静态页面响应后正常关闭连接。
4. **鉴权确认（Server → Client）**：
   - 通过校验后返回 `[s2c_hmac: 32B] [pad_len: 2B BE] [random_pad]`，其中 `s2c_hmac = HMAC-SHA256(token, "flit-lane-v1-s2c" || nonce)`，随即进入二进制帧复用态。

### 4.3 8 帧二进制协议（显式半关闭 + 单流窗口流控 + 0-RTT 开流）
固定 7 字节帧头：`[kind: u8] [stream_id: u32 BE] [payload_len: u16 BE]`（单帧最大 `32,768` 字节，防止单帧霸占车道）：

| `kind` | 名称 | `stream_id` | 载荷结构与语义 |
| :---: | :--- | :---: | :--- |
| `0x01` | `OPEN_TCP` | 奇数递增 (`1,3,5...`) | `[TargetAddr] [initial_data...]`。**0-RTT 乐观开流**：客户端无需等待服务端确认即可紧跟发送后续 `DATA`（或直接把 TLS ClientHello 塞进 `initial_data`），保持 `TCP:TLS:HTTP` 握手往返比 `1:1:1`；若服务端连接目标失败，回发 `RST` |
| `0x02` | `OPEN_UDP` | 奇数递增 | `[TargetAddr]`。服务端建立独立 UDP 会话（60s 空闲回收） |
| `0x03` | `DATA` | `> 0` | TCP 流为原始字节；UDP 流为 `[TargetAddr] [datagram_bytes]`（单报文上限 `16,384` B） |
| `0x04` | `FIN` | `> 0` | `len = 0`。**仅关闭单向写半边**（调用对端 `shutdown()`），读半边继续收发直至对端也发 `FIN`（彻底解决视频/长轮询半关闭卡死） |
| `0x05` | `RST` | `> 0` | `[reason: u8]`。双向立即销毁该流并释放窗口/表项 |
| `0x06` | `PING` | `0` | `[mono_ns: u64 BE]`。带内真实 RTT 探测与保活 |
| `0x07` | `PONG` | `0` | `[mono_ns: u64 BE]`。经高优控制队列插队立即回写 |
| `0x08` | `WINDOW_UPDATE` | `> 0` 或 `0` | `stream_id > 0`：`[delta_bytes: u32 BE]` 补充单流接收窗口（初始 `16 MiB` 覆盖 `150ms × 500Mbps` 跨境 BDP，每消费 `4 MiB` 回补），慢消费者绝不拖垮同车道其它流；`stream_id == 0`：TFC 噪声填充帧，接收端直接丢弃 |
| `0x09` | `DATA_PAD` | `> 0` | `[pad_len: u8] [real_data] [zero_pad: pad_len B]`。**仅限每条 TCP 流前 `4` 帧且累计 `< 8 KiB` 的非满包（`< 1360B`）内层握手期**启用 `32B` 步进低熵对齐微填充，打散 TLS-in-TLS `ClientHello/Finished` 精确长度特征；过 `8 KiB` 立即切回 0 填充 `DATA` |

`TargetAddr` 编码：`0x01 + IPv4(4B) + Port(2B BE)`、`0x04 + IPv6(16B) + Port(2B BE)`、`0x03 + Len(1B) + Domain + Port(2B BE)`。

### 4.4 单层 8+N 弹性车道调度、双向首包优先整形与写入合并（`NodeLanePool`）
1. **三层优先级队列 + 写入合并（Control > First-32KiB Priority > Bulk + Write Coalescing）**：
   - 双端（客户端与服务端）每条车道设 `ctrl_tx`（信令与小 UDP）、`prio_data_tx`（**每条新流前 `32 KiB` 首屏/握手/视频关键帧高优插队**）与 `bulk_data_tx`（`> 32 KiB` 大流量数据），严格按 `ctrl > prio > bulk` 顺序排空，既保证单流 100% FIFO 字节序，又实现双向首包插队加速（**严禁 Brutal 硬顶码率或 FEC 多倍冗余双发**）。
   - 双端 `writer` 将同一批次就绪帧（帧头 + 载荷 + 相邻帧，上限 `16 KiB` 或单满帧）**合并为单次 TLS Record 写入**，彻底消除 `7B` 独立帧头记录与“满包+几十字节小尾巴”套娃锯齿。
2. **内核 Socket 参数双端调优（Linux）**：
   - `Lane 0`（Express）：`TCP_NODELAY=1`、`TCP_NOTSENT_LOWAT = 16 KiB`、`TCP_USER_TIMEOUT = 45s`、`TCP_CONGESTION = bbr`。
   - `Lane 1..N`（Data & Elastic Overflow）：双端 `TCP_NODELAY=1`、`TCP_NOTSENT_LOWAT = 128 KiB`（兼顾千兆 BBR 满窗吞吐、`< 20ms` 优先队列抢占响应与防止百兆级无效上行积压）、`TCP_USER_TIMEOUT = 45s`、`TCP_CONGESTION = bbr`；选路打分同时计入 `active_tcp_streams`（与 UDP 保活解耦）及内核 `ioctl(TIOCOUTQ)` 未发队列字节。
3. **自动避开大流的 TCP 选道与弹性溢出车道（Elastic Overflow）**：
   - 单条 TCP 流累计收发超过 `256 KiB` 时，原子递增所属车道的 `bulk_streams`（流关闭时递减）。
   - 新 TCP 流优先 `0-RTT` 选用完全空闲（`active_streams == 0`）的常驻暖车道 `Lane 1..4` 或已建空闲溢出车道；当所有暖 Data 车道均被活跃流占用时，在非阻塞并发拨号信号量（上限 `4`，总溢出上限 `16` 条，`2.5s` 超时后台续建）保护下按需弹出独立轻量 TCP 车道（空闲 `15s` 自动回收），确保重丢包下大流绝不通过共享 TCP 接收窗口拖死新请求或控制流；超出上限的千级短连接突发则自动落回低分复用：
     $$\text{score} = \text{ewma\_rtt\_ms} + 250 \times \text{bulk\_streams} + 12 \times \text{active\_streams} + \frac{\text{queued\_bytes}}{4096}$$
   - UDP 多会话突发：首条会话走空闲 `Lane 0`（Express），后续并发 UDP 会话自动在多条暖车道间轮询分摊以突破单连接吞吐上限。
4. **定量 Make-Before-Break（MBB）无损换血与中断大流脏车道瞬时淘汰**：
   - 每条车道分配带随机抖动的寿命阈值：`10~15 分钟` 或 `200~320 MiB`。
   - 达标后后台异步拨通新连接原子替换槽位，旧连接置 `draining = true`（不再接新流，已有流全部自然 `FIN` 后自动关闭），`rotations` 计数 `+1`。
   - **未排空大流中断瞬时换道**：当已收 `>= 64 KiB` 的下载流在尚未收到服务端 `FIN`（如拖动视频进度条或客户端提前断流）时关闭，双端写循环通过无锁 `cancelled` 标志瞬时丢弃队列内全部残留 `DATA` 帧；同时客户端将该车道置为 `draining`（无其它活跃流时立即关闭底层 TCP FD 使服务端内核丢弃 `tcp_wmem` 残余尾包）并异步补建干净暖车道，彻底杜绝高丢包下旧流尾包堵死后续新流。
5. **健康度与 `AutoSelector` 直通合一**：
   - 活跃节点直接通过生产 `NodeLanePool` 发送带内 `PING`（及 `Lane 0` L7 `generate_204` 校验），`AutoSelector` 读取真实生产池的 `ewma_rtt_ms` 与存活车道数；非活跃备选节点平时保持 `0` 空闲连接，仅在探测或接管时按需建连（并发拨号上限 2~3），杜绝连接风暴。

### 4.5 独立服务端 `flit-lane-server`
- 同一 `crates/flit-lane` 编译产出轻量单文件二进制 `flit-lane-server`：
  - `flit-lane-server keygen --host <host> [--port 443] [--sni <sni>] [--out-dir <dir>] [--name <name>]`：一键生成 `32B` Token、自签 ECDSA P-256 TLS 证书（或配合用户自有 `*.wwa.im` PEM 证书）、`server.json` 配置，并直接打印带 `pin=<sha256>` 的 `flit://...` 节点链接。
  - `flit-lane-server run --config /etc/flit-lane/server.json`：启动多核 Tokio 服务端，支持优雅退出与状态统计日志。

---

## 5. 模块边界与目录变更总览

1. **新建 `crates/flit-routing`**：从 `honk-core/src/routing` 提取纯路由规则编译与 `geosite/geoip` 匹配器，彻底斩断对 `honk-core` 与 `honk-outbound` 的依赖。
2. **新建 `crates/flit-lane`**：实现 `flit-lane` 协议帧、防重放鉴权、透明回落、5 车道客户端池 `NodeLanePool` / `LanePoolRegistry`、服务端引擎及 `flit-lane-server` CLI。
3. **修改 `honk-core/crates/honk-config`**：新增 `NodeProtocol::Flit`、`OutboundConfig::Flit(FlitConfig)` 与 `flit://` Share Link 解析/序列化。
4. **修改 `flit-core`**：`Cargo.toml` 移除 `honk-outbound`、`honk-core`、`boring-sys`、`quinn`；`outbound.rs` / `api.rs` / `main.rs` / `providers.rs` / `policy/*` 全面切换至 `flit-lane` 与 `flit-routing`。
5. **修改 `honk-panel` 与 `.github/workflows/flit-ci.yml`**：面板识别展示 `flit://`（`Flit Lane`）节点；CI 移除 `honk-outbound` 测试步骤并构建产出 `flit-lane-server`。
