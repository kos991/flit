# Flit 网关切换计划

目标是把网关迁到新的 **Debian 13（trixie）** 机器。已通过 SSH 确认目标为 `192.0.2.138`，架构为 `x86_64`，内核为 **`6.12.117+deb13-amd64`**。新面板的页面渲染和服务端均用 Rust 实现，OxiDNS 继续提供 DNS 服务。转发核心和新面板以同一次切换为目标，是否切流取决于内核与管理功能的实测结果。

## 0. 核验新机器的内核兼容性

- [x] 记录新机内核和网络基线。`wan0` 使用 `192.0.2.138/24`，当前默认路由经 DHCP 指向 `192.0.2.254`。只读检查时，`53`、`9526`、`9527` 和 `9528` 均无监听。
- [x] 完成内核初筛。已确认 vmlinux BTF 和 cgroup v2 可用，内核启用了 BPF、cgroup BPF、netkit 和 io_uring，符号表包含 `bpf_arena_alloc_pages`、`bpf_dynptr_from_skb` 和 `bpf_sock_destroy`。
- [x] 为目标内核构建 AMD64 候选包 `0.1.0~alpha.2-1`，并在本地 Debian 13 校验包内容和安装。
- [x] 将 `192.0.2.142` 已验证的设备分流、UDP 接管、TCP/UDP 字节统计、热重载及连接管理接入本地 Flit。当前 LAN 双栈由 TCX 在网卡入口分配透明套接字。本机 cgroup 钩子限定在网关网络命名空间。退出清理按服务持有记录和完整路由条件匹配。
- [x] 在隔离 QEMU 中用 **`6.12.117+deb13-amd64`** 验证 BPF 加载、网关启动、控制 API 登录及面板响应，并确认退出后清理策略路由 177。退出保护依赖 tracefs，安装和服务已纳入该挂载。
- [x] 在同内核 QEMU 中用独立上游网络命名空间验证真实 TCP 直连、阻断及关闭活动连接。
- [x] 在同内核 QEMU 中通过独立 LAN 客户端和独立上游验证 IPv4/IPv6 TCP、UDP、UDP/443 阻断、按 MAC 规则、宿主机本地 IPv6 服务和强制退出后的双栈策略路由清理。验证预检失败会保留其他服务的策略路由。普通直连 TCP 使用内核 `splice` 转发，已在本地测试覆盖半关闭前交付完整数据。
- [x] 在 Debian 13 backports 的 `7.3.4+deb13-amd64` QEMU 中通过同一套 LAN 回归。使用该内核的 BTF 编译 BPF qdisc，在单个隔离 veth 上验证注册、挂载、UDP 往返和卸载。
- [x] 在 `192.0.2.138` 实装并校验 `0.1.0~alpha.2-3`。独立虚拟 LAN 跑通 IPv4/IPv6 TCP 和 UDP、按 MAC 分流、UDP/443 阻断、VLESS 独立 TCP、规则热重载和 OxiDNS 投影。生产 LAN 的 `wan0` 默认路由、转发设置及队列通过基线对照。
- [ ] 在新机和试点客户端分别验证 LAN 分流、DNS、涉及设备和分组的规则、代理流量。生产切换采用网关模式和实际流量验收。
- [ ] 通过后，在当前内核上继续准备 `flit-core` 切换。如果缺少必需能力，暂停 `flit-core` 切流。若机器迁移需要先完成，在新机单独验证现有 `honk-core` 后，可用它承接首轮流量。内核升级或核心适配另行评估。

## 1. 接通部署入口

- [x] 通过 Rust 的 `flit package` 和 `flit wrap` 生成安装产物。安装包和服务采用 `flit-gateway`、`flit-core`、`flit-panel` 和 `flit-oxidns`。配置导入显式接收 LAN 网卡和网关地址。
- [ ] 核对旧自动化引用。新包的控制面和启动入口使用 Flit 名称。旧 Go/Vue 服务和既有发布保留作为参考与回退，Flit 的 Rust 库依赖保留上游仓库名。
- [x] 在 QEMU 中认证后验证保存失败会保留原配置，规则热重载后新的 LAN 连接会应用更新。
- [x] 在目标机验证 `flit doctor`、BPF 实际加载和服务启停、重启。核心停止时删除隔离命名空间里的双栈策略路由，重新启动后恢复转发及 DNS 回写。

## 2. 迁移配置、数据和账号

- [ ] 清点 `/etc/honk` 和 `/var/lib/honk`，将运行所需的配置、地理数据、DNS 状态及快照迁入 `/etc/flit` 和 `/var/lib/flit`。先在副本上演练迁移，并验证权限和目录引用。
- [x] 接通新管理员初始化与从旧 SQLite 快照导入管理员记录。导入使用兼容的 PBKDF2 记录校验，并保留已初始化的目标账号。
- [x] 从旧网关只读导出 5 个生效的 DAE 文件、OxiDNS 配置、7 个 DNS 规则文件、地理库和单条管理员记录。转换目标网关（`192.0.2.138`）的网卡和数据目录后，在目标网关的 `/var/tmp/flit-import` 完成校验。Flit 和 OxiDNS 使用这份副本在无上游路由的隔离命名空间成功启动，导入数据由 root 保管。
- [ ] 使用旧网关的一致性备份验证旧账号导入，并对照 OxiDNS 配置及持久化文件。
- [ ] 验证成功和失败的登录、守护进程 token、面板会话及重启后的表现。原目录和旧服务配置用于回退。

## 3. 验证面板和 DNS

- [x] 提供 `flit panel` 和 `flit-panel.service`。Rust 生成登录、概览、节点、规则、DNS 投影和连接页面，并通过本机控制 API 执行节点探测、节点切换和运行模式切换。
- [x] 用实际安装的服务组件在隔离命名空间验证 HTTP 80 登录、已认证的核心 API、配置备份和编辑、无效规则拒绝，以及 OxiDNS 配置读取。
- [x] 已完成与 `192.0.2.142` 现网的功能核对并补齐 Rust 面板差距：
  - 旧网关现网基线：DNS 方案 A（`oxidns` 海外走代理 `1.1.1.1`/`8.8.8.8` + `custom_allow.txt`）、零 nftables UDP TPROXY + 本机 UDP 防泄漏、`BPF_TCP_LISTEN` 修复、`Proxy` + 逐节点 `G_*` 分组、按设备 `mac(...)` 分流、实时连接/字节/最近流与无重启热重载；旧网关上残留的 `honk-quic-reject`/`honk-dns-redirect` 旧 nftables 单元在 Flit 侧不迁移，改由 `30-routing.dae`（`l4proto(udp) && dport(443) -> block`）和纯 eBPF 承接。
  - Rust `flit-panel` 已同步补齐（保持零 JS 严格 CSP）：`/overview` 流量/速率/出口拆分、`userspace_policy` 状态；`/rules` 局域网设备发现（`ip -j -4 neigh` / `/proc/net/arp`）、每设备实时流量、快速 `mac(...)` 分流规则增删（自动保留顶部 DNS/私网/QUIC 保护规则并自动断开该设备旧连接）与带 MAC/TCP/UDP 的路由追踪；`/connections` TCP/UDP/MAC/命中规则/实时上传下载、按设备流量汇总、单设备/全部断开与最近流记录；`/config` 保存并热重载（`state == "reloaded"`）与显式重启分流。
- [ ] 将面板入口从 `9528` 切到标准端口。首轮局域网试切按 HTTP `80` 规划，访问地址为 `http://192.0.2.138`。有与访问地址匹配且客户端信任的证书时，可用 HTTPS `443` 作为正式入口，并让 `80` 跳转到 HTTPS。
- [ ] 切换前检查新机 `80`/`443` 的端口占用和防火墙，从 LAN 客户端验证访问地址无需填写端口，且页面资源、登录和 API 调用正常。切换后检查 LAN 面板入口仅通过选定的标准端口访问。
- [x] 隔离环境中验证随包 OxiDNS 的 UDP/TCP 53 查询均能返回答案，并向真实 Flit 的 `9526` 投影服务写入域名和 IP。
- [x] 验证 Flit 投影中的短 TTL 到期和共享 IP 歧义处理，以及 Rust 面板使用受信任证书完成 HTTPS 握手。
- [x] 从 LAN 访问 `http://192.0.2.138`，验证登录成功与失败、页面和样式、配置备份，以及通过面板保存和重载 OxiDNS 配置。新 DNS 记录从隔离客户端实查通过，随后恢复测试原配置。联调面板和服务正在运行，服务自启处于关闭状态。
- [ ] Rust 面板逐页对照旧网关正在提供的 FeiOrg 构建验收。线上加载 `index-d4zf15Do.js` 和 `index-DUpzdaAJ.css`，已在此基础上完成移动端适配改造（登录触控热区、概览窄屏缩放与短弧线 `NextTrace` 避让、节点页 `.proto` 协议胶囊与添加表单自适应换行、规则页消除嵌套 `<main>` 与 36px 触控高度、设置页移动端独立 `退出登录` 卡片与单行省略提示、180×180 `apple-touch-icon.png`），重新打包为 `index-DoGoOM8v.js` 和 `index-D4wx2i8L.css` 并同步嵌入 Rust `flit panel`（同源 `/api/v1/*` 流式 SSE 代理 + 原生 Rust `/sys/*` 控制面，无 Go `honkd`、无内联 `<script>`）。已在本地 mock 控制 API 下完成桌面端（`1440×900`）与手机竖屏（`390×844`）全页深/浅色与退出登录验收（0 控制台错误、0 CSP 违规、0 横向溢出）；待 `192.0.2.138` 实装后完成真机复验。
- [x] **Rust 控制面迁移、C1 前后端同步与 Codex 对抗审计闭环（`rust-gateway` 分支本地验收）**：
  - 原生 Rust `/sys/*` 控制面补齐并加固：抽取 `flit/src/panel.rs` `router()` 与集中式 `require_auth_middleware` + 请求级 `VERIFIED_TOKEN` task-local（免重复上游鉴权往返、先鉴权后读取/反序列化请求体），保留公开只读 `GET /sys/health`、`GET /sys/updater/healthz`、`GET /sys/updater/ui-meta`、`GET /sys/trace/healthz`；对齐 `/sys/updater/upgrade`（HTTP 200 `managed_by_bundle: true`）与 `GET`/`POST /sys/service/status`、`start`/`stop` 路由；修复 `/sys/network/*` `pending.previous` / `pending.applied` 嵌套结构、`rollback_after_sec: 120`、原子单次消费 `confirm_nonce`（常量时间校验 + 按 `id` 清理 + 仅接受上游 `confirmed`/`rolled_back` 终态）；修复 SSR `Page::parse("/ssr/...")` 匹配、`alive + not_probed` 主节点优先级与动态 CSS `data-v-*` 作用域提取。
  - 前端 C1 状态与嵌入式静态包同步：在 `nodePresentation.js`、`Nodes.vue`、`Settings.vue`、`NetworkAddressCard.vue`、`store.js` 严格区分 `not_probed`（未测）、`probe_failed`（探测失败，warn）、`node_unreachable`（不可用，bad），避免显式成功/未测状态被旧字段或 HTTP 408/控制面异常误标，对齐 120 秒回滚文案，重编并逐字节同步嵌入静态包至 `flit/webui/dist/`（`index-Dma0fUcW.js` + `index-CchUI1Hv.css`；仓库已移除旧 Go `honkd/` 与旧 Go 发布工作流）。
  - `flit-netwatch` 脚本与 systemd 单元（`flit/contrib/netwatch/flit-netwatch.*`）：优先按运行态识别 `flit-core`/`flit-oxidns`/`flit-panel` 与旧 `.142` 单元、恢复 `:19529/stats` 运行态采集（并通过 Python3 / `jq -se` 严格单 JSON 校验 `datapath_ready` 为 `1`/`true` 且失败闭合），补充 `:9526/stats` 投影快照，采用隐藏临时文件与时间戳+PID+随机后缀原子发布故障快照。
  - 本地验证结果：Rust 测试 `flit-config` `2/2`、`flit-core --no-default-features` `7/7`、`honk-outbound --features rprx --lib` 五子集共 `259 passed; 0 failed; 3 ignored`、`flit` `35/35` 全过（末次提交 `193beac` 后重跑）；`honk-panel` 全部 `100/100` 单测通过；`flit-netwatch.sh` `bash -n` 通过；本地 `:18098` 回环 HTTP 测试 `52/52` 全过；Codex 只读多轮对抗审计最终给出 **Verdict: LGTM（P0 × 0 · P1 × 0 · P2 × 0）**。
- [ ] 在新机验证 Rust 面板通过 `9527` 使用控制 API，并检查随现网配置启用的 DNS 链路。
- [ ] 逐项核对登录、配置读取与写入、节点选择、分流切换和日志。重启请求采用排队状态，未实现的 API 返回错误。用配置重读、实际流量行为和重启之后的状态验收写操作。

## 4. 构建候选包并演练

- [ ] 将 `flit` 和 `flit-core` 纳入现有 Linux amd64、arm64 构建与打包流程。先验证候选包，再调整发布标签和对外名称。
- [x] 核验 AMD64 候选包 SHA-256、干净 Debian 13 解包、四个 systemd 单元和本地包升级及回退。一键程序已验证解包、调用 APT 与网卡预检。已基于本次旧网关能力并入与 Rust 面板增强重新打包生成并校验 `artifacts/flit-0.1.0-alpha.2-candidate3`（`.deb` + `flit-gateway-install-amd64` + `SHA256SUMS`），可直接用于后续 `192.0.2.138` 切流验收。
- [x] 重新构建 AMD64 开发候选 `0.1.0~alpha.2-2`，检查包内服务入口，并生成含该包的一键安装程序和 SHA-256 清单。用包内核心在 Debian 13 同内核 QEMU 重跑 LAN 回归，并用随包 OxiDNS 验证实际 UDP/TCP 53 应答和 HTTP 投影回写。产物位于 `artifacts/flit-0.1.0-alpha.2-2/`。
- [x] 在 WSL2 `FlitBuild`（目标 Debian 13 `6.12.117+deb13-amd64` BTF）构建并打包 AMD64 候选 `0.1.0~alpha.2-8`（在 `-7` 基础上完成 Codex 独立对抗审计发现的全部 P0/P1/P2 修复：`PUT /api/v1/config/sources/{id}` 同步终态契约、`de-gwd` 录入/预览/列表一致且保留 Vision 与 XUDP、独立 24 小时用户会话与即时撤销、`/sys/dns-engine/*` 消除假成功并返回 `501`/原子回滚、HTTP 探测校验 2xx/3xx 状态行并保留 1-RTT TTFB + 统一 TCP 排序、`flit/build.rs` 自动生成嵌入清单与分层缓存、SSE 代理响应头超时与帧边界心跳、SSR `/ssr/login` 表单修复、移动端统一 768px 断点与地图 1.5 统一缩放）：前端 98 项单测与 Linux 单元测试全过（`flit` 11/11、`flit-config` 2/2、`flit-core` 通过），`flit-core check-gateway-load` 验证 BPF 加载通过。产物位于 `artifacts/flit-0.1.0-alpha.2-8/`（`flit-gateway_0.1.0~alpha.2-8_amd64.deb`、`flit-installer-amd64`、`SHA256SUMS`）。
- [ ] 在与新 Debian 13 机器内核一致的环境验证全新安装、旧环境迁移和第 0 节选定的转发核心。
- [ ] 演练切换及回退，记录端口、路由、BPF 挂载和服务状态。通过备用管理通道确认发生断网时仍能恢复。
- [ ] 以 Honk 的完整运行时对照验收复杂有序规则、本机双栈代理、UDP 和分组。OxiDNS 作为应答服务。BPF 调度器还需验证多实例隔离、限速和高负载表现。

## 5. 对照 de_GWD 验收丢包恢复

- [x] 通过可选的 `link-profile` 文件启用 `de-gwd` 模式，按业务连接建立 VMess/VLESS 代理 TCP，设置套接字恢复参数，并允许在自动切换后保留原节点的存量 TCP 连接。
- [x] 在 Debian 13 `6.12.117` 上验证 WAN 上行和 IFB 下行的 CAKE，确认整形预检拒绝接管已有显式队列的接口。对端加入 70 ms 延迟和 3% 随机丢包后，1 MiB HTTP 下载逐字节校验通过。
- [x] 用 AMD64 候选包 `0.1.0~alpha.2-3` 内的核心在 Debian 13 `6.12.117` 和 `7.3.4` 上跑通双栈 LAN 分流、规则热重载、UDP 阻断、控制 API 登录和 OxiDNS 回写。测试节点配置保留 Mux，两次 VLESS 业务请求分别使用独立 TCP。候选包和 SHA-256 清单位于 `artifacts/flit-0.1.0-alpha.2-3/`。
- [x] 在 Debian 13 `6.12.117` 上让主节点连续两次应用层探测失败。确认备节点通过应用层复查并接管新请求，随后主节点原有的 TCP 响应完整交付。
- [x] 在 `192.0.2.138` 的隔离上游复验双向 CAKE。模拟 70 ms 延迟和 3% 随机丢包，确认实际出现丢包后仍完成 1 MiB 传输及逐字节校验，退出后清理整形队列。
- [ ] 用同一香港出口和客户端对照 de_GWD，记录持续丢包、突发丢包和抖动下的请求成功率、P95 延迟、长连接完成率和故障恢复时间，同时复验 UDP、DNS 及规则分流。香港端的队列和代理参数在获准调整后纳入同一组对照。

## 6. 单机试切与回退

已指定 `192.0.2.111` 为首台试点。该设备当前的 SSH 主机密钥与本机记录不一致，待核对设备身份后执行单机切换。目标网关（`192.0.2.138`）上的迁移配置已完成隔离启动验收。

1. 保存旧服务单元、配置、状态备份及网络基线。准备 Flit 候选包和目标网关参数。
2. 在隔离网段启动第 0 节选定的转发核心，检查控制 API 和 DNS 投影，再接通 Rust 面板与 OxiDNS。确认新旧机的网关 IP 和 DNS 广播互不冲突后，再把试点客户端切到新机。
3. 从 LAN 客户端验证 DNS、直连、代理和规则分流，从面板验证登录、节点选择及配置保存。检查重启后功能仍然正常，再考虑扩大切换范围。
4. 管理通道失联，或 DNS、代理、规则分流、面板登录任一关键检查失败时，将客户端默认网关和 DNS 指回旧机。若涉及网关 IP 或 DHCP 配置交接，同步恢复原归属。停止新机服务并清理本次接管残留的路由和 BPF 挂载，重新验证客户端网络与管理入口。

## 7. 本地候选 9 隔离复测

详见 [候选 9 实测、散列、迁移回退及未验证项](FLIT-CANDIDATE-9.md)。本轮没有现网操作。默认直连使用 splice，实验性 sockmap 路径仍需单独复验。
