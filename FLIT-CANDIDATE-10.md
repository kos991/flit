# Flit 候选 10 隔离验收

2026-12-13，分支 `rust-gateway`。从候选 9 报告提交 `1a41c9e` 继续，构建源为 `fdd4aea8c0086802ed6940f055fdbdb3bc069e44`。仅本地构建和提交，未连接现网、合并、推送或发布。候选 9 的包及安装器复核通过，见 `candidate9.log`。

## 产物

文件保存在 `artifacts/flit-0.1.0-alpha.2-10/`，测试记录位于其中的 `logs/`。在该目录运行 `sha256sum -c SHA256SUMS` 和 `sha256sum -c LOGSHA256SUMS`。两种架构分别解包并比对 flit 和 flit-core。

| 文件 | SHA256 |
|---|---|
| flit-gateway_0.1.0~alpha.2-10_amd64.deb | `974f11e2880e407d3e0346a1f96a7d3ff194e2ba62f6f366b368c8a6b5c05a52` |
| flit-installer-amd64 | `0c5e43c6e329eb549779cb3da1e23c0cf93ee8f694ccee4a9a08affe3d56aa19` |
| flit-gateway_0.1.0~alpha.2-10_arm64.deb | `006d9f478bbc45e57de406287f75c358b6d007bc270d663f53c419bbfae7da4f` |
| flit-installer-arm64 | `5f38b54a553afd05d94ed49f651401b386901b7a24a65a2bb63134d7ddf19b69` |

## 本地提交

- `35213a3` 支持为目标架构选择 C 编译器和归档工具，BPF 仍由宿主 clang 编译。
- `0ef435c` 补建 OxiDNS 标准插件和定时任务，通过核心鉴权执行固定类型的调优、内核及 NetBird 操作。
- `11ef6eb` 临时调整 ARM 链接顺序。`026d488` 排除错误选择 OpenSSL 静态库后撤回该调整，并更新 CI 版本与依赖。
- `9cbad7b` 限制特权入口只接受登录会话。附加调优仅操作四个预置服务，失败按逆序恢复启用状态和运行状态。
- `fdd4aea` 从真实插件配置读取组件开关，串行处理 DNS 编辑和启停，支持单独保存预热偏好。增加 DNS 实包查询及隔离虚机脚本。

## 复测依据

| 项目 | 结果与日志 |
|---|---|
| 本地 CI | Debian 13，Rust 1.100.1，使用 `--release --locked --offline --no-default-features`。AMD64 的 flit 32、flit-core 7、flit-config 2 项通过。flit-auth 自身 0 项，账号由迁移及登录覆盖。见 release-panel-test、flit-core-test、flit-config-test、flit-auth-test。核心覆盖拒绝连接、超时、无样本、回环和半关闭。 |
| Vue | 保留原内嵌 Vue。Windows 并行测试遇到 VirtualAlloc 失败，释放内存后串行 `node --test --test-concurrency=1 tests/*.test.js` 通过 99 项，见 vue-serial.log。未跑全页浏览器测试。 |
| ARM64 | 以 Debian 6.12.117 arm64 内核 BTF 生成 vmlinux.h。交叉工具目录补齐 /lib 映射并隔离与 BoringSSL 同名的 OpenSSL 静态库。OxiDNS 1.7.1 full 的 aarch64 musl 归档按上游摘要 `2e58721f840c3a4f1b92ed953857f14a65d2e825f8072917c262f7e34e2f21bd` 校验。QEMU user 模式启用独立回环后 flit 32 项通过，核心配置检查、OxiDNS 配置检查、安装器版本通过。见 arm-test-final、arm-session、release-arm-panel、arm-package。 |
| DNS 控制接口 | release-dns-panel.log 使用真实面板、回环模拟核心与 OxiDNS 控制接口、模拟 systemctl。八个接口覆盖启停、预热、配置、清除学习、更新 CN IP、订阅写入及刷新。缺令牌 401、缺版本 400、旧版本 409、无效预热 400、重载失败 422 后恢复原配置与偏好。重启面板仍可读取偏好。CN IP 离线更新按预期返回 502。 |
| DNS 数据面 | 单测往返切换 CN IP 校验、自动刷新、域名学习、IP 优选、记录、广告、AAAA/HTTPS/SVCB 七项。oxidns-check.log 验证关闭和开启配置分别有 23 和 24 个插件。dns-switches.log 启动真实 OxiDNS，两个本地合成上游分别返回 198.51.100.10 和 192.0.2.2。白名单始终放行，广告域名开启时无地址，关闭后恢复。 |
| 离线迁移 | migration.log 使用合成账号、规则、DNS 状态和离线地理库执行 CLI 迁移，检查数据库权限 0600、地理库及缓存逐字节一致、两项配置有效、重复迁移拒绝、回退恢复原文件。沿用候选 9 报告的静止副本、同文件系统与备份约束。 |
| 网关回归 | regression、degwd-verify、failover 三次独立 QEMU 启动均使用 `-nic none`。通过 IPv4/IPv6、15 次重复访问、外部路由保护、OxiDNS 线协议、TTL、共享 IP、鉴权、热重载拒绝及提交、崩溃清理、MUX1 两次请求及故障切换保留旧流。暖池快照 floor 2、live 3、idle 2、busy 1。inputs.log 比对虚机二进制、源码与锁文件。 |

## Debian 虚机

使用 QEMU TCG、Debian 13、6.12.117+deb13-amd64、tmpfs 根目录及无网卡启动。仅在来宾创建 veth。测试入口为 `flit/tests/guest/upgrade.sh`。需提供脚本列明的合成账号、配置、模块、旧包及新包，真实 systemd、polkitd、APT 和 nftables。测试脚本会修改来宾，不可在业务机运行。

最终包以 `release-vm.log` 为准。`active-vm.log` 和 `extras2-vm.log` 是中间构建的诊断记录。精简根目录最初缺少 libcrc32c 和协议名称表，包优先级规则启动失败，调优返回 409 并撤销已启用的路由服务。虚机补齐模块，规则改用协议号 1 和 58。一次 DNS 再启返回 502，已将无配置变更时的额外重载改为等待配置接口可用。

- 真实 APT 安装候选 9，错误摘要被拒绝。三项服务在运行时升级到 10。面板账号可启动 OxiDNS，无权重启核心。特权入口无令牌 401、守护令牌 403、额外参数和未确认内核升级 422。
- 调优以 cubic 和 fq_codel 实测，配置文件、快照落盘，回退后 rmem_max 恢复且新增配置消失。面板写入的 DNS 缓存容量 4096 在来宾文件中可见。
- NetBird 使用 `flit/tests/guest/netbird-mock.sh` 作为命令替身。非 HTTPS 管理端返回 400，up/down 返回 200。替身检查运行身份、管理端参数和环境，合成密钥未写入配置或命令行。

- 真实 nftables 生成 flit_packets、flit_quic，三个附加服务显示 enabled。关闭后表消失且默认路由恢复。缺少 qos.yaml 时 CAKE 返回 409，提供测试配置后在 veth 上挂载 50 Mbit/s，再关闭并确认队列已清理。DNS 停止和再次启用均返回 200。
- 执行 `flit upgrade rollback` 恢复到 0.1.0~alpha.2-9，核心、面板和 OxiDNS 全部 active，来宾输出 VM-ROLLBACK-PASS 和 VM-EXIT=0 后关机。仅验证主动回退，未模拟升级途中断电。

## 使用范围

特权请求经核心验证，JSON 只允许固定操作，参数经标准输入传递。面板仍为 flit-panel，polkit 仅允许启动和停止 flit-oxidns。管理员需预先配置可信 APT 源和索引，包名由程序选择。NetBird 管理端限定 HTTPS，setup key 只传给子进程环境。附加功能默认关闭。CAKE 需要管理员提供 /etc/flit/qos.yaml，包含 interface、upload_kbit、download_kbit。包优先级和 QUIC 规则需要 nftables 及内核模块。路由调优限单条未预设相关属性的 IPv4 默认路由，停止时避免覆盖 DHCP 替换的路由。

未做真实公网、第三方内核安装或重启、真实 NetBird 入网、NextTrace 探测、线上订阅或定时下载、远端 CI、ARM64 真机与 ARM 数据面、7.x qdisc、长稳压测或生产数据迁移。ARM 的 QEMU user 验证不能代替原生安装及 BPF 加载。QUIC 只处理转发流量，未覆盖旧版本机输出节点豁免。路由调优未覆盖直连子网及多路径。DNS 使用标准标签和已有上游，对自定义流程不保证全部语义等价。不能据此批准现网切换。
