# Flit Debian 13 AMD64 候选 9 隔离验收

2026-12-13，分支 `rust-gateway`。候选供隔离复测，暂不切流。没有连接现网、部署到目标机、推送、合并或发布。

构建源 `e50e6e952e06feb350ddf08316f64e85c5bff4a3`。构建前已核对工作树和切换计划，从 `6402565` 接续。原工作区的 panel.rs、sysapi.rs 及 DNS、doctor、kernel、netbird、trace、tune 六个模块一并保留和修正。保留原 Vue 资源与 SSR 应急入口。

| 本地提交 | 改动 |
|---|---|
| f62c4e1 | 打包 netwatch、更新服务名、安装保护 |
| 0bf5caa、f0e6c21 | 离线迁移、账号、地理库、规则、备份及回退 |
| 169312d | 独立手动候选 CI，原 Honk 发布流程保留 |
| 3852968 | Debian 6.12 DNS 索引边界和 TLS 名称哈希验证器兼容 |
| a2f322f | Rust 面板模块、Vue DNS 表单、订阅、受限服务账户 |
| 51a6f35 | 可配置探测 URL 与隔离 Mux 测试对端 |
| ea516dd | 默认使用 splice，sockmap 改为实验选项，夹具支持复用 |
| e50e6e9 | 保存预热选项、补充预热包、面板写入及调优失败反馈 |

## 本地产物

目录 `artifacts/flit-0.1.0-alpha.2-9/` 由仓库忽略。包含 `SHA256SUMS`、`LOGSHA256SUMS` 与 `logs/`。在该目录运行 `sha256sum -c SHA256SUMS` 和 `sha256sum -c LOGSHA256SUMS` 已通过。

| 文件 | SHA-256 |
|---|---|
| flit-gateway_0.1.0~alpha.2-9_amd64.deb | `669ec42297ce9eed994af770c1f87586b2d8c2a672f53a323b224bbece6c84e2` |
| flit-installer-amd64 | `0ad59347fbfcc2bd283f372658f6b811c4c1fa1a10537b05e30f4466d2858251` |
| 包内 flit | `458fd070d8495a1998799be98c9ac2feedf46f9fe34c0592f2f28f74facbf849` |
| 包内 flit-core | `8c997dce464ff0f1168f00c20fb785a20ac24f723d5635a502e59fc1e60d0556` |

WSL 构建环境，Debian 13.5，Rust 1.100.1。使用独立目录 `/opt/flit-build`，原有本地 `/opt/flit-assets` 提供 OxiDNS、geoip.dat 和 geosite.dat，散列见 package.log。为 reqwest 增加 HTTPS 支持时补齐锁文件和公开依赖缓存。最终编译离线且锁定。6.12 不启用仅适配 7.x 的 bpf-qdisc。手动 CI 接收含两架构的 HTTPS 资源包及 SHA-256，按架构检查构建和打包，只上传工作流产物。

```bash
export FLIT_VMLINUX_H=/opt/flit-assets/vmlinux.h
export CARGO_TARGET_DIR=/opt/flit-build/target
for project in crates/flit-auth crates/flit-config flit flit-core; do
  cargo test --offline --locked --release --no-default-features --manifest-path "$project/Cargo.toml"
done
for project in flit flit-core; do
  cargo build --offline --locked --release --no-default-features --manifest-path "$project/Cargo.toml"
done
# 在专用 Linux 测试机上，以具备 unshare 权限的账户执行
unshare -mnpf --mount-proc python3 flit/tests/dns-panel.py "$CARGO_TARGET_DIR/release/flit"
```

## 结果与日志

| 文件 | 实测 |
|---|---|
| panel.log、splice-test.log、flit-config.log、flit-auth.log、vue.log | flit 29、flit-core 7、flit-config 2、Vue 99 项通过。flit-auth 自身 0 项，凭证校验经迁移测试覆盖。核心含连接拒绝、超时、回环、无样本与半关闭。 |
| dns-panel.log | 真实面板进程及 Vue 登录页，独立网络、PID、挂载命名空间，模拟控制 API、OxiDNS 管理接口、UDP 53 和 systemctl。8 个 POST 路由均执行。缺令牌 401，启停、预热、配置、学习清空、订阅保存和刷新成功。配置重载失败返回 422 并恢复旧内容。断网更新 CN IP 返回 502，未验证公网下载成功。 |
| splice-regression.log | QEMU 6.12.117+deb13-amd64，禁用外部网卡，独立 LAN 与上游命名空间。真实 BPF 加载、保留其他策略路由、IPv4/6 TCP 与 UDP、MAC 规则、UDP/443 阻断、本机 IPv6、额外 15 次 IPv6 直连均通过。预期阻断会产生 curl 56。真实 OxiDNS TCP/UDP 53、投影、短 TTL、共享 IP 歧义、登录、非法配置拒绝、热重载后新连接放通及强杀后双栈路由清理均通过。 |
| splice-degwd-verify.log、splice-failover.log | 以本地 VLESS Mux 对端和文档地址 HTTP 代替外网，暖池模式 mux1，空闲观测 floor 2、live 3、idle 3，活动时 idle 2、busy 1。两次请求成功，主节点探测失败后备节点接管，主节点旧流完整交付 AB。未断言轮换或每请求独占物理连接。 |
| package.log、fresh.log、install.log | Debian 隔离 overlay，系统原包版本保持不变。真实 dpkg 和维护脚本，APT 替身调用 dpkg，忽略本地缺少的 polkitd，systemctl 替身报告未运行。卸载旧包后使用一键程序安装、回读包和地理库，故意传无效网卡按预期终止。五个单元通过 systemd-analyze verify。netwatch 外部探测替身全部失败，成功生成事件快照。-8 到 -9 校验拒绝错误摘要，安装后注入错误自动恢复 -8，成功升级后手动回退恢复旧包和配置标记。 |
| logs/initial/ | 保留早期失败摘录。默认 qdisc 不适配 6.12，BPF 验证器先后拒绝 DNS 和 SNI 的索引。处理后独立加载与整机回归通过。sockmap 路径曾出现 curl 18 少 19 字节，串行也复现，改用管道 splice 后本轮通过。具体竞态尚未定位，保留默认关闭。 |

三个最终 QEMU 文件系统中的核心、OxiDNS 已与最终包解包结果逐字节比较。夹具来自构建环境既有的独立测试镜像。复测所用脚本、文件系统和原始日志保留在该环境 `/opt/flit-build`，包括 splice.sh、splice-*/fs、install-check.sh 和 fresh.sh。后两份脚本依赖该环境的目录结构，只在一次性隔离命名空间运行。

## 迁移及回退

1. 在独立、静止、可信的副本上准备源根目录，包含 etc/honk 下的 config.dae、oxidns.yaml、配置和规则子目录，以及 var/lib/honk 下的 geoip.dat、geosite.dat、可选 oxidns 状态。另备 SQLite 一致性快照。保留原服务目录。目标根目录需预建 etc/flit 和 var/lib/flit，备份、暂存和目标必须在同一文件系统。
2. 执行 `flit migrate /offline/target /offline/source /offline/admin.db`。检查路径替换、规则、账号、权限与网卡地址。已有目标管理员会保留。保留已有 gateway.env，新安装仍需按目标机器显式配置。请用目标环境的 flit-core check-config 和 oxidns check 再校验。此命令不会启动服务或修改运行中的网络。
3. `/offline/target/.flit-before` 保存原目标。执行 `flit migrate /offline/target rollback` 可恢复，置换出来的内容会保留并打印路径。两个目录分别重命名，有运行时失败补偿，不具备跨目录断电原子性。测试验证了拒绝符号链接、重复迁移保护、导入和保留账号、规则重写、DNS 状态和回退。Web 备份只涵盖面板可访问的配置，不代替离线全量副本。
4. 包升级、回退由 `flit upgrade apply <deb> <sha256>` 和 `flit upgrade rollback` 处理，需先有匹配当前版本的恢复包。安装器使用 `install` 子命令，已安装后再次配置使用 `setup`。netwatch 随包提供且默认不启动。默认健康检查保留 HTTPS，测试使用 `FLIT_HTTP_PROBE_URL` 指向隔离对端。不要在候选验收中开启 `FLIT_EXPERIMENTAL_SOCKMAP`。

## 未验证与剩余差距

- 未运行 arm64、远程 CI、7.x qdisc、多实例、高负载、长时丢包、真实公网订阅、证书探测或真实设备切流。不会据此勾选现网验收。
- 未用生产账号、数据库或地理数据快照。迁移处理列明的布局，未覆盖任意自定义路径、接口自动重写、缺失 geodata 的在线获取和断电恢复。
- 真实 systemd、polkit、APT 依赖解析、升级时活跃服务健康检查、内核安装、sysctl、NetBird 和 NextTrace 仍需在完整 Debian 测试机验收。面板未授予通用 root 权限，特权写操作可能被拒绝。调优附加项遇到未托管的设置返回冲突。更新检查不声称已检查远端版本。Vue 只跑静态资源与单测，未重新做全页浏览器验收。
- DNS 表单适配已有标准插件，未覆盖重建缺失插件、全部旧版开关和 CN IP 定时任务。当前离线测试不能证明所有旧功能完全对等。
