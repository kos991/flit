# Flit L1 黑盒网关设计规范

- **日期**：2026-12-18
- **状态**：已批准（1A + 2A + `192.168.0.111` / Alma Relay 托管）
- **交付形态**：A（Debian / Ubuntu / Armbian 软件一键安装，支持 `amd64` / `arm64`）
- **黑盒等级**：L1 软件级黑盒（保留宿主机 SSH；磁盘零明文配置、核心规则与模板编译保护、零运维闭环）

---

## 1. 目标、非目标与硬性红线（Intent, Goals, Non-Goals & Constraints）

### 1.1 设计意图
将现有的 `flit` 透明代理网关从「多 systemd 单元 + 明文 `/etc/flit/` 配置 + 明文辅助脚本」收拢为**单入口黑盒网关守护体系（`flitd`）**：在完整保留 Rust + eBPF TCX 高性能数据面、纯 Real-IP 与 OxiDNS DoH、终端设备/应用识别及全自研面板优势的基础上，同时实现**体验黑盒（零运维）**与**技术黑盒（防拆防抄）**。

### 1.2 核心目标（Goals）
1. **单入口服务形态**：宿主机仅暴露 **1 个 systemd 服务（`flitd.service`）**，消除现有 10 个分散 systemd 单元、polkit 规则（`49-flit-panel.rules`）、磁盘明文 `.nft`（`packets.nft`、`quic.nft`、`single-arm-nat.nft`）及辅助脚本（`prepare-panel`、`extra`、`flit-netwatch.sh`）。
2. **磁盘零明文配置**：磁盘仅保留加密状态库 `/var/lib/flit/vault.bin`（复用已有 `ring = "0.17"` 实现 `AES-256-GCM` 加密，不引入冗余加密依赖），运行期通过**私有 Mount Namespace 内存 `tmpfs`** 投影给数据面与 DNS 进程，宿主机常规 SSH 会话不可见明文。
3. **L1 二进制与前端加固**：全量 Release 启用 `lto = "fat"`、`codegen-units = 1`、`strip = "symbols"`、`panic = "abort"`、`--remap-path-prefix` 路径脱敏；内嵌规则/配置模板与 Vault 根密钥材料进行编译期字节混淆；Web 前端（`honk-panel` 产物同步 `flit/webui/dist`）强制 `sourcemap: false` 与压缩混淆。
4. **验证基线固化**：将仓库待提交的 `-37` 设备指纹修复（`device_fp.rs`）及 `.138` 实测有效的 3 项优化（`link-profile = de-gwd` + `mux_warm_carriers = 16`、OxiDNS `seq_cn_verified` 放行 `matches: rcode 3`、`flit_quic` 国内 `@cn_v4` CIDR 豁免）合入黑盒默认基线。
5. **平滑原地迁移**：升级/安装自动将 `.138` / `8.2` 等老版 `/etc/flit/` 明文配置无损导入 `vault.bin` 并切至 `flitd.service`，健康检查失败可回滚。
6. **零运维闭环**：提供 SHA-256 校验的一键安装脚本 `install.sh`、Web 首次通电引导向导、面板在线升级 + 30 秒健康门禁自动回滚、口令加密备份 `.flitbak` 导出/导入、一键恢复出厂及极简应急 CLI。

### 1.3 非目标（Non-Goals）
- **不做商业在线授权**：不加入机器码联网激活、续期校验、远程封禁或任何外连回调接口。
- **不做 L2 整机固件封锁**：不强制只读 rootfs、不默认禁用宿主机 SSH、不依赖硬件 TPM。
- **本阶段不做整机刷盘镜像制作**：先完成软件级黑盒闭环，后续刷机镜像可在此之上直接打包。

### 1.4 绝对红线与约束（Anti-Goals & Hard Constraints）
- **严禁修改 `honk-core/crates/**`**，且**严禁修改 `oxidns` 源码**。
- **严禁执行 `nft flush ruleset`**：防火墙动作必须严格限定在自建命名表 `inet flit_packets`、`inet flit_quic`、`inet flit_nat`，绝不破坏宿主机 Docker、原生防火墙或其他业务规则。
- **严禁将 `flit-panel` 并入高权限 root 进程**：必须保留 `flit-panel` 低权限用户隔离，且面板重启/崩溃不得影响 `flit-core` 与 `oxidns` 转发不断流。
- **严禁引入 Fake-IP**：坚持纯 Real-IP + OxiDNS 全加密 DoH 架构。
- **性能不妥协**：`flit-core` 保持 `opt-level = 3`，绝不为了减体积而改用 `opt-level = "s"/"z"` 牺牲 eBPF/数据面吞吐。

---

## 2. 方案比选（Approaches Considered）

| 方案 | 核心做法 | 权衡结论 |
|---|---|---|
| 方案 1：最小收敛版 | 保留 3 个独立 systemd 单元，其余内收，配置放宿主机 `/run/flit/` tmpfs | 改动最小，但宿主机仍可见 3 个服务单元与 `/run/flit` 下明文配置，黑盒完整性不足 |
| **方案 2：单入口 `flitd` + 私有 MountNS（采用）** | **`flit` 多调用二进制承担 CLI/守护进程/面板，宿主机只见 `flitd.service` 与加密 `vault.bin`，运行态在私有 MountNS `tmpfs` 内运行，内部经 `supervisor.sock` 协同** | **兼顾磁盘零明文、运行时不可见、`flit-panel` 权限隔离、面板重启不断流，且零改动 `honk-core`/`oxidns`** |
| 方案 3：三合一单进程融合 | 把 `flit-panel`、`flit-core`、守护逻辑编成一个进程 | **否决**：Web 面板直接持有 `CAP_BPF`/`CAP_NET_ADMIN`/root 权限风险极大；面板异常导致全网断流；`boring-sys`/`tokio-rustls` 耦合重 |

---

## 3. 系统架构与核心子系统

### 3.1 单入口服务与进程拓扑（`flitd.service`）

#### 二进制、包内容与宿主机可见面
为控制落地体积并复用代码，采用**多调用入口（multi-call）**组织方式：
- **Systemd 单元（唯一）**：`/usr/lib/systemd/system/flitd.service`
  - `Type=notify`，`WatchdogSec=30s`
  - `After=network-online.target sys-kernel-tracing.mount`，`Wants=network-online.target sys-kernel-tracing.mount`
  - `LimitMEMLOCK=infinity`，`UMask=0077`
  - `ExecStartPre=/usr/bin/flit network recover`（替代原 `flit-network-recover.service`）
  - `ExecStart=/usr/bin/flit daemon`
  - `ExecStopPost=-/usr/bin/flit daemon cleanup`（仅清理 `flit_*` nft 表及网关路由，绝不 `flush ruleset`）
- **核心与配套资产**：
  - `/usr/bin/flit`：CLI 入口、`flit daemon`（即 `flitd` 监督主进程）与 `flit panel`（Web 面板进程）共用二进制；
  - `/usr/lib/flit/flit-core`：eBPF TCX 数据面核心（`setup.rs` / `doctor.rs` 路径同步更新）；
  - `/usr/lib/flit/oxidns`：独立 DNS 引擎；
  - `/usr/lib/flit/nexttrace`：保留在 `.deb` 包中（供面板节点归属地/路由探测使用）；
  - `/usr/share/flit/{geoip.dat, geosite.dat}`：基础地理数据资产；
  - `/etc/sysctl.d/99-flit-tcp.conf`：保留开机 TCP 内核参数持久化，由 `flit uninstall` 一并清理。
- **彻底移除的文件**：10 个旧 `.service`/`.timer` 单元、`/etc/polkit-1/rules.d/49-flit-panel.rules`、`/usr/lib/flit/prepare-panel`、`/usr/lib/flit/extra`、`/usr/lib/flit/packets.nft`、`/usr/lib/flit/quic.nft`、`/usr/lib/flit/flit-netwatch.sh`、`/etc/flit/` 明文配置目录（迁移完成后归档清除）。

#### `flitd` 进程监督与隔离模型
`flitd` 启动后在**私有 Mount Namespace** 内拉起并守护 3 个子进程：
1. **`flit-core`**：`root` 运行，继承私有 MountNS 与宿主机 Network Namespace，持有 `CAP_BPF` / `CAP_NET_ADMIN` / `LimitMEMLOCK`，以 `/run/flit/runtime/config.dae`（由 `gateway.env` 参数展开）启动。
2. **`oxidns`**：继承私有 MountNS 与宿主机 Network Namespace，以 `-c /run/flit/runtime/oxidns.yaml -d /var/lib/flit/oxidns` 启动，监听 `:53`（启动前自动释放 `systemd-resolved` 的 stub 端口占用）。
3. **`flit-panel`**：在子进程 `pre_exec` 阶段执行：
   - 对 `/run/flit/runtime` 执行 `umount2(..., MNT_DETACH)`，使 `flit-panel` 进程视野内**完全不存在明文配置挂载点**；
   - 降权至 `flit-panel:flit-panel`，仅保留 `CAP_NET_BIND_SERVICE` 与 `CAP_NET_RAW`（用于本地设备发现/ARP/mDNS 侦听）；
   - 通过环境变量连接内部控制 Unix Socket `/run/flit/supervisor.sock`。

#### 进程防误杀清理与生命周期
`flitd` 记录每个托管子进程的 `(pid, /proc/<pid>/stat starttime, /proc/<pid>/exe 指向)`：
- 停止/重启子进程时先校验 PID 启动时间戳与可执行文件路径，确认身份匹配后再发送 `SIGTERM`、等待退出超时再 `SIGKILL`，杜绝 PID 复用误杀。
- 收到外部信号退出时，先有序停止子进程、`zeroize` 内存敏感缓冲区，再撤销 `flit_*` nft 表并卸载私有 `tmpfs`。

#### 内部控制面 `/run/flit/supervisor.sock` 与职责边界
Socket 位于私有运行目录外层的 `/run/flit/supervisor.sock`（权限 `root:flit-panel 0660`，`flit-panel` 看不到 `/run/flit/runtime`，但可通过此 Socket 与 `flitd` 通信）：
- **`flitd` 成为唯一特权宿主机控制者与 `vault.bin` 唯一写者**：
  - `flit-panel` 不再直接调用 `systemctl`/`journalctl` 或直接写入 `/etc/flit/oxidns/*.txt`，全部经 `supervisor.sock` 代理；
  - `flit-core/src/api.rs` 中的宿主机控制入口（`queue_restart`、`network_request`、`admin_operation`）不再调用 `systemd-run`/`systemctl`，改为在黑盒模式下经 `/run/flit/supervisor.sock` 请求 `flitd` 执行重启、网络切换或特权调优（或由 `flit-panel` 在转发 `:9527` 前拦截宿主机控制路由并直连 `supervisor.sock`）。
- **OxiDNS 与列表写操作链路（零改动 `oxidns`）**：
  - `oxidns` 仍通过 `http://127.0.0.1:9099` 对外提供状态查询与运行态控制（面板读操作及 `PUT /api/config` 校验重载可保留经本地 `:9099`）；
  - 每次 `flit-panel` 完成 `save_dns_config`（`engine.rs`）或读写 DNS 自定义列表（`adguard_custom.txt`、`adguard_subs.txt`、`custom_allow.txt`、`learned_cn.txt`、`cn_ip.txt`）时，统一经 `supervisor.sock` 写入 `/run/flit/runtime/oxidns*` 并由 `flitd` 原子封存回 `vault.bin`；
  - 同时 `flitd` 对 `/run/flit/runtime/oxidns/{learned_cn.txt,cn_ip.txt,oxidns.yaml}` 启用 `inotify`/防抖同步协程，确保 `oxidns` 内部插件（`learn_domain`、`dl_cnip`）自发写回磁盘的变更也能实时持久进 `vault.bin`。
- **`supervisor.sock` 主要方法分组**：
  - `service.{status,logs,restart}`：查询托管子进程状态/日志（替代 `systemctl`/`journalctl`）与按组件重启；
  - `vault.{read_file,write_file,seal}`：供面板读写 DNS 规则列表、供 `flit-core` 通知立即重加密落盘；
  - `host.{network,admin_op,extras,adblock_refresh}`：统一执行网络切换、sysctl/CAKE 调优、辅助开关与 AdGuard 订阅刷新；
  - `system.{backup_export,backup_import,upgrade_apply,upgrade_rollback,factory_reset}`：统一收口运维生命周期。

#### 内化辅助子系统（全 Rust 编译进 `flitd`，零磁盘脚本）
- **防火墙管理器**：将混淆编码的 `flit_packets`、`flit_quic`（含国内 `@cn_v4` CIDR 集合加载）、`flit_nat` 模板解码后通过 `nft -f -` 标准输入投喂给内核，关闭/重载时只执行 `nft delete table inet flit_<name>`；
- **`route_tune` 管理器**：直接通过 `ip -4 route change ... quickack 1 fastopen_no_cookie 1` 与内存快照管理默认路由 TCP 快启动参数；
- **`CAKE` 调度器**：复用 `flit/src/qos.rs` 逻辑，由 `flitd` 按 `extras.json` 状态直接配置；
- **`netwatch` 健康巡检**：将原 `flit-netwatch.sh` 用 Rust 原生重写为 `flitd` 异步协程（直接本地 UDP/TCP DNS 探活、HTTP 204/200 探活、`http://127.0.0.1:19529/stats` `datapath_ready` 校验、心跳与故障快照环形落盘至 `/var/log/flit-netwatch/`），不再调用 `dig`/`python3`/`jq`；
- **AdGuard 定时刷新器**：内置 Tokio 每日定时任务（等价原 `04:05 + 随机延迟`），直接触发内部刷新流程并将结果写入 `adguard_subs.txt` 入库，替代 `flit-adblock-refresh.{service,timer}`。

---

### 3.2 加密 Vault 与私有 Mount Namespace（`crates/flit-config`）

#### Vault 文件格式与密码学设计（复用 `ring = "0.17"`）
磁盘唯一配置状态库为 `/var/lib/flit/vault.bin`（权限 `0600 root:root`）：
- **二进制帧格式**：
  - `Magic`: `8 bytes` (`FLITVLT1`)
  - `Version`: `u16` (`1`)
  - `Flags`: `u16`
  - `Salt`: `32 bytes`（每次写入使用 CSPRNG 重新生成）
  - `Nonce`: `12 bytes`（每次写入使用 CSPRNG 重新生成）
  - `Ciphertext + Tag`: `AES-256-GCM`（`ring::aead::AES_256_GCM`，整个 Header 作为 AAD 绑定防篡改）
- **明文载荷结构**（JSON 规范化序列化）：
  - `schema_version`: `u32`
  - `revision`: `u64`（单调递增）
  - `files`: 逻辑路径映射表，包含：
    - `config.dae`、`config.d/10-nodes.dae`、`config.d/20-groups.dae`、`config.d/30-routing.dae`
    - `oxidns.yaml`、`oxidns/adguard_custom.txt`、`oxidns/adguard_subs.txt`、`oxidns/custom_allow.txt`、`oxidns/learned_cn.txt`、`oxidns/cn_ip.txt`
    - `gateway.env`、`qos.yaml`、`link-profile`、`extras.json`、`single-arm-nat.json`
- **其他非涉密运行状态归属**：
  - `/var/lib/flit-panel/*.json`（`ui-meta.json`、`device-aliases.json`、`adblock-subs.json`、`dns-warmup.json`、`dns-prefs.json`）及 `/var/lib/flit/state/protection-policy.json` 作为纯运行元数据留在各自受限目录，**不强制放入每次流量变更触发的 `vault.bin` 热路径**，但会在生成 `.flitbak` 整机备份时一并打包。
- **密钥派生（`HKDF-SHA256`）**：
  - `IKM = deobfuscate(COMPILED_ROOT_MATERIAL) || host_machine_id()`
  - `COMPILED_ROOT_MATERIAL` 仅编译进 `flit`（`flitd`）二进制，不进入 `flit-core`。
  - `host_machine_id()` 读取 `/etc/machine-id`；若遇新刷 Armbian/克隆镜像未初始化 `/etc/machine-id`，`flitd` 在首次建库前先调用 `systemd-machine-id-setup`（必要时回退 `/var/lib/dbus/machine-id` 或 `/sys/class/dmi/id/product_uuid`）；若仍为空则显式报错拒启，确保不落入固定弱密钥。
  - 由 `(IKM, Salt, info="flit-vault-v1")` 派生 32 字节 `AES-256-GCM` 密钥。

#### 并发锁定与原子落盘
- 统一由 `flitd` 持有加密材料与 `/var/lib/flit/vault.lock`（`flock`）：
  1. `flitd` 加 `vault.lock`；
  2. 写入或更新 `/run/flit/runtime` 下对应明文文件；
  3. 全量打包并新生成随机 `Salt` + `Nonce` 加密写入 `/var/lib/flit/vault.bin.tmp`；
  4. `fsync` 临时文件 → 原子 `rename` 覆盖 `/var/lib/flit/vault.bin` → `fsync(/var/lib/flit)` 目录；
  5. 仅在后续配置加载或服务健康探测通过后，刷新 `/var/lib/flit/vault.bin.last_good` 备份。

#### 私有 Mount Namespace 运行态投影与 `crates/flit-config` 改造
1. `flitd` 在主进程早于创建工作线程前，调用 `unshare(CLONE_NEWNS)` 并执行 `mount(None, "/", None, MS_REC | MS_PRIVATE, None)`（确保挂载事件不向宿主机根命名空间传播）；
2. 创建并挂载专属内存文件系统到 `/run/flit/runtime`：
   - `mount("tmpfs", "/run/flit/runtime", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=16m,mode=0700")`；
3. 解密 `vault.bin` 到 `/run/flit/runtime/...`；
4. **`flit-core` 与 `honk-core` 零入侵衔接**：
   - `flit-core` 继承该私有 MountNS，照常对 `/run/flit/runtime/config.dae` 调用 `flit_config::ConfigFiles::open`，`honk-config` 的 `include { config.d/*.dae }` 语义**完全无需改动**；
   - **修复 `crates/flit-config/src/restore.rs` 对挂载点互斥的冲突**：去掉 `/etc/flit` 硬编码与针对根目录的 `renameat2(RENAME_EXCHANGE)`（`tmpfs` 挂载点根不可与同父目录子目录原子互换）；改为先在 `/run/flit/runtime/.restore-stage`（同 `tmpfs` 内）做完整 `ConfigFiles::open` 语法/引用图校验，校验通过后在持锁状态下逐文件原子写入替换 `/run/flit/runtime` 对应文件并清理临时目录；
   - `ConfigFiles::write` 与 `restore_under` 成功后，若检测到 `/run/flit/supervisor.sock`（即运行于黑盒模式），直接通过 Socket 发送 `vault.seal` 通知 `flitd` 将当前 `/run/flit/runtime` 全量重加密密封进 `vault.bin`。
5. **`oxidns` 零入侵衔接**：
   - 渲染到 `/run/flit/runtime/oxidns.yaml` 时自动将其规则文件路径指向 `/run/flit/runtime/oxidns/*.txt`，直接传参 `oxidns -c /run/flit/runtime/oxidns.yaml -d /var/lib/flit/oxidns`。

---

### 3.3 L1 二进制与前端加固

1. **Workspace Release 编译配置**（`flit/Cargo.toml`、`flit-core/Cargo.toml`、`crates/*/Cargo.toml` 统一）：
   - `opt-level = 3`（保持数据面与核心吞吐零退化）
   - `lto = "fat"`
   - `codegen-units = 1`
   - `strip = "symbols"`
   - `panic = "abort"`
2. **路径与符号脱敏**：在构建打包配置中注入 `RUSTFLAGS`：
   - `--remap-path-prefix=<repo_root>=/s`
   - `--remap-path-prefix=<cargo_home>=/c`
   - `--remap-path-prefix=<rustup_home>=/r`
3. **编译期字符串与模板混淆**：在 `flit/build.rs` 与轻量内部工具中，对内嵌 `.nft` 规则、默认 `.dae`/`oxidns.yaml` 模板及 Vault 根材料按每次构建生成随机异或掩码字节数组编译进常量，运行期在内存中解码并使用后清零，避免 `strings` 命令直接扒出规则结构与内置配置。
4. **Web 前端加固**（`honk-panel/vite.config.js` 产物同步至 `flit/webui/dist`）：
   - 显式确保 `build.sourcemap = false`、开启压缩与标识符混淆，移除开发期调试信息。
5. **威胁模型边界说明**：L1 加固可有效防御磁盘静态扫描、`strings`/反编译快速还原配置架构及直接复制磁盘文件；**不宣称**能防御已在宿主机持有 `root` 权限的攻击者用 `gdb`、`/proc/<pid>/mem` 或内核调试器附加 `flit-core` 进程抓内存（该场景属于 L2/硬件安全边界）。

---

### 3.4 固化默认基线配置

所有实测通过的稳定优化纳入黑盒默认模板与代码基线：
1. **设备指纹识别修复（`-37`）**：合入 [device_fp.rs](file:///d:/项目工程/flit/flit/src/panel/sysapi/device_fp.rs) 已有未提交修复（`is_generic_hostname` 过滤通用 `android` mDNS、`fire tv` 高优先级匹配、保护 `tv`/`server`/`router` 类型不被通用主机名误覆盖）。
2. **链路档位与预热池**：默认 `link-profile` 为 `de-gwd`，默认 `mux_warm_carriers = 16`（实测 `floor = 12`、`mode = mux1`，避开 `configured`/`mux=8` 的空闲轮转停顿与单载体拥挤退化）。
3. **OxiDNS `rcode 3` 快返（实机验证语法）**：`oxidns.yaml` 默认模板及 `managed.rs` 生成器中的 `seq_cn_verified` 在 `$forward_cn` 之后紧跟：
   ```yaml
   - exec: accept
     matches: rcode 3
   ```
   使国内明确不存在（`NXDOMAIN`）的域名直接返回，不再落入 `drop_resp` 并二次请求海外上游。
4. **国内 QUIC 直连豁免**：`flit_quic` 动态规则模板默认从 `/var/lib/flit/geoip.dat`（或 `cn_ip.txt`）加载国内 `@cn_v4` CIDR 集合并在 `udp dport 443` 拦截前豁免国内 IP，仅阻断非国内 QUIC 促使其平滑回落 TCP，保留国内 HTTP/3 体验。

---

### 3.5 老版机器无损原地迁移（`.138` / `8.2` 等）

当从老版 `flit-gateway` `.deb` 升级或首次启动 `flitd` 发现 `/var/lib/flit/vault.bin` 不存在而 `/etc/flit/config.dae` 存在时，自动执行原子迁移流程：
1. 持有 `/var/lib/flit/upgrade.lock`（`flock`）；
2. 读取 `/etc/flit/{config.dae, config.d/*.dae, oxidns.yaml, oxidns/*.txt, gateway.env, qos.yaml, link-profile, single-arm-nat.nft}`，并检测当前启用的老版辅助单元（`flit-cake`、`flit-extra@{route,packets,quic}`、`flit-single-arm-nat`）同步生成 `extras.json`；
3. 在内存中重写 `oxidns.yaml` 里的 `/etc/flit/oxidns/` 路径引用为 `/run/flit/runtime/oxidns/`；
4. 加密写入 `/var/lib/flit/vault.bin`，解密至临时校验目录分别跑 `flit-core check-config` 与 `oxidns check`；
5. 停止并禁用全部 10 个老版 systemd 单元，清理 `/etc/polkit-1/rules.d/49-flit-panel.rules` 及旧单元文件；
6. 启动 `flitd.service` 并执行迁移后健康检查（`flit-core` `datapath_ready` + 本地 DNS 解析 + `flit-panel` HTTP 200）；
7. **仅当全部健康检查通过后**：将原 `/etc/flit/` 使用同源 Vault 密钥加密归档至 `/var/lib/flit/legacy-migration.vault` 后清除 `/etc/flit/` 明文目录，同时生成 `vault.bin.last_good`；**若健康检查失败**：停用 `flitd`、原封不动保留 `/etc/flit/` 明文配置并输出回滚指引或触发包回滚。

---

### 3.6 零运维交付、加密备份、在线升级与极简 CLI

1. **一键安装脚本 `install.sh`（POSIX `sh`，已定 1A + `192.168.0.111`/Alma Relay）**：
   - 检查 `root` 权限、系统（Debian / Ubuntu / Armbian）及架构（`amd64` / `arm64`）；
   - 安装与升级包托管于家庭服务器 **`192.168.0.111`**（外网经用户提供的 **Alma Relay HTTPS** 入口转发，局域网可直切 `192.168.0.111`）。支持从可配置 `manifest_url` 拉取 `release.json`（格式：`{"version": "<ver>", "published_at": "<iso8601>", "arch": {"amd64": {"deb_url": "...", "deb_sha256": "...", "bundle_url": "...", "bundle_sha256": "..."}, "arm64": {...}}}`），在**强制校验 SHA-256 摘要**后执行 `install --auto`（另支持 `--bundle <path>` 本地离线安装）；
   - 配套发布脚本 `scripts/publish-release.sh` 将打包产出的 `.deb`、自解压 bundle 与自动生成的 `release.json` 同步到 `192.168.0.111` 静态服务目录；
   - 自动检测是否已存在 `/var/lib/flit/packages/installed.deb` 或 `/etc/flit/config.dae`：存在老安装时自动走无缝升级/原地迁移，而非报错退出；
   - 自动探测局域网接口与网关地址，拉起 `flitd.service`，终端仅输出浏览器引导地址 `http://<LAN_IP>`。
2. **Web 首次引导向导（`honk-panel` 编译同步至 `flit/webui/dist`，已定 2A）**：
   - 当 `flit.db` 尚未初始化管理员账号时，Web 访问自动落入首次向导：设置管理员账号密码 → 配置**本机 IP / 网关 / 网口映射（`lan_interface` 与 `wan_interface`）**及**单臂 NAT 伪装开关（`flit_nat`）**（明确不做 WAN PPPoE 拨号、WAN DHCP 客户端或 LAN DHCP 服务端）→ 导入订阅或首条节点 → 进入正常总览。
3. **口令加密备份（`.flitbak`）**：
   - 使用用户输入的备份口令，经 `PBKDF2-HMAC-SHA256`（`600,000` 次迭代）+ `AES-256-GCM` 加密 Vault 全量配置、`protection-policy.json`、面板偏好（`ui-meta.json`、`device-aliases.json`、`adblock-subs.json`、`dns-prefs.json`），并支持可选包含 `flit.db` 管理员凭据；
   - 跨机器恢复行为：若 `.flitbak` 含管理员凭据则覆盖恢复 `flit.db`；若不含且新机未初始化则保留首次向导状态，若新机已初始化则保留现有凭据。
4. **面板在线升级与 30 秒自动回滚门禁（独立暂态 worker，已定 1A + `192.168.0.111`/Alma Relay）**：
   - 同时支持**面板上传本地 `.deb`（multipart 上传 + SHA-256 校验）**与**可配置的 HTTPS/LAN 发布清单 URL（默认指向用户提供的 Alma Relay 地址，支持切换 `192.168.0.111` 内网地址，格式同 `release.json`）**；
   - 解决 `flitd` 自我重启被中断问题：`flit upgrade apply` 通过 `systemd-run --unit=flit-upgrade-worker` 拉起**脱离 `flitd.service` cgroup 的独立后台升级工作单元**；
   - 升级前写入持久化状态 `/var/lib/flit/packages/pending-upgrade.json`（含旧版本、`installed.deb`/`previous.deb` 校验与时间戳），执行 `apt-get install`（`postinst` 协调启动/重启 `flitd.service`）；
   - 重启 `flitd.service` 后由独立 worker 执行 **30 秒健康门禁**（校验 `datapath_ready`、DNS 解析、面板 HTTP 200）：全通过则清理 `pending-upgrade.json` 并刷新 `vault.bin.last_good`；任一项失败自动降级回滚 `previous.deb` 与 `vault.bin.last_good`。
5. **一键恢复出厂 & 极简应急 CLI**：
   - `flit status`：输出 `flitd` 及 3 个托管子进程实时状态摘要；
   - `flit doctor`：调用核心探测与连通性诊断；
   - `flit reset-password <username>`：重置 Web 面板登录凭据；
   - `flit upgrade <status|apply <deb> <sha256>|rollback>`：命令行升级/回滚；
   - `flit backup <export|import> <file.flitbak>`：离线加密备份/恢复；
   - `flit factory-reset`：二次确认后清库重置为初始向导态；
   - `flit uninstall`：删除 `flit_*` nft 表、恢复路由、清理 `/etc/sysctl.d/99-flit-tcp.conf`、停用并清理 `flitd.service` 与全部数据目录。

---

## 4. 分阶段里程碑与验收标准

| 里程碑 | 核心交付内容 | 验收标准（实测为准） |
|---|---|---|
| **M1：基础固化与 Vault 引擎** | 提交 `-37` 与 `.138` 默认基线；`crates/flit-config` 实现 Vault（`ring`）与并发锁、重写 `restore.rs` 为 `tmpfs` 安全置换；全量 L1 Release 加固与模板编译混淆 | 单元测试全过；`strings` 检查无原始规则/DoH/本机源码路径；`cargo test` 通过 |
| **M2：单入口 `flitd` 与老版迁移** | 实现 `flitd` 监督器、私有 MountNS `tmpfs`、`supervisor.sock`、`oxidns` 变更自动回写、`flit-core` 宿主机控制解耦、内化 `.nft`/路由/`CAKE`/`netwatch`/定时器；改造 `panel` 与 `.deb` 打包；完成老版迁移 | 宿主机仅见 `flitd.service`；`/run/flit/runtime` 在宿主机 SSH 下不可见；`.deb` 全新安装与老配置迁移（可在测试机 `192.168.0.222` 验证，绝不碰 `.142`）均无断流通过 |
| **M3：零运维交付闭环** | `install.sh`（HTTPS + SHA-256）、Web 首次向导、`.flitbak` 加密备份/恢复、脱离 cgroup 的 30 秒健康门禁自动回滚、恢复出厂与干净卸载 | 损坏升级包实测 30 秒自动回滚；`.flitbak` 跨环境导入通过；`uninstall` 后无残留 `flit_*` nft 表且网络正常 |

---

## 5. 默认技术决策与待您拍板的问题

### 本设计已敲定的默认技术决策（Builder Check 后补充完善）
1. **复用 `ring = "0.17"`**：`crates/flit-config` 直接复用工作区已有 `ring`，根密钥材料仅编译进 `flit`（`flitd`）不进 `flit-core`。
2. **多调用二进制 `flit` + `nexttrace` 保留**：`/usr/bin/flit` 合入 `daemon`/`panel`/CLI，配合 `/usr/lib/flit/{flit-core, oxidns, nexttrace}`；保留 `/etc/sysctl.d/99-flit-tcp.conf`（卸载时清理）。
3. **私有 MountNS + `16m` `tmpfs` + `flitd` 唯一加密写者**：`flit-panel` 启动前 `MNT_DETACH` 卸载运行目录；`oxidns` 动态写入列表由 `flitd` 监控回写，`flit-core` 通过 `supervisor.sock` 触发密封；`restore.rs` 改用同 `tmpfs` 内预校验 + 逐文件原子替换。
4. **`machine-id` 容错**：首次建 Vault 若 `/etc/machine-id` 为空，自动触发 `systemd-machine-id-setup` 后再派生密钥。
5. **脱离 cgroup 的独立升级 Worker**：使用 `systemd-run --unit=flit-upgrade-worker` 执行升级重启与 30 秒健康门禁回滚，避免 `flitd` 自我重启中断检测流程。
6. **`.flitbak` 加密与状态范围**：`PBKDF2-HMAC-SHA256` `600,000` 次迭代 + `AES-256-GCM`，一并纳入 `/var/lib/flit-panel/*.json`、`protection-policy.json` 与可选 `flit.db`。

### 已拍板的业务决策（1A + 2A + `192.168.0.111` / Alma Relay）
1. **在线升级与一键安装的托管来源（选定 1A + `192.168.0.111` / Alma Relay）**：制品托管在家庭服务器 `192.168.0.111`，公网经用户提供的 **Alma Relay** 转发；同时支持可配置 `manifest_url` 在线拉取（强制 SHA-256 校验）与面板/CLI 本地上传 `.deb`（具体 Alma Relay URL 与 `192.168.0.111` 发布目录待用户给出后填入配置文件）。
2. **Web 首次引导向导「旁路由/主路由网络参数」（选定 2A）**：仅配置**本机 IP / 网关 / 网口映射（`lan_interface`/`wan_interface`）**及**单臂 NAT 伪装开关（`flit_nat`）**，不做 WAN PPPoE 拨号或 LAN DHCP 服务端。
