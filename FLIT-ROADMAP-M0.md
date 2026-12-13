# Flit M0 架构对齐与分工路线图

- **生产基线**：锁定 **Debian 13 + Linux 6.12 LTS**。Linux 7.x 新特性（如 `Core7Qdisc` 替代 `CAKE`、`bpf_crypto`、`netkit` 主机网关态、`io_uring SEND_ZC/zcrx`、`AF_XDP`）仅作隔离对照实验，严禁未经真实混合负载 A/B 验证进入生产承诺。
- **`honk-core/` 只读政策**：Phase 1 保持 `honk-core/crates/**` 只读，只从 `honk-core` 提取适配所需 UDP/IR/观测能力到 `flit-core/src/`。
- **单文件唯一写入者**：所有并行工作必须运行在独立 worktree，严格按下列所有权边界修改，禁止多人同阶段改同一文件。

## 1. 冻结的共享契约（见 `flit-core/src/contracts.rs`）

- `ProjectionEventV2` / `ProjectionOp` / `DnssecState`：统一 HTTP `:9526` 兼容入口与后续 UDS 二进制投影入口的数据契约。
- `FastPathPlan` / `DeviceFastPathRule` / `FastPathDecision`：基于 Honk IR 编译生成的按设备/CIDR 确定性内核直连/代理/拦截策略（`Direct / Block / Proxy / Userspace`）。
- `QuadrantHealthSnapshot` / `QuadrantState`：`tcp4 / tcp6 / udp4 / udp6` 四象限独立健康态与去抖时间戳。
- `CapabilityState`：四态真实能力声明（`supported / compiled / attached / active`），替代静态 `features` 幻觉列表。
- `QosClass` & `QOS_ROUTING_MARK_TPROXY (0x200)`：CAKE `diffserv4` DSCP 映射与透明路由 `fwmark` 位段协同约定。

## 2. 三方工作树与文件所有权矩阵

| 角色 | 分支 / Worktree | 独占文件与目录边界 |
| :--- | :--- | :--- |
| **Codex** | `flit/datapath` (`flit-codex`) | `flit-core/ebpf/**`, `flit-core/csrc/**`, `flit-core/src/datapath/**`, `flit-core/src/outbound.rs`, `flit-core/src/transparent.rs`, `flit-core/src/arena.rs`, `flit-core/src/bpf_ffi.rs`, `flit-core/src/connections.rs`, `flit-core/src/gateway_route.rs`, `flit-core/src/kernel7.rs`, `flit-core/tests/**` |
| **DeepSeek** | `flit/dns-health` (`flit-deepseek`) | `flit-core/src/projection.rs`, `flit-core/src/projection/**`, `flit-core/src/policy/**`, `flit-core/src/health/**`, `flit-core/src/diagnostics/**` |
| **Antigravity** | `flit/integration` (`flit-ag` / 主仓集成分支) | `flit-core/src/api.rs`, `flit-core/src/api/**`, `flit/src/**`, `honk-panel/**`, `flit/webui/dist/**`, `flit/systemd/**`, `crates/flit-config/**`, `flit-core/Cargo.toml`, `flit/Cargo.toml`, `flit/tests/**` |

## 3. 分阶段硬性验收门禁

- **M0**：`contracts.rs` 与空壳模块在 WSL2 `FlitBuild` 通过 `cargo test --locked --no-default-features --manifest-path flit-core/Cargo.toml`。
- **M1（硬体感提升）**：UDP `Full` 丢包不拆会话/重拨（重拨次数 `= 0`）、Reply Socket LRU 复用、`L1` 剩余 TTL 与主动失效 + Arena seqlock、按设备 `FastPathPlan` 不再因单设备规则全局废除 CN LPM、`sk_lookup` 不抢先覆盖投影 DIRECT、跳过确定性策略 150ms peek、面板写死指标与假能力清零。
- **M2（稳态/真相/QoS）**：`ProjectionEventV2` + 二进制 UDS 主路径、四象限独立故障注入健康度、CAKE `diffserv4` 双向分类协同与暖池归还重置。
- **M3（Numa + Opusetta 产品闭环）**：DNS 防静默降级、TTL 自动回滚覆写、`.lan`/`.flit` 本地隔离、双栈与出口体检（多源交叉、不单分封禁）、独立于 `flit-core` 生命周期的按设备内核级 `Fail-Closed` 熔断。

## 4. 统一验证命令（Linux / WSL2 `FlitBuild`）

```bash
export CARGO_BUILD_JOBS=2
export CARGO_INCREMENTAL=0
for project in crates/flit-auth crates/flit-config flit flit-core; do
  cargo test --locked --no-default-features --manifest-path "$project/Cargo.toml"
done
```
