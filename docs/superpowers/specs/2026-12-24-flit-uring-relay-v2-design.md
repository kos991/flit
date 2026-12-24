# Flit io_uring 代理中继 v2 设计（uring relay v2）

日期：2026-12-24 · 分支：`feat/flit-v0.2-architecture` · 基线：`0.2.0~alpha.1-4`

## 1. 背景与目的
2026-12-24 在测试机 192.168.0.128（4 vCPU / 3.9 GB / 内核 7.3.9 / Debian trixie）实测确认：
- **致命死锁**：代理 TCP 中继自 `ec00c84` 起走 `copy_bidirectional_uring`（`flit-core/src/outbound.rs`）。客户端→上游方向长挂 `pool.recv_some()`，在 `run_shard_thread`（`flit-core/src/datapath/uring_relay.rs`）中**等待数据期间一直占住 slab 槽位**；池容量 = `workers.clamp(1,4)` 个 shard × 128 槽 = **512**（128 与生产机 138 相同）。并发阶梯实测：c=200~700 稳定 19.2k~19.8k rps；c=1000（active_conns=635）塌到 352 rps，全部线程 0% CPU。
- **无收益开销**：`uring_zc_sends` 恒为 0（TLS 解密块 ≤16 KiB，正好低于 `URING_ZC_THRESHOLD`），每块多一次 slab 拷贝 + 跨线程 oneshot；`FLIT_DISABLE_URING=1` 对照：代理单流 2029→2399 Mbps（+18%）、4 流 3166→4064（+28%）、1000 并发 213→18,496 rps、峰值内存 113→53 MiB。
- **分片偏斜**：`shard_for` 用 `fd % shards`，实测 4 个 shard 中 2 个承担约 9 倍流量。
- 生产机 138 当前就在走该路径（`uring_regular_sends>0`），代理并发一旦突破约 512 条即全网关代理卡死。

目的：消除死锁；让 io_uring 路径在真实负载下**稳定超过** Tokio 路径；达不到就不默认启用。

## 2. 目标 / 非目标 / 反目标
- 目标：任意并发（验收到 5000）无断崖；空闲连接零缓冲占用；缓冲耗尽时退化为 Tokio 而不是排队等待；分片均衡；零拷贝在真正值得时才触发；可观测（新增计数器）。
- 非目标：kTLS/sockmap 内核直通（方案③，已否决）；UDP 中继；热重载 50 ms 抖动（H4）；OxiDNS 内存；改动 `honk-core/crates/**`；改 bpf_arena ABI（保持 v7）。
- 反目标：任何一个基准项比同日 Tokio 路径慢 >3% 却仍默认开启；引入新 crate 依赖；io_uring 不可用（容器/老内核/权限）时影响代理可用性。

## 3. 约束
- 运行环境：Linux 7.x、Debian trixie、liburing 2.9（动态链接 `liburing2`，CI 镜像 `rust:1.100.1-trixie` + `liburing-dev`，目标机已装）。可用：`io_uring_setup_buf_ring`（provided buffer ring）、`io_uring_prep_recv_multishot`、`IORING_RECVSEND_BUNDLE`、`SEND_ZC`、`SINGLE_ISSUER|DEFER_TASKRUN`。
- CI（GitHub Actions 非特权容器）禁止 `io_uring_setup`，相关测试只能 `--skip`；真实 io_uring 测试必须在 128 上跑。
- 内存预算：io_uring 新增常驻内存 **总计** ≤ 16 MiB（含数据缓冲、SQ/CQ 环、buf_ring 描述符与元数据；按 `mem_mb` 缩放，<1536 MB 机器减半）。注：非稀疏 `io_uring_register_buffers()` 在注册时会立即 pin 住发送 slab 全部页面（即便用 `mmap` 且不 `memset`）；`io_uring_setup_buf_ring` 的接收缓冲则不提前 `memset` 即可延迟缺页。**（实施方决定，规划方定）**
- 不引入新依赖（仅 std / tokio / libc / 现有 C shim）。
- 保留 `FLIT_DISABLE_URING=1` 作为强制关闭开关。

## 4. 方案比较（已由用户选定 ②）
| | 做法 | 取舍 |
|---|---|---|
| ① 轻修 | poll-first 后再占槽 + 修分片 + 删无效 ZC | 改动小、死锁消除，但每块仍跨线程，性能约等于 Tokio，难超越 |
| **② 正规重构（选定）** | provided buffer ring + multishot recv、连接轮询绑核、批量交接、≥16 KiB 才 SEND_ZC、满了回退 Tokio | 中等改动；结构上消除空闲占槽，有机会超越 Tokio |
| ③ 内核直通 | kTLS + sockmap/splice | 理论最快，但仅适用纯 TLS1.3 VLESS；用户节点（REALITY+Mux/XUDP、VMess WS、hy2）基本不适用 → 否决 |

## 5. 设计
### 5.1 阶段 0：默认关闭（止血，独立提交、可单独发版）
- `Core7UringPool::enabled()` 改为**默认 false**；仅当 `FLIT_ENABLE_URING=1` 且未设置 `FLIT_DISABLE_URING=1` 时启用。
- 启动日志明确打印 `io_uring relay: disabled (default)` / `enabled (FLIT_ENABLE_URING=1)`。
- 该提交单独过 CI 并在 128 回归后，可作为 `0.2.0~alpha.1-5` 发布，使 138 立即脱离死锁风险（是否发布由用户确认）。

### 5.2 接收侧（客户端 → 上游）：provided buffer ring + multishot recv
- 每个 shard 注册一个 buffer group（`io_uring_setup_buf_ring`），缓冲大小 16 KiB；数量 = 预算内计算（默认每 shard 128 个 = 2 MiB/shard，4 shard 共 8 MiB；<1536 MB 机器减半）。
- 每条连接只提交 **一个** multishot recv（`IOSQE_BUFFER_SELECT` + group id）。内核在**有数据时**才从环里取缓冲；空闲连接不占任何缓冲。
- CQE 携带 buffer id（`IORING_CQE_BUFFER_SHIFT`）。shard 把 `(conn_id, buf_id, len)` 交给该连接的 Tokio 任务；任务把数据写入上游 TLS 流后，把 buf_id 归还（归还队列 → shard 线程 `io_uring_buf_ring_add` + `advance`）。数据只在 shard 缓冲 → TLS 加密之间拷贝一次（与 Tokio 路径相同的必要拷贝），去掉现在额外的 `Vec` 复制。
- **公平性**：每连接未归还缓冲上限 K=4；达到上限时该连接的 multishot 由 shard 主动 cancel，待归还到 <K 后重新提交，防止单条大流量连接吃光缓冲。
- **ENOBUFS**：环空时 multishot 以无 `F_MORE` 的 CQE 结束；shard 记录 `pbuf_enobufs` 计数，并在有缓冲归还后对挂起连接重新提交。因为缓冲只被"在途数据"持有，而消费方（写上游 TLS）不依赖环内缓冲，所以不存在循环等待，不会死锁。

### 5.3 发送侧（上游 → 客户端）：聚合 + 条件零拷贝 + 满了回退
- Tokio 任务从上游 TLS 流读取解密数据时，循环读取，直到当前无数据可读或攒满 64 KiB，再整块提交，凑出 ≥16 KiB 的块。
- 每 shard 一个发送 slab：默认 **16 槽 × 64 KiB**（=1 MiB/shard，4 shard 共 **4 MiB**，与接收侧 8 MiB 合计数据缓冲 **12 MiB**，留出 4 MiB 余量给 SQ/CQ 环、buf_ring 描述符与连接元数据，确保总常驻严格 ≤16 MiB；**实施方决定，规划方定**；用 `mmap` 分配、不 `memset`，注册为 fixed buffers 时内核会立即 pin 住该 4 MiB）。
- 块 ≥16 KiB 且 `SO_ZEROCOPY` 可用 → `SEND_ZC` fixed；否则普通 send。
- **满了回退**：若该 shard 无空闲发送槽，本块直接用 Tokio `write_all` 写客户端 socket（计数 `uring_fallback_sends`），**绝不排队等待槽位**。同一连接上的 Tokio 写与 uring 写必须严格串行（同一任务内按顺序 await），保证字节序不乱。

### 5.4 分片与交接
- 连接在中继开始时按原子轮询计数分配 shard（替代 `fd % shards`），整条连接生命周期固定在该 shard。
- 交接：每 shard 一个提交队列（`std::sync::Mutex<VecDeque>` 保留，但**批量**取出）+ eventfd **仅在队列由空变非空时**写一次（`AtomicBool` 去重），一次唤醒处理多个命令。
- 完成通知：接收侧用每连接的 `tokio::sync::mpsc` 通道（容量 = K）承载 `(buf_id,len)`；发送侧保留 per-chunk `oneshot`（聚合后块数显著减少）。

### 5.5 取消、关闭与安全不变式
- 保留现有不变式：shard ring 只在自身 OS 线程访问；在途操作持有 dup 的 `Arc<OwnedFd>`；`SEND_ZC` 槽在主 CQE 与所有 `F_NOTIF` 到齐后才释放。
- 连接结束：取消该连接的 multishot recv，回收其未归还缓冲；半关闭语义与现 `copy_bidirectional_counted` 一致（15 s 半关闭超时保持）。
- 保持 `flit-core/Cargo.toml` 的 `[profile.release] panic = "abort"` 不变，不改全局崩溃语义；pool 提供运行期 `is_available()`（`AtomicBool`），当启动期 ring 初始化失败或任一 shard 线程遇到**非 panic 致命错误**（如不可恢复的 ring syscall 错误）并退出时置为 `false`，`outbound.rs` 在中继入口检查后直接走 Tokio 路径（替代仅在启动期判断 `uring_pool().is_some()` 的做法）。**（实施方决定，规划方定）**

### 5.6 可观测
- 19529 `/stats` 新增（纯用户态，不改 arena ABI）：`uring_enabled`、`uring_shards`、`uring_pbuf_bufs_total`、`uring_pbuf_bufs_inflight`、`uring_pbuf_enobufs`、`uring_fallback_sends`、`uring_active_conns_per_shard`（数组）。保留现有 `uring_zc_*`/`uring_regular_sends`/`uring_rx_bytes`。

## 6. 测试与验收
### 6.1 测试
- CI 可跑（纯逻辑，不触发 io_uring_setup）：轮询分片均衡、发送聚合策略（≥16 KiB 判定、64 KiB 上限）、每连接 K 上限计数、ENOBUFS 重提交状态机、默认关闭开关解析（`FLIT_ENABLE_URING` / `FLIT_DISABLE_URING` 组合）。
- 特权测试（CI `--skip`，在 128 上运行）：现有 3 个 uring 测试 + `copy_bidirectional_uring` 测试 + 新增：①2000 条空闲 keep-alive 连接 + 持续请求不停顿；②人为缩小缓冲环触发 ENOBUFS 后能恢复且字节完整（sha256）；③慢读客户端触发发送回退仍字节完整；④16 MiB 双向 sha256 完整性。
- CI 额外产出 flit-core **测试可执行文件**（`cargo test --no-run` 后上传 artifact），用于在 128 上执行特权测试。

### 6.2 性能门槛（128，同日对照，`FLIT_ENABLE_URING=1` vs 未设置）
- 代理单流、4 流、`wrk` 1000 并发：uring ≥ Tokio，且至少一项 **≥ +5%**；任何一项不得低于 Tokio −3%。
- 并发阶梯 200/400/700/1000/2000/5000：uring 无断崖（每级 rps ≥ 上一级的 70%，且 ≥ 同级 Tokio 的 97%）。
- 峰值内存：uring ≤ Tokio 峰值 + 16 MiB。
- UDP、直连、DNS 指标与 Tokio 持平（±3%，这些路径不走 uring）。
- **未达门槛 → uring 保持默认关闭，不再继续投入优化**（由用户决定是否收尾）。

### 6.3 默认开启
- 门槛通过后，默认开启作为**单独决定**交由用户确认；开启方式为 flit-core 默认启用（`FLIT_DISABLE_URING=1` 仍可强关）。

## 7. 影响文件
- `flit-core/src/datapath/uring_relay.rs`（重写 shard / pool）
- `flit-core/csrc/core7_native.c`（新增 buf ring / multishot recv / buffer 归还 / mmap 发送 slab 接口；去掉整块 memset）
- `flit-core/src/outbound.rs`（`copy_bidirectional_uring` 改用 v2 接口与回退）
- `flit-core/src/main.rs`（启用开关语义、日志、/stats 新字段）
- `.github/workflows/flit-ci.yml`（新增特权测试 skip 项、上传测试可执行文件）
- `scripts/stress/`（并发阶梯与 uring 门槛脚本，复用 `flit-peer-bench.sh`）

## 8. 留给实施者的决定
- 缓冲数量与 K 值可在预算内按实测微调（需在计划/提交中记录）。
- 批量交接的具体数据结构在"无新依赖"前提下自定。
- 并发阶梯脚本是扩展 `flit-peer-bench.sh` 还是新脚本，自定。
