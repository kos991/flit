# Flit 控制面与面板演进路线图（吸收自 homelab-os 工程理念）

日期：2026-12-24 · 分支：`feat/flit-v0.2-architecture` · 状态：**待用户审阅预览页面确认后排期（P0.5 → P1 → P2），不影响内核 `io_uring` v2 推进**

> 说明：仅借鉴 `imetn/homelab-os` 的控制面工程思路与交互纪律，零代码拷贝；`flit-core` 内核与 `io_uring` v2 完全按 [2026-12-24-flit-uring-relay-v2-design.md](2026-12-24-flit-uring-relay-v2-design.md) 推进。

## 吸收项清单（零热路径开销）

| 编号 | 能力 | 落地方案 | 阶段 |
|---|---|---|---|
| ① | 控制面 cgroup v2 硬围栏 + 按需高频采样 | `flit-panel` 与重任务（规则编译、测速、升级下载）挂低权重 cgroup（`cpu.weight=25` / `memory.high=384 MiB` / `memory.oom.group=1`）；无活跃 SSE 客户端时停高频 `/stats` 轮询 | P0.5 |
| ② | 遥测诚实护栏 + 静默热更 | 未测指标一律显示 `—`（禁裸 `0`）；CI 增加防退化检查；前端回到前台检测静态资源 hash 变更，空闲时无感刷新（编辑/倒计时确认中不打断） | P0.5 |
| ③ | 统一事件「时光机」 | 复用 `ControlStore` SQLite WAL，聚合出口切换/降级、配置变更与回滚、固件升级、组件自愈、设备管控为单一事件流 | P1 |
| ④ | 两级有预算自治选路 | 平时零流量靠 `sockops` 重传感知劣化并切走；冷却后仅用 `128 KiB 预热 + 512 KiB 计时 = 640 KiB` 探针做恢复复验，配单节点 ≤ 1.5 GB/月、全局 ≤ 4.0 GB/月硬预算与双阈值迟滞（`自动接管 / 仅演练 / 暂停`） | P1 |
| ⑤ | 极简「暂停上网」+ 防自锁 | 复用 `bpf_arena` 设备策略槽位直拦（零 `nftables` 规则膨胀），自动保护当前登录管理终端 IP/MAC，提供「一键全解除」 | P2 |

## 明确非目标（不建议）
- 不做 NAS / All-in-One 杂糅（磁盘 SMART、网盘、Samba、Docker 管理、风扇调速、Home Assistant 联动）。
- 不引入重度视觉特效（3D 机箱、户型图 Wi-Fi 绘测、`liquid-glass` 折射渲染）。
- 不做复杂策略矩阵（每周排期表、每日配额、Zone 区域防火墙矩阵、SSH 连 AP 抓无线数据）。
- 不改动 `honk-core/crates/**` 与 `oxidns` 源码。

## 下一步
- 用户审阅交互预览页后决定保留项与先后顺序，再为确认项单独写 spec 与计划。
