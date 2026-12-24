# Flit 控制面与面板演进路线图

日期：2026-12-24 · 分支：`feat/flit-v0.2-architecture` · 状态：**4 页签控制面草稿保持冻结；用户新增批准「终端设备列表 Layout 1B + 双向流量冲击」**

## 范围冻结记录
- 用户于 2026-12-24 明确否定原 4 页签控制面新 UI 预览方案（“还是别改了”）。
- 继续冻结自治选路、近期事件、设备暂停、静默热更等前端模块，不再新增这些界面。

## 2026-12-24 用户确认：终端设备列表 Layout 1B + 双向流量冲击改造
- 用户于 2026-12-24 在交互式预览后明确确认 `1B 2可以`：
  - **布局 `1B`**：保留 [Rules.vue](file:///d:/项目工程/flit/honk-panel/src/views/Rules.vue) 现有的「已配置专属分流设备 / 局域网在线终端」上下分栏，两栏统一升级为 5 列对齐终端表（`终端设备 | IP / MAC | 代理出口 | 实时速率 | 累计流量`）。
  - **去掉无法实测的列**：Flit 作为独立 Debian 网关无法采集 AP 无线 `dBm` 或交换口协商速率，明确不展示 `接入上联` / `信号体验` 列。
  - **双向流量冲击**：行内与抽屉顶部采用中心基线镜像脉冲柱（上半轴 `#3b82f6` 蓝柱 `↑` 上行、下半轴 `#22c55e` 绿柱 `↓` 下行，行内 28 根、抽屉 36 根，非线性峰值缩放），终端页可见时 `1.5s` 轻量采样。
  - **底层真实计数**：在 [core7.bpf.c](file:///d:/项目工程/flit/flit-core/ebpf/core7.bpf.c) 新增独立无锁 `BPF_MAP_TYPE_LRU_PERCPU_HASH` 表 `flit_lan_traffic`（512 槽，不动 `bpf_arena` ABI v7）覆盖 `single_arm` / `dual_arm` 直连与代理双向字节，并叠加 [connections.rs](file:///d:/项目工程/flit/flit-core/src/connections.rs) 用户态单调计数兜底，通过 `GET /api/v1/devices/traffic` 与 `/sys/trace/devices` 暴露。
  - 对应实施计划：[2026-12-24-flit-terminal-impulse-plan.md](../plans/2026-12-24-flit-terminal-impulse-plan.md)。
- 并行内核主线：`flit-core` `io_uring` v2 数据面（见 [2026-12-24-flit-uring-relay-v2-design.md](2026-12-24-flit-uring-relay-v2-design.md) 与 [2026-12-24-flit-uring-relay-v2-plan.md](../plans/2026-12-24-flit-uring-relay-v2-plan.md)）。
