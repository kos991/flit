# Flit 控制面与面板演进路线图

日期：2026-12-24 · 分支：`feat/flit-v0.2-architecture` · 状态：**已喊停 / 界面冻结（2026-12-24 用户确认：不改现有面板 UI，禁止按此前草稿新增界面模块）**

## 范围冻结记录
- 用户于 2026-12-24 明确否定控制面新 UI 预览方案（“还是别改了”）。
- 保持现有 `honk-panel` 界面原样，不再新增自治选路、近期事件、设备暂停、静默热更等前端模块。
- 当前唯一主线：`flit-core` 内核与 `io_uring` v2 数据面（见 [2026-12-24-flit-uring-relay-v2-design.md](2026-12-24-flit-uring-relay-v2-design.md) 与 [2026-12-24-flit-uring-relay-v2-plan.md](../plans/2026-12-24-flit-uring-relay-v2-plan.md)）。
