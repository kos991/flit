# 平台分流与应用识别 V5 全链路重构实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将 Flit 的单设备应用识别与平台分流全链路重构为共享 8 大类 112 核验目录 + 1,568 全量 `geosite` 标签联想 API + 自定义域名后缀 + V5 双向微频谱极简原厂图标抽屉。

**Architecture:** 在 `crates/flit-config` 中新增零依赖 `app_catalog` 模块作为 Rust 唯一识别源与 `geosite.dat` 标签扫描器，`flit-core/src/fingerprint.rs` 与 `flit/src/panel/sysapi/app_fp.rs` 共同委托调用；控制面新增 `GET /sys/geodata/tags` 缓存只读接口并在 `DeviceAppEntry` 中透出 `upload_bytes` / `download_bytes`；前端 `serviceRouting.js` 扩展至 8 类 112 项与自定义 `geosite:`/`suffix:` 规则读写，`DeviceServiceDrawer.vue` 与 `ServiceIcon.vue` 按已批准的 V5 原型实现。

**Tech Stack:** Rust (`flit-config`, `flit-core`, `flit` / Axum), Vue 3 + Vite (`honk-panel`), `node:test`, `cargo test`.

**Spec:** `docs/superpowers/specs/2026-12-27-platform-routing-recognition-v5-design.md`

## Global Constraints
- 112 项预设的所有 `geosite:` 标签与 6 项 `geoip:` 标签必须与 128 实机 `/var/lib/flit/geosite.dat` / `geoip.dat` 核验结果完全一致，禁止臆造标签。
- 维持 `.dae` 向后兼容：已有 `mac(...) && domain(geosite:...)`、`dip(geoip:...)`、`enforceProtectionRuleOrder` 行为不可回归；自定义规则新增支持 `geosite:`（含 `!`）与 `suffix:`，继续拒绝裸 `domain(google.com)` 与不支持的复合表达式。
- 禁止外部 CDN 图标请求；`ServiceIcon.vue` 必须对任意 `name` 返回有效图标或优雅品牌徽章，绝不渲染破图。
- 严格遵守 V5 视觉红线：20–22px 原厂图标、双向微频谱替代图标下荧光绿速率字、单行 8 分类无框下划线、磨砂上下文浮选菜单、不拉长抽屉。
- 不触碰 `scripts/stress/flit-loss-bench.sh`。

## Review Focus
- `geosite:category-ai-!cn` 等含 `!` 标签在前端 `parseDeviceRule`、`splitDeviceRules`、`updateDeviceService`、`.dae` 序列化与 `honk-config` 解析往返一致，不被误判为非设备规则。
- `mac(...) && domain(geosite:playstation, geosite:sony)` 多标签服务（PlayStation）在读取、改出口、取消、批量操作时不会残留孤儿 `sony` 规则。
- `mac(...) && domain(suffix:emby.myhome.com)` 与未在 112 目录中的 `mac(...) && domain(geosite:oracle)` 在 `Rules.vue` 中归入 `customRules`（不吞掉、不污染 `base` 规则，更新/删除时保留同设备其他规则）。
- `/var/lib/flit/geosite.dat` 缺失、损坏或截断时，`list_geosite_tags` 与 `GET /sys/geodata/tags` 优雅降级返回空列表或错误，绝不 panic。
- 多设备高频轮询下，前端每应用双向速率采样正确处理连接关闭导致的字节计数归零/重置（不出现负速率或 NaN）。

---

### Task 1: 共享 `flit_config::app_catalog`（统一域名识别 + `geosite.dat` 标签扫描）

**Files:**
- Create: `crates/flit-config/src/app_catalog.rs`
- Modify: `crates/flit-config/src/lib.rs`
- Modify: `flit-core/src/fingerprint.rs`
- Modify: `flit/src/panel/sysapi/app_fp.rs`

**Interfaces:**
- Produces in `flit_config::app_catalog`:
  - `pub struct AppMatch { pub app_id: &'static str, pub app_name: &'static str, pub category: &'static str, pub service_key: Option<&'static str> }`
  - `pub struct GeositeTagInfo { pub tag: String, pub count: u32 }`
  - `pub fn classify_domain(domain: &str) -> Option<AppMatch>`
  - `pub fn service_key_for_app_id(app_id: &str) -> Option<&'static str>`
  - `pub fn list_geosite_tags(path: &Path) -> anyhow::Result<Vec<GeositeTagInfo>>`
- Modifies `flit/src/panel/sysapi/app_fp.rs`:
  - `DeviceAppEntry` adds `pub(super) upload_bytes: u64` and `pub(super) download_bytes: u64` (additive, keeps `bytes`).

- [ ] **Step 1: Write unit tests in `crates/flit-config/src/app_catalog.rs`** covering newly added categories (Steam/PSN/Xbox/Nintendo/Twitch/Prime/Copilot/Binance/OKX/Notion/Figma/AWS/Cloudflare/小红书/京东/飞书/微信→`tencent`/淘宝→`alibaba`), `hinet.net` returning `None` (no Bahamut false positive), and `list_geosite_tags` parsing synthetic protobuf bytes + truncated/empty resilience.
- [ ] **Step 2: Export `pub mod app_catalog;` in `crates/flit-config/src/lib.rs` and run `cargo test -p flit-config`** to verify green.
- [ ] **Step 3: Delegate `flit-core/src/fingerprint.rs::classify_domain` and `flit/src/panel/sysapi/app_fp.rs::{classify_domain, service_key_for_app_id}`** to `flit_config::app_catalog`, add `upload_bytes` / `download_bytes` accumulation in `app_fp.rs`, and update/extend tests in both crates.
- [ ] **Step 4: Run `cargo test --manifest-path flit-core/Cargo.toml fingerprint` & `cargo test --manifest-path flit/Cargo.toml app_fp`** and verify 100% pass.

---

### Task 2: 控制面只读接口 `GET /sys/geodata/tags`

**Files:**
- Modify: `flit/src/panel/sysapi.rs`
- Modify: `flit/src/panel.rs`

**Interfaces:**
- Produces HTTP endpoint `GET /sys/geodata/tags` (authenticated under `/sys/*` middleware) returning `{ "total": usize, "tags": [{ "tag": String, "count": u32 }] }`, cached by `(len, modified)` in `SysState`.

- [ ] **Step 1: Write unit/handler test in `flit/src/panel/sysapi.rs`** using a temp synthetic `geosite.dat` and missing-file fallback.
- [ ] **Step 2: Add `geosite_tags_cache` to `SysState`, implement `pub(super) async fn geodata_tags(State(panel): State<Panel>) -> Response`**, and mount `.route("/sys/geodata/tags", get(sysapi::geodata_tags))` in `flit/src/panel.rs`.
- [ ] **Step 3: Run `cargo test --manifest-path flit/Cargo.toml geodata_tags`** to verify green.

---

### Task 3: 前端 8 大类 112 项目录与规则引擎升级（`serviceRouting.js` + `sys.js` + `SERVICE-SOURCES.md`）

**Files:**
- Modify: `honk-panel/src/serviceRouting.js`
- Modify: `honk-panel/src/api/sys.js`
- Modify: `honk-panel/tests/serviceRouting.test.js`
- Modify: `honk-panel/SERVICE-SOURCES.md`

**Interfaces:**
- `serviceGroups`: 8 groups (`media`, `ai`, `social`, `game`, `dev`, `office`, `finance`, `cn`) with `{ key, label, drawerTitle, modalTitle }`.
- `granularServices`: 112 verified entries with `{ key, name, shortName, group, geosite, extraGeosites?, geoip?, aggregate?, countHint? }`.
- `parseDeviceRule(expr)` returns `{ mac|ip, tags, geoips, suffixes }` (allows `!` in `geosite:` and `suffix:<domain>`).
- `extractDeviceCustomRules(rules, targetOrId)` -> `[{ id, type: 'geosite'|'suffix', value, outbound }]`.
- `updateDeviceCustomRule(rules, targetOrId, { type, value }, outbound)` -> updated rule array preserving order & protection rules.
- `getGeodataTags()` in `honk-panel/src/api/sys.js` calling `GET /sys/geodata/tags`.

- [ ] **Step 1: Update & expand `honk-panel/tests/serviceRouting.test.js`** (TDD: assert 8 groups, 112 entries, `!` tags like `category-ai-!cn`, `suffix:` custom domain parsing/writing, `playstation` dual-tag `extraGeosites: ['sony']`, 6 `geoip` bindings, `extractDeviceCustomRules` & `updateDeviceCustomRule`, rejection of bare `domain(google.com)`).
- [ ] **Step 2: Run `npm --prefix honk-panel test`** to verify new tests fail before implementation.
- [ ] **Step 3: Implement `serviceRouting.js`, `getGeodataTags` in `sys.js`, and update `SERVICE-SOURCES.md`**.
- [ ] **Step 4: Run `npm --prefix honk-panel test`** and verify 100% pass.

---

### Task 4: 原厂图标扩充 + V5 极简微频谱抽屉实现（`ServiceIcon.vue` + `appTelemetry.js` + `DeviceServiceDrawer.vue` + `Rules.vue`）

**Files:**
- Modify: `honk-panel/src/components/ServiceIcon.vue`
- Modify: `honk-panel/src/appTelemetry.js`
- Modify: `honk-panel/src/components/DeviceServiceDrawer.vue`
- Modify: `honk-panel/src/views/Rules.vue`
- Modify: `honk-panel/tests/rules-ui.mjs` (update service count assertion if applicable)

**Interfaces:**
- `ServiceIcon.vue`: keeps all 35 existing official icons, adds flagship full-color SVGs + brand color monogram fallback so every platform in the 112 catalog renders crisply with `20px`/`22px` optical-ring styling.
- `DeviceServiceDrawer.vue`:
  - Props: adds `customRules: Array` and `appWaves: Object` (per-app `{ upBps, downBps, histU, histD }`) and `geodataTags: Array` (loaded once via `getGeodataTags()`).
  - Emits: keeps `close`, `rename`, `set-service`, `set-group`, `clear-all-services`, `remove-device`; adds `set-custom-rule` (`{ device, type, value, outbound }`) and `clear-all-custom`.
  - Layout: implements approved V5 spec (6-col live icon dock + bi-directional blue/green micro-spectrum + hover readout, Raycast search + 1,568 geosite autocomplete + `已配 N` toggle, 8 equal-width underline tabs, inline aggregate + `整组 ▾`, 5-col 20px icon wall, frosted contextual outbound popover, 26px status footer).
- `Rules.vue`: tracks per-app `upload_bytes` / `download_bytes` deltas to build `appWaves` per device (handling counter resets cleanly), passes `customRules` & `geodataTags` to `DeviceServiceDrawer`, and wires `@set-custom-rule`.

- [ ] **Step 1: Expand `ServiceIcon.vue` and `appTelemetry.js`** (adding brand colors, `KNOWN_ICON_KEYS`, per-app wave helper `sampleAppWaves`, and unit test for `sampleAppWaves` counter-reset safety in `honk-panel/tests/`).
- [ ] **Step 2: Implement V5 `DeviceServiceDrawer.vue` and wire `Rules.vue`** (`customRules`, `appWaves`, `geodataTags`, `@set-custom-rule`).
- [ ] **Step 3: Run `npm --prefix honk-panel test` and `npm --prefix honk-panel run build`** to confirm zero build/test errors.

---

### Task 5: 全量验证与回归测试

- [ ] Run `cargo test --manifest-path crates/flit-config/Cargo.toml`
- [ ] Run `cargo test --manifest-path flit-core/Cargo.toml` (or targeted tests on Windows if Linux-only eBPF targets exist; verify exact compilation cleanly)
- [ ] Run `cargo test --manifest-path flit/Cargo.toml`
- [ ] Run `npm --prefix honk-panel test` and `npm --prefix honk-panel run build`
- [ ] Review `git status` and `git diff --stat` before reporting completion.
