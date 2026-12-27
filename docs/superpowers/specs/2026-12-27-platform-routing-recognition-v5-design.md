# 设备平台分流与应用识别 V5 全链路重构设计

**日期**：2026-12-27  
**状态**：用户已确认 V5 视觉与交互方案（待确认拟改清单后施工）  
**预览原型**：`device-service-drawer-preview.html` (V5 双向微频谱版)

---

## 1. 背景与目标

现行单设备分流存在三层断层：
1. **分流目录过窄**：`honk-panel/src/serviceRouting.js` 仅硬编码 4 类 28 项，而实机 `/var/lib/flit/geosite.dat` 已内置 **1,568 个标签**、`geoip.dat` 内置 **260 个标签**。
2. **三份名单割裂**：`flit-core/src/fingerprint.rs`、`flit/src/panel/sysapi/app_fp.rs`、`serviceRouting.js` 各自手写一份表；Steam/PSN/Xbox/Nintendo/Apple/Microsoft/Cloudflare/B站 等虽已识别，但无 `service_key` 无法直接控出口；且 `hinet.net` 被误归为巴哈姆特。
3. **缺少聚合全包、自定义逃生口与精致抽屉交互**：前端正则 `/^geosite:[\w@.-]+$/` 拒掉了后端原生支持的 `!`（如 `category-ai-!cn`）及 `suffix:` 自定义域名；旧抽屉 2 列大下拉框拉得过长且缺乏实时微频谱反馈。

**目标**：一次性打通「后端统一应用识别 + 1,568 全量 Geosite 标签接口 + 前端 8 大类 112 核验目录与 V5 双向微频谱极简抽屉」。

---

## 2. 三层架构设计

### 2.1 共享 Rust 目录与 Geosite 扫描（`crates/flit-config/src/app_catalog.rs`）
`flit` 与 `flit-core` 均已依赖 `flit-config`，将共享识别表与零依赖 `geosite.dat` 标签扫描收口至 `flit_config::app_catalog`：
- `AppMatch { app_id, app_name, category, service_key }`
- `classify_domain(domain: &str) -> Option<AppMatch>`：统一覆盖 8 大类 ~103 个细分平台及常用国内 App（微信/QQ → `service_key: Some("tencent")`，淘宝/支付宝 → `Some("alibaba")`，抖音/B站/小红书/京东/拼多多/美团/知乎/爱奇艺/网易云/百度/快手/飞书/钉钉/高德等）；**移除 `hinet.net` 误判巴哈姆特**。
- `service_key_for_app_id(app_id: &str) -> Option<&'static str>`：保证任意已识别高频平台均自带可分流 `service_key`。
- `list_geosite_tags(path: &Path) -> Result<Vec<GeositeTagInfo>>`：零依赖 protobuf 扫描 `/var/lib/flit/geosite.dat`，返回按名称排序的 `{ tag, count }` 列表。
- `flit-core/src/fingerprint.rs` 与 `flit/src/panel/sysapi/app_fp.rs` 均直接委托 `flit_config::app_catalog`，彻底消除双份漂移。
- `app_fp.rs` 的 `DeviceAppEntry` 增量补充 `upload_bytes`、`download_bytes`（保留 `bytes` 兼容），供前端计算每应用双向实时速率。

### 2.2 控制面只读 Geodata 标签接口（`flit/src/panel.rs` + `flit/src/panel/sysapi.rs`）
- 新增鉴权只读接口 `GET /sys/geodata/tags`：
  - 支持环境变量 `FLIT_GEOSITE_PATH` 覆盖路径（默认 `/var/lib/flit/geosite.dat`）。
  - `SysState` 内按文件 `(len, mtime)` 内存缓存，热请求零磁盘 IO。
  - 返回 JSON：`{ "total": 1568, "tags": [{ "tag": "oracle", "count": 19 }, ...] }`。
  - 规则文件缺失或未就绪时优雅降级返回 `{ "total": 0, "tags": [] }`（不报错阻塞前端）。

### 2.3 前端目录、规则引擎与 V5 抽屉（`honk-panel`）

#### A. 8 大类 · 112 核验项（全部核验自 128 实机 `/var/lib/flit/geosite.dat`）
| 分类 (`key`) | 聚合全包 (`aggregate: true`) | 细分单品明细（括号内为 `+GeoIP` / 双标签） | 数量 |
| :--- | :--- | :--- | :---: |
| **流媒体** (`media`) | `category-emby` (83), `category-porn` (6661) | YouTube, Netflix(`+geoip:netflix`), Disney+, Spotify, TikTok, 巴哈姆特, HBO Max, Viu, TVB, Now TV, Prime Video, Twitch, Hulu, Abema, DMM, Niconico, Pixiv, Plex | 20 |
| **AI** (`ai`) | `category-ai-!cn` (228) | ChatGPT(`openai`), Claude(`anthropic`), Gemini(`google-gemini`), Grok(`xai`), Perplexity, Cursor, Copilot(`github-copilot`), Poe, Windsurf, DeepSeek, Manus, ElevenLabs | 13 |
| **社交** (`social`) | — | Telegram(`+geoip:telegram`), X(`+geoip:twitter`), Discord, WhatsApp, Instagram, Facebook(`+geoip:facebook`), Reddit, LINE, Threads, Bluesky, Signal, LinkedIn, Pinterest, Slack | 14 |
| **游戏** (`game`) | `category-games-!cn` (887) | Steam, PlayStation(`playstation`+`sony`), Xbox, Nintendo, Epic(`epicgames`), Riot, Blizzard, EA, Ubisoft, Roblox, HoYoverse, Supercell | 13 |
| **开发** (`dev`) | `category-dev` (701) | GitHub, Google(`+geoip:google`), Docker, Hugging Face, Cloudflare(`+geoip:cloudflare`), AWS, Azure, Vercel, GitLab, JetBrains, npm(`npmjs`), Tailscale | 13 |
| **办公** (`office`) | — | Apple, iCloud, Microsoft, OneDrive, Notion, Figma, Dropbox, Adobe, Canva, Bitwarden | 10 |
| **金融** (`finance`) | `category-cryptocurrency` (247), `category-scholar-!cn` (466) | Binance, OKX, Bybit, PayPal, Stripe, Wise, Amazon, eBay, Shopee, Airbnb, Speedtest(`category-speedtest`), Bloomberg | 14 |
| **国内** (`cn`) | `cn` (109489) | 腾讯/微信(`tencent`), 阿里/淘宝(`alibaba`), 抖音(`douyin`), B站(`bilibili`), 小红书(`xiaohongshu`), 京东(`jd`), 拼多多(`pinduoduo`), 美团(`meituan`), 知乎(`zhihu`), 爱奇艺(`iqiyi`), 网易云(`netease`), 百度(`baidu`), 快手(`kuaishou`), 飞书(`feishu`) | 15 |

#### B. 规则解析与编辑增强（`honk-panel/src/serviceRouting.js`）
- `parseDeviceRule(expr)`：
  - 允许 `geosite:` 标签包含 `!`（`/^geosite:[\w@.!:-]+$/`），支持 `category-ai-!cn`、`category-games-!cn`、`category-scholar-!cn`。
  - 支持 `suffix:<domain>`（`/^suffix:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i`），返回 `suffixes: [...]`；继续拒绝裸 `domain(google.com)` 或非法复合表达式。
- `updateDeviceService`：支持 `extraGeosites`（如 PlayStation 同时读写 `playstation` + `sony`）及 `geoip`（6 项双栈兜底）。
- 新增 `extractDeviceCustomRules(rules, targetOrId)` 与 `updateDeviceCustomRule(rules, targetOrId, { type, value }, outbound)`：
  - 统一管理“不在 112 预设里的任意 `geosite:<tag>`”与“自定义 `suffix:<domain>`”规则，原子写入并维持 `base` 规则在后与保护规则置顶。

#### C. 图标与 V5 交互规范（`ServiceIcon.vue` + `DeviceServiceDrawer.vue` + `Rules.vue`）
- **原厂图标 + 光学统一封装**：保留 `ServiceIcon.vue` 全部 35 个原厂图标，补充核心新大牌圆角全彩 SVG（Twitch / Prime / Hulu / Pixiv / Plex / Emby / 18+ / PlayStation / Xbox / Nintendo / Microsoft / AWS / Notion / Figma / Binance / OKX / 小红书 / 京东；`tencent` 复用 `wechat`、`alibaba` 复用 `taobao`），其余长尾自动渲染品牌色首字母微标，零缺失/空白图标。
- **V5 视觉与交互红线（用户已确认）**：
  - 去除冗余嵌套边框与彩色药丸，回归 Flit Astryx 深色层次；
  - 顶部「正在访问」6 列 **22px 原厂图标 Dock + 12 柱双向极细微频谱 SVG（上蓝 `#4f8ef7` ↑ / 下绿 `#34c759` ↓）**，禁止在图标下堆荧光绿速率文字；悬停任意图标时顶部右侧平滑显示精确 `↑ 上行 / ↓ 下行`；
  - Raycast 一体式命令搜索栏（跨 8 类搜 112 预设 + 联想 `/sys/geodata/tags` 全量 1,568 标签 + 输域名回车添加 `suffix:`）+ 嵌入式 `已配 N` 切换；
  - 8 等分单行无框下划线分类 Tab（零裁切）；
  - 聚合全包轻条 + `整组 ▾` + **5 列 20px 原厂图标墙**（活跃应用带 8 柱微频谱）+ 点击就地弹出磨砂玻璃上下文出口菜单（`Esc` / 点击外部关闭）；
  - 底部 26px 状态封口栏。

---

## 3. 禁止项与兼容约束
- 不改动现有全局场景规则、不改动保护规则置顶顺序（`enforceProtectionRuleOrder`）、不破坏已有 `.dae` 配置向后兼容。
- 不触碰未跟踪文件 `scripts/stress/flit-loss-bench.sh`。
- 前端禁止外部 CDN 图标请求（全部本地内联 data URI / SVG）。
