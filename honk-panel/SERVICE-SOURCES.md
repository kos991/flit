# 流媒体标签与验证记录

服务清单位于 `src/serviceRouting.js`，添加表单、设备编辑及新建全局流媒体规则均从该清单生成。既有全局场景保留原表达式识别，不在加载页面时迁移或改写网关配置。

## 标签依据

核验日期：2026-11-11。来源为 geosite 上游项目 v2fly/domain-list-community，固定提交 `2b7ae3222f79e58e323a6b1c30c6618821068963`。不是通过平台名称猜测标签。

| 展示名称 | geosite 标签 | 上游文件与范围 |
| --- | --- | --- |
| 巴哈姆特动画疯 | `bahamut` | [data/bahamut](https://github.com/v2fly/domain-list-community/blob/2b7ae3222f79e58e323a6b1c30c6618821068963/data/bahamut)，包含 gamer.com.tw、bahamut.com.tw 及动画 CDN；范围包括巴哈姆特主站 |
| HBO / Max | `hbo` | [data/hbo](https://github.com/v2fly/domain-list-community/blob/2b7ae3222f79e58e323a6b1c30c6618821068963/data/hbo)，包含 max.com、hbomax.com、hbogoasia.hk 等 |
| Viu | `viu` | [data/viu](https://github.com/v2fly/domain-list-community/blob/2b7ae3222f79e58e323a6b1c30c6618821068963/data/viu)，包含 viu.com、viu.tv 及 CDN |
| myTV SUPER / TVB | `tvb` | [data/tvb](https://github.com/v2fly/domain-list-community/blob/2b7ae3222f79e58e323a6b1c30c6618821068963/data/tvb) 包含 `include:mytvsuper`；[data/mytvsuper](https://github.com/v2fly/domain-list-community/blob/2b7ae3222f79e58e323a6b1c30c6618821068963/data/mytvsuper) 包含 mytvsuper.com；TVB 标签范围更广 |
| Now E / Now TV | `now` | [data/now](https://github.com/v2fly/domain-list-community/blob/2b7ae3222f79e58e323a6b1c30c6618821068963/data/now)，包含 nowe.com、nowe.hk、now.com、now-tv.com；`nowe` 文件返回 404，未使用 |

这些证据证明上游标签存在，不证明网关当前 geosite.dat 的版本或平台区域解锁效果。保存操作必须等 operation 成功；失败、取消、超时或缺少 operation ID 都不显示成功。

## 规则行为

- 全局场景只识别不含 MAC 的完整表达式，允许无语义差异的空白，不使用子串匹配。
- 修改设备服务时，只拆分完整 `mac(...) && domain(geosite:..., geosite:...)` 规则，保留全部标签（包括未知服务）、出口及 must 标记。页面加载不写入迁移。
- 修改或取消单个服务不会删除其它服务；设备基础规则排在服务规则后面。
- 含额外条件、否定或多 MAC 的规则不被简化为单设备规则，保留在自定义视图处理。
- 重复添加已配置设备会提示使用列表编辑，避免添加表单覆盖原有组合规则。
- 不修改真实设备名称或路由数据。设备本地备注仅在保存成功后更新。

## 验证与限制

- `node --test tests/serviceRouting.test.js`：7 项通过，覆盖精确匹配、组合拆分、修改/取消隔离、基础规则顺序、复杂条件保留、共享清单和异步失败。
- `node tests/rules-ui.mjs`：使用隔离 Chrome 与完全拦截的模拟 API，验证添加与编辑均有 11 个相同服务，设备条件不激活全局场景，保存失败不显示成功；1440、768、390 像素宽度下页面无横向溢出，细分按钮宽度至少 88px 且 nowrap。浏览器退出时清理隔离会话。
- `npm test`：11 项中 10 项通过；既有 `nodePresentation.test.js` 的未知节点地理推断断言失败。相关节点展示代码未在本次修改。
- `npm run build`：通过。
- 线上只读访问 `http://192.168.0.142:9527` 可达，但重定向登录页，无法验证认证后的规则界面。
- 未部署：Alma remote hosts 和 secret 列表均为空，用户 SSH 目录仅有 known_hosts，没有 SSH 配置或密钥，ssh-agent 不可用。未读取聊天中的凭据或尝试明文密码。

## 真实网关复核（2026-11-11，续次发布检查）

- 真实面板认证成功；网关为 `honk v0.1.0-beta.5`，revision `88d470c662e0`。
- 从网关读取全部 6 个配置源，将原配置与仅存在于验证请求中的候选规则提交至 `/api/v1/config/validate`，`mode: full`。原配置、五标签组合，以及 `bahamut`、`hbo`、`viu`、`tvb`、`now` 分别验证均返回 `valid: true`；新增规则验证的 `diagnostics` 均为空。所有响应 generation_id 相同。没有调用配置应用、配置写入或设备修改接口；不证明地区解锁效果。
- 线上 `/ui/` 当前引用 `index-BW8sFTr-.js`、`index-CEfeLMfB.css`；本地现有 dist 引用 `index-WIgByqBO.js`、`index-D0Np3XVd.css`，当前构建尚未上线。
- 线上认证后的 `#/rules` 已用隔离浏览器进行只读检查；认证存储以页面内存替代 localStorage，关闭后清理会话。规则页加载成功，无 pageerror，无配置写请求。当前可见服务包括 Netflix、Disney+、YouTube；未对旧版页面的隐藏表单作完整验收，不能声称新版 UI 已验证。
- 网关静态目录由 `config.d/api.dae` 指定为 `/var/lib/honk/ui`。项目未发现该面板部署脚本；已公布 capabilities 未提供静态文件发布能力，探测的 UI/static/upload API 返回 404。SSH 目录仅 known_hosts，默认本机用户的 BatchMode SSH 认证失败；此结果不代表其它独立 SSH 账号不可用。
- 发布仍受阻：需要目标主机独立 SSH 用户及凭据（并有备份、替换上述 UI 目录的权限），或已有可用的部署通道。未将面板账号用作 SSH 账号，也未尝试 root 密码。没有部署或改动功能代码。
- 凭据处理偏差：早期工具调用文本曾包含明文凭据，未满足无日志要求；未写入项目源码或文件，后续改为进程内从原消息提取，报告不保留凭据。无法据此声称此前工具记录已清除。

## 实际发布（2026-11-11 16:05 UTC）

- 已从当前线程用户消息在进程内提取 SSH 凭据，成功以 root 连接 192.168.0.142；本次未回显或将凭据写入文件、命令参数。
- 已发布现有 dist 的 3 个文件至 `/var/lib/honk/ui`，先上传并核验静态资源，最后通过 SFTP POSIX rename 原子替换 `index.html`。
- 完整旧版备份：`/var/lib/honk/ui-backup-20261111T160532Z`；保留旧资源及旧入口 `/ui/index-rollback-20261111T160532Z.html`。
- SFTP 回读全部 3 文件与本地逐字节一致；HTTP 回读也逐字节一致，SHA-256：
  - `index.html`：`76638d824b8c3a93c3593d4f303235ba5a96a894ebd184a14afa97da94683e9c`
  - `assets/index-D0Np3XVd.css`：`8fa931a169a7aedfb1ffb0fa1247964f6cf4ee0773daeacfe1f1fecfec050b41`
  - `assets/index-WIgByqBO.js`：`fd8a4ae027946d1033777be0bc6e5e09da52aef6bec716f966a40bc22f8130a0`
- 认证后的线上 `http://192.168.0.142:9527/ui/#/rules` 验收通过。侧栏浏览器调用超时，改用隔离 Chrome；凭据从线程消息仅在进程内提取，token 通过内存版 localStorage 注入，浏览器已关闭并清理隔离会话。
- 展开真实设备的编辑细分、打开添加弹窗（不提交），两处均显示相同 11 项：Disney+、Netflix、YouTube、Spotify、巴哈姆特动画疯、HBO / Max、Viu、myTV SUPER / TVB、Now E / Now TV、OpenAI (ChatGPT)、Claude (Anthropic)。
- 多视口实际 DOM 测量：

  | 视口宽度 | 页面 scrollWidth | 弹窗左右边界 | 主内容宽度 / max-width | 细分按钮宽度 / white-space |
  | --- | --- | --- | --- | --- |
  | 1440 | 1440 | 410 / 1030 | 1344 / none | 88 / nowrap |
  | 768 | 768 | 74 / 694 | 728 / none | 88 / nowrap |
  | 390 | 390 | 14 / 380.59375 | 358 / none | 88 / nowrap |

- 浏览器响应记录确认实际加载 `index-WIgByqBO.js` 与 `index-D0Np3XVd.css`，对这些 URL 的 HTTP 回读与本地构建逐字节一致，散列如上；页面脚本错误 0。浏览器启用非 GET/HEAD/OPTIONS 请求拦截，实际触发业务写请求 0；未保存设备、规则或路由，未调用配置应用接口。
- 回滚入口 HTTP 返回内容的 SHA-256 为 `0c2785d435fde66e9f68b5100380965419d13f1e2a3b7304ba2d4119dd1be587`，与部署前原 index 一致；旧 JS `index-BW8sFTr-.js`、CSS `index-CEfeLMfB.css` 均返回 200。可访问 `/ui/index-rollback-20261111T160532Z.html#/rules` 使用旧界面。需要将默认入口恢复旧版时，在主机执行 `cp /var/lib/honk/ui-backup-20261111T160532Z/index.html /var/lib/honk/ui/index.html.restore && mv -f /var/lib/honk/ui/index.html.restore /var/lib/honk/ui/index.html`；该回滚命令仅记录，未执行。
- 本次重跑 `npm test`：11 项中 10 项通过，服务路由 7 项全部通过；既有未知节点地理推断测试仍失败（期望 null，实际返回香港住宅元数据），未修改相关功能。发布使用现有 dist，未重新构建。
- 本次发布与线上只读验收完成。此前“未部署/发布受阻”段落为历史记录，已被本次结果取代。上述检查不证明各平台地区解锁效果。

运行页面测试前，先启动 `npm run dev -- --host 127.0.0.1`（端口 5199）。此测试沿用现有测试的 Windows Chrome 路径。
