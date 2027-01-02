// Edit only existing, unambiguous scalar fields; never render raw configuration.
export const settingFields = [
  { key: 'log_level', label: '日志级别', description: '控制日志详细程度；日常使用建议选择信息。', options: ['trace', 'debug', 'info', 'warn', 'error', 'fatal', 'panic'] },
  { key: 'dial_mode', label: '拨号模式', description: '决定使用 IP 还是域名建立出站连接。', options: ['ip', 'domain', 'domain+', 'domain++'] },
  { key: 'tproxy_port', label: '透明代理端口', description: '接收透明代理流量的本地监听端口。', number: true, min: 1, max: 65535 },
  { key: 'allow_insecure', label: '跳过 TLS 证书验证', description: '仅用于不可信证书场景；开启会降低连接安全性。', boolean: true, options: ['false', 'true'] },
  { key: 'auto_config_kernel_parameter', label: '自动配置内核参数', description: '由服务调整透明代理所需的系统网络参数。', boolean: true, options: ['false', 'true'] },
  { key: 'preconnect_node_count', label: '节点预连接数', description: '预先建立并保持空闲连接池的节点数量，降低首包握手延迟。', number: true, min: 0, max: 1024 },
  { key: 'udp_warm_node_count', label: 'UDP 预热节点数', description: '提前预热 UDP 通道的节点数量，优化游戏与实时通信首包体验。', number: true, min: 0, max: 256 },
  { key: 'mux_warm_carriers', label: 'Mux 热载体数', description: 'VMess / VLESS Mux.Cool 常驻预热载体连接数（1~16），推荐 4。', number: true, min: 1, max: 16 },
  { key: 'max_concurrent_dials', label: '最大并发拨号', description: '出站拨号并发连接上限，适合大并发与多设备环境。', number: true, min: 1, max: 8192 },
  { key: 'sniffing_timeout', label: '协议嗅探超时', description: 'TLS/HTTP 域名嗅探等待时长（如 50ms、100ms）。', duration: true },
  { key: 'bootstrap_resolver', label: '引导 DNS', description: '解析节点域名与 DoH/DoT 上游的主引导 DNS（host:port）。', resolver: true },
  { key: 'fallback_resolver', label: '备用引导 DNS', description: '主引导 DNS 超时或异常时使用的备用引导 DNS（host:port）。', resolver: true },
]

function isValidDuration(value) {
  const s = String(value ?? '')
  return /^\d+(?:ms|s|us)$/i.test(s)
}

function isValidResolver(value) {
  const s = String(value ?? '')
  if (!s || /[\s'"#{}]/.test(s)) return false
  const m = /^(?:\[([0-9a-fA-F:]+)\]|([A-Za-z0-9.-]+)):(\d{1,5})$/.exec(s)
  if (!m) return false
  const port = Number(m[3])
  return Number.isInteger(port) && port >= 1 && port <= 65535
}

function isValidFieldValue(field, value) {
  if (field.number) {
    const min = field.min ?? 1
    const max = field.max ?? 65535
    return /^\d+$/.test(value) && +value >= min && +value <= max
  }
  if (field.duration) return isValidDuration(value)
  if (field.resolver) return isValidResolver(value)
  return Array.isArray(field.options) && field.options.includes(value)
}

function unwrapQuotes(raw) {
  if (raw.length >= 2 && ((raw[0] === "'" && raw[raw.length - 1] === "'") || (raw[0] === '"' && raw[raw.length - 1] === '"'))) {
    return { quote: raw[0], value: raw.slice(1, -1) }
  }
  return { quote: '', value: raw }
}

function mask(text) {
  // Preserve offsets while hiding quoted strings and comments from brace scanning.
  return text.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#[^\r\n]*/g, (s) => s.replace(/[^\r\n]/g, ' '))
}

export function readSettings(config) {
  const found = []
  for (const source of config?.sources || []) {
    const content = source.content || ''
    const masked = mask(content)
    const blocks = [...masked.matchAll(/\bglobal\s*\{/g)]
    for (const block of blocks) {
      // A global block must be at the root, never inside another block.
      const before = masked.slice(0, block.index)
      if ([...before].reduce((n, c) => n + (c === '{' ? 1 : c === '}' ? -1 : 0), 0)) continue
      const start = block.index + block[0].length
      let end = start, depth = 1
      for (; end < masked.length && depth; end++) {
        if (masked[end] === '{') depth++
        if (masked[end] === '}') depth--
      }
      if (depth || /[{}]/.test(masked.slice(start, end - 1))) continue
      const body = content.slice(start, end - 1)
      for (const field of settingFields) {
        const re = new RegExp(`^([\\t ]*${field.key}[\\t ]*:[\\t ]*)([^\\r\\n#]*?)([\\t ]*)(?=#|\\r?$)`, 'gm')
        for (const match of body.matchAll(re)) {
          const raw = match[2]
          const { quote, value } = field.resolver || field.duration ? unwrapQuotes(raw) : { quote: '', value: raw }
          const valid = isValidFieldValue(field, value)
          const offset = start + match.index
          if (!masked.slice(offset, offset + match[1].length).includes(field.key)) continue
          found.push({
            ...field,
            valid,
            value,
            quote,
            sourceId: source.id,
            path: source.path,
            start: offset + match[1].length,
            end: offset + match[1].length + raw.length,
          })
        }
      }
    }
  }
  return found.filter((f) => f.valid && f.sourceId && found.filter((x) => x.key === f.key).length === 1)
}

export function buildSettingsChange(config, values) {
  const fields = readSettings(config)
  const changes = fields.filter((f) => {
    if (values[f.key] === undefined) return false
    const nextVal = f.resolver || f.duration ? String(values[f.key]).trim() : String(values[f.key])
    return nextVal !== f.value
  })
  if (!config?.revision || config.revision === '*') throw new Error('缺少当前配置版本，请重新读取')
  if (!changes.length) throw new Error('没有可保存的修改')
  const ids = new Set(changes.map((f) => f.sourceId))
  if (ids.size !== 1) throw new Error('修改涉及多个配置源，请逐个配置源保存')
  const source = config.sources.find((s) => s.id === changes[0].sourceId)
  let content = source.content
  for (const f of changes.sort((a, b) => b.start - a.start)) {
    const value = f.resolver || f.duration ? String(values[f.key]).trim() : String(values[f.key])
    if (!isValidFieldValue(f, value)) throw new Error(`${f.label}无效`)
    const formatted = f.quote ? `${f.quote}${value}${f.quote}` : value
    content = content.slice(0, f.start) + formatted + content.slice(f.end)
  }
  return { source, content, sources: config.sources.map((s) => ({ path: s.path, content: s.id === source.id ? content : s.content })) }
}

export async function saveSettings(api, baseline, values, onSubmitted = () => {}) {
  const current = await api.config()
  if (current.revision !== baseline.revision) throw new Error('配置版本已变化，请重新读取后修改；草稿仍保留')
  const change = buildSettingsChange(current, values)
  const result = await api.validateConfig(change.sources, 'full')
  if (result?.valid !== true || result.diagnostics?.some((d) => d.severity !== 'warning' && d.severity !== 'info')) throw new Error('配置校验未通过，未写入；请检查设置')
  onSubmitted()
  const response = await api.writeConfigSource(change.source.id, change.content, change.source.revision || current.revision)
  if (response?.state !== 'applied' || response.operation_id) await confirmOperation(api, response)
  return api.config()
}

export async function confirmOperation(api, response) {
  const id = response?.operation_id || response?.id
  if (!id) throw new Error('请求已提交但缺少操作编号，无法确认结果；请刷新状态，勿重复提交')
  let op
  try { op = await api.waitOperation(id) } catch { throw new Error('尚无法确认操作结果，请刷新状态，勿重复提交') }
  if (op?.status !== 'succeeded') throw new Error('操作未成功，请检查服务状态后重新读取配置')
  return op
}

export function normalizeOrigin(value) {
  let url
  try { url = new URL(value.trim()) } catch { throw new Error('请输入完整的 HTTP 或 HTTPS 服务地址') }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || url.pathname !== '/') throw new Error('服务地址仅允许协议、主机和端口，不能包含凭据或路径')
  return url.origin
}

export const AUTONOMOUS_FOUNDATION_SUMMARY =
  '已内置常驻全自动底座：flit-core Linux 7.x 零 iptables 数据面 · OxiDNS 双核接管 · bpf_arena 零拷贝投影 · CN-IP 防污染与自学习 · BBR+CAKE'

export function buildFoundationSummary({ toggles = {}, core7 = {}, kernel = '' } = {}) {
  const tg = toggles || {}
  const rel = String(kernel || '').trim()
  const verMatch = rel.match(/^(\d+\.\d+)/)
  const kernelLabel = verMatch ? verMatch[1] : '7.x'
  const parts = [`flit-core Linux ${kernelLabel} 零 iptables 数据面`]
  if (tg.oxidns_enabled !== false) {
    const l1On = Boolean(core7?.netkit_active) || Number(core7?.dns_l1_hits || 0) > 0
    parts.push(l1On ? 'OxiDNS 双核接管 + L1 内核缓存' : 'OxiDNS 双核接管')
  }
  if (core7?.proj_hits != null) {
    parts.push('bpf_arena 零拷贝投影')
  }
  if (tg.cn_ip_guard) {
    parts.push(tg.learn_domain_enabled ? 'CN-IP 防污染与自学习' : 'CN-IP 防污染')
  }
  if (tg.quic_reject_enabled) {
    parts.push('QUIC 智能阻断')
  }
  if (tg.kernel_net_enabled) {
    parts.push('BBR+CAKE')
  }
  if (tg.cn_ip_auto_update) {
    parts.push('04:00 定时热更新')
  }
  return `当前全自动底座：${parts.join(' · ')}`
}

export function buildAutonomousFeatureRows({ proxyRunning = true, toggles = {} } = {}) {
  const tg = toggles || {}
  return [
    {
      key: 'proxy_engine',
      title: '代理总开关',
      desc: '开启后按规则全自动分流、主备容灾与断流自愈；关闭后所有流量直连',
      checked: Boolean(proxyRunning),
      disabled: false,
    },
    {
      key: 'adblock',
      title: '全局去广告拦截',
      desc: '前置屏蔽常见广告与追踪域名，支持下方自定义黑白名单',
      checked: Boolean(tg.adblock_enabled),
      disabled: false,
    },
    {
      key: 'ip_selector',
      title: '国内 CDN 边缘优选',
      desc: '自动探测最快国内 CDN 节点 IP 并缓存优选结果',
      checked: Boolean(tg.ip_selector_enabled),
      disabled: false,
    },
  ]
}

export function formatAutopilotBadge(autopilot) {
  const intervalSec = Number(autopilot?.interval_sec) > 0 ? Number(autopilot.interval_sec) : 15
  const healedCount = Number(autopilot?.healed_count) > 0 ? Number(autopilot.healed_count) : 0
  const baseText = `全自动自治守护 · ${intervalSec}s 巡检自愈`
  const text = healedCount > 0 ? `${baseText} · 已自愈 ${healedCount} 次` : baseText
  const detailParts = ['双核自治闭环运行中']
  if (autopilot?.last_patrol_at) {
    detailParts.push(`最近巡检：${autopilot.last_patrol_at}`)
  }
  if (autopilot?.last_heal_summary) {
    detailParts.push(`最近自愈：${autopilot.last_heal_summary}`)
  }
  return {
    cls: 'ok',
    text,
    title: detailParts.join(' · '),
    healedCount,
    intervalSec,
  }
}
