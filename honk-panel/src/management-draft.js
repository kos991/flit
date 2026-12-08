const KEY = 'honk.management-draft'
const MISTGATE_KEY = 'honk.mistgate-config'
const HWID_KEY = 'honk.mistgate.hwid'

const PLACEHOLDER_NODE_RE =
  /(流量已用完|订阅已.*到期|访问已暂停|无法在此应用中使用|Traffic used up|Subscription ended|Access paused)/i

export function normalizeManagementEndpoint(value) {
  let url
  try { url = new URL(value.trim()) } catch { throw new Error('请输入完整的 HTTP 或 HTTPS 地址') }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || !['', '/'].includes(url.pathname)) {
    throw new Error('仅保存服务地址与端口，请勿包含凭据、路径、查询参数或片段')
  }
  return url.origin
}

export function readManagementDraft(storage) {
  try {
    const value = storage.getItem(KEY)
    return value ? normalizeManagementEndpoint(value) : ''
  } catch { return '' }
}

export function saveManagementDraft(storage, value) {
  const endpoint = normalizeManagementEndpoint(value)
  storage.setItem(KEY, endpoint)
  return endpoint
}

export function normalizeMistgateSubscriptionUrl(value) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error('请输入完整的 Mistgate 订阅链接')
  }
  let url
  try {
    url = new URL(value.trim())
  } catch {
    throw new Error('请输入有效的 HTTP 或 HTTPS 订阅链接')
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Mistgate 订阅链接仅支持 HTTP 或 HTTPS 协议')
  }
  if (url.username || url.password || url.hash) {
    throw new Error('订阅链接请勿包含账号密码凭据或锚点片段')
  }
  if (!url.pathname || url.pathname === '/') {
    throw new Error('请输入包含订阅路径与 Token 的完整 Mistgate 订阅链接')
  }
  return url.toString()
}

export function ensureGatewayHwid(storage) {
  const fallback = 'honk-gw-c1e8a904'
  if (!storage || typeof storage.getItem !== 'function') return fallback
  try {
    const existing = (storage.getItem(HWID_KEY) || '').trim()
    if (/^honk-gw-[a-z0-9_-]{4,32}$/i.test(existing)) {
      return existing
    }
    const rand = Math.random().toString(16).slice(2, 10).padEnd(8, '0')
    const generated = `honk-gw-${rand}`
    if (typeof storage.setItem === 'function') {
      storage.setItem(HWID_KEY, generated)
    }
    return generated
  } catch {
    return fallback
  }
}

export function parseSubscriptionUserinfo(raw) {
  if (!raw || typeof raw !== 'string') return null
  const fields = {}
  for (const part of raw.split(';')) {
    const eqIdx = part.indexOf('=')
    if (eqIdx < 0) continue
    const k = part.slice(0, eqIdx).trim()
    const v = part.slice(eqIdx + 1).trim()
    if (!k || !v) continue
    const num = Number(v)
    if (Number.isFinite(num) && num >= 0) {
      fields[k.toLowerCase()] = Math.floor(num)
    }
  }
  const upload = fields.upload ?? 0
  const download = fields.download ?? 0
  const total = fields.total ?? 0
  const expire = fields.expire ?? null
  if (!total && !upload && !download && !expire) return null
  const used = upload + download
  const remaining = total > 0 ? Math.max(0, total - used) : 0
  const percent = total > 0 ? Math.min(100, Math.round((used / total) * 1000) / 10) : 0
  let expireText = '长期有效'
  if (expire && expire > 0) {
    const d = new Date(expire * 1000)
    if (!Number.isNaN(d.getTime())) {
      expireText = d.toISOString().slice(0, 10)
    }
  }
  return { upload, download, used, total, remaining, percent, expire, expireText }
}

export function isMistgatePlaceholderNode(name) {
  if (!name || typeof name !== 'string') return false
  return PLACEHOLDER_NODE_RE.test(name.trim())
}

export function readMistgateConfig(storage) {
  const hwid = ensureGatewayHwid(storage)
  const defaults = {
    subscriptionUrl: '',
    hwid,
    format: 'mihomo',
    preserveLocalVmess: true,
    blockPlaceholderNodes: true,
    profileTitle: 'Mistgate · 边缘网关订阅',
    announce: '已启用 VLESS REALITY / Hysteria2 订阅同步，本地手动 VMess 节点自动保留共存。',
    userinfo: '',
    lastSyncedAt: '',
  }
  if (!storage || typeof storage.getItem !== 'function') return defaults
  try {
    const raw = storage.getItem(MISTGATE_KEY)
    if (!raw) return defaults
    const parsed = JSON.parse(raw)
    const subscriptionUrl = parsed.subscriptionUrl
      ? normalizeMistgateSubscriptionUrl(parsed.subscriptionUrl)
      : ''
    const validHwid =
      typeof parsed.hwid === 'string' && /^honk-gw-[a-z0-9_-]{4,32}$/i.test(parsed.hwid.trim())
        ? parsed.hwid.trim()
        : hwid
    const format = ['mihomo', 'v2ray', 'auto'].includes(parsed.format) ? parsed.format : 'mihomo'
    return {
      ...defaults,
      ...parsed,
      subscriptionUrl,
      hwid: validHwid,
      format,
      preserveLocalVmess: parsed.preserveLocalVmess !== false,
      blockPlaceholderNodes: parsed.blockPlaceholderNodes !== false,
    }
  } catch {
    return defaults
  }
}

export function saveMistgateConfig(storage, config = {}) {
  const current = readMistgateConfig(storage)
  const rawUrl = typeof config.subscriptionUrl === 'string' ? config.subscriptionUrl.trim() : ''
  const subscriptionUrl = rawUrl ? normalizeMistgateSubscriptionUrl(rawUrl) : ''
  const rawHwid = typeof config.hwid === 'string' ? config.hwid.trim() : ''
  const hwid = /^honk-gw-[a-z0-9_-]{4,32}$/i.test(rawHwid)
    ? rawHwid
    : ensureGatewayHwid(storage)
  const format = ['mihomo', 'v2ray', 'auto'].includes(config.format)
    ? config.format
    : current.format || 'mihomo'
  const next = {
    ...current,
    ...config,
    subscriptionUrl,
    hwid,
    format,
    preserveLocalVmess: config.preserveLocalVmess !== false,
    blockPlaceholderNodes: config.blockPlaceholderNodes !== false,
  }
  storage.setItem(HWID_KEY, hwid)
  storage.setItem(MISTGATE_KEY, JSON.stringify(next))
  return next
}

export function mistgateFormatToUa(format) {
  if (format === 'v2ray' || format === 'base64') return 'v2rayNG/1.8.0'
  return 'mihomo/1.19.9'
}

export function uaToMistgateFormat(ua) {
  if (!ua || typeof ua !== 'string') return 'mihomo'
  if (/v2ray|happ|hiddify|honk/i.test(ua)) return 'v2ray'
  return 'mihomo'
}

export function providerTrafficToUserinfo(provider) {
  if (!provider || !provider.traffic) return ''
  const t = provider.traffic
  const parts = []
  if (t.upload_bytes != null) parts.push(`upload=${t.upload_bytes}`)
  if (t.download_bytes != null) parts.push(`download=${t.download_bytes}`)
  if (t.total_bytes != null) parts.push(`total=${t.total_bytes}`)
  if (provider.expires_at) {
    const sec = Math.floor(new Date(provider.expires_at).getTime() / 1000)
    if (Number.isFinite(sec) && sec > 0) parts.push(`expire=${sec}`)
  }
  return parts.join('; ')
}

export function extractSubscriptionFromConfig(config) {
  if (!config || typeof config !== 'object') return null
  const texts = []
  if (typeof config.content === 'string') texts.push(config.content)
  if (Array.isArray(config.sources)) {
    for (const s of config.sources) {
      if (s && typeof s.content === 'string') texts.push(s.content)
    }
  }
  for (const txt of texts) {
    const subBlock = txt.match(/subscription\s*\{([\s\S]*?)\n\}/) || txt.match(/subscription\s*\{([\s\S]*?)\}/)
    if (subBlock) {
      const body = subBlock[1]
      const urlMatch = body.match(/https?:\/\/[^\s'"]+/)
      if (!urlMatch) continue
      const uaMatch = body.match(/\bua\s*:\s*['"]([^'"]+)['"]/)
      const routeMatch = body.match(/\broute\s*:\s*([A-Za-z0-9_-]+)/)
      const tagMatch = body.match(/([A-Za-z0-9_-]+)\s*:\s*\{/)
      const ua = uaMatch ? uaMatch[1] : 'mihomo/1.19.9'
      return {
        tag: tagMatch ? tagMatch[1] : 'mistgate',
        url: urlMatch[0],
        ua,
        route: routeMatch ? routeMatch[1] : 'direct',
        format: uaToMistgateFormat(ua),
      }
    }
  }
  return null
}

export function extractSubscriptionUrlFromConfig(config) {
  return extractSubscriptionFromConfig(config)?.url || ''
}
