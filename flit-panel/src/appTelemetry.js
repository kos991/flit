const APP_PALETTE = {
  youtube: '#ef4444',
  netflix: '#e50914',
  disney: '#2563eb',
  spotify: '#22c55e',
  tiktok: '#f43f5e',
  bilibili: '#fb7185',
  bahamut: '#38bdf8',
  hbo: '#8b5cf6',
  viu: '#f59e0b',
  mytv: '#06b6d4',
  openai: '#10b981',
  claude: '#f97316',
  gemini: '#3b82f6',
  perplexity: '#14b8a6',
  grok: '#a1a1aa',
  copilot: '#6366f1',
  telegram: '#38bdf8',
  discord: '#6366f1',
  whatsapp: '#22c55e',
  instagram: '#ec4899',
  x: '#94a3b8',
  reddit: '#f97316',
  line: '#22c55e',
  threads: '#a1a1aa',
  github: '#8b5cf6',
  google: '#60a5fa',
  docker: '#0ea5e9',
  huggingface: '#f59e0b',
  apple: '#94a3b8',
  wechat: '#22c55e',
  tencent: '#1aad19',
  taobao: '#f97316',
  alibaba: '#ff5000',
  douyin: '#ec4899',
  hongguo: '#f43f5e',
  steam: '#38bdf8',
  cloudflare: '#f59e0b',
  twitch: '#9146ff',
  primevideo: '#00a8e1',
  hulu: '#1ce783',
  pixiv: '#0096fa',
  plex: '#e5a00d',
  playstation: '#003791',
  xbox: '#107c10',
  nintendo: '#e60012',
  epicgames: '#64748b',
  riot: '#d32936',
  blizzard: '#0074e0',
  microsoft: '#00a4ef',
  aws: '#ff9900',
  azure: '#0078d4',
  vercel: '#94a3b8',
  gitlab: '#fc6d26',
  notion: '#94a3b8',
  figma: '#a259ff',
  binance: '#f3ba2f',
  okx: '#94a3b8',
  bybit: '#f59e0b',
  paypal: '#009cde',
  stripe: '#635bff',
  amazon: '#ff9900',
  deepseek: '#4d6bfe',
  xiaohongshu: '#ff2442',
  jd: '#e1251b',
  pinduoduo: '#e02e24',
  meituan: '#f5b800',
  zhihu: '#0066ff',
  iqiyi: '#00be06',
  netease: '#d43c33',
  baidu: '#2932e1',
  kuaishou: '#ff4906',
  feishu: '#3370ff',
}

const FALLBACK_PALETTE = [
  '#60a5fa',
  '#34d399',
  '#fbbf24',
  '#a78bfa',
  '#fb7185',
  '#22d3ee',
  '#f97316',
]

export const KNOWN_ICON_KEYS = new Set([
  'bahamut', 'claude', 'disney', 'gemini', 'hbo', 'netflix', 'now', 'openai',
  'spotify', 'tvb', 'viu', 'youtube', 'tiktok', 'xai', 'perplexity', 'cursor',
  'telegram', 'x', 'discord', 'whatsapp', 'instagram', 'facebook', 'reddit',
  'line', 'github', 'google', 'docker', 'huggingface', 'apple', 'wechat',
  'taobao', 'douyin', 'bilibili', 'cloudflare', 'steam',
  'tencent', 'alibaba', 'qq', 'alipay', 'grok', 'mytv',
  'emby_all', 'porn_all', 'ai_all', 'games_all', 'dev_all', 'crypto_all', 'scholar_all', 'cn_all',
  'primevideo', 'twitch', 'hulu', 'abema', 'dmm', 'niconico', 'pixiv', 'plex',
  'copilot', 'poe', 'windsurf', 'deepseek', 'manus', 'elevenlabs',
  'threads', 'bluesky', 'signal', 'linkedin', 'pinterest', 'slack',
  'playstation', 'xbox', 'nintendo', 'epicgames', 'riot', 'blizzard', 'ea', 'ubisoft', 'roblox', 'hoyoverse', 'supercell',
  'aws', 'azure', 'vercel', 'gitlab', 'jetbrains', 'npmjs', 'tailscale',
  'icloud', 'microsoft', 'onedrive', 'notion', 'figma', 'dropbox', 'adobe', 'canva', 'bitwarden',
  'binance', 'okx', 'bybit', 'paypal', 'stripe', 'wise', 'amazon', 'ebay', 'shopee', 'airbnb', 'speedtest', 'bloomberg',
  'xiaohongshu', 'jd', 'pinduoduo', 'meituan', 'zhihu', 'iqiyi', 'netease', 'baidu', 'kuaishou', 'feishu', 'hongguo',
])

export function shouldShowIpMeta(label, ip) {
  const l = String(label || '').trim()
  const i = String(ip || '').trim()
  return Boolean(i) && !l.includes(i)
}

export function getAppColor(appOrKey) {
  const raw = typeof appOrKey === 'string'
    ? appOrKey
    : (appOrKey?.service_key || appOrKey?.app_id || appOrKey?.id || appOrKey?.app_name || appOrKey?.name || '')
  const key = String(raw).trim().toLowerCase()
  if (key && APP_PALETTE[key]) return APP_PALETTE[key]
  if (!key) return FALLBACK_PALETTE[0]
  let hash = 0
  for (let i = 0; i < key.length; i += 1) {
    hash = ((hash * 31) + key.charCodeAt(i)) >>> 0
  }
  return FALLBACK_PALETTE[hash % FALLBACK_PALETTE.length]
}

function resolveWaveForApp(app, appWaves) {
  if (!app || !appWaves || typeof appWaves !== 'object') return null
  const appId = String(app.app_id || app.id || '').trim().toLowerCase()
  if (appId && appWaves[appId]) return appWaves[appId]
  const svcKey = String(app.service_key || '').trim().toLowerCase()
  if (svcKey && appWaves[svcKey]) return appWaves[svcKey]
  return null
}

function computeRecentWaveScore(wave) {
  if (!wave) return 0
  const histU = Array.isArray(wave.histU) ? wave.histU : []
  const histD = Array.isArray(wave.histD) ? wave.histD : []
  const len = Math.max(histU.length, histD.length)
  if (!len) return 0
  let best = 0
  // Weight newer samples higher so recently active foreground apps stay ahead of older bursts
  for (let i = 0; i < len; i += 1) {
    const u = Math.max(0, Number(histU[i]) || 0)
    const d = Math.max(0, Number(histD[i]) || 0)
    const sum = u + d
    if (sum <= 0) continue
    const decay = 0.35 + (0.65 * ((i + 1) / len))
    const scored = sum * decay
    if (scored > best) best = scored
  }
  return Math.round(best)
}

function computeRecentDnsScore(wave) {
  if (!wave) return 0
  const histDns = Array.isArray(wave.histDns) ? wave.histDns : []
  const len = histDns.length
  if (!len) return Number(wave.dnsDelta) > 0 ? Number(wave.dnsDelta) * 100 : 0
  let score = 0
  for (let i = 0; i < len; i += 1) {
    const hits = Math.max(0, Number(histDns[i]) || 0)
    if (hits <= 0) continue
    const decay = 0.35 + (0.65 * ((i + 1) / len))
    score += hits * decay * 100
  }
  return Math.round(score)
}

export function computeAppOccupancy(apps = [], options = {}) {
  const maxLegend = Math.max(1, Number(options.maxLegend) || 5)
  const appWaves = options?.appWaves && typeof options.appWaves === 'object' ? options.appWaves : null
  const nowMs = Number.isFinite(Number(options?.nowMs)) ? Number(options.nowMs) : Date.now()
  const serverNowMs = Number(options?.serverNowMs)
  const list = Array.isArray(apps) ? apps.filter(Boolean) : []
  if (!list.length) {
    return {
      mode: 'empty',
      totalBytes: 0,
      totalDns: 0,
      totalActiveConns: 0,
      items: [],
      segments: [],
      overflowCount: 0,
    }
  }

  let totalBytes = 0
  let totalDns = 0
  let totalActiveConns = 0
  let maxAppLastSeenMs = 0
  let minAppLastSeenMs = Infinity
  for (const app of list) {
    totalBytes += Math.max(0, Number(app.bytes) || 0)
    totalDns += Math.max(0, Number(app.dns_hits) || 0)
    totalActiveConns += Math.max(0, Number(app.active_conns) || 0)
    const ls = Math.max(0, Number(app.last_seen_ms) || 0)
    if (ls > maxAppLastSeenMs) maxAppLastSeenMs = ls
    if (ls > 0 && ls < minAppLastSeenMs) minAppLastSeenMs = ls
  }

  const mode = totalBytes > 0 ? 'bytes' : 'activity'
  const RECENT_WINDOW_MS = 60_000
  // Anchor freshness against router timestamp when available, or fall back to relative max last_seen_ms
  // when router-vs-browser wall-clock skew exceeds 120s and apps span beyond the 60s window.
  let freshnessRefMs = Math.max(nowMs, maxAppLastSeenMs)
  if (Number.isFinite(serverNowMs) && serverNowMs > 0) {
    freshnessRefMs = Math.max(serverNowMs, maxAppLastSeenMs)
  } else if (
    maxAppLastSeenMs > 0 &&
    Math.abs(nowMs - maxAppLastSeenMs) > 120_000 &&
    Number.isFinite(minAppLastSeenMs) &&
    maxAppLastSeenMs - minAppLastSeenMs > RECENT_WINDOW_MS
  ) {
    freshnessRefMs = maxAppLastSeenMs
  }

  const weighted = list.map((app) => {
    let weight = 0
    if (mode === 'bytes') {
      weight = Math.max(0, Number(app.bytes) || 0)
    } else {
      const active = Math.max(0, Number(app.active_conns) || 0)
      const total = Math.max(0, Number(app.conns ?? app.total_conns) || 0)
      const dns = Math.max(0, Number(app.dns_hits) || 0)
      weight = (active * 12) + (total * 3) + dns || 1
    }
    const wave = resolveWaveForApp(app, appWaves)
    const liveRate = wave ? Math.max(0, (Number(wave.upBps) || 0) + (Number(wave.downBps) || 0)) : 0
    const recentWaveScore = computeRecentWaveScore(wave)
    const recentDnsScore = computeRecentDnsScore(wave)
    const dnsDelta = wave ? Math.max(0, Number(wave.dnsDelta) || 0) : 0
    const dnsRecentTotal = Array.isArray(wave?.histDns)
      ? wave.histDns.reduce((acc, v) => acc + Math.max(0, Number(v) || 0), 0)
      : dnsDelta
    const lastSeenMs = Math.max(0, Number(app.last_seen_ms) || 0)
    const isFreshlySeen = appWaves && lastSeenMs > 0 && (freshnessRefMs - lastSeenMs) <= RECENT_WINDOW_MS ? 1 : 0
    const isLive = Boolean(
      liveRate > 0 ||
        recentWaveScore > 0 ||
        recentDnsScore > 0 ||
        Number(app.active_conns) > 0 ||
        wave?.live,
    )
    const liveKind = liveRate > 0 || recentWaveScore > 0
      ? 'traffic'
      : (recentDnsScore > 0 || wave?.dnsActive)
        ? 'dns'
        : Number(app.active_conns) > 0
          ? 'conn'
          : 'idle'
    return {
      app,
      weight,
      liveRate,
      recentWaveScore,
      recentDnsScore,
      dnsDelta,
      dnsRecentTotal,
      lastSeenMs,
      isFreshlySeen,
      isLive,
      liveKind,
    }
  })

  weighted.sort(
    (a, b) =>
      b.liveRate - a.liveRate ||
      b.recentWaveScore - a.recentWaveScore ||
      b.recentDnsScore - a.recentDnsScore ||
      b.isFreshlySeen - a.isFreshlySeen ||
      (a.isFreshlySeen ? b.lastSeenMs - a.lastSeenMs : 0) ||
      Number((b.app.active_conns || 0) > 0) - Number((a.app.active_conns || 0) > 0) ||
      b.weight - a.weight ||
      (Number(b.app.bytes) || 0) - (Number(a.app.bytes) || 0) ||
      (Number(b.app.dns_hits) || 0) - (Number(a.app.dns_hits) || 0),
  )

  const totalWeight = weighted.reduce((acc, entry) => acc + entry.weight, 0) || 1

  const items = weighted.map(({
    app,
    weight,
    liveRate,
    recentWaveScore,
    recentDnsScore,
    dnsDelta,
    dnsRecentTotal,
    isLive,
    liveKind,
  }) => {
    const pct = totalWeight > 0
      ? Math.round(((weight / totalWeight) * 100) * 10) / 10
      : 0
    const appIdKey = String(app.app_id || app.id || '').trim().toLowerCase()
    const svcKey = String(app.service_key || '').trim().toLowerCase()
    const icon_key = KNOWN_ICON_KEYS.has(appIdKey)
      ? appIdKey
      : (KNOWN_ICON_KEYS.has(svcKey) ? svcKey : null)
    return {
      ...app,
      color: getAppColor(app),
      icon_key,
      weight,
      liveRate,
      recentWaveScore,
      recentDnsScore,
      dnsDelta,
      dnsRecentTotal,
      isLive,
      liveKind,
      pct,
      mode,
    }
  })

  const nonZero = items.filter((item) => item.weight > 0)
  const topSegments = nonZero.slice(0, maxLegend).map((item) => ({
    key: item.app_id || item.id || item.app_name || item.name,
    name: item.app_name || item.name || item.app_id || item.id || '',
    color: item.color,
    icon_key: item.icon_key,
    pct: item.pct,
    bytes: Math.max(0, Number(item.bytes) || 0),
    dns_hits: Math.max(0, Number(item.dns_hits) || 0),
    active_conns: Math.max(0, Number(item.active_conns) || 0),
    service_key: item.service_key || null,
  }))

  const tail = nonZero.slice(maxLegend)
  const tailPct = tail.reduce((acc, item) => acc + item.pct, 0)
  if (tail.length > 0 && tailPct > 0) {
    topSegments.push({
      key: '__other__',
      name: `其他 ${tail.length}`,
      color: '#475569',
      pct: Math.round(tailPct * 10) / 10,
      bytes: tail.reduce((acc, item) => acc + (Number(item.bytes) || 0), 0),
      dns_hits: tail.reduce((acc, item) => acc + (Number(item.dns_hits) || 0), 0),
      active_conns: tail.reduce((acc, item) => acc + (Number(item.active_conns) || 0), 0),
      service_key: null,
      isOther: true,
    })
  }

  return {
    mode,
    totalBytes,
    totalDns,
    totalActiveConns,
    items,
    segments: topSegments,
    overflowCount: Math.max(0, list.length - maxLegend),
  }
}

export function buildAppSpotlight(occupancy, maxIcons = 5) {
  const limit = Math.max(1, Number(maxIcons) || 5)
  const items = Array.isArray(occupancy?.items) ? occupancy.items : []
  if (!items.length) {
    return {
      icons: [],
      overflowCount: 0,
      totalCount: 0,
      isLive: false,
      leadApp: null,
      topNames: '',
    }
  }
  const icons = items.slice(0, limit).map((item) => ({
    key: item.app_id || item.id || item.app_name || item.name,
    name: item.app_name || item.name || item.app_id || item.id || '',
    color: item.color,
    icon_key: item.icon_key || null,
    active_conns: Math.max(0, Number(item.active_conns) || 0),
    bytes: Math.max(0, Number(item.bytes) || 0),
    dns_hits: Math.max(0, Number(item.dns_hits) || 0),
    pct: Number(item.pct) || 0,
    isLive: Boolean(item.isLive || Number(item.active_conns) > 0),
    liveKind: item.liveKind || (Number(item.active_conns) > 0 ? 'conn' : 'idle'),
  }))
  const leadApp = items[0] || null
  const isLive = Boolean(leadApp && (leadApp.isLive || Number(leadApp.active_conns) > 0))
  const topNames = items
    .slice(0, 2)
    .map((a) => a.app_name || a.name)
    .filter(Boolean)
    .join(' / ')
  return {
    icons,
    overflowCount: Math.max(0, items.length - limit),
    totalCount: items.length,
    isLive,
    leadApp,
    topNames,
  }
}

export function buildSparklinePaths(samples = [], width = 112, height = 28, padY = 3) {
  const w = Math.max(16, Number(width) || 112)
  const h = Math.max(12, Number(height) || 28)
  const pad = Math.min(Math.max(1, Number(padY) || 3), Math.floor(h / 3))
  const raw = Array.isArray(samples) ? samples.map((n) => Math.max(0, Number(n) || 0)) : []

  const series = raw.length >= 2
    ? raw
    : (raw.length === 1 ? [0, raw[0]] : [0, 0])

  const peak = series.reduce((m, v) => (v > m ? v : m), 0)
  const latest = series[series.length - 1] || 0
  const baseY = +(h - pad).toFixed(2)

  if (peak <= 0) {
    const linePath = `M 0 ${baseY} L ${w} ${baseY}`
    const areaPath = `${linePath} L ${w} ${h} L 0 ${h} Z`
    return { linePath, areaPath, peak: 0, latest: 0, active: false }
  }

  const usableH = h - (pad * 2)
  const stepX = w / (series.length - 1)
  const pts = series.map((v, i) => {
    const ratio = Math.min(1, Math.max(0, v / peak))
    const x = +(i * stepX).toFixed(2)
    const y = +((h - pad) - (ratio * usableH)).toFixed(2)
    return { x, y }
  })

  let linePath = `M ${pts[0].x} ${pts[0].y}`
  for (let i = 0; i < pts.length - 1; i += 1) {
    const p0 = pts[i]
    const p1 = pts[i + 1]
    const midX = +((p0.x + p1.x) / 2).toFixed(2)
    linePath += ` C ${midX} ${p0.y}, ${midX} ${p1.y}, ${p1.x} ${p1.y}`
  }

  const areaPath = `${linePath} L ${pts[pts.length - 1].x} ${h} L ${pts[0].x} ${h} Z`
  return { linePath, areaPath, peak, latest, active: true }
}

export function formatRate(bytesPerSec) {
  const n = Math.max(0, Number(bytesPerSec) || 0)
  if (n < 1) return '0 B/s'
  if (n < 1024) return `${Math.round(n)} B/s`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB/s`
  return `${(n / (1024 * 1024)).toFixed(n < 10 * 1024 * 1024 ? 2 : 1)} MB/s`
}

export function formatCompactRate(bytesPerSec) {
  const n = Math.max(0, Number(bytesPerSec) || 0)
  if (n < 100) return '0 B'
  if (n < 1024) return `${Math.round(n)}B`
  if (n < 1024 * 1024) {
    const kb = n / 1024
    return `${kb < 10 ? kb.toFixed(1) : Math.round(kb)}K`
  }
  if (n < 1024 * 1024 * 1024) {
    const mb = n / (1024 * 1024)
    return `${mb < 100 ? mb.toFixed(1) : Math.round(mb)}M`
  }
  const gb = n / (1024 * 1024 * 1024)
  return `${gb < 100 ? gb.toFixed(1) : Math.round(gb)}G`
}

export function formatCompactBytes(bytes) {
  const n = Math.max(0, Number(bytes) || 0)
  if (n <= 0) return '0 B'
  if (n >= 1099511627776) return `${(n / 1099511627776).toFixed(2)} TB`
  if (n >= 1073741824) {
    const gb = n / 1073741824
    return `${gb >= 100 ? Math.round(gb) : gb.toFixed(1)} GB`
  }
  if (n >= 1048576) {
    const mb = n / 1048576
    return `${mb >= 100 ? Math.round(mb) : mb.toFixed(1)} MB`
  }
  if (n >= 1024) return `${Math.round(n / 1024)} KB`
  return `${Math.round(n)} B`
}

export function buildBidirectionalImpulseBars(
  upSamples = [],
  downSamples = [],
  { count = 28, width = 92, height = 28, minPeak = 512 * 1024, activeThreshold = 1024 } = {},
) {
  const n = Math.max(4, Math.floor(Number(count) || 28))
  const w = Math.max(20, Number(width) || 92)
  const h = Math.max(8, Number(height) || 28)
  const midY = h / 2
  const gapHalf = h <= 14 ? 0.35 : 0.5
  const padEdge = h <= 14 ? 0.4 : 0.8
  const maxHalf = Math.max(2, midY - gapHalf - padEdge)
  const idleH = h <= 14 ? 0.9 : 1.2
  const minActiveH = h <= 14 ? 1.8 : 2.0
  const stepX = w / n
  const barW = +Math.max(1.2, Math.min(stepX * 0.66, stepX - 0.8)).toFixed(2)
  const gapOffset = +((stepX - barW) / 2).toFixed(2)

  const norm = (arr) => {
    const src = Array.isArray(arr) ? arr.map((v) => Math.max(0, Number(v) || 0)) : []
    const sliced = src.slice(-n)
    while (sliced.length < n) sliced.unshift(0)
    return sliced
  }
  const upArr = norm(upSamples)
  const downArr = norm(downSamples)

  let peak = 0
  for (let i = 0; i < n; i += 1) {
    if (upArr[i] > peak) peak = upArr[i]
    if (downArr[i] > peak) peak = downArr[i]
  }
  const scalePeak = Math.max(minPeak, peak)
  let active = false

  const bars = []
  for (let i = 0; i < n; i += 1) {
    const up = upArr[i]
    const down = downArr[i]
    const upActive = up >= activeThreshold
    const downActive = down >= activeThreshold
    if (upActive || downActive) active = true
    const hUp = upActive
      ? +Math.min(maxHalf, Math.max(minActiveH, Math.pow(Math.min(1, up / scalePeak), 0.4) * maxHalf)).toFixed(2)
      : idleH
    const hDown = downActive
      ? +Math.min(maxHalf, Math.max(minActiveH, Math.pow(Math.min(1, down / scalePeak), 0.4) * maxHalf)).toFixed(2)
      : idleH
    bars.push({
      x: +(i * stepX + gapOffset).toFixed(2),
      w: barW,
      yUp: +Math.max(0, midY - gapHalf - hUp).toFixed(2),
      hUp,
      yDown: +(midY + gapHalf).toFixed(2),
      hDown,
      upActive,
      downActive,
      up,
      down,
    })
  }

  return {
    bars,
    midY,
    width: w,
    height: h,
    peak,
    active,
    latestUp: upArr[n - 1] || 0,
    latestDown: downArr[n - 1] || 0,
  }
}

export function buildDnsPulseBars(
  dnsSamples = [],
  { count = 10, width = 44, height = 18, minPeak = 4 } = {},
) {
  const n = Math.max(4, Math.floor(Number(count) || 10))
  const w = Math.max(20, Number(width) || 44)
  const h = Math.max(8, Number(height) || 18)
  const stepX = w / n
  const barW = +Math.max(1.4, Math.min(stepX * 0.64, stepX - 0.9)).toFixed(2)
  const gapOffset = +((stepX - barW) / 2).toFixed(2)
  const maxH = Math.max(3, h - 2.5)

  const src = Array.isArray(dnsSamples) ? dnsSamples.map((v) => Math.max(0, Number(v) || 0)) : []
  const arr = src.slice(-n)
  while (arr.length < n) arr.unshift(0)

  let peak = 0
  for (const v of arr) {
    if (v > peak) peak = v
  }
  const scalePeak = Math.max(minPeak, peak)
  let active = false

  const bars = arr.map((v, i) => {
    const isAct = v > 0
    if (isAct) active = true
    const bh = isAct
      ? +Math.min(maxH, Math.max(3.2, Math.pow(Math.min(1, v / scalePeak), 0.45) * maxH)).toFixed(2)
      : 1.5
    return {
      x: +(i * stepX + gapOffset).toFixed(2),
      w: barW,
      y: +Math.max(0.5, h - 1 - bh).toFixed(2),
      h: bh,
      active: isAct,
      hits: v,
    }
  })

  return { bars, width: w, height: h, peak, active }
}

export const APP_WAVE_WINDOW = 12
const SEEN_CLOSED_TTL_MS = 120_000
const SEEN_CLOSED_MAX = 1500

/**
 * Compute per-app rolling uplink/downlink rate samples from active + recently closed connections
 * and rolling DNS hit deltas for eBPF kernel-direct apps (zero user-space bytes).
 * Uses router monotonic `duration_ms` for new active flows to avoid browser-vs-router clock skew.
 */
export function sampleAppWaves(prevState = {}, apps = [], nowMs = Date.now(), options = {}) {
  const windowSize = Math.max(4, Math.floor(Number(options.windowSize) || APP_WAVE_WINDOW))
  const prevSnapshots = prevState?.snapshots && typeof prevState.snapshots === 'object' ? prevState.snapshots : {}
  const prevConnSnapshots = prevState?.connSnapshots && typeof prevState.connSnapshots === 'object' ? prevState.connSnapshots : null
  const prevSeenClosedIds = prevState?.seenClosedIds && typeof prevState.seenClosedIds === 'object' ? prevState.seenClosedIds : {}
  const prevTsMs = Number.isFinite(Number(prevState?.tsMs)) ? Number(prevState.tsMs) : null
  const prevWaves = prevState?.waves && typeof prevState.waves === 'object' ? prevState.waves : {}
  const hasConnsOption = Array.isArray(options?.connections)
  const recentConnections = Array.isArray(options?.recentConnections) ? options.recentConnections : []
  const dtMs = prevTsMs !== null ? Math.max(500, nowMs - prevTsMs) : 1500

  const svcKeyByAppId = new Map()
  const byKey = new Map()
  for (const app of Array.isArray(apps) ? apps : []) {
    if (!app) continue
    const appId = String(app.app_id || app.id || '').trim().toLowerCase()
    const svcKey = String(app.service_key || '').trim().toLowerCase()
    if (appId && svcKey && svcKey !== appId) svcKeyByAppId.set(appId, svcKey)
    const keys = []
    if (appId) keys.push(appId)
    if (svcKey && svcKey !== appId) keys.push(svcKey)
    if (!keys.length) continue

    const hasSplit = app.upload_bytes !== undefined || app.download_bytes !== undefined
    const upBytes = hasSplit ? Math.max(0, Number(app.upload_bytes) || 0) : 0
    const downBytes = hasSplit
      ? Math.max(0, Number(app.download_bytes) || 0)
      : Math.max(0, Number(app.bytes) || 0)
    const activeConns = Math.max(0, Number(app.active_conns) || 0)
    const dnsHits = Math.max(0, Number(app.dns_hits) || 0)

    for (const k of keys) {
      const prev = byKey.get(k)
      if (prev) {
        prev.upBytes += upBytes
        prev.downBytes += downBytes
        prev.activeConns += activeConns
        prev.dnsHits += dnsHits
      } else {
        byKey.set(k, { upBytes, downBytes, activeConns, dnsHits })
      }
    }
  }

  // Track exact per-connection byte deltas so closed historical totals never mask live connection growth
  const nextConnSnapshots = {}
  const nextSeenClosedIds = {}
  for (const [cid, ts] of Object.entries(prevSeenClosedIds)) {
    if (nowMs - Number(ts) <= SEEN_CLOSED_TTL_MS) nextSeenClosedIds[cid] = Number(ts)
  }
  const connDeltasByKey = new Map()
  const connObservedKeys = new Set()
  const addConnDelta = (keys, dUp, dDown) => {
    if (dUp <= 0 && dDown <= 0) return
    for (const k of keys) {
      const curD = connDeltasByKey.get(k)
      if (curD) {
        curD.dUp += dUp
        curD.dDown += dDown
      } else {
        connDeltasByKey.set(k, { dUp, dDown })
      }
    }
  }

  if (hasConnsOption) {
    for (const c of options.connections) {
      if (!c || (c.state && String(c.state).toLowerCase() !== 'active')) continue
      const connId = String(c.id || c.connection_id || '').trim()
      const appId = String(c.app_id || '').trim().toLowerCase()
      if (!connId || !appId) continue
      const up = Math.max(0, Number(c.upload_bytes) || 0)
      const down = Math.max(0, Number(c.download_bytes) || 0)
      nextConnSnapshots[connId] = { up, down, appId }

      const svcKey = String(c.service_key || svcKeyByAppId.get(appId) || '').trim().toLowerCase()
      const keys = [appId]
      if (svcKey && svcKey !== appId) keys.push(svcKey)
      for (const k of keys) connObservedKeys.add(k)

      if (prevConnSnapshots && prevTsMs !== null) {
        const prevC = prevConnSnapshots[connId]
        let dUp = 0
        let dDown = 0
        if (prevC) {
          if (up > prevC.up) dUp = up - prevC.up
          if (down > prevC.down) dDown = down - prevC.down
        } else {
          const hasDuration = c.duration_ms !== undefined && c.duration_ms !== null && c.duration_ms !== ''
          const durMs = hasDuration ? Number(c.duration_ms) : NaN
          if (Number.isFinite(durMs) && durMs >= 0) {
            if (durMs <= Math.max(4000, dtMs + 1500)) {
              dUp = up
              dDown = down
            }
          } else {
            const openedMs = (Number(c.opened_at_unix) || 0) * 1000
            if (openedMs >= prevTsMs - 1000) {
              dUp = up
              dDown = down
            }
          }
        }
        addConnDelta(keys, dUp, dDown)
      }
    }

    for (const c of recentConnections) {
      if (!c) continue
      const connId = String(c.id || c.connection_id || '').trim()
      const appId = String(c.app_id || '').trim().toLowerCase()
      if (!connId || !appId) continue
      if (nextConnSnapshots[connId]) continue
      if (nextSeenClosedIds[connId] !== undefined) continue
      nextSeenClosedIds[connId] = nowMs

      // Baseline poll only seeds already-closed flows so historical connections never spike on open
      if (!prevConnSnapshots || prevTsMs === null) continue

      const up = Math.max(0, Number(c.upload_bytes) || 0)
      const down = Math.max(0, Number(c.download_bytes) || 0)
      const svcKey = String(c.service_key || svcKeyByAppId.get(appId) || '').trim().toLowerCase()
      const keys = [appId]
      if (svcKey && svcKey !== appId) keys.push(svcKey)
      for (const k of keys) connObservedKeys.add(k)

      const prevC = prevConnSnapshots[connId]
      const dUp = prevC ? Math.max(0, up - prevC.up) : up
      const dDown = prevC ? Math.max(0, down - prevC.down) : down
      addConnDelta(keys, dUp, dDown)
    }

    const closedKeys = Object.keys(nextSeenClosedIds)
    if (closedKeys.length > SEEN_CLOSED_MAX) {
      closedKeys.sort((a, b) => nextSeenClosedIds[a] - nextSeenClosedIds[b])
      for (let i = 0; i < closedKeys.length - SEEN_CLOSED_MAX; i += 1) {
        delete nextSeenClosedIds[closedKeys[i]]
      }
    }
  }

  const nextSnapshots = {}
  const nextWaves = {}
  const allKeys = new Set([...Object.keys(prevWaves), ...byKey.keys(), ...connObservedKeys])

  for (const key of allKeys) {
    const cur = byKey.get(key)
    const prevSnap = prevSnapshots[key]
    const prevWave = prevWaves[key]
    if (!cur && !connObservedKeys.has(key) && (!prevWave || !prevWave.live)) continue

    const curUp = cur ? cur.upBytes : 0
    const curDown = cur ? cur.downBytes : 0
    const curDns = cur ? cur.dnsHits : 0
    const activeConns = cur ? cur.activeConns : (connObservedKeys.has(key) ? 1 : 0)

    let upBps = 0
    let downBps = 0
    if (hasConnsOption) {
      if (prevConnSnapshots && prevTsMs !== null) {
        const dtSec = Math.max(0.5, (nowMs - prevTsMs) / 1000)
        const cd = connDeltasByKey.get(key)
        if (cd) {
          if (cd.dUp > 0) upBps = Math.round(cd.dUp / dtSec)
          if (cd.dDown > 0) downBps = Math.round(cd.dDown / dtSec)
        }
      }
    } else if (cur && prevSnap && Number.isFinite(prevSnap.tsMs)) {
      const dtSec = Math.max(0.5, (nowMs - prevSnap.tsMs) / 1000)
      const dUp = curUp - prevSnap.upBytes
      const dDown = curDown - prevSnap.downBytes
      if (Number.isFinite(dUp) && dUp > 0) upBps = Math.round(dUp / dtSec)
      if (Number.isFinite(dDown) && dDown > 0) downBps = Math.round(dDown / dtSec)
    }

    let dnsDelta = 0
    if (cur && prevSnap && Number.isFinite(prevSnap.dnsHits) && curDns > prevSnap.dnsHits) {
      dnsDelta = curDns - prevSnap.dnsHits
    }

    if (cur) {
      nextSnapshots[key] = { upBytes: curUp, downBytes: curDown, dnsHits: curDns, tsMs: nowMs }
    }

    const histU = Array.isArray(prevWave?.histU) ? prevWave.histU.slice(-(windowSize - 1)) : []
    const histD = Array.isArray(prevWave?.histD) ? prevWave.histD.slice(-(windowSize - 1)) : []
    const histDns = Array.isArray(prevWave?.histDns) ? prevWave.histDns.slice(-(windowSize - 1)) : []
    while (histU.length < windowSize - 1) histU.unshift(0)
    while (histD.length < windowSize - 1) histD.unshift(0)
    while (histDns.length < windowSize - 1) histDns.unshift(0)
    histU.push(upBps)
    histD.push(downBps)
    histDns.push(dnsDelta)

    const hasRecentRate = histU.some((v) => v > 0) || histD.some((v) => v > 0)
    const dnsRecentTotal = histDns.reduce((acc, v) => acc + (Number(v) || 0), 0)
    const dnsActive = dnsDelta > 0 || dnsRecentTotal > 0
    const live = activeConns > 0 || upBps > 0 || downBps > 0 || hasRecentRate || dnsActive
    const liveKind = (upBps > 0 || downBps > 0 || hasRecentRate)
      ? 'traffic'
      : dnsActive
        ? 'dns'
        : activeConns > 0
          ? 'conn'
          : 'idle'
    nextWaves[key] = {
      upBps,
      downBps,
      dnsDelta,
      dnsRecentTotal,
      dnsActive,
      histU,
      histD,
      histDns,
      live,
      liveKind,
      activeConns,
    }
  }

  return {
    tsMs: nowMs,
    snapshots: nextSnapshots,
    connSnapshots: hasConnsOption ? nextConnSnapshots : prevConnSnapshots,
    seenClosedIds: hasConnsOption ? nextSeenClosedIds : prevSeenClosedIds,
    waves: nextWaves,
  }
}
