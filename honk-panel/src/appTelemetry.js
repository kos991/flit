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
  taobao: '#f97316',
  douyin: '#ec4899',
  steam: '#38bdf8',
  cloudflare: '#f59e0b',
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

export function computeAppOccupancy(apps = [], options = {}) {
  const maxLegend = Math.max(1, Number(options.maxLegend) || 5)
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
  for (const app of list) {
    totalBytes += Math.max(0, Number(app.bytes) || 0)
    totalDns += Math.max(0, Number(app.dns_hits) || 0)
    totalActiveConns += Math.max(0, Number(app.active_conns) || 0)
  }

  const mode = totalBytes > 0 ? 'bytes' : 'activity'
  const weights = list.map((app) => {
    if (mode === 'bytes') return Math.max(0, Number(app.bytes) || 0)
    const active = Math.max(0, Number(app.active_conns) || 0)
    const total = Math.max(0, Number(app.conns ?? app.total_conns) || 0)
    const dns = Math.max(0, Number(app.dns_hits) || 0)
    return (active * 12) + (total * 3) + dns || 1
  })
  const totalWeight = weights.reduce((acc, w) => acc + w, 0) || 1

  const items = list.map((app, idx) => {
    const weight = weights[idx]
    const pct = totalWeight > 0
      ? Math.round(((weight / totalWeight) * 100) * 10) / 10
      : 0
    return {
      ...app,
      color: getAppColor(app),
      weight,
      pct,
      mode,
    }
  })

  const nonZero = items.filter((item) => item.weight > 0)
  const topSegments = nonZero.slice(0, maxLegend).map((item) => ({
    key: item.app_id || item.id || item.app_name || item.name,
    name: item.app_name || item.name || item.app_id || item.id || '',
    color: item.color,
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
