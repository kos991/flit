/**
 * Pure data helpers for the interactive full-canvas traffic topology,
 * LAN client tracing, outbound reverse lookup, and unified upgrade center.
 */

export function toNum(v) {
  if (v === null || v === undefined) return 0
  const n = typeof v === 'number' ? v : Number(v)
  return Number.isFinite(n) ? n : 0
}

export function extractClientIp(conn) {
  const raw = String(conn?.src_ip || conn?.client_ip || conn?.src || conn?.source || '').trim()
  if (!raw) return ''
  const v6 = raw.match(/^\[([^\]]+)\](?::\d+)?$/)
  if (v6) return v6[1]
  const lastColon = raw.lastIndexOf(':')
  if (lastColon > 0 && raw.indexOf(':') === lastColon) {
    return raw.slice(0, lastColon)
  }
  return raw
}

export function shortClientLabel(ip) {
  if (!ip) return '—'
  if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
    const parts = ip.split('.')
    return `.${parts[3]}`
  }
  return ip.length > 12 ? `${ip.slice(0, 11)}…` : ip
}

export function isDnsConnection(conn) {
  const dstPort = Number(conn?.dst_port || 0)
  if (dstPort === 53 || dstPort === 5353 || dstPort === 5354 || dstPort === 853) return true
  const dst = String(conn?.dst || conn?.destination || '')
  if (/:(53|5353|5354|853)$/.test(dst)) return true
  const out = String(conn?.outbound || conn?.chain?.[0] || '').toLowerCase()
  if (out.includes('dns') || out.includes('mosdns')) return true
  return false
}

export function classifyConnectionEgress(conn) {
  const raw = String(conn?.outbound || conn?.chain?.[0] || conn?.action || '').trim().toLowerCase()
  if (raw === 'direct' || raw.includes('direct')) return 'direct'
  if (raw === 'block' || raw === 'reject' || raw === 'must_block' || raw.includes('block') || raw.includes('reject')) {
    return 'block'
  }
  if (raw.includes('dns') || raw.includes('mosdns')) return 'dns'
  return 'proxy'
}

export function normalizeConnectionRow(conn, idx = 0) {
  const srcIp = extractClientIp(conn)
  const dest =
    conn?.dst ||
    (conn?.dst_ip ? `${conn.dst_ip}${conn.dst_port ? ':' + conn.dst_port : ''}` : '') ||
    conn?.destination ||
    ''
  const host = conn?.domain || conn?.host || dest || '—'
  const outbound =
    (Array.isArray(conn?.chain) && conn.chain.length ? conn.chain.join(' → ') : '') ||
    conn?.outbound ||
    conn?.action ||
    '—'
  const primaryOutbound = conn?.outbound || conn?.chain?.[0] || conn?.action || ''
  const egressKind = classifyConnectionEgress(conn)
  const dnsHit = isDnsConnection(conn)
  const upBytes = toNum(conn?.upload_bytes)
  const downBytes = toNum(conn?.download_bytes)
  const totalBytes = upBytes + downBytes
  const protocol = String(conn?.network || conn?.protocol || 'tcp').toUpperCase()
  const processName = conn?.process || conn?.pname || conn?.process_name || ''

  return {
    key: conn?.id || conn?.connection_id || `conn-${idx}`,
    id: conn?.id || conn?.connection_id || '',
    srcIp,
    srcPort: conn?.src_port || '',
    host,
    dest,
    dstPort: Number(conn?.dst_port || 0) || null,
    protocol,
    outbound,
    primaryOutbound,
    egressKind,
    isDns: dnsHit,
    upBytes,
    downBytes,
    totalBytes,
    processName,
    rule: conn?.matched_rule || conn?.rule || '',
  }
}

export function buildClientTopology(connections = [], maxVisible = 6) {
  const rows = (Array.isArray(connections) ? connections : []).map((c, idx) =>
    normalizeConnectionRow(c, idx)
  )
  const map = new Map()

  for (const row of rows) {
    if (!row.srcIp) continue
    let entry = map.get(row.srcIp)
    if (!entry) {
      entry = {
        ip: row.srcIp,
        shortLabel: shortClientLabel(row.srcIp),
        conns: 0,
        upBytes: 0,
        downBytes: 0,
        totalBytes: 0,
        outboundCounts: { proxy: 0, direct: 0, dns: 0, block: 0 },
        connections: [],
      }
      map.set(row.srcIp, entry)
    }
    entry.conns += 1
    entry.upBytes += row.upBytes
    entry.downBytes += row.downBytes
    entry.totalBytes += row.totalBytes
    entry.outboundCounts[row.egressKind] = (entry.outboundCounts[row.egressKind] || 0) + 1
    if (row.isDns && row.egressKind !== 'dns') {
      entry.outboundCounts.dns += 1
    }
    entry.connections.push(row)
  }

  const allClients = Array.from(map.values()).sort(
    (a, b) => b.conns - a.conns || b.totalBytes - a.totalBytes || a.ip.localeCompare(b.ip)
  )

  const visible = allClients.slice(0, Math.max(1, maxVisible))
  const overflowCount = Math.max(0, allClients.length - visible.length)

  return {
    rows,
    allClients,
    visible,
    overflowCount,
    totalClients: allClients.length,
    byIp: map,
  }
}

export function resolveReverseLookup(egressKind, allClients = [], { dnsEngineActive = false } = {}) {
  const kind = String(egressKind || '').toLowerCase()
  if (!['proxy', 'direct', 'dns', 'block'].includes(kind)) {
    return { kind: '', matchedClients: [], matchedIps: new Set(), inferredDns: false }
  }

  let matched = allClients.filter((c) => (c.outboundCounts?.[kind] || 0) > 0)
  let inferredDns = false

  if (kind === 'dns' && matched.length === 0 && dnsEngineActive && allClients.length > 0) {
    matched = [...allClients]
    inferredDns = true
  }

  return {
    kind,
    matchedClients: matched,
    matchedIps: new Set(matched.map((c) => c.ip)),
    inferredDns,
  }
}

export function computeUpgradeSummary({ coreUpdateInfo, geodataInfo, dnsEngine } = {}) {
  const coreHasUpdate = Boolean(coreUpdateInfo?.has_update)
  const geoHasUpdate = Boolean(coreUpdateInfo?.geodata?.has_update)
  const cnIpCount = toNum(dnsEngine?.cn_ip?.entry_count)
  const cnIpMissing = Boolean(dnsEngine?.installed && dnsEngine?.enabled && cnIpCount === 0)
  const cnIpGuardActive = Boolean(dnsEngine?.cn_ip?.guard_active)

  const totalUpdates = (coreHasUpdate ? 1 : 0) + (geoHasUpdate ? 1 : 0) + (cnIpMissing ? 1 : 0)

  return {
    coreHasUpdate,
    geoHasUpdate,
    cnIpMissing,
    cnIpGuardActive,
    cnIpCount,
    geodataAssetCount: Array.isArray(geodataInfo?.assets) ? geodataInfo.assets.length : 0,
    totalUpdates,
    coreNodeUpdates: (coreHasUpdate ? 1 : 0) + (geoHasUpdate ? 1 : 0),
    dnsNodeNeedsAttention: cnIpMissing,
  }
}
