// Explicit presentation overrides for gateway nodes
export const presentationSource = '网关节点地理与家宽标识库'

export const presentation = {
  dmit: { region: '美国 · 洛杉矶', kind: '机房 IP', flag: 'us', lat: 34.0522, lon: -118.2437, z: 10, port: 443 },
  vm: { region: '美国 · 西雅图', kind: '机房 IP', flag: 'us', lat: 47.6062, lon: -122.3321, z: 10, port: 443 },
  hk: { region: '中国香港 · 葵涌', kind: '家庭住宅 IP', flag: 'hk', gold: true, lat: 22.356, lon: 114.13, z: 11, port: 443 },
  bwg: { region: '美国 · 洛杉矶', kind: '机房 IP', flag: 'us', lat: 34.0522, lon: -118.2437, z: 10, port: 443 },
  tw: { region: '新加坡', kind: '机房 IP', flag: 'sg', lat: 1.3521, lon: 103.8198, z: 11, port: 20086 },
  tws: { region: '中国台湾 · 彰化', kind: '家庭住宅 IP', flag: 'tw', gold: true, lat: 23.9833, lon: 120.45, z: 11, port: 20002 },
  'tw-nat': { region: '中国台湾 · 彰化', kind: '家庭住宅 IP', flag: 'tw', gold: true, lat: 23.9833, lon: 120.45, z: 11, port: 20002 },
}

/**
 * 解析 Mistgate 节点名称后缀元数据（如 "· IPv6"、"· 经 RU"、"· via XX"）
 */
export function formatNodeDisplayName(rawName) {
  if (!rawName || typeof rawName !== 'string') return ''
  const hadEmoji = /^[\u{1F1E6}-\u{1F1FF}]{2}/u.test(rawName)
  let cleaned = rawName.replace(/^[\u{1F1E6}-\u{1F1FF}]{2}\s*/u, '').trim()
  if (hadEmoji) {
    cleaned = cleaned.replace(/^(?:us|hk|tw|jp|sg|kr|de|nl|gb|uk|fr|ru|ca|au)\s*·\s*/i, '').trim()
  }
  return cleaned || rawName.trim()
}

export function parseMistgateNodeMeta(rawName) {
  if (!rawName || typeof rawName !== 'string') {
    return { baseName: '', ipv6: false, relay: null, badges: [] }
  }
  const parts = rawName.split(/\s*·\s*/).map((s) => s.trim()).filter(Boolean)
  const baseParts = []
  let ipv6 = false
  let relay = null
  const badges = []

  for (const part of parts) {
    if (/^ipv6$/i.test(part)) {
      ipv6 = true
      badges.push('IPv6')
      continue
    }
    const relayMatch = part.match(/^(?:经|via)\s+([A-Za-z0-9_-]+)$/i)
    if (relayMatch) {
      relay = relayMatch[1].toUpperCase()
      badges.push(part.startsWith('经') ? `经 ${relay}` : `via ${relay}`)
      continue
    }
    baseParts.push(part)
  }

  return {
    baseName: baseParts.join(' · ') || rawName.trim(),
    ipv6,
    relay,
    badges,
  }
}

const MISTGATE_FLAG_GEO = {
  us: { region: '美国', kind: 'Mistgate 节点', flag: 'us', lat: 37.7749, lon: -122.4194, z: 10, port: 443 },
  hk: { region: '中国香港', kind: 'Mistgate 节点', flag: 'hk', lat: 22.3193, lon: 114.1694, z: 11, port: 443 },
  tw: { region: '中国台湾', kind: 'Mistgate 节点', flag: 'tw', lat: 25.033, lon: 121.5654, z: 11, port: 443 },
  jp: { region: '日本 · 东京', kind: 'Mistgate 节点', flag: 'jp', lat: 35.6762, lon: 139.6503, z: 10, port: 443 },
  sg: { region: '新加坡', kind: 'Mistgate 节点', flag: 'sg', lat: 1.3521, lon: 103.8198, z: 11, port: 443 },
  kr: { region: '韩国 · 首尔', kind: 'Mistgate 节点', flag: 'kr', lat: 37.5665, lon: 126.978, z: 10, port: 443 },
  de: { region: '德国 · 法兰克福', kind: 'Mistgate 节点', flag: 'de', lat: 50.1109, lon: 8.6821, z: 10, port: 443 },
  nl: { region: '荷兰 · 阿姆斯特丹', kind: 'Mistgate 节点', flag: 'nl', lat: 52.3676, lon: 4.9041, z: 10, port: 443 },
  gb: { region: '英国 · 伦敦', kind: 'Mistgate 节点', flag: 'gb', lat: 51.5072, lon: -0.1276, z: 10, port: 443 },
  fr: { region: '法国 · 巴黎', kind: 'Mistgate 节点', flag: 'fr', lat: 48.8566, lon: 2.3522, z: 10, port: 443 },
  ru: { region: '俄罗斯 · 莫斯科', kind: 'Mistgate 节点', flag: 'ru', lat: 55.7558, lon: 37.6173, z: 10, port: 443 },
  ca: { region: '加拿大', kind: 'Mistgate 节点', flag: 'ca', lat: 43.6532, lon: -79.3832, z: 10, port: 443 },
  au: { region: '澳大利亚 · 悉尼', kind: 'Mistgate 节点', flag: 'au', lat: -33.8688, lon: 151.2093, z: 10, port: 443 },
}

function extractFlagCodeFromMistgateName(name) {
  if (!name || typeof name !== 'string') return ''
  const flagMatch = name.match(/[\u{1F1E6}-\u{1F1FF}]{2}/u)
  if (flagMatch) {
    const cps = [...flagMatch[0]].map((c) => c.codePointAt(0) - 0x1f1e6 + 65)
    if (cps.length === 2 && cps.every((n) => n >= 65 && n <= 90)) {
      return String.fromCharCode(...cps).toLowerCase()
    }
  }
  const clean = name.replace(/^[\u{1F1E6}-\u{1F1FF}]{2}\s*/u, '').trim()
  const prefixMatch = clean.match(/^([A-Za-z]{2})(?:\s*·|\s+)/)
  if (prefixMatch) {
    const iso = prefixMatch[1].toLowerCase()
    if (MISTGATE_FLAG_GEO[iso]) return iso
    if (iso === 'uk') return 'gb'
  }
  return ''
}

function findDynamicGeo(node, geoMap) {
  if (!geoMap || typeof geoMap !== 'object' || !node) return null
  if (node.id && geoMap[node.id]) return geoMap[node.id]
  if (node.name) {
    const byName = Object.values(geoMap).find((item) => item && item.name === node.name)
    if (byName) return byName
    if (geoMap[node.name]) return geoMap[node.name]
  }
  return null
}

export function nodePresentation(node, geoMap = null) {
  if (!node || !node.name) return null
  const dynGeo = findDynamicGeo(node, geoMap)
  const meta = parseMistgateNodeMeta(node.name)
  if (presentation[node.name]) {
    return {
      ...presentation[node.name],
      ...(dynGeo
        ? {
            as: dynGeo.as || null,
            owner: dynGeo.owner || null,
            ip: dynGeo.ip || null,
          }
        : {}),
    }
  }
  if (dynGeo) {
    return {
      region: dynGeo.region || [dynGeo.country, dynGeo.city].filter(Boolean).join(' · ') || '',
      kind: dynGeo.kind || '机房 IP',
      flag: (dynGeo.flag || '').toLowerCase(),
      lat: dynGeo.lat ?? null,
      lon: dynGeo.lon ?? null,
      z: dynGeo.z || 10,
      as: dynGeo.as || null,
      owner: dynGeo.owner || null,
      ip: dynGeo.ip || null,
      source: 'nexttrace',
      ipv6: meta.ipv6,
      relay: meta.relay,
      badges: meta.badges,
    }
  }
  if (meta.baseName && meta.baseName !== node.name && presentation[meta.baseName]) {
    return {
      ...presentation[meta.baseName],
      ipv6: meta.ipv6,
      relay: meta.relay,
      badges: meta.badges,
    }
  }
  const flagIso = extractFlagCodeFromMistgateName(node.name)
  if (flagIso && MISTGATE_FLAG_GEO[flagIso]) {
    return {
      ...MISTGATE_FLAG_GEO[flagIso],
      ipv6: meta.ipv6,
      relay: meta.relay,
      badges: meta.badges,
    }
  }
  return null
}

/** 统一获取节点健康与延迟（优先使用手动测速结果，与节点页和概览页完全同步） */
export function nodeHealth(node, manualProbes = {}) {
  if (!node) return { label: '未测', cls: '', ms: null, source: '实时延迟' }
  return manualProbes?.[node.id] || backgroundHealth(node)
}

function safeDecodeURIComponent(str) {
  if (!str) return ''
  try {
    return decodeURIComponent(str)
  } catch {
    return str
  }
}

function decodeBase64Json(rawB64) {
  const b64 = String(rawB64 || '').trim().replace(/-/g, '+').replace(/_/g, '/')
  if (!b64) return null
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4)
  const binary = atob(padded)
  try {
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0))
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return binary
  }
}

function encodeBase64Utf8(str) {
  const bytes = new TextEncoder().encode(String(str ?? ''))
  let binary = ''
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i])
  }
  return btoa(binary)
}

/**
 * 将新接入的节点分享链接自动对齐为当前网关双核引擎最优协议栈：
 *   - VLESS（非 XHTTP/SplitHTTP 且未显式指定 mux=off/h2mux）：
 *     自动移除与 Mux.Cool 互斥的 Vision flow，补齐 encryption=none、fp=chrome（TLS/REALITY 缺省时），
 *     并开启 mux=xray&concurrency=8&xudpConcurrency=4&xudpProxyUDP443=skip（配合全局 mux_warm_carriers: 6）。
 *   - VMess（非 XHTTP/SplitHTTP 且未显式指定 mux=off）：
 *     自动开启 mux="xray"、concurrency=8（共享热连接承载 TCP 与 XUDP）。
 *   - 其余协议（Hysteria2 / TUIC / Trojan / SS / AnyTLS / Juicity / SOCKS）保持原生最佳形态。
 */
export function normalizeNodeLinkForGateway(rawLink) {
  if (!rawLink || typeof rawLink !== 'string') return ''
  const raw = rawLink.trim().replace(/^['"]|['"]$/g, '')
  const schemeMatch = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//)
  if (!schemeMatch) return raw
  const scheme = schemeMatch[1].toLowerCase()

  if (scheme === 'vless') {
    try {
      const u = new URL(raw)
      const q = u.searchParams
      const type = String(q.get('type') || 'tcp').trim().toLowerCase()
      const muxRaw = String(q.get('mux') || '').trim().toLowerCase()
      const explicitOff = ['off', 'none', 'false', '0'].includes(muxRaw)
      const explicitH2 = muxRaw === 'h2mux' || muxRaw === 'h2'
      const isXhttp = type === 'xhttp' || type === 'splithttp'

      if (!isXhttp && !explicitOff && !explicitH2) {
        const flow = String(q.get('flow') || '').trim().toLowerCase()
        if (flow.includes('vision')) {
          q.delete('flow')
        }
        if (!q.get('encryption')) {
          q.set('encryption', 'none')
        }
        const sec = String(q.get('security') || '').trim().toLowerCase()
        if ((sec === 'reality' || sec === 'tls' || q.get('pbk')) && !q.get('fp')) {
          q.set('fp', 'chrome')
        }
        if (!q.get('type')) {
          q.set('type', 'tcp')
        }
        if (!q.get('mux')) {
          q.set('mux', 'xray')
        }
        if (!q.get('concurrency')) {
          q.set('concurrency', '8')
        }
        const netRestrict = String(q.get('network') || '').trim().toLowerCase()
        if (netRestrict !== 'tcp') {
          if (!q.get('xudpConcurrency')) {
            q.set('xudpConcurrency', '4')
          }
          if (!q.get('xudpProxyUDP443')) {
            q.set('xudpProxyUDP443', 'skip')
          }
        }
        return u.toString()
      }
      return raw
    } catch {
      return raw
    }
  }

  if (scheme === 'vmess') {
    let payload = raw.slice('vmess://'.length)
    let rawHash = ''
    const hashIdx = payload.indexOf('#')
    if (hashIdx >= 0) {
      rawHash = payload.slice(hashIdx)
      payload = payload.slice(0, hashIdx)
    }
    let queryParams = null
    const qIdx = payload.indexOf('?')
    if (qIdx >= 0) {
      queryParams = new URLSearchParams(payload.slice(qIdx + 1))
      payload = payload.slice(0, qIdx)
    }

    try {
      const decodedStr = decodeBase64Json(payload)
      const d = decodedStr ? JSON.parse(decodedStr) : null
      if (d && typeof d === 'object' && (d.add || d.host)) {
        const net = String(d.net || 'tcp').trim().toLowerCase()
        const isXhttp = net === 'xhttp' || net === 'splithttp'
        const muxVal = String(queryParams?.get('mux') ?? d.mux ?? '').trim().toLowerCase()
        const explicitOff = ['off', 'none', 'false', '0'].includes(muxVal)
        if (isXhttp || explicitOff) return raw

        const nextObj = { ...d }
        if (!nextObj.mux) {
          nextObj.mux = 'xray'
        }
        const curConc = queryParams?.get('concurrency') ?? nextObj.concurrency
        if (curConc === undefined || curConc === null || curConc === '') {
          nextObj.concurrency = 8
        } else if (queryParams?.has('concurrency') && nextObj.concurrency === undefined) {
          nextObj.concurrency = Number(curConc) || 8
        }
        if (queryParams?.has('xudpConcurrency') && nextObj.xudpConcurrency === undefined) {
          nextObj.xudpConcurrency = Number(queryParams.get('xudpConcurrency')) || 4
        }
        if (queryParams?.has('xudpProxyUDP443') && !nextObj.xudpProxyUDP443) {
          nextObj.xudpProxyUDP443 = queryParams.get('xudpProxyUDP443')
        }
        return `vmess://${encodeBase64Utf8(JSON.stringify(nextObj))}${rawHash}`
      }
    } catch {
      // fall through to URI-style vmess://
    }

    try {
      const u = new URL(raw)
      const q = u.searchParams
      const type = String(q.get('type') || 'tcp').trim().toLowerCase()
      const muxRaw = String(q.get('mux') || '').trim().toLowerCase()
      const explicitOff = ['off', 'none', 'false', '0'].includes(muxRaw)
      if (type !== 'xhttp' && type !== 'splithttp' && !explicitOff) {
        if (!q.get('mux')) q.set('mux', 'xray')
        if (!q.get('concurrency')) q.set('concurrency', '8')
        return u.toString()
      }
    } catch {
      return raw
    }
  }

  return raw
}

function parseIntOrNull(val) {
  if (val === undefined || val === null || val === '') return null
  const n = Number(val)
  return Number.isInteger(n) ? n : null
}

function portListIncludes443(spec) {
  for (const seg of String(spec || '').split(',')) {
    const s = seg.trim()
    if (!s) continue
    if (s.includes('-')) {
      const [lo, hi] = s.split('-').map((x) => Number(x.trim()))
      if (Number.isInteger(lo) && Number.isInteger(hi) && lo <= 443 && 443 <= hi) return true
    } else if (Number(s) === 443) {
      return true
    }
  }
  return false
}

function normalizeMuxInfo(muxRaw, concurrencyRaw, xudpConcurrencyRaw, xudpUdp443Raw) {
  const mux = String(muxRaw || '').trim().toLowerCase()
  const active = Boolean(mux && !['off', 'none', 'false', '0'].includes(mux))
  const concurrency = parseIntOrNull(concurrencyRaw)
  const xudpConcurrency = parseIntOrNull(xudpConcurrencyRaw)
  const xudpProxyUDP443 = String(xudpUdp443Raw || '').trim().toLowerCase()
  return {
    mux: active ? mux : '',
    concurrency: active ? concurrency : null,
    xudpConcurrency: active ? xudpConcurrency : null,
    xudpProxyUDP443: active ? xudpProxyUDP443 : '',
  }
}

function splitAuthorityHopPorts(rawUrl, scheme) {
  const rest = rawUrl.slice(scheme.length + 3)
  const tailIdx = rest.search(/[/?#]/)
  const authority = tailIdx >= 0 ? rest.slice(0, tailIdx) : rest
  const tail = tailIdx >= 0 ? rest.slice(tailIdx) : ''
  const atIdx = authority.lastIndexOf('@')
  const userinfo = atIdx >= 0 ? authority.slice(0, atIdx + 1) : ''
  const hostport = atIdx >= 0 ? authority.slice(atIdx + 1) : authority

  let colonIdx = -1
  if (hostport.startsWith('[')) {
    const rb = hostport.indexOf(']')
    if (rb >= 0 && hostport[rb + 1] === ':') colonIdx = rb + 1
  } else {
    colonIdx = hostport.lastIndexOf(':')
  }
  if (colonIdx < 0) return { normalizedUrl: rawUrl, hopPorts: '' }

  const portSpec = hostport.slice(colonIdx + 1)
  if (!portSpec.includes(',') && !portSpec.includes('-')) {
    return { normalizedUrl: rawUrl, hopPorts: '' }
  }
  const firstSeg = portSpec.split(',')[0].trim()
  const primaryPort = firstSeg.includes('-') ? firstSeg.split('-')[0].trim() : firstSeg
  if (!/^\d+$/.test(primaryPort)) return { normalizedUrl: rawUrl, hopPorts: '' }
  return {
    normalizedUrl: `${scheme}://${userinfo}${hostport.slice(0, colonIdx + 1)}${primaryPort}${tail}`,
    hopPorts: portSpec,
  }
}

function makeParsedNode(fields) {
  return {
    proto: '',
    host: '',
    port: 443,
    hopPorts: '',
    sni: '',
    path: '/',
    type: 'tcp',
    transport: 'tcp',
    tls: false,
    security: 'none',
    reality: false,
    ech: false,
    pbk: '',
    sid: '',
    fp: '',
    flow: '',
    mode: '',
    alpn: '',
    network: '',
    mux: '',
    concurrency: null,
    xudpConcurrency: null,
    xudpProxyUDP443: '',
    cipher: '',
    obfs: '',
    obfsPassword: '',
    uot: false,
    congestionControl: '',
    lanes: null,
    pin: '',
    udpQuic: null,
    hopInterval: null,
    insecure: false,
    name: '',
    ...fields,
  }
}

export const SUPPORTED_NODE_SCHEMES = [
  'flit',
  'vmess',
  'vless',
  'hysteria2',
  'hysteria',
  'hy2',
  'trojan',
  'ss',
  'tuic',
  'anytls',
  'juicity',
  'socks5',
  'socks4a',
  'socks4',
]

/** 从分享链接中解析 honk-core 支持的全部 9 类协议及其传输/安全/复用/混淆/跳端口参数 */
export function parseNodeLink(link) {
  if (!link || typeof link !== 'string') return null
  const raw = link.trim().replace(/^['"]|['"]$/g, '')
  const schemeMatch = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//)
  if (!schemeMatch) return null
  const scheme = schemeMatch[1].toLowerCase()

  // 0. Flit Lane (flit://<64-hex-token>@host:port?sni=...&lanes=8&quic=1&hop=20000-29999&hop_interval=60&pin=<64-hex>&insecure=0#name)
  if (scheme === 'flit') {
    try {
      const u = new URL(raw)
      const token = safeDecodeURIComponent(u.username || '').trim()
      if (!u.hostname || !/^[0-9a-fA-F]{64}$/.test(token)) return null
      const q = u.searchParams
      let lanes = 8
      if (q.has('lanes') && q.get('lanes') !== '') {
        const parsedLanes = parseIntOrNull(q.get('lanes'))
        if (parsedLanes === null || parsedLanes < 1 || parsedLanes > 8) return null
        lanes = parsedLanes
      }
      const rawPin = (q.get('pin') || q.get('pinSHA256') || '').trim()
      if (rawPin && !/^[0-9a-fA-F]{64}$/.test(rawPin)) return null
      let udpQuic = null
      const rawQuic = q.get('quic') ?? q.get('udp_quic')
      if (rawQuic !== null && rawQuic.trim() !== '') {
        const qv = rawQuic.trim().toLowerCase()
        if (['1', 'true', 'yes', 'on'].includes(qv)) udpQuic = true
        else if (['0', 'false', 'no', 'off'].includes(qv)) udpQuic = false
        else return null
      }
      let hopPorts = ''
      const rawHop = (q.get('hop') || q.get('mport') || '').trim()
      if (rawHop) {
        const hm = rawHop.match(/^(\d+)-(\d+)$/)
        if (!hm) return null
        const lo = Number(hm[1])
        const hi = Number(hm[2])
        if (!(lo >= 1 && lo <= hi && hi <= 65535)) return null
        hopPorts = `${lo}-${hi}`
      }
      let hopInterval = null
      const rawHopInterval = q.get('hop_interval') ?? q.get('hopInterval')
      if (rawHopInterval !== null && rawHopInterval.trim() !== '') {
        const parsedHi = parseIntOrNull(rawHopInterval)
        if (parsedHi === null || parsedHi < 1 || parsedHi > 3600) return null
        hopInterval = parsedHi
      }
      return makeParsedNode({
        proto: 'flit',
        host: u.hostname,
        port: Number(u.port) || 443,
        hopPorts,
        sni: q.get('sni') || q.get('peer') || u.hostname || '',
        path: '',
        type: 'tcp',
        transport: 'tcp',
        tls: true,
        security: 'tls',
        lanes,
        pin: rawPin.toLowerCase(),
        udpQuic,
        hopInterval,
        alpn: q.get('alpn') || '',
        insecure:
          q.get('insecure') === '1' ||
          q.get('insecure') === 'true' ||
          q.get('allow_insecure') === '1' ||
          q.get('allow_insecure') === 'true',
        name: u.hash ? safeDecodeURIComponent(u.hash.slice(1)) : '',
      })
    } catch {
      return null
    }
  }

  // 1. VMess (supports standard base64 JSON + trailing ?mux=xray&concurrency=8#remark, and URI style)
  if (scheme === 'vmess') {
    let payload = raw.slice('vmess://'.length)
    let fragName = ''
    const hashIdx = payload.indexOf('#')
    if (hashIdx >= 0) {
      fragName = safeDecodeURIComponent(payload.slice(hashIdx + 1))
      payload = payload.slice(0, hashIdx)
    }
    let queryParams = null
    const qIdx = payload.indexOf('?')
    if (qIdx >= 0) {
      queryParams = new URLSearchParams(payload.slice(qIdx + 1))
      payload = payload.slice(0, qIdx)
    }
    try {
      const decodedStr = decodeBase64Json(payload)
      const d = decodedStr ? JSON.parse(decodedStr) : null
      if (d && (d.add || d.host)) {
        const net = String(d.net || 'tcp').toLowerCase()
        const isTls = d.tls === 'tls' || d.tls === true
        const ech = Boolean(d.ech || queryParams?.get('ech'))
        const muxInfo = normalizeMuxInfo(
          queryParams?.get('mux') ?? d.mux,
          queryParams?.get('concurrency') ?? d.concurrency,
          queryParams?.get('xudpConcurrency') ?? d.xudpConcurrency,
          queryParams?.get('xudpProxyUDP443') ?? d.xudpProxyUDP443
        )
        return makeParsedNode({
          proto: 'vmess',
          host: String(d.add || d.host || '').trim(),
          port: Number(d.port) || 443,
          sni: d.sni || d.host || d.add || '',
          path: d.path || '/',
          type: net,
          transport: net,
          tls: isTls,
          security: isTls ? 'tls' : 'none',
          ech,
          fp: d.fp || queryParams?.get('fp') || '',
          mode: d.mode || queryParams?.get('mode') || '',
          alpn: d.alpn || queryParams?.get('alpn') || '',
          cipher: d.scy || d.security || '',
          ...muxInfo,
          name: fragName || d.ps || '',
        })
      }
    } catch {
      // fall through to URI-style vmess://uuid@host:port
    }
    try {
      const u = new URL(raw)
      const q = u.searchParams
      const type = (q.get('type') || 'tcp').toLowerCase()
      const security = (q.get('security') || q.get('tls') || 'none').toLowerCase()
      const tls = security === 'tls' || security === '1' || security === 'true'
      const muxInfo = normalizeMuxInfo(q.get('mux'), q.get('concurrency'), q.get('xudpConcurrency'), q.get('xudpProxyUDP443'))
      return makeParsedNode({
        proto: 'vmess',
        host: u.hostname,
        port: Number(u.port) || 443,
        sni: q.get('sni') || q.get('host') || '',
        path: safeDecodeURIComponent(q.get('path') || '/'),
        type,
        transport: type,
        tls,
        security: tls ? 'tls' : 'none',
        ech: Boolean(q.get('ech')),
        fp: q.get('fp') || '',
        mode: q.get('mode') || '',
        alpn: q.get('alpn') || '',
        ...muxInfo,
        name: u.hash ? safeDecodeURIComponent(u.hash.slice(1)) : '',
      })
    } catch {
      return null
    }
  }

  // 2. Hysteria2 / hy2 / hysteria (supports official :443,5000-6000 hop ports + ?mport= + obfs=salamander)
  if (scheme === 'hysteria2' || scheme === 'hy2' || scheme === 'hysteria') {
    const { normalizedUrl, hopPorts: authHops } = splitAuthorityHopPorts(raw, scheme)
    const canonicalUrl = normalizedUrl.replace(/^(?:hy2|hysteria):\/\//i, 'hysteria2://')
    try {
      const u = new URL(canonicalUrl)
      const q = u.searchParams
      const port = Number(u.port) || 443
      const hopPorts = authHops || q.get('mport') || ''
      const type = (q.get('type') || 'quic').toLowerCase()
      return makeParsedNode({
        proto: 'hysteria2',
        host: u.hostname,
        port,
        hopPorts,
        sni: q.get('sni') || q.get('peer') || u.hostname || '',
        path: safeDecodeURIComponent(q.get('path') || ''),
        type,
        transport: type,
        tls: true,
        security: 'tls',
        ech: Boolean(q.get('ech')),
        fp: q.get('fp') || q.get('pinSHA256') || '',
        alpn: q.get('alpn') || '',
        obfs: q.get('obfs') || '',
        obfsPassword: q.get('obfs-password') || '',
        insecure: q.get('insecure') === '1' || q.get('insecure') === 'true',
        name: u.hash ? safeDecodeURIComponent(u.hash.slice(1)) : '',
      })
    } catch {
      const m = raw.match(/@([^:/?#]+)(?::(\d+)(?:[,0-9-]+)?)?/)
      if (m) {
        return makeParsedNode({
          proto: 'hysteria2',
          host: m[1],
          port: Number(m[2]) || 443,
          hopPorts: authHops,
          sni: m[1],
          path: '',
          type: 'quic',
          transport: 'quic',
          tls: true,
          security: 'tls',
        })
      }
      return null
    }
  }

  // 3. VLESS (REALITY / TLS / Vision / XHTTP / SplitHTTP / Mux.Cool / H2Mux / XUDP / ECH)
  if (scheme === 'vless') {
    try {
      const u = new URL(raw)
      const q = u.searchParams
      const security = (q.get('security') || 'none').toLowerCase()
      const type = (q.get('type') || 'tcp').toLowerCase()
      const pbk = q.get('pbk') || ''
      const reality = security === 'reality' || Boolean(pbk)
      const tls = reality || security === 'tls'
      const muxInfo = normalizeMuxInfo(q.get('mux'), q.get('concurrency'), q.get('xudpConcurrency'), q.get('xudpProxyUDP443'))
      return makeParsedNode({
        proto: 'vless',
        host: u.hostname,
        port: Number(u.port) || 443,
        sni: q.get('sni') || q.get('host') || '',
        path: safeDecodeURIComponent(q.get('path') || '/'),
        type,
        transport: type,
        tls,
        security: reality ? 'reality' : security,
        reality,
        ech: Boolean(q.get('ech')),
        pbk,
        sid: q.get('sid') || '',
        fp: q.get('fp') || '',
        flow: q.get('flow') || '',
        packetEncoding: q.get('packetEncoding') || '',
        mode: q.get('mode') || '',
        alpn: q.get('alpn') || '',
        network: q.get('network') || '',
        ...muxInfo,
        name: u.hash ? safeDecodeURIComponent(u.hash.slice(1)) : '',
      })
    } catch {
      const m = raw.match(/@([^:/?#]+):(\d+)/)
      if (m) return makeParsedNode({ proto: 'vless', host: m[1], port: Number(m[2]) || 443 })
      return null
    }
  }

  // 4. TUIC / Juicity (QUIC-native UDP protocols)
  if (scheme === 'tuic' || scheme === 'juicity') {
    try {
      const u = new URL(raw)
      const q = u.searchParams
      return makeParsedNode({
        proto: scheme,
        host: u.hostname,
        port: Number(u.port) || 443,
        sni: q.get('sni') || u.hostname || '',
        path: '',
        type: 'quic',
        transport: 'quic',
        tls: true,
        security: 'tls',
        ech: Boolean(q.get('ech')),
        alpn: q.get('alpn') || '',
        congestionControl: q.get('congestion_control') || '',
        insecure:
          q.get('insecure') === '1' ||
          q.get('insecure') === 'true' ||
          q.get('allow_insecure') === '1' ||
          q.get('allow_insecure') === 'true',
        name: u.hash ? safeDecodeURIComponent(u.hash.slice(1)) : '',
      })
    } catch {
      return null
    }
  }

  // 5. AnyTLS
  if (scheme === 'anytls') {
    try {
      const u = new URL(raw)
      const q = u.searchParams
      return makeParsedNode({
        proto: 'anytls',
        host: u.hostname,
        port: Number(u.port) || 443,
        sni: q.get('sni') || u.hostname || '',
        path: '',
        type: 'tcp',
        transport: 'tcp',
        tls: true,
        security: 'tls',
        ech: Boolean(q.get('ech')),
        fp: q.get('fp') || '',
        alpn: q.get('alpn') || '',
        network: q.get('network') || '',
        insecure: q.get('insecure') === '1' || q.get('insecure') === 'true',
        name: u.hash ? safeDecodeURIComponent(u.hash.slice(1)) : '',
      })
    } catch {
      return null
    }
  }

  // 6. Trojan & Shadowsocks (SIP002 + legacy full-base64 + SS-2022 + uot-v2)
  if (scheme === 'trojan' || scheme === 'ss') {
    if (scheme === 'ss' && !raw.includes('@')) {
      // Legacy ss://base64(method:password@host:port)#name
      try {
        let payload = raw.slice('ss://'.length)
        let name = ''
        const hashIdx = payload.indexOf('#')
        if (hashIdx >= 0) {
          name = safeDecodeURIComponent(payload.slice(hashIdx + 1))
          payload = payload.slice(0, hashIdx)
        }
        const decoded = decodeBase64Json(payload) || ''
        const at = decoded.lastIndexOf('@')
        if (at > 0) {
          const cipher = decoded.slice(0, at).split(':')[0] || ''
          const hp = decoded.slice(at + 1)
          const parsedUrl = new URL(`ss://u@${hp}`)
          return makeParsedNode({
            proto: 'ss',
            host: parsedUrl.hostname,
            port: Number(parsedUrl.port) || 443,
            type: 'tcp',
            transport: 'tcp',
            cipher,
            name,
          })
        }
      } catch {
        // fall through
      }
    }
    try {
      const u = new URL(raw)
      const q = u.searchParams
      const type = (q.get('type') || 'tcp').toLowerCase()
      const security = (q.get('security') || (scheme === 'trojan' ? 'tls' : 'none')).toLowerCase()
      const pbk = q.get('pbk') || ''
      const reality = security === 'reality' || Boolean(pbk)
      const tls = reality || security === 'tls' || scheme === 'trojan'
      let cipher = ''
      if (scheme === 'ss' && u.username) {
        const decUser = safeDecodeURIComponent(u.username)
        if (decUser.includes(':')) {
          cipher = decUser.split(':')[0]
        } else {
          try {
            const decoded = decodeBase64Json(decUser) || ''
            if (decoded.includes(':')) cipher = decoded.split(':')[0]
          } catch {
            // ignore
          }
        }
      }
      const uotRaw = String(q.get('uot') || q.get('udp-over-tcp') || '').toLowerCase()
      const uot = uotRaw === '1' || uotRaw === 'true' || uotRaw.startsWith('uot')
      const muxInfo = normalizeMuxInfo(q.get('mux'), q.get('concurrency'), q.get('xudpConcurrency'), q.get('xudpProxyUDP443'))
      return makeParsedNode({
        proto: scheme,
        host: u.hostname,
        port: Number(u.port) || 443,
        sni: q.get('sni') || q.get('peer') || q.get('host') || (scheme === 'trojan' ? u.hostname : ''),
        path: safeDecodeURIComponent(q.get('path') || '/'),
        type,
        transport: type,
        tls,
        security: reality ? 'reality' : security,
        reality,
        ech: Boolean(q.get('ech')),
        pbk,
        sid: q.get('sid') || '',
        fp: q.get('fp') || '',
        flow: q.get('flow') || '',
        mode: q.get('mode') || '',
        alpn: q.get('alpn') || '',
        network: q.get('network') || '',
        cipher,
        obfs: q.get('obfs') || q.get('plugin') || '',
        uot,
        ...muxInfo,
        name: u.hash ? safeDecodeURIComponent(u.hash.slice(1)) : '',
      })
    } catch {
      const m = raw.match(/@([^:/?#]+):(\d+)/)
      if (m) {
        return makeParsedNode({
          proto: scheme,
          host: m[1],
          port: Number(m[2]) || 443,
          sni: scheme === 'trojan' ? m[1] : '',
          tls: scheme === 'trojan',
          security: scheme === 'trojan' ? 'tls' : 'none',
        })
      }
    }
  }

  // 7. SOCKS5 / SOCKS4 / SOCKS4a
  if (scheme === 'socks5' || scheme === 'socks4' || scheme === 'socks4a') {
    try {
      const u = new URL(raw)
      return makeParsedNode({
        proto: scheme,
        host: u.hostname,
        port: Number(u.port) || 1080,
        type: 'tcp',
        transport: 'tcp',
        tls: false,
        security: 'none',
        name: u.hash ? safeDecodeURIComponent(u.hash.slice(1)) : '',
      })
    } catch {
      return null
    }
  }

  return null
}

/**
 * 基于 honk-core ProtocolDescriptor 能力模型，把节点协议栈与真实用法总结为清晰可读的规格画像。
 */
export function describeNodeProtocol(node, cfg = null, opts = null) {
  const parsed = cfg?.parsed || cfg || null
  const proto = String(parsed?.proto || node?.protocol || '').toLowerCase()
  const isDeGwdProfile = String(opts?.linkProfile || '').toLowerCase() === 'de-gwd'
  const protoNames = {
    flit: 'Flit',
    vmess: 'VMess',
    vless: 'VLESS',
    hysteria2: 'HY2',
    hysteria: 'HY2',
    hy2: 'HY2',
    trojan: 'Trojan',
    ss: 'SS',
    tuic: 'TUIC',
    anytls: 'AnyTLS',
    juicity: 'Juicity',
    socks5: 'SOCKS5',
    socks4: 'SOCKS4',
    socks4a: 'SOCKS4a',
  }
  const protoLabel = protoNames[proto] || (proto ? proto.toUpperCase() : '—')

  const transportRaw = String(parsed?.type || parsed?.transport || node?.stream_transport || '').toLowerCase()
  const transportMap = {
    tcp: 'TCP',
    ws: 'WS',
    websocket: 'WS',
    grpc: 'gRPC',
    xhttp: 'XHTTP',
    splithttp: 'XHTTP',
    quic: 'QUIC',
  }
  const transportLabel =
    transportMap[transportRaw] ||
    (proto === 'flit'
      ? 'TCP'
      : ['hysteria2', 'hy2', 'hysteria', 'tuic', 'juicity'].includes(proto)
        ? 'QUIC'
        : transportRaw
          ? transportRaw.toUpperCase()
          : '')

  let securityLabel = ''
  if (parsed?.reality || /reality/i.test(node?.name || '')) securityLabel = 'REALITY'
  else if (parsed?.ech) securityLabel = 'TLS+ECH'
  else if (parsed?.tls || ['flit', 'hysteria2', 'hy2', 'hysteria', 'tuic', 'juicity', 'anytls', 'trojan'].includes(proto)) securityLabel = 'TLS'
  else if (proto === 'ss' && /^2022-/i.test(parsed?.cipher || '')) securityLabel = 'SS-2022'

  const configuredMux = String(parsed?.mux || '').toLowerCase()
  const isVision = /vision/i.test(parsed?.flow || '')
  const isXhttp = transportLabel === 'XHTTP'
  const isDeGwdMux1 =
    isDeGwdProfile &&
    ((proto === 'vmess' && !isXhttp) ||
      (proto === 'vless' && !isVision && !isXhttp && configuredMux === 'xray'))
  const deGwdHideMux = isDeGwdProfile && !isDeGwdMux1 && (proto === 'vmess' || proto === 'vless')
  const mux = deGwdHideMux ? '' : isDeGwdMux1 ? 'xray' : configuredMux
  const muxActive = Boolean(mux)
  let muxLabel = ''
  if (isDeGwdMux1) {
    muxLabel = 'Mux×1'
  } else if (mux === 'xray') {
    muxLabel = parsed?.concurrency && parsed.concurrency > 0 ? `Mux×${parsed.concurrency}` : 'Mux.Cool'
  } else if (mux === 'h2mux') {
    muxLabel = parsed?.concurrency && parsed.concurrency > 0 ? `H2Mux×${parsed.concurrency}` : 'H2Mux'
  } else if (muxActive) {
    muxLabel = 'Mux'
  }

  const network = String(parsed?.network || '').toLowerCase()
  const encoding = String(parsed?.packetEncoding || '').toLowerCase()
  let xudpLabel = ''
  if (network !== 'tcp' && (!encoding || encoding === 'auto' || encoding === 'xudp')) {
    if (isDeGwdMux1 && configuredMux === 'xray' && parsed?.xudpConcurrency > 0) {
      xudpLabel = 'XUDP×1'
    } else if (configuredMux === 'xray' && parsed?.xudpConcurrency > 0) {
      xudpLabel = `XUDP×${parsed.xudpConcurrency}`
    } else if (proto === 'vless' && encoding === 'xudp') {
      xudpLabel = 'XUDP'
    }
  }

  const isQuicProto = ['hysteria2', 'hy2', 'hysteria', 'tuic', 'juicity'].includes(proto)
  const port = node?.port ?? parsed?.port ?? null
  const hopPorts = parsed?.hopPorts || ''
  const portText = hopPorts || (port != null ? String(port) : '')
  const udp443 = isQuicProto && (Number(port) === 443 || (hopPorts ? portListIncludes443(hopPorts) : false))

  const udpCapable =
    proto === 'socks4' || proto === 'socks4a'
      ? false
      : network
        ? network.includes('udp')
        : true

  const warmCapable =
    proto === 'flit' ||
    muxActive ||
    (xudpLabel !== 'XUDP' && Boolean(xudpLabel)) ||
    transportLabel === 'XHTTP' ||
    isQuicProto ||
    (proto === 'trojan' && (!transportLabel || transportLabel === 'TCP'))

  const featureBadges = []
  if (proto === 'flit') {
    const lanes = Number.isInteger(parsed?.lanes) && parsed.lanes > 0 ? parsed.lanes : 8
    featureBadges.push(`Lane×${lanes}`)
    if (parsed?.udpQuic !== false) featureBadges.push('QUIC/H3')
    if (parsed?.pin) featureBadges.push('Pin')
  }
  if (isVision) featureBadges.push('Vision')
  if (muxLabel) featureBadges.push(muxLabel)
  if (xudpLabel) featureBadges.push(xudpLabel)
  if (parsed?.ech && securityLabel !== 'TLS+ECH') featureBadges.push('ECH')
  if (hopPorts) featureBadges.push('跳端口')
  if (parsed?.obfs) featureBadges.push(parsed.obfs === 'salamander' ? 'Salamander' : parsed.obfs)
  if (parsed?.uot) featureBadges.push('UoT')
  if (proto === 'ss' && /^2022-/i.test(parsed?.cipher || '') && securityLabel !== 'SS-2022') featureBadges.push('SS-2022')

  const stackParts = [protoLabel, securityLabel, transportLabel, ...featureBadges].filter(Boolean)

  let capabilitiesNote = ''
  if (proto === 'flit') {
    capabilitiesNote = 'Flit 多车道热连接池（Express + Data 分离 · 无阻塞热轮换）'
  } else if (isQuicProto) {
    capabilitiesNote = udp443
      ? 'QUIC 原生并发 · UDP/443（自动避让 QUIC 阻断）'
      : 'QUIC 原生多路复用与原生 UDP 转发'
  } else if (isDeGwdMux1) {
    capabilitiesNote = '单流隔离预热池（Mux×1 · 零队头阻塞）'
  } else if (muxActive) {
    capabilitiesNote = '已启用多路复用热连接池，适合高并发拉满带宽'
  } else if (transportLabel === 'XHTTP') {
    capabilitiesNote = 'XHTTP 物理会话池，抗干扰与穿透能力强'
  } else if (isVision) {
    capabilitiesNote = 'XTLS-Vision 流控，零额外封装损耗'
  } else if (proto === 'vmess' || proto === 'vless') {
    capabilitiesNote = udpCapable ? '标准单流模式（支持 TCP/UDP）' : '仅 TCP 模式'
  } else if (proto === 'anytls') {
    capabilitiesNote = 'AnyTLS 填充会话池，抗指纹识别'
  } else if (proto === 'trojan') {
    capabilitiesNote = transportLabel === 'TCP' ? 'Trojan TCP 预热连接池' : `Trojan over ${transportLabel}`
  } else if (proto === 'ss') {
    capabilitiesNote = parsed?.cipher ? `加密 ${parsed.cipher}` : 'Shadowsocks 轻量代理'
  }

  return {
    proto,
    protoLabel,
    securityLabel,
    transportLabel,
    portText,
    hopPorts,
    muxActive,
    muxLabel,
    xudpLabel,
    isVision,
    isQuicProto,
    udpCapable,
    udp443,
    warmCapable,
    featureBadges: featureBadges.slice(0, 4),
    usageSummary: stackParts.join(' · '),
    capabilitiesNote,
  }
}

/**
 * 遍历 config?.content 和 config?.sources（包括 config.dae 和 config.d/10-nodes.dae 等所有 source），
 * 提取每个节点名对应的原始分享链接 rawLink、所在 sourceId、sourcePath，以及 parseNodeLink(rawLink) 解析出的详细连接参数。
 */
export function extractNodesFromConfig(config) {
  if (!config || typeof config !== 'object') return {}
  const map = {}
  const sourcesToScan = []
  if (typeof config.content === 'string' && config.content.trim()) {
    sourcesToScan.push({
      id: config.id || 'config.dae',
      path: config.path || 'config.dae',
      content: config.content,
    })
  }
  if (Array.isArray(config.sources)) {
    for (const s of config.sources) {
      if (s && typeof s.content === 'string' && s.content.trim()) {
        sourcesToScan.push({
          id: s.id || s.path || 'config.dae',
          path: s.path || s.id || 'config.dae',
          content: s.content,
        })
      }
    }
  }

  const NODE_LINK_RE =
    /^(?:['"]([^'"]+)['"]|([a-zA-Z0-9_.一-龥-]+))\s*:\s*['"]((?:flit|vmess|vless|hysteria2|hysteria|hy2|trojan|ss|tuic|anytls|juicity|socks5|socks4a|socks4):\/\/[^'"]+)['"]/i

  for (const src of sourcesToScan) {
    const lines = src.content.split(/\r?\n/)
    for (const line of lines) {
      const trimmed = line.trim()
      if (!trimmed || trimmed.startsWith('#')) continue
      const m = trimmed.match(NODE_LINK_RE)
      if (!m) continue
      const nodeName = (m[1] || m[2] || '').trim()
      const rawLink = (m[3] || '').trim()
      if (!nodeName || !rawLink) continue
      const parsed = parseNodeLink(rawLink)
      map[nodeName] = {
        ...(parsed || {}),
        name: nodeName,
        linkName: parsed?.name || '',
        rawLink,
        sourceId: src.id,
        sourcePath: src.path,
        parsed: parsed || null,
      }
    }
  }
  return map
}

/**
 * 将新节点插入 DAE 配置的 `node { ... }` 块闭合 `}` 之前，
 * 严格跳过注释与字符串字面量，避免误插到末尾的 `subscription { }` 等其他块中。
 * 未找到有效 `node { ... }` 块时返回 `null`。
 */
export function insertNodeIntoDaeContent(content, name, link) {
  if (typeof content !== 'string' || !content) return null
  const len = content.length
  let i = 0
  let depth = 0
  let inQuote = ''
  let nodeBlockClose = -1
  let nodeBlockOpen = -1

  while (i < len) {
    const ch = content[i]
    if (inQuote) {
      if (ch === '\\') {
        i += 2
        continue
      }
      if (ch === inQuote) inQuote = ''
      i += 1
      continue
    }
    if (ch === '#') {
      const nl = content.indexOf('\n', i)
      i = nl === -1 ? len : nl + 1
      continue
    }
    if (ch === "'" || ch === '"') {
      inQuote = ch
      i += 1
      continue
    }
    if (depth === 0 && content.startsWith('node', i)) {
      const prev = i > 0 ? content[i - 1] : ''
      const afterIdx = i + 4
      const next = afterIdx < len ? content[afterIdx] : ''
      const prevOk = !prev || !/[a-zA-Z0-9_-]/.test(prev)
      const nextOk = !next || /\s|\{/.test(next)
      if (prevOk && nextOk) {
        let j = afterIdx
        while (j < len && /\s/.test(content[j])) j += 1
        if (content[j] === '{') {
          nodeBlockOpen = j
          depth = 1
          i = j + 1
          continue
        }
      }
    }
    if (ch === '{') {
      depth += 1
    } else if (ch === '}') {
      depth -= 1
      if (depth === 0 && nodeBlockOpen >= 0) {
        nodeBlockClose = i
        break
      }
    }
    i += 1
  }

  if (nodeBlockOpen < 0 || nodeBlockClose < 0) return null
  const eol = content.includes('\r\n') ? '\r\n' : '\n'
  const formattedName = /^[a-zA-Z0-9_-]+$/.test(name) ? name : `'${name}'`
  const entry = `    ${formattedName}: '${link}'`
  const before = content.slice(0, nodeBlockClose)
  const after = content.slice(nodeBlockClose)
  const inner = content.slice(nodeBlockOpen + 1, nodeBlockClose)
  const trimmedBefore = before.replace(/[ \t]+$/, '')
  const sep = inner.trim() === '' ? (trimmedBefore.endsWith('\n') ? '' : eol) : (trimmedBefore.endsWith('\n') ? '' : eol)
  return `${trimmedBefore}${sep}${entry}${eol}${after}`
}

// Web Mercator world pixels. Tiles remain 256px at every viewport size.
export function mapTiles(geo, rangeX = 2) {
  if (!geo || typeof geo.lat !== 'number' || typeof geo.lon !== 'number') return []
  const z = geo.z || 10
  const n = 2 ** z
  const lat = Math.max(-85.05112878, Math.min(85.05112878, geo.lat)) * Math.PI / 180
  const x = (geo.lon + 180) / 360 * n
  const y = (1 - Math.asinh(Math.tan(lat)) / Math.PI) / 2 * n
  const tiles = []
  for (let dx = -rangeX; dx <= rangeX; dx++) for (let dy = -1; dy <= 1; dy++) {
    const tx = Math.floor(x) + dx, ty = Math.floor(y) + dy
    if (ty < 0 || ty >= n) continue
    tiles.push({
      key: `${tx}/${ty}`,
      url: `https://tile.openstreetmap.org/${z}/${((tx % n) + n) % n}/${ty}.png`,
      left: (tx - x) * 256,
      top: (ty - y) * 256,
    })
  }
  return tiles
}

function formatFailedHealth(entry, source = '实时延迟') {
  const state = String(entry?.state || '')
  const err = String(entry?.error || '')
  const status = String(entry?.probe_status || '')
  const reason = typeof entry?.reason === 'string' ? entry.reason : ''
  if (state === 'not_probed' || status === 'not_probed') {
    return { label: '未测', cls: '', ms: null, reason: '', source }
  }
  if (state === 'probe_failed' || err === 'probe_failed' || status === 'probe_failed') {
    return {
      label: '探测失败',
      cls: 'warn',
      ms: null,
      reason,
      at: entry?.observed_at,
      source,
    }
  }
  if (state === 'unavailable' || err === 'node_unreachable' || status === 'node_unreachable') {
    return {
      label: '不可用',
      cls: 'bad',
      ms: null,
      reason,
      at: entry?.observed_at,
      source,
    }
  }
  return {
    label: state === 'unhealthy' || err === 'deadline' ? '超时' : '不可用',
    cls: 'bad',
    ms: null,
    reason,
    at: entry?.observed_at,
    source,
  }
}

/**
 * 后台实时延迟状态
 */
export function backgroundHealth(node) {
  const allData = (node?.health || []).filter(h => h.purpose === 'data')
  const sortLatest = (arr) =>
    [...arr].sort((a, b) => (Date.parse(b.observed_at) || 0) - (Date.parse(a.observed_at) || 0))[0]
  const latestWarm = sortLatest(allData.filter(h => h.warmth !== 'cold'))
  if (latestWarm) {
    const raw = latestWarm.latency_ms
    const ok = latestWarm.state === 'healthy' && !latestWarm.error && typeof raw === 'number' && Number.isFinite(raw) && raw >= 0
    if (ok) {
      return {
        label: '正常',
        cls: 'ok',
        ms: Math.max(1, Math.round(raw)),
        reason: '',
        at: latestWarm.observed_at,
        source: '实时延迟',
      }
    }
    return formatFailedHealth(latestWarm, '实时延迟')
  }
  const latestAny = sortLatest(allData)
  if (latestAny && (latestAny.state !== 'healthy' || !!latestAny.error)) {
    return formatFailedHealth(latestAny, '实时延迟')
  }
  return { label: '未测', cls: '', ms: null, reason: '', source: '实时延迟' }
}

export const PROBE_PROTOCOLS = [
  { value: 'http', label: 'HTTP', title: '经代理热连接 HTTP 端到端真实延迟测速（排除冷握手叠加）' },
  { value: 'tcp_connect', label: 'TCP', title: '直连节点服务器端口 TCP 握手 RTT 测速' },
]

export function probeProtocolLabel(kind = 'tcp_connect') {
  const hit = PROBE_PROTOCOLS.find((p) => p.value === kind)
  if (hit) return hit.label
  if (kind === 'dns') return 'DNS'
  const raw = String(kind || '').trim()
  return raw ? raw.toUpperCase() : 'TCP'
}

export function buildProbeOptions(kind = 'tcp_connect') {
  if (kind === 'http') return { kind: 'http', transport: ['tcp'], warmth: 'warm' }
  if (kind === 'dns') return { kind: 'dns', transport: ['udp'] }
  return { kind: 'tcp_connect', transport: ['tcp'] }
}

const PROBE_ERROR_LABELS = {
  deadline: '超时',
  cancelled: '已取消',
  address_unavailable: '地址不可达',
  local_refusal: '本地拒绝',
  probe_failed: '探测失败',
  node_unreachable: '不可用',
  no_node_address: '无节点地址',
  no_eligible_leaf: '无可用出口',
}

function rowMatchesNodeId(row, id) {
  if (!row || !id) return false
  return (
    row.resolved_leaf_node_id === id ||
    row.member_id === id ||
    row.node_id === id ||
    row.target?.node_id === id
  )
}

/**
 * 手动 probes job 结果
 */
export function probeResults(operation, nodeIds, options = {}) {
  const kind = options?.kind || operation?.result?.kind || operation?.kind || 'tcp_connect'
  const protoLabel = probeProtocolLabel(kind)
  const succeeded = operation?.status === 'succeeded'
  const rows = operation?.result?.results || []

  return Object.fromEntries(nodeIds.map(id => {
    const row = rows.find(r => rowMatchesNodeId(r, id)) || (nodeIds.length === 1 && rows.length === 1 ? rows[0] : null)
    const probeStatus = typeof row?.probe_status === 'string' ? row.probe_status : ''
    const stateVal = typeof row?.state === 'string' ? row.state : ''
    const statusVal = typeof row?.status === 'string' ? row.status : ''
    const effectiveStatus = probeStatus || stateVal || statusVal
    if (
      succeeded &&
      (probeStatus === 'not_probed' ||
        stateVal === 'not_probed' ||
        (!probeStatus && !stateVal && statusVal === 'not_probed' && !row?.error))
    ) {
      return [
        id,
        {
          ms: null,
          cls: '',
          label: '未测',
          reason: '',
          kind,
          protocol: protoLabel,
          source: `手动 ${protoLabel} 测速`,
          at: row?.observed_at || operation?.finished_at || new Date().toISOString(),
        },
      ]
    }
    const failStates = ['failed', 'cancelled', 'unhealthy', 'unavailable', 'probe_failed', 'node_unreachable']
    const explicitFailed = failStates.includes(probeStatus) || failStates.includes(stateVal)
    const legacyStatusFailed = !probeStatus && !stateVal && failStates.includes(statusVal)
    const failed =
      !succeeded ||
      !!row?.error ||
      explicitFailed ||
      legacyStatusFailed
    const raw = row?.latency_ms
    const usable = typeof raw === 'number' && Number.isFinite(raw) && raw >= 0
    const ms = !failed && usable ? Math.max(1, Math.round(raw)) : null
    const errCode = typeof row?.error === 'string' ? row.error : ''
    const isExplicitUnreachable =
      probeStatus === 'node_unreachable' ||
      stateVal === 'node_unreachable' ||
      (!probeStatus && !stateVal && statusVal === 'node_unreachable')
    const isExplicitProbeFailed =
      !isExplicitUnreachable &&
      (probeStatus === 'probe_failed' ||
        stateVal === 'probe_failed' ||
        (!probeStatus && !stateVal && statusVal === 'probe_failed'))
    const statusLabel = isExplicitProbeFailed
      ? '探测失败'
      : isExplicitUnreachable
        ? '不可用'
        : null
    const failLabel =
      operation?.status === 'cancelled'
        ? '已取消'
        : statusLabel ||
          PROBE_ERROR_LABELS[errCode] ||
          (effectiveStatus === 'unavailable' || stateVal === 'unavailable' ? '不可用' : '失败')
    const failCls =
      operation?.status !== 'cancelled' &&
      (isExplicitProbeFailed || (!isExplicitUnreachable && errCode === 'probe_failed'))
        ? 'warn'
        : 'bad'
    return [
      id,
      {
        ms,
        cls: failed ? failCls : ms == null ? '' : 'ok',
        label: failed
          ? failLabel
          : ms == null
            ? '暂无数据'
            : '完成',
        reason: typeof row?.reason === 'string' ? row.reason : '',
        kind,
        protocol: protoLabel,
        source: `手动 ${protoLabel} 测速`,
        at: row?.observed_at || operation?.finished_at || new Date().toISOString(),
      },
    ]
  }))
}
