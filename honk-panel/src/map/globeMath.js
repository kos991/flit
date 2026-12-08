/**
 * Pure offline 2D map geometry, Haversine distance, IATA hub lookup,
 * gateway WAN metadata resolution, and city-hub aggregation.
 * Zero external dependencies, zero DOM requirements — fully testable in Node.
 */

export const DEG2RAD = Math.PI / 180
export const RAD2DEG = 180 / Math.PI
export const EARTH_RADIUS_KM = 6371.0088
// Speed of light in silica optical fiber ≈ 200 km/ms (round-trip ≈ distance / 100 ms)
export const FIBER_LIGHT_KM_PER_MS = 200

/**
 * Exact great-circle Haversine distance in kilometers.
 */
export function haversineKm(lat1, lon1, lat2, lon2) {
  const dLat = (lat2 - lat1) * DEG2RAD
  const dLon = (lon2 - lon1) * DEG2RAD
  const p1 = lat1 * DEG2RAD
  const p2 = lat2 * DEG2RAD
  const sinDLat = Math.sin(dLat / 2)
  const sinDLon = Math.sin(dLon / 2)
  const a = sinDLat * sinDLat + Math.cos(p1) * Math.cos(p2) * sinDLon * sinDLon
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(Math.max(0, 1 - a)))
  return EARTH_RADIUS_KM * c
}

/**
 * Theoretical minimum optical-fiber round-trip latency (ms) for a great-circle distance.
 */
export function fiberMinRttMs(distanceKm) {
  if (!Number.isFinite(distanceKm) || distanceKm <= 0) return 0
  return (2 * distanceKm) / FIBER_LIGHT_KM_PER_MS
}

/**
 * Ratio of theoretical fiber speed-of-light RTT to measured RTT (1..99%).
 */
export function routeEfficiencyPct(distanceKm, actualMs) {
  if (!Number.isFinite(distanceKm) || distanceKm <= 0) return null
  if (!Number.isFinite(actualMs) || actualMs <= 0) return null
  const minRtt = fiberMinRttMs(distanceKm)
  return Math.max(1, Math.min(99, Math.round((minRtt / actualMs) * 100)))
}

/**
 * Index WORLD_ATLAS flat Mercator polygons with tight bounding boxes for fast 2D culling.
 */
export function indexFlatAtlas(worldAtlas) {
  const W = worldAtlas?.W || 16384
  const buildLayer = (list, closed) =>
    (list || [])
      .filter((pts) => Array.isArray(pts) && pts.length >= (closed ? 6 : 4))
      .map((pts) => {
        let minX = Infinity
        let minY = Infinity
        let maxX = -Infinity
        let maxY = -Infinity
        for (let i = 0; i < pts.length; i += 2) {
          const x = pts[i]
          const y = pts[i + 1]
          if (x < minX) minX = x
          if (x > maxX) maxX = x
          if (y < minY) minY = y
          if (y > maxY) maxY = y
        }
        return { pts, minX, minY, maxX, maxY, closed }
      })

  return {
    W,
    land: buildLayer(worldAtlas?.land, true),
    lakes: buildLayer(worldAtlas?.lakes, true),
    borders: buildLayer(worldAtlas?.borders, false),
    admin1: buildLayer(worldAtlas?.admin1, false),
    rivers: buildLayer(worldAtlas?.rivers, false),
  }
}

/* ---------------- Comprehensive IATA & Coordinate Nearest-Airport Lookup ---------------- */

export const CITY_IATA_TABLE = [
  // US / North America
  ['洛杉矶', 'LAX', '洛杉矶'],
  ['los angeles', 'LAX', '洛杉矶'],
  ['阿纳海姆', 'LAX', '洛杉矶'],
  ['尔湾', 'LAX', '洛杉矶'],
  ['西雅图', 'SEA', '西雅图'],
  ['seattle', 'SEA', '西雅图'],
  ['肯特', 'SEA', '肯特'],
  ['kent', 'SEA', '肯特'],
  ['塔科马', 'SEA', '西雅图'],
  ['波特兰', 'PDX', '波特兰'],
  ['portland', 'PDX', '波特兰'],
  ['圣何塞', 'SJC', '圣何塞'],
  ['san jose', 'SJC', '圣何塞'],
  ['圣克拉拉', 'SJC', '圣何塞'],
  ['桑尼维尔', 'SJC', '圣何塞'],
  ['硅谷', 'SJC', '圣何塞'],
  ['旧金山', 'SFO', '旧金山'],
  ['san francisco', 'SFO', '旧金山'],
  ['圣弗朗西斯科', 'SFO', '旧金山'],
  ['弗里蒙特', 'SFO', '旧金山'],
  ['fremont', 'SFO', '旧金山'],
  ['纽约', 'JFK', '纽约'],
  ['new york', 'JFK', '纽约'],
  ['纽瓦克', 'EWR', '纽约'],
  ['达拉斯', 'DFW', '达拉斯'],
  ['芝加哥', 'ORD', '芝加哥'],
  ['迈阿密', 'MIA', '迈阿密'],
  ['凤凰城', 'PHX', '凤凰城'],
  ['阿什本', 'IAD', '华盛顿'],
  ['弗吉尼亚', 'IAD', '华盛顿'],
  ['华盛顿', 'IAD', '华盛顿'],
  ['亚特兰大', 'ATL', '亚特兰大'],
  ['休斯顿', 'IAH', '休斯顿'],
  ['拉斯维加斯', 'LAS', '拉斯维加斯'],
  ['丹佛', 'DEN', '丹佛'],
  ['多伦多', 'YYZ', '多伦多'],
  ['温哥华', 'YVR', '温哥华'],
  // Asia-Pacific & Europe
  ['东京', 'NRT', '东京'],
  ['tokyo', 'NRT', '东京'],
  ['大阪', 'KIX', '大阪'],
  ['osaka', 'KIX', '大阪'],
  ['福冈', 'FUK', '福冈'],
  ['香港', 'HKG', '香港'],
  ['葵涌', 'HKG', '香港'],
  ['澳门', 'MFM', '澳门'],
  ['新加坡', 'SIN', '新加坡'],
  ['台北', 'TPE', '台北'],
  ['新北', 'TPE', '台北'],
  ['桃园', 'TPE', '台北'],
  ['彰化', 'TPE', '台湾'],
  ['台中', 'RMQ', '台中'],
  ['高雄', 'KHH', '高雄'],
  ['台湾', 'TPE', '台湾'],
  ['首尔', 'ICN', '首尔'],
  ['仁川', 'ICN', '首尔'],
  ['釜山', 'PUS', '釜山'],
  ['法兰克福', 'FRA', '法兰克福'],
  ['阿姆斯特丹', 'AMS', '阿姆斯特丹'],
  ['伦敦', 'LHR', '伦敦'],
  ['巴黎', 'CDG', '巴黎'],
  ['莫斯科', 'SVO', '莫斯科'],
  ['悉尼', 'SYD', '悉尼'],
  ['墨尔本', 'MEL', '墨尔本'],
  // China Mainland Cities (for local gateway WAN geolocation)
  ['常州', 'CZX', '常州'],
  ['changzhou', 'CZX', '常州'],
  ['上海', 'SHA', '上海'],
  ['shanghai', 'SHA', '上海'],
  ['北京', 'PEK', '北京'],
  ['beijing', 'PEK', '北京'],
  ['广州', 'CAN', '广州'],
  ['深圳', 'SZX', '深圳'],
  ['杭州', 'HGH', '杭州'],
  ['南京', 'NKG', '南京'],
  ['苏州', 'SHA', '苏州'],
  ['无锡', 'WUX', '无锡'],
  ['宁波', 'NGB', '宁波'],
  ['南通', 'NTG', '南通'],
  ['扬州', 'YTY', '扬州'],
  ['镇江', 'NKG', '镇江'],
  ['徐州', 'XUZ', '徐州'],
  ['温州', 'WNZ', '温州'],
  ['合肥', 'HFE', '合肥'],
  ['武汉', 'WUH', '武汉'],
  ['成都', 'CTU', '成都'],
  ['重庆', 'CKG', '重庆'],
  ['西安', 'XIY', '西安'],
  ['天津', 'TSN', '天津'],
  ['青岛', 'TAO', '青岛'],
  ['济南', 'TNA', '济南'],
  ['大连', 'DLC', '大连'],
  ['沈阳', 'SHE', '沈阳'],
  ['厦门', 'XMN', '厦门'],
  ['福州', 'FOC', '福州'],
  ['长沙', 'CSX', '长沙'],
  ['郑州', 'CGO', '郑州'],
  ['昆明', 'KMG', '昆明'],
  ['南宁', 'NNG', '南宁'],
  ['海口', 'HAK', '海口'],
  ['哈尔滨', 'HRB', '哈尔滨'],
  ['长春', 'CGQ', '长春'],
  ['石家庄', 'SJW', '石家庄'],
  ['太原', 'TYN', '太原'],
  ['南昌', 'KHN', '南昌'],
  ['贵阳', 'KWE', '贵阳'],
  ['兰州', 'LHW', '兰州'],
  ['乌鲁木齐', 'URC', '乌鲁木齐'],
  ['江苏', 'NKG', '江苏'],
  ['浙江', 'HGH', '浙江'],
  ['广东', 'CAN', '广东'],
]

export const NEAREST_AIRPORTS = [
  { iata: 'LAX', city: '洛杉矶', lat: 34.0522, lon: -118.2437 },
  { iata: 'SJC', city: '圣何塞', lat: 37.3382, lon: -121.8863 },
  { iata: 'SFO', city: '旧金山', lat: 37.7749, lon: -122.4194 },
  { iata: 'SEA', city: '西雅图', lat: 47.6062, lon: -122.3321 },
  { iata: 'PDX', city: '波特兰', lat: 45.5152, lon: -122.6784 },
  { iata: 'PHX', city: '凤凰城', lat: 33.4484, lon: -112.074 },
  { iata: 'DFW', city: '达拉斯', lat: 32.7767, lon: -96.797 },
  { iata: 'ORD', city: '芝加哥', lat: 41.8781, lon: -87.6298 },
  { iata: 'JFK', city: '纽约', lat: 40.7128, lon: -74.006 },
  { iata: 'IAD', city: '华盛顿', lat: 39.0438, lon: -77.4874 },
  { iata: 'MIA', city: '迈阿密', lat: 25.7617, lon: -80.1918 },
  { iata: 'YVR', city: '温哥华', lat: 49.2827, lon: -123.1207 },
  { iata: 'YYZ', city: '多伦多', lat: 43.6532, lon: -79.3832 },
  { iata: 'NRT', city: '东京', lat: 35.6762, lon: 139.6503 },
  { iata: 'KIX', city: '大阪', lat: 34.6937, lon: 135.5023 },
  { iata: 'ICN', city: '首尔', lat: 37.5665, lon: 126.978 },
  { iata: 'TPE', city: '台湾', lat: 25.033, lon: 121.5654 },
  { iata: 'HKG', city: '香港', lat: 22.3193, lon: 114.1694 },
  { iata: 'SIN', city: '新加坡', lat: 1.3521, lon: 103.8198 },
  { iata: 'FRA', city: '法兰克福', lat: 50.1109, lon: 8.6821 },
  { iata: 'AMS', city: '阿姆斯特丹', lat: 52.3676, lon: 4.9041 },
  { iata: 'LHR', city: '伦敦', lat: 51.5072, lon: -0.1276 },
  { iata: 'CDG', city: '巴黎', lat: 48.8566, lon: 2.3522 },
  { iata: 'SYD', city: '悉尼', lat: -33.8688, lon: 151.2093 },
  { iata: 'CZX', city: '常州', lat: 31.8112, lon: 119.9741 },
  { iata: 'SHA', city: '上海', lat: 31.2304, lon: 121.4737 },
  { iata: 'NKG', city: '南京', lat: 32.0603, lon: 118.7969 },
  { iata: 'HGH', city: '杭州', lat: 30.2741, lon: 120.1551 },
  { iata: 'PEK', city: '北京', lat: 39.9042, lon: 116.4074 },
  { iata: 'CAN', city: '广州', lat: 23.1291, lon: 113.2644 },
  { iata: 'SZX', city: '深圳', lat: 22.5431, lon: 114.0579 },
]

export function findNearestAirport(lat, lon, maxKm = 650) {
  if (typeof lat !== 'number' || typeof lon !== 'number') return null
  let best = null
  let bestKm = Infinity
  for (const ap of NEAREST_AIRPORTS) {
    const d = haversineKm(lat, lon, ap.lat, ap.lon)
    if (d < bestKm) {
      bestKm = d
      best = ap
    }
  }
  return best && bestKm <= maxKm ? best : null
}

export function inferIataAndCity(node) {
  if (!node) return { iata: 'NOD', city: '未知' }
  const regionText = `${node.city || ''} ${node.fullRegion || ''} ${node.label || ''} ${node.name || ''}`
  const low = regionText.toLowerCase()
  for (const [kw, code, city] of CITY_IATA_TABLE) {
    if (low.includes(kw.toLowerCase())) {
      return { iata: code, city: node.label && node.label !== '美国' && node.label !== '中国' ? node.label : city }
    }
  }
  // Coordinate nearest-airport fallback prevents mislabeling e.g. Washington or Bay Area as LAX
  const nearest = findNearestAirport(node.lat, node.lon)
  if (nearest) {
    return {
      iata: nearest.iata,
      city: node.label || nearest.city,
    }
  }
  const letters = String(node.name || '').replace(/[^A-Za-z]/g, '').slice(0, 3)
  return {
    iata: (letters || node.flag || 'NOD').toUpperCase(),
    city: node.label || node.name || '节点',
  }
}

/**
 * Resolve local gateway origin metadata (IATA, city, ISP, public WAN IP, coordinates)
 * from /sys/trace/wan with clean fallback when WAN lookup is unavailable.
 */
export function resolveGatewayMeta(wanInfo, lanHost = '192.168.1.2') {
  const wanIp = String(wanInfo?.ip || '').trim()
  const lat = typeof wanInfo?.lat === 'number' ? wanInfo.lat : 31.2304
  const lon = typeof wanInfo?.lon === 'number' ? wanInfo.lon : 121.4737
  const rawCity = String(wanInfo?.city || wanInfo?.prov || '').replace(/[省市]$/, '').trim()
  const owner = String(wanInfo?.owner || '').trim()
  const fullRegion = String(wanInfo?.region || '').trim()

  let iata = 'SHA'
  let city = rawCity || '上海'
  if (wanInfo) {
    const inferred = inferIataAndCity({
      city: rawCity,
      label: rawCity,
      fullRegion,
      lat,
      lon,
      flag: wanInfo.flag || 'cn',
    })
    iata = inferred.iata || 'SHA'
    city = rawCity || inferred.city || '本地'
  }

  return {
    id: 'gateway',
    iata,
    city,
    owner,
    fullRegion: fullRegion || (rawCity ? `中国 · ${rawCity}` : '中国 · 本地网关'),
    as: wanInfo?.as || '',
    wanIp,
    lanHost: lanHost || '192.168.1.2',
    displayHost: wanIp || lanHost || '192.168.1.2',
    ispRegion: [city, owner].filter(Boolean).join(' · '),
    lat,
    lon,
  }
}

/**
 * Aggregate co-located proxy nodes into clean aviation-style City Hubs.
 */
export function clusterNodesIntoHubs(nodes, gateway = { lat: 31.2304, lon: 121.4737 }, options = {}) {
  const clusterRadiusKm = options.clusterRadiusKm ?? 180
  const policyActiveSet = new Set(
    (options.policyActiveNodeNames || []).map((s) => String(s || '').toLowerCase())
  )
  const hubs = []

  for (const n of nodes || []) {
    if (typeof n.lat !== 'number' || typeof n.lon !== 'number') continue
    const { iata, city } = inferIataAndCity(n)

    let targetHub = hubs.find((h) => {
      if (h.iata === iata && haversineKm(h.lat, h.lon, n.lat, n.lon) <= 450) return true
      return haversineKm(h.lat, h.lon, n.lat, n.lon) <= clusterRadiusKm
    })

    if (!targetHub) {
      targetHub = {
        id: `hub-${iata}-${hubs.length}`,
        iata,
        city,
        fullRegion: n.fullRegion || city,
        flag: n.flag || '',
        lat: n.lat,
        lon: n.lon,
        nodes: [],
        activeNode: null,
        hasActive: false,
        hasPolicyActive: false,
        hasHome: false,
        bestMs: null,
        onlineCount: 0,
        totalCount: 0,
        distanceKm: 0,
        fiberMinMs: 0,
      }
      hubs.push(targetHub)
    }

    targetHub.nodes.push({
      ...n,
      iata,
      city,
    })
  }

  for (const h of hubs) {
    let latSum = 0
    let lonSin = 0
    let lonCos = 0
    for (const n of h.nodes) {
      latSum += n.lat
      lonSin += Math.sin(n.lon * DEG2RAD)
      lonCos += Math.cos(n.lon * DEG2RAD)
    }
    h.lat = latSum / h.nodes.length
    h.lon = Math.atan2(lonSin, lonCos) * RAD2DEG

    h.nodes.sort((a, b) => {
      if (a.active !== b.active) return a.active ? -1 : 1
      const aBad = a.ok === false
      const bBad = b.ok === false
      if (aBad !== bBad) return aBad ? 1 : -1
      const aMs = typeof a.ms === 'number' ? a.ms : 99999
      const bMs = typeof b.ms === 'number' ? b.ms : 99999
      if (aMs !== bMs) return aMs - bMs
      return String(a.name).localeCompare(String(b.name))
    })

    h.totalCount = h.nodes.length
    h.onlineCount = h.nodes.filter((n) => n.ok === true).length
    h.activeNode = h.nodes.find((n) => n.active) || null
    h.hasActive = Boolean(h.activeNode)
    h.hasHome = h.nodes.some((n) => n.gold)
    h.hasPolicyActive = h.nodes.some(
      (n) =>
        !n.active &&
        (policyActiveSet.has(String(n.key || '').toLowerCase()) ||
          policyActiveSet.has(String(n.name || '').toLowerCase()))
    )
    const validMs = h.nodes.map((n) => n.ms).filter((m) => typeof m === 'number' && Number.isFinite(m))
    h.bestMs = validMs.length ? Math.round(Math.min(...validMs)) : null
    if (!h.flag) h.flag = h.nodes[0]?.flag || ''
    h.distanceKm = Math.round(haversineKm(gateway.lat, gateway.lon, h.lat, h.lon))
    h.fiberMinMs = Math.round(fiberMinRttMs(h.distanceKm))
  }

  hubs.sort((a, b) => {
    if (a.hasActive !== b.hasActive) return a.hasActive ? 1 : -1
    if (a.hasPolicyActive !== b.hasPolicyActive) return a.hasPolicyActive ? 1 : -1
    return a.iata.localeCompare(b.iata)
  })

  return hubs
}

/* ---------------- NextTrace Route Carrier Classification & Hop Path Analysis ---------------- */

const ROUTER_ROLE_CODES = new Set(['C-I', 'I-X', 'C-X', 'X-I', 'C-C', 'I-I', '*'])

function isPrivateIPv4(ip) {
  if (!ip) return true
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('127.') || ip.startsWith('169.254.')) return true
  const m172 = ip.match(/^172\.(\d+)\./)
  if (m172 && Number(m172[1]) >= 16 && Number(m172[1]) <= 31) return true
  const m100 = ip.match(/^100\.(\d+)\./)
  if (m100 && Number(m100[1]) >= 64 && Number(m100[1]) <= 127) return true
  return false
}

function isMainlandChinaHop(hop) {
  const country = String(hop?.country || '').trim()
  const prov = String(hop?.prov || '').trim()
  if (country !== '中国') return false
  if (prov.includes('香港') || prov.includes('台湾') || prov.includes('澳门')) return false
  return true
}

function cleanHopCity(hop) {
  const rawCity = String(hop?.city || '').trim()
  const rawProv = String(hop?.prov || '').trim()
  const rawCountry = String(hop?.country || '').trim()
  const cleanUnit = (s) => {
    let out = s.replace(/(?:特别行政区|自治区|自治州|省|市)$/u, '').trim()
    // Only strip trailing 州 from multi-character state names (e.g. 加利福尼亚州, 纽约州),
    // never from 2-character Chinese cities like 常州 / 广州 / 杭州 / 苏州.
    if (out.length >= 3 && out.endsWith('州') && /(?:尼亚|约|盛顿|克萨斯|里达|泽西|利诺伊|勒冈|吉尼亚)州$/u.test(out)) {
      out = out.slice(0, -1)
    }
    return out
  }

  if (rawCity && !ROUTER_ROLE_CODES.has(rawCity.toUpperCase()) && rawCity !== 'RFC1918') {
    return cleanUnit(rawCity)
  }
  if (rawProv && !ROUTER_ROLE_CODES.has(rawProv.toUpperCase()) && rawProv !== 'RFC1918') {
    return cleanUnit(rawProv)
  }
  if (rawCountry && rawCountry !== 'RFC1918' && rawCountry !== '局域网') {
    return cleanUnit(rawCountry)
  }
  return ''
}

function normalizeASN(raw) {
  const s = String(raw || '').trim().toUpperCase()
  if (!s) return ''
  return s.startsWith('AS') ? s : /^\d+$/.test(s) ? `AS${s}` : s
}

/* ---------------- NextTrace Carrier Tier Palette (Single Source of Truth) ---------------- */

export const CARRIER_TIER_PALETTE = {
  cn2gia: {
    label: 'CN2 GIA',
    code: '59.43',
    dark: {
      core: '#fbbf24',
      glow: 'rgba(251, 191, 36, 0.36)',
      standby: 'rgba(251, 191, 36, 0.44)',
      pulseHead: '#fef3c7',
      pulseHalo: 'rgba(251, 191, 36, 0.85)',
      pulseRgb: '251, 191, 36',
      dot: '#fbbf24',
      text: '#fde68a',
      border: 'rgba(251, 191, 36, 0.50)',
      bg: 'rgba(28, 22, 12, 0.92)',
      wash: 'rgba(251, 191, 36, 0.14)',
    },
    light: {
      core: '#d97706',
      glow: 'rgba(217, 119, 6, 0.28)',
      standby: 'rgba(217, 119, 6, 0.46)',
      pulseHead: '#b45309',
      pulseHalo: 'rgba(217, 119, 6, 0.62)',
      pulseRgb: '217, 119, 6',
      dot: '#d97706',
      text: '#b45309',
      border: 'rgba(217, 119, 6, 0.44)',
      bg: 'rgba(255, 251, 235, 0.95)',
      wash: 'rgba(217, 119, 6, 0.11)',
    },
  },
  cn2gt: {
    label: 'CN2 GT',
    code: '59.43',
    dark: {
      core: '#fb923c',
      glow: 'rgba(251, 146, 60, 0.34)',
      standby: 'rgba(251, 146, 60, 0.42)',
      pulseHead: '#ffedd5',
      pulseHalo: 'rgba(251, 146, 60, 0.82)',
      pulseRgb: '251, 146, 60',
      dot: '#fb923c',
      text: '#fdba74',
      border: 'rgba(251, 146, 60, 0.48)',
      bg: 'rgba(30, 19, 12, 0.92)',
      wash: 'rgba(251, 146, 60, 0.14)',
    },
    light: {
      core: '#ea580c',
      glow: 'rgba(234, 88, 12, 0.26)',
      standby: 'rgba(234, 88, 12, 0.44)',
      pulseHead: '#c2410c',
      pulseHalo: 'rgba(234, 88, 12, 0.60)',
      pulseRgb: '234, 88, 12',
      dot: '#ea580c',
      text: '#c2410c',
      border: 'rgba(234, 88, 12, 0.42)',
      bg: 'rgba(255, 247, 237, 0.95)',
      wash: 'rgba(234, 88, 12, 0.10)',
    },
  },
  cmin2: {
    label: 'CMIN2',
    code: 'AS58807',
    dark: {
      core: '#a78bfa',
      glow: 'rgba(167, 139, 250, 0.36)',
      standby: 'rgba(167, 139, 250, 0.44)',
      pulseHead: '#ede9fe',
      pulseHalo: 'rgba(167, 139, 250, 0.84)',
      pulseRgb: '167, 139, 250',
      dot: '#a78bfa',
      text: '#c4b5fd',
      border: 'rgba(167, 139, 250, 0.48)',
      bg: 'rgba(21, 16, 36, 0.92)',
      wash: 'rgba(167, 139, 250, 0.14)',
    },
    light: {
      core: '#7c3aed',
      glow: 'rgba(124, 58, 237, 0.25)',
      standby: 'rgba(124, 58, 237, 0.44)',
      pulseHead: '#6d28d9',
      pulseHalo: 'rgba(124, 58, 237, 0.58)',
      pulseRgb: '124, 58, 237',
      dot: '#7c3aed',
      text: '#6d28d9',
      border: 'rgba(124, 58, 237, 0.40)',
      bg: 'rgba(245, 243, 255, 0.95)',
      wash: 'rgba(124, 58, 237, 0.10)',
    },
  },
  cu9929: {
    label: 'CU 9929',
    code: 'AS9929',
    dark: {
      core: '#22d3ee',
      glow: 'rgba(34, 211, 238, 0.34)',
      standby: 'rgba(34, 211, 238, 0.42)',
      pulseHead: '#cffafe',
      pulseHalo: 'rgba(34, 211, 238, 0.84)',
      pulseRgb: '34, 211, 238',
      dot: '#22d3ee',
      text: '#67e8f9',
      border: 'rgba(34, 211, 238, 0.46)',
      bg: 'rgba(10, 24, 32, 0.92)',
      wash: 'rgba(34, 211, 238, 0.14)',
    },
    light: {
      core: '#0891b2',
      glow: 'rgba(8, 145, 178, 0.25)',
      standby: 'rgba(8, 145, 178, 0.44)',
      pulseHead: '#0e7490',
      pulseHalo: 'rgba(8, 145, 178, 0.58)',
      pulseRgb: '8, 145, 178',
      dot: '#0891b2',
      text: '#0e7490',
      border: 'rgba(8, 145, 178, 0.40)',
      bg: 'rgba(236, 254, 255, 0.95)',
      wash: 'rgba(8, 145, 178, 0.10)',
    },
  },
  cmi: {
    label: 'CMI',
    code: '223.120',
    dark: {
      core: '#34d399',
      glow: 'rgba(52, 211, 153, 0.34)',
      standby: 'rgba(52, 211, 153, 0.42)',
      pulseHead: '#d1fae5',
      pulseHalo: 'rgba(52, 211, 153, 0.82)',
      pulseRgb: '52, 211, 153',
      dot: '#34d399',
      text: '#6ee7b7',
      border: 'rgba(52, 211, 153, 0.46)',
      bg: 'rgba(11, 26, 22, 0.92)',
      wash: 'rgba(52, 211, 153, 0.14)',
    },
    light: {
      core: '#059669',
      glow: 'rgba(5, 150, 105, 0.24)',
      standby: 'rgba(5, 150, 105, 0.44)',
      pulseHead: '#047857',
      pulseHalo: 'rgba(5, 150, 105, 0.58)',
      pulseRgb: '5, 150, 105',
      dot: '#059669',
      text: '#047857',
      border: 'rgba(5, 150, 105, 0.40)',
      bg: 'rgba(236, 253, 245, 0.95)',
      wash: 'rgba(5, 150, 105, 0.10)',
    },
  },
  cu4837: {
    label: 'CU 4837',
    code: 'AS4837',
    dark: {
      core: '#818cf8',
      glow: 'rgba(129, 140, 248, 0.34)',
      standby: 'rgba(129, 140, 248, 0.42)',
      pulseHead: '#e0e7ff',
      pulseHalo: 'rgba(129, 140, 248, 0.82)',
      pulseRgb: '129, 140, 248',
      dot: '#818cf8',
      text: '#a5b4fc',
      border: 'rgba(129, 140, 248, 0.46)',
      bg: 'rgba(16, 18, 36, 0.92)',
      wash: 'rgba(129, 140, 248, 0.14)',
    },
    light: {
      core: '#4f46e5',
      glow: 'rgba(79, 70, 229, 0.24)',
      standby: 'rgba(79, 70, 229, 0.44)',
      pulseHead: '#4338ca',
      pulseHalo: 'rgba(79, 70, 229, 0.58)',
      pulseRgb: '79, 70, 229',
      dot: '#4f46e5',
      text: '#4338ca',
      border: 'rgba(79, 70, 229, 0.40)',
      bg: 'rgba(238, 242, 255, 0.95)',
      wash: 'rgba(79, 70, 229, 0.10)',
    },
  },
  ct163: {
    label: '163 骨干',
    code: '202.97',
    dark: {
      core: '#60a5fa',
      glow: 'rgba(96, 165, 250, 0.32)',
      standby: 'rgba(96, 165, 250, 0.40)',
      pulseHead: '#dbeafe',
      pulseHalo: 'rgba(96, 165, 250, 0.82)',
      pulseRgb: '96, 165, 250',
      dot: '#60a5fa',
      text: '#93c5fd',
      border: 'rgba(96, 165, 250, 0.44)',
      bg: 'rgba(12, 20, 32, 0.92)',
      wash: 'rgba(96, 165, 250, 0.14)',
    },
    light: {
      core: '#2563eb',
      glow: 'rgba(37, 99, 235, 0.24)',
      standby: 'rgba(37, 99, 235, 0.42)',
      pulseHead: '#1d4ed8',
      pulseHalo: 'rgba(37, 99, 235, 0.58)',
      pulseRgb: '37, 99, 235',
      dot: '#2563eb',
      text: '#1d4ed8',
      border: 'rgba(37, 99, 235, 0.38)',
      bg: 'rgba(239, 246, 255, 0.95)',
      wash: 'rgba(37, 99, 235, 0.10)',
    },
  },
  other: {
    label: '直连骨干',
    code: '',
    dark: {
      core: '#e2eeff',
      glow: 'rgba(176, 222, 255, 0.32)',
      standby: 'rgba(168, 206, 244, 0.24)',
      pulseHead: '#ffffff',
      pulseHalo: 'rgba(125, 211, 252, 0.85)',
      pulseRgb: '186, 232, 255',
      dot: '#94a3b8',
      text: '#cbd5e1',
      border: 'rgba(148, 163, 184, 0.40)',
      bg: 'rgba(12, 20, 32, 0.90)',
      wash: 'rgba(148, 163, 184, 0.14)',
    },
    light: {
      core: '#1d4ed8',
      glow: 'rgba(37, 99, 235, 0.24)',
      standby: 'rgba(51, 82, 124, 0.26)',
      pulseHead: '#1d4ed8',
      pulseHalo: 'rgba(59, 130, 246, 0.55)',
      pulseRgb: '37, 99, 235',
      dot: '#475569',
      text: '#334155',
      border: 'rgba(71, 85, 105, 0.34)',
      bg: 'rgba(255, 255, 255, 0.94)',
      wash: 'rgba(71, 85, 105, 0.08)',
    },
  },
}

export const CARRIER_LEGEND_ITEMS = [
  { tier: 'cn2gia', label: 'CN2 GIA', code: '59.43' },
  { tier: 'cn2gt', label: 'CN2 GT', code: '59.43' },
  { tier: 'cmin2', label: 'CMIN2', code: 'AS58807' },
  { tier: 'cu9929', label: 'CU 9929', code: 'AS9929' },
  { tier: 'cmi', label: 'CMI', code: '223.120' },
  { tier: 'cu4837', label: 'CU 4837', code: 'AS4837' },
  { tier: 'ct163', label: '163 骨干', code: '202.97' },
]

export function getCarrierTierStyle(tier, isLight = false) {
  const key = tier === 'gia' ? 'cn2gia' : tier === 'gt' ? 'cn2gt' : tier === '163' ? 'ct163' : tier
  const entry = CARRIER_TIER_PALETTE[key] || CARRIER_TIER_PALETTE.other
  return isLight ? entry.light : entry.dark
}

/**
 * Classify a single nexttrace hop into backbone carrier / tier metadata.
 */
export function classifyHopCarrier(hop) {
  const ip = String(hop?.ip || '').trim()
  const asn = normalizeASN(hop?.as)
  const owner = String(hop?.owner || '').trim()

  if (ip.startsWith('59.43.') || asn === 'AS4809') {
    return { tag: 'CN2', code: '59.43', tier: 'cn2gia', highlight: true }
  }
  if (asn === 'AS58807') {
    return { tag: 'CMIN2', code: 'AS58807', tier: 'cmin2', highlight: true }
  }
  if (asn === 'AS9929' || ip.startsWith('218.105.') || ip.startsWith('210.51.')) {
    return { tag: '9929', code: 'AS9929', tier: 'cu9929', highlight: true }
  }
  if (ip.startsWith('223.120.') || asn === 'AS58453') {
    return { tag: 'CMI', code: '223.120', tier: 'cmi', highlight: true }
  }
  if (ip.startsWith('219.158.') || asn === 'AS4837') {
    return { tag: '4837', code: 'AS4837', tier: 'cu4837', highlight: true }
  }
  if (ip.startsWith('202.97.') || asn === 'AS4134') {
    return { tag: '163', code: '202.97', tier: 'ct163', highlight: ip.startsWith('202.97.') }
  }

  const transitAS = {
    AS2914: 'NTT',
    AS3491: 'PCCW',
    AS3356: 'Lumen',
    AS174: 'Cogent',
    AS3257: 'GTT',
    AS1299: 'Arelion',
    AS6939: 'HE',
    AS13335: 'Cloudflare',
    AS906: 'DMIT',
    AS25820: 'IT7/BWG',
    AS3462: 'HiNet',
    AS4760: 'HKT',
  }
  if (asn && transitAS[asn]) {
    return { tag: transitAS[asn], code: asn, tier: 'transit', highlight: false }
  }
  if (owner) {
    const shortOwner = owner.split(/\s+/)[0].replace(/\.com|\.net|\.cn/gi, '')
    return { tag: shortOwner.slice(0, 12), code: asn || '', tier: 'other', highlight: false }
  }
  return { tag: '', code: asn || '', tier: 'other', highlight: false }
}

/**
 * Analyze a full nexttrace NodeRouteResult (or TraceResult) into structured route metadata
 * for direct annotation on the map line, IFE telemetry bar, and hop-by-hop detail card.
 */
export function analyzeTraceRoute(routeData, gateway = null, destHub = null) {
  const traceObj = routeData?.trace || routeData
  const rawHops = Array.isArray(traceObj?.hops) ? traceObj.hops : []
  if (!rawHops.length) return null

  const enrichedHops = rawHops.map((h) => {
    const carrier = classifyHopCarrier(h)
    const city = cleanHopCity(h)
    const isCn = isMainlandChinaHop(h)
    const priv = !h.ip || isPrivateIPv4(h.ip)
    return {
      hop: h.hop,
      ip: h.ip || null,
      rttMs: typeof h.rtt_ms === 'number' ? Math.round(h.rtt_ms * 10) / 10 : null,
      asn: normalizeASN(h.as),
      country: h.country || '',
      prov: h.prov || '',
      city,
      owner: (h.owner || '').trim(),
      lat: typeof h.lat === 'number' ? h.lat : null,
      lon: typeof h.lon === 'number' ? h.lon : null,
      isCn,
      isPrivate: priv,
      carrier,
    }
  })

  const publicHops = enrichedHops.filter((h) => !h.isPrivate)
  if (!publicHops.length) return null

  // Carrier & line quality verdict strictly from observed hop IPs / ASNs
  let cn5943 = 0
  let abroad5943 = 0
  let abroad20297 = 0
  let has163 = false
  let hasCMIN2 = false
  let hasCMI = false
  let has9929 = false
  let has4837 = false

  for (const h of publicHops) {
    if (h.carrier.tag === 'CN2') {
      if (h.isCn) cn5943++
      else abroad5943++
    } else if (h.carrier.tag === '163') {
      has163 = true
      if (!h.isCn && h.ip?.startsWith('202.97.')) abroad20297++
    } else if (h.carrier.tag === 'CMIN2') {
      hasCMIN2 = true
    } else if (h.carrier.tag === 'CMI') {
      hasCMI = true
    } else if (h.carrier.tag === '9929') {
      has9929 = true
    } else if (h.carrier.tag === '4837') {
      has4837 = true
    }
  }

  let carrierLabel = '直连骨干'
  let carrierCode = ''
  let tier = 'other'
  if (abroad5943 >= 1 || (cn5943 >= 2 && abroad20297 === 0)) {
    carrierLabel = 'CN2 GIA'
    carrierCode = '59.43'
    tier = 'cn2gia'
  } else if (cn5943 >= 1) {
    carrierLabel = 'CN2 GT'
    carrierCode = '59.43'
    tier = 'cn2gt'
  } else if (hasCMIN2) {
    carrierLabel = 'CMIN2'
    carrierCode = 'AS58807'
    tier = 'cmin2'
  } else if (has9929) {
    carrierLabel = 'CU 9929'
    carrierCode = 'AS9929'
    tier = 'cu9929'
  } else if (hasCMI) {
    carrierLabel = 'CMI'
    carrierCode = '223.120'
    tier = 'cmi'
  } else if (has4837) {
    carrierLabel = 'CU 4837'
    carrierCode = 'AS4837'
    tier = 'cu4837'
  } else if (has163) {
    carrierLabel = '163 骨干'
    carrierCode = '202.97'
    tier = 'ct163'
  }

  // Exit gateway (last mainland China hop) & Overseas entry (first non-mainland hop)
  let exitHop = null
  let entryHop = null
  for (const h of publicHops) {
    if (h.isCn) {
      exitHop = h
    } else if (!entryHop) {
      entryHop = h
    }
  }

  // Filter out single-hop GeoIP bounce-back outliers (e.g. IT7 NY IP with 144ms between two LAX hops)
  const geoHops = publicHops.filter((h) => h.lat != null && h.lon != null && h.city)
  const cleanGeoHops = geoHops.filter((h, idx) => {
    if (idx === 0 || idx === geoHops.length - 1) return true
    const prev = geoHops[idx - 1]
    const next = geoHops[idx + 1]
    const dPrev = haversineKm(prev.lat, prev.lon, h.lat, h.lon)
    const dNext = haversineKm(h.lat, h.lon, next.lat, next.lon)
    const dPrevNext = haversineKm(prev.lat, prev.lon, next.lat, next.lon)
    const rttGap =
      h.rttMs != null && prev.rttMs != null ? Math.abs(h.rttMs - prev.rttMs) : 999
    if (dPrev > 1800 && dNext > 1800 && dPrevNext < 350 && rttGap < 25) {
      return false
    }
    return true
  })

  // Deduplicated ordered city sequence for path chain (e.g. 常州 → 南京 → 上海 → 洛杉矶)
  const pathCities = []
  for (const h of cleanGeoHops) {
    const label =
      exitHop && h.hop === exitHop.hop && carrierLabel.startsWith('CN2')
        ? `${h.city} CN2`
        : h.city
    const basePrev = pathCities.length ? pathCities[pathCities.length - 1].replace(/\s+CN2$/, '') : ''
    if (basePrev === h.city) {
      if (label.endsWith('CN2')) pathCities[pathCities.length - 1] = label
    } else {
      pathCities.push(label)
    }
  }

  // Distinct mid-route transit coordinates (> 450km from both origin and dest) for optional map waypoint plotting
  const transitPoints = []
  if (gateway && destHub) {
    for (const h of cleanGeoHops) {
      if (h.lat == null || h.lon == null) continue
      const dGw = haversineKm(gateway.lat, gateway.lon, h.lat, h.lon)
      const dDst = haversineKm(destHub.lat, destHub.lon, h.lat, h.lon)
      if (dGw > 450 && dDst > 450) {
        const dup = transitPoints.some((p) => haversineKm(p.lat, p.lon, h.lat, h.lon) < 280)
        if (!dup) {
          transitPoints.push({
            city: h.city,
            lat: h.lat,
            lon: h.lon,
            rttMs: h.rttMs,
            tag: h.carrier.tag,
          })
        }
      }
    }
  }

  const lastPublic = publicHops[publicHops.length - 1]
  const hopCount = lastPublic?.hop || rawHops.length
  const exitCity = exitHop?.city || ''
  const entryCity = entryHop?.city || ''

  const detailBits = []
  if (exitCity) {
    detailBits.push(`经${exitCity}${carrierCode ? ' ' + carrierCode : ''}`)
  } else if (carrierCode) {
    detailBits.push(carrierCode)
  }
  detailBits.push(`${hopCount}跳`)

  return {
    nodeId: routeData?.node_id || '',
    target: routeData?.target || traceObj?.target || '',
    probedAt: routeData?.probed_at || '',
    carrierLabel,
    carrierCode,
    tier,
    exitCity,
    exitRttMs: exitHop?.rttMs ?? null,
    entryCity,
    entryRttMs: entryHop?.rttMs ?? null,
    destOwner: lastPublic?.owner || '',
    hopCount,
    lineLabel: `${carrierLabel} · ${detailBits.join(' · ')}`,
    shortBadge: carrierCode ? `${carrierLabel} · ${carrierCode}` : carrierLabel,
    pathSummary: pathCities.join(' → '),
    pathCities,
    transitPoints,
    hops: enrichedHops,
  }
}
