<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore, useDataStore, num } from '../store'
import * as api from '../api/honk'
import { getSysComponents } from '../api/sys'
import {
  nodePresentation,
  nodeHealth,
  formatNodeDisplayName,
  describeNodeProtocol,
  extractNodesFromConfig,
} from '../nodePresentation'
import { theme, consoleShortName } from '../theme'
import NodeFlag from '../components/NodeFlag.vue'
import { WORLD_ATLAS } from '../data/worldAtlasData'
import {
  indexFlatAtlas,
  clusterNodesIntoHubs,
  resolveGatewayMeta,
  routeEfficiencyPct,
  analyzeTraceRoute,
  CARRIER_LEGEND_ITEMS,
  getCarrierTierStyle,
} from '../map/globeMath'
import { renderBaseLayer, renderDynamicLayer, getWorldW2D } from '../map/globeRenderer'

const auth = useAuthStore()
const data = useDataStore()
const router = useRouter()

const gatewayHost = computed(() => {
  try {
    if (auth.origin) return new URL(auth.origin).hostname || '192.0.2.10'
  } catch {}
  if (typeof window !== 'undefined' && window.location?.hostname) return window.location.hostname
  return '192.0.2.10'
})

const gatewayMeta = computed(() => resolveGatewayMeta(data.gatewayWan, gatewayHost.value))
const wanRefreshing = ref(false)

async function refreshWanNow() {
  if (wanRefreshing.value) return
  wanRefreshing.value = true
  try {
    await data.refreshGatewayWan(true)
    if (data.gatewayWan?.ip) {
      showToast(`公网 IP 已更新: ${data.gatewayWan.ip}`, 2000)
    }
  } finally {
    wanRefreshing.value = false
  }
}

const switchToast = ref('')
let toastTimer = null
const showEmptyNodesGuide = computed(() => data.nodesLoaded && data.realNodes.length === 0)

function showToast(msg, ms = 2400) {
  switchToast.value = msg
  if (toastTimer) clearTimeout(toastTimer)
  toastTimer = setTimeout(() => {
    switchToast.value = ''
  }, ms)
}

async function quickSwitch(node) {
  if (!node || node.id === data.activeNodeId) return
  try {
    await data.switchNode(node.id)
    showToast(`已切换主出口至 ${node.name}`, 2200)
  } catch (e) {
    showToast(`切换失败: ${e.message || '未知错误'}`, 3000)
  }
}

/* ---------------- 格式化 ---------------- */
function pickUnit(n) {
  const numVal = num(n)
  if (numVal < 1024) return { v: String(Math.round(numVal)), u: 'B' }
  const units = ['KB', 'MB', 'GB', 'TB']
  let i = 0
  let x = numVal / 1024
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024
    i++
  }
  return { v: x.toFixed(x < 10 ? 2 : 1), u: units[i] }
}

const downParts = computed(() => pickUnit(data.rates.down))
const upParts = computed(() => pickUnit(data.rates.up))

const totalBytes = computed(() => {
  const b = data.runtime?.traffic?.bytes || {}
  return { up: num(b.upload), down: num(b.download) }
})
const totalDownParts = computed(() => pickUnit(totalBytes.value.down))
const totalUpParts = computed(() => pickUnit(totalBytes.value.up))

function fmtBytes(v) {
  const n = num(v)
  if (!n) return '0 B'
  const p = pickUnit(n)
  return `${p.v} ${p.u}`
}

function fmtDuration(sec) {
  const s = num(sec)
  if (!s) return '—'
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (d) return `${d}天 ${h}小时`
  if (h) return `${h}h ${m}m`
  return `${m}m`
}

function fmtCoord(lat, lon) {
  if (typeof lat !== 'number' || typeof lon !== 'number') return '—'
  const ns = lat >= 0 ? 'N' : 'S'
  const ew = lon >= 0 ? 'E' : 'W'
  return `${Math.abs(lat).toFixed(2)}°${ns}, ${Math.abs(lon).toFixed(2)}°${ew}`
}

const uptimeText = computed(() => fmtDuration(data.runtime?.lifecycle?.uptime_seconds))
const connCount = computed(() => data.runtime?.traffic?.connections?.total ?? (data.connections?.length || 0))
const memMB = computed(() => {
  const rss = num(data.memory?.process?.rss_bytes)
  return rss ? (rss / 1048576).toFixed(1) : '—'
})
const ebpfMB = computed(() => {
  const b = num(data.memory?.kernel?.ebpf_bytes)
  return b ? (b / 1048576).toFixed(1) : '—'
})

const datapathText = computed(() => {
  const d = data.runtime?.datapath || data.datapath
  if (!d) return 'eBPF tcx'
  const kind = (d.kind || 'ebpf').toUpperCase() === 'EBPF' ? 'eBPF' : d.kind
  const state = (d.state || '').toLowerCase()
  if (!state || state === 'unknown' || state === 'loaded' || state === 'active') {
    if (d.ebpf?.programs === 'loaded' || d.ebpf?.routing?.state === 'published' || state === 'loaded') {
      return `${kind} tcx`
    }
    return `${kind} 运行中`
  }
  return `${kind} · ${d.state}`
})

/* 双核健康与多协议元数据（只读，不打断地图渲染） */
const extractedNodes = ref({})
const sysComponents = ref(null)
let sysCompTimer = null

async function refreshExtractedNodes() {
  try {
    const cfg = await api.config()
    extractedNodes.value = extractNodesFromConfig(cfg)
  } catch {
    // non-fatal: fall back to runtime node.protocol
  }
}

async function refreshSysComponents() {
  try {
    const res = await getSysComponents()
    if (res && typeof res === 'object') sysComponents.value = res
  } catch {
    // non-fatal: honkd optional or offline
  }
}

const dualCoreHealth = computed(() => {
  const sc = sysComponents.value
  if (!sc) return null
  const total = Number(sc.total_count ?? sc.components?.length ?? 0)
  const healthy = Number(sc.healthy_count ?? 0)
  const overall = sc.overall || (healthy >= total && total > 0 ? 'ok' : 'warn')
  const dualActive = Boolean(sc.toggles?.oxidns_enabled || sc.dual_core?.enabled)
  const ebpfComp = (sc.components || []).find((c) => c.id === 'ebpf-projection')
  const dnsComp = (sc.components || []).find((c) => c.id === 'honk-oxidns')
  return {
    overall,
    healthy,
    total,
    dualActive,
    label: overall === 'ok' ? `${dualActive ? '双核' : '组件'} ${healthy}/${total}` : `异常 ${healthy}/${total}`,
    engineText: dualActive ? `${datapathText.value} + OxiDNS` : datapathText.value,
    projectionSummary: ebpfComp?.summary || '',
    dnsSummary: dnsComp?.summary || '',
  }
})

const warmPoolTelemetry = computed(() => {
  const wp = data.runtime?.warm_pool || null
  const fl = data.runtime?.flit_lane || null
  const arena = data.runtime?.core7_arena || null
  const c7 = sysComponents.value?.core7 || null
  if (!wp && !fl && !arena && !c7) return null
  const floor = Number(wp?.floor ?? fl?.floor ?? 0)
  const live = Number(wp?.live ?? fl?.live ?? 0)
  const idle = Number(wp?.idle ?? fl?.idle ?? 0)
  const busy = Number(wp?.busy ?? fl?.busy ?? 0)
  const mode = String(wp?.mode || (fl ? 'flit-lane' : 'direct'))
  const modeLabel =
    mode === 'flit-lane'
      ? 'Flit Lane'
      : mode === 'mux1'
        ? 'Mux×1 隔离'
        : mode === 'mux'
          ? 'Mux'
          : '直连'
  const shortMode =
    mode === 'flit-lane'
      ? 'Lane'
      : mode === 'mux1'
        ? 'Mux×1'
        : mode === 'mux'
          ? 'Mux'
          : '直连'
  const flitLane = fl
    ? {
        live: Number(fl.live ?? 0),
        floor: Number(fl.floor ?? 0),
        ewmaRttMs: fl.ewma_rtt_ms != null ? Number(fl.ewma_rtt_ms) : null,
        quicAlive: Boolean(fl.quic_udp_alive),
        quicRttMs: fl.quic_udp_rtt_ms != null ? Number(fl.quic_udp_rtt_ms) : null,
        quicHopPort: fl.quic_udp_hop_port != null ? Number(fl.quic_udp_hop_port) : null,
        quicSessions: Number(fl.quic_udp_sessions ?? 0),
        quicFallbacks: Number(fl.quic_udp_fallbacks ?? 0),
      }
    : null
  const quicRejects = Number(c7?.quic_icmp_rejects ?? 0) + Number(c7?.nf_quic_drops ?? 0)
  const qosHiPkts = Number(c7?.egress_qos_hi_pkts ?? 0)
  const uringSends = Number(c7?.uring_regular_sends ?? 0) + Number(c7?.uring_zc_sends ?? 0)
  return {
    floor,
    live,
    idle,
    busy,
    mode,
    modeLabel,
    shortMode,
    flitLane,
    hitsCN: Number(arena?.cn_lpm_hits ?? c7?.cn_lpm_hits ?? 0),
    hitsProj: Number(arena?.proj_hits ?? c7?.proj_hits ?? 0),
    hitsL1: Number(arena?.dns_l1_hits ?? c7?.dns_l1_hits ?? 0),
    sockmapPkts: Number(arena?.sockmap_redirect_pkts ?? c7?.sockmap_redirect_pkts ?? 0),
    quicRejects,
    qosHiPkts,
    uringSends,
    hasArena: Boolean(arena),
    has7xExtras: quicRejects > 0 || qosHiPkts > 0 || uringSends > 0,
  }
})

/* 流量迷你走势 */
const sparkPath = computed(() => {
  const s = data.traffic || []
  if (s.length < 2) return ''
  const vals = s.slice(-36).map((x) => num(x.download_bytes_per_second))
  const max = Math.max(1, ...vals)
  return vals
    .map((v, i) => {
      const x = (i / (vals.length - 1)) * 64
      const y = 15 - (v / max) * 12
      return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)} ${y.toFixed(1)}`
    })
    .join(' ')
})

/* 出站流量（真实 /api/v1/runtime/outbounds） */
const outList = computed(() => {
  const list = (data.outbounds || []).map((o) => ({
    name: o.name,
    kind: o.kind,
    down: num(o.download_bytes),
    up: num(o.upload_bytes),
    conns: o.active_connections ?? 0,
  }))
  const max = Math.max(1, ...list.map((o) => o.down))
  return list.map((o) => ({ ...o, pct: Math.round((o.down / max) * 100) }))
})

/* ---------------- 活跃连接 / 最近流记录 (Flows) 浮层面板 ---------------- */
const connPanelOpen = ref(false)
const connPanelTab = ref('active') // 'active' | 'flows'
const connFilter = ref('')
const flowsList = ref([])
const flowsLoading = ref(false)
const closingConnId = ref('')
const closingAllConns = ref(false)
const connMsg = ref('')
const expandedFlowKey = ref('')
const flowDetailMap = ref({})
const flowDetailLoading = ref('')
const flowDetailError = ref({})

function extractClientIp(c) {
  const raw = String(c?.src_ip || c?.client_ip || c?.src || c?.source || '').trim()
  if (!raw) return ''
  const v6 = raw.match(/^\[([^\]]+)\](?::\d+)?$/)
  if (v6) return v6[1]
  const lastColon = raw.lastIndexOf(':')
  if (lastColon > 0 && raw.indexOf(':') === lastColon) {
    return raw.slice(0, lastColon)
  }
  return raw
}

function shortClientLabel(ip) {
  if (!ip) return ''
  if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
    const parts = ip.split('.')
    return `.${parts[3]}`
  }
  return ip.length > 10 ? `${ip.slice(0, 9)}…` : ip
}

function classifyOutbound(outbound) {
  const low = String(outbound || '').toLowerCase()
  if (low.includes('direct')) return 'direct'
  if (low.includes('block') || low.includes('reject')) return 'block'
  return 'proxy'
}

const activeLanDevices = computed(() => {
  const map = new Map()
  for (const c of data.connections || []) {
    const ip = extractClientIp(c)
    if (!ip) continue
    const bytes = num(c.download_bytes) + num(c.upload_bytes)
    const prev = map.get(ip)
    if (prev) {
      prev.conns += 1
      prev.bytes += bytes
    } else {
      map.set(ip, { ip, label: shortClientLabel(ip), conns: 1, bytes })
    }
  }
  return Array.from(map.values()).sort((a, b) => b.conns - a.conns || b.bytes - a.bytes)
})

const activeConnRows = computed(() =>
  (data.connections || []).map((c, idx) => {
    const dest =
      c.dst ||
      (c.dst_ip ? `${c.dst_ip}${c.dst_port ? ':' + c.dst_port : ''}` : '') ||
      c.destination ||
      ''
    const host = c.domain || c.host || dest || '—'
    const srcIp = extractClientIp(c)
    const outbound = c.outbound || c.chain?.[0] || '—'
    const protocol = String(c.network || c.protocol || 'tcp').toUpperCase()
    return {
      key: c.id || c.connection_id || `conn-${idx}`,
      id: c.id || c.connection_id || '',
      host,
      dest,
      srcIp,
      protocol,
      outbound,
      outboundKind: classifyOutbound(outbound),
      payload: fmtBytes(num(c.download_bytes) + num(c.upload_bytes) || c.download_bytes || 0),
    }
  })
)

const filteredConnRows = computed(() => {
  const q = connFilter.value.trim().toLowerCase()
  if (!q) return activeConnRows.value
  return activeConnRows.value.filter((c) => {
    const haystack = `${c.host} ${c.dest} ${c.srcIp} ${c.outbound} ${c.protocol}`.toLowerCase()
    return haystack.includes(q)
  })
})

const flowRows = computed(() =>
  (flowsList.value || []).map((f, idx) => {
    const id = f.id || f.flow_id || ''
    const dest =
      f.domain ||
      f.host ||
      (f.dst_ip ? `${f.dst_ip}${f.dst_port ? ':' + f.dst_port : ''}` : f.dst || '—')
    const rule =
      f.matched_rule ||
      f.rule?.expression ||
      (typeof f.rule === 'string' ? f.rule : '') ||
      '—'
    return {
      key: id || `flow-${idx}`,
      id,
      dest,
      rule,
      outbound: f.outbound || f.action || '—',
      protocol: String(f.network || f.protocol || 'tcp').toUpperCase(),
      raw: f,
    }
  })
)

function fmtFlowDuration(d) {
  if (!d || typeof d !== 'object') return '—'
  if (typeof d.duration_ms === 'number' && Number.isFinite(d.duration_ms)) {
    return d.duration_ms >= 1000
      ? `${(d.duration_ms / 1000).toFixed(2)} s`
      : `${Math.round(d.duration_ms)} ms`
  }
  if (typeof d.duration === 'string' && d.duration.trim()) return d.duration.trim()
  if (typeof d.duration_seconds === 'number' && Number.isFinite(d.duration_seconds)) {
    return `${d.duration_seconds.toFixed(2)} s`
  }
  if (d.started_at && d.ended_at) {
    const diff = Date.parse(d.ended_at) - Date.parse(d.started_at)
    if (Number.isFinite(diff) && diff >= 0) {
      return diff >= 1000 ? `${(diff / 1000).toFixed(2)} s` : `${Math.round(diff)} ms`
    }
  }
  return '—'
}

function resolveFlowDetail(row) {
  const loaded = flowDetailMap.value[row.key]
  const raw = (loaded && typeof loaded === 'object' ? loaded.flow || loaded : null) || {}
  const base = row?.raw || {}
  const d = { ...base, ...raw }

  const src =
    d.src ||
    d.source ||
    (d.src_ip ? `${d.src_ip}${d.src_port ? ':' + d.src_port : ''}` : '') ||
    '—'
  const dst =
    d.dst ||
    d.destination ||
    (d.dst_ip ? `${d.dst_ip}${d.dst_port ? ':' + d.dst_port : ''}` : '') ||
    row.dest ||
    '—'
  const host = d.domain || d.host || ''
  const proc = d.process || d.pname || d.process_name || ''
  const hostProc = [host, proc ? `(${proc})` : ''].filter(Boolean).join(' ') || '—'
  const rule =
    d.matched_rule ||
    d.rule?.expression ||
    (typeof d.rule === 'string' ? d.rule : '') ||
    row.rule ||
    '—'
  const outbound =
    (Array.isArray(d.chain) && d.chain.length ? d.chain.join(' → ') : '') ||
    d.outbound ||
    d.node ||
    d.action ||
    row.outbound ||
    '—'
  const upBytes = d.upload_bytes ?? d.tx_bytes ?? d.bytes_up ?? d.up_bytes
  const downBytes = d.download_bytes ?? d.rx_bytes ?? d.bytes_down ?? d.down_bytes
  const hasBytes = upBytes != null || downBytes != null
  const trafficText = hasBytes
    ? `↑ ${fmtBytes(num(upBytes))} / ↓ ${fmtBytes(num(downBytes))}`
    : '—'
  const status = d.status || d.state || d.result || d.close_reason || '—'

  return {
    id: d.id || d.flow_id || row.id || '—',
    status,
    rule,
    outbound,
    src,
    dst,
    hostProc,
    trafficText,
    duration: fmtFlowDuration(d),
    protocol: String(d.network || d.protocol || row.protocol || '—').toUpperCase(),
  }
}

async function toggleFlowDetail(row) {
  if (!row) return
  if (expandedFlowKey.value === row.key) {
    expandedFlowKey.value = ''
    return
  }
  expandedFlowKey.value = row.key
  if (!row.id || flowDetailMap.value[row.key]) return

  flowDetailLoading.value = row.key
  flowDetailError.value = { ...flowDetailError.value, [row.key]: '' }
  try {
    const detail = await api.flowDetail(row.id)
    flowDetailMap.value = { ...flowDetailMap.value, [row.key]: detail || {} }
  } catch (e) {
    flowDetailError.value = {
      ...flowDetailError.value,
      [row.key]: e?.message || '无法加载完整流详情（可能已过期）',
    }
  } finally {
    if (flowDetailLoading.value === row.key) flowDetailLoading.value = ''
  }
}

async function loadFlows() {
  flowsLoading.value = true
  try {
    const res = await api.flows({ limit: '60' })
    flowsList.value = res?.flows || res?.items || (Array.isArray(res) ? res : [])
  } catch (e) {
    connMsg.value = '加载流记录失败：' + (e.message || '未知错误')
  } finally {
    flowsLoading.value = false
  }
}

async function toggleConnPanel() {
  connPanelOpen.value = !connPanelOpen.value
  settingsOpen.value = false
  switcherOpen.value = false
  connMsg.value = ''
  if (connPanelOpen.value) {
    if (connPanelTab.value === 'flows') await loadFlows()
    else await data.refreshConnections().catch(() => {})
  }
}

async function inspectClientConnections(ip) {
  if (!ip) return
  closeDetailCard()
  settingsOpen.value = false
  switcherOpen.value = false
  connPanelTab.value = 'active'
  connFilter.value = ip
  connPanelOpen.value = true
  connMsg.value = ''
  await data.refreshConnections().catch(() => {})
}

async function switchConnTab(tabName) {
  connPanelTab.value = tabName
  connMsg.value = ''
  if (tabName === 'flows') await loadFlows()
  else await data.refreshConnections().catch(() => {})
}

async function doCloseConnection(row) {
  if (!row?.id || closingConnId.value) return
  closingConnId.value = row.id
  connMsg.value = ''
  try {
    await data.closeConnection(row.id)
    connMsg.value = `已断开 ${row.host}`
  } catch (e) {
    connMsg.value = '断开连接失败：' + (e.message || '未知错误')
  } finally {
    closingConnId.value = ''
  }
}

async function doCloseFilteredConnections() {
  const rawFilter = connFilter.value.trim()
  if (!rawFilter) return doCloseAllConnections()
  const targets = filteredConnRows.value
  if (closingAllConns.value || !targets.length) return
  if (!confirm(`确认断开当前筛选匹配的 ${targets.length} 条连接？`)) return
  closingAllConns.value = true
  connMsg.value = ''
  try {
    const q = rawFilter.toLowerCase()
    const isIpLiteral = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(rawFilter) || (rawFilter.includes(':') && /^[0-9a-f:]+$/i.test(rawFilter))
    if (q === 'tcp' || q === 'udp') {
      await data.closeAllConnections({ type: q })
    } else if (isIpLiteral) {
      await data.closeAllConnections({ src: rawFilter })
    } else {
      const ids = targets.map((t) => t.id).filter(Boolean)
      if (ids.length) {
        const results = await Promise.allSettled(ids.map((id) => data.closeConnection(id)))
        const failed = results.filter((r) => r.status === 'rejected').length
        if (failed === results.length) {
          throw results[0].reason || new Error('断开筛选连接失败')
        }
      } else {
        await data.closeAllConnections({ all: 'true' })
      }
    }
    connMsg.value = `已断开筛选匹配的 ${targets.length} 条连接`
  } catch (e) {
    connMsg.value = '断开筛选连接失败：' + (e.message || '未知错误')
  } finally {
    closingAllConns.value = false
  }
}

async function doCloseAllConnections() {
  if (closingAllConns.value || !activeConnRows.value.length) return
  if (!confirm('确认断开全部活跃连接？')) return
  closingAllConns.value = true
  connMsg.value = ''
  try {
    await data.closeAllConnections()
    connMsg.value = '已断开全部活跃连接'
  } catch (e) {
    connMsg.value = '全部断开失败：' + (e.message || '未知错误')
  } finally {
    closingAllConns.value = false
  }
}

/* ---------------- 节点、城市枢纽聚合与真实分流检测 ---------------- */
const allNodes = computed(() => {
  const activeId = data.activeNodeId
  const extMap = extractedNodes.value || {}
  return (data.realNodes || []).map((n) => {
    const meta = nodePresentation(n, data.nodeGeo)
    const h = nodeHealth(n, data.manualProbes)
    const protoDesc = describeNodeProtocol(n, extMap[n.name], { linkProfile: data.runtime?.link_profile })
    const shortRegion = meta?.region ? meta.region.split('·').pop().trim() : ''
    return {
      id: n.id,
      key: n.name,
      name: formatNodeDisplayName(n.name),
      protocol: n.protocol || protoDesc.proto || '',
      protoSummary: protoDesc.usageSummary || (n.protocol ? String(n.protocol).toUpperCase() : 'PROXY'),
      protoShort: [protoDesc.protoLabel, protoDesc.securityLabel, protoDesc.muxLabel].filter(Boolean).join(' · ') || protoDesc.protoLabel,
      flag: meta?.flag || '',
      label: shortRegion,
      fullRegion: meta?.region || '',
      kind: meta?.kind || '',
      gold: !!meta?.gold,
      lat: meta?.lat ?? null,
      lon: meta?.lon ?? null,
      active: n.id === activeId,
      ms: h?.ms ?? null,
      ok: h?.cls === 'bad' ? false : h?.cls === 'ok' ? true : null,
      statusLabel: h?.label || '',
    }
  })
})

const mapNodes = computed(() =>
  allNodes.value.filter((n) => typeof n.lat === 'number' && typeof n.lon === 'number')
)

// Detect real secondary policy-routed nodes from active connections / runtime outbounds
const policyActiveNodeNames = computed(() => {
  const names = new Set()
  const addOutbound = (raw) => {
    const s = String(raw || '').trim()
    if (!s || s.toLowerCase() === 'proxy' || s.toLowerCase() === 'direct' || s.toLowerCase() === 'block') return
    names.add(s)
    if (s.startsWith('G_') && s.length > 2) names.add(s.slice(2))
  }
  for (const c of data.connections || []) {
    addOutbound(c.outbound)
    if (Array.isArray(c.chain)) c.chain.forEach(addOutbound)
  }
  for (const o of data.outbounds || []) {
    if ((o.active_connections ?? 0) > 0) addOutbound(o.name)
  }
  return Array.from(names)
})

const hubClusters = computed(() =>
  clusterNodesIntoHubs(mapNodes.value, gatewayMeta.value, {
    policyActiveNodeNames: policyActiveNodeNames.value,
  })
)

const activeHub = computed(() => hubClusters.value.find((h) => h.hasActive) || null)
const policyHub = computed(() => hubClusters.value.find((h) => h.hasPolicyActive && !h.hasActive) || null)

const activeInfo = computed(() => {
  const a = allNodes.value.find((n) => n.active) || data.activeNode
  const fallbackFlag = a && !a.flag ? nodePresentation(a, data.nodeGeo)?.flag || '' : ''
  return {
    id: a?.id || null,
    name: a ? formatNodeDisplayName(a.name) : '—',
    flag: a?.flag || fallbackFlag,
    label: a?.label || '',
    protoShort: a?.protoShort || (a?.protocol ? String(a.protocol).toUpperCase() : ''),
    protoSummary: a?.protoSummary || '',
    ms: a?.ms != null ? Math.round(a.ms) : null,
  }
})

const activeEfficiencyPct = computed(() => {
  if (!activeHub.value || activeInfo.value.ms == null) return null
  return routeEfficiencyPct(activeHub.value.distanceKm, activeInfo.value.ms)
})

/* ---------------- NextTrace 真实路由分析与线路标注 ---------------- */
const nodeRouteAnalysisMap = computed(() => {
  const out = {}
  const gw = gatewayMeta.value
  for (const n of allNodes.value) {
    const raw = data.nodeRoutes?.[n.id]
    if (!raw) continue
    const hub = hubClusters.value.find((h) => h.nodes.some((x) => x.id === n.id)) || null
    const parsed = analyzeTraceRoute(raw, gw, hub)
    if (parsed) out[n.id] = parsed
  }
  return out
})

const activeRouteTrace = computed(() => {
  const id = data.activeNodeId
  return id ? nodeRouteAnalysisMap.value[id] || null : null
})

const activeRouteStyle = computed(() => {
  if (!activeRouteTrace.value?.tier) return null
  return getCarrierTierStyle(activeRouteTrace.value.tier, theme.value === 'light')
})

const carrierLegend = computed(() => {
  const isLight = theme.value === 'light'
  return CARRIER_LEGEND_ITEMS.map((item) => ({
    ...item,
    color: getCarrierTierStyle(item.tier, isLight).core,
  }))
})

const activeRouteLoading = computed(() => {
  const id = data.activeNodeId
  return Boolean(id && data.routeTraceLoading?.[id])
})

const hubRouteSummaryMap = computed(() => {
  const out = {}
  for (const h of hubClusters.value) {
    for (const n of h.nodes) {
      if (nodeRouteAnalysisMap.value[n.id]) {
        out[h.id] = nodeRouteAnalysisMap.value[n.id]
        break
      }
    }
  }
  return out
})

watch(
  () => data.activeNodeId,
  (id) => {
    if (id) {
      data.refreshNodeRoute(id, false).catch(() => {})
    }
  },
  { immediate: true }
)

/* ---------------- 显示设置与交互浮层 ---------------- */
const PREF_KEY = 'honk.overview.map.v2'

function loadPrefs() {
  try {
    const raw = localStorage.getItem(PREF_KEY)
    if (raw) {
      const parsed = JSON.parse(raw)
      if (parsed && typeof parsed === 'object') return parsed
    }
  } catch {}
  return {}
}

const savedPrefs = loadPrefs()
const layers = reactive({
  routeLabels: savedPrefs.layers?.routeLabels ?? true,
  trafficPulse: savedPrefs.layers?.trafficPulse ?? true,
  standbyArcs: savedPrefs.layers?.standbyArcs ?? true,
  cables: savedPrefs.layers?.cables ?? false,
  admin1: savedPrefs.layers?.admin1 ?? false,
  lanDevices: savedPrefs.layers?.lanDevices ?? false,
})

function persistPrefs() {
  try {
    localStorage.setItem(PREF_KEY, JSON.stringify({ layers: { ...layers } }))
  } catch {}
}

const settingsOpen = ref(false)
const switcherOpen = ref(false)
const selectedHubId = ref(null)
const selectedGateway = ref(false)
const selectedRouteNodeId = ref(null)
const hoverHubId = ref(null)
const hoverGateway = ref(false)
const hoverRoutePill = ref(false)

const selectedHub = computed(() => {
  if (!selectedHubId.value) return null
  return hubClusters.value.find((h) => h.id === selectedHubId.value) || null
})

const selectedRouteNode = computed(() => {
  if (!selectedRouteNodeId.value) return null
  return allNodes.value.find((n) => n.id === selectedRouteNodeId.value) || null
})

const selectedRouteAnalysis = computed(() => {
  if (!selectedRouteNodeId.value) return null
  return nodeRouteAnalysisMap.value[selectedRouteNodeId.value] || null
})

const selectedRouteBusy = computed(() =>
  Boolean(selectedRouteNodeId.value && data.routeTraceLoading?.[selectedRouteNodeId.value])
)

function toggleLayer(key) {
  layers[key] = !layers[key]
  persistPrefs()
  markBaseDirty()
}

function openHubCard(hub) {
  if (!hub) return
  selectedGateway.value = false
  selectedRouteNodeId.value = null
  selectedHubId.value = hub.id
  switcherOpen.value = false
  settingsOpen.value = false
}

function openGatewayCard() {
  selectedHubId.value = null
  selectedRouteNodeId.value = null
  selectedGateway.value = true
  switcherOpen.value = false
  settingsOpen.value = false
}

function openRouteCard(nodeId, forceTrace = false) {
  const id = nodeId || data.activeNodeId
  if (!id) return
  selectedHubId.value = null
  selectedGateway.value = false
  selectedRouteNodeId.value = id
  switcherOpen.value = false
  settingsOpen.value = false
  if (forceTrace || !nodeRouteAnalysisMap.value[id]) {
    data.refreshNodeRoute(id, forceTrace).catch(() => {})
  }
}

function closeDetailCard() {
  selectedHubId.value = null
  selectedGateway.value = false
  selectedRouteNodeId.value = null
}

function toggleSettingsPopover() {
  settingsOpen.value = !settingsOpen.value
  if (settingsOpen.value) {
    connPanelOpen.value = false
    switcherOpen.value = false
  }
}

function toggleSwitcherPopover() {
  switcherOpen.value = !switcherOpen.value
  if (switcherOpen.value) {
    settingsOpen.value = false
    connPanelOpen.value = false
  }
}

/* ---------------- 离线 2D 平面矢量地图引擎状态 ---------------- */
const ATLAS_FLAT = indexFlatAtlas(WORLD_ATLAS)

const canvasRef = ref(null)
const stageRef = ref(null)
let ctx = null
let baseCanvas = null
let baseCtx = null
let baseDirty = true
let raf = 0
let cw = 0
let ch = 0
let dpr = 1
let ro = null

const flatState = reactive({
  centerLat: 26.5,
  centerLon: -176.5,
  zoom: 3.45,
  panX: 0,
  panY: 0,
})

let defaultFlatZoom = 3.45

function markBaseDirty() {
  baseDirty = true
}

const MIN_ZOOM = 1.5
const MAX_ZOOM = 6

function computeDefaultFlatZoom(width) {
  if (!width) return 2.45
  const mobileZoom = Math.log2((width * 0.86) / (256 * (138 / 360)))
  const desktopZoom = Math.max(2.35, Math.log2((width * 0.76) / (256 * (152 / 360))))
  const blend = Math.min(1, Math.max(0, (width - 440) / 160))
  return Number(Math.min(3.95, Math.max(MIN_ZOOM, mobileZoom * (1 - blend) + desktopZoom * blend)).toFixed(3))
}

function resetView() {
  flatState.zoom = defaultFlatZoom
  flatState.panX = 0
  flatState.panY = 0
  markBaseDirty()
}

function zoomBy(direction) {
  const prevZ = flatState.zoom
  const nextZ = Number(Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, prevZ + (direction > 0 ? 0.35 : -0.35))).toFixed(3))
  if (nextZ !== prevZ) {
    const ratio = Math.pow(2, nextZ - prevZ)
    flatState.panX *= ratio
    flatState.panY *= ratio
    flatState.zoom = nextZ
    markBaseDirty()
  }
}

watch(theme, () => markBaseDirty())

/* ---------------- Pointer / Wheel / Hit Detection ---------------- */
let dragging = false
let pointerMoved = false
let dragStart = { x: 0, y: 0, panX: 0, panY: 0 }
let lastHitResult = { hubHits: [], gatewayHit: null, clientHits: [], routePillHit: null }

function onMapPointerDown(e) {
  if (e.button !== 0) return
  dragging = true
  pointerMoved = false
  dragStart = {
    x: e.clientX,
    y: e.clientY,
    panX: flatState.panX,
    panY: flatState.panY,
  }
  const onMove = (ev) => {
    if (!dragging) return
    const dx = ev.clientX - dragStart.x
    const dy = ev.clientY - dragStart.y
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) pointerMoved = true
    if (!pointerMoved) return

    const maxY = getWorldW2D(flatState.zoom) * 0.36
    flatState.panX = dragStart.panX + dx
    flatState.panY = Math.max(-maxY, Math.min(maxY, dragStart.panY + dy))
    markBaseDirty()
  }
  const onUp = () => {
    dragging = false
    window.removeEventListener('pointermove', onMove)
    window.removeEventListener('pointerup', onUp)
    window.removeEventListener('pointercancel', onUp)
  }
  window.addEventListener('pointermove', onMove)
  window.addEventListener('pointerup', onUp)
  window.addEventListener('pointercancel', onUp)
}

function onMapWheel(e) {
  e.preventDefault()
  const cv = canvasRef.value
  const rect = cv?.getBoundingClientRect()
  const px = rect ? e.clientX - rect.left - cw / 2 : 0
  const py = rect ? e.clientY - rect.top - ch / 2 : 0
  const prevZ = flatState.zoom
  const nextZ = Number(Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, prevZ + (e.deltaY < 0 ? 0.24 : -0.24))).toFixed(3))
  if (nextZ !== prevZ) {
    const ratio = Math.pow(2, nextZ - prevZ)
    flatState.panX = (flatState.panX - px) * ratio + px
    flatState.panY = (flatState.panY - py) * ratio + py
    flatState.zoom = nextZ
    markBaseDirty()
  }
}

function findCanvasHit(mx, my) {
  const rp = lastHitResult.routePillHit
  if (rp && mx >= rp.x && mx <= rp.x + rp.w && my >= rp.y && my <= rp.y + rp.h) {
    return { type: 'routePill', item: rp }
  }
  for (const cli of lastHitResult.clientHits || []) {
    if (Math.hypot(mx - cli.x, my - cli.y) <= 13) return { type: 'client', item: cli }
  }
  const hubs = lastHitResult.hubHits || []
  for (let i = hubs.length - 1; i >= 0; i--) {
    const h = hubs[i]
    if (Math.hypot(mx - h.x, my - h.y) <= h.r) return { type: 'hub', item: h }
  }
  const gw = lastHitResult.gatewayHit
  if (gw && Math.hypot(mx - gw.x, my - gw.y) <= gw.r) return { type: 'gateway', item: gw }
  return null
}

function onCanvasMove(e) {
  const cv = canvasRef.value
  if (!cv) return
  if (dragging) {
    cv.style.cursor = 'grabbing'
    return
  }
  const rect = cv.getBoundingClientRect()
  const hit = findCanvasHit(e.clientX - rect.left, e.clientY - rect.top)
  if (hit?.type === 'routePill') {
    hoverRoutePill.value = true
    hoverHubId.value = null
    hoverGateway.value = false
    cv.style.cursor = 'pointer'
  } else if (hit?.type === 'hub') {
    hoverRoutePill.value = false
    hoverHubId.value = hit.item.hubId
    hoverGateway.value = false
    cv.style.cursor = 'pointer'
  } else if (hit?.type === 'gateway' || hit?.type === 'client') {
    hoverRoutePill.value = false
    hoverHubId.value = null
    hoverGateway.value = hit.type === 'gateway'
    cv.style.cursor = 'pointer'
  } else {
    hoverRoutePill.value = false
    hoverHubId.value = null
    hoverGateway.value = false
    cv.style.cursor = 'grab'
  }
}

function onCanvasClick(e) {
  if (pointerMoved) return
  const cv = canvasRef.value
  if (!cv) return
  const rect = cv.getBoundingClientRect()
  const hit = findCanvasHit(e.clientX - rect.left, e.clientY - rect.top)
  if (hit?.type === 'routePill') {
    openRouteCard(data.activeNodeId, !activeRouteTrace.value)
    return
  }
  if (hit?.type === 'client') {
    inspectClientConnections(hit.item.ip)
    return
  }
  if (hit?.type === 'hub') {
    openHubCard(hit.item.hub)
    return
  }
  if (hit?.type === 'gateway') {
    openGatewayCard()
    return
  }
  closeDetailCard()
  settingsOpen.value = false
  switcherOpen.value = false
}

function onCanvasDblClick(e) {
  const cv = canvasRef.value
  if (!cv) return
  const rect = cv.getBoundingClientRect()
  if (findCanvasHit(e.clientX - rect.left, e.clientY - rect.top)) return
  resetView()
}

function onKeydown(e) {
  if (e.key === 'Escape') {
    closeDetailCard()
    settingsOpen.value = false
    switcherOpen.value = false
    connPanelOpen.value = false
  }
}

/* ---------------- 60fps 渲染主循环（底图离屏缓存 + 前景轻盈动效） ---------------- */
let pulsePhase = 0
let lastFrameTs = 0

function ensureBaseCanvas() {
  if (!cw || !ch || typeof document === 'undefined') return
  if (!baseCanvas) {
    baseCanvas = document.createElement('canvas')
    baseCtx = baseCanvas.getContext('2d')
  }
  const tw = Math.max(1, Math.round(cw * dpr))
  const th = Math.max(1, Math.round(ch * dpr))
  if (baseCanvas.width !== tw || baseCanvas.height !== th) {
    baseCanvas.width = tw
    baseCanvas.height = th
    baseDirty = true
  }
}

function drawFrame(ts) {
  if (!ctx || !cw || !ch) {
    raf = requestAnimationFrame(drawFrame)
    return
  }

  const nowTs = ts || performance.now()
  const dt = lastFrameTs ? Math.min(0.1, (nowTs - lastFrameTs) / 1000) : 0.016
  lastFrameTs = nowTs

  const totalRateBps = num(data.rates.down) + num(data.rates.up)
  const speed = totalRateBps < 1024 ? 0.14 : Math.min(0.68, 0.16 + Math.log10(totalRateBps / 1024) * 0.11)
  pulsePhase = (pulsePhase + dt * speed) % 1000

  const isLight = theme.value === 'light'

  ensureBaseCanvas()
  if (baseDirty && baseCtx) {
    baseCtx.setTransform(dpr, 0, 0, dpr, 0, 0)
    renderBaseLayer(baseCtx, cw, ch, ATLAS_FLAT, {
      isLight,
      flat: flatState,
      layers,
    })
    baseDirty = false
  }

  ctx.clearRect(0, 0, cw, ch)
  if (baseCanvas) {
    ctx.drawImage(baseCanvas, 0, 0, cw, ch)
  }

  lastHitResult = renderDynamicLayer(ctx, cw, ch, {
    isLight,
    flat: flatState,
    layers,
    gateway: gatewayMeta.value,
    hubs: hubClusters.value,
    hoverHubId: hoverHubId.value,
    selectedHubId: selectedHubId.value,
    hoverGateway: hoverGateway.value,
    hoverRoutePill: hoverRoutePill.value,
    activeRouteTrace: activeRouteTrace.value,
    activeRouteLoading: activeRouteLoading.value,
    hubRouteSummaryMap: hubRouteSummaryMap.value,
    lanDevices: activeLanDevices.value,
    trafficBytesPerSec: totalRateBps,
    pulsePhase,
    now: Date.now(),
  })

  raf = requestAnimationFrame(drawFrame)
}

function resize() {
  const stage = stageRef.value
  const cv = canvasRef.value
  if (!stage || !cv) return
  dpr = window.devicePixelRatio || 1
  const firstMeasure = cw === 0
  cw = stage.clientWidth
  ch = stage.clientHeight
  defaultFlatZoom = computeDefaultFlatZoom(cw)
  if (firstMeasure) {
    flatState.zoom = defaultFlatZoom
  }
  cv.width = Math.round(cw * dpr)
  cv.height = Math.round(ch * dpr)
  cv.style.width = cw + 'px'
  cv.style.height = ch + 'px'
  ctx = cv.getContext('2d')
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
  markBaseDirty()
}

onMounted(async () => {
  resize()
  ro = new ResizeObserver(() => resize())
  if (stageRef.value) ro.observe(stageRef.value)
  window.addEventListener('keydown', onKeydown)
  raf = requestAnimationFrame(drawFrame)
  data.refreshGatewayWan().catch(() => {})
  data.refreshNodeGeo().catch(() => {})
  refreshExtractedNodes().catch(() => {})
  refreshSysComponents().catch(() => {})
  sysCompTimer = setInterval(() => {
    refreshSysComponents().catch(() => {})
  }, 30_000)
  if (!data.runtime || !data.nodes.length) await data.refreshAll()
  else await Promise.allSettled([data.refreshNodes(), data.refreshGroups()])
})

onUnmounted(() => {
  cancelAnimationFrame(raf)
  window.removeEventListener('keydown', onKeydown)
  if (ro) ro.disconnect()
  if (toastTimer) clearTimeout(toastTimer)
  if (sysCompTimer) clearInterval(sysCompTimer)
})
</script>

<template>
  <div class="globe-stage" ref="stageRef">
    <canvas
      ref="canvasRef"
      class="globe-canvas"
      @pointerdown="onMapPointerDown"
      @wheel="onMapWheel"
      @mousemove="onCanvasMove"
      @mouseleave="hoverHubId = null; hoverGateway = false; hoverRoutePill = false"
      @click="onCanvasClick"
      @dblclick="onCanvasDblClick"
    ></canvas>

    <!-- 顶部极简大气状态头（展示网关真实公网 IP + 归属地运营商 + 内网地址） -->
    <header class="stage-header">
      <div class="stage-brand">
        <span
          class="live-dot"
          :class="{ warn: dualCoreHealth?.overall === 'warn', bad: dualCoreHealth?.overall === 'bad' }"
          aria-hidden="true"
        ></span>
        <span class="stage-title">{{ consoleShortName }}</span>
        <span class="stage-host mono" :title="gatewayMeta.wanIp ? `本地公网 IP (LAN ${gatewayHost})` : '网关管理地址'">
          {{ gatewayMeta.wanIp || gatewayHost }}
        </span>
        <span v-if="gatewayMeta.wanIp && gatewayMeta.ispRegion" class="stage-mode-tag">
          {{ gatewayMeta.ispRegion }}
        </span>
        <span v-if="gatewayMeta.wanIp" class="stage-lan-tag mono">LAN {{ gatewayHost }}</span>
        <span v-if="switchToast" class="switch-toast" role="status">{{ switchToast }}</span>
      </div>
      <div class="stage-sub">离线矢量出站航线图 · 拖拽平移与缩放，点击城市枢纽查看与切换节点</div>
    </header>

    <!-- 空节点引导提示条 -->
    <div v-if="showEmptyNodesGuide" class="empty-nodes-banner" role="status">
      <div class="enb-body">
        <span class="enb-dot" aria-hidden="true"></span>
        <span class="enb-text">尚未配置任何代理节点：国内与局域网流量正常直连，海外流量暂不可用。前往「节点」添加节点或导入订阅。</span>
      </div>
      <div class="enb-actions">
        <button type="button" class="enb-btn primary" @click="router.push('/nodes')">前往「节点」</button>
        <button type="button" class="enb-btn" @click="router.push({ path: '/nodes', query: { sub: '1' } })">导入订阅</button>
      </div>
    </div>

    <!-- 左侧缩放 / 复位悬浮胶囊 -->
    <div class="map-zoom-stack" role="group" aria-label="地图缩放控制">
      <button type="button" class="zoom-btn" title="缩小" aria-label="缩小地图" @click="zoomBy(-1)">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <path d="M5 12h14" />
        </svg>
      </button>
      <button type="button" class="zoom-btn" title="放大" aria-label="放大地图" @click="zoomBy(1)">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <path d="M12 5v14M5 12h14" />
        </svg>
      </button>
      <button type="button" class="zoom-btn" title="复位视角" aria-label="复位视角" @click="resetView">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M3 12a9 9 0 1 0 3-6.7L3 8" />
          <path d="M3 3v5h5" />
        </svg>
      </button>
    </div>

    <!-- 左侧浮动玻璃详情卡：点击城市枢纽展开 -->
    <aside v-if="selectedHub" class="hub-card" @click.stop>
      <div class="hc-head">
        <div class="hc-title-wrap">
          <div class="hc-iata-row">
            <span class="hc-iata">{{ selectedHub.iata }}</span>
            <NodeFlag v-if="selectedHub.flag" :code="selectedHub.flag" class="hc-flag" />
            <span v-if="selectedHub.hasActive" class="hc-badge active">主出口</span>
            <span v-else-if="selectedHub.hasPolicyActive" class="hc-badge policy">分流中</span>
          </div>
          <div class="hc-city">{{ selectedHub.fullRegion || selectedHub.city }}</div>
        </div>
        <button type="button" class="hc-close" title="关闭" aria-label="关闭详情" @click="closeDetailCard">×</button>
      </div>

      <div class="hc-meta-strip mono">
        <span>{{ fmtCoord(selectedHub.lat, selectedHub.lon) }}</span>
        <i>·</i>
        <span>{{ selectedHub.distanceKm.toLocaleString() }} km</span>
        <i>·</i>
        <span title="光纤介质理论最低往返延迟">理论 {{ selectedHub.fiberMinMs }}ms</span>
      </div>

      <div class="hc-section-title">
        <span>枢纽节点 ({{ selectedHub.totalCount }})</span>
        <span class="mono">{{ selectedHub.onlineCount }}/{{ selectedHub.totalCount }} 可用</span>
      </div>

      <div class="hc-node-list">
        <div
          v-for="n in selectedHub.nodes"
          :key="n.id"
          class="hc-node-item"
          :class="{ active: n.active }"
        >
          <div class="hc-node-main">
            <span class="hc-dot" :class="{ active: n.active, home: n.gold && n.ok !== false, bad: n.ok === false, idle: n.ok === null && !n.active }"></span>
            <div class="hc-node-info">
              <div class="hc-node-name">
                <span>{{ n.name }}</span>
                <span v-if="n.gold" class="hc-home-tag">家宽</span>
                <span
                  v-if="nodeRouteAnalysisMap[n.id]"
                  class="hc-carrier-tag"
                  :class="`tier-${nodeRouteAnalysisMap[n.id].tier}`"
                >
                  {{ nodeRouteAnalysisMap[n.id].carrierLabel }}
                </span>
              </div>
              <div class="hc-node-sub mono">
                {{ n.protoSummary }}
                <template v-if="n.ms != null"> · {{ Math.round(n.ms) }} ms</template>
                <template v-else-if="n.ok === false"> · <span class="hc-sub-bad">{{ n.statusLabel || '不可用' }}</span></template>
                <template v-else> · 待测</template>
              </div>
            </div>
          </div>
          <div class="hc-node-acts">
            <button
              type="button"
              class="hc-trace-btn"
              title="NextTrace 路由追踪"
              @click="openRouteCard(n.id, !nodeRouteAnalysisMap[n.id])"
            >
              路由
            </button>
            <button
              v-if="!n.active"
              type="button"
              class="hc-switch-btn"
              @click="quickSwitch(n)"
            >
              设为出口
            </button>
            <span v-else class="hc-active-pill">使用中</span>
          </div>
        </div>
      </div>

      <div class="hc-foot">
        <button type="button" class="hc-foot-link" @click="router.push('/nodes')">
          管理与测速全部节点 →
        </button>
      </div>
    </aside>

    <!-- 网关详情卡（点击本机网关信标或左下角端点展开，展示真实公网 IP） -->
    <aside v-else-if="selectedGateway" class="hub-card" @click.stop>
      <div class="hc-head">
        <div class="hc-title-wrap">
          <div class="hc-iata-row">
            <span class="hc-iata">{{ gatewayMeta.iata }}</span>
            <span class="hc-badge active">本机网关</span>
          </div>
          <div class="hc-city">
            {{ gatewayMeta.fullRegion }}<template v-if="gatewayMeta.owner"> · {{ gatewayMeta.owner }}</template>
          </div>
        </div>
        <button type="button" class="hc-close" title="关闭" aria-label="关闭详情" @click="closeDetailCard">×</button>
      </div>

      <div class="hc-gw-grid">
        <div class="hc-kv wide">
          <span class="k">直连公网 IP</span>
          <div class="hc-wan-row">
            <span class="v mono">{{ gatewayMeta.wanIp || '探测中…' }}</span>
            <button type="button" class="hc-mini-btn" :disabled="wanRefreshing" @click="refreshWanNow">
              {{ wanRefreshing ? '刷新中…' : '刷新' }}
            </button>
          </div>
        </div>
        <div class="hc-kv">
          <span class="k">内网管理地址</span>
          <span class="v mono">{{ gatewayHost }}</span>
        </div>
        <div class="hc-kv">
          <span class="k">{{ dualCoreHealth?.dualActive ? '双核引擎' : '数据面引擎' }}</span>
          <span class="v mono">{{ dualCoreHealth?.engineText || datapathText }}</span>
        </div>
        <div v-if="dualCoreHealth?.projectionSummary" class="hc-kv">
          <span class="k">eBPF 投影桥</span>
          <span class="v mono">{{ dualCoreHealth.projectionSummary }}</span>
        </div>
        <div class="hc-kv">
          <span class="k">运行时长</span>
          <span class="v mono">{{ uptimeText }}</span>
        </div>
        <div class="hc-kv">
          <span class="k">进程 / eBPF 内存</span>
          <span class="v mono">{{ memMB }} / {{ ebpfMB }} MB</span>
        </div>
        <div class="hc-kv wide">
          <span class="k">累计上 / 下行</span>
          <span class="v mono">↑ {{ totalUpParts.v }}{{ totalUpParts.u }} · ↓ {{ totalDownParts.v }}{{ totalDownParts.u }}</span>
        </div>
      </div>

      <div v-if="warmPoolTelemetry" class="hc-section">
        <div class="hc-section-title">
          <span>内核加速与预热池</span>
        </div>
        <div class="hc-gw-grid hc-accel-grid">
          <div class="hc-kv">
            <span class="k">预热池 ({{ warmPoolTelemetry.modeLabel }})</span>
            <span class="v mono">
              <template v-if="warmPoolTelemetry.floor > 0">
                待命 {{ warmPoolTelemetry.idle }}/{{ warmPoolTelemetry.floor }} · 在用 {{ warmPoolTelemetry.busy }}
              </template>
              <template v-else>待机 ({{ warmPoolTelemetry.live }})</template>
            </span>
          </div>
          <div v-if="warmPoolTelemetry.flitLane" class="hc-kv wide">
            <span class="k">Flit Lane · QUIC/H3 UDP</span>
            <span class="v mono">
              <template v-if="warmPoolTelemetry.flitLane.quicAlive">
                在线<template v-if="warmPoolTelemetry.flitLane.quicHopPort"> :{{ warmPoolTelemetry.flitLane.quicHopPort }}</template><template v-if="warmPoolTelemetry.flitLane.quicRttMs != null"> · {{ warmPoolTelemetry.flitLane.quicRttMs }}ms</template> · 会话 {{ warmPoolTelemetry.flitLane.quicSessions }}
              </template>
              <template v-else>
                待命 · 车道 {{ warmPoolTelemetry.flitLane.live }}/{{ warmPoolTelemetry.flitLane.floor }}<template v-if="warmPoolTelemetry.flitLane.quicFallbacks > 0"> · 回退 {{ warmPoolTelemetry.flitLane.quicFallbacks }}</template>
              </template>
            </span>
          </div>
          <div v-if="warmPoolTelemetry.hasArena" class="hc-kv wide">
            <span class="k">Kernel 7.x 命中</span>
            <span class="v mono">CN {{ warmPoolTelemetry.hitsCN.toLocaleString() }} · L1 {{ warmPoolTelemetry.hitsL1.toLocaleString() }} · Sockmap {{ warmPoolTelemetry.sockmapPkts.toLocaleString() }}</span>
          </div>
          <div v-if="warmPoolTelemetry.has7xExtras" class="hc-kv wide">
            <span class="k">7.x eBPF / io_uring</span>
            <span class="v mono">QUIC 阻断 {{ warmPoolTelemetry.quicRejects.toLocaleString() }} · QoS 高优 {{ warmPoolTelemetry.qosHiPkts.toLocaleString() }} · uring {{ warmPoolTelemetry.uringSends.toLocaleString() }}</span>
          </div>
        </div>
      </div>

      <div v-if="outList.length" class="hc-section">
        <div class="hc-section-title">
          <span>出站流量分布</span>
        </div>
        <div class="hc-out-list">
          <div v-for="o in outList.slice(0, 5)" :key="o.name" class="hc-out-row mono">
            <span class="hc-out-name">{{ o.name }}</span>
            <span class="hc-out-val">{{ fmtBytes(o.down) }}</span>
          </div>
        </div>
      </div>

      <div v-if="activeLanDevices.length" class="hc-section">
        <div class="hc-section-title">
          <span>局域网活跃设备 ({{ activeLanDevices.length }})</span>
        </div>
        <div class="hc-lan-chips">
          <button
            v-for="d in activeLanDevices.slice(0, 8)"
            :key="d.ip"
            type="button"
            class="hc-lan-chip mono"
            title="点击筛选该设备的实时连接"
            @click="inspectClientConnections(d.ip)"
          >
            {{ d.ip }} <em>{{ d.conns }}</em>
          </button>
        </div>
      </div>

      <div class="hc-foot">
        <button type="button" class="hc-foot-link" @click="router.push('/rules')">
          设备分流 →
        </button>
        <button type="button" class="hc-foot-link" @click="router.push('/settings')">
          系统状态与开关 →
        </button>
      </div>
    </aside>

    <!-- NextTrace 真实路由详情卡（点击航线上的线路标注胶囊或枢纽内“路由”按钮展开） -->
    <aside v-else-if="selectedRouteNodeId" class="hub-card route-card" @click.stop>
      <div class="hc-head">
        <div class="hc-title-wrap">
          <div class="hc-iata-row">
            <span class="hc-route-title">{{ selectedRouteNode?.name || '路由追踪' }}</span>
            <span
              v-if="selectedRouteAnalysis"
              class="hc-carrier-tag lg"
              :class="`tier-${selectedRouteAnalysis.tier}`"
            >
              {{ selectedRouteAnalysis.shortBadge }}
            </span>
          </div>
          <div class="hc-city mono">
            <template v-if="selectedRouteAnalysis?.target">{{ selectedRouteAnalysis.target }}</template>
            <template v-if="selectedRouteAnalysis?.destOwner"> · {{ selectedRouteAnalysis.destOwner }}</template>
          </div>
        </div>
        <div class="hc-head-acts">
          <button
            type="button"
            class="hc-mini-btn"
            :disabled="selectedRouteBusy"
            @click="openRouteCard(selectedRouteNodeId, true)"
          >
            {{ selectedRouteBusy ? '追踪中…' : '重新追踪' }}
          </button>
          <button type="button" class="hc-close" title="关闭" aria-label="关闭路由详情" @click="closeDetailCard">×</button>
        </div>
      </div>

      <div v-if="selectedRouteAnalysis" class="rc-summary">
        <div v-if="selectedRouteAnalysis.pathSummary" class="rc-path">
          {{ selectedRouteAnalysis.pathSummary }}
        </div>
        <div class="rc-meta mono">
          <span v-if="selectedRouteAnalysis.exitCity">
            出口: {{ selectedRouteAnalysis.exitCity }}<template v-if="selectedRouteAnalysis.exitRttMs != null"> ({{ selectedRouteAnalysis.exitRttMs }}ms)</template>
          </span>
          <span v-if="selectedRouteAnalysis.entryCity">
            落地: {{ selectedRouteAnalysis.entryCity }}<template v-if="selectedRouteAnalysis.entryRttMs != null"> ({{ selectedRouteAnalysis.entryRttMs }}ms)</template>
          </span>
          <span>{{ selectedRouteAnalysis.hopCount }} 跳</span>
        </div>
      </div>

      <div class="rc-hops" v-if="selectedRouteAnalysis?.hops?.length">
        <div
          v-for="h in selectedRouteAnalysis.hops"
          :key="h.hop"
          class="rc-hop-row"
          :class="{ timeout: !h.ip, hi: h.carrier?.highlight }"
        >
          <span class="rc-num mono">{{ h.hop }}</span>
          <div class="rc-main">
            <div class="rc-ip-line mono">
              <span>{{ h.ip || '*' }}</span>
              <span v-if="h.carrier?.tag" class="rc-tag" :class="`tier-${h.carrier.tier}`">
                {{ h.carrier.tag }}
              </span>
            </div>
            <div v-if="h.ip" class="rc-geo">
              {{ [h.city, h.owner || h.asn].filter(Boolean).join(' · ') || '—' }}
            </div>
          </div>
          <span class="rc-rtt mono">{{ h.rttMs != null ? `${h.rttMs}ms` : '—' }}</span>
        </div>
      </div>
      <div v-else class="rc-empty">
        {{ selectedRouteBusy ? '正在通过 NextTrace ICMP 实时追踪骨干路由…' : '暂无路由数据，点击上方“重新追踪”发起探测' }}
      </div>
    </aside>

    <!-- 右侧垂直 HUD 工具栏（纯 2D 精简两项：连接 / 显示设置） -->
    <nav class="right-dock" aria-label="地图工具栏">
      <button
        type="button"
        class="rd-btn"
        :class="{ active: connPanelOpen }"
        title="查看并管理活跃连接与最近流记录"
        @click="toggleConnPanel"
      >
        <span v-if="connCount > 0" class="rd-badge mono">{{ connCount > 99 ? '99+' : connCount }}</span>
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4 12h4l2.5-6 3 12 2.5-6H20" />
        </svg>
        <span>连接</span>
      </button>

      <button
        type="button"
        class="rd-btn"
        :class="{ active: settingsOpen }"
        title="图层与显示设置"
        @click="toggleSettingsPopover"
      >
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round">
          <path d="M4 7h6M14 7h6M4 12h10M18 12h2M4 17h4M12 17h8" />
          <circle cx="12" cy="7" r="2" />
          <circle cx="16" cy="12" r="2" />
          <circle cx="10" cy="17" r="2" />
        </svg>
        <span>显示设置</span>
      </button>
    </nav>

    <!-- 显示设置浮层 -->
    <div v-if="settingsOpen" class="settings-popover" role="dialog" aria-label="地图显示设置" @click.stop>
      <div class="sp-head">
        <span>图层与显示设置</span>
        <button type="button" class="sp-close" @click="settingsOpen = false">×</button>
      </div>
      <div class="sp-list">
        <label class="sp-row">
          <div>
            <div class="sp-name">线路路由标注 (NextTrace)</div>
            <div class="sp-desc">在线路上标注 CN2 GIA / 163 / CMIN2 / 9929 及出口城市</div>
          </div>
          <input type="checkbox" :checked="layers.routeLabels" @change="toggleLayer('routeLabels')" />
        </label>
        <label class="sp-row">
          <div>
            <div class="sp-name">流量光流脉冲</div>
            <div class="sp-desc">沿主出口航线按实时吞吐驱动微光脉冲</div>
          </div>
          <input type="checkbox" :checked="layers.trafficPulse" @change="toggleLayer('trafficPulse')" />
        </label>
        <label class="sp-row">
          <div>
            <div class="sp-name">备选航线</div>
            <div class="sp-desc">显示其余已配置城市枢纽的虚线航路</div>
          </div>
          <input type="checkbox" :checked="layers.standbyArcs" @change="toggleLayer('standbyArcs')" />
        </label>
        <label class="sp-row">
          <div>
            <div class="sp-name">海底光缆走廊</div>
            <div class="sp-desc">叠加跨太平洋与亚太骨干海缆参考轨迹</div>
          </div>
          <input type="checkbox" :checked="layers.cables" @change="toggleLayer('cables')" />
        </label>
        <label class="sp-row">
          <div>
            <div class="sp-name">省州行政边界</div>
            <div class="sp-desc">显示 50m 矢量省/州一级行政区划细线</div>
          </div>
          <input type="checkbox" :checked="layers.admin1" @change="toggleLayer('admin1')" />
        </label>
        <label class="sp-row">
          <div>
            <div class="sp-name">局域网活跃设备</div>
            <div class="sp-desc">在网关周围显示当前活跃终端节点</div>
          </div>
          <input type="checkbox" :checked="layers.lanDevices" @change="toggleLayer('lanDevices')" />
        </label>
      </div>
      <div class="sp-legend">
        <div class="sp-legend-title">线路运营商色标</div>
        <div class="sp-legend-grid">
          <div v-for="item in carrierLegend" :key="item.tier" class="sp-legend-item">
            <span class="sp-legend-line" :style="{ background: item.color }"></span>
            <span class="sp-legend-name">{{ item.label }}</span>
          </div>
        </div>
      </div>
    </div>

    <!-- 活跃连接 / 最近流记录 (Flows) 浮层面板 -->
    <aside v-if="connPanelOpen" class="conn-inspector" @click.stop>
      <div class="ci-head">
        <div class="ci-tabs" role="tablist">
          <button
            type="button"
            class="ci-tab"
            :class="{ active: connPanelTab === 'active' }"
            @click="switchConnTab('active')"
          >
            活跃连接 <span class="ci-count">{{ activeConnRows.length }}</span>
          </button>
          <button
            type="button"
            class="ci-tab"
            :class="{ active: connPanelTab === 'flows' }"
            @click="switchConnTab('flows')"
          >
            最近流记录 <span class="ci-count">{{ flowRows.length }}</span>
          </button>
        </div>
        <div class="ci-actions">
          <button
            v-if="connPanelTab === 'active' && connFilter.trim()"
            type="button"
            class="ci-btn danger"
            :disabled="closingAllConns || !filteredConnRows.length"
            @click="doCloseFilteredConnections"
          >
            {{ closingAllConns ? '断开中…' : `断开筛选 (${filteredConnRows.length})` }}
          </button>
          <button
            v-if="connPanelTab === 'active'"
            type="button"
            class="ci-btn danger"
            :disabled="closingAllConns || !activeConnRows.length"
            @click="doCloseAllConnections"
          >
            {{ closingAllConns ? '断开中…' : '全部断开' }}
          </button>
          <button
            type="button"
            class="ci-btn"
            :disabled="flowsLoading"
            @click="connPanelTab === 'flows' ? loadFlows() : data.refreshConnections()"
          >
            {{ flowsLoading ? '…' : '刷新' }}
          </button>
          <button type="button" class="ci-close" title="关闭面板" @click="connPanelOpen = false">×</button>
        </div>
      </div>

      <div v-if="connPanelTab === 'active'" class="ci-filter-bar">
        <input
          v-model="connFilter"
          class="ci-filter-input"
          type="text"
          aria-label="筛选活跃连接"
          placeholder="筛选域名、来源设备 IP、出站或协议 (tcp/udp)…"
        />
        <span v-if="connFilter.trim()" class="ci-filter-meta mono">
          {{ filteredConnRows.length }}/{{ activeConnRows.length }}
        </span>
        <button
          v-if="connFilter.trim()"
          type="button"
          class="ci-filter-clear"
          title="清除筛选"
          @click="connFilter = ''"
        >
          清除
        </button>
      </div>

      <div v-if="connMsg" class="ci-msg">{{ connMsg }}</div>

      <div class="ci-body">
        <template v-if="connPanelTab === 'active'">
          <table v-if="filteredConnRows.length" class="ci-table">
            <thead>
              <tr>
                <th>目标</th>
                <th style="width: 64px">协议</th>
                <th style="width: 98px">出站</th>
                <th style="width: 84px; text-align: right">流量</th>
                <th style="width: 68px; text-align: right">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="c in filteredConnRows" :key="c.key" class="ci-row">
                <td class="ci-host-cell">
                  <div
                    class="ci-host mono"
                    :title="c.dest && c.dest !== c.host ? `${c.host} (${c.dest})` : c.host"
                  >
                    {{ c.host }}
                  </div>
                  <div v-if="c.srcIp" class="ci-sub mono">{{ c.srcIp }}</div>
                </td>
                <td>
                  <span class="ci-pill mono" :class="c.protocol === 'UDP' ? 'proto-udp' : 'proto-tcp'">
                    {{ c.protocol }}
                  </span>
                </td>
                <td>
                  <span class="ci-pill ci-out-pill mono" :class="`out-${c.outboundKind}`" :title="c.outbound">
                    {{ c.outbound }}
                  </span>
                </td>
                <td class="mono ci-val">{{ c.payload }}</td>
                <td class="ci-act-cell">
                  <button
                    type="button"
                    class="ci-row-btn danger"
                    :disabled="!c.id || closingConnId === c.id"
                    @click="doCloseConnection(c)"
                  >
                    {{ closingConnId === c.id ? '…' : '断开' }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
          <div v-else class="ci-empty">
            {{ connFilter.trim() ? '无匹配筛选条件的活跃连接' : '暂无活跃连接' }}
          </div>
        </template>

        <template v-else>
          <table v-if="flowRows.length" class="ci-table">
            <thead>
              <tr>
                <th>目标地址</th>
                <th style="width: 64px">协议</th>
                <th>命中规则</th>
                <th style="width: 98px">出站</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="f in flowRows" :key="f.key">
                <tr
                  class="ci-flow-row"
                  :class="{ expanded: expandedFlowKey === f.key }"
                  title="点击展开流记录详情"
                  @click="toggleFlowDetail(f)"
                >
                  <td class="mono ci-host" :title="f.dest">
                    <span class="ci-caret">{{ expandedFlowKey === f.key ? '▾' : '▸' }}</span>{{ f.dest }}
                  </td>
                  <td>
                    <span class="ci-pill mono" :class="f.protocol === 'UDP' ? 'proto-udp' : 'proto-tcp'">
                      {{ f.protocol }}
                    </span>
                  </td>
                  <td class="mono ci-rule" :title="f.rule">{{ f.rule }}</td>
                  <td>
                    <span class="ci-pill ci-out-pill mono" :class="`out-${classifyOutbound(f.outbound)}`" :title="f.outbound">
                      {{ f.outbound }}
                    </span>
                  </td>
                </tr>
                <tr v-if="expandedFlowKey === f.key" class="ci-detail-row">
                  <td colspan="4">
                    <div class="ci-detail-box">
                      <div v-if="flowDetailLoading === f.key" class="ci-detail-loading">
                        正在加载流记录详情…
                      </div>
                      <div v-if="flowDetailError[f.key]" class="ci-detail-warn">
                        {{ flowDetailError[f.key] }}（以下展示摘要字段）
                      </div>
                      <div class="ci-detail-grid">
                        <div class="ci-kv">
                          <span class="k">状态</span>
                          <span class="v mono">{{ resolveFlowDetail(f).status }}</span>
                        </div>
                        <div class="ci-kv">
                          <span class="k">耗时</span>
                          <span class="v mono">{{ resolveFlowDetail(f).duration }}</span>
                        </div>
                        <div class="ci-kv">
                          <span class="k">来源</span>
                          <span class="v mono">{{ resolveFlowDetail(f).src }}</span>
                        </div>
                        <div class="ci-kv">
                          <span class="k">目标</span>
                          <span class="v mono">{{ resolveFlowDetail(f).dst }}</span>
                        </div>
                        <div class="ci-kv">
                          <span class="k">域名 / 进程</span>
                          <span class="v mono">{{ resolveFlowDetail(f).hostProc }}</span>
                        </div>
                        <div class="ci-kv">
                          <span class="k">流量 (上/下)</span>
                          <span class="v mono">{{ resolveFlowDetail(f).trafficText }}</span>
                        </div>
                        <div class="ci-kv wide">
                          <span class="k">命中规则</span>
                          <span class="v mono">{{ resolveFlowDetail(f).rule }}</span>
                        </div>
                        <div class="ci-kv wide">
                          <span class="k">出站链路</span>
                          <span class="v mono">{{ resolveFlowDetail(f).outbound }}</span>
                        </div>
                      </div>
                    </div>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
          <div v-else class="ci-empty">{{ flowsLoading ? '正在加载流记录…' : '暂无最近流记录' }}</div>
        </template>
      </div>
    </aside>

    <!-- 底部 IFE 航空航显遥测栏 -->
    <footer class="ife-footer">
      <div class="ife-pill-wrap">
        <div v-if="switcherOpen" class="exit-switcher" role="dialog" aria-label="快捷切换主出口" @click.stop>
          <div class="es-head">
            <span>切换主出口节点 ({{ allNodes.length }})</span>
            <button type="button" class="es-link" @click="router.push('/nodes')">全部节点 →</button>
          </div>
          <div class="es-list" v-if="allNodes.length">
            <button
              v-for="n in allNodes"
              :key="n.id"
              type="button"
              class="es-item"
              :class="{ active: n.active }"
              @click="quickSwitch(n); switcherOpen = false"
            >
              <span class="es-left">
                <i class="hc-dot" :class="{ active: n.active, home: n.gold && n.ok !== false, bad: n.ok === false, idle: n.ok === null && !n.active }"></i>
                <NodeFlag v-if="n.flag" :code="n.flag" class="es-flag" />
                <span class="es-name">{{ n.name }}</span>
                <span v-if="n.label" class="es-region">{{ n.label }}</span>
              </span>
              <span class="es-right mono" :class="{ bad: n.ok === false }">
                <template v-if="n.ms != null">{{ Math.round(n.ms) }} ms</template>
                <template v-else-if="n.ok === false">{{ n.statusLabel || '不可用' }}</template>
                <template v-else>待测</template>
              </span>
            </button>
          </div>
          <div v-else class="es-empty">暂无可用代理节点</div>
        </div>

        <button
          type="button"
          class="ife-route-pill"
          :class="{ open: switcherOpen }"
          @click.stop="toggleSwitcherPopover"
        >
          <span class="ife-pill-caret">{{ switcherOpen ? '⌄' : '⌃' }}</span>
          <span class="mono">{{ gatewayMeta.iata }}</span>
          <span v-if="policyHub" class="ife-pill-dot">·</span>
          <span v-if="policyHub" class="mono ife-pill-mid">{{ policyHub.iata }}</span>
          <span class="ife-pill-dot">·</span>
          <span class="mono">{{ activeHub?.iata || '—' }}</span>
          <span class="ife-pill-action">切换出口</span>
        </button>
      </div>

      <!-- 起点 / 终点巨幅航空三字码行 -->
      <div class="ife-endpoints">
        <button type="button" class="ife-ep left" title="查看网关公网 IP 与运行详情" @click.stop="openGatewayCard">
          <span class="ife-eyebrow">网关起点<template v-if="gatewayMeta.owner"> · {{ gatewayMeta.owner }}</template></span>
          <span class="ife-code">{{ gatewayMeta.iata }}</span>
          <span class="ife-city">{{ gatewayMeta.city }} · {{ gatewayMeta.displayHost }}</span>
        </button>

        <div class="ife-center-info">
          <div class="ife-center-label">
            <template v-if="policyHub">分流活跃 · {{ policyHub.iata }}</template>
            <template v-else>当前主出口</template>
          </div>
          <div class="ife-center-val">
            <NodeFlag v-if="activeInfo.flag" :code="activeInfo.flag" class="ife-inline-flag" />
            <span class="mono">{{ activeInfo.name }}</span>
            <span
              v-if="activeInfo.protoShort"
              class="ife-proto-chip mono"
              :title="activeInfo.protoSummary"
            >
              {{ activeInfo.protoShort }}
            </span>
            <button
              v-if="data.activeNodeId"
              type="button"
              class="ife-carrier-chip"
              :class="`tier-${activeRouteTrace?.tier || ''}`"
              :title="activeRouteTrace?.pathSummary || '点击查看 NextTrace 逐跳路由'"
              @click.stop="openRouteCard(data.activeNodeId, !activeRouteTrace)"
            >
              {{ activeRouteTrace?.carrierLabel || 'NextTrace' }}
            </button>
          </div>
        </div>

        <button
          type="button"
          class="ife-ep right"
          :title="activeHub ? `查看 ${activeHub.iata} 枢纽全部节点` : '前往节点管理'"
          @click.stop="activeHub ? openHubCard(activeHub) : router.push('/nodes')"
        >
          <span class="ife-eyebrow">主出站枢纽</span>
          <span class="ife-code">{{ activeHub?.iata || '—' }}</span>
          <span class="ife-city">
            {{ activeHub ? `${activeHub.city}${activeHub.totalCount > 1 ? ` · ${activeHub.totalCount} 节点` : ''}` : (activeInfo.label || '等待节点') }}
          </span>
        </button>
      </div>

      <!-- 航线水平时间轴 -->
      <div
        class="ife-track"
        :style="activeRouteStyle ? { '--route-accent': activeRouteStyle.core, '--route-glow': activeRouteStyle.glow } : null"
      >
        <span class="ife-track-dot solid" :title="`本机网关 ${gatewayMeta.iata} (${gatewayMeta.displayHost})`" @click.stop="openGatewayCard"></span>
        <span class="ife-track-line">
          <button
            v-for="h in hubClusters.filter((x) => !x.hasActive).slice(0, 4)"
            :key="h.id"
            type="button"
            class="ife-hop-btn"
            :class="{ policy: h.hasPolicyActive }"
            :title="`${h.iata} ${h.city} (${h.totalCount} 节点)`"
            @click.stop="openHubCard(h)"
          >
            <i class="ife-hop-dot"></i>
            <span class="mono">{{ h.iata }}</span>
          </button>
        </span>
        <span
          class="ife-track-dot solid"
          :title="activeHub ? `${activeHub.iata} ${activeHub.city}` : '主出口'"
          @click.stop="activeHub && openHubCard(activeHub)"
        ></span>
      </div>

      <!-- 底部 4 列真实遥测数字 -->
      <div class="ife-metrics">
        <div class="ife-metric">
          <div class="ife-m-label">实时速率</div>
          <div class="ife-m-val-row">
            <span class="ife-m-num">↓ {{ downParts.v }}</span>
            <span class="ife-m-unit">{{ downParts.u === 'B' ? 'B/s' : downParts.u + '/s' }}</span>
            <span class="ife-m-sub mono">↑ {{ upParts.v }}{{ upParts.u === 'B' ? 'B/s' : upParts.u + '/s' }}</span>
            <svg v-if="sparkPath" class="ife-spark" viewBox="0 0 64 16" preserveAspectRatio="none" aria-hidden="true">
              <path :d="sparkPath" fill="none" stroke="currentColor" stroke-width="1.4" vector-effect="non-scaling-stroke" />
            </svg>
          </div>
        </div>

        <div
          class="ife-metric"
          :title="activeHub && activeEfficiencyPct ? `大圆直线 ${activeHub.distanceKm} km · 光纤理论最低 ${activeHub.fiberMinMs} ms · 链路效率 ${activeEfficiencyPct}%` : '主出口探测延迟与大圆距离'"
        >
          <div class="ife-m-label">出口延迟 · 大圆距离</div>
          <div class="ife-m-val-row">
            <span class="ife-m-num">{{ activeInfo.ms != null ? activeInfo.ms : '—' }}</span>
            <span class="ife-m-unit">ms</span>
            <span v-if="activeHub" class="ife-m-sub mono">
              {{ activeHub.distanceKm.toLocaleString() }} km
              <template v-if="activeEfficiencyPct"> · 光效 {{ activeEfficiencyPct }}%</template>
            </span>
          </div>
        </div>

        <button type="button" class="ife-metric clickable" title="展开活跃连接与流记录面板" @click.stop="toggleConnPanel">
          <div class="ife-m-label">活跃连接 · 在线设备</div>
          <div class="ife-m-val-row">
            <span class="ife-m-num">{{ connCount }}</span>
            <span class="ife-m-unit">连接</span>
            <span class="ife-m-sub mono">{{ activeLanDevices.length }} 台设备</span>
          </div>
        </button>

        <button type="button" class="ife-metric clickable" title="查看网关公网 IP 与运行详情" @click.stop="openGatewayCard">
          <div class="ife-m-label">{{ dualCoreHealth?.dualActive ? '双核引擎 · 累计下行' : '数据面 · 累计下行' }}</div>
          <div class="ife-m-val-row">
            <span class="ife-m-num accent">{{ totalDownParts.v }}</span>
            <span class="ife-m-unit">{{ totalDownParts.u }}</span>
            <span class="ife-m-sub mono">
              <template v-if="warmPoolTelemetry?.floor > 0">{{ warmPoolTelemetry.shortMode }} {{ warmPoolTelemetry.idle }}/{{ warmPoolTelemetry.floor }} · </template>{{ dualCoreHealth?.engineText || datapathText }} · {{ uptimeText }}
            </span>
          </div>
        </button>
      </div>
    </footer>
  </div>
</template>

<style scoped>
.globe-stage {
  position: relative;
  flex: 1 1 auto;
  height: 100%;
  min-height: 100%;
  overflow: hidden;
  background: #060d18;
  color: #f1f6fc;
  user-select: none;
}

.globe-canvas {
  position: absolute;
  inset: 0;
  z-index: 1;
  display: block;
  touch-action: none;
  cursor: grab;
}

.mono {
  font-family: var(--mono);
  font-variant-numeric: tabular-nums;
}

/* ---------------- 顶部极简大气状态头 ---------------- */
.stage-header {
  position: absolute;
  top: 18px;
  left: 78px;
  z-index: 15;
  pointer-events: none;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.stage-brand {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.live-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #4ade80;
  box-shadow: 0 0 8px rgba(74, 222, 128, 0.75);
}

.live-dot.warn {
  background: #fbbf24;
  box-shadow: 0 0 8px rgba(251, 191, 36, 0.75);
}

.live-dot.bad {
  background: #f87171;
  box-shadow: 0 0 8px rgba(248, 113, 113, 0.8);
}

.stage-health-pill {
  pointer-events: auto;
  font-size: 10.5px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid rgba(74, 222, 128, 0.36);
  background: rgba(34, 197, 94, 0.14);
  color: #bbf7d0;
  cursor: pointer;
  transition: background 0.15s, border-color 0.15s;
}

.stage-health-pill:hover {
  background: rgba(34, 197, 94, 0.24);
  border-color: rgba(74, 222, 128, 0.6);
}

.stage-health-pill.is-warn {
  border-color: rgba(251, 191, 36, 0.45);
  background: rgba(245, 158, 11, 0.18);
  color: #fde68a;
}

.stage-health-pill.is-bad {
  border-color: rgba(248, 113, 113, 0.5);
  background: rgba(239, 68, 68, 0.2);
  color: #fecaca;
}

.stage-title {
  font-size: 14px;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: rgba(244, 249, 255, 0.94);
}

.stage-host {
  font-size: 12.5px;
  font-weight: 500;
  color: rgba(214, 232, 250, 0.88);
}

.stage-mode-tag {
  font-size: 10.5px;
  padding: 2px 7px;
  border-radius: 999px;
  background: rgba(148, 196, 242, 0.14);
  border: 1px solid rgba(148, 196, 242, 0.24);
  color: rgba(208, 230, 252, 0.88);
}

.stage-lan-tag {
  font-size: 10.5px;
  color: rgba(164, 186, 210, 0.62);
}

.stage-sub {
  font-size: 11.5px;
  color: rgba(164, 186, 210, 0.62);
}

.switch-toast {
  padding: 2px 9px;
  border-radius: 999px;
  background: rgba(52, 211, 153, 0.16);
  border: 1px solid rgba(52, 211, 153, 0.45);
  color: #a7f3d0;
  font-size: 11px;
  font-weight: 500;
}

/* ---------------- 左侧缩放胶囊 ---------------- */
.map-zoom-stack {
  position: absolute;
  left: 78px;
  top: 46%;
  transform: translateY(-50%);
  z-index: 18;
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.zoom-btn {
  width: 34px;
  height: 34px;
  padding: 0;
  border-radius: 9px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: rgba(14, 22, 34, 0.72);
  border: 1px solid rgba(168, 204, 240, 0.16);
  color: rgba(226, 238, 252, 0.86);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
  box-shadow: 0 4px 14px rgba(0, 0, 0, 0.28);
  transition: background 0.15s, border-color 0.15s, color 0.15s;
}

.zoom-btn:hover {
  background: rgba(24, 38, 58, 0.88);
  border-color: rgba(168, 212, 255, 0.42);
  color: #ffffff;
}

/* ---------------- 右侧垂直 HUD 工具栏 ---------------- */
.right-dock {
  position: absolute;
  right: 20px;
  top: 24px;
  z-index: 22;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.rd-btn {
  position: relative;
  width: 60px;
  height: 58px;
  padding: 6px 4px;
  border-radius: 13px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 5px;
  background: rgba(13, 21, 33, 0.74);
  border: 1px solid rgba(168, 204, 240, 0.16);
  color: rgba(208, 224, 242, 0.86);
  font-size: 10.5px;
  font-weight: 500;
  backdrop-filter: blur(14px);
  -webkit-backdrop-filter: blur(14px);
  box-shadow: 0 6px 20px rgba(0, 0, 0, 0.30);
  transition: background 0.16s, border-color 0.16s, color 0.16s;
}

.rd-btn:hover {
  background: rgba(24, 38, 58, 0.90);
  border-color: rgba(180, 216, 255, 0.36);
  color: #ffffff;
}

.rd-btn.active {
  background: rgba(56, 132, 232, 0.28);
  border-color: rgba(125, 192, 255, 0.56);
  color: #ffffff;
}

.rd-badge {
  position: absolute;
  top: 5px;
  right: 5px;
  min-width: 17px;
  height: 15px;
  padding: 0 4px;
  border-radius: 999px;
  background: rgba(94, 234, 212, 0.22);
  border: 1px solid rgba(94, 234, 212, 0.45);
  color: #99f6e4;
  font-size: 9.5px;
  font-weight: 600;
  line-height: 13px;
  text-align: center;
}

/* ---------------- 显示设置浮层 ---------------- */
.settings-popover {
  position: absolute;
  top: 90px;
  right: 92px;
  z-index: 28;
  width: 286px;
  background: rgba(11, 18, 28, 0.92);
  border: 1px solid rgba(168, 204, 240, 0.18);
  border-radius: 14px;
  backdrop-filter: blur(18px);
  -webkit-backdrop-filter: blur(18px);
  box-shadow: 0 18px 46px rgba(0, 0, 0, 0.52);
  overflow: hidden;
  user-select: text;
}

.sp-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 11px 14px;
  border-bottom: 1px solid rgba(168, 204, 240, 0.12);
  font-size: 12.5px;
  font-weight: 600;
  color: #f1f6fc;
}

.sp-close {
  width: 24px;
  height: 24px;
  padding: 0;
  border: none;
  background: transparent;
  color: rgba(186, 206, 228, 0.75);
  font-size: 17px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 6px;
}

.sp-close:hover {
  background: rgba(255, 255, 255, 0.08);
  color: #ffffff;
}

.sp-list {
  display: flex;
  flex-direction: column;
  padding: 6px 8px;
}

.sp-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 8px;
  border-radius: 9px;
  cursor: pointer;
  transition: background 0.14s;
}

.sp-row:hover {
  background: rgba(168, 204, 240, 0.08);
}

.sp-name {
  font-size: 12.5px;
  font-weight: 500;
  color: #e8f1fb;
}

.sp-desc {
  margin-top: 2px;
  font-size: 11px;
  color: rgba(164, 186, 210, 0.68);
  line-height: 1.35;
}

.sp-row input[type='checkbox'] {
  width: 16px;
  height: 16px;
  accent-color: #60a5fa;
  cursor: pointer;
  flex: 0 0 auto;
}

.sp-legend {
  padding: 10px 14px 12px;
  border-top: 1px solid rgba(168, 204, 240, 0.12);
}

.sp-legend-title {
  font-size: 11px;
  font-weight: 600;
  color: rgba(164, 186, 210, 0.72);
  margin-bottom: 8px;
}

.sp-legend-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px 10px;
}

.sp-legend-item {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 11px;
  color: rgba(214, 232, 250, 0.86);
}

.sp-legend-line {
  width: 16px;
  height: 3px;
  border-radius: 99px;
  flex: 0 0 auto;
}

/* ---------------- 左侧浮动城市枢纽 / 网关详情卡 ---------------- */
.hub-card {
  position: absolute;
  top: 78px;
  left: 78px;
  z-index: 26;
  width: min(334px, calc(100vw - 110px));
  max-height: calc(100% - 270px);
  display: flex;
  flex-direction: column;
  background: rgba(11, 18, 28, 0.88);
  border: 1px solid rgba(168, 204, 240, 0.20);
  border-radius: 16px;
  backdrop-filter: blur(18px);
  -webkit-backdrop-filter: blur(18px);
  box-shadow: 0 18px 48px rgba(0, 0, 0, 0.50);
  overflow: hidden;
  user-select: text;
}

.hc-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  padding: 14px 15px 10px;
}

.hc-iata-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.hc-iata {
  font-size: 26px;
  font-weight: 300;
  letter-spacing: 0.04em;
  line-height: 1;
  color: #ffffff;
}

.hc-flag {
  width: 18px;
  height: 12.5px;
  border-radius: 2px;
  box-shadow: 0 0 0 0.7px rgba(255, 255, 255, 0.25);
}

.hc-badge {
  font-size: 10px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 999px;
}

.hc-badge.active {
  background: rgba(96, 165, 250, 0.22);
  border: 1px solid rgba(147, 197, 253, 0.45);
  color: #dbeafe;
}

.hc-badge.policy {
  background: rgba(45, 212, 191, 0.18);
  border: 1px solid rgba(94, 234, 212, 0.42);
  color: #99f6e4;
}

.hc-city {
  margin-top: 5px;
  font-size: 12.5px;
  color: rgba(186, 206, 228, 0.80);
}

.hc-close {
  width: 26px;
  height: 26px;
  padding: 0;
  border: none;
  border-radius: 7px;
  background: transparent;
  color: rgba(186, 206, 228, 0.7);
  font-size: 18px;
  line-height: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.hc-close:hover {
  background: rgba(255, 255, 255, 0.08);
  color: #ffffff;
}

.hc-meta-strip {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 5px;
  padding: 0 15px 11px;
  font-size: 11px;
  color: rgba(164, 186, 210, 0.72);
  border-bottom: 1px solid rgba(168, 204, 240, 0.10);
}

.hc-meta-strip i {
  font-style: normal;
  opacity: 0.45;
}

.hc-section-title {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 15px 6px;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.03em;
  color: rgba(164, 186, 210, 0.70);
}

.hc-node-list {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 0 10px 10px;
  overflow-y: auto;
}

.hc-node-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 8px 10px;
  border-radius: 10px;
  background: rgba(255, 255, 255, 0.03);
  border: 1px solid rgba(168, 204, 240, 0.08);
  transition: background 0.14s, border-color 0.14s;
}

.hc-node-item:hover {
  background: rgba(168, 204, 240, 0.08);
  border-color: rgba(168, 204, 240, 0.22);
}

.hc-node-item.active {
  background: rgba(96, 165, 250, 0.14);
  border-color: rgba(147, 197, 253, 0.36);
}

.hc-node-main {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.hc-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #60a5fa;
  flex: 0 0 auto;
}

.hc-dot.active {
  background: #ffffff;
  box-shadow: 0 0 8px rgba(186, 230, 253, 0.9);
}

.hc-dot.home {
  background: #34d399;
}

.hc-dot.bad {
  background: #f87171;
}

.hc-dot.idle {
  background: rgba(148, 163, 184, 0.7);
}

.hc-sub-bad,
.es-right.bad {
  color: #f87171;
}

.hc-node-info {
  min-width: 0;
}

.hc-node-name {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  font-weight: 600;
  color: #f1f6fc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.hc-home-tag {
  font-size: 9.5px;
  font-weight: 600;
  padding: 1px 5px;
  border-radius: 4px;
  background: rgba(52, 211, 153, 0.16);
  color: #6ee7b7;
}

.hc-node-sub {
  margin-top: 2px;
  font-size: 10.5px;
  color: rgba(164, 186, 210, 0.70);
}

.hc-switch-btn {
  flex: 0 0 auto;
  padding: 4px 10px;
  font-size: 11px;
  font-weight: 500;
  border-radius: 7px;
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid rgba(168, 204, 240, 0.24);
  color: #e8f1fb;
}

.hc-switch-btn:hover {
  background: #ffffff;
  border-color: #ffffff;
  color: #0b1626;
}

.hc-active-pill {
  flex: 0 0 auto;
  font-size: 10.5px;
  font-weight: 600;
  color: #93c5fd;
  padding: 3px 6px;
}

.hc-node-acts {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex: 0 0 auto;
}

.hc-trace-btn {
  padding: 4px 7px;
  font-size: 10.5px;
  border-radius: 7px;
  background: transparent;
  border: 1px solid rgba(168, 204, 240, 0.20);
  color: rgba(186, 206, 228, 0.84);
}

.hc-trace-btn:hover {
  background: rgba(168, 204, 240, 0.14);
  color: #ffffff;
}

.hc-carrier-tag,
.rc-tag,
.ife-carrier-chip {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 9.5px;
  font-weight: 600;
  font-family: var(--mono);
  line-height: 1.45;
  white-space: nowrap;
}

.hc-carrier-tag.lg {
  font-size: 10.5px;
  padding: 2px 7px;
}

.tier-cn2gia,
.tier-gia {
  background: rgba(251, 191, 36, 0.18);
  border: 1px solid rgba(251, 191, 36, 0.44);
  color: #fde68a;
}

.tier-cn2gt,
.tier-gt {
  background: rgba(251, 146, 60, 0.18);
  border: 1px solid rgba(251, 146, 60, 0.44);
  color: #fdba74;
}

.tier-cmin2 {
  background: rgba(167, 139, 250, 0.18);
  border: 1px solid rgba(167, 139, 250, 0.44);
  color: #c4b5fd;
}

.tier-cu9929 {
  background: rgba(34, 211, 238, 0.16);
  border: 1px solid rgba(34, 211, 238, 0.42);
  color: #67e8f9;
}

.tier-cmi {
  background: rgba(52, 211, 153, 0.16);
  border: 1px solid rgba(52, 211, 153, 0.40);
  color: #6ee7b7;
}

.tier-cu4837 {
  background: rgba(129, 140, 248, 0.18);
  border: 1px solid rgba(129, 140, 248, 0.42);
  color: #a5b4fc;
}

.tier-ct163,
.tier-163 {
  background: rgba(96, 165, 250, 0.16);
  border: 1px solid rgba(96, 165, 250, 0.40);
  color: #93c5fd;
}

.tier-transit,
.tier-other {
  background: rgba(148, 163, 184, 0.14);
  border: 1px solid rgba(148, 163, 184, 0.32);
  color: #cbd5e1;
}

.ife-carrier-chip {
  pointer-events: auto;
  cursor: pointer;
  padding: 1px 7px;
}

.route-card {
  width: min(370px, calc(100vw - 110px));
}

.hc-route-title {
  font-size: 17px;
  font-weight: 600;
  color: #ffffff;
}

.hc-head-acts {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex: 0 0 auto;
}

.rc-summary {
  padding: 0 15px 10px;
  border-bottom: 1px solid rgba(168, 204, 240, 0.10);
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.rc-path {
  font-size: 12px;
  font-weight: 500;
  color: #e0f2fe;
  line-height: 1.4;
}

.rc-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 10.5px;
  color: rgba(164, 186, 210, 0.74);
}

.rc-hops {
  display: flex;
  flex-direction: column;
  padding: 6px 10px;
  overflow-y: auto;
  max-height: 290px;
  gap: 3px;
}

.rc-hop-row {
  display: grid;
  grid-template-columns: 22px 1fr auto;
  align-items: start;
  gap: 8px;
  padding: 5px 8px;
  border-radius: 8px;
  font-size: 11px;
}

.rc-hop-row.hi {
  background: rgba(251, 191, 36, 0.08);
}

.rc-hop-row.timeout {
  opacity: 0.45;
}

.rc-num {
  font-size: 10.5px;
  color: rgba(164, 186, 210, 0.62);
  padding-top: 1px;
}

.rc-main {
  min-width: 0;
}

.rc-ip-line {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  color: #f1f6fc;
}

.rc-geo {
  margin-top: 1px;
  font-size: 10.5px;
  color: rgba(164, 186, 210, 0.72);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.rc-rtt {
  font-size: 10.5px;
  color: rgba(186, 206, 228, 0.80);
  white-space: nowrap;
  padding-top: 1px;
}

.rc-empty {
  padding: 22px 15px;
  text-align: center;
  font-size: 12px;
  color: rgba(164, 186, 210, 0.72);
}

.hc-gw-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 12px;
  padding: 12px 15px;
  border-bottom: 1px solid rgba(168, 204, 240, 0.10);
}

.hc-accel-grid {
  padding: 8px 0 0;
  border-bottom: none;
}

.hc-kv {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.hc-kv.wide {
  grid-column: 1 / -1;
}

.hc-kv .k {
  font-size: 10.5px;
  color: rgba(164, 186, 210, 0.65);
}

.hc-kv .v {
  font-size: 12px;
  color: #f1f6fc;
}

.hc-wan-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.hc-mini-btn {
  padding: 2px 8px;
  font-size: 10.5px;
  border-radius: 6px;
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid rgba(168, 204, 240, 0.22);
  color: #cbd5e1;
}

.hc-mini-btn:hover:not(:disabled) {
  background: rgba(255, 255, 255, 0.14);
  color: #ffffff;
}

.hc-section {
  padding-bottom: 6px;
}

.hc-out-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 0 15px 6px;
}

.hc-out-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11.5px;
  color: rgba(212, 226, 244, 0.85);
}

.hc-out-val {
  color: #ffffff;
  font-weight: 600;
}

.hc-lan-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 0 15px 8px;
}

.hc-lan-chip {
  padding: 3px 8px;
  font-size: 11px;
  border-radius: 7px;
  background: rgba(255, 255, 255, 0.05);
  border: 1px solid rgba(168, 204, 240, 0.16);
  color: #dbeafe;
}

.hc-lan-chip em {
  font-style: normal;
  margin-left: 4px;
  color: #6ee7b7;
}

.hc-kv .v.hc-health-ok {
  color: #86efac;
}

.hc-kv .v.hc-health-warn {
  color: #fde047;
}

.hc-kv .v.hc-health-bad {
  color: #fca5a5;
}

.hc-foot {
  padding: 9px 15px 11px;
  border-top: 1px solid rgba(168, 204, 240, 0.10);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.ife-proto-chip {
  font-size: 10px;
  font-weight: 500;
  padding: 1px 6px;
  border-radius: 999px;
  background: rgba(148, 196, 242, 0.12);
  border: 1px solid rgba(148, 196, 242, 0.24);
  color: rgba(214, 232, 250, 0.85);
}

.hc-foot-link {
  border: none;
  background: transparent;
  padding: 2px 4px;
  font-size: 11.5px;
  color: #93c5fd;
}

.hc-foot-link:hover {
  background: transparent;
  color: #ffffff;
}

/* ---------------- 底部 IFE 航空航显遥测栏 ---------------- */
.ife-footer {
  position: absolute;
  left: 0;
  right: 0;
  bottom: 0;
  z-index: 16;
  padding: 0 34px 20px;
  pointer-events: none;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.ife-pill-wrap {
  position: relative;
  display: flex;
  justify-content: center;
  pointer-events: auto;
  margin-bottom: -14px;
}

.ife-route-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 7px 16px;
  border-radius: 999px;
  background: rgba(14, 22, 34, 0.84);
  border: 1px solid rgba(168, 204, 240, 0.22);
  color: #eef5ff;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.04em;
  backdrop-filter: blur(14px);
  -webkit-backdrop-filter: blur(14px);
  box-shadow: 0 8px 26px rgba(0, 0, 0, 0.42);
  transition: background 0.15s, border-color 0.15s;
}

.ife-route-pill:hover,
.ife-route-pill.open {
  background: rgba(24, 38, 58, 0.94);
  border-color: rgba(168, 212, 255, 0.48);
}

.ife-pill-caret {
  font-size: 12px;
  opacity: 0.72;
}

.ife-pill-dot {
  opacity: 0.5;
}

.ife-pill-mid {
  color: #5eead4;
}

.ife-pill-action {
  margin-left: 4px;
  font-weight: 500;
  font-size: 11.5px;
  color: rgba(186, 206, 228, 0.76);
}

/* 快捷切换出口浮层 */
.exit-switcher {
  position: absolute;
  bottom: calc(100% + 10px);
  left: 50%;
  transform: translateX(-50%);
  width: min(360px, calc(100vw - 32px));
  max-height: 300px;
  display: flex;
  flex-direction: column;
  background: rgba(11, 18, 28, 0.94);
  border: 1px solid rgba(168, 204, 240, 0.22);
  border-radius: 14px;
  backdrop-filter: blur(18px);
  -webkit-backdrop-filter: blur(18px);
  box-shadow: 0 18px 48px rgba(0, 0, 0, 0.56);
  overflow: hidden;
}

.es-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 14px;
  border-bottom: 1px solid rgba(168, 204, 240, 0.12);
  font-size: 12px;
  font-weight: 600;
  color: #f1f6fc;
}

.es-link {
  border: none;
  background: transparent;
  padding: 2px 4px;
  font-size: 11.5px;
  color: #93c5fd;
}

.es-link:hover {
  background: transparent;
  color: #ffffff;
}

.es-list {
  display: flex;
  flex-direction: column;
  padding: 6px;
  overflow-y: auto;
  gap: 3px;
}

.es-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
  padding: 7px 10px;
  border-radius: 9px;
  border: 1px solid transparent;
  background: transparent;
  color: #e4eef9;
  font-size: 12.5px;
  text-align: left;
}

.es-item:hover {
  background: rgba(168, 204, 240, 0.10);
  border-color: rgba(168, 204, 240, 0.18);
}

.es-item.active {
  background: rgba(96, 165, 250, 0.16);
  border-color: rgba(147, 197, 253, 0.42);
  color: #ffffff;
  font-weight: 600;
}

.es-left {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
}

.es-flag {
  width: 15px;
  height: 10.5px;
  border-radius: 2px;
  flex: 0 0 auto;
}

.es-name {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.es-region {
  font-size: 11px;
  color: rgba(164, 186, 210, 0.7);
  white-space: nowrap;
}

.es-right {
  font-size: 11.5px;
  color: rgba(186, 206, 228, 0.78);
  flex: 0 0 auto;
}

.es-empty {
  padding: 18px;
  text-align: center;
  font-size: 12px;
  color: rgba(164, 186, 210, 0.65);
}

/* 巨幅三字码端点行 */
.ife-endpoints {
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  align-items: end;
  gap: 16px;
}

.ife-ep {
  pointer-events: auto;
  border: none;
  background: transparent;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
  color: inherit;
  cursor: pointer;
}

.ife-ep:hover {
  background: transparent;
  border-color: transparent;
}

.ife-ep.left {
  align-items: flex-start;
  text-align: left;
}

.ife-ep.right {
  align-items: flex-end;
  text-align: right;
}

.ife-eyebrow {
  font-size: 11px;
  font-weight: 500;
  letter-spacing: 0.06em;
  color: rgba(164, 186, 210, 0.62);
}

.ife-code {
  font-size: clamp(32px, 4.2vw, 48px);
  font-weight: 200;
  line-height: 1.04;
  letter-spacing: 0.04em;
  color: #ffffff;
  transition: color 0.16s;
}

.ife-ep:hover .ife-code {
  color: #bae6fd;
}

.ife-city {
  font-size: 13px;
  font-weight: 500;
  color: rgba(212, 226, 244, 0.86);
}

.ife-center-info {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 3px;
  padding-bottom: 4px;
}

.ife-center-label {
  font-size: 11px;
  color: rgba(164, 186, 210, 0.62);
}

.ife-center-val {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  font-weight: 600;
  color: #e2f1ff;
}

.ife-inline-flag {
  width: 15px;
  height: 10.5px;
  border-radius: 2px;
}

/* 航线水平轨道 */
.ife-track {
  display: flex;
  align-items: center;
  gap: 0;
  pointer-events: auto;
  height: 18px;
}

.ife-track-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--route-accent, #ffffff);
  box-shadow: 0 0 8px var(--route-glow, rgba(186, 230, 253, 0.65));
  flex: 0 0 auto;
  cursor: pointer;
}

.ife-track-line {
  position: relative;
  flex: 1 1 auto;
  height: 1.7px;
  background: linear-gradient(
    90deg,
    var(--route-accent, rgba(255, 255, 255, 0.85)),
    color-mix(in srgb, var(--route-accent, #bae6fd) 55%, transparent),
    var(--route-accent, rgba(255, 255, 255, 0.85))
  );
  display: flex;
  align-items: center;
  justify-content: space-evenly;
}

.ife-hop-btn {
  position: relative;
  border: none;
  background: transparent;
  padding: 2px 6px;
  display: inline-flex;
  flex-direction: column;
  align-items: center;
  gap: 3px;
  color: rgba(186, 206, 228, 0.72);
  font-size: 10px;
  transform: translateY(7px);
}

.ife-hop-btn:hover {
  background: transparent;
  color: #ffffff;
}

.ife-hop-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #0a1422;
  border: 1.5px solid rgba(226, 240, 255, 0.82);
  display: block;
}

.ife-hop-btn.policy .ife-hop-dot {
  border-color: #5eead4;
  background: #5eead4;
}

/* 底部 4 列真实遥测 */
.ife-metrics {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 16px;
  padding-top: 8px;
  border-top: 1px solid rgba(168, 204, 240, 0.10);
  pointer-events: auto;
}

.ife-metric {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 3px;
  border: none;
  background: transparent;
  padding: 2px 0;
  text-align: left;
  color: inherit;
  min-width: 0;
}

.ife-metric.clickable {
  cursor: pointer;
}

.ife-metric.clickable:hover {
  background: transparent;
}

.ife-metric.clickable:hover .ife-m-label {
  color: #bae6fd;
}

.ife-m-label {
  font-size: 11px;
  font-weight: 500;
  color: rgba(164, 186, 210, 0.64);
  transition: color 0.14s;
}

.ife-m-val-row {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 5px;
  min-width: 0;
}

.ife-m-num {
  font-size: clamp(20px, 2.2vw, 27px);
  font-weight: 300;
  line-height: 1.1;
  letter-spacing: -0.01em;
  color: #ffffff;
  font-variant-numeric: tabular-nums;
}

.ife-m-num.accent {
  color: #7dd3fc;
}

.ife-m-unit {
  font-size: 12px;
  color: rgba(186, 206, 228, 0.72);
}

.ife-m-sub {
  font-size: 11px;
  color: rgba(148, 174, 204, 0.68);
  margin-left: 2px;
  white-space: nowrap;
}

.ife-spark {
  width: 52px;
  height: 14px;
  color: rgba(125, 211, 252, 0.75);
  align-self: center;
  margin-left: 2px;
}

/* ---------------- 空节点引导 ---------------- */
.empty-nodes-banner {
  position: absolute;
  top: 72px;
  left: 50%;
  transform: translateX(-50%);
  z-index: 25;
  width: min(740px, calc(100% - 140px));
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  border-radius: 12px;
  background: rgba(13, 21, 33, 0.88);
  border: 1px solid rgba(251, 191, 36, 0.35);
  backdrop-filter: blur(14px);
  -webkit-backdrop-filter: blur(14px);
  box-shadow: 0 12px 32px rgba(0, 0, 0, 0.42);
}

.enb-body {
  display: flex;
  align-items: center;
  gap: 9px;
  font-size: 12px;
  color: #e8f1fb;
}

.enb-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #fbbf24;
  flex: 0 0 auto;
}

.enb-actions {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  flex: 0 0 auto;
}

.enb-btn {
  padding: 4px 11px;
  font-size: 11.5px;
  border-radius: 7px;
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid rgba(168, 204, 240, 0.22);
  color: #e8f1fb;
}

.enb-btn.primary {
  background: #3b82f6;
  border-color: #3b82f6;
  color: #ffffff;
}

/* ---------------- 活跃连接 / Flows 浮层面板 ---------------- */
.conn-inspector {
  position: absolute;
  top: 24px;
  right: 92px;
  z-index: 32;
  width: min(680px, calc(100vw - 140px));
  max-height: calc(100% - 190px);
  display: flex;
  flex-direction: column;
  background: var(--panel);
  backdrop-filter: blur(18px);
  -webkit-backdrop-filter: blur(18px);
  border: 1px solid var(--line);
  border-radius: 14px;
  box-shadow: var(--shadow-elevated);
  overflow: hidden;
  color: var(--ink);
  user-select: text;
}

.ci-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--line-soft);
  flex-wrap: wrap;
}

.ci-tabs {
  display: inline-flex;
  gap: 3px;
  background: var(--sunk);
  padding: 3px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
}

.ci-tab {
  border: 0;
  background: transparent;
  color: var(--ink-3);
  padding: 5px 11px;
  font-size: var(--fs-sm);
  border-radius: 7px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
}

.ci-tab:hover:not(.active) {
  color: var(--ink);
}

.ci-tab.active {
  background: var(--accent);
  color: #fff;
  font-weight: 600;
}

.ci-count {
  font-family: var(--mono);
  font-size: var(--fs-2xs);
  padding: 0 5px;
  border-radius: 99px;
  background: rgba(127, 127, 127, 0.14);
}

.ci-tab.active .ci-count {
  background: rgba(255, 255, 255, 0.22);
  color: #fff;
}

.ci-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.ci-btn {
  padding: 5px 11px;
  font-size: var(--fs-xs);
  font-weight: 500;
  border-radius: 7px;
  white-space: nowrap;
}

.ci-btn.danger,
.ci-row-btn.danger {
  color: var(--bad);
  border-color: color-mix(in srgb, var(--bad) 36%, transparent);
  background: transparent;
}

.ci-btn.danger:hover:not(:disabled),
.ci-row-btn.danger:hover:not(:disabled) {
  background: color-mix(in srgb, var(--bad) 10%, transparent);
  border-color: var(--bad);
}

.ci-close {
  width: 28px;
  height: 28px;
  padding: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: var(--fs-lg);
  line-height: 1;
  border-radius: 7px;
}

.ci-msg {
  padding: 6px 14px;
  font-size: var(--fs-xs);
  color: var(--ink-2);
  background: var(--subtle-fill);
  border-bottom: 1px solid var(--line-soft);
}

.ci-filter-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 14px;
  border-bottom: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 65%, transparent);
}

.ci-filter-input {
  flex: 1 1 auto;
  min-width: 0;
  padding: 6px 11px;
  font-size: var(--fs-sm);
  border-radius: 8px;
}

.ci-filter-meta {
  font-size: var(--fs-xs);
  color: var(--ink-3);
  white-space: nowrap;
}

.ci-filter-clear {
  padding: 4px 9px;
  font-size: var(--fs-xs);
  border-radius: 6px;
  flex: 0 0 auto;
}

.ci-body {
  overflow: auto;
  max-height: 410px;
}

.ci-table {
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
  font-size: var(--fs-sm);
}

.ci-table th,
.ci-table td {
  padding: 7px 12px;
  text-align: left;
  vertical-align: middle;
  border-bottom: 1px solid var(--line-soft);
}

.ci-table th {
  font-size: var(--fs-xs);
  font-weight: 600;
  color: var(--ink-3);
  background: var(--table-th-bg);
  position: sticky;
  top: 0;
  z-index: 1;
}

.ci-row:hover,
.ci-flow-row:hover {
  background: var(--subtle-fill);
}

.ci-flow-row {
  cursor: pointer;
}

.ci-flow-row.expanded {
  background: var(--accent-wash);
}

.ci-caret {
  display: inline-block;
  width: 12px;
  color: var(--ink-3);
  margin-right: 3px;
}

.ci-detail-row td {
  padding: 0;
  background: var(--sunk);
}

.ci-detail-box {
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.ci-detail-loading {
  font-size: var(--fs-xs);
  color: var(--accent);
}

.ci-detail-warn {
  font-size: var(--fs-xs);
  color: var(--warn);
}

.ci-detail-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px 12px;
}

.ci-kv {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.ci-kv.wide {
  grid-column: 1 / -1;
}

.ci-kv .k {
  font-size: var(--fs-2xs);
  color: var(--ink-3);
}

.ci-kv .v {
  font-size: var(--fs-xs);
  color: var(--ink);
  word-break: break-all;
}

.ci-host,
.ci-rule {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--ink);
  font-size: var(--fs-sm);
  font-weight: 500;
}

.ci-sub {
  margin-top: 1px;
  font-size: var(--fs-2xs);
  color: var(--ink-3);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ci-pill {
  display: inline-flex;
  align-items: center;
  max-width: 100%;
  padding: 2px 7px;
  border-radius: 5px;
  font-size: var(--fs-2xs);
  font-weight: 600;
  line-height: 1.35;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.ci-pill.proto-tcp {
  color: var(--ink-2);
  background: color-mix(in srgb, var(--ink-3) 12%, transparent);
}

.ci-pill.proto-udp {
  color: #b45309;
  background: rgba(245, 158, 11, 0.14);
}

.ci-out-pill.out-proxy {
  color: var(--accent);
  background: var(--accent-wash);
}

.ci-out-pill.out-direct {
  color: #15803d;
  background: rgba(22, 163, 74, 0.12);
}

.ci-out-pill.out-block {
  color: var(--bad);
  background: color-mix(in srgb, var(--bad) 12%, transparent);
}

.ci-val {
  font-size: var(--fs-xs);
  color: var(--ink-2);
  text-align: right;
}

.ci-act-cell {
  text-align: right;
  white-space: nowrap;
}

.ci-row-btn {
  padding: 3px 10px;
  font-size: var(--fs-xs);
  border-radius: 6px;
}

.ci-empty {
  padding: 28px 14px;
  text-align: center;
  font-size: var(--fs-sm);
  color: var(--ink-3);
}

/* ---------------- 日间浅色航空主题 ---------------- */
html[data-theme='light'] .globe-stage {
  background: #eaf1f9;
  color: #0f172a;
}

html[data-theme='light'] .stage-title {
  color: #0f172a;
}

html[data-theme='light'] .stage-host {
  color: #1e293b;
}

html[data-theme='light'] .stage-mode-tag {
  background: rgba(37, 99, 235, 0.09);
  border-color: rgba(37, 99, 235, 0.24);
  color: #1d4ed8;
}

html[data-theme='light'] .stage-health-pill {
  background: rgba(22, 163, 74, 0.10);
  border-color: rgba(22, 163, 74, 0.34);
  color: #15803d;
}

html[data-theme='light'] .stage-health-pill.is-warn {
  background: rgba(217, 119, 6, 0.12);
  border-color: rgba(217, 119, 6, 0.38);
  color: #b45309;
}

html[data-theme='light'] .stage-health-pill.is-bad {
  background: rgba(220, 38, 38, 0.12);
  border-color: rgba(220, 38, 38, 0.38);
  color: #b91c1c;
}

html[data-theme='light'] .hc-kv .v.hc-health-ok {
  color: #15803d;
}

html[data-theme='light'] .hc-kv .v.hc-health-warn {
  color: #b45309;
}

html[data-theme='light'] .hc-kv .v.hc-health-bad {
  color: #b91c1c;
}

html[data-theme='light'] .ife-proto-chip {
  background: rgba(37, 99, 235, 0.08);
  border-color: rgba(37, 99, 235, 0.22);
  color: #1e40af;
}

html[data-theme='light'] .stage-lan-tag,
html[data-theme='light'] .stage-sub {
  color: #64748b;
}

html[data-theme='light'] .switch-toast {
  background: rgba(22, 163, 74, 0.12);
  border-color: rgba(22, 163, 74, 0.36);
  color: #15803d;
}

html[data-theme='light'] .zoom-btn,
html[data-theme='light'] .rd-btn {
  background: rgba(255, 255, 255, 0.88);
  border-color: rgba(15, 23, 42, 0.12);
  color: #334155;
  box-shadow: 0 4px 16px rgba(15, 23, 42, 0.08);
}

html[data-theme='light'] .zoom-btn:hover,
html[data-theme='light'] .rd-btn:hover {
  background: #ffffff;
  border-color: rgba(37, 99, 235, 0.40);
  color: #0f172a;
}

html[data-theme='light'] .rd-btn.active {
  background: rgba(37, 99, 235, 0.12);
  border-color: rgba(37, 99, 235, 0.45);
  color: #1d4ed8;
}

html[data-theme='light'] .rd-badge {
  background: rgba(16, 150, 102, 0.14);
  border-color: rgba(16, 150, 102, 0.35);
  color: #047857;
}

html[data-theme='light'] .hub-card,
html[data-theme='light'] .settings-popover,
html[data-theme='light'] .exit-switcher {
  background: rgba(255, 255, 255, 0.92);
  border-color: rgba(15, 23, 42, 0.12);
  color: #0f172a;
  box-shadow: 0 16px 40px rgba(15, 23, 42, 0.12);
}

html[data-theme='light'] .hc-iata,
html[data-theme='light'] .hc-route-title,
html[data-theme='light'] .hc-node-name,
html[data-theme='light'] .hc-kv .v,
html[data-theme='light'] .hc-out-val,
html[data-theme='light'] .rc-ip-line,
html[data-theme='light'] .sp-head,
html[data-theme='light'] .sp-name,
html[data-theme='light'] .es-head {
  color: #0f172a;
}

html[data-theme='light'] .rc-path {
  color: #1e40af;
}

html[data-theme='light'] .rc-meta,
html[data-theme='light'] .rc-geo,
html[data-theme='light'] .rc-rtt,
html[data-theme='light'] .rc-num,
html[data-theme='light'] .rc-empty {
  color: #475569;
}

html[data-theme='light'] .rc-summary {
  border-bottom-color: rgba(15, 23, 42, 0.08);
}

html[data-theme='light'] .hc-trace-btn {
  border-color: rgba(15, 23, 42, 0.14);
  color: #475569;
}

html[data-theme='light'] .hc-trace-btn:hover {
  background: rgba(37, 99, 235, 0.08);
  color: #1d4ed8;
}

html[data-theme='light'] .sp-legend {
  border-top-color: rgba(15, 23, 42, 0.08);
}

html[data-theme='light'] .sp-legend-title {
  color: #64748b;
}

html[data-theme='light'] .sp-legend-item {
  color: #334155;
}

html[data-theme='light'] .tier-cn2gia,
html[data-theme='light'] .tier-gia {
  background: rgba(217, 119, 6, 0.12);
  border-color: rgba(217, 119, 6, 0.36);
  color: #b45309;
}

html[data-theme='light'] .tier-cn2gt,
html[data-theme='light'] .tier-gt {
  background: rgba(234, 88, 12, 0.12);
  border-color: rgba(234, 88, 12, 0.36);
  color: #c2410c;
}

html[data-theme='light'] .tier-cmin2 {
  background: rgba(124, 58, 237, 0.11);
  border-color: rgba(124, 58, 237, 0.34);
  color: #6d28d9;
}

html[data-theme='light'] .tier-cu9929 {
  background: rgba(8, 145, 178, 0.11);
  border-color: rgba(8, 145, 178, 0.34);
  color: #0e7490;
}

html[data-theme='light'] .tier-cmi {
  background: rgba(5, 150, 105, 0.12);
  border-color: rgba(5, 150, 105, 0.34);
  color: #047857;
}

html[data-theme='light'] .tier-cu4837 {
  background: rgba(79, 70, 229, 0.11);
  border-color: rgba(79, 70, 229, 0.34);
  color: #4338ca;
}

html[data-theme='light'] .tier-ct163,
html[data-theme='light'] .tier-163 {
  background: rgba(37, 99, 235, 0.10);
  border-color: rgba(37, 99, 235, 0.30);
  color: #1d4ed8;
}

html[data-theme='light'] .tier-transit,
html[data-theme='light'] .tier-other {
  background: rgba(71, 85, 105, 0.09);
  border-color: rgba(71, 85, 105, 0.24);
  color: #475569;
}

html[data-theme='light'] .hc-city,
html[data-theme='light'] .hc-meta-strip,
html[data-theme='light'] .hc-section-title,
html[data-theme='light'] .hc-node-sub,
html[data-theme='light'] .hc-kv .k,
html[data-theme='light'] .hc-out-row,
html[data-theme='light'] .sp-desc,
html[data-theme='light'] .es-region,
html[data-theme='light'] .es-right {
  color: #475569;
}

html[data-theme='light'] .hc-meta-strip,
html[data-theme='light'] .hc-gw-grid,
html[data-theme='light'] .hc-foot,
html[data-theme='light'] .sp-head,
html[data-theme='light'] .es-head {
  border-color: rgba(15, 23, 42, 0.08);
}

html[data-theme='light'] .hc-node-item {
  background: rgba(15, 23, 42, 0.025);
  border-color: rgba(15, 23, 42, 0.07);
}

html[data-theme='light'] .hc-node-item.active,
html[data-theme='light'] .es-item.active {
  background: rgba(37, 99, 235, 0.09);
  border-color: rgba(37, 99, 235, 0.34);
  color: #1d4ed8;
}

html[data-theme='light'] .hc-badge.active {
  background: rgba(37, 99, 235, 0.12);
  border-color: rgba(37, 99, 235, 0.32);
  color: #1d4ed8;
}

html[data-theme='light'] .hc-dot.active {
  background: #1d4ed8;
  box-shadow: 0 0 6px rgba(37, 99, 235, 0.5);
}

html[data-theme='light'] .hc-sub-bad,
html[data-theme='light'] .es-right.bad {
  color: #dc2626;
}

html[data-theme='light'] .hc-switch-btn,
html[data-theme='light'] .hc-mini-btn {
  background: #ffffff;
  border-color: rgba(15, 23, 42, 0.16);
  color: #0f172a;
}

html[data-theme='light'] .hc-switch-btn:hover,
html[data-theme='light'] .hc-mini-btn:hover:not(:disabled) {
  background: #1d4ed8;
  border-color: #1d4ed8;
  color: #ffffff;
}

html[data-theme='light'] .hc-active-pill,
html[data-theme='light'] .hc-foot-link,
html[data-theme='light'] .es-link {
  color: #1d4ed8;
}

html[data-theme='light'] .hc-lan-chip {
  background: rgba(15, 23, 42, 0.04);
  border-color: rgba(15, 23, 42, 0.12);
  color: #1e293b;
}

html[data-theme='light'] .es-item {
  color: #1e293b;
}

html[data-theme='light'] .ife-route-pill {
  background: rgba(255, 255, 255, 0.90);
  border-color: rgba(15, 23, 42, 0.14);
  color: #0f172a;
  box-shadow: 0 8px 22px rgba(15, 23, 42, 0.10);
}

html[data-theme='light'] .ife-pill-action {
  color: #475569;
}

html[data-theme='light'] .ife-pill-mid {
  color: #0f9f6e;
}

html[data-theme='light'] .ife-code,
html[data-theme='light'] .ife-m-num {
  color: #0f172a;
}

html[data-theme='light'] .ife-ep:hover .ife-code {
  color: #1d4ed8;
}

html[data-theme='light'] .ife-m-num.accent {
  color: #1d4ed8;
}

html[data-theme='light'] .ife-city,
html[data-theme='light'] .ife-center-val {
  color: #334155;
}

html[data-theme='light'] .ife-eyebrow,
html[data-theme='light'] .ife-center-label,
html[data-theme='light'] .ife-m-label,
html[data-theme='light'] .ife-m-unit,
html[data-theme='light'] .ife-m-sub {
  color: #64748b;
}

html[data-theme='light'] .ife-track-dot {
  background: var(--route-accent, #1d4ed8);
  box-shadow: 0 0 6px var(--route-glow, rgba(37, 99, 235, 0.4));
}

html[data-theme='light'] .ife-track-line {
  background: linear-gradient(
    90deg,
    var(--route-accent, rgba(29, 78, 216, 0.78)),
    color-mix(in srgb, var(--route-accent, #6484b2) 48%, transparent),
    var(--route-accent, rgba(29, 78, 216, 0.78))
  );
}

html[data-theme='light'] .ife-hop-dot {
  background: #ffffff;
  border-color: #33537a;
}

html[data-theme='light'] .ife-hop-btn {
  color: #475569;
}

html[data-theme='light'] .ife-metrics {
  border-top-color: rgba(15, 23, 42, 0.10);
}

html[data-theme='light'] .ife-spark {
  color: #2563eb;
}

html[data-theme='light'] .empty-nodes-banner {
  background: rgba(255, 255, 255, 0.94);
  border-color: rgba(217, 119, 6, 0.35);
}

html[data-theme='light'] .enb-body {
  color: #1e293b;
}

/* ---------------- 响应式（平板与手机端） ---------------- */
@media (max-width: 900px) {
  .ife-footer {
    padding: 0 18px 16px;
  }

  .ife-metrics {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px 14px;
  }

  .ife-m-sub {
    display: none;
  }
}

@media (max-width: 768px) {
  .stage-header {
    top: calc(10px + env(safe-area-inset-top));
    left: 14px;
    right: 72px;
  }

  .stage-sub,
  .stage-lan-tag {
    display: none;
  }

  .map-zoom-stack {
    left: 12px;
    top: 52px;
    transform: none;
    gap: 5px;
  }

  .zoom-btn {
    width: 44px;
    height: 44px;
    border-radius: 8px;
  }

  .right-dock {
    right: 10px;
    top: calc(12px + env(safe-area-inset-top));
    gap: 6px;
  }

  .rd-btn {
    width: 48px;
    height: 46px;
    border-radius: 11px;
    font-size: 9.5px;
    gap: 3px;
  }

  .rd-badge {
    top: 2px;
    right: 2px;
    min-width: 15px;
    height: 13px;
    font-size: 8.5px;
    line-height: 11px;
  }

  .hub-card {
    left: 12px;
    right: 12px;
    top: auto;
    bottom: calc(70px + env(safe-area-inset-bottom));
    width: auto;
    max-height: 52vh;
  }

  .settings-popover {
    right: 12px;
    top: 66px;
    width: min(290px, calc(100vw - 24px));
  }

  .conn-inspector {
    top: auto;
    left: 10px;
    right: 10px;
    bottom: calc(68px + env(safe-area-inset-bottom));
    width: auto;
    max-height: 55vh;
  }

  .ife-footer {
    bottom: calc(58px + env(safe-area-inset-bottom));
    padding: 0 14px 10px;
    gap: 7px;
  }

  .ife-pill-wrap {
    margin-bottom: -6px;
  }

  .ife-code {
    font-size: 28px;
  }

  .ife-city {
    font-size: 11.5px;
  }

  .ife-center-info {
    display: none;
  }

  .ife-endpoints {
    grid-template-columns: 1fr 1fr;
  }

  .ife-m-num {
    font-size: 18px;
  }

  .ife-spark {
    display: none;
  }

  .empty-nodes-banner {
    width: calc(100% - 24px);
    top: 48px;
    flex-direction: column;
    align-items: flex-start;
  }
}
</style>
