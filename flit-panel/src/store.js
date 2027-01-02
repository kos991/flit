import { defineStore } from 'pinia'
import * as api from './api/honk.js'
import { confirmSysNetwork } from './api/sys.js'
import { getNodesGeo, getGatewayWan, getNodeRoute } from './api/trace.js'
import { extractNodesFromConfig, insertNodeIntoDaeContent, normalizeNodeLinkForGateway } from './nodePresentation.js'
import { isMistgatePlaceholderNode } from './management-draft.js'
import { stripNetworkConfirmFromUrl } from './networkConfig.js'

export function isRealProxyNode(node) {
  if (!node || typeof node !== 'object') return false
  const proto = String(node.protocol || node.kind || '').trim().toLowerCase()
  const name = String(node.name || '').trim().toLowerCase()
  const id = String(node.id || '').trim().toLowerCase()
  if (
    proto === 'direct' ||
    proto === 'block' ||
    proto === 'reject' ||
    name === 'direct' ||
    name === 'block' ||
    name === 'reject' ||
    id === 'direct' ||
    id === 'block' ||
    id === 'reject'
  ) {
    return false
  }
  if (node.name && isMistgatePlaceholderNode(node.name)) return false
  return true
}

const NODE_GEO_STORAGE_KEY = 'honk' + '.' + 'nodeGeo'
const GATEWAY_WAN_STORAGE_KEY = 'honk' + '.' + 'gatewayWan'
const NODE_ROUTES_STORAGE_KEY = 'honk' + '.' + 'nodeRoutes.v1'
const NODE_ROUTE_TTL_MS = 30 * 60 * 1000

function loadCachedNodeGeo() {
  try {
    if (typeof localStorage === 'undefined') return {}
    const raw = localStorage.getItem(NODE_GEO_STORAGE_KEY)
    if (!raw) return {}
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}
  } catch {
    return {}
  }
}

function saveCachedNodeGeo(map) {
  try {
    if (typeof localStorage === 'undefined') return
    localStorage.setItem(NODE_GEO_STORAGE_KEY, JSON.stringify(map || {}))
  } catch {
    // ignore storage errors
  }
}

function loadCachedGatewayWan() {
  try {
    if (typeof localStorage === 'undefined') return null
    const raw = localStorage.getItem(GATEWAY_WAN_STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.ip ? parsed : null
  } catch {
    return null
  }
}

function saveCachedGatewayWan(info) {
  try {
    if (typeof localStorage === 'undefined') return
    if (info && info.ip) {
      localStorage.setItem(GATEWAY_WAN_STORAGE_KEY, JSON.stringify(info))
    }
  } catch {
    // ignore storage errors
  }
}

function loadCachedNodeRoutes() {
  try {
    if (typeof localStorage === 'undefined') return {}
    const raw = localStorage.getItem(NODE_ROUTES_STORAGE_KEY)
    if (!raw) return {}
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}
  } catch {
    return {}
  }
}

function saveCachedNodeRoutes(map) {
  try {
    if (typeof localStorage === 'undefined') return
    localStorage.setItem(NODE_ROUTES_STORAGE_KEY, JSON.stringify(map || {}))
  } catch {
    // ignore storage errors
  }
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

export function groupTagForNode(nodeName) {
  const raw = String(nodeName || '').trim()
  if (/^[a-zA-Z0-9_]+$/.test(raw)) return 'G_' + raw
  const stripped = raw.replace(/^[\u{1F1E6}-\u{1F1FF}]{2}\s*/u, '').trim()
  const firstToken = (stripped.split(/\s*?\s*|\s+/)[0] || '').replace(/[^a-zA-Z0-9]/g, '').toLowerCase()
  if (firstToken && firstToken.length >= 2 && firstToken.length <= 10) {
    return 'G_' + firstToken
  }
  const cleaned = stripped.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').toLowerCase()
  return 'G_' + (cleaned.slice(0, 12) || 'node')
}

export function buildGroupsConfigContent(realNames, options = {}) {
  const safeNames = Array.isArray(realNames) ? realNames.filter(Boolean) : []
  const quoteName = (n) => (/^[a-zA-Z0-9_]+$/.test(n) ? n : `'${String(n).replace(/'/g, '' )}'`)
  const namesStr = safeNames.map(quoteName).join(', ')
  const subtags = Array.isArray(options.subtags) ? [...new Set(options.subtags.filter(Boolean))] : []
  if (!safeNames.length && !subtags.length) {
    return `# managed: groups\ngroup {\n    Proxy {\n        policy: selector\n    }\n}\n`
  }
  const nodeSubtags = options.nodeSubtags || {}
  const proxyFilters = []
  if (safeNames.length) {
    proxyFilters.push(`        filter: name(${namesStr})`)
  }
  for (const st of subtags) {
    proxyFilters.push(`        filter: subtag(${quoteName(st)})`)
  }
  const groupBlocks = [`    Proxy {\n${proxyFilters.join('\n')}\n    }`]
  const usedGroupTags = new Set(['Proxy'])
  for (const rn of safeNames) {
    let gName = groupTagForNode(rn)
    if (usedGroupTags.has(gName)) {
      let i = 2
      while (usedGroupTags.has(`${gName}_${i}`)) i++
      gName = `${gName}_${i}`
    }
    usedGroupTags.add(gName)
    const st = nodeSubtags[rn]
    const filterExpr = st
      ? `subtag(${quoteName(st)}) && name(${quoteName(rn)})`
      : `name(${quoteName(rn)})`
    groupBlocks.push(`    ${gName} {\n        filter: ${filterExpr}\n    }`)
  }
  return `# managed: groups\ngroup {\n${groupBlocks.join('\n')}\n}\n`
}

export function removeNodeLineFromContent(content, nodeName) {
  if (!content || !nodeName) return content
  const escaped = escapeRegExp(nodeName)
  const lineRe = new RegExp(
    `^[ \\t]*(?:['"]${escaped}['"]|${escaped})[ \\t]*:[ \\t]*['"](?:flit|vmess|vless|hysteria2|hysteria|hy2|trojan|ss|tuic|anytls|juicity|socks5|socks4a|socks4):\\/\\/[^'"]+['"][ \\t]*(?:#.*)?(?:\\r?\\n|$)`,
    'm'
  )
  return content.replace(lineRe, '')
}

export function replaceDeletedGroupInRouting(content, deletedNodeName) {
  if (!content || !deletedNodeName) return content
  const gName = groupTagForNode(deletedNodeName)
  const gRe = new RegExp(`\\b${escapeRegExp(gName)}\\b`, 'g')
  return content.replace(gRe, 'Proxy')
}

/**
 * 安全删除节点（兼容定义在 config.d/10-nodes.dae 或 config.dae 中的节点）：
 * 严格遵循事务顺序：
 *   1. 若 30-routing.dae 引用了 G_<deletedName>，先将其替换为 Proxy
 *   2. 先更新 20-groups.dae，从 Proxy 过滤器中移除该节点并删除 G_<deletedName> 分组
 *   3. 最后更新 10-nodes.dae / config.dae 移除节点定义本身（若不在 config.sources 中则回退 api.deleteNode）
 */
export async function performRemoveNode(nodeOrId, { nodes = [], apiClient = api } = {}) {
  const targetNode =
    typeof nodeOrId === 'object' && nodeOrId !== null
      ? nodeOrId
      : (nodes || []).find((n) => n.id === nodeOrId || n.name === nodeOrId)

  const targetId =
    targetNode?.id || (typeof nodeOrId === 'string' ? nodeOrId : '')
  let targetName =
    targetNode?.name ||
    (typeof nodeOrId === 'string' ? nodeOrId.replace(/^node:/, '') : '')

  const cfg = typeof apiClient.config === 'function' ? await apiClient.config() : null
  const extracted = cfg ? extractNodesFromConfig(cfg) : {}
  if (!targetName && targetId && extracted[targetId]) {
    targetName = targetId
  }

  const sources = Array.isArray(cfg?.sources) ? cfg.sources : []
  let nodeSrc = null
  if (targetName) {
    const preferredId = extracted[targetName]?.sourceId
    const orderedSources = preferredId
      ? [
          ...sources.filter((s) => s.id === preferredId || s.path === preferredId),
          ...sources.filter((s) => s.id !== preferredId && s.path !== preferredId),
        ]
      : sources
    for (const s of orderedSources) {
      if (!s?.content) continue
      const nextContent = removeNodeLineFromContent(s.content, targetName)
      if (nextContent !== s.content) {
        nodeSrc = s
        break
      }
    }
  }

  if (!nodeSrc) {
    await apiClient.deleteNode(targetId || nodeOrId)
    return { deletedViaApi: true }
  }

  // 1. 先检查并更新 config.d/30-routing.dae（若引用了 G_<targetName>）
  const rtSrc = sources.find((s) => s.path?.includes('30-routing.dae') || s.id?.includes('30-routing.dae'))
  if (rtSrc?.content) {
    const nextRt = replaceDeletedGroupInRouting(rtSrc.content, targetName)
    if (nextRt !== rtSrc.content) {
      const rtRes = await apiClient.writeConfigSource(rtSrc.id, nextRt, '*')
      const rtOpId = rtRes?.operation_id
      if (rtOpId && typeof apiClient.waitOperation === 'function') {
        await apiClient.waitOperation(rtOpId)
      }
    }
  }

  // 2. 再更新 config.d/20-groups.dae（移除 Proxy 过滤器中的该节点及 G_<targetName> 分组）
  const grpSrc = sources.find((s) => s.path?.includes('20-groups.dae') || s.id?.includes('20-groups.dae'))
  const knownNames = []
  for (const n of nodes || []) {
    if (n?.name && n.protocol !== 'direct' && n.protocol !== 'block' && !knownNames.includes(n.name)) {
      knownNames.push(n.name)
    }
  }
  for (const k of Object.keys(extracted)) {
    if (k && k !== 'direct' && k !== 'block' && !knownNames.includes(k)) {
      knownNames.push(k)
    }
  }
  const remainingNames = knownNames.filter((n) => n !== targetName)
  const remainingSubtags = []
  const remainingNodeSubtags = {}
  for (const n of nodes || []) {
    if (!n?.name || n.name === targetName || !n.subscription_tag) continue
    remainingNodeSubtags[n.name] = n.subscription_tag
    if (!remainingSubtags.includes(n.subscription_tag)) remainingSubtags.push(n.subscription_tag)
  }
  if (grpSrc) {
    const nextGrp = buildGroupsConfigContent(remainingNames, {
      subtags: remainingSubtags,
      nodeSubtags: remainingNodeSubtags,
    })
    if (nextGrp !== grpSrc.content) {
      const grpRes = await apiClient.writeConfigSource(grpSrc.id, nextGrp, '*')
      const grpOpId = grpRes?.operation_id
      if (grpOpId && typeof apiClient.waitOperation === 'function') {
        await apiClient.waitOperation(grpOpId)
      }
    }
  }

  // 3. 最后更新节点所在源文件（如 config.d/10-nodes.dae 或 config.dae）移除节点本身
  const nextNodeContent = removeNodeLineFromContent(nodeSrc.content, targetName)
  const nodeRes = await apiClient.writeConfigSource(nodeSrc.id, nextNodeContent, '*')
  const nodeOpId = nodeRes?.operation_id
  if (nodeOpId && typeof apiClient.waitOperation === 'function') {
    await apiClient.waitOperation(nodeOpId)
  }

  return {
    deletedFromSource: nodeSrc.path || nodeSrc.id,
    remainingNames,
  }
}

/** honk serialises u64 counters as decimal strings. */
export function num(v) {
  if (v === null || v === undefined) return 0
  const n = typeof v === 'number' ? v : Number(v)
  return Number.isFinite(n) ? n : 0
}

export const GROUP_POLICY_OPTIONS = [
  { value: 'selector', label: '手动选点' },
  { value: 'urltest', label: '最低延迟自动选择' },
  { value: 'score', label: '智能综合优选' },
  { value: 'fallback', label: '故障自动切换' },
  { value: 'loadbalance', label: '轮询负载均衡' },
]

export function extractGroupPolicy(group) {
  if (!group || typeof group !== 'object') return ''
  const candidates = [group.policy, group.config?.policy, group.strategy]
  for (const raw of candidates) {
    if (typeof raw === 'string') {
      const trimmed = raw.trim()
      if (trimmed) return trimmed
    } else if (raw && typeof raw === 'object') {
      for (const field of ['kind', 'type', 'name', 'value']) {
        const v = raw[field]
        if (typeof v === 'string' && v.trim()) {
          return v.trim()
        }
      }
    }
  }
  return ''
}

export function getGroupPolicyOptions(currentPolicy) {
  const cur = typeof currentPolicy === 'string' ? currentPolicy.trim() : ''
  if (!cur || GROUP_POLICY_OPTIONS.some((o) => o.value === cur)) {
    return GROUP_POLICY_OPTIONS
  }
  return [...GROUP_POLICY_OPTIONS, { value: cur, label: `${cur} (当前策略)` }]
}

export function inspectGroupSelection(group, nodes = []) {
  const sel = group?.selection || {}
  const resolveName = (memberId) => {
    if (!memberId) return ''
    const hit = (nodes || []).find((n) => n?.id === memberId || n?.name === memberId)
    return hit?.name || String(memberId)
  }

  const tcpId = sel.tcp_member_id || sel.tcp?.member_id || ''
  const udpId = sel.udp_member_id || sel.udp?.member_id || ''

  const modeTokens = [
    sel.mode,
    sel.source,
    sel.tcp_mode,
    sel.udp_mode,
    sel.tcp_source,
    sel.udp_source,
    sel.tcp?.mode,
    sel.udp?.mode,
    sel.tcp?.source,
    sel.udp?.source,
  ]
    .filter((v) => typeof v === 'string' && v.trim())
    .map((v) => v.trim().toLowerCase())

  const manualFlags = [
    sel.manual,
    sel.is_manual,
    sel.pinned,
    sel.override,
    sel.tcp_manual,
    sel.udp_manual,
    sel.tcp_pinned,
    sel.udp_pinned,
    sel.tcp_override,
    sel.udp_override,
    sel.tcp?.manual,
    sel.udp?.manual,
    sel.tcp?.pinned,
    sel.udp?.pinned,
    Boolean(sel.manual_tcp_member_id || sel.manual_udp_member_id),
  ]

  const isManualToken = (t) =>
    t === 'manual' || t === 'pinned' || t === 'override' || t === 'locked'
  const isAutoToken = (t) => t === 'auto' || t === 'policy' || t === 'automatic'

  const manualTcp = Boolean(
    sel.tcp_manual ||
      sel.tcp_pinned ||
      sel.tcp_override ||
      sel.tcp?.manual ||
      sel.tcp?.pinned ||
      sel.manual_tcp_member_id ||
      [sel.tcp_mode, sel.tcp_source, sel.tcp?.mode, sel.tcp?.source]
        .filter(Boolean)
        .some((t) => isManualToken(String(t).toLowerCase()))
  )

  const manualUdp = Boolean(
    sel.udp_manual ||
      sel.udp_pinned ||
      sel.udp_override ||
      sel.udp?.manual ||
      sel.udp?.pinned ||
      sel.manual_udp_member_id ||
      [sel.udp_mode, sel.udp_source, sel.udp?.mode, sel.udp?.source]
        .filter(Boolean)
        .some((t) => isManualToken(String(t).toLowerCase()))
  )

  const policy = extractGroupPolicy(group)
  const policyLower = policy.toLowerCase()
  const isSelector = policyLower === 'selector' || policyLower === 'select'

  const explicitManual = manualFlags.some(Boolean) || modeTokens.some(isManualToken)
  const isManual = isSelector || explicitManual
  const explicitAuto = !isManual && modeTokens.length > 0 && modeTokens.every(isAutoToken)

  return {
    tcpId,
    udpId,
    tcpName: resolveName(tcpId) || '自动',
    udpName: resolveName(udpId) || '自动',
    manualTcp: manualTcp || (isManual && Boolean(tcpId)),
    manualUdp: manualUdp || (isManual && Boolean(udpId)),
    isSelector,
    isManual,
    isAuto: explicitAuto,
    policy,
  }
}

export function classifyEventRefreshTasks(ev) {
  const j = ev?.json && typeof ev.json === 'object' ? ev.json : null
  const parts = [
    ev?.event && ev.event !== 'message' ? ev.event : '',
    j?.type,
    j?.topic,
    j?.event,
    j?.kind,
    j?.resource,
    j?.category,
  ]
    .filter((v) => typeof v === 'string' && v.trim())
    .map((v) => v.trim().toLowerCase())

  const text = parts.join(' ')
  const tasks = new Set()

  if (text.includes('group') || text.includes('selection')) {
    tasks.add('groups')
    tasks.add('outbounds')
  }
  if (text.includes('node') || text.includes('probe')) {
    tasks.add('nodes')
  }
  if (text.includes('config') || text.includes('reload') || text.includes('rule')) {
    tasks.add('config')
    tasks.add('rules')
    tasks.add('groups')
  }
  if (text.includes('provider') || text.includes('subscription')) {
    tasks.add('providers')
    tasks.add('nodes')
  }
  if (text.includes('runtime') || text.includes('lifecycle') || text.includes('setting')) {
    tasks.add('light')
    tasks.add('runtimeSettings')
  }

  if (tasks.size === 0) {
    tasks.add('light')
  }
  return [...tasks]
}

export const useAuthStore = defineStore('auth', {
  state: () => ({
    authed: !!api.getToken() && api.isTokenFresh(),
    username: typeof localStorage !== 'undefined' ? localStorage.getItem('honk.user') || '' : '',
    setupRequired: false,
    origin: api.getOrigin(),
    error: '',
    loading: false,
  }),
  getters: {
    expiresAt: () => api.getTokenExpiry(),
  },
  actions: {
    async probe() {
      try {
        const info = await api.discovery()
        this.setupRequired = !!info?.auth?.setup_required
        return info
      } catch (e) {
        this.error = e.message
        return null
      }
    },
    async signIn(username, password) {
      this.loading = true
      this.error = ''
      try {
        await api.login(username, password)
        localStorage.setItem('honk.user', username)
        this.username = username
        this.authed = true
      } catch (e) {
        this.error = e.message
        throw e
      } finally {
        this.loading = false
      }
    },
    async createAdmin(username, password) {
      this.loading = true
      this.error = ''
      try {
        await api.setupAdmin(username, password)
        localStorage.setItem('honk.user', username)
        this.username = username
        this.authed = true
        this.setupRequired = false
      } catch (e) {
        this.error = e.message
        throw e
      } finally {
        this.loading = false
      }
    },
    async signOut() {
      await api.logout()
      this.authed = false
    },
    setOrigin(origin) {
      api.setOrigin(origin)
      this.origin = api.getOrigin()
    },
  },
})

export const useDataStore = defineStore('data', {
  state: () => ({
    runtime: null,
    memory: null,
    outbounds: [],
    nodes: [],
    nodesLoaded: false,
    networkConfirmToast: null,
    nodeGeo: loadCachedNodeGeo(),
    gatewayWan: loadCachedGatewayWan(),
    nodeRoutes: loadCachedNodeRoutes(),
    routeTraceLoading: {},
    _geoInFlight: false,
    _wanInFlight: false,
    _geoFetchedSig: '',
    _geoLastAttemptAt: 0,
    manualProbes: {},
    groups: [],
    optimisticNodeId: null,
    switchSeq: 0,
    _lightTick: 0,
    providers: [],
    rules: [],
    fallbackRule: null,
    dnsRules: [],
    dnsFallback: null,
    config: null,
    capabilities: null,
    runtimeSettings: null,
    connections: [],
    recentConnections: [],
    datapath: null,
    traffic: [],
    memHistory: [],
    lastUpdated: null,
    eventsStatus: 'idle',
    lastEventAt: null,
    _eventStream: null,
    _eventDebounceTimer: null,
    _pendingEventTasks: [],
    loading: false,
    error: '',
  }),
  getters: {
    /** Live rates, already numeric. */
    rates(state) {
      const r = state.runtime?.traffic?.rates || {}
      return {
        up: num(r.upload_bytes_per_second),
        down: num(r.download_bytes_per_second),
      }
    },
    /** Cumulative totals since the engine started. */
    totals(state) {
      const b = state.runtime?.traffic?.bytes || {}
      return { up: num(b.upload), down: num(b.download) }
    },
    connCount(state) {
      const c = state.runtime?.traffic?.connections
      if (!c) return 0
      return num(c.total)
    },
    rss(state) {
      return num(state.memory?.process?.rss_bytes)
    },
    cgroupBytes(state) {
      return num(state.memory?.cgroup?.current_bytes)
    },
    ebpfBytes(state) {
      return num(state.memory?.kernel?.ebpf_bytes)
    },
    uptime(state) {
      return num(state.runtime?.lifecycle?.uptime_seconds)
    },
    lifecycleState(state) {
      return state.runtime?.lifecycle?.state || 'running'
    },
    realNodes: (state) => state.nodes.filter(isRealProxyNode),
    activeGroup: (state) =>
      state.groups.find((g) => g.name === 'Proxy') || state.groups[0] || null,
    activeNodeId(state) {
      if (state.optimisticNodeId) return state.optimisticNodeId
      const g = this.activeGroup
      return g?.selection?.tcp_member_id || null
    },
    activeNode() {
      const id = this.activeNodeId
      return this.realNodes.find((n) => n.id === id) || null
    },
  },
  actions: {
    async refreshLight() {
      const seqBefore = this.switchSeq
      this._lightTick = (this._lightTick + 1) % 3
      const needNodes = !this.nodes.length || this._lightTick === 0
      // runtime, memory, groups, outbounds, connections 随心跳同步刷新，节点健康定期同步，保证概览与节点页实时联动
      const [rt, mem, grp, out, conns, nds] = await Promise.allSettled([
        api.runtime('summary'),
        api.runtimeMemory(),
        api.groups(),
        api.runtimeOutbounds(),
        api.connections({ limit: '300', include_recent: '1' }),
        needNodes ? api.nodes() : Promise.resolve(null),
      ])
      if (rt.status === 'fulfilled') this.runtime = rt.value
      if (mem.status === 'fulfilled') this.memory = mem.value
      // 防止切换进行中时被旧轮询包覆盖造成闪烁回跳
      if (grp.status === 'fulfilled' && this.switchSeq === seqBefore && !this.optimisticNodeId) {
        this.groups = Array.isArray(grp.value) ? grp.value : grp.value?.groups || []
      }
      if (out.status === 'fulfilled') this.outbounds = out.value?.outbounds || []
      if (conns.status === 'fulfilled') {
        const d = conns.value
        this.connections = [...(d?.tcp || []), ...(d?.udp || [])]
        if (Array.isArray(d?.recent)) this.recentConnections = d.recent
      }
      if (nds.status === 'fulfilled' && nds.value?.nodes) {
        this.nodes = nds.value.nodes
        this.nodesLoaded = true
        this._maybeRefreshNodeGeo()
      }
      this.lastUpdated = new Date()
    },
    _realNodeIdsSig() {
      return (this.realNodes || [])
        .map((n) => n?.id)
        .filter(Boolean)
        .sort()
        .join(',')
    },
    _maybeRefreshNodeGeo() {
      const missing = (this.realNodes || []).some((n) => n?.id && !this.nodeGeo?.[n.id])
      if (!missing) return
      const sig = this._realNodeIdsSig()
      if (!sig) return
      if (sig === this._geoFetchedSig) return
      if (this._geoLastAttemptAt && Date.now() - this._geoLastAttemptAt < 30_000) return
      this.refreshNodeGeo()
    },
    async refreshNodeGeo(force = false) {
      if (this._geoInFlight) return this.nodeGeo
      this._geoInFlight = true
      this._geoLastAttemptAt = Date.now()
      const sigBefore = this._realNodeIdsSig()
      try {
        const fetched = await getNodesGeo(force)
        if (fetched && typeof fetched === 'object' && Object.keys(fetched).length > 0) {
          this.nodeGeo = { ...this.nodeGeo, ...fetched }
          saveCachedNodeGeo(this.nodeGeo)
        }
        const sigAfter = this._realNodeIdsSig()
        const allCovered =
          (this.realNodes || []).length > 0 &&
          (this.realNodes || []).every((n) => !n?.id || Boolean(this.nodeGeo?.[n.id]))
        if (allCovered) {
          this._geoFetchedSig = sigAfter || sigBefore
        } else {
          this._geoFetchedSig = ''
        }
      } finally {
        this._geoInFlight = false
      }
      return this.nodeGeo
    },
    async refreshGatewayWan(force = false) {
      if (this._wanInFlight) return this.gatewayWan
      this._wanInFlight = true
      try {
        const fetched = await getGatewayWan(force)
        if (fetched && typeof fetched === 'object' && fetched.ip) {
          this.gatewayWan = fetched
          saveCachedGatewayWan(fetched)
        }
      } finally {
        this._wanInFlight = false
      }
      return this.gatewayWan
    },
    async refreshNodeRoute(nodeId, force = false) {
      if (!nodeId) return null
      if (this.routeTraceLoading[nodeId]) return this.nodeRoutes[nodeId] || null
      const existing = this.nodeRoutes[nodeId]
      if (!force && existing?.probed_at) {
        const age = Date.now() - Date.parse(existing.probed_at)
        if (Number.isFinite(age) && age < NODE_ROUTE_TTL_MS && existing?.trace?.hops?.length) {
          return existing
        }
      }
      this.routeTraceLoading = { ...this.routeTraceLoading, [nodeId]: true }
      try {
        const res = await getNodeRoute(nodeId, force)
        if (res && res.trace && Array.isArray(res.trace.hops)) {
          this.nodeRoutes = { ...this.nodeRoutes, [nodeId]: res }
          saveCachedNodeRoutes(this.nodeRoutes)
          return res
        }
      } catch (e) {
        console.warn('Failed to trace node route:', nodeId, e?.message || e)
      } finally {
        const next = { ...this.routeTraceLoading }
        delete next[nodeId]
        this.routeTraceLoading = next
      }
      return this.nodeRoutes[nodeId] || null
    },
    async refreshHistory() {
      const [t, m] = await Promise.allSettled([
        api.trafficHistory(600, 120),
        api.memoryHistory(600, 120),
      ])
      if (t.status === 'fulfilled') this.traffic = t.value?.samples || []
      if (m.status === 'fulfilled') this.memHistory = m.value?.samples || []
    },
    async refreshOutbounds() {
      const d = await api.runtimeOutbounds()
      this.outbounds = d?.outbounds || []
    },
    async refreshNodes(options = {}) {
      const d = await api.nodes()
      this.nodes = d?.nodes || []
      this.nodesLoaded = true
      if (!options?.skipGeo) {
        this._maybeRefreshNodeGeo()
      }
    },
    clearNetworkConfirmToast() {
      this.networkConfirmToast = null
    },
    async confirmNetworkWithNonce(
      nonce,
      {
        confirmFn = confirmSysNetwork,
        historyObj = typeof window !== 'undefined' ? window.history : null,
        getHref = () => (typeof window !== 'undefined' ? window.location.href : ''),
      } = {}
    ) {
      const cleanNonce = typeof nonce === 'string' ? nonce.trim() : ''
      if (!cleanNonce) return null
      this.networkConfirmToast = {
        kind: 'info',
        text: '正在通过一次性令牌确认网络地址变更…',
      }
      try {
        const res = await confirmFn({ nonce: cleanNonce })
        this.networkConfirmToast = {
          kind: 'ok',
          text: '网络地址变更已确认保留，120 秒自动回滚已取消',
        }
        return res
      } catch (err) {
        if (err?.status === 409 || err?.code === 'no_pending') {
          this.networkConfirmToast = {
            kind: 'warn',
            text: '网络变更已确认或已自动回滚，当前无待确认的变更',
          }
        } else if (err?.status === 401) {
          this.networkConfirmToast = {
            kind: 'bad',
            text: '确认令牌无效或已过期，请登录后核对网络配置',
          }
        } else {
          this.networkConfirmToast = {
            kind: 'bad',
            text: `网络地址确认失败：${err?.message || '未知错误'}`,
          }
        }
        return null
      } finally {
        try {
          const curHref = getHref()
          const cleaned = stripNetworkConfirmFromUrl(curHref)
          if (cleaned && cleaned !== curHref && historyObj?.replaceState) {
            historyObj.replaceState(null, '', cleaned)
          }
        } catch {
          // ignore history errors
        }
      }
    },
    async refreshGroups() {
      const d = await api.groups()
      this.groups = Array.isArray(d) ? d : d?.groups || []
    },
    async refreshProviders() {
      const d = await api.providers()
      this.providers = d?.providers || []
    },
    async refreshRules() {
      const d = await api.rules()
      this.rules = d?.rules || []
      this.fallbackRule = d?.fallback || null
    },
    async refreshDnsRules() {
      const d = await api.dnsRules()
      // honk returns DNS rules split by phase: request[] / response[]
      const req = (d?.request || []).map((r) => ({ ...r, stage: 'request' }))
      const res = (d?.response || []).map((r) => ({ ...r, stage: 'response' }))
      this.dnsRules = [...req, ...res]
      this.dnsFallback = d?.fallback || null
    },
    async refreshConfig() {
      this.config = await api.config()
    },
    async refreshCapabilities() {
      try {
        this.capabilities = await api.capabilities()
      } catch {
        // capabilities endpoint may be unavailable on older engines
      }
      return this.capabilities
    },
    async refreshRuntimeSettings() {
      try {
        this.runtimeSettings = await api.runtimeSettings()
      } catch {
        // runtime settings endpoint may be unavailable
      }
      return this.runtimeSettings
    },
    async refreshConnections() {
      const d = await api.connections({ limit: '300', include_recent: '1' })
      this.connections = [...(d?.tcp || []), ...(d?.udp || [])]
      this.recentConnections = Array.isArray(d?.recent) ? d.recent : []
    },
    async refreshAll() {
      this.loading = true
      this.error = ''
      try {
        await Promise.allSettled([
          this.refreshLight(),
          this.refreshHistory(),
          this.refreshOutbounds(),
          this.refreshNodes(),
          this.refreshNodeGeo(),
          this.refreshGroups(),
          this.refreshProviders(),
          this.refreshRules(),
          this.refreshDnsRules(),
          this.refreshConfig(),
          this.refreshCapabilities(),
          this.refreshRuntimeSettings(),
          this.refreshConnections(),
        ])
      } finally {
        this.loading = false
      }
    },
    async suspendEngine() {
      const res = await api.suspendEngine()
      const opId = res?.operation_id || res?.id
      if (opId) {
        const op = await api.waitOperation(opId, { retryAfter: res?.retryAfter })
        if (op?.status && op.status !== 'succeeded') {
          throw new Error(op?.error?.message || `挂起代理失败 (${op.status})`)
        }
      }
      await this.refreshLight().catch(() => {})
      return res
    },
    async resumeEngine() {
      const res = await api.resumeEngine()
      const opId = res?.operation_id || res?.id
      if (opId) {
        const op = await api.waitOperation(opId, { retryAfter: res?.retryAfter })
        if (op?.status && op.status !== 'succeeded') {
          throw new Error(op?.error?.message || `恢复代理失败 (${op.status})`)
        }
      }
      await this.refreshLight().catch(() => {})
      return res
    },
    async closeConnection(id) {
      const res = await api.closeConnection(id)
      this.connections = (this.connections || []).filter((c) => c.id !== id && c.connection_id !== id)
      await this.refreshConnections().catch(() => {})
      return res
    },
    async closeAllConnections(query = {}) {
      const normalized =
        query && typeof query === 'object' && Object.keys(query).length > 0
          ? query
          : { all: 'true' }
      const res = await api.closeConnections(normalized)
      if (normalized.all === 'true' || normalized.all === true) {
        this.connections = []
      }
      await this.refreshConnections().catch(() => {})
      return res
    },
    async flushConnections({ src = '', mac = '', type = '', all = false } = {}) {
      const params = {}
      const cleanSrc = String(src || '').trim()
      const cleanMac = String(mac || '').trim().toLowerCase()
      const cleanType = String(type || '').trim().toLowerCase()
      if (cleanSrc) params.src = cleanSrc
      if (cleanMac) params.mac = cleanMac
      if (!cleanSrc && !cleanMac && all) params.all = 'true'
      if (cleanType === 'tcp' || cleanType === 'udp') params.type = cleanType
      if (!Object.keys(params).length) return { closed: 0, skipped: 0 }
      try {
        const res = await api.closeConnections(params)
        this.refreshConnections().catch(() => {})
        return { closed: Number(res?.closed) || 0, skipped: Number(res?.skipped) || 0 }
      } catch {
        return { closed: 0, skipped: 0 }
      }
    },
    async _flushProxySwitchConnections(prevNodeId = '') {
      try {
        const d = await api.connections({ limit: '500' })
        const list = [...(d?.tcp || []), ...(d?.udp || [])]
        if (!list.length) return { closed: 0 }
        const prevNode = prevNodeId
          ? (this.nodes || []).find((n) => n?.id === prevNodeId || n?.name === prevNodeId)
          : null
        const prevNames = new Set(
          ['proxy', prevNodeId, prevNode?.name].filter(Boolean).map((s) => String(s).toLowerCase())
        )
        const hasDedicatedGroupConn = list.some((c) => {
          const out = String(c?.outbound || c?.chain?.[0] || '').trim()
          return out.startsWith('G_')
        })
        if (!hasDedicatedGroupConn) {
          return await this.flushConnections({ all: true })
        }
        const ids = list
          .filter((c) => {
            const out = String(c?.outbound || c?.chain?.[0] || '').trim().toLowerCase()
            if (!out || out === 'direct' || out === 'block' || out === 'reject') return false
            if (out.startsWith('g_')) return false
            return prevNames.has(out) || out === 'proxy'
          })
          .map((c) => c.id || c.connection_id)
          .filter(Boolean)
        if (!ids.length) return { closed: 0 }
        const results = await Promise.allSettled(ids.map((id) => api.closeConnection(id)))
        const closed = results.filter((r) => r.status === 'fulfilled').length
        this.refreshConnections().catch(() => {})
        return { closed }
      } catch {
        return { closed: 0 }
      }
    },
    async updateRuntimeSettings(patch) {
      const res = await api.patchRuntimeSettings(patch)
      if (res && typeof res === 'object') {
        this.runtimeSettings = res
      } else {
        await this.refreshRuntimeSettings()
      }
      return this.runtimeSettings
    },
    async patchGroupConfig(groupId, patch, ifMatch = '*') {
      const res = await api.patchGroupConfig(groupId, patch, ifMatch)
      const opId = res?.operation_id || res?.id
      if (opId) {
        const op = await api.waitOperation(opId, { retryAfter: res?.retryAfter })
        if (op?.status && op.status !== 'succeeded') {
          throw new Error(op?.error?.message || `更新分组配置失败 (${op.status})`)
        }
      }
      await this.refreshGroups().catch(() => {})
      return res
    },
    async clearGroupSelection(groupId, network = 'both') {
      const res = await api.clearGroupSelection(groupId, network)
      if (!groupId || this.activeGroup?.id === groupId) {
        this.optimisticNodeId = null
      }
      await Promise.allSettled([this.refreshGroups(), this.refreshOutbounds()])
      return res
    },
    startEventStream(options = {}) {
      this.stopEventStream()
      const debounceMs =
        typeof options.debounceMs === 'number' && options.debounceMs >= 0
          ? options.debounceMs
          : 250
      const streamFn =
        typeof options.streamEvents === 'function' ? options.streamEvents : api.streamEvents

      const streamId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
      let stopping = false
      let rawHandle = null
      const wrappedHandle = {
        id: streamId,
        close() {
          stopping = true
          rawHandle?.close?.()
        },
      }
      this._eventStream = wrappedHandle
      this.eventsStatus = 'connecting'

      rawHandle = streamFn({
        query: options.query,
        signal: options.signal,
        heartbeatTimeoutMs: options.heartbeatTimeoutMs,
        reconnectDelayMs: options.reconnectDelayMs,
        maxReconnectDelayMs: options.maxReconnectDelayMs,
        onStatus: (status) => {
          if (stopping || this._eventStream?.id !== streamId) return
          if (status === 'closed') {
            if (this.eventsStatus !== 'error') this.eventsStatus = 'idle'
            return
          }
          if (['idle', 'connecting', 'open', 'reconnecting', 'error'].includes(status)) {
            this.eventsStatus = status
          }
        },
        onEvent: (ev) => {
          if (stopping || this._eventStream?.id !== streamId) return
          this.lastEventAt = new Date()
          this._enqueueEventRefresh(ev, debounceMs)
        },
      })
      return wrappedHandle
    },
    stopEventStream() {
      const handle = this._eventStream
      this._eventStream = null
      if (handle) {
        try {
          handle.close()
        } catch {
          // ignore close errors
        }
      }
      if (this._eventDebounceTimer) {
        clearTimeout(this._eventDebounceTimer)
        this._eventDebounceTimer = null
      }
      this._pendingEventTasks = []
      this.eventsStatus = 'idle'
    },
    _enqueueEventRefresh(ev, debounceMs = 250) {
      const tasks = classifyEventRefreshTasks(ev)
      const merged = new Set(this._pendingEventTasks || [])
      for (const t of tasks) merged.add(t)
      this._pendingEventTasks = [...merged]

      if (this._eventDebounceTimer) {
        clearTimeout(this._eventDebounceTimer)
      }
      this._eventDebounceTimer = setTimeout(() => {
        this._eventDebounceTimer = null
        this._flushEventRefresh()
      }, debounceMs)
    },
    async _flushEventRefresh() {
      const tasks = this._pendingEventTasks || []
      this._pendingEventTasks = []
      if (!tasks.length) return

      const runners = []
      for (const task of tasks) {
        if (task === 'groups') runners.push(this.refreshGroups())
        else if (task === 'outbounds') runners.push(this.refreshOutbounds())
        else if (task === 'nodes') runners.push(this.refreshNodes({ skipGeo: true }))
        else if (task === 'config') runners.push(this.refreshConfig())
        else if (task === 'rules') runners.push(this.refreshRules())
        else if (task === 'providers') runners.push(this.refreshProviders())
        else if (task === 'runtimeSettings') runners.push(this.refreshRuntimeSettings())
        else if (task === 'light') runners.push(this.refreshLight())
      }
      if (runners.length) {
        await Promise.allSettled(runners)
      }
    },
    async syncGroupsConfig(extraNodeName = '') {
      const [cfg, allNodes] = await Promise.all([api.config(), api.nodes()])
      const grpSrc = cfg?.sources?.find((s) => s.path?.includes('20-groups.dae'))
      if (!grpSrc) return
      const realNames = []
      const subtags = []
      const nodeSubtags = {}
      for (const n of allNodes?.nodes || []) {
        const name = n?.name
        if (!name || name === 'direct' || name === 'block' || isMistgatePlaceholderNode(name)) continue
        if (!realNames.includes(name)) realNames.push(name)
        if (n.subscription_tag) {
          nodeSubtags[name] = n.subscription_tag
          if (!subtags.includes(n.subscription_tag)) subtags.push(n.subscription_tag)
        }
      }
      const extracted = extractNodesFromConfig(cfg)
      for (const k of Object.keys(extracted)) {
        if (k && k !== 'direct' && k !== 'block' && !realNames.includes(k)) {
          realNames.push(k)
        }
      }
      if (extraNodeName && !realNames.includes(extraNodeName)) {
        realNames.push(extraNodeName)
      }
      const newGrpContent = buildGroupsConfigContent(realNames, { subtags, nodeSubtags })
      if (newGrpContent === grpSrc.content) return
      const res = await api.writeConfigSource(grpSrc.id, newGrpContent, '*')
      await api.waitForConfigWrite(res)
    },
    async switchNode(nodeId) {
      let g = this.activeGroup
      if (!g) throw new Error('没有可用的分组')
      const prevSelection = g.selection ? { ...g.selection } : null
      const seq = ++this.switchSeq

      // 乐观即时切换：点击瞬间立即点亮节点页、概览拓扑与侧栏，零等待感
      this.optimisticNodeId = nodeId
      g.selection = { ...(g.selection || {}), tcp_member_id: nodeId, udp_member_id: nodeId }

      try {
        try {
          await api.selectGroupMember(g.id, nodeId, 'both')
        } catch (e) {
          if (e?.status === 400 || e?.status === 404 || e?.status === 422) {
            await this.syncGroupsConfig()
            await this.refreshGroups()
            g = this.activeGroup
            if (!g) throw e
            await api.selectGroupMember(g.id, nodeId, 'both')
          } else {
            throw e
          }
        }
        // 秒切换：断开主出口分组上的旧代理长连接，让新请求立即切至新节点（保留独立 G_* 设备分流连接）
        this._flushProxySwitchConnections(prevSelection?.tcp_member_id || '').catch(() => {})
        // 异步轻量同步真实状态，不阻塞前台按钮反馈
        Promise.allSettled([this.refreshGroups(), this.refreshOutbounds()]).finally(() => {
          if (this.switchSeq === seq) this.optimisticNodeId = null
        })
      } catch (err) {
        if (this.switchSeq === seq) {
          this.optimisticNodeId = null
          if (g && prevSelection) g.selection = prevSelection
        }
        throw err
      }
    },
    async removeNode(nodeOrId) {
      const res = await performRemoveNode(nodeOrId, { nodes: this.nodes, apiClient: api })
      if (res?.deletedViaApi) {
        try {
          await this.syncGroupsConfig()
        } catch (e) {
          console.warn('Auto-sync Proxy group after delete failed:', e)
        }
      }
      await Promise.allSettled([this.refreshNodes(), this.refreshGroups(), this.refreshConfig()])
    },
    async createNode(name, rawLink, options = {}) {
      const link =
        options.normalizeMux === false || this.runtime?.link_profile === 'de-gwd'
          ? String(rawLink || '').trim()
          : normalizeNodeLinkForGateway(rawLink)
      let writtenToSubSource = false
      {
        const cfg = await api.config().catch(() => null)
        const nodesSrc = cfg?.sources?.find((s) => s.path?.includes('10-nodes.dae') || s.id?.includes('10-nodes.dae'))
        if (nodesSrc?.content) {
          const nextContent = insertNodeIntoDaeContent(nodesSrc.content, name, link)
          if (nextContent && nextContent !== nodesSrc.content) {
            const wRes = await api.writeConfigSource(nodesSrc.id, nextContent, '*')
            await api.waitForConfigWrite(wRes)
            writtenToSubSource = true
          }
        }
      }
      if (!writtenToSubSource) {
        await api.addNode(name, link)
      }
      // 自动将新添加的节点加入 Proxy selector 组及专属定向组，确保可切换且可单独分流
      try {
        await this.syncGroupsConfig(name)
      } catch (e) {
        console.warn('Auto-join Proxy group failed:', e)
      }
      await Promise.allSettled([
        this.refreshNodes({ skipGeo: true }),
        this.refreshGroups(),
        this.refreshConfig(),
      ])
      this.refreshNodeGeo(true)
    },
  },
})
