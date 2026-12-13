<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  useDataStore,
  groupTagForNode,
  extractGroupPolicy,
  getGroupPolicyOptions,
  inspectGroupSelection,
} from '../store'
import * as api from '../api/honk'
import * as sysApi from '../api/sys'
import { theme } from '../theme'
import NodeFlag from '../components/NodeFlag.vue'
import NodeMiniMap from '../components/NodeMiniMap.vue'
import {
  analyzeTraceRoute,
  getCarrierTierStyle,
  inferIataAndCity,
  resolveGatewayMeta,
} from '../map/globeMath'
import {
  nodePresentation,
  backgroundHealth,
  probeResults,
  buildProbeOptions,
  parseNodeLink,
  normalizeNodeLinkForGateway,
  describeNodeProtocol,
  formatNodeDisplayName,
  extractNodesFromConfig,
} from '../nodePresentation'
import {
  parseSubscriptionUserinfo,
  isMistgatePlaceholderNode,
  providerTrafficToUserinfo,
} from '../management-draft'

const data = useDataStore()
const route = useRoute()
const router = useRouter()

const showAdd = ref(false)
const newName = ref('')
const newLink = ref('')
const autoAlignGatewayMux = ref(true)
const editAutoAlignMux = ref(true)
const busy = ref('')
const switchingId = ref('')
const msg = ref('')
const msgKind = ref('ok')
let msgTimer = null

const activeId = computed(() => data.activeNodeId)
const showEmptyNodesGuide = computed(() => data.nodesLoaded && data.realNodes.length === 0)

const subDrawerOpen = ref(false)
const sysHealth = ref(null)
const sysAvailable = computed(() => Boolean(sysHealth.value && sysHealth.value.status === 'ok'))

const newSubName = ref('')
const newSubUrl = ref('')
const newSubRoute = ref('direct') // 'direct' | 'routing'
const syncingSub = ref(false)
const probingSub = ref(false)
const subProbeResult = ref(null)
const refreshingProvId = ref('')
const deletingProvId = ref('')
const draftMsg = ref('')
const draftKind = ref('ok')
let draftMsgTimer = null

function isInlineProvider(p) {
  if (!p) return true
  const id = String(p.id || '').toLowerCase()
  const name = String(p.name || '').toLowerCase()
  const kind = String(p.kind || '').toLowerCase()
  return kind === 'inline' || id === 'inline' || name === 'inline'
}

const remoteProviders = computed(() => (data.providers || []).filter((p) => !isInlineProvider(p)))

function isSubscriptionNode(node) {
  return Boolean(node?.subscription_tag || (node?.provider_id && node.provider_id !== 'inline'))
}

const subscriptionNodes = computed(() => {
  return (data.realNodes || []).filter(
    (n) => isSubscriptionNode(n) && !isMistgatePlaceholderNode(n.name)
  )
})

const localManualNodes = computed(() => {
  return (data.realNodes || []).filter((n) => !isSubscriptionNode(n))
})

const placeholderAlert = computed(() => {
  const hit = (data.nodes || []).find((n) => isMistgatePlaceholderNode(n.name || n.tag || ''))
  return hit ? hit.name || hit.tag : ''
})

const subNodeCount = computed(() => subscriptionNodes.value.length)

const protocolBreakdown = computed(() => {
  const counts = new Map()
  for (const n of data.realNodes || []) {
    const label = protoSpecOf(n).protoLabel
    if (!label || label === '—') continue
    counts.set(label, (counts.get(label) || 0) + 1)
  }
  return Array.from(counts.entries())
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
})

function providerForNode(node) {
  if (!node) return null
  return (
    remoteProviders.value.find(
      (p) => (node.provider_id && p.id === node.provider_id) || (node.subscription_tag && p.name === node.subscription_tag)
    ) || null
  )
}

function providerQuotaOf(prov) {
  if (!prov) return null
  const raw = providerTrafficToUserinfo(prov)
  return raw ? parseSubscriptionUserinfo(raw) : null
}

function providerUpdatedText(prov) {
  if (!prov?.updated_at) return ''
  const dt = new Date(prov.updated_at)
  return Number.isNaN(dt.getTime()) ? '' : dt.toLocaleString('zh-CN', { hour12: false })
}

function formatByteSize(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n < 0) return '—'
  if (n === 0) return '0 B'
  if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GB`
  if (n >= 1048576) return `${(n / 1048576).toFixed(n % 1048576 === 0 ? 0 : 1)} MB`
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${Math.round(n)} B`
}

function fmtQuotaBytes(bytes) {
  const n = Number(bytes) || 0
  if (n <= 0) return '0 B'
  const gb = n / 1073741824
  if (gb >= 1) return `${gb.toFixed(1)} GB`
  const mb = n / 1048576
  if (mb >= 0.1) return `${mb.toFixed(1)} MB`
  const kb = n / 1024
  if (kb >= 0.1) return `${kb.toFixed(1)} KB`
  return `${Math.round(n)} B`
}

/* ---------------- 网关起点 & NextTrace 实时线路识别 ---------------- */
const gatewayHost = computed(() => {
  try {
    if (auth.origin) return new URL(auth.origin).hostname || '192.0.2.10'
  } catch {}
  if (typeof window !== 'undefined' && window.location?.hostname) return window.location.hostname
  return '192.0.2.10'
})
const gatewayMeta = computed(() => resolveGatewayMeta(data.gatewayWan, gatewayHost.value))

const nodeRouteMap = computed(() => {
  const out = {}
  const gw = gatewayMeta.value
  for (const n of data.realNodes || []) {
    const raw = data.nodeRoutes?.[n.id]
    if (!raw) continue
    const meta = nodePresentation(n, data.nodeGeo)
    const dst =
      typeof meta?.lat === 'number' && typeof meta?.lon === 'number'
        ? { lat: meta.lat, lon: meta.lon }
        : null
    const parsed = analyzeTraceRoute(raw, gw, dst)
    if (parsed) out[n.id] = parsed
  }
  return out
})

function routeOf(node) {
  if (!node?.id) return null
  return nodeRouteMap.value[node.id] || null
}

function routeLoadingOf(node) {
  return Boolean(node?.id && data.routeTraceLoading?.[node.id])
}

function routeAccentStyleOf(node) {
  const info = routeOf(node)
  if (!info?.tier) return null
  return getCarrierTierStyle(info.tier, theme.value === 'light')
}

function rowCssVars(node) {
  const rs = routeAccentStyleOf(node)
  if (rs) {
    return {
      '--node-accent': rs.core,
      '--node-wash': rs.wash,
      '--node-border': rs.border,
    }
  }
  if (metaOf(node)?.gold) {
    return {
      '--node-accent': theme.value === 'light' ? '#c98500' : '#e8b86d',
      '--node-wash': theme.value === 'light' ? 'rgba(201, 133, 0, 0.08)' : 'rgba(232, 184, 109, 0.10)',
      '--node-border': theme.value === 'light' ? 'rgba(201, 133, 0, 0.36)' : 'rgba(232, 184, 109, 0.40)',
    }
  }
  return null
}

function nodeIataOf(node) {
  const meta = metaOf(node)
  const shortRegion = meta?.region ? meta.region.split('·').pop().trim() : ''
  return inferIataAndCity({
    name: node?.name,
    label: shortRegion,
    fullRegion: meta?.region || '',
    lat: meta?.lat ?? null,
    lon: meta?.lon ?? null,
    flag: meta?.flag || '',
  })
}

const batchTracing = ref(false)
const batchTraceCancel = ref(false)
const batchTraceDone = ref(0)
const batchTraceTotal = ref(0)

async function traceAllRoutes() {
  if (batchTracing.value) {
    batchTraceCancel.value = true
    return
  }
  const all = data.realNodes || []
  if (!all.length) return
  const untraced = all.filter((n) => !routeOf(n))
  const targets = untraced.length ? untraced : all
  const forceRefresh = untraced.length === 0

  batchTracing.value = true
  batchTraceCancel.value = false
  batchTraceDone.value = 0
  batchTraceTotal.value = targets.length

  let okCount = 0
  try {
    for (const n of targets) {
      if (batchTraceCancel.value) break
      try {
        const res = await data.refreshNodeRoute(n.id, forceRefresh)
        if (res) okCount++
      } catch {
        // continue with remaining nodes
      }
      batchTraceDone.value++
    }
    if (batchTraceCancel.value) {
      showFlash(`已停止线路识别（完成 ${okCount}/${targets.length}）`, 'ok', 3500)
    } else {
      showFlash(`线路识别完成（已识别 ${okCount}/${targets.length} 个节点）`, 'ok', 4500)
    }
  } finally {
    batchTracing.value = false
    batchTraceCancel.value = false
  }
}

// 计算每个节点的环形流量占比（订阅节点优先显示订阅套餐环形比，本地节点显示出站流量环形占比）
function nodeTrafficInfo(node) {
  const outbounds = data.outbounds || []
  const gTag = groupTagForNode(node.name)
  const isAct = node.id === activeId.value
  const matched = outbounds.find((o) => o.name === gTag || o.name === node.name)
  const proxyOut = isAct ? outbounds.find((o) => o.name === 'Proxy') : null
  const nodeBytes =
    (Number(matched?.download_bytes) || 0) +
    (Number(matched?.upload_bytes) || 0) +
    (Number(proxyOut?.download_bytes) || 0) +
    (Number(proxyOut?.upload_bytes) || 0)

  const totalOutBytes = outbounds.reduce(
    (acc, o) =>
      o.name === 'direct'
        ? acc
        : acc + (Number(o.download_bytes) || 0) + (Number(o.upload_bytes) || 0),
    0
  )

  const nodeProvQuota = isSubscriptionNode(node) ? providerQuotaOf(providerForNode(node)) : null
  if (nodeProvQuota) {
    const pct = Math.max(0, Math.min(100, Number(nodeProvQuota.percent) || 0))
    return {
      pct,
      usedText: fmtQuotaBytes(nodeProvQuota.used),
      totalText: fmtQuotaBytes(nodeProvQuota.total),
      label: `${fmtQuotaBytes(nodeProvQuota.used)} / ${fmtQuotaBytes(nodeProvQuota.total)}`,
      subLabel: nodeProvQuota.expireText ? `有效期至 ${nodeProvQuota.expireText}` : '订阅流量',
      color: pct >= 85 ? '#ef4444' : pct >= 65 ? '#f59e0b' : '#3b82f6',
      isSub: true,
    }
  }

  const pct =
    totalOutBytes > 0
      ? Math.max(0, Math.min(100, Math.round((nodeBytes / totalOutBytes) * 100)))
      : isAct
        ? 100
        : 0
  return {
    pct,
    usedText: fmtQuotaBytes(nodeBytes),
    totalText: fmtQuotaBytes(totalOutBytes),
    label: fmtQuotaBytes(nodeBytes),
    subLabel: `出站占比 ${pct}%`,
    color: routeAccentStyleOf(node)?.core || (isAct ? '#3b82f6' : '#64748b'),
    isSub: false,
  }
}

/* ---------------- 节点配置解析与编辑 ---------------- */
const editingNode = ref(null)
const editName = ref('')
const editLink = ref('')

const extractedNodes = computed(() => extractNodesFromConfig(data.config))

function nodeConfigOf(node) {
  if (!node?.name) return null
  return extractedNodes.value[node.name] || null
}

function sourceBadgeOf(node) {
  if (isSubscriptionNode(node)) {
    const prov = providerForNode(node)
    return prov?.name ? `订阅 · ${prov.name}` : '远程订阅'
  }
  return '本地配置'
}

const runtimeLinkProfile = computed(() => String(data.runtime?.link_profile || '').toLowerCase())

const alignNewMux = computed({
  get: () => runtimeLinkProfile.value !== 'de-gwd' && autoAlignGatewayMux.value,
  set: (checked) => { autoAlignGatewayMux.value = checked },
})
const alignEditMux = computed({
  get: () => runtimeLinkProfile.value !== 'de-gwd' && editAutoAlignMux.value,
  set: (checked) => { editAutoAlignMux.value = checked },
})

function protoSpecOf(node) {
  return describeNodeProtocol(node, nodeConfigOf(node), { linkProfile: runtimeLinkProfile.value })
}

function protoLabelOf(node) {
  return protoSpecOf(node).protoLabel
}

function securityTagOf(node) {
  return protoSpecOf(node).securityLabel
}

function transportLabelOf(node) {
  return protoSpecOf(node).transportLabel || '—'
}

const effectiveNewLink = computed(() => {
  const raw = String(newLink.value || '').trim()
  if (!raw) return ''
  return alignNewMux.value ? normalizeNodeLinkForGateway(raw) : raw
})

const parsedNewLink = computed(() => {
  const raw = String(newLink.value || '').trim()
  if (!raw) return null
  const finalLink = effectiveNewLink.value
  const parsed = parseNodeLink(finalLink)
  if (!parsed) return { valid: false }
  return {
    valid: true,
    parsed,
    spec: describeNodeProtocol(null, parsed, { linkProfile: runtimeLinkProfile.value }),
    muxAutoAligned: finalLink !== raw,
  }
})

const effectiveEditLink = computed(() => {
  const raw = String(editLink.value || '').trim()
  if (!raw) return ''
  return alignEditMux.value ? normalizeNodeLinkForGateway(raw) : raw
})

const parsedEditLink = computed(() => {
  const raw = String(editLink.value || '').trim()
  if (!raw) return null
  const finalLink = effectiveEditLink.value
  const parsed = parseNodeLink(finalLink)
  if (!parsed) return { valid: false }
  return {
    valid: true,
    parsed,
    spec: describeNodeProtocol(null, parsed, { linkProfile: runtimeLinkProfile.value }),
    muxAutoAligned: finalLink !== raw,
  }
})

watch(newLink, (val) => {
  if (newName.value.trim()) return
  const parsed = parseNodeLink(String(val || '').trim())
  if (parsed?.name) {
    newName.value = parsed.name.trim()
  }
})

async function triggerDualCoreAutoSync() {
  try {
    return await sysApi.syncSysDualCoreNodes()
  } catch {
    return null
  }
}

function startEdit(node) {
  editingNode.value = node
  editName.value = node.name
  const curLink = nodeConfigOf(node)?.rawLink || ''
  editLink.value = curLink
  const curParsed = parseNodeLink(curLink)
  editAutoAlignMux.value = Boolean(
    !curParsed || curParsed.mux || !['vless', 'vmess'].includes(curParsed.proto)
  )
}

function cancelEdit() {
  editingNode.value = null
  editName.value = ''
  editLink.value = ''
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

async function saveEdit() {
  if (busy.value || !editingNode.value) return
  const oldNode = editingNode.value
  const newN = editName.value.trim()
  const newL = effectiveEditLink.value.trim()
  if (!newN || !newL) {
    msg.value = '节点名称与链接不能为空'
    msgKind.value = 'bad'
    return
  }
  if (!parseNodeLink(newL)) {
    msg.value = '节点链接格式无效，请检查协议头与参数后重试'
    msgKind.value = 'bad'
    return
  }
  busy.value = 'edit'
  msg.value = ''
  try {
    let updatedInSource = false
    const sources = data.config?.sources || []
    const preferredSourceId = nodeConfigOf(oldNode)?.sourceId
    const orderedSources = preferredSourceId
      ? [
          ...sources.filter((s) => s.id === preferredSourceId || s.path === preferredSourceId),
          ...sources.filter((s) => s.id !== preferredSourceId && s.path !== preferredSourceId),
        ]
      : sources

    const escapedOld = escapeRegExp(oldNode.name)
    const reg = new RegExp(
      `^([ \\t]*)(?:['"]${escapedOld}['"]|${escapedOld})[ \\t]*:[ \\t]*['"](?:vmess|vless|hysteria2|hysteria|hy2|trojan|ss|tuic|anytls|juicity|socks5|socks4a|socks4):\\/\\/[^'"]+['"]`,
      'm'
    )
    const formattedName = /^[a-zA-Z0-9_-]+$/.test(newN) ? newN : `'${newN}'`

    for (const s of orderedSources) {
      if (!s?.content) continue
      if (reg.test(s.content)) {
        const newContent = s.content.replace(reg, `$1${formattedName}: '${newL}'`)
        const vRes = await api.validateConfig(
          [{ path: s.path || 'config.d/10-nodes.dae', content: newContent }],
          'syntax'
        )
        if (
          vRes?.valid === false ||
          vRes?.diagnostics?.some((d) => d.severity === 'error' || d.severity === 'fatal')
        ) {
          const detail =
            vRes?.diagnostics
              ?.map((d) => d.message)
              .filter(Boolean)
              .join('；') || '节点配置语法有误'
          throw new Error(`配置语法校验未通过：${detail}`)
        }
        const res = await api.writeConfigSource(s.id, newContent, '*')
        await api.waitForConfigWrite(res)
        if (oldNode.name !== newN) {
          await data.syncGroupsConfig(newN)
        }
        updatedInSource = true
        break
      }
    }
    if (!updatedInSource) {
      await api.deleteNode(oldNode.id)
      await data.createNode(newN, newL, { normalizeMux: alignEditMux.value })
    }
    await data.refreshNodes()
    await data.refreshGroups()
    await data.refreshConfig()
    const syncRes = await triggerDualCoreAutoSync()
    const syncSuffix =
      syncRes && (syncRes.routing_updated || syncRes.oxidns_updated || syncRes.quic_updated)
        ? '（已自动同步双核保护）'
        : ''
    showFlash(`节点 ${newN} 已通过校验并保存更新${syncSuffix}`, 'ok', 3500)
    editingNode.value = null
  } catch (e) {
    msg.value = e.message
    msgKind.value = 'bad'
  } finally {
    busy.value = ''
  }
}

function metaOf(n) { return nodePresentation(n, data.nodeGeo) }
function portOf(n) { return n.port ?? nodeConfigOf(n)?.port ?? metaOf(n)?.port ?? '—' }
function healthOf(n) { return data.manualProbes[n.id] || backgroundHealth(n) }
function latencyLabelOf(n) { return data.manualProbes[n.id] ? '测速延迟' : '实时延迟' }

function fmtMs(v) {
  if (v == null) return '—'
  return String(Math.round(v))
}

function agoText(iso) {
  if (!iso) return ''
  const t = Date.parse(iso)
  if (!Number.isFinite(t)) return ''
  const diff = Date.now() - t
  if (diff < 10_000) return '刚刚'
  const s = Math.round(diff / 1000)
  if (s < 60) return `${s}秒前`
  const m = Math.round(s / 60)
  if (m < 60) return `${m}分前`
  const h = Math.round(m / 60)
  if (h < 24) return `${h}小时前`
  return `${Math.round(h / 24)}天前`
}

async function switchTo(node) {
  if (!node || node.id === activeId.value || switchingId.value === node.id) return
  switchingId.value = node.id
  if (msgTimer) clearTimeout(msgTimer)
  msg.value = `已切换主出口至 ${node.name}`
  msgKind.value = 'ok'
  try {
    await data.switchNode(node.id)
    if (!routeOf(node)) {
      data.refreshNodeRoute(node.id, false).catch(() => {})
    }
  } catch (e) {
    msg.value = e.message || '切换失败'
    msgKind.value = 'bad'
  } finally {
    switchingId.value = ''
    msgTimer = setTimeout(() => {
      if (msgKind.value === 'ok') msg.value = ''
    }, 1800)
  }
}

async function remove(node) {
  if (busy.value) return
  if (!confirm(`删除节点 ${node.name}？`)) return
  busy.value = node.id
  try {
    await data.removeNode(node)
    await triggerDualCoreAutoSync()
    showFlash(`已删除 ${node.name}`, 'ok', 3500)
  } catch (e) {
    msg.value = e.message
    msgKind.value = 'bad'
  } finally {
    busy.value = ''
  }
}

async function addNode() {
  if (busy.value) return
  if (!newName.value.trim() || !effectiveNewLink.value.trim()) return
  if (!parseNodeLink(effectiveNewLink.value)) {
    msg.value = '无法识别节点链接，请检查协议头与格式'
    msgKind.value = 'bad'
    return
  }
  busy.value = 'add'
  try {
    const addedName = newName.value.trim()
    await data.createNode(addedName, effectiveNewLink.value, {
      normalizeMux: alignNewMux.value,
    })
    const syncRes = await triggerDualCoreAutoSync()
    const syncSuffix =
      syncRes && (syncRes.routing_updated || syncRes.oxidns_updated || syncRes.quic_updated)
        ? '（已自动联动双核保护）'
        : ''
    showFlash(`已添加 ${addedName}${syncSuffix}`, 'ok', 3800)
    showAdd.value = false
    newName.value = ''
    newLink.value = ''
  } catch (e) {
    msg.value = e.message
    msgKind.value = 'bad'
  } finally {
    busy.value = ''
  }
}

/* ---------------- 测速与分组调度策略 ---------------- */
const PROBE_TIMEOUT_MS = 10000
const PROBE_POLL_MS = 250
const batchProbeCancel = ref(false)
const batchProbeDone = ref(0)
const batchProbeTotal = ref(0)

const selectedGroupId = ref('')
const policyDraft = ref('')
const policyBusy = ref(false)
const clearLockBusy = ref(false)

const manageableGroups = computed(() => {
  const singleNodeTags = new Set()
  for (const n of data.nodes || []) {
    if (!n?.name) continue
    singleNodeTags.add(groupTagForNode(n.name))
    singleNodeTags.add('G_' + String(n.name).replace(/[^a-zA-Z0-9]/g, '_'))
  }
  const list = (data.groups || []).filter((g) => {
    if (!g || !g.id) return false
    const name = String(g.name || g.id).trim()
    if (!name) return false
    if (name !== 'Proxy' && name.startsWith('G_')) {
      if (singleNodeTags.has(name)) return false
      const memberCount = Array.isArray(g.nodes)
        ? g.nodes.length
        : Array.isArray(g.members)
          ? g.members.length
          : null
      if (memberCount === null || memberCount <= 1) return false
    }
    return true
  })
  return [...list].sort((a, b) => {
    if (a.name === 'Proxy') return -1
    if (b.name === 'Proxy') return 1
    return String(a.name || a.id).localeCompare(String(b.name || b.id))
  })
})

const currentGroup = computed(() => {
  const list = manageableGroups.value
  if (!list.length) return data.activeGroup || null
  if (selectedGroupId.value) {
    const found = list.find((g) => g.id === selectedGroupId.value)
    if (found) return found
  }
  return list.find((g) => g.name === 'Proxy') || data.activeGroup || list[0]
})

const DEFAULT_GROUP_POLICY = 'selector'

const currentGroupPolicy = computed(() => extractGroupPolicy(currentGroup.value))

const policyOptions = computed(() => {
  const opts = getGroupPolicyOptions(currentGroupPolicy.value)
  if (!currentGroupPolicy.value) {
    return opts.map((o) =>
      o.value === DEFAULT_GROUP_POLICY
        ? { ...o, label: `${o.label}（默认）` }
        : o
    )
  }
  return opts
})

const groupSelectionInfo = computed(() =>
  inspectGroupSelection(currentGroup.value, data.nodes)
)

watch(
  currentGroup,
  (g) => {
    if (g?.id && g.id !== selectedGroupId.value) {
      selectedGroupId.value = g.id
    }
    policyDraft.value = extractGroupPolicy(g) || DEFAULT_GROUP_POLICY
  },
  { immediate: true }
)

function showFlash(text, kind = 'ok', durationMs = 4000) {
  if (msgTimer) clearTimeout(msgTimer)
  msg.value = text
  msgKind.value = kind
  if (durationMs > 0) {
    msgTimer = setTimeout(() => {
      if (msg.value === text) msg.value = ''
    }, durationMs)
  }
}

async function applyGroupPolicy(nextPolicy) {
  const g = currentGroup.value
  const targetPolicy = String(nextPolicy || '').trim()
  if (!g?.id || !targetPolicy || policyBusy.value) return
  if (targetPolicy === currentGroupPolicy.value) {
    policyDraft.value = targetPolicy
    return
  }
  policyBusy.value = true
  policyDraft.value = targetPolicy
  try {
    await data.patchGroupConfig(g.id, { policy: targetPolicy }, g.etag || '*')
    const label = policyOptions.value.find((o) => o.value === targetPolicy)?.label || targetPolicy
    showFlash(`分组 ${g.name || g.id} 调度策略已更新为「${label}」`, 'ok', 3500)
  } catch (e) {
    policyDraft.value = currentGroupPolicy.value || DEFAULT_GROUP_POLICY
    showFlash(`更新分组策略失败：${e.message || '未知错误'}`, 'bad', 6000)
  } finally {
    policyBusy.value = false
  }
}

async function releaseManualSelection() {
  const g = currentGroup.value
  if (!g?.id || clearLockBusy.value) return
  clearLockBusy.value = true
  try {
    await data.clearGroupSelection(g.id, 'both')
    showFlash(`已清除 ${g.name || g.id} 手动选点，恢复自动调度`, 'ok', 3500)
  } catch (e) {
    showFlash(`恢复自动调度失败：${e.message || '未知错误'}`, 'bad', 6000)
  } finally {
    clearLockBusy.value = false
  }
}

async function runSingleNodeProbe(node) {
  let opts = buildProbeOptions('http')
  let op
  try {
    op = await api.probeNode(node.id, opts)
  } catch (e) {
    // 若内核或协议不支持热连接 HTTP 探测，自动降级为冷 HTTP 或 TCP 握手测速
    if (e?.status === 400 || e?.code === 'unsupported_value') {
      if (opts.kind === 'http' && opts.warmth === 'warm') {
        try {
          opts = { kind: 'http', transport: ['tcp'], warmth: 'cold' }
          op = await api.probeNode(node.id, opts)
        } catch (e2) {
          if (e2?.status === 400 || e2?.code === 'unsupported_value') {
            opts = buildProbeOptions('tcp_connect')
            op = await api.probeNode(node.id, opts)
          } else {
            throw e2
          }
        }
      } else {
        opts = buildProbeOptions('tcp_connect')
        op = await api.probeNode(node.id, opts)
      }
    } else {
      throw e
    }
  }
  const opId = op?.operation_id || op?.id
  const done = opId
    ? await api.waitOperation(opId, { timeoutMs: PROBE_TIMEOUT_MS, intervalMs: PROBE_POLL_MS })
    : op
  const mapped = probeResults(done, [node.id], { kind: opts.kind })
  Object.assign(data.manualProbes, mapped)
  return { done, entry: mapped[node.id] || null }
}

async function probeAll() {
  if (busy.value === 'probe') {
    batchProbeCancel.value = true
    return
  }
  if (busy.value) return
  const targets = (data.realNodes || []).filter((n) => n?.id)
  if (!targets.length) {
    showFlash('没有可测速的节点', 'bad', 4000)
    return
  }

  busy.value = 'probe'
  batchProbeCancel.value = false
  batchProbeDone.value = 0
  batchProbeTotal.value = targets.length
  msg.value = `测速中（0/${targets.length}）…`
  msgKind.value = 'ok'

  let okCount = 0
  let probeFailCount = 0
  let notProbedCount = 0
  let unreachableCount = 0
  let cursor = 0
  const CONCURRENCY = Math.min(4, targets.length)

  async function worker() {
    while (!batchProbeCancel.value) {
      const idx = cursor++
      if (idx >= targets.length) return
      const node = targets[idx]
      try {
        const { done, entry } = await runSingleNodeProbe(node)
        if (done?.status === 'succeeded' && entry && entry.ms != null) {
          okCount++
        } else if (entry && (entry.label === '未测' || entry.label === '暂无数据')) {
          notProbedCount++
        } else if (entry?.cls === 'warn' || entry?.label === '探测失败') {
          probeFailCount++
        } else {
          unreachableCount++
        }
      } catch (e) {
        const timedOut = e?.code === 'timeout' || e?.status === 408
        const isProbeCtrlErr = !timedOut && (e?.status === 429 || (e?.status >= 400) || e?.code === 'network_error' || e?.name === 'AbortError' || !e?.status)
        if (isProbeCtrlErr) probeFailCount++
        else unreachableCount++
        data.manualProbes[node.id] = {
          ms: null,
          cls: isProbeCtrlErr ? 'warn' : 'bad',
          label: timedOut ? '超时' : isProbeCtrlErr ? '探测失败' : '不可用',
          reason: e?.message || '',
          kind: 'http',
          protocol: 'HTTP',
          source: '手动测速',
          at: new Date().toISOString(),
        }
      } finally {
        batchProbeDone.value += 1
        if (!batchProbeCancel.value && batchProbeDone.value < targets.length) {
          msg.value = `测速中（${batchProbeDone.value}/${targets.length}）…`
        }
      }
    }
  }

  try {
    await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()))
    await data.refreshNodes({ skipGeo: true }).catch(() => {})
    if (batchProbeCancel.value) {
      showFlash(`已停止测速（已完成 ${batchProbeDone.value}/${targets.length}）`, 'ok', 4000)
    } else if (okCount > 0) {
      const parts = []
      if (probeFailCount > 0) parts.push(`${probeFailCount} 个探测失败`)
      if (unreachableCount > 0) parts.push(`${unreachableCount} 个不可用`)
      if (notProbedCount > 0) parts.push(`${notProbedCount} 个未测`)
      const failPart = parts.length ? `，${parts.join('，')}` : ''
      showFlash(`测速完成：${okCount}/${targets.length} 可用${failPart}`, 'ok', 5000)
    } else if (probeFailCount > 0 && unreachableCount === 0) {
      const rest = notProbedCount > 0 ? `，${notProbedCount} 个未测` : ''
      showFlash(`测速异常：${probeFailCount} 个节点探测失败${rest}（请检查控制接口或稍后重试）`, 'bad', 5000)
    } else if (notProbedCount > 0 && unreachableCount === 0 && probeFailCount === 0) {
      showFlash(`测速已结束：${notProbedCount} 个节点尚未返回有效探测结果`, 'ok', 4500)
    } else {
      const parts = [`${unreachableCount} 个节点不可用`]
      if (probeFailCount > 0) parts.push(`${probeFailCount} 个探测失败`)
      if (notProbedCount > 0) parts.push(`${notProbedCount} 个未测`)
      showFlash(`测速完成：${parts.join('，')}`, 'bad', 5000)
    }
  } finally {
    busy.value = ''
    batchProbeCancel.value = false
  }
}

async function probeOne(node) {
  if (busy.value) return
  busy.value = node.id
  msg.value = `正在测速 ${node.name}…`
  msgKind.value = 'ok'
  try {
    const { done, entry } = await runSingleNodeProbe(node)
    if (done?.status !== 'succeeded') throw new Error(done?.status === 'cancelled' ? '已取消' : '未成功完成')
    await data.refreshNodes({ skipGeo: true }).catch(() => {})
    if (entry && entry.ms != null) {
      showFlash(`${node.name} 测速完成：${entry.ms} ms`, 'ok', 4500)
    } else if (entry && (entry.label === '未测' || entry.label === '暂无数据')) {
      showFlash(`${node.name}：${entry.label}`, 'ok', 4000)
    } else if (entry?.cls === 'warn' || entry?.label === '探测失败') {
      showFlash(`${node.name} 测速：${entry?.label || '探测失败'}（不代表节点不可用）`, 'bad', 4500)
    } else {
      showFlash(`${node.name} 测速：${entry?.label || '不可用'}`, 'bad', 4500)
    }
  } catch (e) {
    const timedOut = e?.code === 'timeout' || e?.status === 408
    const isProbeCtrlErr = !timedOut && (e?.status === 429 || (e?.status >= 400) || e?.code === 'network_error' || e?.name === 'AbortError' || !e?.status)
    data.manualProbes[node.id] = {
      ms: null,
      cls: isProbeCtrlErr ? 'warn' : 'bad',
      label: timedOut ? '超时' : isProbeCtrlErr ? '探测失败' : '不可用',
      reason: e?.message || '',
      kind: 'http',
      protocol: 'HTTP',
      source: '手动测速',
      at: new Date().toISOString(),
    }
    const prefix = timedOut ? '超时' : isProbeCtrlErr ? '探测失败：' + (e.message || '控制面或轮询异常') : '失败：' + (e.message || '不可用')
    showFlash(`${node.name} 测速${prefix}`, 'bad', 4500)
  } finally {
    busy.value = ''
  }
}

/* ---------------- 通用订阅源管理（对齐 honk-core /api/v1/providers） ---------------- */
function notifyDraft(text, kind = 'ok') {
  if (draftMsgTimer) clearTimeout(draftMsgTimer)
  draftMsg.value = text
  draftKind.value = kind
  draftMsgTimer = setTimeout(() => {
    if (draftMsg.value === text) draftMsg.value = ''
  }, 4500)
}

async function probeSysControlPlane() {
  const health = await sysApi.getSysHealth()
  if (!health || health.status !== 'ok') {
    sysHealth.value = null
    return false
  }
  sysHealth.value = health
  return true
}

function openSubDrawer() {
  subDrawerOpen.value = true
  if (!sysHealth.value) {
    probeSysControlPlane().catch(() => {})
  }
  data.refreshProviders().catch(() => {})
}

function closeSubDrawer() {
  subDrawerOpen.value = false
  if (route.query?.sub !== undefined) {
    const nextQuery = { ...route.query }
    delete nextQuery.sub
    router.replace({ query: nextQuery }).catch(() => {})
  }
}

function validateSubUrl(raw) {
  const s = String(raw || '').trim()
  if (!s) throw new Error('请填写订阅链接')
  let u
  try {
    u = new URL(s)
  } catch {
    throw new Error('订阅链接格式无效，请输入完整的 http:// 或 https:// 地址')
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error('仅支持 http:// 或 https:// 订阅地址')
  }
  return u
}

function deriveSubName(u) {
  const raw = String(newSubName.value || '').trim()
  if (raw) return raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32) || 'sub'
  const hostSeg = String(u.hostname || 'sub')
    .replace(/^www\./i, '')
    .split('.')[0]
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .slice(0, 24)
  const base = hostSeg || 'sub'
  const existing = new Set(remoteProviders.value.map((p) => String(p.name || '').toLowerCase()))
  if (!existing.has(base.toLowerCase())) return base
  for (let i = 2; i < 99; i++) {
    const cand = `${base}_${i}`
    if (!existing.has(cand.toLowerCase())) return cand
  }
  return `${base}_${Date.now().toString(36).slice(-4)}`
}

async function probeNewSubscription() {
  if (probingSub.value) return
  if (!sysAvailable.value) await probeSysControlPlane().catch(() => false)
  if (!sysAvailable.value) {
    notifyDraft('honkd 控制面未连接，无法执行连通性测试', 'bad')
    return
  }
  let u
  try {
    u = validateSubUrl(newSubUrl.value)
  } catch (e) {
    notifyDraft(e.message, 'bad')
    return
  }

  probingSub.value = true
  draftMsg.value = ''
  subProbeResult.value = null
  try {
    const res = await sysApi.fetchSysSubscription({
      url: u.toString(),
      timeout_sec: 15,
    })
    const userinfoRaw = res?.headers?.subscription_userinfo || ''
    const parsed = parseSubscriptionUserinfo(userinfoRaw)
    const ok = res?.status_code >= 200 && res?.status_code < 300
    subProbeResult.value = {
      ok,
      status_code: res?.status_code ?? 0,
      bytes: res?.bytes ?? 0,
      content_type: res?.content_type || '',
      parsedUserinfo: parsed,
      error: '',
      probedAt: new Date().toLocaleTimeString('zh-CN', { hour12: false }),
    }
    notifyDraft(`测试完成：HTTP ${res?.status_code ?? '—'} · ${formatByteSize(res?.bytes ?? 0)}`, ok ? 'ok' : 'bad')
  } catch (e) {
    subProbeResult.value = {
      ok: false,
      status_code: e?.status || 0,
      bytes: 0,
      content_type: '',
      parsedUserinfo: null,
      error: e?.message || '订阅地址不可达',
      probedAt: new Date().toLocaleTimeString('zh-CN', { hour12: false }),
    }
    notifyDraft('测试失败：' + (e?.message || '订阅地址不可达'), 'bad')
  } finally {
    probingSub.value = false
  }
}

async function addAndSyncSubscription() {
  if (syncingSub.value) return
  let u
  try {
    u = validateSubUrl(newSubUrl.value)
  } catch (e) {
    notifyDraft(e.message, 'bad')
    return
  }

  const subName = deriveSubName(u)
  syncingSub.value = true
  draftMsg.value = ''
  try {
    const created = await api.addProvider(subName, u.toString(), {
      cache: true,
      download_detour: newSubRoute.value || 'direct',
    })
    const provId = created?.id
    if (provId) {
      try {
        const refRes = await api.refreshProvider(provId)
        const opId = refRes?.operation_id || (refRes?.status && refRes?.id && !refRes?.kind ? refRes.id : null)
        if (opId) await api.waitOperation(opId)
      } catch (refreshErr) {
        if (refreshErr?.status !== 409) throw refreshErr
      }
    }

    for (let attempt = 0; attempt < 10; attempt++) {
      const pResp = await api.providers().catch(() => null)
      const pList = pResp?.providers || (Array.isArray(pResp) ? pResp : [])
      if (pList.length || pResp) data.providers = pList
      const cur = pList.find((p) => (provId && p.id === provId) || p.name === subName)
      if (cur?.last_error) throw new Error(cur.last_error.message || '订阅拉取失败')
      if (cur?.status === 'ok') break
      await new Promise((r) => setTimeout(r, 500))
    }

    await data.refreshNodes()
    await data.refreshProviders().catch(() => {})
    await data.syncGroupsConfig()
    await triggerDualCoreAutoSync()
    await Promise.allSettled([
      data.refreshGroups(),
      data.refreshConfig(),
      data.refreshNodes(),
      data.refreshProviders(),
      data.refreshOutbounds(),
    ])

    newSubName.value = ''
    newSubUrl.value = ''
    subProbeResult.value = null
    notifyDraft(`已接入订阅「${subName}」，节点已并入 Proxy 组并联动双核保护`, 'ok')
    showFlash(`订阅「${subName}」已接入并完成同步`, 'ok', 4500)
  } catch (e) {
    notifyDraft('接入订阅失败：' + (e.message || '请检查链接有效性或网关连通性'), 'bad')
  } finally {
    syncingSub.value = false
  }
}

async function doRefreshProvider(prov) {
  if (!prov?.id || refreshingProvId.value) return
  refreshingProvId.value = prov.id
  try {
    const res = await api.refreshProvider(prov.id)
    const opId = res?.operation_id || res?.id
    if (opId) await api.waitOperation(opId, { retryAfter: res?.retryAfter })
    await data.refreshNodes()
    await data.syncGroupsConfig()
    await triggerDualCoreAutoSync()
    await Promise.allSettled([
      data.refreshProviders(),
      data.refreshNodes(),
      data.refreshGroups(),
    ])
    notifyDraft(`订阅「${prov.name || prov.id}」已刷新并同步双核保护`, 'ok')
    showFlash(`订阅「${prov.name || prov.id}」已刷新`, 'ok', 3800)
  } catch (e) {
    notifyDraft('刷新订阅失败：' + (e.message || '未知错误'), 'bad')
  } finally {
    refreshingProvId.value = ''
  }
}

async function doDeleteProvider(prov) {
  if (!prov?.id || deletingProvId.value) return
  if (!confirm(`确认删除远程订阅源「${prov.name || prov.id}」？本地手动节点不受影响。`)) {
    return
  }
  deletingProvId.value = prov.id
  try {
    await api.deleteProvider(prov.id)
    await data.refreshNodes()
    await data.syncGroupsConfig()
    await triggerDualCoreAutoSync()
    await Promise.allSettled([
      data.refreshProviders(),
      data.refreshNodes(),
      data.refreshGroups(),
      data.refreshConfig(),
    ])
    notifyDraft(`已移除订阅源「${prov.name || prov.id}」`, 'ok')
    showFlash(`已移除订阅源「${prov.name || prov.id}」`, 'ok', 3800)
  } catch (e) {
    notifyDraft('删除订阅失败：' + (e.message || '未知错误'), 'bad')
  } finally {
    deletingProvId.value = ''
  }
}

function handleKeydown(e) {
  if (e.key === 'Escape') {
    if (editingNode.value) cancelEdit()
    else if (subDrawerOpen.value) closeSubDrawer()
  }
}

watch(
  () => route.query?.sub,
  (val) => {
    if (val === '1') {
      openSubDrawer()
    }
  },
  { immediate: true }
)

onMounted(async () => {
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', handleKeydown)
  }
  probeSysControlPlane().catch(() => {})
  data.refreshGatewayWan().catch(() => {})
  if (!data.nodes.length || !data.config || !data.providers.length) {
    await data.refreshAll()
  }
  if (data.activeNodeId && !data.nodeRoutes?.[data.activeNodeId]) {
    data.refreshNodeRoute(data.activeNodeId, false).catch(() => {})
  }
  if (route.query?.sub === '1') {
    openSubDrawer()
  }
})

onBeforeUnmount(() => {
  batchTraceCancel.value = true
  batchProbeCancel.value = true
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleKeydown)
  }
  if (msgTimer) clearTimeout(msgTimer)
  if (draftMsgTimer) clearTimeout(draftMsgTimer)
})
</script>

<template>
  <div class="nodes-page">
    <!-- 顶部页面标题与快捷操作栏 -->
    <header class="nodes-head">
      <div class="nh-title-wrap">
        <div class="nh-title-row">
          <h1 class="page-title">节点管理</h1>
          <span class="nh-count mono">{{ data.realNodes.length }}</span>
        </div>
      </div>

      <div class="nh-actions">
        <button type="button" class="nh-btn" title="返回离线航线图概览" @click="router.push('/overview')">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="9" />
            <path d="M3.6 9h16.8M3.6 15h16.8M12 3a13.5 13.5 0 0 0 0 18M12 3a13.5 13.5 0 0 1 0 18" />
          </svg>
          <span>航线图</span>
        </button>

        <button
          type="button"
          class="nh-btn"
          :class="{ 'is-active': batchTracing }"
          :disabled="!data.realNodes.length"
          title="识别全部节点骨干线路"
          @click="traceAllRoutes"
        >
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M4 17l5-5 4 4 7-9" />
            <path d="M16 7h4v4" />
          </svg>
          <span>
            {{ batchTracing ? `识别中 ${batchTraceDone}/${batchTraceTotal}（停止）` : '识别线路' }}
          </span>
        </button>

        <button
          type="button"
          class="nh-btn sub-mgr-btn"
          :class="{ 'is-active': subDrawerOpen }"
          title="管理远程节点订阅源（自动并入代理池并联动双核保护）"
          @click="openSubDrawer"
        >
          <span>订阅管理</span>
          <span v-if="subNodeCount" class="sub-mgr-count mono">{{ subNodeCount }}</span>
        </button>

        <button
          type="button"
          class="nh-btn probe-all-btn"
          :class="{ 'is-active': busy === 'probe' }"
          :disabled="!data.realNodes.length || (!!busy && busy !== 'probe')"
          :title="busy === 'probe' ? '点击停止剩余测速' : '并发测试全部节点真实延迟（单节点 4.5s 超时）'"
          @click="probeAll"
        >
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z" />
          </svg>
          <span>
            {{ busy === 'probe' ? `测速中 ${batchProbeDone}/${batchProbeTotal}（停止）` : '全部测速' }}
          </span>
        </button>

        <button type="button" class="primary nh-primary-btn" @click="showAdd = !showAdd">
          {{ showAdd ? '取消添加' : '+ 添加节点' }}
        </button>
      </div>
    </header>

    <!-- 空节点引导提示 -->
    <div v-if="showEmptyNodesGuide" class="empty-nodes-banner" role="status">
      <div class="enb-body">
        <span class="enb-dot" aria-hidden="true"></span>
        <span class="enb-text">尚未配置任何代理节点：国内与局域网流量正常直连，海外流量暂不可用。可点击右侧添加手动节点或接入远程订阅源。</span>
      </div>
      <div class="enb-actions">
        <button type="button" class="primary" @click="showAdd = true">添加节点</button>
        <button type="button" @click="openSubDrawer">导入订阅</button>
      </div>
    </div>

    <!-- 操作结果通知条（保留 .alert 兼容自动化验证） -->
    <div v-if="msg" class="alert" :class="{ ok: msgKind === 'ok' }" role="status">
      {{ msg }}
    </div>

    <!-- 添加节点折叠面板 -->
    <div v-if="showAdd" class="add-node-card">
      <div class="anc-head">
        <span class="anc-title">添加代理节点</span>
        <span class="anc-hint">支持 VMess / VLESS / Hysteria2 / Trojan / SS / TUIC / AnyTLS / Juicity / SOCKS</span>
      </div>
      <div class="anc-body">
        <input v-model="newName" placeholder="节点名称（粘贴链接可自动读取备注名）" />
        <textarea v-model="newLink" rows="3" placeholder="粘贴任意 honk-core 支持的分享链接（自动识别 REALITY / Mux / XUDP / 跳端口 / 混淆，并自动联动双核防回环）…" />
        <div v-if="parsedNewLink" class="link-detect-bar" :class="parsedNewLink.valid ? 'ok' : 'bad'">
          <template v-if="parsedNewLink.valid">
            <span class="ldb-stack mono">{{ parsedNewLink.spec.usageSummary }}</span>
            <span class="ldb-host mono">{{ parsedNewLink.parsed.host }}:{{ parsedNewLink.spec.portText }}</span>
            <span class="ldb-note">
              {{ parsedNewLink.muxAutoAligned ? '已自动对齐网关双核多路复用协议 · ' : '' }}{{ parsedNewLink.spec.capabilitiesNote }}
            </span>
          </template>
          <span v-else>暂无法识别该链接格式，请检查协议头与参数</span>
        </div>
        <div class="anc-foot" style="justify-content: space-between; align-items: center; flex-wrap: wrap;">
          <label style="display: inline-flex; align-items: center; gap: 6px; font-size: var(--fs-xs); color: var(--fg-2); cursor: pointer; user-select: none;">
            <input v-model="alignNewMux" :disabled="runtimeLinkProfile === 'de-gwd'" type="checkbox" style="width: auto; margin: 0;" />
            <span>自动对齐网关双核 Mux×8 热连接池协议（推荐）</span>
          </label>
          <div style="display: inline-flex; gap: 8px; margin-left: auto;">
            <button type="button" class="btn-cancel" @click="showAdd = false">取消</button>
            <button type="button" class="primary" :disabled="busy === 'add' || (parsedNewLink && !parsedNewLink.valid)" @click="addNode">
              {{ busy === 'add' ? '保存中…' : '保存节点' }}
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- 分组调度策略栏（单行精简） -->
    <section v-if="currentGroup" class="control-surface">
      <div class="cs-row cs-dispatch">
        <div class="gd-segment">
          <span class="gd-label">分组</span>
          <select
            v-if="manageableGroups.length > 1"
            v-model="selectedGroupId"
            class="gd-select mono"
            aria-label="切换管理分组"
          >
            <option v-for="g in manageableGroups" :key="g.id" :value="g.id">
              {{ g.name || g.id }}
            </option>
          </select>
          <span v-else class="gd-chip mono">{{ currentGroup.name || currentGroup.id }}</span>
        </div>

        <div class="gd-segment">
          <span class="gd-label">调度策略</span>
          <select
            :value="policyDraft"
            class="gd-select gd-policy-select"
            aria-label="分组调度策略"
            :disabled="policyBusy"
            @change="applyGroupPolicy($event.target.value)"
          >
            <option v-for="opt in policyOptions" :key="opt.value" :value="opt.value">
              {{ opt.label }}
            </option>
          </select>
          <span v-if="policyBusy" class="gd-saving">应用中…</span>
        </div>

        <div class="gd-segment gd-selection">
          <span
            v-if="!groupSelectionInfo.isSelector"
            class="gd-mode-pill"
            :class="groupSelectionInfo.isManual ? 'manual' : 'auto'"
          >
            {{ groupSelectionInfo.isManual ? '手动锁定' : '自动调度' }}
          </span>
          <span class="gd-sel-text mono" :title="`TCP: ${groupSelectionInfo.tcpName} / UDP: ${groupSelectionInfo.udpName}`">
            <template v-if="groupSelectionInfo.tcpName === groupSelectionInfo.udpName">
              <b>主出口</b> {{ groupSelectionInfo.tcpName }}
            </template>
            <template v-else>
              <b>TCP</b> {{ groupSelectionInfo.tcpName }}
              <span class="gd-sep">·</span>
              <b>UDP</b> {{ groupSelectionInfo.udpName }}
            </template>
          </span>
        </div>

        <div v-if="!groupSelectionInfo.isSelector && groupSelectionInfo.isManual" class="gd-actions">
          <button
            type="button"
            class="gd-clear-btn is-manual"
            :disabled="clearLockBusy || policyBusy"
            title="清除当前分组的手动锁定，恢复按策略自动调度"
            @click="releaseManualSelection"
          >
            {{ clearLockBusy ? '恢复中…' : '恢复自动调度' }}
          </button>
        </div>
      </div>
    </section>

    <!-- 节点卡片列表 -->
    <section class="nlist" aria-label="代理节点列表">
      <article
        v-for="node in data.realNodes"
        :key="node.id"
        class="nrow"
        :class="{
          active: node.id === activeId,
          home: metaOf(node)?.gold,
          traced: !!routeOf(node),
          clickable: node.id !== activeId,
        }"
        :style="rowCssVars(node)"
        :title="node.id === activeId ? '当前正在使用 ' + node.name : '点击切换主出口至 ' + node.name"
        @click="switchTo(node)"
      >
        <!-- 选中节点流光边框与斜向扫光层 -->
        <span v-if="node.id === activeId" class="active-flow-border" aria-hidden="true"></span>
        <span v-if="node.id === activeId" class="active-sheen" aria-hidden="true"></span>

        <!-- 节点离线 50m 矢量定位微缩地图 -->
        <div
          v-if="typeof metaOf(node)?.lat === 'number' && typeof metaOf(node)?.lon === 'number'"
          class="nrow-map-bg"
          aria-hidden="true"
        >
          <NodeMiniMap
            :lat="metaOf(node).lat"
            :lon="metaOf(node).lon"
            :accent="routeAccentStyleOf(node)?.core || ''"
            :active="node.id === activeId"
            :pin-x-ratio="0.62"
          />
        </div>

        <div class="nbody">
          <!-- 左区：身份、NextTrace 线路着色胶囊、地理位置与协议规格 -->
          <div class="nc-ident">
            <div class="hostrow">
              <NodeFlag :code="metaOf(node)?.flag" />
              <span class="host">{{ formatNodeDisplayName(node.name) }}</span>
              <span v-if="node.id === activeId" class="active-pill">主出口</span>
              <span v-if="metaOf(node)?.gold" class="home-pill">家宽</span>
              <span
                v-if="routeOf(node)"
                class="carrier-pill"
                :class="`tier-${routeOf(node).tier}`"
                :title="routeOf(node).pathSummary || routeOf(node).lineLabel"
              >
                <i class="cp-dot"></i>
                <span>{{ routeOf(node).carrierLabel }}</span>
                <em v-if="routeOf(node).exitCity">经{{ routeOf(node).exitCity }}</em>
              </span>
              <span v-else-if="routeLoadingOf(node)" class="carrier-pill tracing-pill">
                路由追踪中…
              </span>
            </div>

            <div class="metarow">
              <span class="iata-tag mono">{{ nodeIataOf(node).iata }}</span>
              <span class="loc">{{ metaOf(node)?.region || (data._geoInFlight ? '定位中…' : '未知地区') }}</span>
              <span class="meta-sep">·</span>
              <span class="proto" :title="protoSpecOf(node).capabilitiesNote || protoSpecOf(node).usageSummary">
                <b>{{ protoLabelOf(node) }}</b>
                <i v-if="securityTagOf(node)">{{ securityTagOf(node) }}</i>
                <i v-if="transportLabelOf(node) !== '—'">{{ transportLabelOf(node) }}</i>
                <span v-for="feat in protoSpecOf(node).featureBadges" :key="feat" class="proto-feat">{{ feat }}</span>
                <em v-if="protoSpecOf(node).portText || portOf(node) !== '—'">:{{ protoSpecOf(node).portText || portOf(node) }}</em>
              </span>
              <span class="meta-sep">·</span>
              <span class="source-lbl">{{ sourceBadgeOf(node) }}</span>
            </div>
          </div>

          <!-- 中区：延迟与流量占比 -->
          <div class="rfigs">
            <div class="fig lat-fig" :title="healthOf(node).reason || ''">
              <div class="k">{{ latencyLabelOf(node) }}</div>
              <div class="v mono" :class="healthOf(node).cls">
                {{ healthOf(node).ms == null ? healthOf(node).label : fmtMs(healthOf(node).ms) }}<span class="u" v-if="healthOf(node).ms != null">ms</span>
              </div>
              <div class="k ago" v-if="healthOf(node).at">{{ agoText(healthOf(node).at) }}</div>
            </div>

            <div class="fig quota-fig" :title="nodeTrafficInfo(node).subLabel">
              <div class="k">{{ nodeTrafficInfo(node).isSub ? '订阅流量' : '节点流量' }}</div>
              <div class="v-quota">
                <div class="q-dial">
                  <svg viewBox="0 0 22 22">
                    <circle class="track" cx="11" cy="11" r="8.5" fill="none" stroke-width="2.3" />
                    <circle
                      cx="11"
                      cy="11"
                      r="8.5"
                      fill="none"
                      stroke-width="2.3"
                      stroke-linecap="round"
                      :stroke="nodeTrafficInfo(node).color"
                      stroke-dasharray="53.41"
                      :stroke-dashoffset="(53.41 * (1 - nodeTrafficInfo(node).pct / 100)).toFixed(2)"
                    />
                  </svg>
                  <span class="pct mono">{{ nodeTrafficInfo(node).pct }}</span>
                </div>
                <span class="q-val mono">{{ nodeTrafficInfo(node).label }}</span>
              </div>
              <div class="k ago">{{ nodeTrafficInfo(node).subLabel }}</div>
            </div>
          </div>

          <!-- 右区：清晰可辨的操作按钮组 -->
          <div class="acts" @click.stop>
            <button
              type="button"
              class="swbtn"
              :class="{ on: node.id === activeId }"
              :disabled="node.id === activeId"
              :title="node.id === activeId ? '当前主出口使用中' : '切换主出口至 ' + node.name"
              @click="switchTo(node)"
            >
              <svg class="swring" viewBox="0 0 36 36">
                <circle class="swring-bg" cx="18" cy="18" r="16" />
                <circle class="swring-fg" cx="18" cy="18" r="16" />
              </svg>
              <svg class="swbtn-ico" viewBox="0 0 24 24">
                <path d="M12 3v8" />
                <path d="M6.4 6.4a8 8 0 1 0 11.2 0" />
              </svg>
            </button>

            <button
              type="button"
              class="act-btn probe-mini"
              :disabled="!!busy"
              :title="'测试 ' + node.name + ' 实时延迟'"
              @click="probeOne(node)"
            >
              {{ busy === node.id ? '测速中…' : '测速' }}
            </button>

            <template v-if="!isSubscriptionNode(node)">
              <button type="button" class="act-btn edit-btn" :disabled="!!busy" title="编辑节点配置" @click="startEdit(node)">
                编辑
              </button>
              <button type="button" class="act-btn del" :disabled="!!busy" title="删除节点" @click="remove(node)">
                删除
              </button>
            </template>
            <button
              v-else
              type="button"
              class="act-btn edit-btn"
              :disabled="!!busy"
              title="管理此节点所属远程订阅源"
              @click="openSubDrawer"
            >
              订阅
            </button>
          </div>
        </div>
      </article>
    </section>

    <!-- 编辑节点弹窗 -->
    <div v-if="editingNode" class="modal-backdrop" @click="cancelEdit">
      <div class="modal-card" @click.stop>
        <div class="card-title">编辑节点 - {{ editingNode.name }}</div>
        <div class="stack" style="margin-top: 12px; gap: 10px;">
          <div>
            <div class="field-lbl">节点名称</div>
            <input v-model="editName" placeholder="节点名，例如 hk-01" style="width: 100%; box-sizing: border-box;" />
          </div>
          <div>
            <div class="field-lbl">节点链接（支持全部 honk-core 协议与 Mux / XUDP / 跳端口 / REALITY / ECH 参数）</div>
            <textarea
              v-model="editLink"
              rows="4"
              placeholder="粘贴 vmess://、vless://、hysteria2:// (hy2://)、trojan://、ss://、tuic://、anytls://、juicity:// 或 socks5:// 链接…"
              style="width: 100%; box-sizing: border-box; font-family: monospace; font-size: var(--fs-sm);"
            />
            <div v-if="parsedEditLink" class="link-detect-bar" :class="parsedEditLink.valid ? 'ok' : 'bad'" style="margin-top: 8px;">
              <template v-if="parsedEditLink.valid">
                <span class="ldb-stack mono">{{ parsedEditLink.spec.usageSummary }}</span>
                <span class="ldb-host mono">{{ parsedEditLink.parsed.host }}:{{ parsedEditLink.spec.portText }}</span>
                <span class="ldb-note">
                  {{ parsedEditLink.muxAutoAligned ? '已自动对齐网关双核多路复用协议 · ' : '' }}{{ parsedEditLink.spec.capabilitiesNote }}
                </span>
              </template>
              <span v-else>无法识别该链接格式，请检查协议头与参数</span>
            </div>
            <label style="display: inline-flex; align-items: center; gap: 6px; margin-top: 8px; font-size: var(--fs-xs); color: var(--fg-2); cursor: pointer; user-select: none;">
              <input v-model="alignEditMux" :disabled="runtimeLinkProfile === 'de-gwd'" type="checkbox" style="width: auto; margin: 0;" />
              <span>自动对齐网关双核 Mux×8 热连接池协议</span>
            </label>
          </div>
          <div class="row" style="justify-content: flex-end; gap: 8px; margin-top: 6px;">
            <button type="button" class="btn-cancel" @click="cancelEdit">取消</button>
            <button type="button" class="primary" :disabled="busy === 'edit'" @click="saveEdit">
              {{ busy === 'edit' ? '保存中…' : '保存修改' }}
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- 通用节点订阅管理抽屉（对齐 honk-core /api/v1/providers，自动联动双核保护） -->
    <div v-if="subDrawerOpen" class="sub-drawer-backdrop" @click="closeSubDrawer"></div>
    <transition name="sub-drawer-slide">
      <aside
        v-if="subDrawerOpen"
        class="sub-drawer"
        role="dialog"
        aria-modal="true"
        aria-label="订阅管理"
      >
        <header class="sd-head">
          <div class="sd-head-main">
            <div class="sd-kicker mono">HONK · SUBSCRIPTIONS</div>
            <h2>订阅管理</h2>
            <p class="sd-sub">接入任意标准节点订阅，拉取后自动并入代理池并联动双核保护</p>
          </div>
          <button
            type="button"
            class="sd-close"
            title="关闭抽屉 (Esc)"
            aria-label="关闭抽屉"
            @click="closeSubDrawer"
          >
            <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
              <path d="M18 6L6 18M6 6l12 12" />
            </svg>
          </button>
        </header>

        <div class="sd-body">
          <!-- 1. 实时节点与协议概览（100% 来自网关实时数据） -->
          <section class="sd-card">
            <div class="sd-card-head">
              <h3>当前节点概览</h3>
              <span class="sd-chip mono">
                本地 {{ localManualNodes.length }} · 订阅 {{ subscriptionNodes.length }}
              </span>
            </div>
            <div class="sd-proto-row">
              <span v-for="item in protocolBreakdown" :key="item.label" class="sd-proto-pill mono">
                <b>{{ item.label }}</b>
                <span>{{ item.count }}</span>
              </span>
              <span v-if="!protocolBreakdown.length" class="sd-muted">暂无活跃代理节点</span>
            </div>
            <div v-if="placeholderAlert" class="sd-alert bad" role="alert">
              检测到异常占位节点「{{ placeholderAlert }}」，请检查对应订阅源额度或有效期。
            </div>
            <div v-if="draftMsg" class="sd-alert" :class="draftKind === 'bad' ? 'bad' : 'ok'" role="status">
              {{ draftMsg }}
            </div>
          </section>

          <!-- 2. 远程订阅源列表（严格排除本地 inline） -->
          <section class="sd-card">
            <div class="sd-card-head">
              <h3>远程订阅源</h3>
              <span class="sd-chip mono">{{ remoteProviders.length }}</span>
            </div>

            <div v-if="remoteProviders.length" class="sd-prov-list">
              <div v-for="p in remoteProviders" :key="p.id" class="sd-prov-item">
                <div class="sd-prov-top">
                  <div class="sd-prov-ident">
                    <span class="sd-prov-name mono">{{ p.name || p.id }}</span>
                    <span class="sd-chip mono" :class="p.last_error ? 'bad' : 'ok'">
                      {{ p.last_error ? '拉取异常' : `${p.node_count ?? 0} 节点` }}
                    </span>
                  </div>
                  <div class="sd-prov-acts">
                    <button
                      type="button"
                      class="sd-btn-sm"
                      :disabled="refreshingProvId === p.id || syncingSub"
                      @click="doRefreshProvider(p)"
                    >
                      {{ refreshingProvId === p.id ? '刷新中…' : '刷新' }}
                    </button>
                    <button
                      type="button"
                      class="sd-btn-sm danger"
                      :disabled="deletingProvId === p.id || syncingSub"
                      @click="doDeleteProvider(p)"
                    >
                      {{ deletingProvId === p.id ? '删除中…' : '删除' }}
                    </button>
                  </div>
                </div>

                <div v-if="providerUpdatedText(p)" class="sd-prov-meta mono">
                  最近同步：{{ providerUpdatedText(p) }}
                </div>
                <div v-if="p.last_error?.message" class="sd-err-line">{{ p.last_error.message }}</div>

                <div v-if="providerQuotaOf(p)" class="sd-quota">
                  <div class="sd-quota-row mono">
                    <span>
                      已用 {{ fmtQuotaBytes(providerQuotaOf(p).used) }} / {{ fmtQuotaBytes(providerQuotaOf(p).total) }} ({{ providerQuotaOf(p).percent }}%)
                    </span>
                    <span v-if="providerQuotaOf(p).expireText">到期 {{ providerQuotaOf(p).expireText }}</span>
                  </div>
                  <div class="sd-bar">
                    <div
                      class="sd-bar-fill"
                      :style="{
                        width: providerQuotaOf(p).percent + '%',
                        background: providerQuotaOf(p).percent >= 85 ? 'var(--bad)' : providerQuotaOf(p).percent >= 65 ? 'var(--warn)' : undefined,
                      }"
                    ></div>
                  </div>
                </div>
              </div>
            </div>

            <div v-else class="sd-empty">
              尚未接入远程订阅源；本地手动节点（{{ localManualNodes.length }} 个）独立保存在本地配置，接入或删除订阅均不会影响它们。
            </div>
          </section>

          <!-- 3. 添加远程订阅源 -->
          <section class="sd-card">
            <div class="sd-card-head">
              <h3>添加订阅源</h3>
              <span class="sd-muted">支持 Mihomo / V2Ray / Base64 / Sing-box</span>
            </div>

            <div class="sd-form">
              <label class="sd-field">
                <span>订阅链接</span>
                <input
                  v-model="newSubUrl"
                  type="url"
                  class="mono"
                  placeholder="https://example.com/sub/..."
                />
              </label>

              <div class="sd-form-row">
                <label class="sd-field">
                  <span>订阅名称（可选）</span>
                  <input v-model="newSubName" placeholder="留空自动按域名命名" maxlength="32" />
                </label>

                <label class="sd-field">
                  <span>拉取网络</span>
                  <select v-model="newSubRoute">
                    <option value="direct">直连拉取（推荐）</option>
                    <option value="routing">跟随网关分流</option>
                  </select>
                </label>
              </div>

              <div class="sd-form-acts">
                <button
                  type="button"
                  class="sd-btn primary"
                  :disabled="syncingSub || probingSub || !newSubUrl.trim()"
                  @click="addAndSyncSubscription"
                >
                  {{ syncingSub ? '接入并拉取中…' : '添加并拉取节点' }}
                </button>
                <button
                  type="button"
                  class="sd-btn"
                  :disabled="probingSub || syncingSub || !newSubUrl.trim()"
                  @click="probeNewSubscription"
                >
                  {{ probingSub ? '测试中…' : '测试连通' }}
                </button>
              </div>

              <div v-if="subProbeResult" class="sd-probe" :class="subProbeResult.ok ? 'ok' : 'bad'">
                <div class="sd-probe-row mono">
                  <span>HTTP {{ subProbeResult.status_code || 'ERR' }}</span>
                  <span v-if="subProbeResult.bytes">· {{ formatByteSize(subProbeResult.bytes) }}</span>
                  <span v-if="subProbeResult.parsedUserinfo">
                    · 流量 {{ fmtQuotaBytes(subProbeResult.parsedUserinfo.used) }}/{{ fmtQuotaBytes(subProbeResult.parsedUserinfo.total) }}
                  </span>
                </div>
                <div v-if="subProbeResult.error" class="sd-err-line">{{ subProbeResult.error }}</div>
              </div>
            </div>
          </section>
        </div>
      </aside>
    </transition>
  </div>
</template>

<style scoped>
.nodes-page {
  flex: 1 1 auto;
  min-height: 100%;
  overflow-y: auto;
  overflow-x: clip;
  padding: 20px 26px 48px;
  width: 100%;
  max-width: 1440px;
  margin: 0 auto;
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.nodes-page > * {
  flex: 0 0 auto;
}

.mono {
  font-family: var(--mono);
  font-variant-numeric: tabular-nums;
}

/* ---------------- 顶部标题与操作栏 ---------------- */
.nodes-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  min-height: 36px;
  gap: 14px;
  flex-wrap: wrap;
}

.nh-title-wrap {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 220px;
}

.nh-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.page-title {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  color: var(--ink);
  letter-spacing: -0.02em;
  line-height: 1.2;
}

.nh-count {
  font-size: var(--fs-xs);
  font-weight: 600;
  color: var(--ink-2);
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  padding: 1px 8px;
  border-radius: 999px;
}

.nh-sub {
  margin: 0;
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.nh-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.nh-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: 33px;
  padding: 5px 12px;
  border-radius: 9px;
  background: var(--card-bg);
  border: 1px solid var(--line);
  color: var(--ink-2);
  font-size: var(--fs-sm);
  font-weight: 500;
  box-shadow: var(--card-shadow);
}

.nh-btn:hover:not(:disabled) {
  color: var(--ink);
  border-color: color-mix(in srgb, var(--accent) 46%, var(--line));
  background: var(--btn-hover);
}

.nh-btn.is-active {
  border-color: var(--accent);
  background: var(--accent-wash);
  color: var(--ink);
}

.nh-primary-btn {
  min-height: 33px;
  padding: 5px 14px;
  border-radius: 9px;
  font-size: var(--fs-sm);
}

.sub-mgr-count {
  font-size: var(--fs-2xs);
  padding: 0 6px;
  border-radius: 999px;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
  line-height: 1.5;
}

/* ---------------- 通知与添加节点面板 ---------------- */
.alert {
  padding: 10px 14px;
  border-radius: 10px;
  font-size: var(--fs-sm);
  border: 1px solid color-mix(in srgb, var(--bad) 40%, var(--line-soft));
  background: color-mix(in srgb, var(--bad) 10%, var(--card-bg));
  color: var(--ink);
}

.alert.ok {
  border-color: color-mix(in srgb, var(--ok) 40%, var(--line-soft));
  background: color-mix(in srgb, var(--ok) 10%, var(--card-bg));
}

.add-node-card {
  padding: 16px;
  border-radius: 13px;
  background: var(--card-bg);
  border: 1px solid color-mix(in srgb, var(--accent) 40%, var(--line-soft));
  box-shadow: var(--card-shadow);
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.anc-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.anc-title {
  font-size: var(--fs-md);
  font-weight: 600;
  color: var(--ink);
}

.anc-hint {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.anc-body {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.anc-body input,
.anc-body textarea {
  width: 100%;
  box-sizing: border-box;
}

.anc-foot {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

/* ---------------- 统一分组调度与筛选控制条 ---------------- */
.control-surface {
  display: flex;
  flex-direction: column;
  border-radius: 13px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
}

.cs-row {
  display: flex;
  align-items: center;
  gap: 8px 12px;
  flex-wrap: wrap;
  padding: 10px 14px;
}

.cs-filter.has-divider {
  border-top: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 55%, transparent);
}

.gd-segment {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.gd-label {
  font-size: var(--fs-xs);
  color: var(--ink-3);
  white-space: nowrap;
}

.gd-chip {
  padding: 3px 10px;
  border-radius: 7px;
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--ink);
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
}

.gd-select {
  width: auto;
  min-width: 112px;
  padding: 5px 10px;
  font-size: var(--fs-sm);
  border-radius: 8px;
  background-color: var(--input-bg);
  color: var(--ink);
  border: 1px solid var(--line);
}

.gd-select option {
  background: var(--panel-solid);
  color: var(--ink);
}

.gd-policy-select {
  min-width: 196px;
}

.gd-saving {
  font-size: var(--fs-xs);
  color: var(--accent);
  white-space: nowrap;
}

.gd-selection {
  flex: 1 1 200px;
  overflow: hidden;
}

.gd-mode-pill {
  flex: 0 0 auto;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: var(--fs-xs);
  font-weight: 600;
  white-space: nowrap;
}

.gd-mode-pill.auto {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 14%, transparent);
  border: 1px solid color-mix(in srgb, var(--ok) 34%, transparent);
}

.gd-mode-pill.manual {
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 14%, transparent);
  border: 1px solid color-mix(in srgb, var(--warn) 36%, transparent);
}

.gd-sel-text {
  font-size: var(--fs-xs);
  color: var(--ink-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.gd-sel-text b {
  color: var(--ink-3);
  font-weight: 600;
  margin-right: 3px;
}

.gd-sep {
  margin: 0 6px;
  color: var(--ink-3);
}

.gd-actions {
  margin-left: auto;
  display: inline-flex;
  align-items: center;
}

.gd-clear-btn {
  padding: 5px 11px;
  font-size: var(--fs-xs);
  border-radius: 8px;
  white-space: nowrap;
}

.gd-clear-btn.is-manual {
  background: color-mix(in srgb, var(--warn) 14%, transparent);
  border-color: color-mix(in srgb, var(--warn) 48%, transparent);
  color: var(--warn);
  font-weight: 600;
}

.gd-clear-btn.is-subtle {
  background: transparent;
  border-color: var(--line-soft);
  color: var(--ink-3);
}

.gd-clear-btn.is-subtle:hover:not(:disabled) {
  color: var(--ink-2);
  border-color: var(--line);
  background: var(--subtle-fill);
}

.search-box {
  position: relative;
  display: flex;
  align-items: center;
  width: 280px;
  max-width: 100%;
}

.search-ico {
  position: absolute;
  left: 10px;
  color: var(--ink-3);
  pointer-events: none;
}

.search-input {
  width: 100%;
  padding: 6px 28px 6px 30px;
  border-radius: 8px;
  font-size: var(--fs-sm);
  background: var(--input-bg);
  border: 1px solid var(--line);
  color: var(--ink);
}

.search-clear {
  position: absolute;
  right: 5px;
  width: 20px;
  height: 20px;
  padding: 0;
  border: 0;
  background: transparent;
  color: var(--ink-3);
  border-radius: 50%;
  display: grid;
  place-items: center;
  font-size: 14px;
}

.filter-chips {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}

.fchip {
  padding: 4px 10px;
  font-size: var(--fs-xs);
  font-weight: 500;
  border-radius: 999px;
  border: 1px solid var(--line-soft);
  background: transparent;
  color: var(--ink-2);
}

.fchip:hover {
  background: var(--subtle-fill);
  color: var(--ink);
}

.fchip.on {
  background: var(--accent-wash);
  border-color: color-mix(in srgb, var(--accent) 46%, transparent);
  color: var(--accent);
  font-weight: 600;
}

.healthy-toggle,
.sort-wrap {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--fs-xs);
  color: var(--ink-2);
  white-space: nowrap;
  cursor: pointer;
}

.healthy-toggle input[type='checkbox'] {
  width: auto;
  accent-color: var(--accent);
}

.sort-select {
  width: auto;
  min-width: 104px;
  padding: 4px 9px;
  font-size: var(--fs-xs);
  border-radius: 7px;
  background: var(--input-bg);
  border: 1px solid var(--line);
  color: var(--ink);
}

.cs-filter .grow {
  flex: 1 1 auto;
}

.count-label {
  font-size: var(--fs-xs);
  color: var(--ink-3);
  white-space: nowrap;
}

/* ---------------- 运营商线路色标胶囊（与地图航线完全同步） ---------------- */
.carrier-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  font-family: var(--mono);
  font-size: 10.5px;
  font-weight: 600;
  line-height: 1.4;
  white-space: nowrap;
  border: 1px solid transparent;
}

.carrier-pill.clickable-pill {
  cursor: pointer;
  transition: filter 0.14s, transform 0.14s;
}

.carrier-pill.clickable-pill:hover {
  filter: brightness(1.08);
  transform: translateY(-0.5px);
}

.carrier-pill.xs {
  padding: 1px 6px;
  font-size: 9.5px;
  border-radius: 5px;
}

.carrier-pill em {
  font-style: normal;
  font-weight: 500;
  opacity: 0.82;
}

.cp-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
  flex: 0 0 auto;
}

.tracing-pill {
  background: var(--subtle-fill);
  border-color: var(--line);
  color: var(--ink-3);
}

.tier-cn2gia,
.tier-gia {
  background: rgba(251, 191, 36, 0.16);
  border-color: rgba(251, 191, 36, 0.44);
  color: #fde68a;
}

.tier-cn2gt,
.tier-gt {
  background: rgba(251, 146, 60, 0.16);
  border-color: rgba(251, 146, 60, 0.44);
  color: #fdba74;
}

.tier-cmin2 {
  background: rgba(167, 139, 250, 0.16);
  border-color: rgba(167, 139, 250, 0.44);
  color: #c4b5fd;
}

.tier-cu9929 {
  background: rgba(34, 211, 238, 0.15);
  border-color: rgba(34, 211, 238, 0.42);
  color: #67e8f9;
}

.tier-cmi {
  background: rgba(52, 211, 153, 0.15);
  border-color: rgba(52, 211, 153, 0.40);
  color: #6ee7b7;
}

.tier-cu4837 {
  background: rgba(129, 140, 248, 0.16);
  border-color: rgba(129, 140, 248, 0.42);
  color: #a5b4fc;
}

.tier-ct163,
.tier-163 {
  background: rgba(96, 165, 250, 0.15);
  border-color: rgba(96, 165, 250, 0.40);
  color: #93c5fd;
}

.tier-transit,
.tier-other {
  background: rgba(148, 163, 184, 0.14);
  border-color: rgba(148, 163, 184, 0.30);
  color: #cbd5e1;
}

html[data-theme='light'] .tier-cn2gia,
html[data-theme='light'] .tier-gia {
  background: rgba(217, 119, 6, 0.11);
  border-color: rgba(217, 119, 6, 0.36);
  color: #b45309;
}

html[data-theme='light'] .tier-cn2gt,
html[data-theme='light'] .tier-gt {
  background: rgba(234, 88, 12, 0.11);
  border-color: rgba(234, 88, 12, 0.34);
  color: #c2410c;
}

html[data-theme='light'] .tier-cmin2 {
  background: rgba(124, 58, 237, 0.10);
  border-color: rgba(124, 58, 237, 0.32);
  color: #6d28d9;
}

html[data-theme='light'] .tier-cu9929 {
  background: rgba(8, 145, 178, 0.10);
  border-color: rgba(8, 145, 178, 0.32);
  color: #0e7490;
}

html[data-theme='light'] .tier-cmi {
  background: rgba(5, 150, 105, 0.10);
  border-color: rgba(5, 150, 105, 0.32);
  color: #047857;
}

html[data-theme='light'] .tier-cu4837 {
  background: rgba(79, 70, 229, 0.10);
  border-color: rgba(79, 70, 229, 0.32);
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
  background: rgba(71, 85, 105, 0.08);
  border-color: rgba(71, 85, 105, 0.24);
  color: #475569;
}

/* ---------------- 改造后的现代化节点卡片列表（内置离线矢量地图 + 选中流光） ---------------- */
.nlist {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.nrow {
  position: relative;
  min-height: 78px;
  border: 1px solid var(--line-soft);
  border-radius: 13px;
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
  isolation: isolate;
  transition: border-color 0.18s ease, box-shadow 0.2s ease, background 0.18s ease;
}

.nrow.clickable {
  cursor: pointer;
}

.nrow::before {
  content: '';
  position: absolute;
  left: 0;
  top: 0;
  bottom: 0;
  width: 3.5px;
  background: var(--node-accent, transparent);
  opacity: 0.78;
  z-index: 5;
  transition: opacity 0.16s ease, width 0.16s ease;
}

.nrow:hover {
  border-color: var(--node-border, color-mix(in srgb, var(--accent) 44%, var(--line)));
  box-shadow: 0 6px 22px rgba(0, 0, 0, 0.2);
}

html[data-theme='light'] .nrow:hover {
  box-shadow: 0 6px 20px rgba(15, 23, 42, 0.08), 0 1px 3px rgba(15, 23, 42, 0.04);
}

.nrow.active {
  border-color: var(--node-border, color-mix(in srgb, var(--accent) 52%, var(--line)));
  background: linear-gradient(
    105deg,
    var(--node-wash, color-mix(in srgb, var(--accent) 10%, transparent)) 0%,
    var(--card-bg) 48%
  );
  box-shadow:
    0 0 0 1px color-mix(in srgb, var(--node-accent, var(--accent)) 28%, transparent),
    0 8px 26px -6px color-mix(in srgb, var(--node-accent, var(--accent)) 32%, transparent);
}

html[data-theme='light'] .nrow.active {
  box-shadow:
    0 0 0 1px color-mix(in srgb, var(--node-accent, var(--accent)) 30%, transparent),
    0 10px 26px -8px color-mix(in srgb, var(--node-accent, var(--accent)) 28%, transparent);
}

.nrow.active::before {
  background: linear-gradient(
    180deg,
    color-mix(in srgb, var(--node-accent, var(--accent)) 75%, #ffffff),
    var(--node-accent, var(--accent)),
    color-mix(in srgb, var(--node-accent, var(--accent)) 65%, #ffffff)
  );
  opacity: 1;
  width: 4px;
  box-shadow: 0 0 12px color-mix(in srgb, var(--node-accent, var(--accent)) 65%, transparent);
}

/* 选中节点流光边框（旋转锥形高光环） */
.active-flow-border {
  position: absolute;
  inset: 0;
  border-radius: inherit;
  padding: 1.8px;
  pointer-events: none;
  z-index: 6;
  background: conic-gradient(
    from var(--flow-angle),
    transparent 0deg,
    transparent 215deg,
    color-mix(in srgb, var(--node-accent, var(--accent)) 40%, transparent) 260deg,
    var(--node-accent, var(--accent)) 312deg,
    rgba(255, 255, 255, 0.95) 338deg,
    var(--node-accent, var(--accent)) 352deg,
    transparent 360deg
  );
  -webkit-mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0);
  -webkit-mask-composite: xor;
  mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0);
  mask-composite: exclude;
  animation: honkFlowBorderSpin 3.6s linear infinite;
}

/* 选中节点斜向扫光流光带 */
.active-sheen {
  position: absolute;
  inset: 0;
  pointer-events: none;
  z-index: 2;
  overflow: hidden;
  border-radius: inherit;
}

.active-sheen::after {
  content: '';
  position: absolute;
  top: -30%;
  bottom: -30%;
  left: -45%;
  width: 38%;
  background: linear-gradient(
    105deg,
    transparent 0%,
    color-mix(in srgb, var(--node-accent, var(--accent)) 14%, transparent) 38%,
    rgba(255, 255, 255, 0.16) 50%,
    color-mix(in srgb, var(--node-accent, var(--accent)) 14%, transparent) 62%,
    transparent 100%
  );
  transform: skewX(-18deg) translateX(0);
  animation: honkActiveSheen 4.4s ease-in-out infinite;
}

html[data-theme='light'] .active-sheen::after {
  background: linear-gradient(
    105deg,
    transparent 0%,
    color-mix(in srgb, var(--node-accent, var(--accent)) 13%, transparent) 38%,
    rgba(255, 255, 255, 0.52) 50%,
    color-mix(in srgb, var(--node-accent, var(--accent)) 13%, transparent) 62%,
    transparent 100%
  );
}

/* 节点内离线矢量微缩地图层（居中铺展于节点名与遥测区之间，左右柔羽化过渡） */
.nrow-map-bg {
  position: absolute;
  top: 0;
  bottom: 0;
  left: 20%;
  right: 26%;
  z-index: 1;
  pointer-events: none;
  opacity: 0.9;
  -webkit-mask-image: linear-gradient(
    90deg,
    transparent 0%,
    rgba(0, 0, 0, 0.5) 18%,
    #000 36%,
    #000 76%,
    rgba(0, 0, 0, 0.4) 92%,
    transparent 100%
  );
  mask-image: linear-gradient(
    90deg,
    transparent 0%,
    rgba(0, 0, 0, 0.5) 18%,
    #000 36%,
    #000 76%,
    rgba(0, 0, 0, 0.4) 92%,
    transparent 100%
  );
  transition: opacity 0.2s ease;
}

.nrow:hover .nrow-map-bg,
.nrow.active .nrow-map-bg {
  opacity: 0.98;
}

.nbody {
  position: relative;
  z-index: 3;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 13px 16px 13px 18px;
}

.nc-ident {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
  flex: 1 1 320px;
}

.hostrow {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.host {
  font-size: 15px;
  font-weight: 650;
  color: var(--ink);
  letter-spacing: -0.01em;
  line-height: 1.25;
}

.active-pill {
  font-size: 10.5px;
  font-weight: 650;
  padding: 1px 8px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--ok) 15%, transparent);
  border: 1px solid color-mix(in srgb, var(--ok) 40%, transparent);
  color: var(--ok);
}

.home-pill {
  font-size: 10.5px;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--gold) 14%, transparent);
  border: 1px solid color-mix(in srgb, var(--gold) 40%, transparent);
  color: var(--gold-ink);
}

.metarow {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
  font-size: var(--fs-xs);
  color: var(--ink-2);
}

.iata-tag {
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.04em;
  padding: 1px 6px;
  border-radius: 5px;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  color: var(--ink);
}

.loc {
  color: var(--ink-2);
}

.meta-sep {
  color: var(--ink-3);
  opacity: 0.45;
}

.proto {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
  max-width: 100%;
  min-width: 0;
  font-size: 10.5px;
  line-height: 1.45;
  font-family: var(--mono);
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid var(--line-soft);
  background: var(--subtle-fill);
  color: var(--ink-2);
}

.proto b {
  color: var(--accent);
  font-weight: 650;
}

.proto i,
.proto em {
  font-style: normal;
  color: var(--ink-3);
}

.proto-feat {
  padding: 0 4px;
  border-radius: 4px;
  font-size: 10px;
  font-weight: 600;
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 12%, transparent);
}

.link-detect-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  padding: 7px 11px;
  border-radius: 8px;
  font-size: var(--fs-xs);
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.link-detect-bar.ok {
  border-color: color-mix(in srgb, var(--ok) 35%, var(--line-soft));
  background: color-mix(in srgb, var(--ok) 7%, var(--sunk));
}
.link-detect-bar.bad {
  border-color: color-mix(in srgb, var(--bad) 40%, var(--line-soft));
  color: var(--bad);
}
.ldb-stack {
  font-weight: 650;
  color: var(--accent);
}
.ldb-host {
  color: var(--ink-2);
}
.ldb-note {
  color: var(--ink-3);
}

.source-lbl {
  color: var(--ink-3);
  font-size: var(--fs-xs);
}

/* 中区遥测列（半透明磨砂，浮于微缩地图右缘之上始终清晰） */
.rfigs {
  display: flex;
  align-items: center;
  gap: 0;
  flex: 0 0 auto;
  padding: 6px 12px;
  border-radius: 10px;
  background: color-mix(in srgb, var(--surface) 84%, transparent);
  backdrop-filter: blur(8px);
  -webkit-backdrop-filter: blur(8px);
  border: 1px solid var(--line-soft);
}

.fig {
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 2px;
  min-width: 78px;
}

.fig + .fig {
  margin-left: 14px;
  padding-left: 14px;
  border-left: 1px solid var(--line-soft);
}

.lat-fig {
  min-width: 84px;
}

.fig.quota-fig {
  min-width: 112px;
}

.fig .k {
  font-size: 10.5px;
  color: var(--ink-3);
  line-height: 1.2;
  white-space: nowrap;
}

.fig .v {
  font-size: 14px;
  font-weight: 650;
  color: var(--ink);
  line-height: 1.25;
}

.fig .v.small {
  font-size: var(--fs-xs);
  font-weight: 600;
  color: var(--ink-2);
}

.fig .v.ok { color: var(--ok); }
.fig .v.warn { color: var(--warn); }
.fig .v.bad { color: var(--bad); }

.fig .u {
  font-size: 10.5px;
  margin-left: 2px;
  opacity: 0.7;
  font-weight: 500;
}

.fig .k.ago {
  font-size: 10px;
  opacity: 0.78;
}

.v-quota {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 24px;
}

.v-quota .q-dial {
  position: relative;
  width: 24px;
  height: 24px;
  flex: 0 0 auto;
}

.v-quota .q-dial svg {
  transform: rotate(-90deg);
  display: block;
  width: 100%;
  height: 100%;
}

.v-quota .q-dial .track {
  stroke: var(--line-soft);
}

.v-quota .q-dial .pct {
  position: absolute;
  inset: 0;
  display: grid;
  place-items: center;
  font-size: 7.5px;
  font-weight: 700;
  letter-spacing: -0.04em;
  color: var(--ink-2);
}

.v-quota .q-val {
  font-size: var(--fs-xs);
  font-weight: 600;
  color: var(--ink-2);
  white-space: nowrap;
}

/* 右区操作按钮（始终高对比清晰可读） */
.acts {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: 0 0 auto;
}

.swbtn {
  position: relative;
  width: 34px;
  height: 34px;
  border-radius: 50%;
  padding: 0;
  cursor: pointer;
  display: grid;
  place-items: center;
  color: var(--ink-2);
  background: transparent;
  border: 0;
  flex: 0 0 auto;
}

.swbtn::before {
  content: '';
  position: absolute;
  inset: 0;
  border-radius: 50%;
  border: 1.2px solid var(--line);
  background: var(--subtle-fill);
  transition: border-color 0.16s, background 0.16s;
}

.swbtn:hover:not(:disabled) {
  color: var(--accent);
}

.swbtn:hover:not(:disabled)::before {
  border-color: var(--accent);
  background: var(--accent-wash);
}

.swbtn:disabled {
  cursor: default;
  opacity: 1;
}

.swring {
  position: absolute;
  inset: 0;
  width: 34px;
  height: 34px;
  transform: rotate(-90deg);
}

.swring-bg {
  fill: none;
  stroke: transparent;
  stroke-width: 1.8;
}

.swring-fg {
  fill: none;
  stroke: var(--node-accent, var(--accent));
  stroke-width: 1.8;
  stroke-linecap: round;
  stroke-dasharray: 100.53;
  stroke-dashoffset: 100.53;
  transition: stroke-dashoffset 0.2s cubic-bezier(0.16, 1, 0.3, 1);
}

.swbtn-ico {
  position: relative;
  width: 14px;
  height: 14px;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.9;
  stroke-linecap: round;
}

.swbtn.on {
  color: var(--node-accent, var(--accent));
}

.swbtn.on::before {
  background: var(--node-wash, var(--accent-wash));
  border-color: transparent;
}

.swbtn.on .swring-fg {
  stroke-dashoffset: 0;
}

.act-btn {
  padding: 5px 9px;
  font-size: var(--fs-xs);
  font-weight: 500;
  border-radius: 7px;
  border: 1px solid var(--line);
  background: var(--btn-bg);
  color: var(--ink-2);
  white-space: nowrap;
}

.act-btn:hover:not(:disabled) {
  border-color: color-mix(in srgb, var(--accent) 52%, var(--line));
  background: var(--accent-wash);
  color: var(--ink);
}

.act-btn.route-mini:hover:not(:disabled) {
  border-color: var(--node-border, var(--accent));
  color: var(--ink);
}

.act-btn.del:hover:not(:disabled) {
  border-color: var(--bad);
  background: color-mix(in srgb, var(--bad) 12%, transparent);
  color: var(--bad);
}

.empty-filter-state {
  padding: 36px 16px;
  text-align: center;
  border-radius: 13px;
  border: 1px dashed var(--line);
  color: var(--ink-3);
  font-size: var(--fs-sm);
}

/* ---------------- 编辑弹窗与空状态提示 ---------------- */
.modal-backdrop {
  position: fixed;
  inset: 0;
  background: var(--modal-mask);
  backdrop-filter: blur(4px);
  z-index: 1000;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}

.modal-card {
  width: 100%;
  max-width: 520px;
  background: var(--panel-solid);
  border: 1px solid var(--line);
  border-radius: 14px;
  padding: 22px;
  box-shadow: var(--shadow-elevated);
}

.field-lbl {
  font-size: var(--fs-sm);
  color: var(--ink-2);
  margin-bottom: 5px;
}

.btn-cancel {
  background: var(--btn-bg);
  border: 1px solid var(--line);
  color: var(--ink-2);
  border-radius: 8px;
  padding: 6px 14px;
  font-size: var(--fs-sm);
  cursor: pointer;
}

.btn-cancel:hover {
  background: var(--btn-hover);
  color: var(--ink);
}

.empty-nodes-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 15px;
  border-radius: 12px;
  background: color-mix(in srgb, var(--warn) 10%, var(--card-bg));
  border: 1px solid color-mix(in srgb, var(--warn) 44%, var(--line-soft));
  box-shadow: var(--card-shadow);
  color: var(--ink);
  font-size: var(--fs-sm);
}

.enb-body {
  display: flex;
  align-items: center;
  gap: 9px;
  flex: 1 1 300px;
  min-width: 0;
}

.enb-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex: 0 0 auto;
  background: var(--warn);
  box-shadow: 0 0 8px color-mix(in srgb, var(--warn) 70%, transparent);
}

.enb-text {
  line-height: 1.45;
}

.enb-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

/* ---------------- 通用节点订阅管理抽屉 ---------------- */
.sub-drawer-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(8, 10, 12, 0.52);
  backdrop-filter: blur(2px);
  z-index: 940;
}

.sub-drawer {
  position: fixed;
  top: 12px;
  right: 12px;
  bottom: 12px;
  width: 470px;
  max-width: calc(100vw - 24px);
  z-index: 950;
  display: flex;
  flex-direction: column;
  background: var(--panel-solid, var(--card-bg));
  border: 1px solid var(--line-soft);
  border-radius: 15px;
  box-shadow: var(--shadow-elevated);
  overflow: hidden;
}

.sd-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 16px 18px;
  border-bottom: 1px solid var(--line-soft);
}
.sd-head-main { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.sd-kicker { font-size: var(--fs-2xs); color: var(--accent); letter-spacing: 0.06em; font-weight: 650; }
.sd-head h2 { margin: 0; font-size: var(--fs-lg); font-weight: 700; color: var(--ink); }
.sd-sub { margin: 0; font-size: var(--fs-xs); color: var(--ink-3); }
.sd-close {
  width: 30px;
  height: 30px;
  display: grid;
  place-items: center;
  border-radius: 8px;
  padding: 0;
  flex: 0 0 auto;
}

.sd-body {
  flex: 1 1 auto;
  overflow-y: auto;
  padding: 14px 16px 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.sd-card {
  border-radius: 12px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  padding: 13px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.sd-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.sd-card-head h3 { margin: 0; font-size: var(--fs-sm); font-weight: 650; color: var(--ink); }
.sd-muted { font-size: var(--fs-xs); color: var(--ink-3); }

.sd-chip {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  border: 1px solid var(--line-soft);
  background: var(--subtle-fill);
  color: var(--ink-2);
}
.sd-chip.ok { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 35%, var(--line-soft)); background: color-mix(in srgb, var(--ok) 10%, transparent); }
.sd-chip.bad { color: var(--bad); border-color: color-mix(in srgb, var(--bad) 35%, var(--line-soft)); background: color-mix(in srgb, var(--bad) 10%, transparent); }

.sd-proto-row { display: flex; flex-wrap: wrap; gap: 6px; }
.sd-proto-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: 7px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  font-size: var(--fs-xs);
  color: var(--ink-2);
}
.sd-proto-pill b { color: var(--accent); font-weight: 650; }

.sd-alert {
  padding: 8px 10px;
  border-radius: 8px;
  font-size: var(--fs-xs);
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.sd-alert.ok { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 35%, var(--line-soft)); background: color-mix(in srgb, var(--ok) 8%, transparent); }
.sd-alert.bad { color: var(--bad); border-color: color-mix(in srgb, var(--bad) 35%, var(--line-soft)); background: color-mix(in srgb, var(--bad) 8%, transparent); }

.sd-prov-list { display: flex; flex-direction: column; gap: 8px; }
.sd-prov-item {
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.sd-prov-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.sd-prov-ident, .sd-prov-acts { display: flex; align-items: center; gap: 6px; min-width: 0; }
.sd-prov-name { font-size: var(--fs-sm); font-weight: 650; color: var(--ink); overflow: hidden; text-overflow: ellipsis; }
.sd-prov-meta { font-size: 11px; color: var(--ink-3); }
.sd-err-line { font-size: var(--fs-xs); color: var(--bad); }

.sd-quota { display: flex; flex-direction: column; gap: 5px; }
.sd-quota-row { display: flex; justify-content: space-between; gap: 8px; font-size: 11px; color: var(--ink-2); flex-wrap: wrap; }
.sd-bar { height: 5px; border-radius: 999px; background: var(--line-soft); overflow: hidden; }
.sd-bar-fill { height: 100%; border-radius: 999px; background: var(--accent); transition: width 0.25s; }

.sd-empty {
  padding: 12px;
  border-radius: 9px;
  border: 1px dashed var(--line);
  background: var(--sunk);
  font-size: var(--fs-xs);
  color: var(--ink-3);
  line-height: 1.5;
}

.sd-form { display: flex; flex-direction: column; gap: 10px; }
.sd-form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.sd-field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.sd-field span { font-size: var(--fs-xs); color: var(--ink-2); font-weight: 550; }
.sd-form-acts { display: flex; align-items: center; gap: 8px; }
.sd-btn { padding: 7px 14px; border-radius: 8px; font-size: var(--fs-sm); }
.sd-btn-sm { padding: 3px 9px; border-radius: 7px; font-size: var(--fs-xs); }

.sd-probe {
  padding: 8px 10px;
  border-radius: 8px;
  font-size: var(--fs-xs);
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.sd-probe.ok { border-color: color-mix(in srgb, var(--ok) 35%, var(--line-soft)); color: var(--ink-2); }
.sd-probe.bad { border-color: color-mix(in srgb, var(--bad) 40%, var(--line-soft)); }
.sd-probe-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

.sub-drawer-slide-enter-active,
.sub-drawer-slide-leave-active {
  transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.18s ease;
}
.sub-drawer-slide-enter-from,
.sub-drawer-slide-leave-to {
  transform: translateX(calc(100% + 16px));
  opacity: 0.4;
}

/* ---------------- 平板与窄桌面响应式（绝不隐藏延迟等核心遥测） ---------------- */
@media (max-width: 1120px) {
  .nrow-map-bg {
    left: 0;
    right: 0;
    opacity: 0.34;
    -webkit-mask-image: linear-gradient(180deg, rgba(0, 0, 0, 0.55) 0%, rgba(0, 0, 0, 0.14) 100%);
    mask-image: linear-gradient(180deg, rgba(0, 0, 0, 0.55) 0%, rgba(0, 0, 0, 0.14) 100%);
  }

  .nbody {
    flex-wrap: wrap;
    row-gap: 10px;
  }

  .nc-ident {
    flex: 1 1 100%;
  }

  .rfigs {
    flex: 1 1 auto;
  }
}

@media (prefers-reduced-motion: reduce) {
  .active-flow-border,
  .active-sheen::after {
    animation: none;
  }
}

@media (max-width: 768px) {
  .nodes-page {
    padding: 14px 14px calc(78px + env(safe-area-inset-bottom));
    gap: 12px;
  }

  .nodes-head {
    flex-direction: column;
    align-items: stretch;
  }

  .nh-actions {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .nh-actions .nh-primary-btn {
    grid-column: 1 / -1;
    width: 100%;
  }

  .nh-btn,
  .nh-primary-btn {
    width: 100%;
    min-height: 38px;
  }

  .cs-row {
    padding: 10px 12px;
    gap: 9px;
  }

  .gd-segment {
    width: 100%;
    flex-wrap: wrap;
  }

  .gd-select,
  .gd-policy-select {
    flex: 1;
    min-width: 0;
    min-height: 38px;
    font-size: var(--fs-md);
  }

  .gd-actions {
    width: 100%;
    margin-left: 0;
  }

  .gd-clear-btn {
    width: 100%;
    min-height: 38px;
  }

  .search-box {
    width: 100%;
    flex: 1 0 100%;
  }

  .search-input {
    min-height: 38px;
    font-size: 16px;
  }

  .cs-filter .grow {
    display: none;
  }

  .count-label {
    margin-left: auto;
  }

  .nbody {
    padding: 12px 13px 12px 15px;
    gap: 10px;
  }

  .nc-ident {
    min-width: 0;
    width: 100%;
  }

  .hostrow {
    gap: 6px;
    flex-wrap: wrap;
  }

  .metarow {
    gap: 5px 6px;
    align-items: center;
  }

  .meta-sep {
    display: none;
  }

  .proto {
    flex: 0 1 100%;
    width: fit-content;
    max-width: 100%;
    padding: 3px 8px;
    gap: 3px 5px;
    font-size: 11px;
  }

  .proto-feat {
    padding: 1px 5px;
    font-size: 10px;
  }

  .source-lbl {
    font-size: 10.5px;
    color: var(--ink-3);
  }

  .anc-head {
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
  }

  .anc-hint {
    line-height: 1.45;
  }

  .link-detect-bar {
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
    word-break: break-word;
  }

  .ldb-host {
    word-break: break-all;
  }

  .rfigs {
    width: 100%;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
    padding: 8px 10px;
  }

  .fig,
  .lat-fig,
  .fig.quota-fig {
    min-width: 0;
  }

  .fig + .fig {
    margin-left: 0;
    padding-left: 8px;
  }

  .acts {
    width: 100%;
    flex-wrap: wrap;
    gap: 7px;
  }

  .act-btn {
    flex: 1 1 auto;
    min-height: 36px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .st-drawer.hp-drawer.sub-drawer {
    top: 8px;
    right: 8px;
    bottom: 8px;
    left: 8px;
    width: auto;
    max-width: 100vw;
    border-radius: 12px;
  }

  .st-input {
    font-size: 16px;
    min-height: 40px;
  }
}
</style>

<style>
@property --flow-angle {
  syntax: '<angle>';
  inherits: false;
  initial-value: 0deg;
}

@keyframes honkFlowBorderSpin {
  0% {
    --flow-angle: 0deg;
  }
  100% {
    --flow-angle: 360deg;
  }
}

@keyframes honkActiveSheen {
  0% {
    transform: skewX(-18deg) translateX(0);
    opacity: 0;
  }
  12% {
    opacity: 1;
  }
  42% {
    transform: skewX(-18deg) translateX(460%);
    opacity: 1;
  }
  52%,
  100% {
    transform: skewX(-18deg) translateX(460%);
    opacity: 0;
  }
}
</style>
