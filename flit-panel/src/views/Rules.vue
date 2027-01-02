<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useDataStore, groupTagForNode } from '../store'
import * as api from '../api/honk'
import * as sysApi from '../api/sys'
import { getLanDevices, getLanDevicesSnapshot, saveLanDeviceAlias } from '../api/trace'
import { formatNodeDisplayName, nodePresentation } from '../nodePresentation'
import { classifyConnectionEgress, extractClientIp, toNum } from '../topologyModel'
import {
  buildAppSpotlight,
  buildBidirectionalImpulseBars,
  buildSparklinePaths,
  computeAppOccupancy,
  formatCompactBytes,
  formatCompactRate,
  formatRate,
  sampleAppWaves,
  shouldShowIpMeta,
} from '../appTelemetry'
import ServiceIcon from '../components/ServiceIcon.vue'
import DeviceBrandIcon from '../components/DeviceBrandIcon.vue'
import DeviceServiceDrawer from '../components/DeviceServiceDrawer.vue'
import {
  BUILTIN_OUTBOUNDS,
  granularServices,
  parseDeviceRule,
  deviceRuleId,
  isValidMac,
  isValidIp,
  isRejectOutbound,
  formatRejectOutboundLabel,
  parseRoutingDae as parseRoutingDaeContent,
  generateRoutingDae as generateRoutingDaeContent,
  normalizeDeviceTarget,
  extractDeviceCustomRules,
  updateDeviceService,
  updateDeviceServiceBatch,
  updateDeviceCustomRule,
  isAutoDeviceIpLabel,
  resolveDeviceDisplayName,
  dedupeOutboundOptions,
  isTopProtectionRule,
  isPreservedProtectionRule,
  enforceProtectionRuleOrder,
  waitForSave,
} from '../serviceRouting'

const route = useRoute()
const router = useRouter()
const data = useDataStore()

const STASH_DEVICE_RULES_KEY = 'honk_stashed_device_rules_v1'

/* ===================== 页面模式与通知 ===================== */
const showTestModal = ref(route.query?.explain === '1')
const refreshing = ref(false)
const busy = ref('')
const msg = ref('')
const msgKind = ref('ok')
let msgTimer = null

function showFlash(text, kind = 'ok', durationMs = 3000) {
  if (msgTimer) clearTimeout(msgTimer)
  msg.value = text
  msgKind.value = kind
  if (kind === 'ok' && durationMs > 0) {
    msgTimer = setTimeout(() => {
      if (msg.value === text) msg.value = ''
    }, durationMs)
  }
}

watch(
  () => [route.query?.tab, route.query?.explain],
  ([t, ex]) => {
    if (t === 'dns') {
      router.replace('/settings')
      return
    }
    if (ex === '1' || ex === 'true') {
      showTestModal.value = true
    }
  },
  { immediate: true }
)

/* ===================== 30-routing.dae 解析与双核保护 ===================== */
const routingSource = computed(
  () => data.config?.sources?.find((s) => s.path?.includes('30-routing.dae')) || null
)

function resolveDefaultProxyOutbound() {
  const names = []
  for (const g of data.groups || []) {
    const name = typeof g === 'string' ? g.trim() : String(g?.name || g?.id || '').trim()
    if (name && !BUILTIN_OUTBOUNDS.has(name.toLowerCase()) && !names.includes(name)) {
      names.push(name)
    }
  }
  if (names.includes('Proxy')) return 'Proxy'
  const ci = names.find((n) => n.toLowerCase() === 'proxy')
  return ci || names[0] || 'Proxy'
}

const defaultProxyOutbound = computed(() => resolveDefaultProxyOutbound())

function normalizeRuleExpr(expr) {
  return String(expr || '').replace(/\s+/g, '').toLowerCase()
}

function parseRoutingDae(text) {
  return parseRoutingDaeContent(text, resolveDefaultProxyOutbound())
}

function generateRoutingDae(rules, fallback = resolveDefaultProxyOutbound(), header = '') {
  return generateRoutingDaeContent(rules, fallback, header)
}

const parsedRouting = computed(() => parseRoutingDae(routingSource.value?.content))

/* ===================== 路由主模式切换（无损保留双核保护与设备规则） ===================== */
const currentMode = computed(() => {
  const { rules, fallback } = parsedRouting.value
  const hasCnDirect = rules.some((r) => r.expr.includes('geoip:cn') || r.expr.includes('geosite:cn'))
  if (fallback === 'direct' && !hasCnDirect) return 'direct'
  if (!hasCnDirect && (fallback === defaultProxyOutbound.value || fallback === 'Proxy')) return 'proxy'
  return 'rule'
})

const modes = [
  { key: 'rule', name: '规则分流' },
  { key: 'direct', name: '全部直连' },
  { key: 'proxy', name: '全局代理' },
]

function stashDeviceRules(rules) {
  try {
    if (rules.length) localStorage.setItem(STASH_DEVICE_RULES_KEY, JSON.stringify(rules))
  } catch {}
}

function popStashedDeviceRules() {
  try {
    const raw = localStorage.getItem(STASH_DEVICE_RULES_KEY)
    if (!raw) return []
    localStorage.removeItem(STASH_DEVICE_RULES_KEY)
    const arr = JSON.parse(raw)
    return Array.isArray(arr) ? arr.filter((r) => r && r.expr && r.outbound) : []
  } catch {
    return []
  }
}

function partitionRulesForModeSwitch(existingRules, { ensureQuicDirect = false } = {}) {
  const topProt = []
  const bottomProt = []
  const deviceRules = []
  const seen = new Set()

  const pushUnique = (list, rule) => {
    const k = normalizeRuleExpr(rule.expr)
    if (!k || seen.has(k)) return
    seen.add(k)
    list.push({ ...rule })
  }

  for (const r of existingRules) {
    if (isTopProtectionRule(r)) {
      pushUnique(topProt, r)
    } else if (parseDeviceRule(r.expr)) {
      deviceRules.push({ ...r })
    } else if (isPreservedProtectionRule(r)) {
      pushUnique(bottomProt, r)
    }
  }

  if (!topProt.some((r) => /pname\([^)]*\bnexttrace\b/i.test(r.expr))) {
    pushUnique(topProt, { expr: 'pname(nexttrace)', outbound: 'direct', must: true })
  }
  if (!topProt.some((r) => normalizeRuleExpr(r.expr) === 'dip(geoip:private)')) {
    pushUnique(topProt, { expr: 'dip(geoip:private)', outbound: 'direct', must: true })
  }
  if (
    ensureQuicDirect &&
    !topProt.some((r) => /l4proto\(\s*udp\s*\)/i.test(r.expr) && /dport\(\s*443\s*\)/i.test(r.expr))
  ) {
    pushUnique(topProt, { expr: 'l4proto(udp) && dport(443)', outbound: 'direct', must: true })
  }

  return { topProt, bottomProt, deviceRules }
}

async function switchMode(modeKey) {
  if (busy.value || currentMode.value === modeKey || !routingSource.value) return
  const cur = parseRoutingDae(routingSource.value.content)
  const { topProt, bottomProt, deviceRules } = partitionRulesForModeSwitch(cur.rules, {
    ensureQuicDirect: modeKey === 'rule',
  })

  let nextDeviceRules = deviceRules
  if (modeKey === 'direct' && deviceRules.length > 0) {
    if (
      !confirm(
        `切换为「全部直连」将暂存当前 ${deviceRules.length} 条设备专属分流规则（切回「规则分流」时自动恢复），确认继续？`
      )
    ) {
      return
    }
    stashDeviceRules(deviceRules)
    nextDeviceRules = []
  } else if (modeKey !== 'direct' && deviceRules.length === 0) {
    nextDeviceRules = popStashedDeviceRules()
  }

  busy.value = 'mode_' + modeKey
  msg.value = ''
  try {
    const defaultProxy = resolveDefaultProxyOutbound()
    let nextRules = []
    let nextFallback = defaultProxy
    if (modeKey === 'direct') {
      nextRules = [...topProt, ...bottomProt]
      nextFallback = 'direct'
    } else if (modeKey === 'proxy') {
      nextRules = [...topProt, ...nextDeviceRules, ...bottomProt]
      nextFallback = defaultProxy
    } else {
      nextRules = [
        ...topProt,
        ...nextDeviceRules,
        ...bottomProt,
        { expr: 'dip(geoip:cn)', outbound: 'direct', must: false },
      ]
      nextFallback = defaultProxy
    }

    const newContent = generateRoutingDae(
      enforceProtectionRuleOrder(nextRules, { tagCounts: geodataTags.value }),
      nextFallback,
      cur.header
    )
    await validateRoutingContent(newContent)
    const res = await api.writeConfigSource(routingSource.value.id, newContent, '*')
    await waitForSave(res, api.waitOperation)
    const flushed = await data.flushConnections({ all: true })
    await Promise.all([data.refreshConfig(), data.refreshRules()])
    const restoredHint =
      modeKey !== 'direct' && deviceRules.length === 0 && nextDeviceRules.length > 0
        ? `（已自动恢复 ${nextDeviceRules.length} 条设备规则）`
        : ''
    const cutHint = flushed.closed > 0 ? ` · 秒切断开 ${flushed.closed} 条旧连接` : ''
    showFlash(`已切换为「${modes.find((m) => m.key === modeKey)?.name}」${restoredHint}${cutHint}`, 'ok', 3200)
  } catch (e) {
    showFlash('切换模式失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

/* ===================== 出口选项与格式化 ===================== */
const nodeOnlyOptions = computed(() => {
  const list = []
  for (const n of data.realNodes || []) {
    const meta = nodePresentation(n, data.nodeGeo)
    const loc = meta?.region ? ` · ${meta.region}` : ''
    const gVal = groupTagForNode(n.name)
    const legacyGVal = 'G_' + n.name.replace(/[^a-zA-Z0-9]/g, '_')
    const dispName = formatNodeDisplayName(n.name)
    const shortName = dispName.length > 16 ? (dispName.split(/\s*·\s*/)[0] || dispName) : dispName
    list.push({ value: gVal, legacyValue: legacyGVal, rawName: shortName, label: `${shortName}${loc}` })
  }
  return dedupeOutboundOptions(list)
})

const serviceOutboundOptions = computed(() =>
  dedupeOutboundOptions([
    { value: defaultProxyOutbound.value, label: '代理池' },
    { value: 'direct', label: '直连' },
    ...nodeOnlyOptions.value,
  ])
)

const baseOutboundOptions = computed(() =>
  dedupeOutboundOptions([
    { value: 'none', label: '跟随全局分流' },
    { value: defaultProxyOutbound.value, label: '代理池' },
    { value: 'direct', label: '全部直连' },
    ...nodeOnlyOptions.value,
  ])
)

const quickAssignOptions = computed(() =>
  dedupeOutboundOptions([
    { value: defaultProxyOutbound.value, label: '全部走代理池' },
    { value: 'direct', label: '全部直连' },
    ...nodeOnlyOptions.value,
  ])
)

function formatOutboundBadge(outbound) {
  if (!outbound || outbound === 'none') return '跟随全局分流'
  if (outbound === defaultProxyOutbound.value || outbound === 'Proxy') return '代理池'
  if (outbound === 'direct') return '直连'
  if (outbound === 'block') return '拦截'
  const rejectLbl = formatRejectOutboundLabel(outbound)
  if (rejectLbl) return rejectLbl
  if (outbound.startsWith('G_')) {
    const m = nodeOnlyOptions.value.find((o) => o.value === outbound || o.legacyValue === outbound)
    return m ? m.label : outbound.slice(2)
  }
  return outbound
}

function formatShortOutboundBadge(outbound) {
  if (!outbound || outbound === 'none') return '默认'
  if (outbound === defaultProxyOutbound.value || outbound === 'Proxy') return '代理池'
  if (outbound === 'direct') return '直连'
  if (outbound === 'block') return '拦截'
  const rejectLbl = formatRejectOutboundLabel(outbound)
  if (rejectLbl) return rejectLbl
  if (outbound.startsWith('G_')) {
    const m = nodeOnlyOptions.value.find((o) => o.value === outbound || o.legacyValue === outbound)
    return m ? m.rawName : outbound.slice(2)
  }
  return outbound
}

function outboundPillClass(outbound) {
  if (outbound === 'direct') return 'ok'
  if (outbound === 'block' || isRejectOutbound(outbound)) return 'bad'
  return 'proxy'
}

function formatByteSize(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GB`
  if (n >= 1048576) return `${(n / 1048576).toFixed(n >= 104857600 ? 0 : 1)} MB`
  if (n >= 1024) return `${(n / 1024).toFixed(n >= 102400 ? 0 : 1)} KB`
  return `${Math.round(n)} B`
}

/* ===================== 设备别名与实时流量 ===================== */
const aliasVersion = ref(0)
const renamingId = ref('')
const renameDraft = ref('')

function readRawStoredAlias(devId, fallbackMac = '') {
  void aliasVersion.value
  try {
    if (devId) {
      const byId = localStorage.getItem('honk_dev_' + devId.toLowerCase())
      if (byId) return byId
    }
    if (fallbackMac) {
      const byMac = localStorage.getItem('honk_dev_' + fallbackMac.toLowerCase())
      if (byMac) return byMac
    }
  } catch {}
  return ''
}

function persistDeviceAlias(devId, mac, rawName, ip = '') {
  const cleaned = String(rawName || '').trim()
  const finalAlias = !cleaned || isAutoDeviceIpLabel(cleaned) ? '' : cleaned
  try {
    const key = devId ? 'honk_dev_' + devId.toLowerCase() : ''
    if (!finalAlias) {
      if (key) localStorage.removeItem(key)
      if (mac) localStorage.removeItem('honk_dev_' + mac.toLowerCase())
    } else {
      if (key) localStorage.setItem(key, finalAlias)
      if (mac && key !== 'honk_dev_' + mac.toLowerCase()) {
        localStorage.removeItem('honk_dev_' + mac.toLowerCase())
      }
    }
  } catch {}
  // Sync optimistically into in-memory lanDevices and persist to gateway server
  const macLow = String(mac || '').toLowerCase()
  const ipLow = String(ip || '').toLowerCase()
  for (const d of lanDevices.value || []) {
    if ((macLow && d.mac?.toLowerCase() === macLow) || (!macLow && ipLow && d.ip?.toLowerCase() === ipLow)) {
      d.alias = finalAlias
    }
  }
  saveLanDeviceAlias({ key: devId || '', mac: mac || '', ip: ip || '', alias: finalAlias }).catch(() => {})
  aliasVersion.value += 1
}

function startInlineRename(dev) {
  if (!dev?.id) return
  renamingId.value = dev.id
  renameDraft.value = dev.isCustomName ? dev.label : ''
  nextTick(() => {
    const el = document.querySelector(`[data-rename-input="${dev.id}"]`)
    if (el) {
      el.focus()
      el.select()
    }
  })
}

function commitInlineRename(dev) {
  if (renamingId.value !== dev?.id) return
  renamingId.value = ''
  persistDeviceAlias(dev.id, dev.mac, renameDraft.value, dev.ip || '')
}

function buildDevicePresentation({ found, storedAlias, liveIp, liveMac, kind }) {
  const serverAlias = String(found?.alias || '').trim()
  const effectiveAlias = serverAlias || String(storedAlias || '').trim()
  const autoName = String(found?.display_name || found?.hostname || '').trim()
  const brand = String(found?.brand || '').trim().toLowerCase()
  const model = String(found?.model || '').trim()
  const os = String(found?.os || '').trim()
  const vendor = String(found?.vendor || '').trim()
  const randomMac = Boolean(found?.random_mac)
  const ipConflict = Boolean(found?.ip_conflict)
  const evidence = String(found?.evidence || '').trim()

  const fallback = resolveDeviceDisplayName({
    storedName: effectiveAlias,
    ip: liveIp,
    mac: liveMac,
    kind,
  })

  let label = fallback.name
  let isCustomName = fallback.isCustom
  let isAutoIdentified = false
  if (!isCustomName && autoName) {
    label = autoName
    isAutoIdentified = true
  }

  // Only show a compact secondary model/OS tag when it adds info not already in label
  const lowLabel = label.toLowerCase()
  let fpTag = ''
  if (isCustomName && autoName && !lowLabel.includes(autoName.toLowerCase())) {
    fpTag = autoName
  } else if (model && !lowLabel.includes(model.toLowerCase())) {
    fpTag = model
  } else if (os && !lowLabel.includes(os.toLowerCase())) {
    fpTag = os
  }

  const iconKind =
    found?.device_type && found.device_type !== 'device'
      ? found.device_type
      : inferDeviceIconKind(`${label} ${model} ${os} ${vendor}`)

  return {
    label,
    isCustomName,
    isAutoIdentified,
    brand,
    vendor,
    model,
    os,
    fpTag,
    randomMac,
    ipConflict,
    evidence,
    iconKind,
  }
}

function inferDeviceIconKind(label = '') {
  const s = String(label || '').toLowerCase()
  if (/(apple\s*tv|tv|电视|盒子|shield|投影|客厅)/.test(s)) return 'tv'
  if (/(iphone|ipad|phone|手机|小米|华为|三星|pixel|安卓)/.test(s)) return 'phone'
  if (/(mac|pc|台式|电脑|工作站|笔记本|laptop|thinkpad|win)/.test(s)) return 'laptop'
  if (/(ps5|ps4|xbox|switch|游戏|steam)/.test(s)) return 'game'
  if (/(nas|server|群晖|飞牛|路由|网关|软路由|pve|esxi)/.test(s)) return 'server'
  return 'device'
}

function isLoopbackIp(ip) {
  const s = String(ip || '').trim().toLowerCase()
  return !s || s === '::1' || s === '0.0.0.0' || s === '::' || s.startsWith('127.')
}

function normalizeMacKey(mac) {
  return String(mac || '').trim().toLowerCase()
}

function deviceKeyFor(mac, ip) {
  const m = normalizeMacKey(mac)
  if (m) return m
  return String(ip || '').trim().toLowerCase()
}

const conflictingIpSet = computed(() => {
  const macsByIp = new Map()
  const conflicts = new Set()
  for (const d of lanDevices.value || []) {
    const ip = String(d?.ip || '').trim().toLowerCase()
    if (!ip) continue
    if (d?.ip_conflict) conflicts.add(ip)
    const m = normalizeMacKey(d?.mac)
    if (!m) continue
    let set = macsByIp.get(ip)
    if (!set) {
      set = new Set()
      macsByIp.set(ip, set)
    }
    set.add(m)
    if (set.size > 1) conflicts.add(ip)
  }
  return conflicts
})

const APP_SERVICE_KEY_ALIASES = {
  wechat: 'tencent',
  qq: 'tencent',
  taobao: 'alibaba',
  alipay: 'alibaba',
  grok: 'xai',
  mytv: 'tvb',
}

function resolveServiceKeyForAppId(appId) {
  const id = String(appId || '').trim().toLowerCase()
  if (!id) return null
  if (APP_SERVICE_KEY_ALIASES[id]) return APP_SERVICE_KEY_ALIASES[id]
  return granularServices.some((s) => s.key === id) ? id : null
}

const liveAppsByKey = computed(() => {
  const out = new Map()
  const ensureDev = (key) => {
    let devEntry = out.get(key)
    if (!devEntry) {
      devEntry = { apps: new Map(), l7Protos: new Set(), ja4Set: new Set(), connections: [], recentConnections: [] }
      out.set(key, devEntry)
    }
    return devEntry
  }
  const seenConnIds = new Set()
  const ingest = (list, isRecent) => {
    for (const c of list || []) {
      const connId = String(c?.id || c?.connection_id || '').trim()
      if (connId && !isRecent) seenConnIds.add(connId)
      if (connId && isRecent && seenConnIds.has(connId)) continue
      const ip = String(c?.src_ip || '').trim().toLowerCase()
      if (!ip || isLoopbackIp(ip)) continue
      const mac = normalizeMacKey(c?.mac)
      if (!mac && conflictingIpSet.value.has(ip)) continue
      const key = mac || ip
      const devEntry = ensureDev(key)
      const l7 = String(c?.l7_proto || '').trim().toUpperCase()
      if (l7) devEntry.l7Protos.add(l7)
      const ja4 = String(c?.ja4 || '').trim()
      if (ja4) devEntry.ja4Set.add(ja4)
      const appId = String(c?.app_id || '').trim()
      if (!appId) continue
      if (isRecent) devEntry.recentConnections.push(c)
      else devEntry.connections.push(c)
      let app = devEntry.apps.get(appId)
      if (!app) {
        app = {
          app_id: appId,
          app_name: String(c?.app_name || appId),
          category: String(c?.app_category || 'app'),
          service_key: resolveServiceKeyForAppId(appId),
          active_conns: 0,
          conns: 0,
          upload_bytes: 0,
          download_bytes: 0,
          bytes: 0,
          dns_hits: 0,
          last_seen_ms: 0,
          outbound: 'proxy',
          has_proxy: false,
          has_direct: false,
          protocols: new Set(),
          ja4_samples: [],
          sample_domains: [],
        }
        devEntry.apps.set(appId, app)
      }
      app.conns += 1
      if (!isRecent && (c?.state || 'active') === 'active') app.active_conns += 1
      const up = Number(c?.upload_bytes) || 0
      const down = Number(c?.download_bytes) || 0
      app.upload_bytes += up
      app.download_bytes += down
      app.bytes += up + down
      const openMs = (Number(c?.opened_at_unix) || 0) * 1000
      const durMs = Math.max(0, Number(c?.duration_ms) || 0)
      const closedMs = (Number(c?.closed_at_unix) || Number(c?.last_seen_unix) || 0) * 1000
      const seenMs = closedMs > 0 ? closedMs : (openMs > 0 ? openMs + durMs : 0)
      if (seenMs > app.last_seen_ms) app.last_seen_ms = seenMs
      const ob = String(c?.outbound || '').trim().toLowerCase()
      if (ob === 'direct') app.has_direct = true
      else if (ob && ob !== 'block' && !ob.startsWith('reject')) app.has_proxy = true
      if (l7) app.protocols.add(l7)
      if (ja4 && app.ja4_samples.length < 2 && !app.ja4_samples.includes(ja4)) app.ja4_samples.push(ja4)
      const dom = String(c?.domain || '').trim()
      if (dom && app.sample_domains.length < 3 && !app.sample_domains.includes(dom)) app.sample_domains.push(dom)
    }
  }
  ingest(data.connections, false)
  ingest(data.recentConnections, true)
  return out
})

function mergeDeviceApps(found, liveIp, liveMac = '') {
  const byId = new Map()
  for (const a of found?.apps || []) {
    if (!a?.app_id) continue
    byId.set(a.app_id, {
      ...a,
      protocols: [...(a.protocols || [])],
      ja4_samples: [...(a.ja4_samples || [])],
      sample_domains: [...(a.sample_domains || [])],
    })
  }
  const ipLow = String(liveIp || '').trim().toLowerCase()
  const macLow = normalizeMacKey(liveMac || found?.mac)
  const isConflict = Boolean(found?.ip_conflict) || (ipLow && conflictingIpSet.value.has(ipLow))
  const live =
    (macLow && liveAppsByKey.value.get(macLow)) ||
    (!isConflict && ipLow ? liveAppsByKey.value.get(ipLow) : null)
  if (live) {
    for (const [id, la] of live.apps.entries()) {
      const prev = byId.get(id)
      const protos = new Set([...(prev?.protocols || []), ...la.protocols])
      const ja4s = [...new Set([...(prev?.ja4_samples || []), ...la.ja4_samples])].slice(0, 2)
      const doms = [...new Set([...(prev?.sample_domains || []), ...la.sample_domains])].slice(0, 3)
      const ob = la.has_proxy && la.has_direct ? 'mixed' : la.has_proxy ? 'proxy' : la.has_direct ? 'direct' : prev?.outbound || 'dns_only'
      byId.set(id, {
        app_id: id,
        app_name: la.app_name || prev?.app_name || id,
        category: la.category || prev?.category || 'app',
        service_key: prev?.service_key || la.service_key || null,
        active_conns: Math.max(Number(prev?.active_conns || 0), la.active_conns),
        conns: Math.max(Number(prev?.conns || 0), la.conns),
        upload_bytes: Math.max(Number(prev?.upload_bytes || 0), Number(la.upload_bytes || 0)),
        download_bytes: Math.max(Number(prev?.download_bytes || 0), Number(la.download_bytes || 0)),
        bytes: Math.max(Number(prev?.bytes || 0), la.bytes),
        dns_hits: Number(prev?.dns_hits || 0),
        last_seen_ms: Math.max(Number(prev?.last_seen_ms || 0), la.last_seen_ms || 0),
        outbound: ob,
        protocols: [...protos],
        ja4_samples: ja4s,
        sample_domains: doms,
      })
    }
  }
  const apps = [...byId.values()].sort(
    (a, b) =>
      Number((b.active_conns || 0) > 0) - Number((a.active_conns || 0) > 0) ||
      Number((b.conns || 0) > 0) - Number((a.conns || 0) > 0) ||
      (b.bytes || 0) - (a.bytes || 0) ||
      (b.dns_hits || 0) - (a.dns_hits || 0) ||
      (b.last_seen_ms || 0) - (a.last_seen_ms || 0)
  )
  const l7Set = new Set([...(found?.l7_protos || []), ...(live ? [...live.l7Protos] : [])])
  const ja4Count = Math.max(Number(found?.ja4_count || 0), live?.ja4Set?.size || 0)
  return { apps, l7_protos: [...l7Set], ja4_count: ja4Count }
}

function formatOccMetric(seg) {
  if (Number(seg?.bytes) > 0) return formatByteSize(seg.bytes)
  const pct = Math.round(Number(seg?.pct) || 0)
  return pct > 0 ? `${pct}%` : (Number(seg?.dns_hits) > 0 ? `${seg.dns_hits}次` : '')
}

function formatAppTooltip(app) {
  const parts = [app.app_name]
  if (app.protocols?.length) parts.push(`协议: ${app.protocols.join('/')}`)
  if (Number(app.conns) > 0) parts.push(`${app.conns} 连接 · ${formatByteSize(app.bytes)}`)
  if (Number(app.dns_hits) > 0) parts.push(`DNS ${app.dns_hits} 次`)
  if (app.ja4_samples?.length) parts.push(`JA4: ${app.ja4_samples[0]}`)
  if (app.sample_domains?.length) parts.push(`域名: ${app.sample_domains.join(', ')}`)
  return parts.join(' | ')
}

const WAVE_WINDOW = 28
const DRAWER_WAVE_WINDOW = 36
const waveHistory = ref({})
const appWavesByDevice = ref({})
const appWaveStateByDevice = new Map()
const liveTrafficByKey = ref({})
const serverClockMs = ref(0)
let lastTrafficSampleByKey = new Map()
let lastWaveSampleAt = 0
let lastLanPollAt = 0
let activeTrafficLoad = null

function sampleAllDeviceAppWaves(devs = lanDevices.value) {
  const now = Date.now()
  const next = { ...appWavesByDevice.value }
  let changed = false
  const handled = new Set()

  const sampleFor = (key, apps, liveConns = null, recentConns = null) => {
    if (!key || handled.has(key)) return
    handled.add(key)
    const prev = appWaveStateByDevice.get(key)
    if (!prev && (!apps || !apps.length) && (!liveConns || !liveConns.length) && (!recentConns || !recentConns.length)) return
    const opts = Array.isArray(liveConns)
      ? { connections: liveConns, recentConnections: Array.isArray(recentConns) ? recentConns : [] }
      : {}
    const res = sampleAppWaves(prev || {}, apps || [], now, opts)
    appWaveStateByDevice.set(key, res)
    next[key] = res.waves
    changed = true
  }

  for (const d of devs || []) {
    const ip = String(d?.ip || '').trim().toLowerCase()
    const mac = normalizeMacKey(d?.mac)
    const key = deviceKeyFor(mac, ip)
    if (!key) continue
    const isConflict = Boolean(d?.ip_conflict) || (ip && conflictingIpSet.value.has(ip))
    const liveEntry =
      (mac && liveAppsByKey.value.get(mac)) ||
      (!isConflict && ip ? liveAppsByKey.value.get(ip) : null)
    const fp = mergeDeviceApps(d, ip, mac)
    sampleFor(key, fp.apps, liveEntry?.connections || [], liveEntry?.recentConnections || [])
  }

  for (const [key, liveEntry] of liveAppsByKey.value.entries()) {
    if (handled.has(key)) continue
    const fp = mergeDeviceApps(null, key.includes(':') ? '' : key, key.includes(':') ? key : '')
    sampleFor(key, fp.apps, liveEntry?.connections || [], liveEntry?.recentConnections || [])
  }

  if (changed) appWavesByDevice.value = next
}

function appWavesForDevice(dev) {
  if (!dev) return {}
  const key = deviceKeyFor(dev.mac, dev.ip)
  return (key && appWavesByDevice.value[key]) || {}
}

function recordWaveSamples(byKey) {
  const now = Date.now()
  lastWaveSampleAt = now
  const next = { ...waveHistory.value }
  const seen = new Set([...byKey.keys(), ...Object.keys(next)])
  let changed = false

  for (const key of seen) {
    const cur = byKey.get(key)
    const curUp = Math.max(0, Number(cur?.upBytes || 0))
    const curDown = Math.max(0, Number(cur?.downBytes || 0))
    const prev = lastTrafficSampleByKey.get(key)
    let upBps = 0
    let downBps = 0
    if (prev) {
      const dtSec = Math.max(0.5, (now - prev.tsMs) / 1000)
      const dUp = curUp - prev.upBytes
      const dDown = curDown - prev.downBytes
      if (dUp > 0) upBps = Math.round(dUp / dtSec)
      if (dDown > 0) downBps = Math.round(dDown / dtSec)
    }
    const nextUp = prev ? Math.max(prev.upBytes, curUp) : curUp
    const nextDown = prev ? Math.max(prev.downBytes, curDown) : curDown
    lastTrafficSampleByKey.set(key, { upBytes: nextUp, downBytes: nextDown, tsMs: now })

    const rawHist = next[key]
    const prevUpArr = Array.isArray(rawHist?.up) ? rawHist.up.slice(-(DRAWER_WAVE_WINDOW - 1)) : []
    const prevDownArr = Array.isArray(rawHist?.down) ? rawHist.down.slice(-(DRAWER_WAVE_WINDOW - 1)) : []
    while (prevUpArr.length < DRAWER_WAVE_WINDOW - 1) prevUpArr.unshift(0)
    while (prevDownArr.length < DRAWER_WAVE_WINDOW - 1) prevDownArr.unshift(0)
    prevUpArr.push(upBps)
    prevDownArr.push(downBps)
    next[key] = { up: prevUpArr, down: prevDownArr }
    changed = true
  }
  if (changed) waveHistory.value = next
}

function deviceWave(ip, mac = '', stats = null) {
  const key = deviceKeyFor(mac, ip)
  const hist = key ? waveHistory.value[key] : null
  const upSamples = Array.isArray(hist?.up) ? hist.up : Array(DRAWER_WAVE_WINDOW).fill(0)
  const downSamples = Array.isArray(hist?.down) ? hist.down : Array(DRAWER_WAVE_WINDOW).fill(0)
  const combinedSamples = upSamples.slice(-WAVE_WINDOW).map((u, i) => u + (downSamples.slice(-WAVE_WINDOW)[i] || 0))

  const cardImpulse = buildBidirectionalImpulseBars(upSamples, downSamples, {
    count: WAVE_WINDOW,
    width: 92,
    height: 28,
    minPeak: 128 * 1024,
    activeThreshold: 256,
  })
  const drawerImpulse = buildBidirectionalImpulseBars(upSamples, downSamples, {
    count: DRAWER_WAVE_WINDOW,
    width: 320,
    height: 44,
    minPeak: 128 * 1024,
    activeThreshold: 256,
  })
  const card = buildSparklinePaths(combinedSamples, 112, 28, 3)
  const drawer = buildSparklinePaths(combinedSamples, 320, 42, 4)

  const upRateBps = cardImpulse.latestUp
  const downRateBps = cardImpulse.latestDown
  const rateBps = upRateBps + downRateBps
  const hasActiveConns = Number(stats?.activeConns ?? stats?.conns ?? 0) > 0
  return {
    samples: combinedSamples,
    upSamples: upSamples.slice(-WAVE_WINDOW),
    downSamples: downSamples.slice(-WAVE_WINDOW),
    bars: cardImpulse.bars,
    drawerBars: drawerImpulse.bars,
    upRateBps,
    downRateBps,
    upRateCompact: formatCompactRate(upRateBps),
    downRateCompact: formatCompactRate(downRateBps),
    rateBps,
    rateLabel: rateBps > 0 ? formatRate(rateBps) : (hasActiveConns ? '活跃' : '空闲'),
    peakLabel: formatRate(Math.max(cardImpulse.peak, card.peak)),
    active: cardImpulse.active || card.active || hasActiveConns,
    linePath: card.linePath,
    areaPath: card.areaPath,
    drawerLinePath: drawer.linePath,
    drawerAreaPath: drawer.areaPath,
  }
}

function deviceOccupancy(apps, appWaves = null) {
  return computeAppOccupancy(apps, {
    maxLegend: 5,
    appWaves,
    serverNowMs: serverClockMs.value || undefined,
  })
}

const clientTrafficByIp = computed(() => {
  const map = new Map()
  for (const c of data.connections || []) {
    const ip = extractClientIp(c).toLowerCase()
    if (!ip || isLoopbackIp(ip)) continue
    const mac = normalizeMacKey(c?.mac)
    if (!mac && conflictingIpSet.value.has(ip)) continue
    const key = mac || ip
    let entry = map.get(key)
    if (!entry) {
      entry = {
        conns: 0,
        proxyConns: 0,
        directConns: 0,
        upBytes: 0,
        downBytes: 0,
        totalBytes: 0,
      }
      map.set(key, entry)
    }
    entry.conns += 1
    const up = toNum(c?.upload_bytes)
    const down = toNum(c?.download_bytes)
    entry.upBytes += up
    entry.downBytes += down
    entry.totalBytes += up + down
    const egress = classifyConnectionEgress(c)
    if (egress === 'proxy') entry.proxyConns += 1
    else if (egress === 'direct') entry.directConns += 1
  }
  const out = new Map()
  for (const [key, c] of map.entries()) {
    out.set(key, {
      conns: c.conns,
      proxyConns: c.proxyConns,
      directConns: c.directConns,
      upBytes: c.upBytes,
      downBytes: c.downBytes,
      totalBytes: c.totalBytes,
      totalLabel: formatByteSize(c.totalBytes),
      upLabel: formatByteSize(c.upBytes),
      downLabel: formatByteSize(c.downBytes),
      upCompact: formatCompactBytes(c.upBytes),
      downCompact: formatCompactBytes(c.downBytes),
    })
  }
  return out
})

function statsForDevice(ip, mac = '', isConflict = false) {
  const macLow = normalizeMacKey(mac)
  if (macLow) {
    const hit = clientTrafficByIp.value.get(macLow)
    if (hit) return hit
  }
  const ipLow = String(ip || '').trim().toLowerCase()
  const conflict = isConflict || (ipLow && conflictingIpSet.value.has(ipLow))
  if (ipLow && !conflict) {
    const hit = clientTrafficByIp.value.get(ipLow)
    if (hit) return hit
  }
  return {
    conns: 0,
    proxyConns: 0,
    directConns: 0,
    upBytes: 0,
    downBytes: 0,
    totalBytes: 0,
    totalLabel: '0 B',
    upLabel: '0 B',
    downLabel: '0 B',
    upCompact: '0 B',
    downCompact: '0 B',
  }
}

function effectiveStatsForDevice(ip, mac = '', apps = [], isConflict = false) {
  const base = statsForDevice(ip, mac, isConflict)
  const macLow = normalizeMacKey(mac)
  const ipLow = String(ip || '').trim().toLowerCase()
  const conflict = isConflict || (ipLow && conflictingIpSet.value.has(ipLow))
  const liveHit =
    (macLow && liveTrafficByKey.value[macLow]) ||
    (!conflict && ipLow ? liveTrafficByKey.value[ipLow] : null) ||
    null

  let appBytes = 0
  let appConns = 0
  let appActiveConns = 0
  for (const a of apps || []) {
    appBytes += Number(a?.bytes) || 0
    appConns += Number(a?.conns) || 0
    appActiveConns += Number(a?.active_conns) || 0
  }
  const upBytes = Math.max(Number(base.upBytes || 0), Number(liveHit?.upBytes || 0))
  const downBytes = Math.max(Number(base.downBytes || 0), Number(liveHit?.downBytes || 0))
  const totalBytes = Math.max(upBytes + downBytes, Number(base.totalBytes || 0), appBytes)
  const activeConns = Math.max(base.conns, appActiveConns, Number(liveHit?.activeConns || 0))
  const conns = Math.max(activeConns, appConns)
  return {
    ...base,
    conns,
    activeConns,
    upBytes,
    downBytes,
    totalBytes,
    upLabel: formatByteSize(upBytes),
    downLabel: formatByteSize(downBytes),
    upCompact: formatCompactBytes(upBytes),
    downCompact: formatCompactBytes(downBytes),
    totalLabel: formatByteSize(totalBytes),
  }
}

function ipSortTuple(ip) {
  const parts = String(ip || '').split('.').map(Number)
  if (parts.length === 4 && parts.every(Number.isFinite)) {
    return parts[0] * 16777216 + parts[1] * 65536 + parts[2] * 256 + parts[3]
  }
  return Number.MAX_SAFE_INTEGER
}

/* ===================== 局域网设备扫描与分流列表 ===================== */
const lanDevices = ref([])
const lanLoading = ref(false)
let activeLanLoad = null

function mergeMonotonicTrafficRows(rows) {
  if (!Array.isArray(rows) || !rows.length) return
  const next = { ...liveTrafficByKey.value }
  let changed = false
  for (const row of rows) {
    const ip = String(row?.ip || '').trim().toLowerCase()
    const mac = normalizeMacKey(row?.mac)
    const up = Math.max(0, Number(row?.upload_bytes) || 0)
    const down = Math.max(0, Number(row?.download_bytes) || 0)
    const activeConns = Math.max(0, Number(row?.active_connections ?? row?.active_conns) || 0)
    const keys = []
    if (mac) keys.push(mac)
    if (ip && !conflictingIpSet.value.has(ip)) keys.push(ip)
    for (const k of keys) {
      const prev = next[k]
      const mergedUp = Math.max(Number(prev?.upBytes || 0), up)
      const mergedDown = Math.max(Number(prev?.downBytes || 0), down)
      if (
        !prev ||
        mergedUp !== prev.upBytes ||
        mergedDown !== prev.downBytes ||
        activeConns !== prev.activeConns
      ) {
        next[k] = { upBytes: mergedUp, downBytes: mergedDown, activeConns }
        changed = true
      }
    }
  }
  if (changed) liveTrafficByKey.value = next
}

function sampleCurrentWaves(
  byKey = clientTrafficByIp.value,
  devs = lanDevices.value,
  liveMap = liveTrafficByKey.value,
) {
  const merged = new Map()
  const upsert = (key, upBytes, downBytes) => {
    if (!key) return
    const prev = merged.get(key)
    merged.set(key, {
      upBytes: Math.max(Number(prev?.upBytes || 0), Math.max(0, Number(upBytes) || 0)),
      downBytes: Math.max(Number(prev?.downBytes || 0), Math.max(0, Number(downBytes) || 0)),
    })
  }
  for (const [key, entry] of byKey.entries()) {
    upsert(key, entry?.upBytes, entry?.downBytes)
  }
  for (const [key, entry] of Object.entries(liveMap || {})) {
    upsert(key, entry?.upBytes, entry?.downBytes)
  }
  for (const d of devs || []) {
    const ip = String(d?.ip || '').trim().toLowerCase()
    const mac = normalizeMacKey(d?.mac)
    const key = deviceKeyFor(mac, ip)
    if (!key) continue
    const isConflict = Boolean(ip && conflictingIpSet.value.has(ip))
    const liveHit = (mac && liveMap[mac]) || (!isConflict && ip && liveMap[ip]) || null
    upsert(
      key,
      Math.max(Number(d?.upload_bytes || 0), Number(liveHit?.upBytes || 0)),
      Math.max(Number(d?.download_bytes || 0), Number(liveHit?.downBytes || 0)),
    )
  }
  recordWaveSamples(merged)
  sampleAllDeviceAppWaves(devs)
}

async function loadDeviceTraffic() {
  if (activeTrafficLoad || typeof api.getDeviceTraffic !== 'function') return activeTrafficLoad
  activeTrafficLoad = (async () => {
    try {
      const tasks = [
        api.getDeviceTraffic().then((res) => {
          const ts = Number(res?.timestamp_ms)
          if (Number.isFinite(ts) && ts > 0) serverClockMs.value = ts
          mergeMonotonicTrafficRows(res?.devices)
        }),
      ]
      if (typeof data.refreshConnections === 'function') {
        tasks.push(data.refreshConnections())
      }
      await Promise.allSettled(tasks)
    } catch {
      // Fall back silently to /sys/trace/devices & active connection totals.
    } finally {
      sampleCurrentWaves()
      activeTrafficLoad = null
    }
  })()
  return activeTrafficLoad
}

async function loadLanDevices(forceRefresh = false) {
  if (activeLanLoad) return activeLanLoad
  lanLoading.value = true
  lastLanPollAt = Date.now()
  activeLanLoad = (async () => {
    try {
      const snap = typeof getLanDevicesSnapshot === 'function'
        ? await getLanDevicesSnapshot(undefined, { refresh: Boolean(forceRefresh) })
        : { devices: (await getLanDevices(undefined, { refresh: Boolean(forceRefresh) })) || [], timestampMs: 0 }
      const list = Array.isArray(snap?.devices) ? snap.devices : []
      if (Number(snap?.timestampMs) > 0) serverClockMs.value = Number(snap.timestampMs)
      lanDevices.value = list
      mergeMonotonicTrafficRows(list)
      sampleAllDeviceAppWaves(list)
    } catch {
      // ignore scan error
    } finally {
      lanLoading.value = false
      activeLanLoad = null
    }
  })()
  return activeLanLoad
}

watch(
  [clientTrafficByIp, lanDevices, liveTrafficByKey],
  ([byKey, devs, liveMap]) => {
    if (lastWaveSampleAt && Date.now() - lastWaveSampleAt < 1200) return
    sampleCurrentWaves(byKey, devs, liveMap)
  },
  { immediate: true },
)

const configuredDevices = computed(() => {
  const map = {}
  for (const r of parsedRouting.value.rules) {
    const dr = parseDeviceRule(r.expr)
    const id = deviceRuleId(dr)
    if (!dr || !id) continue
    if (!map[id]) {
      const isMac = Boolean(dr.mac)
      const found = isMac
        ? lanDevices.value.find((d) => d.mac?.toLowerCase() === dr.mac)
        : lanDevices.value.find((d) => d.ip?.toLowerCase() === dr.ip)
      const liveIp = dr.ip || found?.ip || ''
      const liveMac = dr.mac || found?.mac?.toLowerCase() || ''
      const pres = buildDevicePresentation({
        found,
        storedAlias: readRawStoredAlias(id, dr.mac),
        liveIp,
        liveMac,
        kind: isMac ? 'mac' : 'ip',
      })
      const fp = mergeDeviceApps(found, liveIp, liveMac)
      const stats = effectiveStatsForDevice(liveIp, liveMac, fp.apps, pres.ipConflict)
      map[id] = {
        id,
        kind: isMac ? 'mac' : 'ip',
        target: isMac ? dr.mac : dr.ip,
        mac: liveMac || null,
        ip: liveIp || null,
        ...pres,
        ...fp,
        online: Boolean(found?.online ?? found?.via_gateway) || stats.activeConns > 0,
        stats,
        services: {},
        base: 'none',
      }
    }
    let matchedSvc = false
    for (const svc of granularServices) {
      const svcTags = [svc.geosite, ...(svc.extraGeosites || [])]
      if (
        dr.tags.some((t) => svcTags.includes(t)) ||
        (svc.geoip && dr.geoips.includes(svc.geoip)) ||
        (svc.legacyGeoip && dr.geoips.includes(svc.legacyGeoip))
      ) {
        map[id].services[svc.key] ??= r.outbound
        matchedSvc = true
      }
    }
    if (!matchedSvc && !dr.tags.length && !dr.geoips.length && !dr.suffixes.length) {
      map[id].base = r.outbound
    }
  }
  return Object.values(map).map((dev) => {
    const entries = Object.entries(dev.services).map(([key, outbound]) => {
      const svc = granularServices.find((s) => s.key === key)
      return {
        key,
        outbound,
        group: svc?.group || 'media',
        name: svc?.name || key,
        shortName: svc?.shortName || svc?.name || key,
      }
    })
    const customRules = extractDeviceCustomRules(parsedRouting.value.rules, dev.id)
    const occupancy = deviceOccupancy(dev.apps, appWavesForDevice(dev))
    return {
      ...dev,
      serviceEntries: entries,
      customRules,
      serviceCount: entries.length + customRules.length,
      occupancy,
      spotlight: buildAppSpotlight(occupancy, 5),
      wave: deviceWave(dev.ip, dev.mac, dev.stats),
    }
  })
})

const allUnconfiguredLanDevices = computed(() => {
  const macSet = new Set(configuredDevices.value.map((d) => d.mac?.toLowerCase()).filter(Boolean))
  const ipSet = new Set(configuredDevices.value.map((d) => d.ip?.toLowerCase()).filter(Boolean))
  const seen = new Set()
  const list = []
  for (const d of lanDevices.value || []) {
    const m = d.mac?.toLowerCase() || ''
    const ip = d.ip?.trim() || ''
    const ipLow = ip.toLowerCase()
    if ((!m && !ipLow) || isLoopbackIp(ip)) continue
    const isConflict = Boolean(d?.ip_conflict) || (ipLow && conflictingIpSet.value.has(ipLow))
    if ((m && macSet.has(m)) || (!isConflict && ipLow && ipSet.has(ipLow))) continue
    const id = m ? `mac:${m}` : `ip:${ipLow}`
    if (seen.has(id)) continue
    seen.add(id)
    const pres = buildDevicePresentation({
      found: d,
      storedAlias: readRawStoredAlias(id, m),
      liveIp: ip,
      liveMac: m,
      kind: m ? 'mac' : 'ip',
    })
    const fp = mergeDeviceApps(d, ip, m)
    const stats = effectiveStatsForDevice(ip, m, fp.apps, isConflict)
    const backendActiveConns = Number(d?.active_conns || 0)
    if (backendActiveConns > stats.activeConns) stats.activeConns = backendActiveConns
    const viaGateway = Boolean(d?.online ?? d?.via_gateway) || stats.activeConns > 0
    const devWaves = appWavesByDevice.value[deviceKeyFor(m, ip)] || null
    const occupancy = deviceOccupancy(fp.apps, devWaves)
    list.push({
      id,
      kind: m ? 'mac' : 'ip',
      target: m || ipLow,
      mac: m || null,
      ip: ip || null,
      ...pres,
      ...fp,
      online: viaGateway,
      via_gateway: viaGateway,
      arp_only: !viaGateway,
      recent_dns_hits: Number(d?.recent_dns_hits || 0),
      stats,
      services: {},
      customRules: [],
      base: 'none',
      occupancy,
      spotlight: buildAppSpotlight(occupancy, 5),
      wave: deviceWave(ip, m, stats),
    })
  }
  return list.sort((a, b) => Number(b.online) - Number(a.online) || b.stats.activeConns - a.stats.activeConns || b.stats.totalBytes - a.stats.totalBytes || ipSortTuple(a.ip) - ipSortTuple(b.ip))
})

const unconfiguredLanDevices = computed(() =>
  allUnconfiguredLanDevices.value.filter((d) => d.online),
)

const modalArpOnlyCandidates = computed(() =>
  allUnconfiguredLanDevices.value.filter((d) => !d.online),
)

/* ===================== 右侧单设备细分抽屉 & 规则写入 ===================== */
const drawerDeviceId = ref('')
const draftDrawerDevice = ref(null)
const drawerSyncVersion = ref(0)
const geodataTags = ref([])
let geodataTagsLoaded = false

async function loadGeodataTagsOnce() {
  if (geodataTagsLoaded || typeof sysApi.getGeodataTags !== 'function') return
  geodataTagsLoaded = true
  try {
    const res = await sysApi.getGeodataTags()
    if (Array.isArray(res?.tags)) geodataTags.value = res.tags
  } catch {
    geodataTagsLoaded = false
  }
}

const activeDrawerDevice = computed(() => {
  if (!drawerDeviceId.value) return null
  return (
    configuredDevices.value.find((d) => d.id === drawerDeviceId.value) ||
    unconfiguredLanDevices.value.find((d) => d.id === drawerDeviceId.value) ||
    (draftDrawerDevice.value?.id === drawerDeviceId.value
      ? {
          ...draftDrawerDevice.value,
          stats: statsForDevice(draftDrawerDevice.value.ip, draftDrawerDevice.value.mac, draftDrawerDevice.value.ipConflict),
        }
      : null)
  )
})

function openDeviceDrawer(dev) {
  if (!dev?.id) return
  draftDrawerDevice.value = dev
  drawerDeviceId.value = dev.id
  loadGeodataTagsOnce()
}

function closeDeviceDrawer() {
  drawerDeviceId.value = ''
  draftDrawerDevice.value = null
}

async function ensureRoutingAndOutbound(outbound) {
  if (!routingSource.value) await data.refreshConfig().catch(() => null)
  if (!routingSource.value) throw new Error('未读取到 30-routing.dae 配置源，请点击刷新')
  const target = String(outbound || '').trim()
  if (target && target !== 'none' && !BUILTIN_OUTBOUNDS.has(target.toLowerCase()) && target.startsWith('G_')) {
    const hasGroup = (data.groups || []).some((g) => (typeof g === 'string' ? g.trim() : String(g?.name || g?.id || '').trim()) === target)
    if (!hasGroup && typeof data.syncGroupsConfig === 'function') {
      await data.syncGroupsConfig()
      await Promise.allSettled([data.refreshGroups(), data.refreshConfig()])
    }
  }
}

async function validateRoutingContent(newContent) {
  if (!newContent || !/routing\s*\{[\s\S]*\}/.test(newContent)) {
    throw new Error('缺少完整的 routing { ... } 结构')
  }
  let depth = 0
  for (const ch of newContent) {
    if (ch === '{') depth++
    if (ch === '}') depth--
    if (depth < 0) throw new Error('大括号不匹配')
  }
  if (depth !== 0) throw new Error('大括号未闭合')
  const vRes = await api.validateConfig(
    [{ path: routingSource.value?.path || 'config.d/30-routing.dae', content: newContent }],
    'syntax'
  )
  if (vRes?.valid === false || vRes?.diagnostics?.some((d) => d.severity === 'error' || d.severity === 'fatal')) {
    throw new Error('语法校验失败：' + (vRes?.diagnostics?.map((d) => d.message).filter(Boolean).join('；') || '语法错误'))
  }
}

function resolveDeviceLiveIp(devId) {
  const raw = String(devId || '').trim()
  if (!raw) return ''
  if (raw.toLowerCase().startsWith('ip:')) return raw.slice(3).trim()
  if (isValidIp(raw)) return raw
  const mac = raw.toLowerCase().startsWith('mac:') ? raw.slice(4).trim().toLowerCase() : raw.toLowerCase()
  const fromCfg = configuredDevices.value.find((d) => d.id === raw || d.mac?.toLowerCase() === mac)
  if (fromCfg?.ip) return fromCfg.ip
  const fromLan = lanDevices.value.find((d) => d.mac?.toLowerCase() === mac)
  if (fromLan?.ip) return fromLan.ip
  return ''
}

function resolveDeviceLiveMac(devId) {
  const raw = String(devId || '').trim()
  if (!raw) return ''
  if (raw.toLowerCase().startsWith('mac:')) {
    const m = raw.slice(4).trim().toLowerCase()
    return isValidMac(m) ? m : ''
  }
  if (isValidMac(raw)) return raw.toLowerCase()
  const ip = raw.toLowerCase().startsWith('ip:') ? raw.slice(3).trim().toLowerCase() : raw.toLowerCase()
  const fromCfg = configuredDevices.value.find((d) => d.id === raw || d.ip?.toLowerCase() === ip)
  if (fromCfg?.mac && isValidMac(fromCfg.mac)) return fromCfg.mac.toLowerCase()
  const fromLan = lanDevices.value.find((d) => d.ip?.toLowerCase() === ip)
  if (fromLan?.mac && isValidMac(fromLan.mac)) return fromLan.mac.toLowerCase()
  return ''
}

function formatCutoverSuffix(flushed) {
  const closed = Number(flushed?.closed) || 0
  return closed > 0 ? ` · 秒切刷新 ${closed} 条旧连接` : ' · 已即时生效'
}

async function writeRoutingRules(
  rules,
  fallback,
  header,
  { validate = false, enforceOrder = true, flushDeviceId = '', flushAll = false } = {}
) {
  const ordered = enforceOrder ? enforceProtectionRuleOrder(rules, { tagCounts: geodataTags.value }) : rules
  const newContent = generateRoutingDae(ordered, fallback, header)
  if (validate) await validateRoutingContent(newContent)
  const res = await api.writeConfigSource(routingSource.value.id, newContent, '*')
  await waitForSave(res, api.waitOperation)
  let flushed = { closed: 0, skipped: 0 }
  if (flushDeviceId) {
    const devIp = resolveDeviceLiveIp(flushDeviceId)
    const devMac = resolveDeviceLiveMac(flushDeviceId)
    if (devIp || devMac) flushed = await data.flushConnections({ src: devIp, mac: devMac })
  } else if (flushAll) {
    flushed = await data.flushConnections({ all: true })
  }
  await Promise.all([data.refreshConfig(), data.refreshRules()])
  return flushed
}

async function setDeviceServiceRoute(devId, serviceKey, newOutbound) {
  if (busy.value) return
  busy.value = `dev_${devId}_${serviceKey}`
  msg.value = ''
  try {
    await ensureRoutingAndOutbound(newOutbound)
    const cur = parseRoutingDae(routingSource.value.content)
    const nextRules = updateDeviceService(cur.rules, devId, serviceKey, newOutbound)
    const flushed = await writeRoutingRules(nextRules, cur.fallback, cur.header, { flushDeviceId: devId })
    const svc = granularServices.find((s) => s.key === serviceKey)
    showFlash(
      `已更新「${svc ? svc.shortName || svc.name : '基础默认流量'}」→ ${newOutbound === 'none' ? '跟随默认' : formatShortOutboundBadge(newOutbound)}${formatCutoverSuffix(flushed)}`,
      'ok',
      2800
    )
  } catch (e) {
    drawerSyncVersion.value += 1
    showFlash('更新失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function setDeviceGroupServices({ device, groupLabel, serviceKeys, outbound }) {
  if (!device?.id || busy.value) return
  busy.value = `grp_${device.id}`
  msg.value = ''
  try {
    await ensureRoutingAndOutbound(outbound)
    const cur = parseRoutingDae(routingSource.value.content)
    const nextRules = updateDeviceServiceBatch(cur.rules, device.id, serviceKeys, outbound)
    const flushed = await writeRoutingRules(nextRules, cur.fallback, cur.header, { flushDeviceId: device.id })
    showFlash(
      (outbound === 'none'
        ? `已清空「${groupLabel}」分组细分`
        : `已将「${groupLabel}」全部指派至 ${formatShortOutboundBadge(outbound)}`) + formatCutoverSuffix(flushed),
      'ok',
      2800
    )
  } catch (e) {
    drawerSyncVersion.value += 1
    showFlash('批量更新失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function setDeviceCustomRule({ device, type, value, outbound }) {
  if (!device?.id || busy.value) return
  busy.value = `custom_${device.id}_${type}_${value}`
  msg.value = ''
  try {
    await ensureRoutingAndOutbound(outbound)
    const cur = parseRoutingDae(routingSource.value.content)
    const nextRules = updateDeviceCustomRule(cur.rules, device.id, { type, value }, outbound)
    const flushed = await writeRoutingRules(nextRules, cur.fallback, cur.header, { flushDeviceId: device.id })
    const label = type === 'geosite' ? `geosite:${value}` : value
    showFlash(
      (outbound === 'none'
        ? `已移除自定义规则「${label}」`
        : `已更新「${label}」→ ${formatShortOutboundBadge(outbound)}`) + formatCutoverSuffix(flushed),
      'ok',
      2800
    )
  } catch (e) {
    drawerSyncVersion.value += 1
    showFlash('更新自定义规则失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function clearAllDeviceServices({ device, serviceKeys = [], customRules = [] }) {
  if (!device?.id || busy.value) return
  busy.value = `clr_${device.id}`
  try {
    await ensureRoutingAndOutbound('none')
    const cur = parseRoutingDae(routingSource.value.content)
    let nextRules = updateDeviceServiceBatch(cur.rules, device.id, serviceKeys, 'none')
    for (const c of customRules || []) {
      nextRules = updateDeviceCustomRule(nextRules, device.id, { type: c.type, value: c.value }, 'none')
    }
    const flushed = await writeRoutingRules(nextRules, cur.fallback, cur.header, { flushDeviceId: device.id })
    showFlash(`已清空该设备全部细分平台规则${formatCutoverSuffix(flushed)}`, 'ok', 2800)
  } catch (e) {
    drawerSyncVersion.value += 1
    showFlash('清空失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function removeDeviceAllRules(devId) {
  const dev = configuredDevices.value.find((d) => d.id === devId)
  if (!confirm(`确定清除「${dev?.label || devId}」的全部专属分流规则？`)) return
  if (!routingSource.value || busy.value) return
  busy.value = 'del_' + devId
  try {
    const cur = parseRoutingDae(routingSource.value.content)
    const nextRules = cur.rules.filter((r) => deviceRuleId(parseDeviceRule(r.expr)) !== devId)
    const flushed = await writeRoutingRules(nextRules, cur.fallback, cur.header, { flushDeviceId: devId })
    if (drawerDeviceId.value === devId) closeDeviceDrawer()
    showFlash(`已移除「${dev?.label || devId}」的专属规则${formatCutoverSuffix(flushed)}`, 'ok', 2800)
  } catch (e) {
    showFlash('移除失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

/* ===================== 手动添加设备弹窗 ===================== */
const showAddDeviceModal = ref(false)
const bindMode = ref('mac')
const selectedDeviceMac = ref('')
const selectedDeviceIp = ref('')
const deviceName = ref('')
const modalBaseOutbound = ref('none')

function openAddDeviceModal() {
  bindMode.value = 'mac'
  selectedDeviceMac.value = ''
  selectedDeviceIp.value = ''
  deviceName.value = ''
  modalBaseOutbound.value = 'none'
  showAddDeviceModal.value = true
  loadLanDevices()
}

function onSelectLanInModal(d) {
  selectedDeviceMac.value = d.mac || ''
  selectedDeviceIp.value = d.ip || ''
  bindMode.value = d.mac ? 'mac' : 'ip'
  if (d.isCustomName) deviceName.value = d.label
}

const canSubmitDevice = computed(() =>
  bindMode.value === 'ip' ? isValidIp(selectedDeviceIp.value) : isValidMac(selectedDeviceMac.value)
)

async function submitAddDevice() {
  if (busy.value) return
  let target
  try {
    target = normalizeDeviceTarget(bindMode.value === 'ip' ? `ip:${selectedDeviceIp.value}` : `mac:${selectedDeviceMac.value}`)
  } catch (e) {
    showFlash(e.message, 'bad', 0)
    return
  }
  const trimmedName = deviceName.value.trim()
  if (trimmedName && !isAutoDeviceIpLabel(trimmedName)) {
    persistDeviceAlias(target.id, target.kind === 'mac' ? target.value : '', trimmedName)
  }
  const existing = configuredDevices.value.find((d) => d.id === target.id)
  if (existing) {
    showAddDeviceModal.value = false
    openDeviceDrawer(existing)
    return
  }
  if (modalBaseOutbound.value && modalBaseOutbound.value !== 'none' && routingSource.value) {
    await setDeviceServiceRoute(target.id, 'base', modalBaseOutbound.value)
  }
  const matchedLan =
    target.kind === 'mac'
      ? lanDevices.value.find((d) => d.mac?.toLowerCase() === target.value)
      : lanDevices.value.find((d) => d.ip?.toLowerCase() === target.value)
  const liveIp = target.kind === 'ip' ? target.value : matchedLan?.ip || ''
  const liveMac = target.kind === 'mac' ? target.value : matchedLan?.mac?.toLowerCase() || ''
  const resolved = resolveDeviceDisplayName({
    storedName: readRawStoredAlias(target.id, liveMac),
    ip: liveIp,
    mac: liveMac,
    kind: target.kind,
  })
  showAddDeviceModal.value = false
  openDeviceDrawer({
    id: target.id,
    kind: target.kind,
    target: target.value,
    mac: liveMac || null,
    ip: liveIp || null,
    label: resolved.name,
    isCustomName: resolved.isCustom,
    ...mergeDeviceApps(matchedLan, liveIp, liveMac),
    online: Boolean(matchedLan),
    stats: statsForDevice(liveIp, liveMac, Boolean(matchedLan?.ip_conflict)),
    services: {},
    base: modalBaseOutbound.value || 'none',
  })
}

/* ===================== 路由与 DNS 链路推演 ===================== */
const testDomain = ref('https://www.netflix.com/watch')
const testNetwork = ref('tcp')
const testPort = ref(443)
const testMac = ref('')
const testSrcIp = ref('')
const selectedExplainDeviceId = ref('')
const testing = ref(false)
const explainResult = ref(null)
const testResult = ref(null)
const testError = ref('')
const testPresets = [
  'https://www.netflix.com/watch',
  'openai.com',
  'github.com',
  'baidu.com',
  'bilibili.com',
  '223.5.5.5',
]

const allExplainDevices = computed(() => [...configuredDevices.value, ...unconfiguredLanDevices.value])

function selectExplainDevice(dev) {
  if (!dev) {
    selectedExplainDeviceId.value = ''
    testMac.value = ''
    testSrcIp.value = ''
    return
  }
  selectedExplainDeviceId.value = dev.id
  testMac.value = dev.mac || ''
  testSrcIp.value = dev.ip || ''
}

function closeExplainModal() {
  showTestModal.value = false
  if (route.query?.explain) {
    const nextQuery = { ...route.query }
    delete nextQuery.explain
    router.replace({ path: route.path, query: nextQuery })
  }
}

function formatDnsClassification(dns) {
  if (!dns) return { text: '未知', cls: '' }
  switch (dns.status) {
    case 'observed': return { text: '已有查询记录', cls: 'ok' }
    case 'not_observed': return { text: '暂无匹配记录', cls: '' }
    case 'unavailable': return { text: '记录接口不可用', cls: 'bad' }
    case 'not_applicable': return { text: '未指定 DNS 域名', cls: '' }
  }
  switch (dns.classification) {
    case 'adblock':
      return { text: 'OxiDNS 去广告阻断', cls: 'bad' }
    case 'custom_allow':
    case 'bypass_cn_guard':
      return { text: '防回环 / 白名单直连', cls: 'ok' }
    case 'learned_cn':
      return { text: '自学习国内快路径', cls: 'ok' }
    case 'domestic_cn':
      return { text: '国内直连解析 (CN-IP)', cls: 'ok' }
    case 'zero_node_domestic':
      return { text: '零节点国内保护态', cls: 'ok' }
    case 'overseas_clean':
      return { text: '海外无污染 DoH', cls: 'proxy' }
    case 'ip_literal':
      return { text: 'IP 字面量（免解析）', cls: '' }
    case 'dns_engine_disabled':
      return { text: '内置 DNS 处理', cls: '' }
    default:
      return { text: '未知域防污染序列', cls: 'proxy' }
  }
}

function parseFallbackTraceTarget(rawInput, fallbackPort) {
  const raw = String(rawInput || '').trim()
  if (!raw) return { host: '', port: fallbackPort }
  if (raw.includes('://')) {
    try {
      const u = new URL(raw)
      const p = u.port ? Number(u.port) : u.protocol === 'http:' ? 80 : fallbackPort
      return { host: u.hostname.replace(/^\[|\]$/g, ''), port: p || fallbackPort }
    } catch {
      return { host: raw, port: fallbackPort }
    }
  }
  const clean = raw.split(/[/?#]/)[0]
  if (clean.startsWith('[')) {
    const m = clean.match(/^\[([^\]]+)\](?::(\d+))?$/)
    if (m) return { host: m[1], port: m[2] ? Number(m[2]) : fallbackPort }
  }
  const colons = (clean.match(/:/g) || []).length
  if (colons === 1) {
    const [h, p] = clean.split(':')
    return { host: h, port: Number(p) || fallbackPort }
  }
  return { host: clean, port: fallbackPort }
}

const testVerdictInfo = computed(() => {
  const ev = testResult.value?.evaluations?.[0]
  if (!ev) return null
  if (ev.outbound) {
    const matched = (ev.rules || []).find((r) => r.result === 'matched')
    return {
      outbound: ev.outbound,
      label: formatOutboundBadge(ev.outbound),
      ruleExpr: matched?.expression || null,
      source: matched?.source || null,
      dstIp: ev.dst_ip || null,
    }
  }
  const fb = data.fallbackRule?.outbound || parsedRouting.value.fallback || resolveDefaultProxyOutbound()
  const matched = (ev.rules || []).find((r) => r.result === 'matched' || r.result === 'match' || r.matched === true)
  if (matched) {
    const expr = String(matched.expression || '').trim()
    const out = matched.outbound || matched.target || matched.action || fb
    return {
      outbound: out,
      label: formatOutboundBadge(out),
      ruleExpr: expr,
      source: matched.source || null,
      dstIp: ev.dst_ip || null,
    }
  }
  return { outbound: fb, label: `${formatOutboundBadge(fb)}（兜底）`, ruleExpr: `fallback: ${fb}`, source: null, dstIp: ev.dst_ip || null }
})

async function runRouteTest() {
  const d = testDomain.value.trim()
  if (testing.value || !d) return
  const portVal = testPort.value === '' || testPort.value === null || testPort.value === undefined ? 0 : Number(testPort.value)
  if (portVal !== 0 && (!Number.isInteger(portVal) || portVal < 1 || portVal > 65535)) {
    testError.value = '端口需在 1–65535 之间（留空 0 则按 URL 协议自动推断）'
    return
  }
  testing.value = true
  testError.value = ''
  explainResult.value = null
  testResult.value = null
  try {
    const res = await sysApi.explainSysRoute({
      target: d,
      network: testNetwork.value,
      port: d.includes('://') && portVal === 443 && d.toLowerCase().startsWith('http://') ? 0 : portVal,
      src_ip: testSrcIp.value.trim(),
      mac: testMac.value.trim(),
      resolve_live: false,
    })
    explainResult.value = res
  } catch (err) {
    const st = Number(err?.status ?? -1)
    if (st === 404 || st === 0 || st === 405 || st === 501) {
      try {
        const fbTarget = parseFallbackTraceTarget(d, portVal || 443)
        testResult.value = await api.routingTrace(fbTarget.host, fbTarget.port, testNetwork.value)
      } catch (e2) {
        testError.value = e2.message || '路由推演失败'
      }
    } else {
      testError.value = err?.message || '路由推演失败'
    }
  } finally {
    testing.value = false
  }
}

async function refreshAll() {
  if (refreshing.value) return
  refreshing.value = true
  try {
    await Promise.allSettled([
      data.refreshConfig(),
      data.refreshRules(),
      data.refreshGroups(),
      typeof data.refreshConnections === 'function' ? data.refreshConnections() : null,
      loadLanDevices(true),
    ])
  } finally {
    refreshing.value = false
  }
}

let livePollTimer = null
let trafficPollTimer = null

onMounted(() => {
  loadLanDevices()
  loadDeviceTraffic()
  if (!data.config?.sources?.length || !data.rules?.length) {
    Promise.allSettled([data.refreshConfig(), data.refreshRules(), data.refreshGroups()])
  }
  if (typeof data.refreshConnections === 'function') {
    data.refreshConnections().catch(() => null)
  }
  trafficPollTimer = setInterval(() => {
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return
    if (busy.value) return
    loadDeviceTraffic()
    // 抽屉打开期间将 /sys/trace/devices (含 eBPF 直连 DNS 识别) 同步提速到 2s
    if (drawerDeviceId.value && Date.now() - lastLanPollAt >= 2000) {
      loadLanDevices(false)
    }
  }, 1500)
  livePollTimer = setInterval(() => {
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return
    if (busy.value) return
    loadLanDevices(false)
    if (typeof data.refreshConnections === 'function') {
      data.refreshConnections().catch(() => null)
    }
  }, 4500)
})

onBeforeUnmount(() => {
  if (trafficPollTimer) {
    clearInterval(trafficPollTimer)
    trafficPollTimer = null
  }
  if (livePollTimer) {
    clearInterval(livePollTimer)
    livePollTimer = null
  }
  if (msgTimer) clearTimeout(msgTimer)
})
</script>

<template>
  <div class="rl-shell">
    <!-- 顶部栏：与新版系统设置完全统一 -->
    <header class="rl-header">
      <div class="rl-head-left">
        <h1 class="rl-title">设备分流</h1>
        <span class="rl-pill mono">{{ configuredDevices.length }} 台已配置 · {{ unconfiguredLanDevices.length }} 台在线</span>
      </div>

      <!-- 路由主模式胶囊 -->
      <div class="rl-mode-capsule" role="radiogroup" aria-label="路由主模式">
        <button
          v-for="m in modes"
          :key="m.key"
          type="button"
          class="rl-mode-btn"
          :class="{ active: currentMode === m.key }"
          :disabled="!!busy"
          @click="switchMode(m.key)"
        >
          <span v-if="currentMode === m.key" class="rl-mode-dot"></span>
          <span>{{ m.name }}</span>
        </button>
      </div>

      <div class="rl-head-right">
        <button type="button" class="rl-btn" :disabled="refreshing || lanLoading" @click="refreshAll">
          {{ refreshing || lanLoading ? '刷新中…' : '刷新' }}
        </button>
        <button type="button" class="rl-btn" @click="showTestModal = true">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M9 3h6M10 3v5.2L5.2 17a2 2 0 0 0 1.7 3h10.2a2 2 0 0 0 1.7-3L14 8.2V3" />
            <path d="M8.5 14h7" />
          </svg>
          <span>路由推演</span>
        </button>
        <button type="button" class="primary rl-btn" @click="openAddDeviceModal">+ 添加设备</button>
      </div>
    </header>

    <div v-if="msg" class="rl-alert" :class="msgKind" role="status">{{ msg }}</div>

    <!-- ==================================================================
         日常设备分流 + 应用指纹 + 全局兜底场景
         ================================================================== -->
    <div class="rl-main">
      <!-- 1. 已配置设备 -->
      <section class="rl-sec">
        <div class="rl-sec-head">
          <div class="rl-sec-title-row">
            <h2 class="rl-sec-title">已配置专属分流设备</h2>
            <span class="rl-cnt mono">{{ configuredDevices.length }}</span>
          </div>
        </div>

        <div v-if="configuredDevices.length" class="rl-term-table">
          <div class="rl-term-head">
            <div>终端设备</div>
            <div>IP / MAC</div>
            <div>代理出口</div>
            <div class="ta-right">实时速率</div>
            <div class="ta-right">累计流量</div>
          </div>
          <article
            v-for="dev in configuredDevices"
            :key="dev.id"
            class="rl-dev-card rl-term-row"
            :class="{ selected: drawerDeviceId === dev.id, offline: !dev.online }"
          >
            <!-- 1. 终端设备 -->
            <div class="rd-ident">
              <div class="rd-ico" :class="[dev.online ? 'on' : 'off', { branded: !!dev.brand }]" :title="dev.evidence || dev.vendor || ''">
                <DeviceBrandIcon :brand="dev.brand" :device-type="dev.iconKind" :size="17" />
              </div>

              <div class="rd-ident-text">
                <div class="rd-name-row">
                  <input
                    v-if="renamingId === dev.id"
                    v-model="renameDraft"
                    :data-rename-input="dev.id"
                    class="rl-rename-input"
                    maxlength="32"
                    placeholder="输入备注名，留空恢复自动识别"
                    @keydown.enter.prevent="commitInlineRename(dev)"
                    @keydown.esc.prevent="renamingId = ''"
                    @blur="commitInlineRename(dev)"
                  />
                  <button
                    v-else
                    type="button"
                    class="rd-name-btn"
                    title="点击修改设备备注名"
                    @click="startInlineRename(dev)"
                  >
                    <span class="rd-name" :class="{ mono: !dev.isCustomName && !dev.isAutoIdentified }">{{ dev.label }}</span>
                  </button>
                  <span class="rl-dot" :class="dev.online ? 'on' : 'off'"></span>
                  <span v-if="dev.fpTag" class="rd-fp-chip" :title="dev.evidence || ''">{{ dev.fpTag }}</span>
                </div>
                <div v-if="dev.hostname && dev.hostname !== dev.label && shouldShowIpMeta(dev.label, dev.hostname)" class="rl-term-sub mono">{{ dev.hostname }}</div>
                <div v-if="dev.spotlight?.totalCount" class="rl-unifi-apps" @click.stop="openDeviceDrawer(dev)">
                  <div class="rl-app-stack">
                    <span
                      v-for="item in dev.spotlight.icons"
                      :key="item.key"
                      class="rl-stack-ico"
                      :class="{ live: item.isLive || item.active_conns > 0 }"
                      :title="`${item.name} ${formatOccMetric(item)}`"
                    >
                      <ServiceIcon v-if="item.icon_key" :name="item.icon_key" :size="12" />
                      <span v-else class="rl-occ-dot" :style="{ background: item.color }"></span>
                    </span>
                    <span v-if="dev.spotlight.overflowCount > 0" class="rl-stack-more mono">+{{ dev.spotlight.overflowCount }}</span>
                  </div>
                  <span class="rl-app-focus">
                    <template v-if="dev.spotlight.isLive && dev.spotlight.leadApp">
                      <span class="rl-eq" aria-hidden="true"><i></i><i></i><i></i></span>
                      <span class="focus-lead">{{ dev.spotlight.leadApp.app_name || dev.spotlight.leadApp.name }}</span>
                    </template>
                    <template v-else>
                      <span class="focus-sub">{{ dev.spotlight.topNames }}</span>
                    </template>
                  </span>
                </div>
              </div>
            </div>

            <!-- 2. IP / MAC -->
            <div class="rl-ip-cell mono">
              <div class="rl-ip-val">{{ dev.ip || '按 MAC 匹配' }}</div>
              <div class="rl-mac-row">
                <span class="rl-mac-val">{{ dev.mac || '按 IP 匹配' }}</span>
                <span v-if="dev.randomMac" class="rd-rand-tag" :title="dev.evidence || '设备开启了随机私有 Wi-Fi MAC'">随机</span>
                <span v-if="dev.ipConflict" class="rd-conflict-tag" title="检测到同一 IP 存在多个不同 MAC，请检查主路由 DHCP 地址冲突">冲突</span>
                <span v-if="!dev.online" class="rd-off-tag">离线</span>
              </div>
            </div>

            <!-- 3. 代理出口 -->
            <div class="rd-acts">
              <select
                class="rl-select"
                :value="dev.base || 'none'"
                :disabled="!!busy"
                :aria-label="`${dev.label} 默认流量`"
                @change="setDeviceServiceRoute(dev.id, 'base', $event.target.value)"
              >
                <option v-for="opt in baseOutboundOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
                <option
                  v-if="dev.base && dev.base !== 'none' && !baseOutboundOptions.some((o) => o.value === dev.base)"
                  :value="dev.base"
                >
                  {{ formatShortOutboundBadge(dev.base) }}
                </option>
              </select>

              <button
                type="button"
                class="rl-btn-sm"
                :class="{ active: drawerDeviceId === dev.id }"
                :disabled="!!busy"
                :title="[...dev.serviceEntries.map((s) => `${s.shortName} → ${formatShortOutboundBadge(s.outbound)}`), ...(dev.customRules || []).map((c) => `${c.type === 'geosite' ? `geosite:${c.value}` : c.value} → ${formatShortOutboundBadge(c.outbound)}`)].join(' · ') || '配置应用平台细分分流'"
                @click="openDeviceDrawer(dev)"
              >
                细分<span v-if="dev.serviceCount > 0" class="mono">({{ dev.serviceCount }})</span>
              </button>

              <button
                type="button"
                class="rl-btn-sm danger"
                title="移除此设备全部规则"
                :disabled="!!busy"
                @click="removeDeviceAllRules(dev.id)"
              >
                ×
              </button>
            </div>

            <!-- 4. 实时速率（镜像双向流量冲击柱） -->
            <div
              class="rl-wave-box rl-impulse-cell"
              :title="`实时 ↑ ${dev.wave.upRateCompact} / ↓ ${dev.wave.downRateCompact} · 峰值 ${dev.wave.peakLabel}`"
              @click="openDeviceDrawer(dev)"
            >
              <svg class="rl-wave-svg rl-impulse-svg" viewBox="0 0 92 28" width="92" height="28" aria-hidden="true">
                <template v-for="(bar, bi) in dev.wave.bars" :key="bi">
                  <rect :x="bar.x" :y="bar.yUp" :width="bar.w" :height="bar.hUp" rx="0.95" fill="#3b82f6" :opacity="bar.upActive ? 0.95 : 0.28" />
                  <rect :x="bar.x" :y="bar.yDown" :width="bar.w" :height="bar.hDown" rx="0.95" fill="#22c55e" :opacity="bar.downActive ? 0.95 : 0.25" />
                </template>
              </svg>
              <div class="rl-rate-stack mono">
                <span class="r-up" :class="{ active: dev.wave.upRateBps >= 256 }">↑ {{ dev.wave.upRateCompact }}</span>
                <span class="r-down" :class="{ active: dev.wave.downRateBps >= 256 }">↓ {{ dev.wave.downRateCompact }}</span>
              </div>
            </div>

            <!-- 5. 累计流量 -->
            <div class="rl-total-cell mono" @click="openDeviceDrawer(dev)">
              <div class="t-row"><span class="t-arrow up">↑</span><span class="t-val">{{ dev.stats.upCompact }}</span></div>
              <div class="t-row"><span class="t-arrow down">↓</span><span class="t-val strong">{{ dev.stats.downCompact }}</span></div>
            </div>
          </article>
        </div>

        <div v-else class="rl-empty">
          暂未配置设备专属分流，可直接在下方局域网在线终端快速指派出口，或点击右上角「+ 添加设备」。
        </div>
      </section>

      <!-- 2. 局域网在线终端 -->
      <section class="rl-sec">
        <div class="rl-sec-head">
          <div class="rl-sec-title-row">
            <h2 class="rl-sec-title">局域网在线终端</h2>
            <span class="rl-cnt mono">{{ unconfiguredLanDevices.length }}</span>
            <span class="rl-pill ok live-badge"><i class="dot"></i>实时识别</span>
          </div>
        </div>

        <div v-if="unconfiguredLanDevices.length" class="rl-term-table">
          <div class="rl-term-head">
            <div>终端设备</div>
            <div>IP / MAC</div>
            <div>代理出口</div>
            <div class="ta-right">实时速率</div>
            <div class="ta-right">累计流量</div>
          </div>
          <article
            v-for="d in unconfiguredLanDevices"
            :key="d.id"
            class="rl-lan-row rl-term-row"
            :class="{ selected: drawerDeviceId === d.id }"
          >
            <!-- 1. 终端设备 -->
            <div class="rd-ident">
              <div class="rd-ico on" :class="{ branded: !!d.brand }" :title="d.evidence || d.vendor || '点击名称可自定义备注'">
                <DeviceBrandIcon :brand="d.brand" :device-type="d.iconKind" :size="17" />
              </div>
              <div class="rd-ident-text">
                <div class="rd-name-row">
                  <input
                    v-if="renamingId === d.id"
                    v-model="renameDraft"
                    :data-rename-input="d.id"
                    class="rl-rename-input"
                    maxlength="32"
                    placeholder="输入备注名，留空恢复自动识别"
                    @keydown.enter.prevent="commitInlineRename(d)"
                    @keydown.esc.prevent="renamingId = ''"
                    @blur="commitInlineRename(d)"
                  />
                  <button v-else type="button" class="rd-name-btn" :title="d.evidence ? `${d.evidence} · 点击自定义备注` : '点击自定义设备备注'" @click="startInlineRename(d)">
                    <span class="rd-name" :class="{ mono: !d.isCustomName && !d.isAutoIdentified }">{{ d.label }}</span>
                  </button>
                  <span class="rl-dot on"></span>
                  <span v-if="d.fpTag" class="rd-fp-chip" :title="d.evidence || ''">{{ d.fpTag }}</span>
                </div>
                <div v-if="d.hostname && d.hostname !== d.label && shouldShowIpMeta(d.label, d.hostname)" class="rl-term-sub mono">{{ d.hostname }}</div>
                <div v-if="d.spotlight?.totalCount" class="rl-unifi-apps" @click.stop="openDeviceDrawer(d)">
                  <div class="rl-app-stack">
                    <span
                      v-for="item in d.spotlight.icons"
                      :key="item.key"
                      class="rl-stack-ico"
                      :class="{ live: item.isLive || item.active_conns > 0 }"
                      :title="`${item.name} ${formatOccMetric(item)}`"
                    >
                      <ServiceIcon v-if="item.icon_key" :name="item.icon_key" :size="12" />
                      <span v-else class="rl-occ-dot" :style="{ background: item.color }"></span>
                    </span>
                    <span v-if="d.spotlight.overflowCount > 0" class="rl-stack-more mono">+{{ d.spotlight.overflowCount }}</span>
                  </div>
                  <span class="rl-app-focus">
                    <template v-if="d.spotlight.isLive && d.spotlight.leadApp">
                      <span class="rl-eq" aria-hidden="true"><i></i><i></i><i></i></span>
                      <span class="focus-lead">{{ d.spotlight.leadApp.app_name || d.spotlight.leadApp.name }}</span>
                    </template>
                    <template v-else>
                      <span class="focus-sub">{{ d.spotlight.topNames }}</span>
                    </template>
                  </span>
                </div>
              </div>
            </div>

            <!-- 2. IP / MAC -->
            <div class="rl-ip-cell mono">
              <div class="rl-ip-val">{{ d.ip || '按 MAC 匹配' }}</div>
              <div class="rl-mac-row">
                <span class="rl-mac-val">{{ d.mac || '按 IP 匹配' }}</span>
                <span v-if="d.randomMac" class="rd-rand-tag" :title="d.evidence || '设备开启了随机私有 Wi-Fi MAC'">随机</span>
                <span v-if="d.ipConflict" class="rd-conflict-tag" title="检测到同一 IP 存在多个不同 MAC，请检查主路由 DHCP 地址冲突">冲突</span>
              </div>
            </div>

            <!-- 3. 代理出口 -->
            <div class="rl-lan-acts">
              <select
                class="rl-select"
                :disabled="!!busy"
                :aria-label="`为 ${d.label} 指派默认出口`"
                @change="if ($event.target.value) { setDeviceServiceRoute(d.id, 'base', $event.target.value); $event.target.value = '' }"
              >
                <option value="">跟随全局分流…</option>
                <option v-for="opt in quickAssignOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
              </select>
              <button type="button" class="rl-btn-sm" :disabled="!!busy" @click="openDeviceDrawer(d)">细分配置</button>
            </div>

            <!-- 4. 实时速率（镜像双向流量冲击柱） -->
            <div
              class="rl-wave-box rl-impulse-cell"
              :title="`实时 ↑ ${d.wave.upRateCompact} / ↓ ${d.wave.downRateCompact} · 累计 ${d.stats.totalLabel}`"
              @click="openDeviceDrawer(d)"
            >
              <svg class="rl-wave-svg rl-impulse-svg" viewBox="0 0 92 28" width="92" height="28" aria-hidden="true">
                <template v-for="(bar, bi) in d.wave.bars" :key="bi">
                  <rect :x="bar.x" :y="bar.yUp" :width="bar.w" :height="bar.hUp" rx="0.95" fill="#3b82f6" :opacity="bar.upActive ? 0.95 : 0.28" />
                  <rect :x="bar.x" :y="bar.yDown" :width="bar.w" :height="bar.hDown" rx="0.95" fill="#22c55e" :opacity="bar.downActive ? 0.95 : 0.25" />
                </template>
              </svg>
              <div class="rl-rate-stack mono">
                <span class="r-up" :class="{ active: d.wave.upRateBps >= 256 }">↑ {{ d.wave.upRateCompact }}</span>
                <span class="r-down" :class="{ active: d.wave.downRateBps >= 256 }">↓ {{ d.wave.downRateCompact }}</span>
              </div>
            </div>

            <!-- 5. 累计流量 -->
            <div class="rl-total-cell mono" @click="openDeviceDrawer(d)">
              <div class="t-row"><span class="t-arrow up">↑</span><span class="t-val">{{ d.stats.upCompact }}</span></div>
              <div class="t-row"><span class="t-arrow down">↓</span><span class="t-val strong">{{ d.stats.downCompact }}</span></div>
            </div>
          </article>
        </div>

        <div v-else class="rl-empty subtle">
          {{ lanLoading ? '正在扫描经由本网关的终端…' : '暂无经由本网关的在线终端' }}
        </div>
      </section>
    </div>

    <!-- 右侧滑出：单设备细分抽屉 -->
    <DeviceServiceDrawer
      :open="Boolean(activeDrawerDevice)"
      :device="activeDrawerDevice"
      :wave="activeDrawerDevice ? deviceWave(activeDrawerDevice.ip, activeDrawerDevice.mac, activeDrawerDevice.stats) : null"
      :app-waves="activeDrawerDevice ? appWavesForDevice(activeDrawerDevice) : {}"
      :server-now-ms="serverClockMs"
      :custom-rules="activeDrawerDevice?.customRules || []"
      :geodata-tags="geodataTags"
      :base-options="baseOutboundOptions"
      :service-options="serviceOutboundOptions"
      :default-proxy-outbound="defaultProxyOutbound"
      :busy="busy"
      :status-msg="msg"
      :status-kind="msgKind"
      :sync-version="drawerSyncVersion"
      @close="closeDeviceDrawer"
      @rename="({ device, name }) => persistDeviceAlias(device.id, device.mac, name, device.ip || '')"
      @set-service="({ device, serviceKey, outbound }) => setDeviceServiceRoute(device.id, serviceKey, outbound)"
      @set-group="setDeviceGroupServices"
      @set-custom-rule="setDeviceCustomRule"
      @clear-all-services="clearAllDeviceServices"
      @remove-device="removeDeviceAllRules"
    />

    <!-- 弹窗：添加设备 -->
    <div v-if="showAddDeviceModal" class="rl-modal-bg" @click.self="showAddDeviceModal = false">
      <div class="rl-modal" role="dialog" aria-modal="true" aria-label="添加设备分流">
        <div class="rl-modal-head">
          <h3>添加设备分流</h3>
          <button type="button" class="rl-btn-sm" @click="showAddDeviceModal = false">×</button>
        </div>
        <div class="rl-modal-body">
          <div v-if="unconfiguredLanDevices.length" class="rl-field">
            <span class="rl-field-lbl">经由本网关的在线终端</span>
            <div class="rl-chip-wrap">
              <button
                v-for="d in unconfiguredLanDevices"
                :key="d.id"
                type="button"
                class="rl-chip"
                :class="{ active: (bindMode === 'mac' && d.mac && selectedDeviceMac.toLowerCase() === d.mac) || (bindMode === 'ip' && d.ip && selectedDeviceIp === d.ip) }"
                @click="onSelectLanInModal(d)"
              >
                <b>{{ d.label }}</b>
                <span v-if="d.mac" class="mono">{{ d.mac }}</span>
              </button>
            </div>
          </div>
          <div v-if="modalArpOnlyCandidates.length" class="rl-field">
            <span class="rl-field-lbl">同网段发现（暂未走本网关）</span>
            <div class="rl-chip-wrap">
              <button
                v-for="d in modalArpOnlyCandidates"
                :key="d.id"
                type="button"
                class="rl-chip"
                :class="{ active: (bindMode === 'mac' && d.mac && selectedDeviceMac.toLowerCase() === d.mac) || (bindMode === 'ip' && d.ip && selectedDeviceIp === d.ip) }"
                @click="onSelectLanInModal(d)"
              >
                <b>{{ d.label }}</b>
                <span v-if="d.mac" class="mono">{{ d.mac }}</span>
              </button>
            </div>
          </div>

          <div class="rl-mode-capsule sm">
            <button type="button" class="rl-mode-btn" :class="{ active: bindMode === 'mac' }" @click="bindMode = 'mac'">按 MAC 匹配</button>
            <button type="button" class="rl-mode-btn" :class="{ active: bindMode === 'ip' }" @click="bindMode = 'ip'">按 IP 匹配</button>
          </div>

          <div class="rl-modal-grid">
            <label v-if="bindMode === 'mac'" class="rl-field">
              <span class="rl-field-lbl">MAC 地址</span>
              <input v-model="selectedDeviceMac" class="mono" placeholder="aa:bb:cc:dd:ee:ff" />
            </label>
            <label v-else class="rl-field">
              <span class="rl-field-lbl">局域网 IP</span>
              <input v-model="selectedDeviceIp" class="mono" placeholder="192.0.2.100" />
            </label>
            <label class="rl-field">
              <span class="rl-field-lbl">设备备注名（可选）</span>
              <input v-model="deviceName" maxlength="32" placeholder="如：客厅 Apple TV" />
            </label>
          </div>

          <label class="rl-field">
            <span class="rl-field-lbl">基础默认流量</span>
            <select v-model="modalBaseOutbound">
              <option v-for="opt in baseOutboundOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
            </select>
          </label>
        </div>
        <div class="rl-modal-foot">
          <button type="button" class="rl-btn" @click="showAddDeviceModal = false">取消</button>
          <button type="button" class="primary rl-btn" :disabled="!canSubmitDevice || !!busy" @click="submitAddDevice">
            下一步：配置细分
          </button>
        </div>
      </div>
    </div>

    <!-- 弹窗：双核路由与 DNS 链路推演 -->
    <div v-if="showTestModal" class="rl-modal-bg" @click.self="closeExplainModal" @keydown.esc="closeExplainModal">
      <div class="rl-modal rl-explain-modal" role="dialog" aria-modal="true" aria-labelledby="explain-modal-title">
        <div class="rl-modal-head">
          <h3 id="explain-modal-title">路由与 DNS 链路推演</h3>
          <button type="button" class="rl-btn-sm" aria-label="关闭路由推演窗口" @click="closeExplainModal">×</button>
        </div>
        <div class="rl-modal-body">
          <div class="rl-test-bar">
            <input
              v-model="testDomain"
              class="mono"
              style="flex: 1"
              aria-label="目标 URL、域名或 IP"
              placeholder="输入 URL / 域名 / IP，如 https://www.netflix.com/watch"
              @keyup.enter="runRouteTest"
            />
            <div class="rl-mode-capsule sm" role="radiogroup" aria-label="传输层协议">
              <button type="button" class="rl-mode-btn mono" :class="{ active: testNetwork === 'tcp' }" @click="testNetwork = 'tcp'">TCP</button>
              <button type="button" class="rl-mode-btn mono" :class="{ active: testNetwork === 'udp' }" @click="testNetwork = 'udp'">UDP</button>
            </div>
            <input v-model.number="testPort" type="number" class="mono" style="width: 78px" aria-label="目标端口" placeholder="443" />
            <button type="button" class="primary rl-btn" :disabled="testing" @click="runRouteTest">
              {{ testing ? '推演中…' : '开始推演' }}
            </button>
          </div>

          <div class="rl-chip-wrap">
            <button v-for="p in testPresets" :key="p" type="button" class="rl-chip mono" @click="testDomain = p; runRouteTest()">{{ p }}</button>
          </div>

          <!-- 局域网终端快速选择与源身份模拟 -->
          <div class="rl-explain-devbox">
            <div v-if="allExplainDevices.length" class="rl-chip-wrap">
              <button
                type="button"
                class="rl-chip"
                :class="{ active: !selectedExplainDeviceId && !testMac && !testSrcIp }"
                @click="selectExplainDevice(null)"
              >
                全局默认视角
              </button>
              <button
                v-for="dev in allExplainDevices.slice(0, 8)"
                :key="dev.id"
                type="button"
                class="rl-chip"
                :class="{ active: selectedExplainDeviceId === dev.id }"
                @click="selectExplainDevice(dev)"
              >
                <b>{{ dev.label }}</b>
                <span v-if="dev.ip" class="mono">{{ dev.ip }}</span>
              </button>
            </div>
            <div class="rl-modal-grid">
              <label class="rl-field">
                <span class="rl-field-lbl">模拟终端 MAC（匹配 <code>mac(...)</code> 规则）</span>
                <input v-model="testMac" class="mono" placeholder="可选，如 aa:bb:cc:dd:ee:ff" @input="selectedExplainDeviceId = ''" />
              </label>
              <label class="rl-field">
                <span class="rl-field-lbl">模拟终端源 IP（匹配 <code>sip(...)</code> 规则）</span>
                <input v-model="testSrcIp" class="mono" placeholder="可选，如 192.0.2.100" @input="selectedExplainDeviceId = ''" />
              </label>
            </div>
          </div>

          <div v-if="testError" class="rl-alert bad" role="alert">{{ testError }}</div>

          <!-- 三段式双核推演结果 -->
          <div v-if="explainResult" class="rl-explain-chain">
            <!-- Stage 1: OxiDNS -->
            <section class="rl-stage-card">
              <div class="rl-stage-head">
                <span class="rl-stage-num">①</span>
                <span class="rl-stage-title">{{ explainResult.dns?.status ? 'OxiDNS 最近匹配查询' : 'OxiDNS 解析与防污染分类' }}</span>
                <span class="rl-pill" :class="formatDnsClassification(explainResult.dns).cls">
                  {{ formatDnsClassification(explainResult.dns).text }}
                </span>
                <span v-if="explainResult.dns?.latency_ms != null" class="mono rl-muted-hint">{{ explainResult.dns.latency_ms }} ms</span>
              </div>
              <div class="rl-stage-tags">
                <span class="rl-pill mono">管线: {{ explainResult.dns?.pipeline_stage || '—' }}</span>
                <span v-if="explainResult.dns?.upstream_group" class="rl-pill mono">上游组 {{ explainResult.dns.upstream_group }}</span>
                <span v-if="explainResult.dns?.upstream" class="rl-pill mono">上游 {{ explainResult.dns.upstream }}</span>
                <span v-if="explainResult.dns?.client_ip" class="rl-pill mono">查询客户端 {{ explainResult.dns.client_ip }}</span>
                <span v-if="explainResult.dns?.rcode" class="rl-pill mono">{{ explainResult.dns.rcode }}</span>
                <span v-if="explainResult.dns?.timestamp_ms" class="rl-pill mono">{{ new Date(explainResult.dns.timestamp_ms).toLocaleString() }}</span>
                <span v-if="explainResult.dns?.adblock_hit" class="rl-pill bad">去广告命中</span>
                <span v-if="explainResult.dns?.custom_allow_hit" class="rl-pill ok">白名单放行</span>
                <span v-if="explainResult.dns?.learned_cn_hit" class="rl-pill ok">learned_cn 命中</span>
                <span v-if="explainResult.dns?.bypass_cn_guard_hit" class="rl-pill ok">防回环免检</span>
                <span v-if="explainResult.dns?.cn_ip_match" class="rl-pill ok">CN-IP 命中</span>
              </div>
              <div v-if="explainResult.dns?.resolved_ips?.length" class="rl-stage-kv mono">
                解析 IP：{{ explainResult.dns.resolved_ips.join(', ') }}
              </div>
              <div v-if="explainResult.dns?.note" class="rl-muted-hint">{{ explainResult.dns.note }}</div>
              <details v-if="explainResult.dns?.steps?.length" class="rl-stage-kv">
                <summary>查看 OxiDNS 实际执行步骤</summary>
                <ol><li v-for="(step, index) in explainResult.dns.steps" :key="index" class="mono">
                  {{ step.sequence_tag }} / {{ step.kind }} {{ step.tag || '' }} → {{ step.outcome }}
                </li></ol>
              </details>
            </section>

            <!-- Stage 2: :9526 eBPF Projection -->
            <section class="rl-stage-card">
              <div class="rl-stage-head">
                <span class="rl-stage-num">②</span>
                <span class="rl-stage-title">:9526 eBPF 域名投影缓存状态</span>
                <span
                  class="rl-pill"
                  :class="!explainResult.projection?.reachable ? '' : explainResult.projection.applied_in_ebpf ? 'ok' : explainResult.projection.found ? 'proxy' : ''"
                >
                  {{
                    !explainResult.projection?.reachable
                      ? '投影桥未连接'
                      : explainResult.projection.applied_in_ebpf
                        ? '内核直连投影可用'
                        : explainResult.projection.kernel_entries?.length
                          ? '有内核条目'
                          : explainResult.projection.found ? '有域名证据' : '暂无投影证据'
                  }}
                </span>
              </div>
              <div v-if="explainResult.projection?.reachable && explainResult.projection?.found" class="rl-stage-tags">
                <span v-if="explainResult.projection.remaining_ttl_secs != null" class="rl-pill mono">证据最短剩余 TTL {{ explainResult.projection.remaining_ttl_secs }}s</span>
                <span v-if="explainResult.projection.has_domain_bitmap" class="rl-pill ok">已生成域名规则位图</span>
                <span v-if="explainResult.projection.owners?.length" class="rl-pill mono">
                  归属域: {{ explainResult.projection.owners.join(', ') }}
                </span>
              </div>
              <div v-else-if="explainResult.projection?.error" class="rl-muted-hint mono">
                {{ explainResult.projection.error }}
              </div>
              <div v-if="explainResult.projection?.l1_dns" class="rl-stage-kv mono">
                内核 L1 条目 {{ explainResult.projection.l1_dns.ip }} · 累计命中 {{ explainResult.projection.l1_dns.hits }}
              </div>
              <div v-for="entry in explainResult.projection?.kernel_entries || []" :key="entry.ip" class="rl-stage-kv mono">
                {{ entry.ip }} · 出站编号 {{ entry.outbound_id }} · 累计命中 {{ entry.hit_count }}
              </div>
            </section>

            <!-- Stage 3: honk-core Routing & Active Node -->
            <section class="rl-stage-card">
              <div class="rl-stage-head">
                <span class="rl-stage-num">③</span>
                <span class="rl-stage-title">路由规则与出口节点推演</span>
                <span v-if="explainResult.routing?.outbound" class="rl-pill" :class="outboundPillClass(explainResult.routing.outbound)">
                  {{ formatOutboundBadge(explainResult.routing.outbound) }}
                  <template v-if="explainResult.routing?.matched_rule?.must"> (must)</template>
                </span>
              </div>

              <div v-if="explainResult.routing?.error" class="rl-alert bad">{{ explainResult.routing.error }}</div>
              <template v-else>
                <p v-if="explainResult.routing?.evidence === 'static' && !explainResult.routing.destination_address_supplied" class="rl-muted-hint">
                  当前按域名推演，未提供实际目标 IP。
                </p>
                <div v-if="explainResult.routing?.matched_rule" class="rl-stage-kv">
                  <div>
                    命中规则：<code class="mono">{{ explainResult.routing.matched_rule.expression }}</code>
                  </div>
                  <div v-if="explainResult.routing.matched_rule.source" class="rl-muted-hint mono">
                    源文件位置：{{ explainResult.routing.matched_rule.source.file }}:{{ explainResult.routing.matched_rule.source.line }}
                  </div>
                </div>
                <div v-if="explainResult.routing?.outbound_group" class="rl-stage-tags">
                  <span class="rl-pill proxy">策略组: {{ explainResult.routing.outbound_group.name }}</span>
                  <span v-if="explainResult.routing.outbound_group.policy" class="rl-pill mono">
                    策略: {{ explainResult.routing.outbound_group.policy }}
                  </span>
                  <span v-if="explainResult.routing.outbound_group.selected_node" class="rl-pill ok">
                    推演节点 {{ explainResult.routing.outbound_group.selected_node }}
                    <template v-if="explainResult.routing.outbound_group.selected_protocol">
                      ({{ explainResult.routing.outbound_group.selected_protocol.toUpperCase() }})
                    </template>
                  </span>
                  <span
                    v-if="explainResult.routing.outbound_group.alive !== undefined && explainResult.routing.outbound_group.alive !== null"
                    class="rl-pill"
                    :class="explainResult.routing.outbound_group.alive ? 'ok' : 'bad'"
                  >
                    {{ explainResult.routing.outbound_group.alive ? '节点健康在线' : '节点探测异常' }}
                  </span>
                </div>
              </template>
            </section>
            <section v-if="explainResult.flows" class="rl-stage-card">
              <div class="rl-stage-head"><span class="rl-stage-title">近期匹配连接</span></div>
              <p v-if="!explainResult.flows.available" class="rl-muted-hint">连接观测不可用</p>
              <p v-else-if="!explainResult.flows.records.length" class="rl-muted-hint">暂无匹配的用户态记录</p>
              <div v-for="flow in explainResult.flows.records" :key="flow.id" class="rl-stage-kv mono">
                {{ new Date(flow.opened_at_unix * 1000).toLocaleString() }} · {{ flow.src }} → {{ flow.dst }}
                <div>{{ flow.matched_rule }} · {{ flow.chain.join(' → ') }} · {{ flow.state }}</div>
                <div v-if="flow.dial">
                  出站建连 {{ flow.dial.elapsed_ms }}ms ·
                  {{ flow.dial.carrier_source === 'pool' ? '命中已有载体' : flow.dial.carrier_source === 'new_dial' ? '新拨载体' : '载体来源未观测' }}
                </div>
              </div>
            </section>
            <section v-if="explainResult.cake" class="rl-stage-card">
              <div class="rl-stage-head"><span class="rl-stage-title">CAKE 队列统计</span></div>
              <p class="rl-muted-hint">{{ !explainResult.cake.available ? '队列统计不可用' : explainResult.cake.qdiscs.length ? '以下为接口累计值，单条连接的 tin 未观测。' : '当前未发现 CAKE 队列' }}</p>
              <details v-for="queue in explainResult.cake.qdiscs" :key="`${queue.dev}-${queue.handle}`" class="rl-stage-kv mono">
                <summary>{{ queue.dev }} {{ queue.handle }} · 丢包 {{ queue.drops ?? '—' }}</summary>
                <pre>{{ JSON.stringify(queue.tins ?? queue, null, 2) }}</pre>
              </details>
            </section>
          </div>

          <!-- 纯 honk-core 模式降级兼容结果 -->
          <div v-else-if="testVerdictInfo" class="rl-verdict">
            <div class="rl-verdict-row">
              <span>判定出站：</span>
              <span class="rl-pill" :class="outboundPillClass(testVerdictInfo.outbound)">
                {{ testVerdictInfo.label }}
              </span>
              <span v-if="testVerdictInfo.dstIp" class="mono rl-muted-hint">({{ testVerdictInfo.dstIp }})</span>
            </div>
            <div v-if="testVerdictInfo.ruleExpr" class="mono rl-muted-hint">命中规则：{{ testVerdictInfo.ruleExpr }}</div>
            <div v-if="testVerdictInfo.source" class="mono rl-muted-hint">
              源文件位置：{{ testVerdictInfo.source.file }}:{{ testVerdictInfo.source.line }}
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.rl-shell {
  width: 100%;
  max-width: 1440px;
  margin: 0 auto;
  padding: 20px 26px 48px;
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.rl-header {
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  align-items: center;
  min-height: 36px;
  gap: 14px;
}

.rl-head-left {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.rl-head-right {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
}

.rl-title {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  color: var(--ink);
  letter-spacing: -0.02em;
  line-height: 1.2;
}

.rl-mode-capsule {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px;
  border-radius: 11px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
}
.rl-mode-capsule.sm { border-radius: 8px; }

.rl-mode-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 14px;
  border-radius: 8px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--ink-2);
  font-size: var(--fs-sm);
  font-weight: 500;
  white-space: nowrap;
}
.rl-mode-capsule.sm .rl-mode-btn { padding: 4px 10px; font-size: var(--fs-xs); border-radius: 6px; }
.rl-mode-btn.active {
  background: var(--card-bg);
  border-color: var(--line);
  color: var(--ink);
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.12);
}

.rl-mode-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ok);
}

.rl-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: 33px;
  padding: 5px 13px;
  border-radius: 9px;
  background: var(--card-bg);
  border: 1px solid var(--line);
  color: var(--ink-2);
  font-size: var(--fs-sm);
  font-weight: 500;
  white-space: nowrap;
  box-shadow: var(--card-shadow);
}
.rl-btn:hover:not(:disabled) {
  color: var(--ink);
  border-color: color-mix(in srgb, var(--accent) 46%, var(--line));
  background: var(--btn-hover);
}
.rl-btn.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
  font-weight: 600;
  padding: 5px 14px;
  box-shadow: none;
}
.rl-btn.primary:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 88%, #fff);
  color: #fff;
}
.rl-btn-sm {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  min-height: 28px;
  padding: 4px 10px;
  border-radius: 8px;
  background: var(--card-bg);
  border: 1px solid var(--line);
  color: var(--ink-2);
  font-size: var(--fs-xs);
  white-space: nowrap;
}
.rl-btn-sm.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
  font-weight: 600;
}
.rl-btn-sm.primary:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 88%, #fff);
  color: #fff;
}
.rl-btn-sm.danger:hover:not(:disabled) {
  border-color: var(--bad);
  color: var(--bad);
  background: color-mix(in srgb, var(--bad) 12%, transparent);
}
.rl-btn.active,
.rl-btn-sm.active {
  background: var(--accent-wash);
  border-color: var(--accent);
  color: var(--ink);
}

.rl-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: var(--fs-xs);
  border: 1px solid var(--line-soft);
  background: var(--subtle-fill);
  color: var(--ink-2);
  white-space: nowrap;
}
.rl-pill .dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.rl-pill.ok { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 35%, var(--line-soft)); background: color-mix(in srgb, var(--ok) 10%, transparent); }
.rl-pill.proxy { color: var(--accent); border-color: color-mix(in srgb, var(--accent) 35%, var(--line-soft)); background: var(--accent-wash); }
.rl-pill.bad { color: var(--bad); border-color: color-mix(in srgb, var(--bad) 35%, var(--line-soft)); background: color-mix(in srgb, var(--bad) 10%, transparent); }

.rl-alert {
  padding: 9px 14px;
  border-radius: 9px;
  font-size: var(--fs-sm);
  border: 1px solid var(--line);
  background: var(--subtle-fill);
}
.rl-alert.ok { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 40%, var(--line)); background: color-mix(in srgb, var(--ok) 8%, transparent); }
.rl-alert.bad { color: var(--bad); border-color: color-mix(in srgb, var(--bad) 40%, var(--line)); background: color-mix(in srgb, var(--bad) 8%, transparent); }

.rl-main {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.rl-sec {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.rl-sec-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.rl-sec-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.rl-sec-title {
  margin: 0;
  font-size: var(--fs-md);
  font-weight: 650;
  color: var(--ink);
}

.rl-cnt {
  font-size: var(--fs-xs);
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--subtle-fill);
  color: var(--ink-2);
}

.rl-muted-hint {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

/* Layout 1B: 对齐 5 列终端表（保留 rl-dev-card / rl-lan-row 类名） */
.rl-term-table {
  border-radius: 12px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
}

.rl-term-head,
.rl-term-row {
  display: grid;
  grid-template-columns: minmax(210px, 1.45fr) minmax(140px, 0.95fr) minmax(190px, 1.2fr) minmax(174px, 1.05fr) minmax(96px, 0.65fr);
  column-gap: 12px;
  align-items: center;
  padding: 0 15px;
}

.rl-term-head {
  min-height: 32px;
  font-size: 11.5px;
  font-weight: 550;
  color: var(--ink-3);
  background: color-mix(in srgb, var(--sunk) 55%, transparent);
  border-bottom: 1px solid var(--line-soft);
}

.rl-term-head .ta-right {
  text-align: right;
}

.rl-dev-card.rl-term-row,
.rl-lan-row.rl-term-row {
  display: grid;
  flex-direction: unset;
  gap: 0 12px;
  padding: 10px 15px;
  border: none;
  border-radius: 0;
  border-bottom: 1px solid var(--line-soft);
  background: transparent;
  box-shadow: none;
  transition: background 0.14s ease;
}

.rl-dev-card.rl-term-row:last-child,
.rl-lan-row.rl-term-row:last-child {
  border-bottom: none;
}

.rl-dev-card.rl-term-row:hover,
.rl-lan-row.rl-term-row:hover {
  background: color-mix(in srgb, var(--sunk) 45%, transparent);
}

.rl-dev-card.rl-term-row.selected,
.rl-lan-row.rl-term-row.selected {
  background: color-mix(in srgb, var(--accent-wash) 60%, transparent);
}

.rl-dev-card.rl-term-row.offline {
  opacity: 0.76;
}

.rl-term-sub {
  font-size: 11px;
  color: var(--ink-3);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.rl-ip-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  font-variant-numeric: tabular-nums;
}

.rl-ip-val {
  font-size: 12.5px;
  font-weight: 600;
  color: #3b82f6;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.rl-mac-row {
  display: flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}

.rl-mac-val {
  font-size: 11px;
  color: var(--ink-3);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.rl-wave-box.rl-impulse-cell {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding: 2px 6px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  cursor: pointer;
  min-width: 0;
}

.rl-wave-box.rl-impulse-cell:hover {
  border-color: var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 65%, transparent);
}

.rl-impulse-svg {
  width: 92px;
  height: 28px;
  flex: 0 0 auto;
  display: block;
}

.rl-rate-stack {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 1px;
  min-width: 56px;
  font-size: 11.5px;
  line-height: 1.25;
  font-variant-numeric: tabular-nums;
}

.rl-rate-stack .r-up,
.rl-rate-stack .r-down {
  color: var(--ink-3);
  white-space: nowrap;
}

.rl-rate-stack .r-up.active {
  color: #3b82f6;
  font-weight: 600;
}

.rl-rate-stack .r-down.active {
  color: #22c55e;
  font-weight: 600;
}

.rl-total-cell {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 1px;
  font-size: 11.5px;
  line-height: 1.3;
  font-variant-numeric: tabular-nums;
  cursor: pointer;
  white-space: nowrap;
}

.rl-total-cell .t-row {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.rl-total-cell .t-arrow.up { color: #3b82f6; }
.rl-total-cell .t-arrow.down { color: #22c55e; }
.rl-total-cell .t-val { color: var(--ink-3); }
.rl-total-cell .t-val.strong { color: var(--ink); font-weight: 600; }

/* 已配置设备卡片 */
.rl-dev-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.rl-dev-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 15px;
  border-radius: 12px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
}
.rl-dev-card.selected { border-color: var(--accent); }
.rl-dev-card.offline { opacity: 0.78; }

.rl-dev-top {
  display: grid;
  grid-template-columns: minmax(210px, 1.15fr) minmax(170px, 1.1fr) auto auto;
  align-items: center;
  gap: 12px;
}

.rd-ident {
  display: flex;
  align-items: center;
  gap: 11px;
  min-width: 0;
}

.rd-ico {
  width: 32px;
  height: 32px;
  border-radius: 9px;
  display: grid;
  place-items: center;
  flex: 0 0 auto;
  background: var(--subtle-fill);
  color: var(--ink-2);
}
.rd-ico.on { background: color-mix(in srgb, var(--ok) 12%, transparent); color: var(--ok); }
.rd-ico.branded { background: var(--sunk); border: 1px solid var(--line-soft); color: var(--ink); }

.rl-lan-ico {
  position: relative;
  width: 26px;
  height: 26px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  flex: 0 0 auto;
  background: var(--subtle-fill);
  color: var(--ink-2);
}
.rl-lan-ico.branded {
  background: var(--sunk);
  border: 1px solid var(--line-soft);
  color: var(--ink);
}
.rl-lan-online-dot {
  position: absolute;
  right: -2px;
  bottom: -2px;
  width: 6.5px;
  height: 6.5px;
  border-radius: 50%;
  background: var(--ok);
  border: 1.5px solid var(--panel-solid);
}

.rd-fp-chip {
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 10.5px;
  font-weight: 500;
  color: var(--ink-2);
  background: var(--sunk);
  border: 1px solid var(--line-soft);
}

.rd-rand-tag {
  margin-left: 4px;
  padding: 0 5px;
  border-radius: 4px;
  font-size: 10px;
  color: var(--ink-3);
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
}

.rd-conflict-tag {
  margin-left: 4px;
  padding: 0 5px;
  border-radius: 4px;
  font-size: 10px;
  font-weight: 600;
  color: #f59e0b;
  background: rgba(245, 158, 11, 0.12);
  border: 1px solid rgba(245, 158, 11, 0.35);
}

.rd-ident-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.rd-name-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.rd-name-btn {
  padding: 0;
  border: none;
  background: transparent;
  color: var(--ink);
  font-size: var(--fs-base);
  font-weight: 500;
  text-align: left;
  cursor: pointer;
}
.rd-name-btn:hover { color: var(--accent); }

.rl-rename-input {
  width: 150px;
  padding: 2px 7px;
  font-size: var(--fs-sm);
}

.rd-meta {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}
.rd-off-tag {
  margin-left: 6px;
  padding: 0 5px;
  border-radius: 4px;
  background: var(--subtle-fill);
}

.rl-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex: 0 0 auto;
  background: var(--ink-3);
}
.rl-dot.on { background: var(--ok); }

.rd-services {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  cursor: pointer;
  min-width: 0;
}

.rl-svc-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 8px;
  border-radius: 7px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  font-size: var(--fs-xs);
  color: var(--ink);
}
.rl-svc-pill .sp-out {
  color: var(--accent);
  font-weight: 600;
}

.rd-metrics {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 0 8px;
  border-left: 1px solid var(--line-soft);
}

.rd-metric {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 76px;
}
.rd-metric .k { font-size: var(--fs-2xs); color: var(--ink-3); }
.rd-metric .v { font-size: var(--fs-sm); font-weight: 650; color: var(--ink-2); }
.rd-metric .v.active { color: var(--ink); }
.rd-metric .sub { font-size: var(--fs-2xs); color: var(--ink-3); }

.rd-acts,
.rl-lan-acts {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.rl-select {
  width: auto;
  min-width: 118px;
}
.rl-select.sm { min-width: 96px; }

/* 局域网在线终端 */
.rl-lan-list {
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.rl-lan-row {
  display: flex;
  flex-direction: column;
  gap: 9px;
  padding: 10px 14px;
  border-radius: 11px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
}
.rl-lan-row.selected { border-color: var(--accent); }

.rl-lan-top {
  display: grid;
  grid-template-columns: 1fr auto auto;
  align-items: center;
  gap: 12px;
}

.rl-lan-left {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  min-width: 0;
}
.rl-lan-ident-text {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}
.rl-lan-head-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
}

.rl-empty {
  padding: 18px;
  border-radius: 11px;
  border: 1px dashed var(--line);
  background: var(--sunk);
  color: var(--ink-3);
  font-size: var(--fs-sm);
  text-align: center;
}

/* 实时流量波形 + 应用分段占用条 */
.rl-wave-box {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 3px 9px;
  border-radius: 8px;
  border: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 65%, transparent);
  cursor: pointer;
  min-width: 176px;
}
.rl-wave-box:hover { border-color: color-mix(in srgb, var(--accent) 45%, var(--line-soft)); }
.rl-wave-svg {
  width: 112px;
  height: 28px;
  flex: 0 0 auto;
  color: var(--accent);
  display: block;
}
.rl-wave-svg .wf-grid { stroke: var(--line-soft); stroke-width: 1; stroke-dasharray: 2 3; opacity: 0.55; }
.rl-wave-svg .wf-area { opacity: 0.4; color: var(--ink-3); }
.rl-wave-svg .wf-area.active { opacity: 1; color: var(--accent); }
.rl-wave-svg .wf-line { stroke: var(--ink-3); stroke-width: 1.25; opacity: 0.45; }
.rl-wave-svg .wf-line.active { stroke: var(--accent); stroke-width: 1.65; opacity: 1; }
.rl-wave-meta {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 1px;
  min-width: 68px;
}
.rl-wave-meta .w-rate { font-size: 11.5px; font-weight: 650; color: var(--ink-3); }
.rl-wave-meta .w-rate.active { color: var(--ink); }
.rl-wave-meta .w-sub { font-size: 10px; color: var(--ink-3); }

.rl-occ-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex: 0 0 auto;
}

.rl-unifi-apps {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-top: 3px;
  cursor: pointer;
}
.rl-app-stack {
  display: inline-flex;
  align-items: center;
}
.rl-stack-ico,
.rl-stack-more {
  width: 22px;
  height: 22px;
  border-radius: 50%;
  border: 1.5px solid var(--card-bg);
  box-shadow: 0 0 0 1px var(--line-soft);
  background: var(--sunk);
  display: inline-grid;
  place-items: center;
  overflow: hidden;
  margin-left: -6px;
}
.rl-stack-ico:first-child { margin-left: 0; }
.rl-stack-ico.live {
  box-shadow: 0 0 0 1.5px var(--accent);
  z-index: 2;
}
.rl-stack-more {
  background: var(--subtle-fill);
  color: var(--ink-3);
  font-size: 10px;
}
.rl-app-focus {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11.5px;
  color: var(--ink-3);
  min-width: 0;
}
.rl-app-focus .focus-lead {
  color: var(--ink);
  font-weight: 550;
}
.rl-unifi-apps:hover .rl-app-focus .focus-sub {
  color: var(--ink-2);
}

@keyframes rlEq1 {
  0%, 100% { transform: scaleY(0.32); opacity: 0.72; }
  50% { transform: scaleY(1); opacity: 1; }
}
@keyframes rlEq2 {
  0%, 100% { transform: scaleY(0.95); opacity: 1; }
  50% { transform: scaleY(0.38); opacity: 0.7; }
}
@keyframes rlEq3 {
  0%, 100% { transform: scaleY(0.55); opacity: 0.85; }
  45% { transform: scaleY(0.25); opacity: 0.65; }
  80% { transform: scaleY(1); opacity: 1; }
}
.rl-eq {
  display: inline-flex;
  align-items: flex-end;
  gap: 1.5px;
  height: 10px;
  flex: 0 0 auto;
}
.rl-eq i {
  display: block;
  width: 2px;
  height: 100%;
  border-radius: 999px;
  background: var(--accent);
  transform-origin: bottom center;
  will-change: transform, opacity;
}
.rl-eq i:nth-child(1) { animation: rlEq1 0.8s ease-in-out infinite; }
.rl-eq i:nth-child(2) { animation: rlEq2 0.72s ease-in-out infinite; }
.rl-eq i:nth-child(3) { animation: rlEq3 0.9s ease-in-out infinite; }
@media (prefers-reduced-motion: reduce) {
  .rl-eq i { animation: none; }
}
.live-badge {
  font-size: 11px;
}

/* 弹窗 */
.rl-modal-bg {
  position: fixed;
  inset: 0;
  z-index: 200;
  background: rgba(0, 0, 0, 0.55);
  display: grid;
  place-items: center;
  padding: 16px;
}

.rl-modal {
  width: min(520px, 100%);
  border-radius: 14px;
  border: 1px solid var(--line);
  background: var(--panel-solid, var(--card-bg));
  box-shadow: 0 18px 48px rgba(0, 0, 0, 0.35);
  overflow: hidden;
}

.rl-modal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 13px 16px;
  border-bottom: 1px solid var(--line-soft);
}
.rl-modal-head h3 { margin: 0; font-size: var(--fs-md); color: var(--ink); }

.rl-modal-body {
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.rl-modal-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.rl-modal-foot {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  padding: 12px 16px;
  border-top: 1px solid var(--line-soft);
}

.rl-field { display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.rl-field-lbl { font-size: var(--fs-xs); color: var(--ink-2); font-weight: 550; }
.rl-chip-wrap { display: flex; flex-wrap: wrap; gap: 6px; }
.rl-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 9px;
  border-radius: 999px;
  font-size: var(--fs-xs);
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  color: var(--ink-2);
}
.rl-chip.active { background: var(--accent-wash); border-color: var(--accent); color: var(--ink); }

.rl-test-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.rl-explain-modal {
  width: min(680px, 100%);
  max-height: calc(100vh - 32px);
  display: flex;
  flex-direction: column;
}
.rl-explain-modal .rl-modal-body {
  overflow-y: auto;
}
.rl-explain-devbox {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
}
.rl-explain-chain {
  display: flex;
  flex-direction: column;
  gap: 9px;
}
.rl-stage-card {
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.rl-stage-head {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.rl-stage-num {
  font-weight: 700;
  color: var(--accent);
  font-size: var(--fs-sm);
}
.rl-stage-title {
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--ink);
}
.rl-stage-tags {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.rl-stage-kv {
  font-size: var(--fs-xs);
  color: var(--ink-2);
  display: flex;
  flex-direction: column;
  gap: 3px;
  word-break: break-all;
}
.rl-verdict {
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.rl-verdict-row { display: flex; align-items: center; gap: 8px; font-size: var(--fs-sm); }

@media (max-width: 1080px) {
  .rl-header { grid-template-columns: 1fr; justify-items: start; }
  .rl-head-right { justify-content: flex-start; }
  .rl-term-head,
  .rl-term-row {
    grid-template-columns: minmax(175px, 1.35fr) minmax(125px, 0.9fr) minmax(168px, 1.15fr) minmax(160px, 1fr) minmax(84px, 0.6fr);
    column-gap: 8px;
    padding: 0 12px;
  }
}

@media (max-width: 860px) {
  .rl-shell { padding: 14px 12px calc(80px + env(safe-area-inset-bottom)); }
  .rl-term-head { display: none; }
  .rl-dev-card.rl-term-row,
  .rl-lan-row.rl-term-row {
    grid-template-columns: 1fr auto;
    gap: 8px 10px;
    padding: 12px;
  }
  .rl-ip-cell { grid-column: 1 / 2; }
  .rl-total-cell { grid-column: 2 / 3; grid-row: 1 / 2; align-self: start; }
  .rl-wave-box.rl-impulse-cell { grid-column: 1 / 3; justify-content: space-between; width: 100%; padding: 4px 8px; background: color-mix(in srgb, var(--sunk) 55%, transparent); }
  .rl-impulse-svg { flex: 1 1 120px; width: auto; max-width: 210px; height: 28px; }
  .rd-acts,
  .rl-lan-acts { grid-column: 1 / 3; width: 100%; flex-wrap: nowrap; gap: 6px; }
  .rd-acts .rl-select,
  .rl-lan-acts .rl-select { flex: 1 1 0; min-width: 0; }
  .rl-modal-grid { grid-template-columns: 1fr; }
  .rd-name-btn,
  .rl-btn-sm,
  .rl-select,
  .rl-mode-btn {
    min-height: 44px;
  }
}
</style>
