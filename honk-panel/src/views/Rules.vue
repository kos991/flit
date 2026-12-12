<script setup>
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useDataStore, groupTagForNode } from '../store'
import * as api from '../api/honk'
import * as sysApi from '../api/sys'
import { getLanDevices, saveLanDeviceAlias } from '../api/trace'
import { nodePresentation, formatNodeDisplayName } from '../nodePresentation'
import { buildClientTopology } from '../topologyModel'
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
  matchesScenario,
  updateDeviceService,
  updateDeviceServiceBatch,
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
const mediaGeositeExpr = `domain(${granularServices.filter((s) => s.group === 'media').map((s) => `geosite:${s.geosite}`).join(', ')})`

/* ===================== 页面模式与通知 ===================== */
const advancedOpen = ref(route.query?.debug === '1')
const showTestModal = ref(route.query?.explain === '1')
const advancedTab = ref('rules') // 'rules' | 'files'
const ruleViewMode = ref('semantic') // 'semantic' | 'code'
const ruleSearch = ref('')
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
  () => [route.query?.debug, route.query?.tab, route.query?.explain],
  ([d, t, ex]) => {
    if (t === 'dns') {
      router.replace('/settings')
      return
    }
    if (d === '1') advancedOpen.value = true
    if (t === 'files') {
      advancedOpen.value = true
      advancedTab.value = 'files'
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

const dualCoreProtected = computed(() => {
  const rules = parsedRouting.value.rules
  const hasOxidns = rules.some((r) => /pname\([^)]*\boxidns\b/i.test(r.expr) && r.outbound === 'direct')
  const hasLan53 = rules.some((r) => /\bdport\s*\(\s*53\s*\)/i.test(r.expr) && r.outbound === 'direct')
  return hasOxidns && hasLan53
})

/* ===================== 路由主模式切换（无损保留双核保护与设备规则） ===================== */
const currentMode = computed(() => {
  const { rules, fallback } = parsedRouting.value
  const hasCnDirect = rules.some((r) => r.expr.includes('geosite:cn'))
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
        { expr: 'domain(geosite:cn)', outbound: 'direct', must: false },
        { expr: 'dip(geoip:cn)', outbound: 'direct', must: false },
      ]
      nextFallback = defaultProxy
    }

    const newContent = generateRoutingDae(enforceProtectionRuleOrder(nextRules), nextFallback, cur.header)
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

const scenarioOutboundOptions = computed(() => {
  const list = [
    { value: defaultProxyOutbound.value, label: '代理池' },
    { value: 'direct', label: '直连' },
    ...nodeOnlyOptions.value,
  ]
  const seen = new Set(list.map((o) => o.value))
  for (const g of data.groups || []) {
    const name = typeof g === 'string' ? g.trim() : String(g?.name || g?.id || '').trim()
    if (!name || BUILTIN_OUTBOUNDS.has(name.toLowerCase()) || seen.has(name)) continue
    if (name.startsWith('G_') && list.some((o) => o.value === name || o.legacyValue === name)) continue
    seen.add(name)
    list.push({ value: name, label: `策略组 · ${name}` })
  }
  list.push(
    { value: 'block', label: '拦截丢弃 (block)' },
    { value: 'reject', label: '快速拒绝 (reject)' },
    { value: 'reject(rst)', label: 'RST 拒绝 (reject(rst))' },
    { value: 'reject(icmp)', label: 'ICMP 拒绝 (reject(icmp))' }
  )
  return dedupeOutboundOptions(list)
})

function outboundPillClass(outbound) {
  if (outbound === 'direct') return 'ok'
  if (outbound === 'block' || isRejectOutbound(outbound)) return 'bad'
  return 'proxy'
}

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

const clientTrafficByIp = computed(() => {
  const topo = buildClientTopology(data.connections || [], 200)
  const out = new Map()
  for (const [ip, c] of topo.byIp.entries()) {
    out.set(ip.toLowerCase(), {
      conns: c.conns,
      proxyConns: c.outboundCounts?.proxy || 0,
      directConns: c.outboundCounts?.direct || 0,
      totalBytes: c.totalBytes,
      totalLabel: formatByteSize(c.totalBytes),
      upLabel: formatByteSize(c.upBytes),
      downLabel: formatByteSize(c.downBytes),
    })
  }
  return out
})

function statsForIp(ip) {
  if (ip) {
    const hit = clientTrafficByIp.value.get(String(ip).trim().toLowerCase())
    if (hit) return hit
  }
  return { conns: 0, proxyConns: 0, directConns: 0, totalBytes: 0, totalLabel: '0 B', upLabel: '0 B', downLabel: '0 B' }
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

async function loadLanDevices(forceRefresh = false) {
  if (activeLanLoad) return activeLanLoad
  lanLoading.value = true
  activeLanLoad = (async () => {
    try {
      lanDevices.value = (await getLanDevices(undefined, { refresh: Boolean(forceRefresh) })) || []
    } catch {
      // ignore scan error
    } finally {
      lanLoading.value = false
      activeLanLoad = null
    }
  })()
  return activeLanLoad
}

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
      const stats = statsForIp(liveIp)
      map[id] = {
        id,
        kind: isMac ? 'mac' : 'ip',
        target: isMac ? dr.mac : dr.ip,
        mac: liveMac || null,
        ip: liveIp || null,
        ...pres,
        online: Boolean(found) || stats.conns > 0,
        stats,
        services: {},
        base: 'none',
      }
    }
    let matchedSvc = false
    for (const svc of granularServices) {
      if (dr.tags.includes(svc.geosite) || (svc.geoip && dr.geoips.includes(svc.geoip))) {
        map[id].services[svc.key] ??= r.outbound
        matchedSvc = true
      }
    }
    if (!matchedSvc && !dr.tags.length && !dr.geoips.length) {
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
    return { ...dev, serviceEntries: entries, serviceCount: entries.length }
  })
})

const unconfiguredLanDevices = computed(() => {
  const macSet = new Set(configuredDevices.value.map((d) => d.mac?.toLowerCase()).filter(Boolean))
  const ipSet = new Set(configuredDevices.value.map((d) => d.ip?.toLowerCase()).filter(Boolean))
  const seen = new Set()
  const list = []
  for (const d of lanDevices.value || []) {
    const m = d.mac?.toLowerCase() || ''
    const ip = d.ip?.trim() || ''
    const ipLow = ip.toLowerCase()
    if (!m && !ipLow) continue
    if ((m && macSet.has(m)) || (ipLow && ipSet.has(ipLow))) continue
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
    list.push({
      id,
      kind: m ? 'mac' : 'ip',
      target: m || ipLow,
      mac: m || null,
      ip: ip || null,
      ...pres,
      online: true,
      stats: statsForIp(ip),
      services: {},
      base: 'none',
    })
  }
  return list.sort((a, b) => b.stats.conns - a.stats.conns || b.stats.totalBytes - a.stats.totalBytes || ipSortTuple(a.ip) - ipSortTuple(b.ip))
})

/* ===================== 右侧单设备细分抽屉 & 规则写入 ===================== */
const drawerDeviceId = ref('')
const draftDrawerDevice = ref(null)
const drawerSyncVersion = ref(0)

const activeDrawerDevice = computed(() => {
  if (!drawerDeviceId.value) return null
  return (
    configuredDevices.value.find((d) => d.id === drawerDeviceId.value) ||
    unconfiguredLanDevices.value.find((d) => d.id === drawerDeviceId.value) ||
    (draftDrawerDevice.value?.id === drawerDeviceId.value
      ? {
          ...draftDrawerDevice.value,
          stats: statsForIp(draftDrawerDevice.value.ip),
        }
      : null)
  )
})

function openDeviceDrawer(dev) {
  if (!dev?.id) return
  draftDrawerDevice.value = dev
  drawerDeviceId.value = dev.id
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
  const ordered = enforceOrder ? enforceProtectionRuleOrder(rules) : rules
  const newContent = generateRoutingDae(ordered, fallback, header)
  if (validate) await validateRoutingContent(newContent)
  const res = await api.writeConfigSource(routingSource.value.id, newContent, '*')
  await waitForSave(res, api.waitOperation)
  let flushed = { closed: 0, skipped: 0 }
  if (flushDeviceId) {
    const devIp = resolveDeviceLiveIp(flushDeviceId)
    if (devIp) flushed = await data.flushConnections({ src: devIp })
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

async function clearAllDeviceServices({ device, serviceKeys }) {
  if (!device?.id || busy.value) return
  busy.value = `clr_${device.id}`
  try {
    await ensureRoutingAndOutbound('none')
    const cur = parseRoutingDae(routingSource.value.content)
    const nextRules = updateDeviceServiceBatch(cur.rules, device.id, serviceKeys, 'none')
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
    online: Boolean(matchedLan),
    stats: statsForIp(liveIp),
    services: {},
    base: modalBaseOutbound.value || 'none',
  })
}

/* ===================== 底层全局场景与自定义/保护规则 ===================== */
const GLOBAL_SCENARIOS = [
  {
    key: 'telegram',
    title: '全局 Telegram',
    desc: '域名 + MTProto IP 双栈',
    defaultOutbound: 'Proxy',
    exprs: ['domain(geosite:telegram)', 'dip(geoip:telegram)'],
  },
  {
    key: 'ai',
    title: '全局 AI 智能服务',
    desc: 'ChatGPT · Claude · Gemini · Grok · Perplexity · Cursor',
    defaultOutbound: 'Proxy',
    exprs: ['domain(geosite:openai, geosite:anthropic, geosite:google-gemini, geosite:xai, geosite:perplexity, geosite:cursor)'],
  },
  {
    key: 'media',
    title: '全局 主流流媒体',
    desc: 'Disney+ · Netflix · YouTube · Spotify · TikTok · HBO 等',
    defaultOutbound: 'Proxy',
    exprs: [mediaGeositeExpr],
  },
  {
    key: 'social',
    title: '全局 社交与国际通讯',
    desc: 'X · Discord · WhatsApp · Instagram · Reddit · LINE',
    defaultOutbound: 'Proxy',
    exprs: ['domain(geosite:x, geosite:discord, geosite:whatsapp, geosite:instagram, geosite:facebook, geosite:reddit, geosite:line)', 'dip(geoip:twitter)'],
  },
  {
    key: 'dev',
    title: '全局 开发者与生产力',
    desc: 'GitHub · Google · Docker · Hugging Face',
    defaultOutbound: 'Proxy',
    exprs: ['domain(geosite:github, geosite:google, geosite:docker, geosite:huggingface)'],
  },
  {
    key: 'cn',
    title: '中国大陆直连',
    desc: '国内域名与 IPv4 网段直连加速',
    defaultOutbound: 'direct',
    placement: 'cn',
    exprs: ['domain(geosite:cn)', 'dip(geoip:cn)'],
  },
]

function getScenarioRule(sc) {
  return parsedRouting.value.rules.find((r) => matchesScenario(r.expr, sc)) || null
}

function insertScenarioRules(rules, sc, outbound) {
  const existing = new Set(rules.map((r) => normalizeRuleExpr(r.expr)))
  const items = sc.exprs.filter((e) => !existing.has(normalizeRuleExpr(e))).map((expr) => ({ expr, outbound, must: false }))
  if (!items.length) return
  if (sc.placement === 'cn') {
    rules.push(...items)
    return
  }
  const cnIdx = rules.findIndex((r) => r.expr.includes('geosite:cn') || r.expr.includes('geoip:cn'))
  if (cnIdx >= 0) rules.splice(cnIdx, 0, ...items)
  else rules.push(...items)
}

async function toggleScenario(sc) {
  if (busy.value || !routingSource.value) return
  busy.value = 'sc_' + sc.key
  try {
    const cur = parseRoutingDae(routingSource.value.content)
    const active = cur.rules.some((r) => matchesScenario(r.expr, sc))
    if (active) cur.rules = cur.rules.filter((r) => !matchesScenario(r.expr, sc))
    else insertScenarioRules(cur.rules, sc, sc.defaultOutbound === 'Proxy' ? resolveDefaultProxyOutbound() : sc.defaultOutbound)
    await writeRoutingRules(cur.rules, cur.fallback, cur.header)
    showFlash(`${active ? '已停用' : '已启用'}「${sc.title}」`, 'ok', 2600)
  } catch (e) {
    showFlash('更新场景失败：' + e.message, 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function changeScenarioOutbound(sc, outbound) {
  if (busy.value || !routingSource.value) return
  busy.value = 'sc_out_' + sc.key
  try {
    const cur = parseRoutingDae(routingSource.value.content)
    cur.rules = cur.rules.map((r) => (matchesScenario(r.expr, sc) ? { ...r, outbound } : r))
    await writeRoutingRules(cur.rules, cur.fallback, cur.header)
    showFlash(`已更新「${sc.title}」走向`, 'ok', 2600)
  } catch (e) {
    showFlash('更新失败：' + e.message, 'bad', 0)
  } finally {
    busy.value = ''
  }
}

const rawRuleRows = computed(() => {
  const q = ruleSearch.value.trim().toLowerCase()
  return parsedRouting.value.rules
    .map((r, index) => ({ ...r, index }))
    .filter((r) => !parseDeviceRule(r.expr))
    .filter((r) => !q || `${r.expr} ${r.outbound} ${semanticTitle(r)}`.toLowerCase().includes(q))
})

function isDualCoreRule(rule) {
  return isTopProtectionRule(rule) || isPreservedProtectionRule(rule)
}

function semanticTitle(rule) {
  const expr = String(rule?.expr || '').trim()
  if (/pname\([^)]*\boxidns\b/i.test(expr)) {
    return /\bdport\s*\(\s*53\s*\)/i.test(expr)
      ? 'OxiDNS :53 引导防回环（DoH 走代理）'
      : 'OxiDNS 前置引擎全直连（防回环）'
  }
  if (/pname\([^)]*\bmosdns\b/i.test(expr)) return 'mosdns 本地回环保护'
  if (/pname\([^)]*\bnexttrace\b/i.test(expr)) return '路由诊断工具直连'
  if (/\bdport\s*\(\s*53\s*\)/i.test(expr) && /\bsip\s*\(/i.test(expr)) return '局域网 :53 放行至 nftables 劫持'
  if (/^dip\s*\(\s*(?:\d{1,3}\.){3}\d{1,3}\s*\)$/i.test(expr)) return '网关本机管理直连'
  if (expr === 'dip(geoip:private)') return '局域网私网网段直连'
  if (/l4proto\(\s*udp\s*\)/i.test(expr) && /dport\(\s*443\s*\)/i.test(expr)) {
    return isRejectOutbound(rule?.outbound) || rule?.outbound === 'block'
      ? '阻断 QUIC (UDP 443 快速回退)'
      : 'QUIC / UDP 443 直连回落'
  }
  if (/^domain\([^)]*\bsuffix:/i.test(expr) && rule?.must) return '代理节点域名直连保护'
  if (expr.includes('geosite:cn')) return '中国大陆域名直连'
  if (expr === 'dip(geoip:cn)') return '中国大陆 IP 直连'
  if (expr.includes('geosite:telegram') || expr === 'dip(geoip:telegram)') return 'Telegram 专属分流'
  if (/^domain\(/.test(expr)) return '自定义域名规则'
  if (/^dip\(/.test(expr)) return '自定义目标 IP 规则'
  if (/^dport\(/.test(expr)) return '自定义端口规则'
  return '自定义规则'
}

const openEditIdx = ref(null)
const editExpr = ref('')
const editOutbound = ref('direct')
const editMust = ref(false)

function toggleRuleEdit(r) {
  if (openEditIdx.value === r.index) {
    openEditIdx.value = null
    return
  }
  openEditIdx.value = r.index
  editExpr.value = r.expr
  editOutbound.value = r.outbound
  editMust.value = Boolean(r.must)
}

async function saveRuleEdit(idx) {
  if (busy.value || !routingSource.value || !editExpr.value.trim()) return
  busy.value = 'edit_' + idx
  try {
    const cur = parseRoutingDae(routingSource.value.content)
    if (idx >= 0 && idx < cur.rules.length) {
      cur.rules[idx] = { expr: editExpr.value.trim(), outbound: editOutbound.value, must: editMust.value }
    }
    const flushed = await writeRoutingRules(cur.rules, cur.fallback, cur.header, { validate: true, flushAll: true })
    openEditIdx.value = null
    showFlash(`规则已校验保存${formatCutoverSuffix(flushed)}`, 'ok', 2800)
  } catch (e) {
    showFlash('保存失败：' + e.message, 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function deleteRawRule(r) {
  if (busy.value || !routingSource.value) return
  const warn = isTopProtectionRule(r)
    ? `警告：「${semanticTitle(r)}」属于双核防回环/劫持保护规则，删除可能导致 DNS 异常！确定删除？`
    : `确定删除规则「${r.expr}」？`
  if (!confirm(warn)) return
  busy.value = 'delr_' + r.index
  try {
    const cur = parseRoutingDae(routingSource.value.content)
    if (r.index >= 0 && r.index < cur.rules.length) cur.rules.splice(r.index, 1)
    const flushed = await writeRoutingRules(cur.rules, cur.fallback, cur.header, { flushAll: true })
    openEditIdx.value = null
    showFlash(`规则已删除${formatCutoverSuffix(flushed)}`, 'ok', 2800)
  } catch (e) {
    showFlash('删除失败：' + e.message, 'bad', 0)
  } finally {
    busy.value = ''
  }
}

/* 添加自定义规则弹窗 */
const showAddRuleModal = ref(false)
const newRuleExpr = ref('')
const newRuleOutbound = ref('Proxy')
const newRuleMust = ref(false)
const ruleExprPresets = [
  { val: 'domain(suffix:example.com)', label: '指定域名后缀' },
  { val: 'domain(geosite:steam)', label: 'Steam' },
  { val: 'dip(geoip:us)', label: '美国 IP' },
  { val: 'dport(853)', label: '阻断 DoT (853)' },
  { val: 'l4proto(udp) && dport(443)', label: '阻断 QUIC (UDP 443)' },
]

function openAddRuleModal() {
  newRuleExpr.value = ''
  newRuleOutbound.value = resolveDefaultProxyOutbound()
  newRuleMust.value = false
  showAddRuleModal.value = true
}

async function submitAddRule() {
  if (busy.value || !newRuleExpr.value.trim() || !routingSource.value) return
  busy.value = 'add_rule'
  try {
    const cur = parseRoutingDae(routingSource.value.content)
    const nextRule = { expr: newRuleExpr.value.trim(), outbound: newRuleOutbound.value, must: newRuleMust.value }
    const cnIdx = cur.rules.findIndex((r) => r.expr.includes('geosite:cn') || r.expr.includes('geoip:cn'))
    if (cnIdx >= 0) cur.rules.splice(cnIdx, 0, nextRule)
    else cur.rules.push(nextRule)
    const flushed = await writeRoutingRules(cur.rules, cur.fallback, cur.header, { validate: true, flushAll: true })
    showAddRuleModal.value = false
    showFlash(`自定义规则已添加${formatCutoverSuffix(flushed)}`, 'ok', 2800)
  } catch (e) {
    showFlash('添加失败：' + e.message, 'bad', 0)
  } finally {
    busy.value = ''
  }
}

/* 代码视图 */
const codeDraft = ref('')
const codeDirty = ref(false)
watch(
  () => routingSource.value?.content,
  (c) => {
    if (!codeDirty.value) codeDraft.value = c || ''
  },
  { immediate: true }
)

async function saveCodeDraft() {
  if (busy.value || !routingSource.value) return
  busy.value = 'save_code'
  try {
    await validateRoutingContent(codeDraft.value)
    const res = await api.writeConfigSource(routingSource.value.id, codeDraft.value, '*')
    await waitForSave(res, api.waitOperation)
    const flushed = await data.flushConnections({ all: true })
    await Promise.all([data.refreshConfig(), data.refreshRules()])
    codeDirty.value = false
    showFlash(`30-routing.dae 已校验保存${formatCutoverSuffix(flushed)}`, 'ok', 2800)
  } catch (e) {
    showFlash('保存失败：' + e.message, 'bad', 0)
  } finally {
    busy.value = ''
  }
}

/* ===================== 双核路由与 DNS 链路推演 ===================== */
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
      loadLanDevices(),
    ])
  } finally {
    refreshing.value = false
  }
}

onMounted(() => {
  loadLanDevices()
  if (!data.config?.sources?.length || !data.rules?.length) {
    Promise.allSettled([data.refreshConfig(), data.refreshRules(), data.refreshGroups()])
  }
  if (!data.connections?.length && typeof data.refreshConnections === 'function') {
    data.refreshConnections().catch(() => null)
  }
})
</script>

<template>
  <div class="rl-shell">
    <!-- 顶部栏：与新版系统设置完全统一 -->
    <header class="rl-header">
      <div class="rl-head-left">
        <h1 class="rl-title">设备分流</h1>
        <span class="rl-pill mono">{{ configuredDevices.length }} 台已配置 · {{ unconfiguredLanDevices.length }} 台在线</span>
        <span v-if="dualCoreProtected" class="rl-pill ok" title="OxiDNS 防回环与局域网 :53 劫持规则已锁定保护">
          <i class="dot"></i>双核保护
        </span>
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
        <button type="button" class="rl-btn" @click="showTestModal = true">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M9 3h6M10 3v5.2L5.2 17a2 2 0 0 0 1.7 3h10.2a2 2 0 0 0 1.7-3L14 8.2V3" />
            <path d="M8.5 14h7" />
          </svg>
          <span>路由推演</span>
        </button>
        <button
          type="button"
          class="rl-btn"
          :class="{ active: advancedOpen }"
          @click="advancedOpen = !advancedOpen"
        >
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="m16 18 6-6-6-6M8 6l-6 6 6 6" />
          </svg>
          <span>{{ advancedOpen ? '返回设备视图' : '底层规则' }}</span>
        </button>
        <button type="button" class="primary rl-btn" @click="openAddDeviceModal">+ 添加设备</button>
      </div>
    </header>

    <div v-if="msg" class="rl-alert" :class="msgKind" role="status">{{ msg }}</div>

    <!-- ==================================================================
         视图 A：日常设备分流主视图
         ================================================================== -->
    <div v-if="!advancedOpen" class="rl-main">
      <!-- 1. 已配置设备 -->
      <section class="rl-sec">
        <div class="rl-sec-head">
          <div class="rl-sec-title-row">
            <h2 class="rl-sec-title">已配置专属分流设备</h2>
            <span class="rl-cnt mono">{{ configuredDevices.length }}</span>
          </div>
          <button type="button" class="rl-btn-sm" :disabled="refreshing" @click="refreshAll">
            {{ refreshing ? '刷新中…' : '刷新状态' }}
          </button>
        </div>

        <div v-if="configuredDevices.length" class="rl-dev-list">
          <article
            v-for="dev in configuredDevices"
            :key="dev.id"
            class="rl-dev-card"
            :class="{ selected: drawerDeviceId === dev.id, offline: !dev.online }"
          >
            <!-- 左：设备标识 -->
            <div class="rd-ident">
              <div class="rd-ico" :class="[dev.online ? 'on' : 'off', { branded: !!dev.brand }]" :title="dev.evidence || dev.vendor || ''">
                <DeviceBrandIcon :brand="dev.brand" :device-type="dev.iconKind" :size="16" />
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
                  <span v-if="dev.fpTag" class="rd-fp-chip" :title="dev.evidence || ''">{{ dev.fpTag }}</span>
                  <span class="rl-dot" :class="dev.online ? 'on' : 'off'"></span>
                </div>
                <div class="rd-meta mono">
                  <span v-if="(dev.isCustomName || dev.isAutoIdentified) && dev.ip">{{ dev.ip }} · </span>
                  <span>{{ dev.mac || '按 IP 匹配' }}</span>
                  <span v-if="dev.randomMac" class="rd-rand-tag" :title="dev.evidence || '设备开启了随机私有 Wi-Fi MAC'">随机 MAC</span>
                  <span v-if="!dev.online" class="rd-off-tag">离线</span>
                </div>
              </div>
            </div>

            <!-- 中左：细分服务胶囊 -->
            <div class="rd-services" @click="openDeviceDrawer(dev)">
              <template v-if="dev.serviceEntries.length">
                <span
                  v-for="item in dev.serviceEntries.slice(0, 6)"
                  :key="item.key"
                  class="rl-svc-pill"
                  :title="`${item.name} → ${formatOutboundBadge(item.outbound)}`"
                >
                  <ServiceIcon :name="item.key" :size="13" />
                  <span>{{ item.shortName }}</span>
                  <span class="sp-out">{{ formatShortOutboundBadge(item.outbound) }}</span>
                </span>
                <span v-if="dev.serviceEntries.length > 6" class="rl-cnt mono">+{{ dev.serviceEntries.length - 6 }}</span>
              </template>
              <span v-else class="rl-muted-hint">未细分平台 · 点击配置</span>
            </div>

            <!-- 中右：实时流量与连接 -->
            <div class="rd-metrics mono">
              <div class="rd-metric">
                <span class="k">连接</span>
                <span class="v" :class="{ active: dev.stats.conns > 0 }">{{ dev.stats.conns }}</span>
                <span class="sub">{{ dev.stats.conns > 0 ? `代${dev.stats.proxyConns}/直${dev.stats.directConns}` : '空闲' }}</span>
              </div>
              <div class="rd-metric">
                <span class="k">流量</span>
                <span class="v" :class="{ active: dev.stats.totalBytes > 0 }">{{ dev.stats.totalLabel }}</span>
                <span class="sub">{{ dev.stats.totalBytes > 0 ? `↑${dev.stats.upLabel} ↓${dev.stats.downLabel}` : '无流量' }}</span>
              </div>
            </div>

            <!-- 右：默认出口 + 细分 + 删除 -->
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
                @click="openDeviceDrawer(dev)"
              >
                细分
                <span v-if="dev.serviceCount > 0" class="mono">({{ dev.serviceCount }})</span>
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
          </div>
          <button type="button" class="rl-btn-sm" :disabled="lanLoading" @click="loadLanDevices(true)">
            {{ lanLoading ? '扫描中…' : '刷新终端' }}
          </button>
        </div>

        <div v-if="unconfiguredLanDevices.length" class="rl-lan-list">
          <article
            v-for="d in unconfiguredLanDevices"
            :key="d.id"
            class="rl-lan-row"
            :class="{ selected: drawerDeviceId === d.id }"
          >
            <div class="rl-lan-left">
              <div class="rl-lan-ico" :class="{ branded: !!d.brand }" :title="d.evidence || d.vendor || '点击名称可自定义备注'">
                <DeviceBrandIcon :brand="d.brand" :device-type="d.iconKind" :size="15" />
                <span class="rl-lan-online-dot"></span>
              </div>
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
              <span v-if="d.fpTag" class="rd-fp-chip" :title="d.evidence || ''">{{ d.fpTag }}</span>
              <span v-if="(d.isCustomName || d.isAutoIdentified) && d.ip" class="rd-meta mono">{{ d.ip }}</span>
              <span v-if="d.mac" class="rd-meta mono">{{ d.mac }}</span>
              <span v-if="d.randomMac" class="rd-rand-tag mono" :title="d.evidence || '设备开启了随机私有 Wi-Fi MAC'">随机 MAC</span>
            </div>

            <div class="rl-lan-mid mono">
              <span v-if="d.stats.conns > 0" class="rl-pill">{{ d.stats.conns }} 连接 · {{ d.stats.totalLabel }}</span>
              <span v-else class="rl-muted-hint">空闲</span>
            </div>

            <div class="rl-lan-acts">
              <select
                class="rl-select"
                :disabled="!!busy"
                :aria-label="`为 ${d.label} 指派默认出口`"
                @change="if ($event.target.value) { setDeviceServiceRoute(d.id, 'base', $event.target.value); $event.target.value = '' }"
              >
                <option value="">指派默认出口…</option>
                <option v-for="opt in quickAssignOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
              </select>
              <button type="button" class="rl-btn-sm" :disabled="!!busy" @click="openDeviceDrawer(d)">细分配置</button>
            </div>
          </article>
        </div>

        <div v-else class="rl-empty subtle">
          {{ lanLoading ? '正在扫描局域网在线终端…' : '暂无未配置的局域网在线终端' }}
        </div>
      </section>
    </div>

    <!-- ==================================================================
         视图 B：底层规则与配置源（清晰的职责边界 + 双核保护可见）
         ================================================================== -->
    <div v-else class="rl-main">
      <!-- 双核职责提示条 -->
      <div class="rl-dualcore-banner">
        <span>
          双核架构说明：<b>DNS 解析、去广告拦截与防污染</b>已由 OxiDNS :53 独立前置接管，此处仅管理 <b>honk-core eBPF 流量分流规则</b>（<code>30-routing.dae</code>）。
        </span>
        <button type="button" class="rl-btn-sm" @click="router.push('/settings')">
          前往系统设置 →
        </button>
      </div>

      <nav class="rl-subtabs">
        <button type="button" :class="{ active: advancedTab === 'rules' }" @click="advancedTab = 'rules'">
          全局场景与底层规则 <span class="mono">({{ rawRuleRows.length }})</span>
        </button>
        <button type="button" :class="{ active: advancedTab === 'files' }" @click="advancedTab = 'files'">
          配置源只读预览 <span class="mono">({{ data.config?.sources?.length || 0 }})</span>
        </button>
      </nav>

      <template v-if="advancedTab === 'rules'">
        <!-- 全局兜底场景 -->
        <section class="rl-card">
          <div class="rl-card-head">
            <span class="rl-card-title">全局兜底分流场景</span>
            <span class="rl-muted-hint">无设备专属匹配时按此全局规则分流</span>
          </div>
          <div class="rl-sc-list">
            <div v-for="sc in GLOBAL_SCENARIOS" :key="sc.key" class="rl-sc-row">
              <div class="rl-sc-info">
                <span class="rl-sc-title">{{ sc.title }}</span>
                <span class="rl-muted-hint">{{ sc.desc }}</span>
              </div>
              <div class="rl-sc-acts">
                <select
                  v-if="getScenarioRule(sc)"
                  class="rl-select sm"
                  :value="getScenarioRule(sc).outbound"
                  :disabled="!!busy"
                  @change="changeScenarioOutbound(sc, $event.target.value)"
                >
                  <option v-for="opt in scenarioOutboundOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
                  <option
                    v-if="!scenarioOutboundOptions.some((o) => o.value === getScenarioRule(sc).outbound)"
                    :value="getScenarioRule(sc).outbound"
                  >
                    {{ formatShortOutboundBadge(getScenarioRule(sc).outbound) }}
                  </option>
                </select>
                <input
                  type="checkbox"
                  class="drawer-switch"
                  role="switch"
                  :checked="Boolean(getScenarioRule(sc))"
                  :disabled="!!busy"
                  @change="toggleScenario(sc)"
                />
              </div>
            </div>
          </div>
        </section>

        <!-- 底层保护与自定义规则 -->
        <section class="rl-card">
          <div class="rl-card-head">
            <div class="rl-sec-title-row">
              <span class="rl-card-title">双核保护与自定义规则</span>
              <span class="rl-cnt mono">{{ rawRuleRows.length }}</span>
            </div>
            <div class="rl-head-right">
              <input v-if="ruleViewMode === 'semantic'" v-model="ruleSearch" class="rl-search" placeholder="搜索规则…" />
              <div class="rl-mode-capsule sm">
                <button type="button" class="rl-mode-btn" :class="{ active: ruleViewMode === 'semantic' }" @click="ruleViewMode = 'semantic'">语义</button>
                <button type="button" class="rl-mode-btn" :class="{ active: ruleViewMode === 'code' }" @click="ruleViewMode = 'code'">代码</button>
              </div>
              <button type="button" class="rl-btn-sm primary" @click="openAddRuleModal">+ 添加规则</button>
            </div>
          </div>

          <div v-if="ruleViewMode === 'code'" class="rl-code-box">
            <textarea v-model="codeDraft" class="rl-textarea mono" rows="14" spellcheck="false" @input="codeDirty = true"></textarea>
            <div class="rl-code-foot">
              <button type="button" class="rl-btn-sm" :disabled="!codeDirty || !!busy" @click="codeDraft = routingSource?.content || ''; codeDirty = false">还原</button>
              <button type="button" class="rl-btn-sm primary" :disabled="!codeDirty || !!busy" @click="saveCodeDraft">
                {{ busy === 'save_code' ? '校验保存中…' : '校验并保存生效' }}
              </button>
            </div>
          </div>

          <div v-else class="rl-raw-list">
            <div v-for="r in rawRuleRows" :key="r.index" class="rl-raw-row">
              <div class="rl-raw-main" @click="toggleRuleEdit(r)">
                <span class="mono rl-muted-hint">#{{ r.index }}</span>
                <span class="rl-pill" :class="isDualCoreRule(r) ? 'ok' : ''">
                  {{ isDualCoreRule(r) ? '双核保护' : '规则' }}
                </span>
                <span class="rl-raw-title">{{ semanticTitle(r) }}</span>
                <code class="rl-raw-expr mono">{{ r.expr }}</code>
                <span class="rl-pill" :class="outboundPillClass(r.outbound)">
                  {{ formatShortOutboundBadge(r.outbound) }}{{ r.must ? ' (强制)' : '' }}
                </span>
              </div>

              <div v-if="openEditIdx === r.index" class="rl-raw-editor">
                <input v-model="editExpr" class="rl-input mono" style="flex: 1" />
                <select v-model="editOutbound" class="rl-select sm">
                  <option v-for="opt in scenarioOutboundOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
                  <option
                    v-if="editOutbound && !scenarioOutboundOptions.some((o) => o.value === editOutbound)"
                    :value="editOutbound"
                  >
                    {{ formatShortOutboundBadge(editOutbound) }}
                  </option>
                </select>
                <label class="rl-check">
                  <input v-model="editMust" type="checkbox" />
                  <span>must</span>
                </label>
                <button type="button" class="rl-btn-sm danger" :disabled="!!busy" @click="deleteRawRule(r)">删除</button>
                <button type="button" class="rl-btn-sm primary" :disabled="!!busy" @click="saveRuleEdit(r.index)">保存</button>
              </div>
            </div>

            <div class="rl-raw-row fallback">
              <div class="rl-raw-main">
                <span class="mono rl-muted-hint">↳</span>
                <span class="rl-raw-title">默认兜底出站</span>
                <code class="rl-raw-expr mono">fallback: {{ parsedRouting.fallback }}</code>
                <span class="rl-pill" :class="outboundPillClass(parsedRouting.fallback)">{{ formatShortOutboundBadge(parsedRouting.fallback) }}</span>
              </div>
            </div>
          </div>
        </section>
      </template>

      <!-- 配置源只读预览 -->
      <template v-else>
        <section v-for="s in data.config?.sources || []" :key="s.id || s.path" class="rl-card">
          <div class="rl-card-head">
            <span class="rl-card-title mono">{{ s.path }}</span>
            <span class="rl-pill mono">{{ s.bytes }} B · {{ s.writable ? '可写' : '只读' }}</span>
          </div>
          <pre class="rl-pre mono">{{ s.content }}</pre>
        </section>
      </template>
    </div>

    <!-- 右侧滑出：单设备细分抽屉 -->
    <DeviceServiceDrawer
      :open="Boolean(activeDrawerDevice)"
      :device="activeDrawerDevice"
      :base-options="baseOutboundOptions"
      :service-options="serviceOutboundOptions"
      :default-proxy-outbound="defaultProxyOutbound"
      :busy="busy"
      :status-msg="msg"
      :status-kind="msgKind"
      :sync-version="drawerSyncVersion"
      @close="closeDeviceDrawer"
      @rename="({ device, name }) => persistDeviceAlias(device.id, device.mac, name)"
      @set-service="({ device, serviceKey, outbound }) => setDeviceServiceRoute(device.id, serviceKey, outbound)"
      @set-group="setDeviceGroupServices"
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
            <span class="rl-field-lbl">快速选择局域网在线终端</span>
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
              <input v-model="selectedDeviceIp" class="mono" placeholder="192.168.0.100" />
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

    <!-- 弹窗：添加自定义规则 -->
    <div v-if="showAddRuleModal" class="rl-modal-bg" @click.self="showAddRuleModal = false">
      <div class="rl-modal" role="dialog" aria-modal="true" aria-label="添加自定义规则">
        <div class="rl-modal-head">
          <h3>添加自定义路由规则</h3>
          <button type="button" class="rl-btn-sm" @click="showAddRuleModal = false">×</button>
        </div>
        <div class="rl-modal-body">
          <label class="rl-field">
            <span class="rl-field-lbl">规则表达式</span>
            <input v-model="newRuleExpr" class="mono" placeholder="domain(suffix:example.com) 或 dip(1.2.3.4/32)" />
          </label>
          <div class="rl-chip-wrap">
            <button v-for="p in ruleExprPresets" :key="p.val" type="button" class="rl-chip" @click="newRuleExpr = p.val">
              + {{ p.label }}
            </button>
          </div>
          <div class="rl-modal-grid">
            <label class="rl-field">
              <span class="rl-field-lbl">出站走向</span>
              <select v-model="newRuleOutbound">
                <option v-for="opt in scenarioOutboundOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
              </select>
            </label>
            <label class="rl-field">
              <span class="rl-field-lbl">强制生效 (must)</span>
              <select :value="newRuleMust ? 'yes' : 'no'" @change="newRuleMust = $event.target.value === 'yes'">
                <option value="no">否（标准）</option>
                <option value="yes">是（强制）</option>
              </select>
            </label>
          </div>
        </div>
        <div class="rl-modal-foot">
          <button type="button" class="rl-btn" @click="showAddRuleModal = false">取消</button>
          <button type="button" class="primary rl-btn" :disabled="!newRuleExpr.trim() || !!busy" @click="submitAddRule">添加并生效</button>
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
                <input v-model="testSrcIp" class="mono" placeholder="可选，如 192.168.0.100" @input="selectedExplainDeviceId = ''" />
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

/* 已配置设备卡片 */
.rl-dev-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.rl-dev-card {
  display: grid;
  grid-template-columns: minmax(210px, 1.2fr) minmax(200px, 1.5fr) auto auto;
  align-items: center;
  gap: 14px;
  padding: 13px 16px;
  border-radius: 12px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
}
.rl-dev-card.selected { border-color: var(--accent); }
.rl-dev-card.offline { opacity: 0.78; }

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
  display: grid;
  grid-template-columns: 1fr auto auto;
  align-items: center;
  gap: 10px;
  padding: 8px 12px;
  border-radius: 10px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
}
.rl-lan-row.selected { border-color: var(--accent); }

.rl-lan-left {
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

/* 底层规则视图 */
.rl-dualcore-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 10px 14px;
  border-radius: 10px;
  border: 1px solid color-mix(in srgb, var(--ok) 30%, var(--line-soft));
  background: color-mix(in srgb, var(--ok) 6%, var(--sunk));
  font-size: var(--fs-xs);
  color: var(--ink-2);
}

.rl-subtabs {
  display: inline-flex;
  gap: 6px;
}
.rl-subtabs button {
  padding: 5px 12px;
  border-radius: 8px;
  font-size: var(--fs-xs);
}
.rl-subtabs button.active {
  background: var(--accent-wash);
  border-color: var(--accent);
  color: var(--ink);
  font-weight: 600;
}

.rl-card {
  border-radius: 13px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
}

.rl-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 12px 16px;
  border-bottom: 1px solid var(--line-soft);
}

.rl-card-title {
  font-size: var(--fs-md);
  font-weight: 650;
  color: var(--ink);
}

.rl-sc-list,
.rl-raw-list {
  display: flex;
  flex-direction: column;
}

.rl-sc-row,
.rl-raw-row {
  padding: 10px 16px;
  border-bottom: 1px solid var(--line-soft);
}
.rl-sc-row:last-child,
.rl-raw-row:last-child { border-bottom: none; }

.rl-sc-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.rl-sc-info { display: flex; flex-direction: column; gap: 2px; }
.rl-sc-title { font-size: var(--fs-sm); font-weight: 550; color: var(--ink); }
.rl-sc-acts { display: flex; align-items: center; gap: 10px; }

.rl-raw-main {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  cursor: pointer;
}
.rl-raw-title { font-size: var(--fs-sm); font-weight: 550; color: var(--ink); }
.rl-raw-expr {
  flex: 1;
  min-width: 180px;
  font-size: var(--fs-xs);
  color: var(--ink-2);
  word-break: break-all;
}

.rl-raw-editor {
  margin-top: 10px;
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.rl-check { display: inline-flex; align-items: center; gap: 4px; font-size: var(--fs-xs); color: var(--ink-2); }
.rl-search { width: 170px; }

.rl-code-box {
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.rl-textarea {
  width: 100%;
  box-sizing: border-box;
  font-size: var(--fs-xs);
  line-height: 1.55;
}
.rl-code-foot { display: flex; justify-content: flex-end; gap: 8px; }

.rl-pre {
  margin: 0;
  padding: 12px 16px;
  max-height: 360px;
  overflow: auto;
  font-size: var(--fs-xs);
  line-height: 1.5;
  background: var(--sunk);
  color: var(--ink-2);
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
  .rl-dev-card { grid-template-columns: 1fr; gap: 10px; }
  .rd-metrics { border-left: none; padding: 0; }
}

@media (max-width: 768px) {
  .rl-shell { padding: 14px 12px calc(80px + env(safe-area-inset-bottom)); }
  .rl-lan-row { grid-template-columns: 1fr; }
  .rl-modal-grid { grid-template-columns: 1fr; }
  .rd-name-btn,
  .rl-btn-sm,
  .rl-select,
  .rl-mode-btn {
    min-height: 44px;
  }
}
</style>
