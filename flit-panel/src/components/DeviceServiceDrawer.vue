<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import ServiceIcon from './ServiceIcon.vue'
import { granularServices, serviceGroups } from '../serviceRouting'
import {
  buildBidirectionalImpulseBars,
  buildDnsPulseBars,
  computeAppOccupancy,
  formatCompactBytes,
  formatCompactRate,
  shouldShowIpMeta,
} from '../appTelemetry'

const props = defineProps({
  open: { type: Boolean, default: false },
  device: { type: Object, default: null },
  wave: { type: Object, default: null },
  appWaves: { type: Object, default: () => ({}) },
  serverNowMs: { type: Number, default: 0 },
  customRules: { type: Array, default: () => [] },
  geodataTags: { type: Array, default: () => [] },
  baseOptions: { type: Array, default: () => [] },
  serviceOptions: { type: Array, default: () => [] },
  defaultProxyOutbound: { type: String, default: 'Proxy' },
  busy: { type: String, default: '' },
  statusMsg: { type: String, default: '' },
  statusKind: { type: String, default: 'ok' },
  syncVersion: { type: Number, default: 0 },
})

const emit = defineEmits([
  'close',
  'rename',
  'set-service',
  'set-group',
  'set-custom-rule',
  'clear-all-services',
  'remove-device',
])

const NODE_DOT_PALETTE = ['#38bdf8', '#a78bfa', '#60a5fa', '#f59e0b', '#2dd4bf', '#f472b6']
const DOMAIN_INPUT_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i

const activeGroup = ref('media')
const showCatalog = ref(false)
const query = ref('')
const suggestOpen = ref(false)
const hoveredAppKey = ref('')

// 原地编辑设备备注名
const editingName = ref(false)
const nameDraft = ref('')
const nameInputRef = ref(null)
const omniInputRef = ref(null)
const searchWrapRef = ref(null)
const pickerRef = ref(null)

// 磨砂上下文出口浮选菜单
const picker = ref({
  open: false,
  left: 0,
  top: 0,
  title: '',
  subtitle: '',
  current: 'none',
  onSelect: null,
})

const svcByKey = Object.fromEntries(granularServices.map((s) => [s.key, s]))
const groupLabelMap = Object.fromEntries(serviceGroups.map((g) => [g.key, g.label]))

function closePicker() {
  picker.value.open = false
  picker.value.onSelect = null
}

watch(
  [() => props.open, () => props.device?.id],
  ([isOpen, nextId], [prevOpen, prevId]) => {
    if (!isOpen) {
      editingName.value = false
      closePicker()
      suggestOpen.value = false
      hoveredAppKey.value = ''
      return
    }
    if (!prevOpen || nextId !== prevId) {
      editingName.value = false
      closePicker()
      query.value = ''
      suggestOpen.value = false
      showCatalog.value = false
      hoveredAppKey.value = ''
      // 仅首次打开或切换设备时定位到首个已配置分类，实时轮询绝不重置当前页签
      const svcs = props.device?.services || {}
      const firstHit = serviceGroups.find((g) =>
        granularServices.some((s) => s.group === g.key && svcs[s.key] && svcs[s.key] !== 'none'),
      )
      activeGroup.value = firstHit ? firstHit.key : 'media'
    }
  },
  { immediate: true },
)

function hashString(str) {
  let h = 0
  for (let i = 0; i < str.length; i += 1) {
    h = ((h * 31) + str.charCodeAt(i)) >>> 0
  }
  return h
}

function outboundTone(val) {
  const s = String(val || '').trim().toLowerCase()
  if (!s || s === 'none') return 'muted'
  if (s === 'direct') return 'ok'
  if (s === 'block' || s.startsWith('reject')) return 'bad'
  return 'accent'
}

function outboundDotColor(val) {
  const s = String(val || '').trim()
  const low = s.toLowerCase()
  if (!s || low === 'none') return '#64748b'
  if (low === 'direct') return '#34c759'
  if (low === 'block' || low.startsWith('reject')) return '#f87171'
  if (s === props.defaultProxyOutbound || low === 'proxy') return '#5b7cfa'
  return NODE_DOT_PALETTE[hashString(s) % NODE_DOT_PALETTE.length]
}

function fullOutboundLabel(val) {
  const raw = String(val || '').trim()
  if (!raw || raw === 'none') return '跟随默认'
  if (raw === 'direct') return '直连'
  if (raw === 'block') return '屏蔽拦截'
  if (raw === 'Proxy' || raw === props.defaultProxyOutbound) return '代理池'
  const hit =
    (props.serviceOptions || []).find((o) => o.value === raw) ||
    (props.baseOptions || []).find((o) => o.value === raw)
  if (hit) return hit.label
  if (raw.startsWith('G_')) return raw.slice(2)
  return raw
}

function shortOutboundLabel(val) {
  const raw = String(val || '').trim()
  if (!raw || raw === 'none') return ''
  if (raw === 'direct') return '直连'
  if (raw === 'block') return '屏蔽'
  if (raw === 'Proxy' || raw === props.defaultProxyOutbound) return '代理'
  const hit = (props.serviceOptions || []).find((o) => o.value === raw)
  const base = hit ? (hit.rawName || hit.label.split(/\s*·\s*/)[0] || hit.label) : (raw.startsWith('G_') ? raw.slice(2) : raw)
  return base.length > 6 ? base.slice(0, 6) : base
}

function cellToneClass(val) {
  const t = outboundTone(val)
  if (t === 'ok') return 'is-direct'
  if (t === 'bad') return 'is-block'
  if (t === 'accent') return 'is-set'
  return ''
}

function hasOption(options, val) {
  if (!val || val === 'none') return true
  return (options || []).some((o) => o.value === val)
}

const pickerOptions = computed(() => {
  const list = [{ value: 'none', label: '跟随默认', dot: outboundDotColor('none') }]
  const seen = new Set(['none'])
  for (const opt of props.serviceOptions || []) {
    if (!opt || !opt.value || seen.has(opt.value)) continue
    seen.add(opt.value)
    list.push({ value: opt.value, label: opt.label, dot: outboundDotColor(opt.value) })
  }
  if (!seen.has('block')) {
    seen.add('block')
    list.push({ value: 'block', label: '屏蔽拦截', dot: outboundDotColor('block') })
  }
  const cur = String(picker.value.current || '').trim()
  if (cur && !seen.has(cur)) {
    list.push({ value: cur, label: fullOutboundLabel(cur), dot: outboundDotColor(cur) })
  }
  return list
})

function openPicker(anchorEl, { title, subtitle = '', current = 'none', onSelect }) {
  if (!anchorEl || props.busy) return
  const rect = anchorEl.getBoundingClientRect()
  const popWidth = 204
  const estHeight = Math.min(340, 52 + pickerOptions.value.length * 30)
  const vw = typeof window !== 'undefined' ? window.innerWidth : 1280
  const vh = typeof window !== 'undefined' ? window.innerHeight : 800
  const left = Math.max(8, Math.min(rect.left + rect.width / 2 - popWidth / 2, vw - popWidth - 8))
  const top = rect.bottom + 6 + estHeight > vh
    ? Math.max(8, rect.top - estHeight - 6)
    : rect.bottom + 6
  picker.value = {
    open: true,
    left,
    top,
    title,
    subtitle,
    current: current || 'none',
    onSelect,
  }
}

function choosePickerOption(val) {
  const fn = picker.value.onSelect
  closePicker()
  if (typeof fn === 'function') fn(val)
}

/* ===================== 实时应用 Dock & 微频谱 ===================== */
const appOccupancy = computed(() =>
  computeAppOccupancy(props.device?.apps || [], {
    maxLegend: 6,
    appWaves: props.appWaves,
    serverNowMs: props.serverNowMs || undefined,
  }),
)

const dockApps = computed(() => appOccupancy.value.items.slice(0, 6))

function waveForKey(key) {
  const k = String(key || '').trim().toLowerCase()
  return k ? props.appWaves?.[k] || null : null
}

function appWaveEntry(app) {
  if (!app) return null
  return waveForKey(app.app_id || app.id) || (app.service_key ? waveForKey(app.service_key) : null)
}

function appLiveKind(app) {
  if (!app) return 'idle'
  const w = appWaveEntry(app)
  if (
    (w?.upBps || 0) > 0 ||
    (w?.downBps || 0) > 0 ||
    w?.liveKind === 'traffic' ||
    app.liveKind === 'traffic'
  ) {
    return 'traffic'
  }
  if (w?.dnsActive || w?.liveKind === 'dns' || app.liveKind === 'dns') {
    return 'dns'
  }
  if (Number(app.active_conns) > 0 || Number(w?.activeConns) > 0) {
    return 'conn'
  }
  return 'idle'
}

function isAppLive(app) {
  return appLiveKind(app) !== 'idle'
}

function isSvcLive(svcKey) {
  const w = waveForKey(svcKey)
  if (w?.live) return true
  return dockApps.value.some((a) => (a.service_key === svcKey || a.app_id === svcKey) && isAppLive(a))
}

function svcLiveKind(svcKey) {
  const w = waveForKey(svcKey)
  if (w?.liveKind && w.liveKind !== 'idle') return w.liveKind
  const hit = dockApps.value.find((a) => a.service_key === svcKey || a.app_id === svcKey)
  return hit ? appLiveKind(hit) : 'idle'
}

function microSpectrumBars(key, bars = 10, width = 44, height = 18) {
  const w = waveForKey(key)
  const res = buildBidirectionalImpulseBars(w?.histU || [], w?.histD || [], {
    count: bars,
    width,
    height,
    minPeak: 16 * 1024,
    activeThreshold: 64,
  })
  return res.bars
}

function microDnsBars(key, bars = 10, width = 44, height = 18) {
  const w = waveForKey(key)
  const res = buildDnsPulseBars(w?.histDns || [], {
    count: bars,
    width,
    height,
    minPeak: 4,
  })
  return res.bars
}

function appMetricText(app) {
  if (!app) return ''
  const w = appWaveEntry(app)
  const kind = appLiveKind(app)
  const up = Number(w?.upBps) || 0
  const down = Number(w?.downBps) || 0
  if (down >= 64 && down >= up) return `↓${formatCompactRate(down)}`
  if (up >= 64) return `↑${formatCompactRate(up)}`
  if (kind === 'dns') {
    const recent = Number(w?.dnsDelta) || Number(w?.dnsRecentTotal) || Number(app.dnsRecentTotal) || 0
    return recent > 0 ? `直连 +${recent}` : '直连活跃'
  }
  const bytes = Number(app.bytes) || 0
  if (bytes > 0) return formatCompactBytes(bytes)
  if (kind === 'conn') return `${Number(app.active_conns) || 1} 连接`
  const dns = Number(app.dns_hits) || 0
  if (dns > 0) return `DNS ${dns}`
  return kind === 'traffic' ? '活跃' : '空闲'
}

function appMetricTone(app) {
  const w = appWaveEntry(app)
  const kind = appLiveKind(app)
  const up = Number(w?.upBps) || 0
  const down = Number(w?.downBps) || 0
  if (down >= 64 && down >= up) return 'down'
  if (up >= 64) return 'up'
  if (kind === 'dns') return 'dns'
  if (kind === 'traffic' || kind === 'conn') return 'conn'
  return 'muted'
}

function appShareWidth(app) {
  const pct = Number(app?.pct) || 0
  if (pct <= 0) return '12%'
  return `${Math.max(12, Math.min(100, Math.round(pct)))}%`
}

function appAssignedOutbound(app) {
  if (!app?.service_key) return ''
  const ob = props.device?.services?.[app.service_key]
  return ob && ob !== 'none' ? ob : ''
}

const dockHeader = computed(() => {
  const key = hoveredAppKey.value
  if (key) {
    const app = appOccupancy.value.items.find(
      (a) => a.app_id === key || a.id === key || a.service_key === key,
    )
    const svc = svcByKey[key] || (app?.service_key ? svcByKey[app.service_key] : null)
    const w = waveForKey(key) || appWaveEntry(app)
    const name = app?.app_name || app?.name || svc?.shortName || svc?.name || key
    const assigned = svc ? props.device?.services?.[svc.key] : appAssignedOutbound(app)
    const obLabel = assigned && assigned !== 'none' ? fullOutboundLabel(assigned) : ''
    const kind = app ? appLiveKind(app) : (w?.liveKind || 'idle')
    if ((w?.upBps || 0) >= 64 || (w?.downBps || 0) >= 64) {
      return {
        title: name,
        obLabel,
        showRates: true,
        upText: formatCompactRate(w.upBps),
        downText: formatCompactRate(w.downBps),
        fallbackText: '',
      }
    }
    const bytes = Number(app?.bytes) || 0
    const dns = Number(app?.dns_hits) || 0
    const recentDns = Number(w?.dnsDelta) || Number(w?.dnsRecentTotal) || 0
    const fallbackText = kind === 'dns'
      ? `直连活跃 · DNS +${recentDns || 1}${dns > 0 ? ` (共 ${dns})` : ''}`
      : kind === 'conn' || kind === 'traffic'
        ? (bytes > 0 ? `${Number(app?.active_conns) || 1} 连接 · 累计 ${formatCompactBytes(bytes)}` : `${Number(app?.active_conns) || 1} 活跃连接`)
        : bytes > 0
          ? `累计 ${formatCompactBytes(bytes)}`
          : dns > 0
            ? `DNS ${dns} 次`
            : '空闲'
    return { title: name, obLabel, showRates: false, upText: '', downText: '', fallbackText }
  }

  let upBps = Number(props.wave?.upRateBps) || 0
  let downBps = Number(props.wave?.downRateBps) || 0
  if (upBps <= 0 && downBps <= 0) {
    for (const app of appOccupancy.value.items) {
      const w = waveForKey(app.app_id || app.id)
      if (w) {
        upBps += Number(w.upBps) || 0
        downBps += Number(w.downBps) || 0
      }
    }
  }
  const hasRates = upBps >= 64 || downBps >= 64
  const liveDirectCount = dockApps.value.filter((a) => appLiveKind(a) === 'dns').length
  return {
    title: '正在访问',
    obLabel: '',
    showRates: hasRates,
    upText: formatCompactRate(upBps),
    downText: formatCompactRate(downBps),
    fallbackText: liveDirectCount > 0
      ? `直连活跃 ${liveDirectCount} · ${appOccupancy.value.items.length} 应用`
      : props.device?.ja4_count > 0
        ? `${appOccupancy.value.items.length} 应用 · ${props.device.ja4_count} JA4`
        : `${appOccupancy.value.items.length} 个识别应用`,
  }
})

function onDockLeave(key) {
  if (hoveredAppKey.value === key) hoveredAppKey.value = ''
}

function onTileEnter(key) {
  if (isSvcLive(key) || waveForKey(key)) hoveredAppKey.value = key
}

function onTileLeave(key) {
  if (hoveredAppKey.value === key) hoveredAppKey.value = ''
}

function onDockClick(app, event) {
  if (!app?.service_key) return
  const svc = svcByKey[app.service_key]
  const w = appWaveEntry(app)
  const parts = []
  if ((w?.upBps || 0) > 0 || (w?.downBps || 0) > 0) {
    parts.push(`↑ ${formatCompactRate(w.upBps)} ↓ ${formatCompactRate(w.downBps)}`)
  } else if (Number(app.bytes) > 0) {
    parts.push(`累计 ${formatCompactBytes(app.bytes)}`)
  }
  if (svc) parts.push(`geosite:${svc.geosite}${svc.geoip ? ' +IP' : ''}`)
  openPicker(event.currentTarget, {
    title: app.app_name || svc?.name || app.service_key,
    subtitle: parts.join(' · '),
    current: props.device?.services?.[app.service_key] || 'none',
    onSelect: (out) => onServiceChange(app.service_key, out),
  })
}

/* ===================== 已配置列表 ===================== */
const configuredServices = computed(() => {
  const svcs = props.device?.services || {}
  const list = []
  for (const svc of granularServices) {
    const ob = svcs[svc.key]
    if (ob && ob !== 'none') {
      list.push({ ...svc, outbound: ob, groupLabel: groupLabelMap[svc.group] || '' })
    }
  }
  return list
})

const configuredRows = computed(() => {
  const rows = configuredServices.value.map((s) => ({
    rowKey: `svc:${s.key}`,
    kind: 'svc',
    key: s.key,
    name: s.shortName || s.name,
    sub: `geosite:${s.geosite}${s.extraGeosites?.length ? `,+${s.extraGeosites.join(',')}` : ''}${s.geoip ? ' +IP' : ''}`,
    outbound: s.outbound,
    svc: s,
  }))
  for (const c of props.customRules || []) {
    rows.push({
      rowKey: `custom:${c.id}`,
      kind: 'custom',
      key: c.id,
      type: c.type,
      value: c.value,
      name: c.type === 'geosite' ? `geosite:${c.value}` : c.value,
      sub: c.type === 'geosite' ? '规则库标签' : '自定义域名后缀',
      outbound: c.outbound,
      svc: null,
    })
  }
  return rows
})

const totalConfiguredCount = computed(() => configuredRows.value.length)

const hasAnyRule = computed(() => {
  if (!props.device) return false
  return Boolean(
    totalConfiguredCount.value > 0 ||
      (props.device.base && props.device.base !== 'none'),
  )
})

/* ===================== 搜索 / 1,568 联想 / 8 分类浏览 ===================== */
const trimmedQuery = computed(() => query.value.trim().toLowerCase())
const isCatalogVisible = computed(() => showCatalog.value || trimmedQuery.value.length > 0)

function groupConfiguredCount(groupKey) {
  const svcs = props.device?.services || {}
  let count = 0
  for (const s of granularServices) {
    if (s.group === groupKey && svcs[s.key] && svcs[s.key] !== 'none') count += 1
  }
  return count
}

const browseData = computed(() => {
  const q = trimmedQuery.value
  const list = q
    ? granularServices.filter(
        (s) =>
          s.name.toLowerCase().includes(q) ||
          (s.shortName || '').toLowerCase().includes(q) ||
          s.geosite.toLowerCase().includes(q) ||
          s.key.toLowerCase().includes(q),
      )
    : granularServices.filter((s) => s.group === activeGroup.value)

  const aggregates = list.filter((s) => s.aggregate)
  const singles = list
    .filter((s) => !s.aggregate)
    .sort((a, b) => {
      const la = isSvcLive(a.key) ? 1 : 0
      const lb = isSvcLive(b.key) ? 1 : 0
      if (lb !== la) return lb - la
      const da = Number(waveForKey(a.key)?.downBps) || 0
      const db = Number(waveForKey(b.key)?.downBps) || 0
      return db - da
    })

  return { aggregates, singles }
})

function extractDomainCandidate(raw) {
  let s = String(raw || '').trim().toLowerCase()
  s = s.replace(/^suffix:/i, '').replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].replace(/^\.+|\.+$/g, '')
  return DOMAIN_INPUT_RE.test(s) ? s : ''
}

const omniSuggestions = computed(() => {
  const raw = trimmedQuery.value
  if (!raw) return []
  const items = []
  const isExplicitGeo = raw.startsWith('geosite:')
  const geoNeedle = raw.replace(/^geosite:/i, '').trim()

  if (!isExplicitGeo) {
    const dom = extractDomainCandidate(raw)
    if (dom) {
      items.push({
        key: `suffix:${dom}`,
        type: 'suffix',
        value: dom,
        label: dom,
        hint: '自定义域名后缀',
        count: null,
      })
    }
  }

  if (geoNeedle) {
    const tags = Array.isArray(props.geodataTags) ? props.geodataTags : []
    const prefixHits = []
    const containHits = []
    for (const entry of tags) {
      const t = String(entry?.tag || '').toLowerCase()
      if (!t || !t.includes(geoNeedle)) continue
      if (t.startsWith(geoNeedle)) prefixHits.push(entry)
      else containHits.push(entry)
    }
    const merged = [...prefixHits, ...containHits].slice(0, 6)
    for (const m of merged) {
      items.push({
        key: `geosite:${m.tag}`,
        type: 'geosite',
        value: m.tag,
        label: `geosite:${m.tag}`,
        hint: '规则库标签',
        count: Number(m.count) || 0,
      })
    }
    if (isExplicitGeo && /^[\w@.!:-]+$/.test(geoNeedle) && !merged.some((m) => m.tag === geoNeedle)) {
      items.push({
        key: `geosite:${geoNeedle}`,
        type: 'geosite',
        value: geoNeedle,
        label: `geosite:${geoNeedle}`,
        hint: '直接添加 geosite 标签',
        count: null,
      })
    }
  }
  return items
})

function openServicePicker(svc, anchorEl) {
  const w = waveForKey(svc.key)
  const parts = []
  if ((w?.upBps || 0) > 0 || (w?.downBps || 0) > 0) {
    parts.push(`↑ ${formatCompactRate(w.upBps)} ↓ ${formatCompactRate(w.downBps)}`)
  }
  const tagDesc = svc.extraGeosites?.length
    ? `geosite:${svc.geosite}, ${svc.extraGeosites.join(', ')}`
    : `geosite:${svc.geosite}`
  parts.push(`${tagDesc}${svc.geoip ? ' +IP' : ''}`)
  if (svc.countHint) parts.push(`${svc.countHint.toLocaleString()} 域名`)
  openPicker(anchorEl, {
    title: svc.aggregate ? `✦ ${svc.name}` : svc.name,
    subtitle: parts.join(' · '),
    current: props.device?.services?.[svc.key] || 'none',
    onSelect: (out) => onServiceChange(svc.key, out),
  })
}

function openGroupAssignPicker(event) {
  const label = groupLabelMap[activeGroup.value] || ''
  const keys = granularServices
    .filter((s) => s.group === activeGroup.value && !s.aggregate)
    .map((s) => s.key)
  openPicker(event.currentTarget, {
    title: `整组指派 · ${label}`,
    subtitle: `批量设置当前分类 ${keys.length} 个平台`,
    current: 'none',
    onSelect: (out) => {
      if (!props.device) return
      emit('set-group', {
        device: props.device,
        groupKey: activeGroup.value,
        groupLabel: label,
        serviceKeys: keys,
        outbound: out || 'none',
      })
    },
  })
}

function openCustomPicker(type, value, anchorEl) {
  if (type === 'geosite') {
    const curated = granularServices.find((s) => s.geosite === value)
    if (curated) {
      openServicePicker(curated, anchorEl)
      return
    }
  }
  const existing = (props.customRules || []).find((c) => c.type === type && c.value === value)
  openPicker(anchorEl, {
    title: type === 'geosite' ? `geosite:${value}` : value,
    subtitle: type === 'geosite' ? '规则库标签' : '自定义域名后缀',
    current: existing?.outbound || 'none',
    onSelect: (out) => {
      if (!props.device) return
      if (!existing && (!out || out === 'none')) return
      emit('set-custom-rule', {
        device: props.device,
        type,
        value,
        outbound: out || 'none',
      })
      query.value = ''
      suggestOpen.value = false
    },
  })
}

function onOmniInput() {
  suggestOpen.value = query.value.trim().length > 0
}

function clearOmni() {
  query.value = ''
  suggestOpen.value = false
  omniInputRef.value?.focus()
}

function onOmniEnter() {
  const raw = trimmedQuery.value
  if (!raw || !omniInputRef.value) return
  suggestOpen.value = false
  if (raw.startsWith('geosite:')) {
    const tag = raw.slice(8).trim()
    if (tag && /^[\w@.!:-]+$/.test(tag)) {
      openCustomPicker('geosite', tag, omniInputRef.value)
    }
    return
  }
  const dom = extractDomainCandidate(raw)
  if (dom) {
    openCustomPicker('suffix', dom, omniInputRef.value)
    return
  }
  if (omniSuggestions.value.length > 0) {
    const first = omniSuggestions.value[0]
    openCustomPicker(first.type, first.value, omniInputRef.value)
    return
  }
  const allMatches = [...browseData.value.aggregates, ...browseData.value.singles]
  if (allMatches.length === 1) {
    openServicePicker(allMatches[0], omniInputRef.value)
  }
}

function selectCategory(key) {
  activeGroup.value = key
  showCatalog.value = true
  query.value = ''
  suggestOpen.value = false
  closePicker()
}

function toggleCatalogView() {
  if (isCatalogVisible.value) {
    showCatalog.value = false
    query.value = ''
    suggestOpen.value = false
  } else {
    showCatalog.value = true
    suggestOpen.value = false
  }
  closePicker()
}

function onConfiguredRowEdit(row, event) {
  if (row.kind === 'svc' && row.svc) {
    openServicePicker(row.svc, event.currentTarget)
  } else {
    openCustomPicker(row.type, row.value, event.currentTarget)
  }
}

function onConfiguredRowDelete(row) {
  if (!props.device) return
  if (row.kind === 'svc') {
    onServiceChange(row.key, 'none')
  } else {
    emit('set-custom-rule', {
      device: props.device,
      type: row.type,
      value: row.value,
      outbound: 'none',
    })
  }
}

function clearAllConfigured() {
  if (!props.device || !totalConfiguredCount.value) return
  emit('clear-all-services', {
    device: props.device,
    serviceKeys: configuredServices.value.map((s) => s.key),
    customRules: (props.customRules || []).map((c) => ({ type: c.type, value: c.value })),
  })
}

/* ===================== 设备改名 & 规则提交 ===================== */
function startRename() {
  if (!props.device) return
  nameDraft.value = props.device.isCustomName ? props.device.label : ''
  editingName.value = true
  nextTick(() => {
    nameInputRef.value?.focus()
    nameInputRef.value?.select()
  })
}

function commitRename() {
  if (!editingName.value || !props.device) return
  editingName.value = false
  emit('rename', { device: props.device, name: nameDraft.value.trim() })
}

function cancelRename() {
  editingName.value = false
}

function onServiceChange(serviceKey, value) {
  if (!props.device) return
  emit('set-service', { device: props.device, serviceKey, outbound: value })
}

const footerGeodataText = computed(() => {
  const n = Array.isArray(props.geodataTags) ? props.geodataTags.length : 0
  return n > 0
    ? `${granularServices.length} 精选 · ${n.toLocaleString()} geosite 就绪`
    : `${granularServices.length} 精选 · 本地 geosite 就绪`
})

function handleKeydown(e) {
  if (!props.open) return
  if (e.key === 'Escape') {
    if (picker.value.open) {
      closePicker()
    } else if (suggestOpen.value) {
      suggestOpen.value = false
    } else if (editingName.value) {
      cancelRename()
    } else {
      emit('close')
    }
  }
}

function handleDocumentClick(e) {
  if (picker.value.open && pickerRef.value && !pickerRef.value.contains(e.target)) {
    closePicker()
  }
  if (suggestOpen.value && searchWrapRef.value && !searchWrapRef.value.contains(e.target)) {
    suggestOpen.value = false
  }
}

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', handleKeydown)
    window.addEventListener('resize', closePicker)
  }
  if (typeof document !== 'undefined') {
    document.addEventListener('click', handleDocumentClick)
  }
})

onBeforeUnmount(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleKeydown)
    window.removeEventListener('resize', closePicker)
  }
  if (typeof document !== 'undefined') {
    document.removeEventListener('click', handleDocumentClick)
  }
})
</script>

<template>
  <Teleport to="body">
    <div v-if="open && device" class="dsd-backdrop" @click="$emit('close')"></div>
    <transition name="dsd-slide">
      <aside
        v-if="open && device"
        class="dsd-drawer"
        role="dialog"
        aria-modal="true"
        aria-label="设备平台分流配置"
      >
      <!-- 1. 精致单行顶栏 -->
      <header class="dsd-head">
        <div class="dsd-head-left">
          <span class="dsd-live-dot" :class="device.online ? 'on' : 'off'"></span>
          <template v-if="editingName">
            <input
              ref="nameInputRef"
              v-model="nameDraft"
              class="dsd-name-input"
              maxlength="32"
              placeholder="输入备注名，留空恢复自动识别"
              @keydown.enter.prevent="commitRename"
              @keydown.esc.stop.prevent="cancelRename"
              @blur="commitRename"
            />
          </template>
          <template v-else>
            <button
              type="button"
              class="dsd-name-btn"
              title="点击修改设备备注名"
              @click="startRename"
            >
              <span class="dsd-title">{{ device.label }}</span>
              <svg class="dsd-edit-ico" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M12 20h9" />
                <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
              </svg>
            </button>
          </template>
          <span v-if="shouldShowIpMeta(device.label, device.ip)" class="dsd-ip mono">{{ device.ip }}</span>
          <span v-else-if="!device.ip && device.mac" class="dsd-ip mono">{{ device.mac }}</span>
        </div>

        <div class="dsd-head-right">
          <select
            :key="`base-${device.id}-${syncVersion}`"
            class="dsd-base-select"
            :value="device.base || 'none'"
            :disabled="!!busy"
            aria-label="设备默认出口"
            @change="onServiceChange('base', $event.target.value)"
          >
            <option v-for="opt in baseOptions" :key="opt.value" :value="opt.value">
              {{ opt.label }}
            </option>
            <option
              v-if="device.base && !hasOption(baseOptions, device.base)"
              :value="device.base"
            >
              {{ fullOutboundLabel(device.base) }}
            </option>
          </select>
          <button
            type="button"
            class="dsd-close"
            title="关闭"
            aria-label="关闭抽屉"
            @click="$emit('close')"
          >
            <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M18 6L6 18M6 6l12 12" />
            </svg>
          </button>
        </div>
      </header>

      <!-- 状态反馈条 -->
      <div v-if="busy" class="dsd-banner saving" role="status">
        正在保存并应用分流规则…
      </div>
      <div v-else-if="statusMsg" class="dsd-banner" :class="statusKind === 'bad' ? 'bad' : 'ok'" role="status">
        {{ statusMsg }}
      </div>

      <!-- 2. 正在访问 · 6 列原厂图标 + 双向极细微频谱 Dock -->
      <section v-if="dockApps.length" class="dsd-live-dock">
        <div class="dsd-dock-head">
          <span class="dsd-dock-title">
            <span :class="{ hi: !!hoveredAppKey }">{{ dockHeader.title }}</span>
            <span v-if="dockHeader.obLabel" class="dsd-dock-ob"> · {{ dockHeader.obLabel }}</span>
          </span>
          <span class="dsd-dock-readout mono">
            <template v-if="dockHeader.showRates">
              <span class="up">↑ {{ dockHeader.upText }}</span>
              <span class="down">↓ {{ dockHeader.downText }}</span>
            </template>
            <span v-else class="muted">{{ dockHeader.fallbackText }}</span>
          </span>
        </div>

        <div class="dsd-dock-grid">
          <button
            v-for="app in dockApps"
            :key="app.app_id || app.id"
            type="button"
            class="dsd-cell dsd-dock-cell"
            :class="[cellToneClass(appAssignedOutbound(app)), { readonly: !app.service_key }]"
            :title="app.service_key ? `${app.app_name || app.name} · 点击切换出口` : `${app.app_name || app.name} · 自动跟随设备默认策略`"
            @mouseenter="hoveredAppKey = app.app_id || app.id"
            @mouseleave="onDockLeave(app.app_id || app.id)"
            @click.stop="onDockClick(app, $event)"
          >
            <span class="dsd-ico-wrap" :class="{ dimmed: !isAppLive(app) }">
              <ServiceIcon :name="app.icon_key || app.app_id || app.service_key || app.id" :size="22" />
              <i v-if="isAppLive(app)" class="dsd-ico-dot" :class="appLiveKind(app)" aria-hidden="true"></i>
            </span>

            <!-- 无裁切 10 柱双向实时频谱（上蓝 ↑ / 下绿 ↓）或直连 DNS 脉冲条 -->
            <svg
              v-if="appLiveKind(app) === 'traffic' || appLiveKind(app) === 'conn'"
              class="dsd-spectrum-svg"
              width="44"
              height="18"
              viewBox="0 0 44 18"
              aria-hidden="true"
            >
              <line x1="1" y1="9" x2="43" y2="9" stroke="currentColor" stroke-opacity="0.14" stroke-width="0.75" />
              <template v-for="(bar, bi) in microSpectrumBars(app.app_id || app.id, 10, 44, 18)" :key="bi">
                <rect
                  :x="bar.x"
                  :y="bar.yUp"
                  :width="bar.w"
                  :height="bar.hUp"
                  rx="0.9"
                  fill="#4f8ef7"
                  :fill-opacity="bar.upActive ? +(0.62 + 0.38 * ((bi + 1) / 10)).toFixed(2) : 0.2"
                />
                <rect
                  :x="bar.x"
                  :y="bar.yDown"
                  :width="bar.w"
                  :height="bar.hDown"
                  rx="0.9"
                  fill="#34c759"
                  :fill-opacity="bar.downActive ? +(0.62 + 0.38 * ((bi + 1) / 10)).toFixed(2) : 0.2"
                />
              </template>
            </svg>
            <svg
              v-else-if="appLiveKind(app) === 'dns'"
              class="dsd-spectrum-svg"
              width="44"
              height="18"
              viewBox="0 0 44 18"
              aria-hidden="true"
            >
              <template v-for="(bar, bi) in microDnsBars(app.app_id || app.id, 10, 44, 18)" :key="bi">
                <rect
                  :x="bar.x"
                  :y="bar.y"
                  :width="bar.w"
                  :height="bar.h"
                  rx="0.9"
                  fill="#f59e0b"
                  :fill-opacity="bar.active ? +(0.58 + 0.42 * ((bi + 1) / 10)).toFixed(2) : 0.16"
                />
              </template>
            </svg>
            <span v-else class="dsd-share-track" aria-hidden="true">
              <i class="dsd-share-fill" :style="{ width: appShareWidth(app) }"></i>
            </span>

            <!-- 直观速率 / 直连活跃 / 累计流量直显 -->
            <span class="dsd-dock-metric mono" :class="appMetricTone(app)">
              {{ appMetricText(app) }}
            </span>

            <span class="dsd-dock-lbl" :class="outboundTone(appAssignedOutbound(app))">
              {{ appAssignedOutbound(app) ? shortOutboundLabel(appAssignedOutbound(app)) : (app.app_name || app.name) }}
            </span>
          </button>
        </div>
      </section>

      <!-- 无识别应用时的极简实时流量条 -->
      <section v-else class="dsd-live-dock quiet">
        <div class="dsd-dock-head">
          <span class="dsd-dock-title">暂无识别应用 · 点「全部平台」或搜索添加分流</span>
          <span v-if="wave" class="dsd-dock-readout mono">
            <span class="up">↑ {{ wave.upRateCompact }}</span>
            <span class="down">↓ {{ wave.downRateCompact }}</span>
          </span>
        </div>
      </section>

      <!-- 3. 平台分流主区 -->
      <div class="dsd-main">
        <!-- Raycast 一体搜索栏 + 嵌入式「已配 N」 -->
        <div ref="searchWrapRef" class="dsd-omni-wrap">
          <svg class="dsd-omni-ico" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <circle cx="11" cy="11" r="8" />
            <path d="m21 21-4.3-4.3" />
          </svg>
          <input
            ref="omniInputRef"
            v-model="query"
            type="text"
            autocomplete="off"
            class="dsd-omni-input"
            placeholder="搜平台、1,568 geosite 或输域名回车..."
            @focus="suggestOpen = query.trim().length > 0"
            @input="onOmniInput"
            @keydown.enter.prevent="onOmniEnter"
          />
          <button
            v-if="query"
            type="button"
            class="dsd-omni-clear"
            aria-label="清除搜索"
            @click="clearOmni"
          >
            ×
          </button>
          <span class="dsd-omni-sep"></span>
          <button
            type="button"
            class="dsd-cfg-toggle"
            :class="{ active: isCatalogVisible }"
            @click="toggleCatalogView"
          >
            <span v-if="isCatalogVisible">收起 ▴</span>
            <span v-else>全部平台 ▾</span>
          </button>

          <!-- 1,568 geosite & 自定义域名联想浮层 -->
          <div v-if="suggestOpen && omniSuggestions.length" class="dsd-glass-pop dsd-omni-suggest">
            <button
              v-for="item in omniSuggestions"
              :key="item.key"
              type="button"
              class="dsd-suggest-item"
              @click.stop="openCustomPicker(item.type, item.value, $event.currentTarget)"
            >
              <span class="dsd-suggest-main">
                <span class="dsd-suggest-tag mono">{{ item.label }}</span>
                <span class="dsd-suggest-hint">{{ item.hint }}</span>
              </span>
              <span class="dsd-suggest-meta mono">
                {{ item.count != null ? item.count.toLocaleString() : '选出口 ▾' }}
              </span>
            </button>
          </div>
        </div>

        <!-- 单行 8 等分无框细下划线分类 -->
        <div v-if="isCatalogVisible" class="dsd-cat-tabs" role="tablist">
          <button
            v-for="g in serviceGroups"
            :key="g.key"
            type="button"
            role="tab"
            class="dsd-ctab"
            :class="{ on: !trimmedQuery && activeGroup === g.key }"
            :aria-selected="!trimmedQuery && activeGroup === g.key"
            @click="selectCategory(g.key)"
          >
            <span>{{ g.label }}</span><sup v-if="groupConfiguredCount(g.key) > 0" class="dsd-ctab-sup mono">{{ groupConfiguredCount(g.key) }}</sup>
          </button>
        </div>

        <!-- 视图 A：聚合捷径 + 5 列对称原厂图标墙 -->
        <div v-if="isCatalogVisible" class="dsd-browse-panel">
          <div v-if="browseData.aggregates.length || !trimmedQuery" class="dsd-agg-row">
            <div class="dsd-agg-pills">
              <button
                v-for="agg in browseData.aggregates"
                :key="agg.key"
                type="button"
                class="dsd-agg-pill"
                :class="cellToneClass(device.services?.[agg.key])"
                :title="`geosite:${agg.geosite}${agg.countHint ? ` (${agg.countHint.toLocaleString()} 域名一键全包)` : ''}`"
                @click.stop="openServicePicker(agg, $event.currentTarget)"
              >
                <span class="star">✦</span>
                <span>{{ agg.shortName || agg.name }}</span>
                <span class="cnt mono">
                  {{
                    device.services?.[agg.key] && device.services[agg.key] !== 'none'
                      ? shortOutboundLabel(device.services[agg.key])
                      : agg.countHint > 9999
                        ? '10w+'
                        : agg.countHint || ''
                  }}
                </span>
              </button>
            </div>
            <button
              v-if="!trimmedQuery"
              type="button"
              class="dsd-group-btn"
              :disabled="!!busy"
              @click.stop="openGroupAssignPicker($event)"
            >
              整组 ▾
            </button>
          </div>

          <div class="dsd-svc-grid thin-scroll">
            <template v-if="browseData.singles.length">
              <button
                v-for="svc in browseData.singles"
                :key="svc.key"
                type="button"
                class="dsd-cell dsd-grid-cell"
                :class="cellToneClass(device.services?.[svc.key])"
                :title="`${svc.name} · geosite:${svc.geosite}${svc.geoip ? ' +IP' : ''}`"
                @mouseenter="onTileEnter(svc.key)"
                @mouseleave="onTileLeave(svc.key)"
                @click.stop="openServicePicker(svc, $event.currentTarget)"
              >
                <span
                  class="dsd-ico-wrap"
                  :class="{ dimmed: !(device.services?.[svc.key] && device.services[svc.key] !== 'none') && !isSvcLive(svc.key) }"
                >
                  <ServiceIcon :name="svc.key" :size="20" />
                </span>
                <span
                  class="dsd-grid-name"
                  :class="{ strong: (device.services?.[svc.key] && device.services[svc.key] !== 'none') || isSvcLive(svc.key) }"
                >
                  {{ svc.shortName || svc.name }}
                </span>

                <span
                  v-if="isSvcLive(svc.key) || (device.services?.[svc.key] && device.services[svc.key] !== 'none')"
                  class="dsd-grid-sub"
                >
                  <svg
                    v-if="isSvcLive(svc.key) && svcLiveKind(svc.key) === 'dns'"
                    class="dsd-spectrum-svg"
                    width="28"
                    height="12"
                    viewBox="0 0 28 12"
                    aria-hidden="true"
                  >
                    <template v-for="(bar, bi) in microDnsBars(svc.key, 8, 28, 12)" :key="bi">
                      <rect
                        :x="bar.x"
                        :y="bar.y"
                        :width="bar.w"
                        :height="bar.h"
                        rx="0.7"
                        fill="#f59e0b"
                        :fill-opacity="bar.active ? +(0.56 + 0.44 * ((bi + 1) / 8)).toFixed(2) : 0.18"
                      />
                    </template>
                  </svg>
                  <svg
                    v-else-if="isSvcLive(svc.key)"
                    class="dsd-spectrum-svg"
                    width="28"
                    height="12"
                    viewBox="0 0 28 12"
                    aria-hidden="true"
                  >
                    <template v-for="(bar, bi) in microSpectrumBars(svc.key, 8, 28, 12)" :key="bi">
                      <rect
                        :x="bar.x"
                        :y="bar.yUp"
                        :width="bar.w"
                        :height="bar.hUp"
                        rx="0.7"
                        fill="#4f8ef7"
                        :fill-opacity="bar.upActive ? +(0.6 + 0.4 * ((bi + 1) / 8)).toFixed(2) : 0.22"
                      />
                      <rect
                        :x="bar.x"
                        :y="bar.yDown"
                        :width="bar.w"
                        :height="bar.hDown"
                        rx="0.7"
                        fill="#34c759"
                        :fill-opacity="bar.downActive ? +(0.6 + 0.4 * ((bi + 1) / 8)).toFixed(2) : 0.2"
                      />
                    </template>
                  </svg>
                  <span
                    v-if="device.services?.[svc.key] && device.services[svc.key] !== 'none'"
                    class="dsd-grid-ob"
                    :class="outboundTone(device.services[svc.key])"
                  >
                    {{ shortOutboundLabel(device.services[svc.key]) }}
                  </span>
                </span>
              </button>
            </template>

            <div v-else-if="!browseData.aggregates.length" class="dsd-grid-empty">
              预设无 “<span class="mono">{{ trimmedQuery }}</span>” — 从上方联想选 geosite 或回车加域名
            </div>
          </div>
        </div>

        <!-- 视图 B：干净对齐的「已配」规则明细 -->
        <div v-else class="dsd-cfg-panel thin-scroll">
          <template v-if="configuredRows.length">
            <div class="dsd-cfg-head">
              <span>已配规则 ({{ configuredRows.length }})</span>
              <button
                type="button"
                class="dsd-cfg-clear-all"
                :disabled="!!busy"
                @click="clearAllConfigured"
              >
                全部清空
              </button>
            </div>
            <div class="dsd-cfg-list">
              <div v-for="row in configuredRows" :key="row.rowKey" class="dsd-cfg-row">
                <div class="dsd-cfg-left">
                  <ServiceIcon v-if="row.kind === 'svc'" :name="row.key" :size="17" />
                  <span v-else class="dsd-custom-badge mono">{{ row.type === 'geosite' ? '#' : '🌐' }}</span>
                  <div class="dsd-cfg-text">
                    <div class="dsd-cfg-name">{{ row.name }}</div>
                    <div class="dsd-cfg-sub mono">{{ row.sub }}</div>
                  </div>
                </div>
                <div class="dsd-cfg-right">
                  <button
                    type="button"
                    class="dsd-cfg-ob-btn"
                    :disabled="!!busy"
                    @click.stop="onConfiguredRowEdit(row, $event)"
                  >
                    <i class="dot" :style="{ background: outboundDotColor(row.outbound) }"></i>
                    <span>{{ fullOutboundLabel(row.outbound) }}</span>
                  </button>
                  <button
                    type="button"
                    class="dsd-cfg-del"
                    title="移除规则"
                    :disabled="!!busy"
                    @click="onConfiguredRowDelete(row)"
                  >
                    ×
                  </button>
                </div>
              </div>
            </div>
          </template>
          <div v-else class="dsd-cfg-empty">
            当前无专属分流 · 点上方应用图标或「全部平台」添加
          </div>
        </div>
      </div>

      <!-- 4. 沉稳 26px 底栏 -->
      <footer class="dsd-footer">
        <span class="mono">{{ footerGeodataText }}</span>
        <div class="dsd-footer-right">
          <span class="mono">{{ totalConfiguredCount ? `已定制 ${totalConfiguredCount} 项` : '跟随默认' }}</span>
          <button
            v-if="hasAnyRule"
            type="button"
            class="dsd-remove-link"
            :disabled="!!busy"
            @click="$emit('remove-device', device.id)"
          >
            清除设备
          </button>
        </div>
      </footer>
    </aside>
    </transition>
  </Teleport>

  <!-- 磨砂玻璃上下文出口浮选菜单（Teleport 避免溢出裁切） -->
  <Teleport to="body">
    <div
      v-if="picker.open"
      ref="pickerRef"
      class="dsd-glass-pop dsd-picker-pop"
      :style="{ left: picker.left + 'px', top: picker.top + 'px' }"
      role="menu"
      @click.stop
    >
      <div class="dsd-picker-head">
        <div class="dsd-picker-title">{{ picker.title }}</div>
        <div v-if="picker.subtitle" class="dsd-picker-sub mono">{{ picker.subtitle }}</div>
      </div>
      <div class="dsd-picker-opts thin-scroll">
        <button
          v-for="opt in pickerOptions"
          :key="opt.value"
          type="button"
          role="menuitemradio"
          class="dsd-picker-item"
          :class="{ active: picker.current === opt.value }"
          :aria-checked="picker.current === opt.value"
          @click="choosePickerOption(opt.value)"
        >
          <span class="dsd-picker-left">
            <i class="dot" :style="{ background: opt.dot }"></i>
            <span class="lbl">{{ opt.label }}</span>
          </span>
          <span v-if="picker.current === opt.value" class="chk">✓</span>
        </button>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.mono {
  font-family: var(--mono);
  font-variant-numeric: tabular-nums;
  letter-spacing: -0.01em;
}

.dsd-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(8, 10, 12, 0.44);
  backdrop-filter: blur(2px);
  z-index: 940;
}

.dsd-drawer {
  position: fixed;
  top: 12px;
  right: 12px;
  bottom: auto;
  max-height: calc(100vh - 24px);
  width: 500px;
  max-width: calc(100vw - 24px);
  z-index: 950;
  display: flex;
  flex-direction: column;
  background: var(--panel-solid);
  border: 1px solid var(--line-soft);
  border-radius: 16px;
  box-shadow:
    0 20px 52px rgba(0, 0, 0, 0.44),
    inset 0 1px 0 rgba(255, 255, 255, 0.06);
  overflow: hidden;
  color: var(--ink);
}

/* 1. 精致单行顶栏 */
.dsd-head {
  flex: 0 0 auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--line-soft);
  background: var(--panel-solid);
}

.dsd-head-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1 1 auto;
}

@keyframes dsdLiveBreath {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.35; }
}

.dsd-live-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex: 0 0 auto;
}
.dsd-live-dot.on {
  background: #34c759;
}
@media (prefers-reduced-motion: no-preference) {
  .dsd-live-dot.on {
    animation: dsdLiveBreath 2s ease-in-out infinite;
  }
}
.dsd-live-dot.off {
  background: var(--ink-3);
}

.dsd-name-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 4px 2px 0;
  border: 0;
  background: transparent;
  color: var(--ink);
  cursor: pointer;
  min-width: 0;
  max-width: 100%;
}
.dsd-name-btn:hover .dsd-edit-ico {
  opacity: 1;
  color: var(--accent);
}

.dsd-title {
  font-size: 14px;
  font-weight: 600;
  letter-spacing: -0.01em;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dsd-edit-ico {
  flex: 0 0 auto;
  color: var(--ink-3);
  opacity: 0.45;
  transition: opacity 0.14s ease, color 0.14s ease;
}

.dsd-name-input {
  width: 170px;
  max-width: 100%;
  padding: 3px 8px;
  border-radius: 7px;
  border: 1px solid var(--accent);
  background: var(--input-bg);
  color: var(--ink);
  font-size: 13px;
  font-weight: 600;
  outline: none;
}

.dsd-ip {
  font-size: 11.5px;
  color: var(--ink-3);
  opacity: 0.85;
  white-space: nowrap;
  flex: 0 0 auto;
}

.dsd-head-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: 0 0 auto;
}

.dsd-base-select {
  appearance: none;
  padding: 4px 20px 4px 9px;
  border-radius: 7px;
  border: 0;
  background-color: var(--subtle-fill);
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='10' height='10' viewBox='0 0 24 24' fill='none' stroke='%238b96a6' stroke-width='2.3' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E");
  background-repeat: no-repeat;
  background-position: right 6px center;
  color: var(--ink);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  max-width: 136px;
  outline: none;
}
.dsd-base-select:hover {
  background-color: var(--subtle-hover);
}
.dsd-base-select option {
  background: var(--panel-solid);
  color: var(--ink);
}

.dsd-close {
  width: 26px;
  height: 26px;
  padding: 0;
  border-radius: 7px;
  border: 0;
  background: transparent;
  color: var(--ink-3);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: background-color 0.14s ease, color 0.14s ease;
}
.dsd-close:hover {
  background: var(--subtle-hover);
  color: var(--ink);
}

/* 状态反馈条 */
.dsd-banner {
  flex: 0 0 auto;
  padding: 6px 14px;
  font-size: 11.5px;
  font-weight: 600;
  border-bottom: 1px solid var(--line-soft);
}
.dsd-banner.saving {
  background: color-mix(in srgb, var(--accent) 12%, var(--panel-solid));
  color: var(--accent);
}
.dsd-banner.ok {
  background: color-mix(in srgb, var(--ok) 12%, var(--panel-solid));
  color: var(--ok);
}
.dsd-banner.bad {
  background: color-mix(in srgb, var(--bad) 14%, var(--panel-solid));
  color: var(--bad);
}

/* 2. 正在访问 Live Dock */
.dsd-live-dock {
  flex: 0 0 auto;
  padding: 9px 13px 8px;
  border-bottom: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 55%, var(--panel-solid));
}
.dsd-live-dock.quiet {
  padding: 8px 14px;
}

.dsd-dock-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 0 3px;
  margin-bottom: 6px;
  min-height: 17px;
}
.dsd-live-dock.quiet .dsd-dock-head {
  margin-bottom: 0;
}

.dsd-dock-title {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--ink-3);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.dsd-dock-title .hi {
  color: var(--ink);
  font-weight: 600;
}
.dsd-dock-ob {
  color: var(--ink-2);
}

.dsd-dock-readout {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 11.5px;
  flex: 0 0 auto;
}
.dsd-dock-readout .up {
  color: #60a5fa;
}
.dsd-dock-readout .down {
  color: #4ade80;
}
.dsd-dock-readout .muted {
  color: var(--ink-3);
}

.dsd-dock-grid {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 4px;
}

/* 通用极简无框图标格子 */
.dsd-cell {
  position: relative;
  border: 0;
  background: transparent;
  border-radius: 9px;
  cursor: pointer;
  color: var(--ink);
  transition: background-color 0.14s ease, transform 0.12s ease;
  min-width: 0;
}
.dsd-cell:hover {
  background: var(--subtle-fill);
}
.dsd-cell:active {
  transform: scale(0.96);
}
.dsd-cell.is-set {
  background: color-mix(in srgb, var(--accent) 12%, transparent);
}
.dsd-cell.is-set:hover {
  background: color-mix(in srgb, var(--accent) 18%, transparent);
}
.dsd-cell.is-direct {
  background: color-mix(in srgb, var(--ok) 11%, transparent);
}
.dsd-cell.is-direct:hover {
  background: color-mix(in srgb, var(--ok) 17%, transparent);
}
.dsd-cell.is-block {
  background: color-mix(in srgb, var(--bad) 12%, transparent);
}
.dsd-cell.readonly {
  cursor: default;
}
.dsd-cell.readonly:active {
  transform: none;
}

.dsd-dock-cell {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
  padding: 7px 3px 6px;
}

.dsd-ico-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  transition: opacity 0.14s ease;
}
.dsd-ico-wrap.dimmed {
  opacity: 0.78;
}
.dsd-cell:hover .dsd-ico-wrap.dimmed {
  opacity: 1;
}

.dsd-ico-dot {
  position: absolute;
  top: -2px;
  right: -4px;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  box-shadow: 0 0 0 1.5px var(--panel-solid);
  background: #34c759;
}
.dsd-ico-dot.dns {
  background: #f59e0b;
}
.dsd-ico-dot.conn {
  background: #4f8ef7;
}
@media (prefers-reduced-motion: no-preference) {
  .dsd-ico-dot.traffic,
  .dsd-ico-dot.dns {
    animation: dsdLiveBreath 1.8s ease-in-out infinite;
  }
}

.dsd-spectrum-svg {
  display: block;
  flex: 0 0 auto;
}

.dsd-share-track {
  display: block;
  width: 40px;
  height: 3px;
  margin: 7.5px 0;
  border-radius: 99px;
  background: color-mix(in srgb, var(--ink-3) 18%, transparent);
  overflow: hidden;
}
.dsd-share-fill {
  display: block;
  height: 100%;
  border-radius: 99px;
  background: color-mix(in srgb, var(--ink-3) 56%, transparent);
}

.dsd-dock-metric {
  font-size: 10px;
  line-height: 1.1;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--ink-3);
}
.dsd-dock-metric.down {
  color: #4ade80;
  font-weight: 600;
}
.dsd-dock-metric.up {
  color: #60a5fa;
  font-weight: 600;
}
.dsd-dock-metric.dns {
  color: #fbbf24;
  font-weight: 600;
}
.dsd-dock-metric.conn {
  color: var(--ink-2);
}

.dsd-dock-lbl {
  font-size: 11px;
  line-height: 1.1;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--ink-2);
}
.dsd-dock-lbl.accent {
  color: color-mix(in srgb, var(--ink) 80%, transparent);
}
.dsd-dock-lbl.ok {
  color: var(--ok);
}
.dsd-dock-lbl.bad {
  color: var(--bad);
}

/* 3. 主分流区 */
.dsd-main {
  flex: 1 1 auto;
  min-height: 0;
  padding: 10px 13px 10px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  overflow: hidden;
}

/* Raycast 一体搜索栏 + 嵌入式 已配 N */
.dsd-omni-wrap {
  position: relative;
  flex: 0 0 auto;
  display: flex;
  align-items: center;
  border-radius: 9px;
  background: var(--subtle-fill);
  border: 1px solid transparent;
  transition: border-color 0.14s ease, background-color 0.14s ease;
}
.dsd-omni-wrap:focus-within {
  border-color: color-mix(in srgb, var(--accent) 70%, transparent);
  background: var(--input-bg);
}

.dsd-omni-ico {
  margin-left: 9px;
  color: var(--ink-3);
  flex: 0 0 auto;
  pointer-events: none;
}

.dsd-omni-input {
  flex: 1 1 auto;
  min-width: 0;
  padding: 6px 8px;
  border: 0;
  background: transparent;
  color: var(--ink);
  font-size: 12px;
  outline: none;
}
.dsd-omni-input::placeholder {
  color: var(--ink-3);
}

.dsd-omni-clear {
  border: 0;
  background: transparent;
  color: var(--ink-3);
  padding: 0 6px;
  font-size: 14px;
  cursor: pointer;
}
.dsd-omni-clear:hover {
  color: var(--ink);
}

.dsd-omni-sep {
  width: 1px;
  height: 14px;
  background: var(--line-soft);
  flex: 0 0 auto;
}

.dsd-cfg-toggle {
  flex: 0 0 auto;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 6px 10px;
  border: 0;
  border-radius: 0 8px 8px 0;
  background: transparent;
  color: var(--ink-2);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 0.14s ease, color 0.14s ease;
}
.dsd-cfg-toggle:hover {
  color: var(--ink);
}
.dsd-cfg-toggle.active {
  background: color-mix(in srgb, var(--accent) 18%, transparent);
  color: var(--accent);
  font-weight: 600;
}

/* 磨砂联想列表 */
.dsd-omni-suggest {
  position: absolute;
  left: 0;
  right: 0;
  top: calc(100% + 6px);
  z-index: 30;
  border-radius: 11px;
  border: 1px solid var(--line);
  max-height: 204px;
  overflow-y: auto;
  padding: 4px;
}

.dsd-suggest-item {
  width: 100%;
  border: 0;
  background: transparent;
  color: var(--ink);
  padding: 6px 9px;
  border-radius: 8px;
  font-size: 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  cursor: pointer;
  text-align: left;
}
.dsd-suggest-item:hover {
  background: var(--subtle-hover);
}
.dsd-suggest-main {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  overflow: hidden;
}
.dsd-suggest-tag {
  color: var(--accent);
  font-weight: 500;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.dsd-suggest-hint {
  font-size: 11px;
  color: var(--ink-3);
  white-space: nowrap;
}
.dsd-suggest-meta {
  font-size: 11px;
  color: var(--ink-3);
  flex: 0 0 auto;
}

/* 8 等分无框细下划线分类 */
.dsd-cat-tabs {
  flex: 0 0 auto;
  display: grid;
  grid-template-columns: repeat(8, minmax(0, 1fr));
  text-align: center;
  border-bottom: 1px solid var(--line-soft);
}

.dsd-ctab {
  position: relative;
  border: 0;
  background: transparent;
  padding: 6px 0 8px;
  font-size: 12px;
  color: var(--ink-3);
  cursor: pointer;
  transition: color 0.14s ease;
  white-space: nowrap;
}
.dsd-ctab:hover {
  color: var(--ink);
}
.dsd-ctab.on {
  color: var(--ink);
  font-weight: 600;
}
.dsd-ctab.on::after {
  content: '';
  position: absolute;
  left: 22%;
  right: 22%;
  bottom: -1px;
  height: 1.5px;
  border-radius: 999px;
  background: var(--accent);
}
.dsd-ctab-sup {
  margin-left: 1px;
  font-size: 9.5px;
  color: var(--accent);
  font-weight: 700;
}

/* 视图 A：聚合行 + 5 列图标墙 */
.dsd-browse-panel {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.dsd-agg-row {
  flex: 0 0 auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 0 2px;
  min-height: 24px;
}

.dsd-agg-pills {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  min-width: 0;
}

.dsd-agg-pill {
  border: 0;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 8px;
  border-radius: 7px;
  background: var(--subtle-fill);
  color: var(--ink-2);
  font-size: 11.5px;
  cursor: pointer;
  transition: background-color 0.14s ease, color 0.14s ease;
}
.dsd-agg-pill:hover {
  background: var(--subtle-hover);
  color: var(--ink);
}
.dsd-agg-pill.is-set {
  background: color-mix(in srgb, var(--accent) 16%, transparent);
  color: var(--ink);
  font-weight: 500;
}
.dsd-agg-pill.is-direct {
  background: color-mix(in srgb, var(--ok) 15%, transparent);
  color: var(--ink);
  font-weight: 500;
}
.dsd-agg-pill.is-block {
  background: color-mix(in srgb, var(--bad) 15%, transparent);
  color: var(--ink);
  font-weight: 500;
}
.dsd-agg-pill .star {
  color: var(--accent);
}
.dsd-agg-pill .cnt {
  color: var(--ink-3);
  font-size: 11px;
}

.dsd-group-btn {
  margin-left: auto;
  border: 0;
  background: transparent;
  color: var(--ink-3);
  font-size: 11.5px;
  padding: 3px 7px;
  border-radius: 6px;
  cursor: pointer;
  flex: 0 0 auto;
  transition: background-color 0.14s ease, color 0.14s ease;
}
.dsd-group-btn:hover:not(:disabled) {
  background: var(--subtle-fill);
  color: var(--ink);
}

.dsd-svc-grid {
  flex: 1 1 auto;
  min-height: 0;
  max-height: 320px;
  overflow-y: auto;
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  align-content: start;
  gap: 4px;
  padding-right: 2px;
}

.dsd-grid-cell {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 4px;
  padding: 8px 4px;
}

.dsd-grid-name {
  font-size: 11.5px;
  line-height: 1.2;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: color-mix(in srgb, var(--ink) 78%, transparent);
}
.dsd-grid-name.strong {
  color: var(--ink);
  font-weight: 500;
}

.dsd-grid-sub {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
  min-height: 11px;
}

.dsd-grid-ob {
  font-size: 10.5px;
  line-height: 1;
  color: var(--ink-2);
}
.dsd-grid-ob.ok {
  color: var(--ok);
}
.dsd-grid-ob.bad {
  color: var(--bad);
}

.dsd-grid-empty {
  grid-column: 1 / -1;
  padding: 32px 12px;
  text-align: center;
  font-size: 12px;
  color: var(--ink-3);
}

/* 视图 B：已配规则明细 */
.dsd-cfg-panel {
  flex: 1 1 auto;
  min-height: 0;
  max-height: 300px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-right: 2px;
}

.dsd-cfg-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 2px 4px 4px;
  font-size: 11.5px;
  color: var(--ink-3);
}

.dsd-cfg-clear-all {
  border: 0;
  background: transparent;
  color: var(--ink-3);
  font-size: 11.5px;
  cursor: pointer;
}
.dsd-cfg-clear-all:hover:not(:disabled) {
  color: var(--bad);
}

.dsd-cfg-list {
  display: flex;
  flex-direction: column;
}

.dsd-cfg-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 6px;
  border-top: 1px solid color-mix(in srgb, var(--line-soft) 72%, transparent);
  border-radius: 8px;
  transition: background-color 0.12s ease;
}
.dsd-cfg-row:first-child {
  border-top: 0;
}
.dsd-cfg-row:hover {
  background: var(--subtle-fill);
}

.dsd-cfg-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1 1 auto;
}

.dsd-custom-badge {
  width: 17px;
  height: 17px;
  border-radius: 4.5px;
  background: var(--subtle-hover);
  color: var(--ink-2);
  font-size: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
}

.dsd-cfg-text {
  min-width: 0;
}
.dsd-cfg-name {
  font-size: 12px;
  font-weight: 500;
  color: var(--ink);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.dsd-cfg-sub {
  font-size: 11px;
  color: var(--ink-3);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dsd-cfg-right {
  display: flex;
  align-items: center;
  gap: 4px;
  flex: 0 0 auto;
}

.dsd-cfg-ob-btn {
  border: 0;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 8px;
  border-radius: 6px;
  background: var(--subtle-fill);
  color: var(--ink);
  font-size: 11.5px;
  cursor: pointer;
}
.dsd-cfg-ob-btn:hover:not(:disabled) {
  background: var(--subtle-hover);
}
.dsd-cfg-ob-btn .dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex: 0 0 auto;
}

.dsd-cfg-del {
  width: 22px;
  height: 22px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--ink-3);
  font-size: 14px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.dsd-cfg-del:hover:not(:disabled) {
  color: var(--bad);
  background: color-mix(in srgb, var(--bad) 12%, transparent);
}

.dsd-cfg-empty {
  padding: 18px 12px;
  text-align: center;
  font-size: 12px;
  color: var(--ink-3);
}

/* 4. 沉稳 26px 底栏 */
.dsd-footer {
  flex: 0 0 auto;
  padding: 6px 14px;
  border-top: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 65%, var(--panel-solid));
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11.5px;
  color: var(--ink-3);
}

.dsd-footer-right {
  display: inline-flex;
  align-items: center;
  gap: 10px;
}

.dsd-remove-link {
  border: 0;
  background: transparent;
  padding: 0;
  color: var(--ink-3);
  font-size: 11.5px;
  cursor: pointer;
  transition: color 0.14s ease;
}
.dsd-remove-link:hover:not(:disabled) {
  color: var(--bad);
}

/* 磨砂玻璃质感 */
.dsd-glass-pop {
  background: color-mix(in srgb, var(--panel-solid) 92%, transparent);
  backdrop-filter: blur(18px);
  -webkit-backdrop-filter: blur(18px);
  box-shadow:
    0 18px 44px rgba(0, 0, 0, 0.44),
    inset 0 1px 0 rgba(255, 255, 255, 0.08);
}

.thin-scroll::-webkit-scrollbar {
  width: 3.5px;
  height: 3.5px;
}
.thin-scroll::-webkit-scrollbar-track {
  background: transparent;
}
.thin-scroll::-webkit-scrollbar-thumb {
  background: var(--line);
  border-radius: 999px;
}

.dsd-slide-enter-active,
.dsd-slide-leave-active {
  transition: transform 0.2s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.18s ease;
}
.dsd-slide-enter-from,
.dsd-slide-leave-to {
  transform: translateX(28px);
  opacity: 0;
}

@media (prefers-reduced-motion: reduce) {
  .dsd-live-dot.on {
    animation: none;
  }
}

@media (max-width: 600px) {
  .dsd-drawer {
    top: auto;
    left: 0;
    right: 0;
    bottom: 0;
    width: 100vw;
    max-width: 100vw;
    max-height: 88dvh;
    border-radius: 16px 16px 0 0;
    border-bottom: 0;
    padding-bottom: env(safe-area-inset-bottom);
  }
  .dsd-slide-enter-from,
  .dsd-slide-leave-to {
    transform: translateY(28px);
    opacity: 0;
  }
  .dsd-dock-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .dsd-svc-grid {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
  .dsd-cat-tabs {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
}
</style>

<style>
/* Teleported contextual outbound picker */
.dsd-picker-pop {
  position: fixed;
  z-index: 1020;
  width: 204px;
  border-radius: 12px;
  border: 1px solid var(--line);
  padding: 6px;
  color: var(--ink);
  background: color-mix(in srgb, var(--panel-solid) 92%, transparent);
  backdrop-filter: blur(18px);
  -webkit-backdrop-filter: blur(18px);
  box-shadow:
    0 18px 44px rgba(0, 0, 0, 0.44),
    inset 0 1px 0 rgba(255, 255, 255, 0.08);
}

.dsd-picker-head {
  padding: 5px 8px 6px;
  margin-bottom: 4px;
  border-bottom: 1px solid var(--line-soft);
}
.dsd-picker-title {
  font-size: 12px;
  font-weight: 600;
  color: var(--ink);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.dsd-picker-sub {
  margin-top: 2px;
  font-size: 11px;
  color: var(--ink-3);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dsd-picker-opts {
  max-height: 256px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.dsd-picker-item {
  width: 100%;
  border: 0;
  background: transparent;
  color: var(--ink);
  padding: 6px 8px;
  border-radius: 8px;
  font-size: 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  cursor: pointer;
  text-align: left;
  transition: background-color 0.12s ease;
}
.dsd-picker-item:hover {
  background: var(--subtle-hover);
}
.dsd-picker-item.active {
  background: color-mix(in srgb, var(--accent) 16%, transparent);
  font-weight: 600;
}
.dsd-picker-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.dsd-picker-left .dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex: 0 0 auto;
}
.dsd-picker-left .lbl {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.dsd-picker-item .chk {
  color: var(--accent);
  font-size: 12px;
  flex: 0 0 auto;
}
</style>
