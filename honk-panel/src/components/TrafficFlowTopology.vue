<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useDataStore, num } from '../store'
import { formatNodeDisplayName } from '../nodePresentation'
import { buildClientTopology, resolveReverseLookup } from '../topologyModel'

const props = defineProps({
  runtimeInfo: { type: Object, default: null },
  tuneData: { type: Object, default: null },
  dnsEngine: { type: Object, default: null },
  sysMetrics: { type: Object, default: null },
  sysAvailable: { type: Boolean, default: false },
  sysServiceState: { type: Object, default: null },
  dialMode: { type: String, default: '' },
  engineVer: { type: String, default: '' },
  activeTab: { type: String, default: '' },
  changedCount: { type: Number, default: 0 },
  kernelRunning: { type: Boolean, default: false },
  doctorHasIssues: { type: Boolean, default: false },
  tracedClientIp: { type: String, default: '' },
  reverseEgress: { type: String, default: '' },
  upgradeSummary: {
    type: Object,
    default: () => ({
      coreHasUpdate: false,
      geoHasUpdate: false,
      cnIpMissing: false,
      cnIpGuardActive: false,
      cnIpCount: 0,
      geodataAssetCount: 0,
      totalUpdates: 0,
      coreNodeUpdates: 0,
      dnsNodeNeedsAttention: false,
    }),
  },
  subNodeCount: { type: Number, default: 0 },
  localVmessCount: { type: Number, default: 0 },
  flowEnabled: { type: Boolean, default: true },
  drawerOpen: { type: Boolean, default: false },
  hostKernelText: { type: String, default: '' },
  hostKernelHasUpdate: { type: Boolean, default: false },
  geoUpdated: { type: String, default: '' },
  isSuspended: { type: Boolean, default: false },
  mistgateConfigured: { type: Boolean, default: false },
  isFullscreen: { type: Boolean, default: false },
})

const emit = defineEmits([
  'navigate',
  'route',
  'trace-client',
  'reverse-egress',
  'clear-focus',
  'canvas-blank-click',
  'toggle-flow',
  'toggle-fullscreen',
])

const data = useDataStore()

/* ---------------- 格式化工具 ---------------- */
function formatRate(bytesPerSec) {
  const n = num(bytesPerSec)
  if (!n || n < 0) return '0 B/s'
  if (n < 1024) return `${Math.round(n)} B/s`
  const units = ['KB/s', 'MB/s', 'GB/s', 'TB/s']
  let val = n / 1024
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val.toFixed(val < 10 ? 1 : 0)} ${units[idx]}`
}

function formatBytes(bytes) {
  const n = num(bytes)
  if (!n || n < 0) return '0 B'
  if (n < 1024) return `${Math.round(n)} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let val = n / 1024
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val.toFixed(val < 10 ? 1 : 0)} ${units[idx]}`
}

function truncateText(text, maxChars = 18) {
  const s = String(text || '').trim()
  if (!s) return '—'
  if (s.length <= maxChars) return s
  return `${s.slice(0, maxChars - 1)}…`
}

/* ---------------- UniFi 对称几何坐标定义 ---------------- */
const CONTENT_W = 940
const CONTENT_H = 430
const MIN_SCALE = 0.55
const MAX_SCALE = 1.5
const DRAWER_WIDTH = 456
const SPINE_Y = 192

const NODE_POS = {
  clientX: 118,
  host: { cx: 336, cy: SPINE_Y, r: 28 },
  core: { cx: 562, cy: SPINE_Y, r: 28 },
  dns: { cx: 562, cy: 344, r: 24 },
  proxy: { cx: 806, cy: 84, r: 24 },
  direct: { cx: 806, cy: SPINE_Y, r: 24 },
  block: { cx: 806, cy: 300, r: 24 },
}

/* ---------------- 画布平移与缩放 ---------------- */
const wrapEl = ref(null)
const scale = ref(1)
const tx = ref(0)
const ty = ref(0)
const panning = ref(false)
let resizeObs = null

const zoomPct = computed(() => `${Math.round(scale.value * 100)}%`)

const stageStyle = computed(() => ({
  transform: `translate(${tx.value}px, ${ty.value}px) scale(${scale.value})`,
}))

function fitView() {
  const el = wrapEl.value
  if (!el) return
  const r = el.getBoundingClientRect()
  if (r.width < 40 || r.height < 40) return
  const availW = props.drawerOpen && r.width > 900 ? Math.max(360, r.width - DRAWER_WIDTH - 12) : r.width
  const sx = (availW - 36) / CONTENT_W
  const sy = (r.height - 76) / CONTENT_H
  const nextScale = Math.min(1.08, Math.max(0.56, Math.min(sx, sy)))
  scale.value = Number(nextScale.toFixed(3))
  tx.value = Math.round((availW - CONTENT_W * scale.value) / 2)
  ty.value = Math.round((r.height - 40 - CONTENT_H * scale.value) / 2)
}

function zoomBy(delta, pivotClientX = null, pivotClientY = null) {
  const el = wrapEl.value
  const prev = scale.value
  const next = Math.min(MAX_SCALE, Math.max(MIN_SCALE, Number((prev + delta).toFixed(3))))
  if (next === prev) return
  if (el && pivotClientX != null && pivotClientY != null) {
    const r = el.getBoundingClientRect()
    const cx = pivotClientX - r.left
    const cy = pivotClientY - r.top
    const ratio = next / prev
    tx.value = Math.round(cx - (cx - tx.value) * ratio)
    ty.value = Math.round(cy - (cy - ty.value) * ratio)
  }
  scale.value = next
}

function onWheel(e) {
  e.preventDefault()
  zoomBy(e.deltaY < 0 ? 0.08 : -0.08, e.clientX, e.clientY)
}

function onPointerDown(e) {
  if (e.button !== 0) return
  if (e.target.closest?.('.uf-node, .hp-controls, .hp-legend')) return
  const startX = e.clientX
  const startY = e.clientY
  const origTx = tx.value
  const origTy = ty.value
  let moved = false
  panning.value = true

  const onMove = (ev) => {
    const dx = ev.clientX - startX
    const dy = ev.clientY - startY
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) moved = true
    tx.value = origTx + dx
    ty.value = origTy + dy
  }

  const onUp = () => {
    panning.value = false
    window.removeEventListener('pointermove', onMove)
    window.removeEventListener('pointerup', onUp)
    window.removeEventListener('pointercancel', onUp)
    if (!moved) {
      emit('canvas-blank-click')
    }
  }

  window.addEventListener('pointermove', onMove)
  window.addEventListener('pointerup', onUp)
  window.addEventListener('pointercancel', onUp)
}

onMounted(() => {
  nextTick(() => {
    fitView()
    if (typeof ResizeObserver !== 'undefined' && wrapEl.value) {
      resizeObs = new ResizeObserver(() => {
        fitView()
      })
      resizeObs.observe(wrapEl.value)
    }
  })
})

onBeforeUnmount(() => {
  if (resizeObs) {
    resizeObs.disconnect()
    resizeObs = null
  }
})

defineExpose({ fitView })

/* ---------------- 业务数据聚合 ---------------- */
const clientTopo = computed(() => buildClientTopology(data.connections || [], 4))

const dnsEngineActive = computed(() =>
  Boolean(props.dnsEngine?.installed && props.dnsEngine?.enabled && props.dnsEngine?.service_active)
)

const reverseLookup = computed(() =>
  resolveReverseLookup(props.reverseEgress, clientTopo.value.allClients, {
    dnsEngineActive: dnsEngineActive.value,
  })
)

const isTraceMode = computed(() => Boolean(props.tracedClientIp || props.reverseEgress))

const focusedClients = computed(() => {
  if (props.tracedClientIp) {
    const c = clientTopo.value.byIp.get(props.tracedClientIp)
    return c ? [c] : []
  }
  if (props.reverseEgress) {
    return reverseLookup.value.matchedClients
  }
  return clientTopo.value.allClients
})

const focusedIpSet = computed(() => new Set(focusedClients.value.map((c) => c.ip)))

const visibleClientNodes = computed(() => {
  const list = clientTopo.value.visible
  if (!list.length) return []

  const gap = 96
  const startCy = SPINE_Y - ((list.length - 1) * gap) / 2

  return list.map((c, idx) => {
    const cy = Math.round(startCy + idx * gap)
    const displayName = c.shortLabel.startsWith('.')
      ? `终端 ${c.shortLabel}`
      : truncateText(c.ip, 15)
    const metricText = c.totalBytes > 0 ? formatBytes(c.totalBytes) : `${c.conns} 连接`

    return {
      ...c,
      cx: NODE_POS.clientX,
      cy,
      r: 24,
      displayName,
      subLine: `${c.ip} · ${metricText}`,
      selected: props.tracedClientIp === c.ip,
      dimmed: isTraceMode.value && !focusedIpSet.value.has(c.ip),
      litTone: props.reverseEgress && focusedIpSet.value.has(c.ip) ? props.reverseEgress : '',
    }
  })
})

const liveUpRate = computed(() => num(data.traffic?.up ?? props.runtimeInfo?.traffic?.rate?.upload_bps))
const liveDownRate = computed(() => num(data.traffic?.down ?? props.runtimeInfo?.traffic?.rate?.download_bps))
const totalRate = computed(() => liveUpRate.value + liveDownRate.value)

const focusedStats = computed(() => {
  const list = focusedClients.value
  let proxyConns = 0
  let directConns = 0
  let blockConns = 0
  let dnsConns = 0
  let proxyBytes = 0
  let directBytes = 0
  let totalBytes = 0
  let totalConns = 0

  for (const c of list) {
    proxyConns += c.outboundCounts.proxy || 0
    directConns += c.outboundCounts.direct || 0
    blockConns += c.outboundCounts.block || 0
    dnsConns += c.outboundCounts.dns || 0
    totalConns += c.conns || 0
    totalBytes += c.totalBytes || 0
    for (const r of c.connections || []) {
      if (r.egressKind === 'proxy') proxyBytes += r.totalBytes || 0
      else if (r.egressKind === 'direct') directBytes += r.totalBytes || 0
    }
  }
  return {
    proxyConns,
    directConns,
    blockConns,
    dnsConns,
    proxyBytes,
    directBytes,
    totalBytes,
    totalConns,
  }
})

const totalActiveConns = computed(() => {
  const fromTopo = clientTopo.value.rows.length
  if (fromTopo > 0) return fromTopo
  return num(props.runtimeInfo?.traffic?.connections?.active ?? props.runtimeInfo?.traffic?.connections?.total)
})

/* ---------------- 极简节点单行指标与状态圆点 ---------------- */
const hostDotTone = computed(() => {
  if (props.doctorHasIssues) return 'bad'
  if (props.kernelRunning || props.hostKernelHasUpdate) return 'warn'
  if (!props.sysAvailable) return 'idle'
  return 'ok'
})

const hostMetaText = computed(() => {
  if (!props.sysAvailable) return '控制面离线'
  const t = props.tuneData
  const sc = t?.sysctl || {}
  const cc = String(sc['net.ipv4.tcp_congestion_control'] || t?.current?.tcp_congestion_control || t?.congestion_control || 'BBR').toUpperCase()
  const qdisc = String(sc['net.core.default_qdisc'] || t?.current?.default_qdisc || t?.qdisc || 'FQ').toUpperCase()
  if (totalRate.value > 0) return `${cc} · ${qdisc} · ${formatRate(totalRate.value)}`
  return `${cc} · ${qdisc} · ${totalActiveConns.value} 连接`
})

const coreDotTone = computed(() => {
  if (props.isSuspended) return 'warn'
  const u = props.upgradeSummary || {}
  if (u.coreHasUpdate || u.geoHasUpdate) return 'warn'
  return 'ok'
})

const coreMetaText = computed(() => {
  if (props.isSuspended) return '已挂起 · 直连放行'
  return `eBPF · ${totalActiveConns.value} 活跃连接`
})

const dnsDotTone = computed(() => {
  const u = props.upgradeSummary || {}
  if (u.dnsNodeNeedsAttention) return 'warn'
  return dnsEngineActive.value ? 'ok' : 'idle'
})

const dnsEngineBrand = computed(() =>
  String(props.dnsEngine?.engine || '').toLowerCase() === 'oxidns' ? 'OxiDNS' : 'mosdns'
)

const dnsMetaText = computed(() => {
  const u = props.upgradeSummary || {}
  const cnt = num(u.cnIpCount ?? props.dnsEngine?.cn_ip?.entry_count)
  if (cnt > 0) return `防污染 · ${cnt.toLocaleString()} 段`
  return dnsEngineActive.value ? `${dnsEngineBrand.value} 分流就绪` : '内置 DNS 解析'
})

const dnsDim = computed(() => Boolean(props.reverseEgress && props.reverseEgress !== 'dns'))

const activeNodeName = computed(() => {
  const node = data.activeNode || null
  if (!node) return '未配置节点'
  const raw = formatNodeDisplayName(node) || node.name || 'Proxy'
  return truncateText(raw, 14)
})

const proxyDim = computed(
  () =>
    (Boolean(props.reverseEgress) && props.reverseEgress !== 'proxy') ||
    (Boolean(props.tracedClientIp) && focusedStats.value.proxyConns === 0)
)

const proxyDotTone = computed(() => (data.activeNode ? 'ok' : 'warn'))

const proxyMetaText = computed(() => {
  const metric =
    focusedStats.value.proxyBytes > 0
      ? formatBytes(focusedStats.value.proxyBytes)
      : `${focusedStats.value.proxyConns} 连接`
  return `${activeNodeName.value} · ${metric}`
})

const directDim = computed(
  () =>
    (Boolean(props.reverseEgress) && props.reverseEgress !== 'direct') ||
    (Boolean(props.tracedClientIp) && focusedStats.value.directConns === 0)
)

const directMetaText = computed(() => {
  if (focusedStats.value.directBytes > 0) return `CN 直通 · ${formatBytes(focusedStats.value.directBytes)}`
  return `CN 直通 · ${focusedStats.value.directConns} 连接`
})

const blockDim = computed(
  () =>
    (Boolean(props.reverseEgress) && props.reverseEgress !== 'block') ||
    (Boolean(props.tracedClientIp) && focusedStats.value.blockConns === 0)
)

const blockMetaText = computed(() => `广告/遥测 · ${focusedStats.value.blockConns} 拦截`)

/* ---------------- UniFi 纤细平滑流光线（无箭头、无文字框） ---------------- */
function smoothCurve(x1, y1, x2, y2) {
  const dx = Math.max(36, Math.abs(x2 - x1) * 0.5)
  return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`
}

const isFlowPaused = computed(() => !props.flowEnabled || props.isSuspended)

const edges = computed(() => {
  const out = []
  const hostL = NODE_POS.host.cx - NODE_POS.host.r - 4
  const hostR = NODE_POS.host.cx + NODE_POS.host.r + 4
  const coreL = NODE_POS.core.cx - NODE_POS.core.r - 4
  const coreR = NODE_POS.core.cx + NODE_POS.core.r + 4

  // 1. LAN 终端 -> 宿主机网关
  if (visibleClientNodes.value.length > 0) {
    for (const c of visibleClientNodes.value) {
      const x1 = c.cx + c.r + 4
      const active = !isTraceMode.value || focusedIpSet.value.has(c.ip)
      let tone = 'proxy'
      if (props.reverseEgress) tone = props.reverseEgress
      else if ((c.outboundCounts.direct || 0) > (c.outboundCounts.proxy || 0)) tone = 'direct'
      out.push({
        id: `cli-${c.ip}`,
        d: smoothCurve(x1, c.cy, hostL, NODE_POS.host.cy),
        x1,
        y1: c.cy,
        x2: hostL,
        y2: NODE_POS.host.cy,
        tone,
        active,
        pulse: active && c.conns > 0,
      })
    }
  } else {
    const x1 = NODE_POS.clientX + 26
    out.push({
      id: 'cli-idle',
      d: smoothCurve(x1, SPINE_Y, hostL, NODE_POS.host.cy),
      x1,
      y1: SPINE_Y,
      x2: hostL,
      y2: NODE_POS.host.cy,
      tone: 'idle',
      active: true,
      pulse: false,
      dashed: true,
    })
  }

  // 2. 宿主机网关 -> honk-core
  out.push({
    id: 'host-core',
    d: `M ${hostR} ${NODE_POS.host.cy} L ${coreL} ${NODE_POS.core.cy}`,
    x1: hostR,
    y1: NODE_POS.host.cy,
    x2: coreL,
    y2: NODE_POS.core.cy,
    tone: 'proxy',
    active: true,
    pulse: totalActiveConns.value > 0 || totalRate.value > 0,
  })

  // 3. honk-core <-> mosdns 垂直耦合线（穿过标题下方留白）
  const dnsY1 = NODE_POS.core.cy + 76
  const dnsY2 = NODE_POS.dns.cy - NODE_POS.dns.r - 5
  const dnsAct = !props.reverseEgress || props.reverseEgress === 'dns'
  out.push({
    id: 'core-dns',
    d: `M ${NODE_POS.core.cx} ${dnsY1} L ${NODE_POS.dns.cx} ${dnsY2}`,
    x1: NODE_POS.core.cx,
    y1: dnsY1,
    x2: NODE_POS.dns.cx,
    y2: dnsY2,
    tone: 'dns',
    active: dnsAct,
    pulse: dnsAct && dnsEngineActive.value,
  })

  // 4. honk-core -> 全球代理 / 国内直连 / 规则拦截
  const pX2 = NODE_POS.proxy.cx - NODE_POS.proxy.r - 4
  const pAct = !proxyDim.value && (!props.tracedClientIp || focusedStats.value.proxyConns > 0)
  out.push({
    id: 'core-proxy',
    d: smoothCurve(coreR, NODE_POS.core.cy - 6, pX2, NODE_POS.proxy.cy),
    x1: coreR,
    y1: NODE_POS.core.cy - 6,
    x2: pX2,
    y2: NODE_POS.proxy.cy,
    tone: 'proxy',
    active: pAct,
    pulse: pAct && (focusedStats.value.proxyConns > 0 || totalRate.value > 0),
  })

  const dX2 = NODE_POS.direct.cx - NODE_POS.direct.r - 4
  const dAct = !directDim.value && (!props.tracedClientIp || focusedStats.value.directConns > 0)
  out.push({
    id: 'core-direct',
    d: `M ${coreR} ${NODE_POS.core.cy} L ${dX2} ${NODE_POS.direct.cy}`,
    x1: coreR,
    y1: NODE_POS.core.cy,
    x2: dX2,
    y2: NODE_POS.direct.cy,
    tone: 'direct',
    active: dAct,
    pulse: dAct && focusedStats.value.directConns > 0,
  })

  const bX2 = NODE_POS.block.cx - NODE_POS.block.r - 4
  const bAct = !blockDim.value && (!props.tracedClientIp || focusedStats.value.blockConns > 0)
  out.push({
    id: 'core-block',
    d: smoothCurve(coreR, NODE_POS.core.cy + 6, bX2, NODE_POS.block.cy),
    x1: coreR,
    y1: NODE_POS.core.cy + 6,
    x2: bX2,
    y2: NODE_POS.block.cy,
    tone: 'block',
    active: bAct,
    pulse: bAct && focusedStats.value.blockConns > 0,
  })

  return out
})

const legendItems = [
  { id: 'proxy', label: '代理出站', dotClass: 'dot-proxy' },
  { id: 'direct', label: '国内直连', dotClass: 'dot-direct' },
  { id: 'dns', label: 'DNS 解析', dotClass: 'dot-dns' },
  { id: 'block', label: '规则拦截', dotClass: 'dot-block' },
]

watch(
  () => props.drawerOpen,
  () => {
    nextTick(() => fitView())
  }
)
</script>

<template>
  <div
    ref="wrapEl"
    class="hp-canvas-wrap"
    :class="{ panning }"
    @pointerdown="onPointerDown"
    @wheel="onWheel"
  >
    <div class="hp-stage" :style="stageStyle">
      <!-- UniFi 纤细平滑轨道与柔光脉冲层（无箭头、无文字框） -->
      <svg class="hp-svg" :viewBox="`0 0 ${CONTENT_W} ${CONTENT_H}`" aria-hidden="true">
        <g v-for="edge in edges" :key="edge.id">
          <path
            class="uf-track"
            :class="[`tone-${edge.tone}`, { active: edge.active, dim: !edge.active }]"
            :d="edge.d"
            :stroke-dasharray="edge.dashed ? '4 5' : undefined"
          />
          <path
            v-if="edge.pulse && !isFlowPaused && !edge.dashed"
            class="uf-pulse"
            :class="`pulse-${edge.tone}`"
            :d="edge.d"
            pathLength="100"
          />
          <circle
            v-if="edge.active"
            class="uf-port"
            :class="`port-${edge.tone}`"
            :cx="edge.x2"
            :cy="edge.y2"
            r="2.4"
          />
        </g>
      </svg>

      <!-- UniFi 硬件/服务图标圆章层 -->
      <div class="hp-node-layer">
        <!-- 第 1 列：在线终端圆章 -->
        <template v-if="visibleClientNodes.length > 0">
          <div
            v-for="cli in visibleClientNodes"
            :key="cli.ip"
            class="uf-node uf-node-sm"
            :class="[
              { selected: cli.selected, dim: cli.dimmed },
              cli.litTone ? `lit-${cli.litTone}` : '',
            ]"
            :style="{ left: `${cli.cx}px`, top: `${cli.cy}px` }"
            role="button"
            tabindex="0"
            :title="`点击追踪终端 ${cli.ip}（P:${cli.outboundCounts.proxy} D:${cli.outboundCounts.direct} B:${cli.outboundCounts.block}）`"
            @click.stop="emit('trace-client', cli.ip)"
            @keydown.enter.prevent="emit('trace-client', cli.ip)"
          >
            <div class="uf-medallion">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <rect x="3" y="4" width="18" height="12" rx="2" />
                <path d="M8 20h8M12 16v4" />
              </svg>
              <i class="uf-dot ok"></i>
            </div>
            <div class="uf-caption">
              <div class="uf-title">{{ cli.displayName }}</div>
              <div class="uf-meta mono">{{ cli.subLine }}</div>
            </div>
          </div>

          <button
            v-if="clientTopo.overflowCount > 0"
            type="button"
            class="uf-overflow-pill mono"
            :style="{
              left: `${NODE_POS.clientX}px`,
              top: `${visibleClientNodes[visibleClientNodes.length - 1].cy + 64}px`,
            }"
            @click.stop="emit('reverse-egress', 'proxy')"
          >
            +{{ clientTopo.overflowCount }} 台终端
          </button>
        </template>

        <!-- 无活跃终端时的极简待机圆章 -->
        <div
          v-else
          class="uf-node uf-node-sm is-idle"
          :style="{ left: `${NODE_POS.clientX}px`, top: `${SPINE_Y}px` }"
          role="button"
          tabindex="0"
          title="暂无活跃终端连接，点击查看概览"
          @click.stop="emit('route', '/overview')"
          @keydown.enter.prevent="emit('route', '/overview')"
        >
          <div class="uf-medallion">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <rect x="3" y="4" width="18" height="12" rx="2" />
              <path d="M8 20h8M12 16v4" />
            </svg>
            <i class="uf-dot idle"></i>
          </div>
          <div class="uf-caption">
            <div class="uf-title">局域网终端</div>
            <div class="uf-meta">暂无活跃连接</div>
          </div>
        </div>

        <!-- 第 2 列：宿主机网关 (Host Rack Appliance) -->
        <div
          class="uf-node uf-node-lg"
          :class="{ selected: activeTab === 'host' }"
          :style="{ left: `${NODE_POS.host.cx}px`, top: `${NODE_POS.host.cy}px` }"
          role="button"
          tabindex="0"
          :title="`宿主机与内核调优 · ${hostKernelText || 'Linux'}`"
          @click.stop="emit('navigate', 'host')"
          @keydown.enter.prevent="emit('navigate', 'host')"
        >
          <div class="uf-medallion">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <rect x="2.5" y="5" width="19" height="6" rx="1.6" />
              <rect x="2.5" y="13" width="19" height="6" rx="1.6" />
              <circle cx="6.2" cy="8" r="0.9" fill="currentColor" stroke="none" />
              <circle cx="6.2" cy="16" r="0.9" fill="currentColor" stroke="none" />
              <path d="M14 8h4M14 16h4" />
            </svg>
            <i class="uf-dot" :class="hostDotTone"></i>
          </div>
          <div class="uf-caption">
            <div class="uf-title">宿主机网关</div>
            <div class="uf-meta mono">{{ hostMetaText }}</div>
          </div>
        </div>

        <!-- 第 3 列主轴：honk-core 数据面引擎 -->
        <div
          class="uf-node uf-node-lg uf-node-core"
          :class="{ selected: activeTab === 'general' }"
          :style="{ left: `${NODE_POS.core.cx}px`, top: `${NODE_POS.core.cy}px` }"
          role="button"
          tabindex="0"
          :title="`honk-core 数据面内核 (${engineVer || 'v0.1'}) · 点击配置运行参数与升级`"
          @click.stop="emit('navigate', 'general')"
          @keydown.enter.prevent="emit('navigate', 'general')"
        >
          <div class="uf-medallion">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <rect x="6" y="6" width="12" height="12" rx="2.4" />
              <rect x="9.5" y="9.5" width="5" height="5" rx="1" />
              <path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3" />
            </svg>
            <i class="uf-dot" :class="coreDotTone"></i>
          </div>
          <div class="uf-caption">
            <div class="uf-title">honk-core</div>
            <div class="uf-meta mono">{{ coreMetaText }}</div>
          </div>
        </div>

        <!-- 第 3 列下方：mosdns 分流引擎 -->
        <div
          class="uf-node uf-node-sm"
          :class="{
            selected: activeTab === 'dns',
            dim: dnsDim,
            'lit-dns': reverseEgress === 'dns',
          }"
          :style="{ left: `${NODE_POS.dns.cx}px`, top: `${NODE_POS.dns.cy}px` }"
          role="button"
          tabindex="0"
          :title="`${dnsEngineBrand} 防污染分流解析引擎`"
          @click.stop="emit('navigate', 'dns')"
          @keydown.enter.prevent="emit('navigate', 'dns')"
        >
          <div class="uf-medallion">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M12 3L4 7.2 12 11.4 20 7.2 12 3z" />
              <path d="M4 12l8 4.2 8-4.2" />
              <path d="M4 16.8L12 21l8-4.2" />
            </svg>
            <i class="uf-dot" :class="dnsDotTone"></i>
          </div>
          <div class="uf-caption">
            <div class="uf-title">{{ dnsEngineBrand }} 解析</div>
            <div class="uf-meta mono">{{ dnsMetaText }}</div>
          </div>
        </div>

        <!-- 第 4 列上：全球代理出站 -->
        <div
          class="uf-node uf-node-sm"
          :class="{
            dim: proxyDim,
            'lit-proxy': reverseEgress === 'proxy',
          }"
          :style="{ left: `${NODE_POS.proxy.cx}px`, top: `${NODE_POS.proxy.cy}px` }"
          role="button"
          tabindex="0"
          title="点击反查代理出站来源终端"
          @click.stop="emit('reverse-egress', 'proxy')"
          @keydown.enter.prevent="emit('reverse-egress', 'proxy')"
        >
          <div class="uf-medallion tone-proxy">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="12" cy="12" r="8.5" />
              <ellipse cx="12" cy="12" rx="3.8" ry="8.5" />
              <path d="M3.8 12h16.4" />
            </svg>
            <i class="uf-dot" :class="proxyDotTone"></i>
          </div>
          <div class="uf-caption">
            <div class="uf-title">全球代理</div>
            <div class="uf-meta mono">{{ proxyMetaText }}</div>
          </div>
        </div>

        <!-- 第 4 列中：国内直连 -->
        <div
          class="uf-node uf-node-sm"
          :class="{
            dim: directDim,
            'lit-direct': reverseEgress === 'direct',
          }"
          :style="{ left: `${NODE_POS.direct.cx}px`, top: `${NODE_POS.direct.cy}px` }"
          role="button"
          tabindex="0"
          title="点击反查直连流量来源终端"
          @click.stop="emit('reverse-egress', 'direct')"
          @keydown.enter.prevent="emit('reverse-egress', 'direct')"
        >
          <div class="uf-medallion tone-direct">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M13 3L5 14h6l-1 7 8-11h-6l1-7z" />
            </svg>
            <i class="uf-dot ok"></i>
          </div>
          <div class="uf-caption">
            <div class="uf-title">国内直连</div>
            <div class="uf-meta mono">{{ directMetaText }}</div>
          </div>
        </div>

        <!-- 第 4 列下：规则拦截 -->
        <div
          class="uf-node uf-node-sm"
          :class="{
            dim: blockDim,
            'lit-block': reverseEgress === 'block',
          }"
          :style="{ left: `${NODE_POS.block.cx}px`, top: `${NODE_POS.block.cy}px` }"
          role="button"
          tabindex="0"
          title="点击管理广告与隐私拦截规则"
          @click.stop="emit('route', '/rules')"
          @keydown.enter.prevent="emit('route', '/rules')"
        >
          <div class="uf-medallion tone-block">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M12 3l7.5 3.2v5.3c0 4.8-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.7-7.5-9.5V6.2L12 3z" />
              <path d="M9.5 9.5l5 5M14.5 9.5l-5 5" />
            </svg>
            <i class="uf-dot idle"></i>
          </div>
          <div class="uf-caption">
            <div class="uf-title">规则拦截</div>
            <div class="uf-meta mono">{{ blockMetaText }}</div>
          </div>
        </div>
      </div>
    </div>

    <!-- 左下角出站反查图例 -->
    <div class="hp-legend" role="group" aria-label="按出站反查来源">
      <button
        v-for="item in legendItems"
        :key="item.id"
        type="button"
        class="lg-btn"
        :class="{ on: reverseEgress === item.id }"
        @click.stop="emit('reverse-egress', item.id)"
      >
        <span class="lg-dot" :class="item.dotClass"></span>
        <span>{{ item.label }}</span>
      </button>
    </div>

    <!-- 底部居中一体化 UniFi 画布控制栏 -->
    <div class="hp-controls" role="group" aria-label="拓扑视图控制">
      <button type="button" class="hp-ctrl-btn" title="缩小" @click.stop="zoomBy(-0.1)">−</button>
      <span class="hp-zoom-lbl mono">{{ zoomPct }}</span>
      <button type="button" class="hp-ctrl-btn" title="放大" @click.stop="zoomBy(0.1)">+</button>
      <button type="button" class="hp-ctrl-btn" title="适应画布" @click.stop="fitView()">适应</button>
      <span class="hp-ctrl-sep" aria-hidden="true"></span>
      <button
        type="button"
        class="hp-ctrl-btn hp-ctrl-toggle"
        :class="{ on: flowEnabled }"
        title="切换流光线动效"
        @click.stop="emit('toggle-flow')"
      >
        <i class="hp-ctrl-dot" :class="{ on: flowEnabled }"></i>
        <span>流光</span>
      </button>
      <button
        type="button"
        class="hp-ctrl-btn hp-ctrl-toggle"
        :class="{ on: isFullscreen }"
        :title="isFullscreen ? '退出全屏' : '全屏查看拓扑'"
        @click.stop="emit('toggle-fullscreen')"
      >{{ isFullscreen ? '退出全屏' : '全屏' }}</button>
    </div>
  </div>
</template>

<style scoped>
.hp-canvas-wrap {
  width: 100%;
  height: 100%;
  min-height: 0;
  position: relative;
  overflow: hidden;
  user-select: none;
  touch-action: none;
  background-color: var(--hp-canvas-bg, #0e1217);
  background-image: radial-gradient(var(--hp-dot-grid, rgba(255, 255, 255, 0.04)) 1px, transparent 1px);
  background-size: 24px 24px;
  cursor: grab;
}

.hp-canvas-wrap.panning {
  cursor: grabbing;
}

.hp-stage {
  position: absolute;
  inset: 0;
  transform-origin: 0 0;
  will-change: transform;
  transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1);
}

.hp-canvas-wrap.panning .hp-stage {
  transition: none;
}

.hp-svg,
.hp-node-layer {
  position: absolute;
  top: 0;
  left: 0;
  width: 940px;
  height: 430px;
  overflow: visible;
  pointer-events: none;
}

/* ── UniFi 纤细连线与柔光脉冲 ── */
.uf-track {
  fill: none;
  stroke: color-mix(in srgb, var(--ink-3) 34%, var(--line));
  stroke-width: 1.5;
  stroke-linecap: round;
  transition: opacity 0.2s ease, stroke 0.2s ease;
}

.uf-track.tone-proxy.active {
  stroke: color-mix(in srgb, var(--accent) 52%, var(--line));
}

.uf-track.tone-direct.active {
  stroke: color-mix(in srgb, var(--ok) 46%, var(--line));
}

.uf-track.tone-dns.active {
  stroke: color-mix(in srgb, var(--warn) 44%, var(--line));
}

.uf-track.tone-block.active {
  stroke: color-mix(in srgb, var(--bad) 36%, var(--line));
}

.uf-track.dim {
  opacity: 0.16;
}

.uf-pulse {
  fill: none;
  stroke-width: 2.2;
  stroke-linecap: round;
  stroke-dasharray: 14 86;
  animation: ufGlide 2.2s linear infinite;
}

.pulse-proxy { stroke: var(--accent); }
.pulse-direct { stroke: var(--ok); }
.pulse-dns { stroke: var(--warn); }
.pulse-block { stroke: var(--bad); }

@keyframes ufGlide {
  from { stroke-dashoffset: 100; }
  to { stroke-dashoffset: 0; }
}

.uf-port {
  fill: var(--card-bg);
  stroke: color-mix(in srgb, var(--ink-3) 45%, var(--line));
  stroke-width: 1.4;
}

.uf-port.port-proxy { stroke: var(--accent); }
.uf-port.port-direct { stroke: var(--ok); }
.uf-port.port-dns { stroke: var(--warn); }
.uf-port.port-block { stroke: color-mix(in srgb, var(--bad) 65%, var(--line)); }

/* ── UniFi 硬件/服务图标圆章节点 ── */
.uf-node {
  position: absolute;
  transform: translate(-50%, -24px);
  pointer-events: auto;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  width: 164px;
  cursor: pointer;
  outline: none;
  transition: opacity 0.18s ease;
}

.uf-node-lg {
  transform: translate(-50%, -28px);
}

.uf-node.dim {
  opacity: 0.25;
}

.uf-medallion {
  position: relative;
  width: 48px;
  height: 48px;
  border-radius: 14px;
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
  box-shadow:
    0 2px 6px rgba(15, 23, 42, 0.05),
    0 8px 20px rgba(15, 23, 42, 0.04);
  display: grid;
  place-items: center;
  color: var(--ink-2);
  transition:
    transform 0.18s cubic-bezier(0.22, 1, 0.36, 1),
    border-color 0.16s ease,
    box-shadow 0.18s ease,
    color 0.16s ease,
    background 0.16s ease;
}

.uf-node-lg .uf-medallion {
  width: 56px;
  height: 56px;
  border-radius: 16px;
  color: var(--ink);
}

.uf-node-core .uf-medallion {
  color: var(--accent);
  border-color: color-mix(in srgb, var(--accent) 28%, var(--line-soft));
  background: linear-gradient(165deg, color-mix(in srgb, var(--accent) 7%, var(--card-bg)), var(--card-bg));
}

.uf-medallion.tone-proxy { color: var(--accent); }
.uf-medallion.tone-direct { color: var(--ok); }
.uf-medallion.tone-block { color: var(--ink-2); }

.uf-medallion svg {
  width: 21px;
  height: 21px;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.65;
  stroke-linecap: round;
  stroke-linejoin: round;
}

.uf-node-lg .uf-medallion svg {
  width: 24px;
  height: 24px;
}

.uf-node:hover .uf-medallion,
.uf-node:focus-visible .uf-medallion {
  transform: translateY(-2.5px);
  border-color: color-mix(in srgb, var(--accent) 48%, var(--line));
  color: var(--accent);
  box-shadow:
    0 8px 24px rgba(15, 23, 42, 0.09),
    0 0 0 3px color-mix(in srgb, var(--accent) 12%, transparent);
}

.uf-node.selected .uf-medallion {
  border-color: var(--accent);
  color: var(--accent);
  box-shadow:
    0 0 0 3px color-mix(in srgb, var(--accent) 22%, transparent),
    0 10px 26px var(--accent-wash);
}

.uf-node.lit-proxy .uf-medallion {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 20%, transparent);
}

.uf-node.lit-direct .uf-medallion {
  border-color: var(--ok);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--ok) 20%, transparent);
}

.uf-node.lit-dns .uf-medallion {
  border-color: var(--warn);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--warn) 20%, transparent);
}

.uf-node.lit-block .uf-medallion {
  border-color: var(--bad);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--bad) 20%, transparent);
}

/* 圆章右下角极简状态灯 */
.uf-dot {
  position: absolute;
  right: -2px;
  bottom: -2px;
  width: 10px;
  height: 10px;
  border-radius: 50%;
  border: 2px solid var(--hp-canvas-bg, #ffffff);
  background: var(--ink-3);
}

.uf-dot.ok {
  background: var(--ok);
}

.uf-dot.warn {
  background: var(--warn);
}

.uf-dot.bad {
  background: var(--bad);
}

.uf-dot.idle {
  background: color-mix(in srgb, var(--ink-3) 55%, var(--line));
}

/* 圆章下方两行极简文案 */
.uf-caption {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 2px;
  text-align: center;
  max-width: 164px;
}

.uf-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--ink);
  line-height: 1.25;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
  transition: color 0.15s ease;
}

.uf-node.selected .uf-title {
  color: var(--accent);
}

.uf-meta {
  font-size: 11px;
  color: var(--ink-3);
  line-height: 1.25;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
  font-variant-numeric: tabular-nums;
}

.uf-overflow-pill {
  position: absolute;
  transform: translateX(-50%);
  pointer-events: auto;
  height: 24px;
  padding: 0 10px;
  border-radius: 999px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  color: var(--ink-2);
  font-size: 11px;
  cursor: pointer;
  white-space: nowrap;
}

.uf-overflow-pill:hover {
  border-color: var(--accent);
  color: var(--accent);
}

/* ── 底部悬浮胶囊栏 ── */
.hp-legend {
  position: absolute;
  left: 12px;
  bottom: 12px;
  z-index: 20;
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
  border-radius: 10px;
  padding: 3px;
  display: flex;
  align-items: center;
  gap: 2px;
  box-shadow: var(--card-shadow);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
}

.lg-btn {
  height: 26px;
  padding: 0 10px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--ink-2);
  font-size: var(--fs-xs);
  line-height: 1;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  white-space: nowrap;
  transition: background 0.14s, color 0.14s, border-color 0.14s;
}

.lg-btn:hover {
  color: var(--ink);
  background: var(--subtle-fill);
}

.lg-btn.on {
  color: var(--ink);
  background: var(--sunk);
  border-color: var(--line-soft);
  font-weight: 600;
}

.lg-dot {
  width: 6.5px;
  height: 6.5px;
  border-radius: 50%;
  flex-shrink: 0;
}

.dot-proxy { background: var(--accent); }
.dot-direct { background: var(--ok); }
.dot-dns { background: var(--warn); }
.dot-block { background: var(--bad); }

.hp-controls {
  position: absolute;
  right: 12px;
  bottom: 12px;
  z-index: 20;
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
  border-radius: 10px;
  padding: 3px;
  display: flex;
  align-items: center;
  gap: 2px;
  box-shadow: var(--card-shadow);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
}

.hp-ctrl-btn {
  height: 26px;
  min-width: 28px;
  padding: 0 8px;
  border: 1px solid transparent;
  border-radius: 7px;
  background: transparent;
  color: var(--ink-2);
  font-size: var(--fs-xs);
  font-weight: 500;
  line-height: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  cursor: pointer;
  white-space: nowrap;
  transition: background 0.14s, color 0.14s, border-color 0.14s;
}

.hp-ctrl-btn:hover {
  background: var(--subtle-fill);
  color: var(--ink);
}

.hp-ctrl-toggle.on {
  color: var(--ink);
  background: var(--sunk);
  border-color: var(--line-soft);
  font-weight: 600;
}

.hp-ctrl-sep {
  width: 1px;
  height: 14px;
  margin: 0 3px;
  background: var(--line-soft);
  flex-shrink: 0;
}

.hp-ctrl-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ink-3);
  transition: background 0.15s, box-shadow 0.15s;
}

.hp-ctrl-dot.on {
  background: var(--accent);
  box-shadow: 0 0 6px color-mix(in srgb, var(--accent) 65%, transparent);
}

.hp-zoom-lbl {
  font-size: var(--fs-xs);
  color: var(--ink-2);
  padding: 0 5px;
  min-width: 38px;
  text-align: center;
}

.mono {
  font-family: var(--mono);
  font-variant-numeric: tabular-nums;
}
</style>
