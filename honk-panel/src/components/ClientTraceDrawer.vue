<script setup>
import { computed, ref } from 'vue'
import { useDataStore } from '../store'
import * as api from '../api/honk'
import { buildClientTopology, resolveReverseLookup } from '../topologyModel'

const props = defineProps({
  tracedClientIp: {
    type: String,
    default: '',
  },
  reverseEgress: {
    type: String,
    default: '',
  },
  dnsEngineActive: {
    type: Boolean,
    default: false,
  },
})

const emit = defineEmits(['select-client', 'clear', 'navigate'])

const data = useDataStore()
const searchQuery = ref('')
const refreshing = ref(false)
const closingId = ref('')
const feedback = ref('')

const EGRESS_META = {
  proxy: { label: '代理出站', tone: 'accent', desc: '经由代理节点组转发的海外与策略分流连接' },
  direct: { label: '直连出站', tone: 'ok', desc: '国内与局域网低延迟免代理直出连接' },
  dns: { label: 'DNS 解析', tone: 'dns', desc: '经由 OxiDNS / 内置 DNS 引擎解析的域名查询流量' },
  block: { label: '策略拦截', tone: 'bad', desc: '命中广告与隐私拦截策略被阻断的连接' },
}

function fmtBytes(bytes) {
  const n = Number(bytes) || 0
  if (n <= 0) return '0 B'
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

const topology = computed(() => buildClientTopology(data.connections || [], 50))

const clientObj = computed(() => {
  if (!props.tracedClientIp) return null
  return topology.value.byIp.get(props.tracedClientIp) || {
    ip: props.tracedClientIp,
    shortLabel: props.tracedClientIp,
    conns: 0,
    upBytes: 0,
    downBytes: 0,
    totalBytes: 0,
    outboundCounts: { proxy: 0, direct: 0, dns: 0, block: 0 },
    connections: [],
  }
})

const reverseInfo = computed(() => {
  if (!props.reverseEgress) return null
  const res = resolveReverseLookup(props.reverseEgress, topology.value.allClients, {
    dnsEngineActive: props.dnsEngineActive,
  })
  const matchingConns = topology.value.rows.filter((r) => {
    if (res.kind === 'dns') return r.isDns || r.egressKind === 'dns'
    return r.egressKind === res.kind
  })
  const totalBytes = matchingConns.reduce((acc, r) => acc + r.totalBytes, 0)
  return {
    ...res,
    meta: EGRESS_META[res.kind] || { label: res.kind, tone: 'accent', desc: '' },
    matchingConns,
    totalBytes,
  }
})

const visibleConnections = computed(() => {
  const base = props.tracedClientIp
    ? (clientObj.value?.connections || [])
    : (reverseInfo.value?.matchingConns || [])
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return base
  return base.filter((c) => {
    const hay = `${c.host} ${c.dest} ${c.srcIp} ${c.outbound} ${c.protocol} ${c.processName}`.toLowerCase()
    return hay.includes(q)
  })
})

async function doRefresh() {
  if (refreshing.value) return
  refreshing.value = true
  feedback.value = ''
  try {
    await data.refreshLight()
  } finally {
    refreshing.value = false
  }
}

async function doCloseConn(row) {
  if (!row?.id || closingId.value) return
  closingId.value = row.id
  feedback.value = ''
  try {
    await api.closeConnection(row.id)
    feedback.value = `已断开连接 ${row.host}`
    await data.refreshLight().catch(() => {})
  } catch (e) {
    feedback.value = `断开失败：${e?.message || '未知错误'}`
  } finally {
    closingId.value = ''
  }
}
</script>

<template>
  <div class="ct-wrap">
    <!-- 模式 A：单个局域网终端流向追踪 -->
    <template v-if="tracedClientIp && clientObj">
      <div class="ct-section">
        <div class="ct-sec-head">
          <span class="ct-sec-title">终端概览</span>
          <span class="ct-sec-note mono">{{ clientObj.conns }} 条活跃连接</span>
        </div>
        <section class="ct-group">
          <div class="ct-hero-row">
            <div class="ct-hero-copy">
              <div class="ct-title-row">
                <span class="ct-dot ok"></span>
                <strong class="mono">{{ clientObj.ip }}</strong>
              </div>
              <p class="ct-sub">实时追踪该局域网终端经由 honk-core 的活跃连接与出站流量</p>
            </div>
            <div class="ct-hero-acts">
              <button type="button" class="ct-btn" :disabled="refreshing" @click="doRefresh">
                {{ refreshing ? '刷新中…' : '刷新' }}
              </button>
              <button type="button" class="ct-btn" @click="emit('clear')">清除追踪</button>
            </div>
          </div>

          <div class="ct-kpi-strip cols-4">
            <div class="ct-kpi-cell">
              <span class="k">累计下行</span>
              <span class="v mono">{{ fmtBytes(clientObj.downBytes) }}</span>
            </div>
            <div class="ct-kpi-cell">
              <span class="k">累计上行</span>
              <span class="v mono">{{ fmtBytes(clientObj.upBytes) }}</span>
            </div>
            <div class="ct-kpi-cell">
              <span class="k">代理 / 直连</span>
              <span class="v mono">
                <span class="t-accent">{{ clientObj.outboundCounts.proxy }}</span>
                /
                <span class="t-ok">{{ clientObj.outboundCounts.direct }}</span>
              </span>
            </div>
            <div class="ct-kpi-cell">
              <span class="k">DNS / 拦截</span>
              <span class="v mono">
                <span class="t-dns">{{ clientObj.outboundCounts.dns }}</span>
                /
                <span class="t-bad">{{ clientObj.outboundCounts.block }}</span>
              </span>
            </div>
          </div>
        </section>
      </div>
    </template>

    <!-- 模式 B：出站反查 -->
    <template v-else-if="reverseInfo">
      <div class="ct-section">
        <div class="ct-sec-head">
          <span class="ct-sec-title">出站概览</span>
          <span class="ct-sec-note mono">{{ reverseInfo.matchedClients.length }} 台来源终端</span>
        </div>
        <section class="ct-group">
          <div class="ct-hero-row">
            <div class="ct-hero-copy">
              <div class="ct-title-row">
                <span class="ct-dot" :class="reverseInfo.meta.tone"></span>
                <strong>{{ reverseInfo.meta.label }}</strong>
              </div>
              <p class="ct-sub">{{ reverseInfo.meta.desc }}</p>
            </div>
            <div class="ct-hero-acts">
              <button
                v-if="reverseInfo.kind === 'dns' || reverseInfo.kind === 'proxy'"
                type="button"
                class="ct-btn accent"
                @click="emit('navigate', reverseInfo.kind === 'dns' ? 'dns' : 'nodes')"
              >
                {{ reverseInfo.kind === 'dns' ? 'DNS 引擎 →' : '节点管理 →' }}
              </button>
              <button type="button" class="ct-btn" :disabled="refreshing" @click="doRefresh">
                {{ refreshing ? '刷新中…' : '刷新' }}
              </button>
              <button type="button" class="ct-btn" @click="emit('clear')">清除反查</button>
            </div>
          </div>

          <div v-if="reverseInfo.matchedClients.length || reverseInfo.matchingConns.length" class="ct-kpi-strip cols-3">
            <div class="ct-kpi-cell">
              <span class="k">命中终端</span>
              <span class="v mono">{{ reverseInfo.matchedClients.length }}</span>
            </div>
            <div class="ct-kpi-cell">
              <span class="k">匹配活跃连接</span>
              <span class="v mono">{{ reverseInfo.matchingConns.length }}</span>
            </div>
            <div class="ct-kpi-cell">
              <span class="k">连接累计流量</span>
              <span class="v mono">{{ fmtBytes(reverseInfo.totalBytes) }}</span>
            </div>
          </div>

          <div v-if="!reverseInfo.matchedClients.length && !reverseInfo.matchingConns.length" class="ct-empty-row">
            暂无终端命中该出站
          </div>

          <div v-if="reverseInfo.inferredDns" class="ct-note-row">
            UDP/53 瞬时查询已由本地 DNS 缓存引擎高速响应完成，已为您高亮当前在线的局域网终端与 DNS 旁路闭环。
          </div>
        </section>
      </div>

      <!-- 命中的来源终端列表 -->
      <div v-if="reverseInfo.matchedClients.length || reverseInfo.matchingConns.length" class="ct-section">
        <div class="ct-sec-head">
          <span class="ct-sec-title">命中来源终端（点击钻取单机流向）</span>
          <span class="ct-sec-note mono">{{ reverseInfo.matchedClients.length }} 台</span>
        </div>
        <section class="ct-group">
          <div v-if="reverseInfo.matchedClients.length" class="ct-client-list">
            <button
              v-for="cli in reverseInfo.matchedClients"
              :key="cli.ip"
              type="button"
              class="ct-client-row"
              @click="emit('select-client', cli.ip)"
            >
              <div class="ct-client-left">
                <span class="mono strong">{{ cli.ip }}</span>
                <span class="ct-mini-meta mono">
                  {{ cli.conns }} 连接 · {{ fmtBytes(cli.totalBytes) }}
                </span>
              </div>
              <span class="ct-drill">追踪流向 →</span>
            </button>
          </div>
          <div v-else class="ct-empty-row">当前没有活跃终端命中该出站</div>
        </section>
      </div>
    </template>

    <!-- 连接明细列表 -->
    <div class="ct-section">
      <div class="ct-sec-head">
        <span class="ct-sec-title">活跃连接明细</span>
        <span class="ct-sec-note mono">{{ visibleConnections.length }} 条</span>
      </div>
      <section class="ct-group">
        <div class="ct-search-row">
          <input
            v-model="searchQuery"
            type="text"
            class="ct-search"
            placeholder="筛选域名、目标 IP、出站、协议…"
            aria-label="筛选连接明细"
          />
        </div>

        <div v-if="feedback" class="ct-feedback">{{ feedback }}</div>

        <div v-if="visibleConnections.length" class="ct-conn-list">
          <div v-for="row in visibleConnections" :key="row.key" class="ct-conn-item">
            <div class="ct-conn-main">
              <div class="ct-conn-host-row">
                <span class="ct-proto mono">{{ row.protocol }}</span>
                <span class="ct-host mono" :title="row.host">{{ row.host }}</span>
              </div>
              <div class="ct-conn-sub mono">
                <span v-if="!tracedClientIp && row.srcIp">{{ row.srcIp }} → </span>
                <span v-if="row.dest && row.dest !== row.host">{{ row.dest }} · </span>
                <span>{{ fmtBytes(row.totalBytes) }}</span>
                <span v-if="row.processName"> · {{ row.processName }}</span>
              </div>
            </div>
            <div class="ct-conn-right">
              <span class="ct-out-badge mono" :class="`out-${row.egressKind}`" :title="row.outbound">
                {{ row.outbound }}
              </span>
              <button
                v-if="row.id"
                type="button"
                class="ct-close-conn"
                title="断开此连接"
                :disabled="closingId === row.id"
                @click="doCloseConn(row)"
              >
                ×
              </button>
            </div>
          </div>
        </div>

        <div v-else class="ct-empty-row">
          {{ searchQuery ? '无匹配当前筛选条件的活跃连接' : '暂无活跃连接记录' }}
        </div>
      </section>
    </div>
  </div>
</template>

<style scoped>
.ct-wrap {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.ct-section {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.ct-sec-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 0 4px;
  min-height: 18px;
}

.ct-sec-title {
  font-size: 11px;
  font-weight: 500;
  color: var(--ink-3);
  line-height: 1.3;
}

.ct-sec-note {
  font-size: 11px;
  color: var(--ink-3);
}

.ct-group {
  border: 1px solid var(--line-soft);
  border-radius: 8px;
  background: var(--card-bg);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.ct-hero-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 10px 12px;
}

.ct-hero-copy {
  min-width: 0;
  flex: 1 1 180px;
}

.ct-title-row {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
  font-size: 13px;
  font-weight: 600;
  color: var(--ink);
  line-height: 1.35;
}

.ct-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--accent);
  flex-shrink: 0;
}

.ct-dot.ok { background: var(--ok); }
.ct-dot.dns { background: var(--warn); }
.ct-dot.bad { background: var(--bad); }

.ct-sub {
  margin: 2px 0 0;
  font-size: 11.5px;
  line-height: 1.4;
  color: var(--ink-3);
}

.ct-hero-acts {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  flex-shrink: 0;
}

.ct-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 26px;
  min-height: 26px;
  padding: 0 10px;
  font-size: 12px;
  line-height: 1;
  border-radius: 6px;
  background: var(--btn-bg);
  border: 1px solid var(--line);
  color: var(--ink-2);
  white-space: nowrap;
  cursor: pointer;
}

.ct-btn:hover:not(:disabled) {
  background: var(--btn-hover);
  color: var(--ink);
  border-color: color-mix(in srgb, var(--accent) 45%, var(--line));
}

.ct-btn.accent {
  color: var(--accent);
  border-color: color-mix(in srgb, var(--accent) 35%, var(--line));
  background: color-mix(in srgb, var(--accent) 7%, var(--card-bg));
}

.ct-btn.accent:hover:not(:disabled) {
  border-color: var(--accent);
  background: color-mix(in srgb, var(--accent) 13%, var(--card-bg));
}

.ct-kpi-strip {
  display: grid;
  border-top: 1px solid var(--line-soft);
  background: var(--sunk);
}

.ct-kpi-strip.cols-3 {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.ct-kpi-strip.cols-4 {
  grid-template-columns: repeat(4, minmax(0, 1fr));
}

.ct-kpi-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 8px 10px;
  min-width: 0;
}

.ct-kpi-cell + .ct-kpi-cell {
  border-left: 1px solid var(--line-soft);
}

.ct-kpi-cell .k {
  font-size: 11px;
  color: var(--ink-3);
  line-height: 1.3;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.ct-kpi-cell .v {
  font-size: 13px;
  font-weight: 600;
  color: var(--ink);
  line-height: 1.35;
  font-variant-numeric: tabular-nums;
}

.t-accent { color: var(--accent); }
.t-ok { color: var(--ok); }
.t-dns { color: var(--warn); }
.t-bad { color: var(--bad); }

.ct-note-row {
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--ink-2);
  padding: 8px 12px;
  border-top: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--warn) 9%, transparent);
}

.ct-empty-row {
  padding: 12px;
  font-size: 12px;
  color: var(--ink-3);
  text-align: center;
  border-top: 1px solid var(--line-soft);
}

.ct-group > .ct-empty-row:first-child {
  border-top: none;
}

.ct-client-list {
  display: flex;
  flex-direction: column;
}

.ct-client-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border: 0;
  border-radius: 0;
  background: transparent;
  font-size: var(--fs-sm);
  text-align: left;
  cursor: pointer;
  transition: background 0.14s;
}

.ct-client-row + .ct-client-row {
  border-top: 1px solid var(--line-soft);
}

.ct-client-row:hover {
  background: var(--subtle-fill);
}

.ct-client-left {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.ct-mini-meta {
  font-size: 11.5px;
  color: var(--ink-3);
}

.ct-drill {
  font-size: 12px;
  color: var(--accent);
  font-weight: 500;
}

.ct-search-row {
  padding: 8px 10px;
  border-bottom: 1px solid var(--line-soft);
  background: var(--sunk);
}

.ct-search {
  width: 100%;
  padding: 5px 9px;
  font-size: 12px;
  border-radius: 6px;
}

.ct-feedback {
  padding: 6px 12px;
  font-size: 12px;
  color: var(--ok);
  border-bottom: 1px solid var(--line-soft);
}

.ct-conn-list {
  display: flex;
  flex-direction: column;
  max-height: 440px;
  overflow-y: auto;
}

.ct-conn-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  background: transparent;
}

.ct-conn-item + .ct-conn-item {
  border-top: 1px solid var(--line-soft);
}

.ct-conn-item:hover {
  background: var(--subtle-fill);
}

@media (max-width: 480px) {
  .ct-kpi-strip.cols-4 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.ct-conn-main {
  min-width: 0;
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.ct-conn-host-row {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.ct-proto {
  font-size: var(--fs-2xs);
  font-weight: 700;
  padding: 1.5px 5px;
  border-radius: 5px;
  background: var(--subtle-fill);
  color: var(--ink-2);
  flex-shrink: 0;
}

.ct-host {
  font-size: var(--fs-sm);
  color: var(--ink);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ct-conn-sub {
  font-size: var(--fs-xs);
  color: var(--ink-3);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ct-conn-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}

.ct-out-badge {
  font-size: var(--fs-xs);
  padding: 2px 7px;
  border-radius: 6px;
  max-width: 104px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  border: 1px solid var(--line-soft);
  background: var(--badge-bg);
  color: var(--ink-2);
}

.ct-out-badge.out-proxy {
  color: var(--accent);
  border-color: color-mix(in srgb, var(--accent) 40%, transparent);
  background: color-mix(in srgb, var(--accent) 12%, transparent);
}

.ct-out-badge.out-direct {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 40%, transparent);
  background: color-mix(in srgb, var(--ok) 12%, transparent);
}

.ct-out-badge.out-dns {
  color: var(--warn);
  border-color: color-mix(in srgb, var(--warn) 42%, transparent);
  background: color-mix(in srgb, var(--warn) 14%, transparent);
}

.ct-out-badge.out-block {
  color: var(--bad);
  border-color: color-mix(in srgb, var(--bad) 40%, transparent);
  background: color-mix(in srgb, var(--bad) 12%, transparent);
}

.ct-close-conn {
  width: 24px;
  height: 24px;
  min-height: 24px;
  padding: 0;
  display: grid;
  place-items: center;
  border-radius: 6px;
  font-size: var(--fs-md);
  line-height: 1;
  color: var(--ink-3);
}

.ct-close-conn:hover:not(:disabled) {
  color: var(--bad);
  border-color: var(--bad);
}

.ct-empty {
  padding: 16px 10px;
  text-align: center;
  font-size: var(--fs-sm);
  color: var(--ink-3);
}
</style>
