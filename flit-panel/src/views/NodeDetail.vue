<script setup>
import { computed, onMounted, onBeforeUnmount, ref, watch } from 'vue'
import { traceRequest } from '../api/trace'
import { useRoute, useRouter } from 'vue-router'
import { useDataStore } from '../store'
import * as api from '../api/honk'
import NodeFlag from '../components/NodeFlag.vue'
import {
  nodePresentation,
  presentationSource,
  backgroundHealth,
  probeResults,
  PROBE_PROTOCOLS,
  probeProtocolLabel,
  buildProbeOptions,
  extractNodesFromConfig,
  describeNodeProtocol,
} from '../nodePresentation'
import { providerTrafficToUserinfo, parseSubscriptionUserinfo } from '../management-draft'

const route = useRoute()
const router = useRouter()
const data = useDataStore()
const busy = ref(false)
const msg = ref('')
const msgKind = ref('ok')
const node = computed(() => data.realNodes.find(n => n.id === route.params.id))
const geo = computed(() => nodePresentation(node.value, data.nodeGeo))
const isActive = computed(() => node.value?.id === data.activeNodeId)
const manual = computed(() => data.manualProbes[node.value?.id])
const health = computed(() => backgroundHealth(node.value))
const displayed = computed(() => manual.value || health.value)

const extractedNodes = computed(() => extractNodesFromConfig(data.config))
const nodeConfig = computed(() => (node.value?.name ? extractedNodes.value[node.value.name] || null : null))
const protoSpec = computed(() => describeNodeProtocol(node.value, nodeConfig.value))
const isSubNode = computed(() => Boolean(node.value?.subscription_tag || (node.value?.provider_id && node.value.provider_id !== 'inline')))

const nodeProvider = computed(() => {
  if (!isSubNode.value || !node.value) return null
  return (data.providers || []).find(
    p => p && p.id !== 'inline' && (p.id === node.value.provider_id || p.name === node.value.subscription_tag)
  ) || null
})
const quotaInfo = computed(() => {
  const raw = providerTrafficToUserinfo(nodeProvider.value)
  return raw ? parseSubscriptionUserinfo(raw) : null
})
const ringCircumference = 2 * Math.PI * 16
const quotaDashOffset = computed(() => {
  if (!quotaInfo.value) return 0
  const pct = Math.max(0, Math.min(100, Number(quotaInfo.value.percent) || 0))
  return Number((ringCircumference * (1 - pct / 100)).toFixed(2))
})

function fmtQuotaGB(bytes) {
  const n = Number(bytes) || 0
  if (n <= 0) return '0.0 GB'
  return `${(n / 1073741824).toFixed(1)} GB`
}

const serverAddrText = computed(() => {
  const cfg = nodeConfig.value
  if (!cfg?.host) return '—'
  const port = protoSpec.value.portText || node.value?.port || cfg.port || geo.value?.port || 443
  return `${cfg.host}:${port}`
})

const securityLayerText = computed(() => {
  const cfg = nodeConfig.value
  if (!cfg) return protoSpec.value.securityLabel || 'TLS'
  if (cfg.reality) return `REALITY${cfg.fp ? ` (${cfg.fp})` : ''}`
  if (cfg.ech) return 'TLS + ECH'
  if (cfg.tls) return 'TLS'
  return (cfg.security || 'NONE').toUpperCase()
})

const transportDetailText = computed(() => {
  const cfg = nodeConfig.value
  if (!cfg) return '—'
  const parts = []
  if (protoSpec.value.muxLabel) parts.push(protoSpec.value.muxLabel)
  if (protoSpec.value.xudpLabel) parts.push(protoSpec.value.xudpLabel)
  if (cfg.flow) parts.push(cfg.flow)
  if (cfg.path && cfg.path !== '/') parts.push(cfg.path)
  if (cfg.mode) parts.push(`mode:${cfg.mode}`)
  if (cfg.fp) parts.push(`fp:${cfg.fp}`)
  if (cfg.obfs) parts.push(`obfs:${cfg.obfs}`)
  if (cfg.hopPorts) parts.push(`hop:${cfg.hopPorts}`)
  return parts.join(' · ') || '—'
})

const sourceDetailText = computed(() => {
  if (isSubNode.value) return `远程订阅 (${nodeProvider.value?.name || node.value.subscription_tag || node.value.provider_id})`
  const srcPath = nodeConfig.value?.sourcePath || 'config.d/10-nodes.dae'
  return `本地配置 (${srcPath})`
})

const heroSubText = computed(() => {
  const parts = [protoSpec.value.usageSummary]
  if (serverAddrText.value !== '—') parts.push(serverAddrText.value)
  return parts.filter(Boolean).join(' · ')
})

/** 延迟统一取整，避免 150.796889 ms 这种原始浮点直接上图 */
function fmtLatency(v) {
  if (v == null || typeof v !== 'number' || !Number.isFinite(v) || v < 1) return null
  return Math.round(v)
}
async function switchTo() {
  if (busy.value || !node.value || isActive.value) return
  busy.value = true
  try { await data.switchNode(node.value.id); msg.value = '节点已切换'; msgKind.value = 'ok' }
  catch (e) { msg.value = e.message; msgKind.value = 'bad' }
  finally { busy.value = false }
}
const probeKind = ref('http')
const probeProtoLabel = computed(() => probeProtocolLabel(probeKind.value))

async function probe() {
  if (busy.value || !node.value) return
  const id = node.value.id
  let opts = buildProbeOptions(probeKind.value)
  const protoLabel = probeProtocolLabel(opts.kind)
  busy.value = true
  msg.value = `手动 ${protoLabel} 测速中…`
  msgKind.value = 'ok'
  try {
    let op
    try {
      op = await api.probeNode(id, opts)
    } catch (e) {
      if ((e?.status === 400 || e?.code === 'unsupported_value') && opts.kind === 'http' && opts.warmth === 'warm') {
        opts = { kind: 'http', transport: ['tcp'], warmth: 'cold' }
        op = await api.probeNode(id, opts)
      } else {
        throw e
      }
    }
    const opId = op?.operation_id || op?.id
    const done = opId ? await api.waitOperation(opId, { timeoutMs: 10000, intervalMs: 250 }) : op
    Object.assign(data.manualProbes, probeResults(done, [id], { kind: opts.kind }))
    if (done?.status !== 'succeeded') throw new Error(done?.status === 'cancelled' ? '测速已取消' : '测速未成功完成')
    msg.value = `手动 ${protoLabel} 测速完成`
    msgKind.value = 'ok'
    await data.refreshNodes({ skipGeo: true })
  } catch (e) { msg.value = `${protoLabel} 测速失败：${e.message}`; msgKind.value = 'bad' }
  finally { busy.value = false }
}
const target = ref('')
const traceMode = ref('icmp')
const tracePort = ref(443)
const traceBusy = ref(false)
const traceResult = ref(null)
const traceError = ref('')
const targetHint = ref('')
let traceController
let targetController
let targetGeneration = 0
const stopLabels = {
  destination_reached: '已到达目标', max_hops: '已达到跳数上限',
  process_failed: '探测进程异常退出（显示已获得结果）', unknown: '停止原因未确认',
}

function applyConfigFallbackTarget() {
  const cfgHost = extractNodesFromConfig(data.config)[node.value?.name]?.host
  const cfgPort = extractNodesFromConfig(data.config)[node.value?.name]?.port
  if (cfgPort) tracePort.value = cfgPort
  if (cfgHost && !target.value) {
    target.value = cfgHost
    targetHint.value = '已从网关节点配置自动加载目标地址，可直接开始诊断或手动修改'
    return true
  }
  return false
}

watch(() => nodeConfig.value?.host, () => {
  if (!target.value) applyConfigFallbackTarget()
})

watch(() => node.value?.id, async id => {
  const generation = ++targetGeneration
  traceController?.abort()
  traceController = null
  targetController?.abort()
  traceBusy.value = false
  traceResult.value = null
  traceError.value = ''
  target.value = ''
  if (!id) return
  if (!applyConfigFallbackTarget()) {
    targetHint.value = '正在检查节点是否提供可用地址…'
  }
  targetController = new AbortController()
  try {
    const result = await traceRequest('/target', { node_id: id }, targetController.signal)
    if (generation !== targetGeneration) return
    if (result?.target) {
      target.value = result.target
      targetHint.value = '目标来自节点配置，可手动修改。'
    } else if (!applyConfigFallbackTarget() && !target.value) {
      targetHint.value = '请手动填写该节点的 IPv4 地址或主机名。'
    }
  } catch (e) {
    if (generation === targetGeneration && e.name !== 'AbortError') {
      if (!applyConfigFallbackTarget() && !target.value) {
        targetHint.value = '无法读取节点目标，请手动输入 IPv4 地址或主机名。'
      }
    }
  }
}, { immediate: true })
async function diagnose() {
  if (traceBusy.value || !target.value.trim()) return
  const controller = new AbortController()
  traceController = controller
  traceBusy.value = true
  traceResult.value = null
  traceError.value = ''
  try {
    const result = await traceRequest('/trace', {
      target: target.value.trim(), mode: traceMode.value, port: tracePort.value, hops: 15,
    }, controller.signal)
    if (traceController === controller) traceResult.value = result
  } catch (e) {
    if (traceController === controller) traceError.value = e.name === 'AbortError' ? '诊断已取消或请求超时' : e.message
  } finally {
    if (traceController === controller) traceBusy.value = false
  }
}
onBeforeUnmount(() => {
  ++targetGeneration
  traceController?.abort()
  traceController = null
  targetController?.abort()
})
onMounted(async () => {
  if (!data.nodes.length || !data.config) await data.refreshAll()
  if (!target.value) applyConfigFallbackTarget()
})
</script>

<template>
  <div class="detail-content">
    <div class="detail-head">
      <div class="row"><button class="back" @click="router.push('/nodes')">‹ 节点列表</button><span class="mute">/</span><strong>{{ node?.name || '未知节点' }} · 详情与三网诊断</strong></div>
      <div class="row detail-acts">
        <div class="probe-action-group">
          <select
            v-model="probeKind"
            class="probe-proto-select"
            aria-label="测速协议"
            title="选择手动测速协议"
            :disabled="busy || !node"
          >
            <option v-for="p in PROBE_PROTOCOLS" :key="p.value" :value="p.value">
              {{ p.label }}
            </option>
          </select>
          <button class="probe-run-btn" :disabled="busy || !node" @click="probe">
            {{ busy ? `${probeProtoLabel} 测速中…` : `${probeProtoLabel} 测速` }}
          </button>
        </div>
        <button class="primary" :disabled="busy || !node || isActive" @click="switchTo">{{ isActive ? '当前使用中' : '切换到此节点' }}</button>
      </div>
    </div>
    <div v-if="msg" class="alert" :class="{ ok: msgKind === 'ok' }">{{ msg }}</div>
    <p v-if="!node" class="mute">节点不存在或已删除</p>
    <div v-else class="stack">
      <div class="card hero">
        <div class="hero-top">
          <div class="hero-left"><div class="hero-avatar">{{ node.name?.slice(0, 1).toUpperCase() }}</div><div><div class="hero-name-row"><span class="hero-name">{{ node.name }}</span><span class="hdot" :class="health.cls" :title="health.label" role="img" :aria-label="health.label"></span></div><div class="hero-sub">{{ heroSubText }}</div></div></div>
          <div class="hero-right">
            <div class="hero-stats">
              <div class="hs"><div class="k">{{ displayed.source }}</div><div class="v tnum">{{ fmtLatency(displayed.ms) ?? displayed.label }}<span v-if="fmtLatency(displayed.ms) != null" class="u">ms</span></div></div>
              <div class="hs"><div class="k">后台 HTTP health</div><div class="v tnum">{{ fmtLatency(health.ms) ?? health.label }}<span v-if="fmtLatency(health.ms) != null" class="u">ms</span></div></div>
            </div>
            <div class="quota">
              <div class="q-dial">
                <svg width="38" height="38" viewBox="0 0 38 38" role="img" :aria-label="quotaInfo ? `流量配额已用 ${quotaInfo.percent}%` : '本地直管节点无配额限制'">
                  <circle class="track" cx="19" cy="19" r="16" fill="none" stroke-width="3.5" />
                  <circle
                    v-if="quotaInfo"
                    class="fill"
                    cx="19"
                    cy="19"
                    r="16"
                    fill="none"
                    stroke-width="3.5"
                    :stroke-dasharray="ringCircumference.toFixed(2)"
                    :stroke-dashoffset="quotaDashOffset"
                  />
                </svg>
                <span class="pct">{{ quotaInfo ? `${Math.round(quotaInfo.percent)}%` : '∞' }}</span>
              </div>
              <div class="q-text">
                <template v-if="quotaInfo">
                  <div class="l1">已用 <b>{{ fmtQuotaGB(quotaInfo.used) }}</b> / {{ fmtQuotaGB(quotaInfo.total) }}</div>
                  <div class="l2">{{ isSubNode ? `${sourceDetailText} · 到期 ${quotaInfo.expireText}` : '本地直管节点 · 无配额限制' }}</div>
                </template>
                <template v-else>
                  <div class="l1"><b>本地直管节点 · 无配额限制</b></div>
                  <div class="l2">{{ sourceDetailText }}</div>
                </template>
              </div>
            </div>
          </div>
        </div>
      </div>
      <section class="card trace-card" aria-label="路由诊断">
        <div class="grp-head"><span class="grp-title">路由诊断</span></div>
        <p class="mute small">从服务器发起探测；结果反映服务器到目标的路径。</p>
        <form class="row trace-form" @submit.prevent="diagnose">
          <input v-model="target" aria-label="诊断目标" placeholder="IPv4 地址或主机名" maxlength="253" required :disabled="traceBusy" />
          <select v-model="traceMode" aria-label="诊断协议" :disabled="traceBusy"><option value="icmp">ICMP</option><option value="tcp">TCP</option><option value="udp">UDP</option></select>
          <input
            v-if="traceMode !== 'icmp'"
            v-model.number="tracePort"
            type="number"
            min="53"
            max="65535"
            class="mono"
            style="width: 96px; flex: 0 0 auto;"
            aria-label="诊断端口"
            placeholder="端口"
            :disabled="traceBusy"
          />
          <button class="primary" :disabled="traceBusy || !target.trim()">{{ traceBusy ? '诊断中…' : '开始诊断' }}</button>
        </form>
        <p class="mute small">{{ targetHint }}</p>
        <p v-if="traceError" role="alert">{{ traceError }}</p>
        <div v-if="traceResult" aria-live="polite">
          <p>{{ stopLabels[traceResult.stop?.reason] || '停止原因未确认' }}</p>
          <div class="trace-table"><table><thead><tr><th>跳数</th><th>地址</th><th>RTT（ms）</th><th>AS / 位置</th></tr></thead><tbody>
            <tr v-for="(hop, index) in traceResult.hops" :key="index"><td>{{ hop.hop }}</td><td>{{ hop.ip || (hop.ip_masked ? '地址已隐藏' : '无响应') }}</td><td>{{ hop.rtt_ms ?? '—' }}</td><td>{{ [hop.as, hop.country, hop.prov, hop.city].filter(Boolean).join(' · ') || '—' }}</td></tr>
          </tbody></table></div>
        </div>
      </section>

      <div class="grid two">
        <section class="card">
          <div class="grp-head">
            <span class="grp-title">节点与配置说明 · 协议与传输参数详情</span>
            <NodeFlag :code="geo?.flag" />
          </div>
          <div class="kv2">
            <div class="it"><span class="k">位置</span><span class="v">{{ geo?.region || '未知' }}</span></div>
            <div class="it"><span class="k">IP 类型</span><span class="v">{{ geo?.kind || '未知' }}</span></div>
            <div v-if="geo?.as || geo?.owner" class="it"><span class="k">AS / 归属</span><span class="v mono">{{ [geo?.as, geo?.owner].filter(Boolean).join(' · ') }}</span></div>
            <div class="it"><span class="k">协议</span><span class="v mono">{{ (nodeConfig?.proto || node.protocol || '—').toUpperCase() }}</span></div>
            <div class="it"><span class="k">传输</span><span class="v mono">{{ nodeConfig?.type || node.stream_transport || '—' }}</span></div>
            <div class="it"><span class="k">服务器地址</span><span class="v mono">{{ serverAddrText }}</span></div>
            <div class="it"><span class="k">SNI / 伪装域名</span><span class="v mono">{{ nodeConfig?.sni || '—' }}</span></div>
            <div class="it"><span class="k">安全层</span><span class="v mono">{{ securityLayerText }}</span></div>
            <div class="it"><span class="k">传输路径 / 指纹</span><span class="v mono">{{ transportDetailText }}</span></div>
            <div class="it"><span class="k">节点来源</span><span class="v">{{ sourceDetailText }}</span></div>
            <div class="it"><span class="k">所属分组</span><span class="v mono">{{ data.activeGroup?.name || 'Proxy' }}</span></div>
          </div>
          <p class="mute small">{{ geo ? (geo.source === 'nexttrace' ? 'NextTrace 自动地理识别' : presentationSource) : '未配置地区或 IP 类型，不根据节点名推断。' }}</p>
        </section>
        <section class="card"><div class="grp-head"><span class="grp-title">探测记录</span></div><div class="hlist"><div class="hrow"><span class="ip">{{ manual?.source || `手动 ${probeProtoLabel}` }}</span><span>{{ manual?.label || '未测' }}</span><span class="ms">{{ fmtLatency(manual?.ms) != null ? fmtLatency(manual.ms) + ' ms' : '—' }}</span></div><div class="hrow"><span class="ip">后台 HTTP</span><span>{{ health.label }}</span><span class="ms">{{ fmtLatency(health.ms) != null ? fmtLatency(health.ms) + ' ms' : '—' }}</span></div></div><p class="mute small">两种探测独立展示，后台刷新不会覆盖手动测速结果。</p></section>
      </div>
    </div>
  </div>
</template>

<style scoped src="../node-detail-prototype.css"></style>
<style scoped>
.probe-action-group { display:inline-flex; align-items:stretch; border-radius:8px; overflow:hidden; border:1px solid var(--line); background:var(--subtle-fill) }
.probe-proto-select { width:auto; min-width:66px; padding:0 8px; border:0; border-right:1px solid var(--line-soft); border-radius:0; background:transparent; color:var(--ink-2); font-family:var(--mono); font-size: var(--fs-xs); font-weight:600; cursor:pointer }
.probe-proto-select:focus { outline:none; background:var(--accent-wash) }
.probe-action-group .probe-run-btn { border:0; border-radius:0; background:transparent }
.probe-action-group .probe-run-btn:hover:not(:disabled) { background:var(--subtle-fill) }
.trace-form { flex-wrap:wrap; gap:8px }
.trace-form input { min-width:0; flex:1; max-width:100% }
.trace-table { overflow-x:auto }
.trace-table table { width:100%; text-align:left; font-size: var(--fs-sm) }
.trace-table td,.trace-table th { padding:8px; overflow-wrap:anywhere }
.detail-content { --r:12px; --r-sm:8px; padding:16px 22px 40px; width:100%; box-sizing:border-box; min-width:0; min-height:100%; }
.detail-head { display:flex; align-items:center; justify-content:space-between; gap:12px; margin-bottom:12px; flex-wrap:wrap; font-size:var(--fs-base) }
.back { border:0; background:none; color:var(--ink-3); padding:0 }
.back:hover:not(:disabled) { background:none; color:var(--ink) }
.trace-card [role="alert"] { color:var(--bad); font-size: var(--fs-sm) }
.alert { margin-bottom:12px }
.empty-plot { height:130px; display:flex; flex-direction:column; justify-content:center; align-items:center; gap:8px; color:var(--ink-3); font-size: var(--fs-xs) }
.empty-plot strong { font-size: var(--fs-base); font-weight:500; color:var(--ink-2) }
.hs .v.missing { font-size: var(--fs-base); line-height:26px; color:var(--ink-3) }
.q-dial .track { stroke:var(--line) }
.charts { grid-template-columns:repeat(2,minmax(0,1fr)) }
@media(max-width:768px) {
  .charts, .two { grid-template-columns:1fr }
  .detail-content { padding:14px 14px calc(76px + env(safe-area-inset-bottom)); overflow-x:clip; }
  .detail-head { flex-direction:column; align-items:stretch; gap:10px; margin-bottom:14px; }
  .detail-head .row:first-child { flex-wrap:wrap; gap:6px; }
  .detail-head .row:last-child { width:100%; flex-wrap:wrap; gap:8px; }
  .detail-head .row:last-child button { flex:1; min-height:40px; }
  .probe-action-group { flex:1 1 180px; }
  .probe-proto-select { min-height:40px; font-size: var(--fs-md); }
  .back { min-height:36px; display:inline-flex; align-items:center; padding-right:4px; }
  .trace-form { display:grid; grid-template-columns:1fr 1fr; gap:8px; }
  .trace-form input { grid-column:1 / -1; width:100%; font-size: 16px; min-height:40px; }
  .trace-form select { width:100%; font-size: 16px; min-height:40px; }
  .trace-form button { grid-column:1 / -1; width:100%; min-height:42px; }
  .trace-table { -webkit-overflow-scrolling:touch; }
  .trace-table table { min-width:420px; }
  .hero-stats { flex-wrap:wrap; gap:12px }
  .quota { padding:12px 0 0; border-left:0; border-top:1px solid var(--line-soft); }
  .hero-top { padding:0 }
  .kv2 { grid-template-columns:1fr }
}
</style>
