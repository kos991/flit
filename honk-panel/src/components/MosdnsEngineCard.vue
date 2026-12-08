<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import {
  getSysDnsEngine,
  enableSysDnsEngine,
  disableSysDnsEngine,
  updateSysDnsEngineConfig,
  flushSysDnsEngineCache,
  warmupSysDnsEngine,
  updateSysDnsEngineCnIp,
} from '../api/sys'

const props = defineProps({
  /** 'panel' matches Rules.vue card-panel, 'card' matches Dns.vue card */
  variant: {
    type: String,
    default: 'card',
  },
  hideCnipBar: {
    type: Boolean,
    default: false,
  },
  /** Drawer-optimized mode putting CN IP upgrade & anti-pollution first */
  drawerMode: {
    type: Boolean,
    default: false,
  },
  /** Optional shared engine snapshot from parent (e.g. Settings.vue / Upgrade Center) */
  externalEngine: {
    type: Object,
    default: null,
  },
})

const emit = defineEmits(['changed', 'status-loaded', 'open-upgrade-center'])

const engine = ref(props.externalEngine || null)
const engineUnavailable = ref(false)
const engineUnavailableMsg = ref('')
const engineBusy = ref('')
const engineFeedback = ref(null)
const showEngineConfig = ref(false)
const drawerSubTab = ref('cnip') // 'cnip' | 'upstreams' | 'warmup'
const engineForm = ref({
  cnUpstreamsText: '',
  remoteUpstreamsText: '',
  cacheSizeCn: 65536,
  cacheSizeRemote: 131072,
  cacheSizeMain: 262144,
  lazyCacheTtl: 86400,
  cnIpGuard: true,
  cnFallbackThresholdMs: 150,
  cnIpAutoUpdate: true,
  adblockEnabled: true,
  blockAaaaHttps: true,
  ipSelectorEnabled: true,
  learnDomainEnabled: true,
  queryRecorderEnabled: true,
  queryRetentionDays: 3,
  warmupPacks: [],
  customWarmupText: '',
})

const DEFAULT_PACKS = [
  { id: 'youtube', label: 'YouTube' },
  { id: 'google', label: 'Google' },
  { id: 'ai', label: 'AI' },
  { id: 'github', label: 'GitHub' },
  { id: 'social', label: 'Social' },
  { id: 'cn', label: '国内常用' },
]

const PACK_LABELS = {
  youtube: 'YouTube',
  google: 'Google',
  ai: 'AI',
  github: 'GitHub',
  social: 'Social',
  cn: '国内常用',
}

const availablePacks = computed(() => {
  const list = engine.value?.available_packs
  if (Array.isArray(list) && list.length) return list
  return DEFAULT_PACKS
})

function packDisplayLabel(pack) {
  if (!pack) return ''
  return PACK_LABELS[pack.id] || pack.label || pack.id
}

function fmtBytes(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n < 0) return '0 B'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n >= 10240 ? 0 : 1)} KB`
  return `${(n / (1024 * 1024)).toFixed(1)} MB`
}

function fmtDateTime(raw) {
  if (!raw) return ''
  const d = new Date(raw)
  if (Number.isNaN(d.getTime())) return String(raw)
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function parseLines(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function parseDomains(text) {
  return String(text || '')
    .split(/[\r\n,，]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function syncEngineForm(status) {
  const cfg = status?.config
  if (!cfg) return
  engineForm.value = {
    cnUpstreamsText: Array.isArray(cfg.cn_upstreams) ? cfg.cn_upstreams.join('\n') : '',
    remoteUpstreamsText: Array.isArray(cfg.remote_upstreams) ? cfg.remote_upstreams.join('\n') : '',
    cacheSizeCn: cfg.cache_size_cn ?? 65536,
    cacheSizeRemote: cfg.cache_size_remote ?? 131072,
    cacheSizeMain: cfg.cache_size_main || 262144,
    lazyCacheTtl: cfg.lazy_cache_ttl ?? 86400,
    cnIpGuard: cfg.cn_ip_guard !== false,
    cnFallbackThresholdMs: cfg.cn_fallback_threshold_ms || 150,
    cnIpAutoUpdate: cfg.cn_ip_auto_update !== false,
    adblockEnabled: cfg.adblock_enabled !== false,
    blockAaaaHttps: cfg.block_aaaa_https !== false,
    ipSelectorEnabled: cfg.ip_selector_enabled !== false,
    learnDomainEnabled: cfg.learn_domain_enabled !== false,
    queryRecorderEnabled: cfg.query_recorder_enabled !== false,
    queryRetentionDays: cfg.query_retention_days || 3,
    warmupPacks: Array.isArray(cfg.warmup_packs) ? [...cfg.warmup_packs] : [],
    customWarmupText: Array.isArray(cfg.custom_warmup_domains) ? cfg.custom_warmup_domains.join('\n') : '',
  }
}

const engineStatusBadge = computed(() => {
  const e = engine.value
  if (!e) return { cls: '', text: '已停用' }
  if (!e.installed) return { cls: 'warn', text: '未安装' }
  if (e.enabled && e.service_active) return { cls: 'ok', text: '运行中' }
  if (e.enabled && !e.service_active) return { cls: 'warn', text: '已启用（未运行）' }
  return { cls: '', text: '已停用' }
})

const engineRunning = computed(() => Boolean(engine.value?.enabled && engine.value?.service_active))

const isOxiDns = computed(() => String(engine.value?.engine || '').toLowerCase() === 'oxidns')
const isDualCore = computed(
  () =>
    Boolean(engine.value?.dual_core) ||
    (isOxiDns.value && String(engine.value?.config?.mode || '').toLowerCase() === 'frontend')
)
const dualCore = computed(() => engine.value?.dual_core || null)
const engineBrandName = computed(() => (isOxiDns.value ? 'OxiDNS' : 'mosdns'))
const engineTitleText = computed(() => {
  if (isDualCore.value) return 'OxiDNS 前置主引擎 (Rust 双核解耦)'
  return isOxiDns.value ? 'OxiDNS 后端引擎 (Rust)' : 'mosdns 后端引擎'
})
const engineYamlName = computed(() => (isOxiDns.value ? 'oxidns.yaml' : 'mosdns.yaml'))

const engineMetricsLabel = computed(() => {
  const m = engine.value?.metrics
  if (!m || typeof m !== 'object') return ''
  const lookups = Number(m.total_lookups || 0)
  const hits = Number(m.total_hits || 0)
  if (lookups <= 0) return '实时缓存就绪'
  const rate = Number.isFinite(Number(m.hit_rate_pct)) ? Number(m.hit_rate_pct).toFixed(1) : '0.0'
  const entriesPart = Number(m.main_entries || 0) > 0 ? ` · ${Number(m.main_entries).toLocaleString('en-US')} 条` : ''
  return `命中率 ${rate}% (${hits}/${lookups})${entriesPart}`
})

const engineVersionLabel = computed(() => {
  const e = engine.value
  if (!e) return ''
  if (e.version) return e.version.startsWith('v') ? e.version : `v${e.version}`
  return e.installed ? '已安装' : '未安装'
})

const enginePortsLabel = computed(() => {
  if (isDualCore.value) {
    const addr = dualCore.value?.listen_addr || engine.value?.config?.listen_addr || '0.0.0.0:53'
    return `独立前置 ${addr}`
  }
  const cfg = engine.value?.config
  const cn = cfg?.cn_port ?? 5353
  const remote = cfg?.remote_port ?? 5354
  return `CN :${cn} / 海外 :${remote}`
})

const engineLinkLabel = computed(() => {
  if (isDualCore.value) {
    return engine.value?.honk_linked ? 'honk-core 纯代理联动' : '未联动'
  }
  return engine.value?.honk_linked ? 'honk-core 已联动' : '未联动'
})

const engineDumpLabel = computed(() => {
  const files = Array.isArray(engine.value?.cache_files) ? engine.value.cache_files : []
  if (isDualCore.value) {
    const mainFile = files.find((f) => f?.name === 'main_cache.dump')
    const dbFile = files.find((f) => f?.name === 'query.db')
    const mainStr = mainFile?.exists ? fmtBytes(mainFile.size_bytes) : '未生成'
    const dbStr = dbFile?.exists ? fmtBytes(dbFile.size_bytes) : '未生成'
    return `统一缓存 ${mainStr} · 审计库 ${dbStr}`
  }
  const cnFile = files.find((f) => f?.name?.includes('cn'))
  const remoteFile = files.find((f) => f?.name?.includes('remote'))
  const cnStr = cnFile?.exists ? fmtBytes(cnFile.size_bytes) : '未生成'
  const remoteStr = remoteFile?.exists ? fmtBytes(remoteFile.size_bytes) : '未生成'
  return `缓存 CN ${cnStr} · 海外 ${remoteStr}`
})

const projectionStats = computed(() => dualCore.value?.projection_bridge || null)
const ipSelectorLabel = computed(() => {
  const m = engine.value?.metrics
  if (!m) return 'IP 优选就绪'
  const sel = Number(m.ip_selector_selected || 0)
  const avg = Number(m.ip_selector_avg_probe_ms || 0)
  const cached = Number(m.ip_selector_cache_entries || 0)
  if (sel <= 0 && cached <= 0) return 'CN IP 优选就绪'
  return `IP 优选 ${sel} 次 · 均 ${avg.toFixed(1)}ms (${cached} 节点)`
})

const cnIpInfo = computed(() => engine.value?.cn_ip || null)
const cnIpGuardActive = computed(() => Boolean(cnIpInfo.value?.guard_active))
const cnIpEntryCountText = computed(() => {
  const count = Number(cnIpInfo.value?.entry_count || 0)
  return count > 0 ? `${count.toLocaleString('en-US')} 条中国 IPv4 段` : '暂无 CN IP 列表'
})
const cnIpThresholdMs = computed(() => engine.value?.config?.cn_fallback_threshold_ms || 150)
const cnIpAutoUpdateEnabled = computed(() => engine.value?.config?.cn_ip_auto_update !== false)
const cnIpModifiedText = computed(() => fmtDateTime(cnIpInfo.value?.modified_at))

watch(
  () => props.externalEngine,
  (next) => {
    if (!next || typeof next !== 'object') return
    engine.value = next
    engineUnavailable.value = false
    engineUnavailableMsg.value = ''
    if (!showEngineConfig.value || props.drawerMode) {
      syncEngineForm(next)
    }
  },
  { immediate: true }
)

async function loadDnsEngine({ syncForm = true } = {}) {
  try {
    const res = await getSysDnsEngine()
    engine.value = res
    engineUnavailable.value = false
    engineUnavailableMsg.value = ''
    if (syncForm) syncEngineForm(res)
    emit('status-loaded', res)
  } catch (e) {
    if (!engine.value) {
      engineUnavailable.value = true
      engineUnavailableMsg.value =
        e?.status === 404
          ? '当前控制面版本不支持 DNS 后端引擎'
          : (e?.message || '无法连接 DNS 后端引擎接口')
    }
  }
}

function toggleEngineConfig() {
  showEngineConfig.value = !showEngineConfig.value
  if (showEngineConfig.value && engine.value) {
    syncEngineForm(engine.value)
  }
}

function toggleWarmupPack(id) {
  const cur = engineForm.value.warmupPacks
  if (cur.includes(id)) {
    engineForm.value.warmupPacks = cur.filter((p) => p !== id)
  } else {
    engineForm.value.warmupPacks = [...cur, id]
  }
}

async function doEnableEngine() {
  if (engineBusy.value) return
  engineBusy.value = 'enable'
  engineFeedback.value = null
  try {
    const st = await enableSysDnsEngine({})
    engine.value = st
    syncEngineForm(st)
    engineFeedback.value = { type: 'ok', text: `${engineBrandName.value} 后端引擎已启用并与 honk-core 联动` }
    emit('changed', 'enable', st)
  } catch (e) {
    engineFeedback.value = { type: 'err', text: '启用失败：' + (e.message || '未知错误') }
  } finally {
    engineBusy.value = ''
  }
}

async function doDisableEngine() {
  if (engineBusy.value) return
  if (!confirm(`关闭 ${engineBrandName.value} 后端引擎？将恢复原有 40-dns.dae 并重载 honk-core。`)) return
  engineBusy.value = 'disable'
  engineFeedback.value = null
  try {
    const st = await disableSysDnsEngine()
    engine.value = st
    syncEngineForm(st)
    engineFeedback.value = { type: 'ok', text: `${engineBrandName.value} 后端引擎已关闭，已恢复原 40-dns.dae` }
    emit('changed', 'disable', st)
  } catch (e) {
    engineFeedback.value = { type: 'err', text: '关闭失败：' + (e.message || '未知错误') }
  } finally {
    engineBusy.value = ''
  }
}

async function doWarmupEngine() {
  if (engineBusy.value) return
  engineBusy.value = 'warmup'
  engineFeedback.value = null
  try {
    const useFormSelection = showEngineConfig.value || props.drawerMode
    const body = useFormSelection
      ? {
          packs: [...engineForm.value.warmupPacks],
          custom_domains: parseDomains(engineForm.value.customWarmupText),
        }
      : {}
    const res = await warmupSysDnsEngine(body)
    const totalCount = res?.total ?? 0
    const okCount = res?.succeeded ?? 0
    const failCount = res?.failed ?? Math.max(0, totalCount - okCount)
    const dur = res?.duration_ms != null ? `${res.duration_ms}ms` : '—'
    const failPart = failCount > 0 ? `（${failCount} 失败）` : ''
    engineFeedback.value = {
      type: failCount > 0 && okCount === 0 ? 'err' : 'ok',
      text: `预热完成：${okCount}/${totalCount} 成功${failPart}，耗时 ${dur}`,
    }
    await loadDnsEngine({ syncForm: !showEngineConfig.value && !props.drawerMode })
    emit('changed', 'warmup', engine.value)
  } catch (e) {
    engineFeedback.value = { type: 'err', text: '预热失败：' + (e.message || '未知错误') }
  } finally {
    engineBusy.value = ''
  }
}

async function doFlushEngineCache() {
  if (engineBusy.value) return
  const scopeLabel = isDualCore.value ? '统一持久化缓存（main_cache）' : '持久化缓存（CN + 海外）'
  if (!confirm(`清空 ${engineBrandName.value} ${scopeLabel}？`)) return
  engineBusy.value = 'flush'
  engineFeedback.value = null
  try {
    const res = await flushSysDnsEngineCache()
    const list = Array.isArray(res?.flushed) && res.flushed.length ? `（${res.flushed.join(', ')}）` : ''
    engineFeedback.value = { type: 'ok', text: `已清空 ${engineBrandName.value} 持久化缓存${list}` }
    await loadDnsEngine({ syncForm: !showEngineConfig.value && !props.drawerMode })
    emit('changed', 'flush', engine.value)
  } catch (e) {
    engineFeedback.value = { type: 'err', text: '清理失败：' + (e.message || '未知错误') }
  } finally {
    engineBusy.value = ''
  }
}

async function doUpdateCnIp() {
  if (engineBusy.value) return
  engineBusy.value = 'cnip'
  engineFeedback.value = null
  try {
    const res = await updateSysDnsEngineCnIp()
    const countPart = res?.entry_count ? `${Number(res.entry_count).toLocaleString('en-US')} 条 CN IPv4 段` : ''
    const restartPart = res?.restarted ? `，已重启 ${engineBrandName.value} 生效` : ''
    const fallbackText = res?.unchanged
      ? `CN IP 列表已是最新（${countPart}）`
      : `CN IP 列表已更新（${countPart}）${restartPart}`
    engineFeedback.value = {
      type: 'ok',
      text: res?.message || fallbackText,
    }
    await loadDnsEngine({ syncForm: !showEngineConfig.value && !props.drawerMode })
    emit('changed', 'cnip', engine.value)
  } catch (e) {
    engineFeedback.value = { type: 'err', text: '更新 CN IP 失败：' + (e.message || '未知错误') }
  } finally {
    engineBusy.value = ''
  }
}

async function doSaveEngineConfig({ customSuccessText = '' } = {}) {
  if (engineBusy.value) return
  const cnUpstreams = parseLines(engineForm.value.cnUpstreamsText)
  const remoteUpstreams = parseLines(engineForm.value.remoteUpstreamsText)
  if (!cnUpstreams.length) {
    engineFeedback.value = { type: 'err', text: '请至少填写一个国内上游 DNS' }
    return
  }
  if (!remoteUpstreams.length) {
    engineFeedback.value = { type: 'err', text: '请至少填写一个海外上游 DNS' }
    return
  }
  const cacheSizeCn = Math.trunc(Number(engineForm.value.cacheSizeCn))
  const cacheSizeRemote = Math.trunc(Number(engineForm.value.cacheSizeRemote))
  const cacheSizeMain = Math.trunc(Number(engineForm.value.cacheSizeMain))
  const lazyCacheTtl = Math.trunc(Number(engineForm.value.lazyCacheTtl))
  const cnFallbackThresholdMs = Math.trunc(Number(engineForm.value.cnFallbackThresholdMs))
  const queryRetentionDays = Math.trunc(Number(engineForm.value.queryRetentionDays))
  if (!Number.isFinite(cacheSizeCn) || cacheSizeCn < 64 || cacheSizeCn > 1048576) {
    engineFeedback.value = { type: 'err', text: '国内缓存条数需在 64 ~ 1048576 之间' }
    return
  }
  if (!Number.isFinite(cacheSizeRemote) || cacheSizeRemote < 64 || cacheSizeRemote > 1048576) {
    engineFeedback.value = { type: 'err', text: '海外缓存条数需在 64 ~ 1048576 之间' }
    return
  }
  if (isDualCore.value && (!Number.isFinite(cacheSizeMain) || cacheSizeMain < 64 || cacheSizeMain > 1048576)) {
    engineFeedback.value = { type: 'err', text: '统一缓存条数需在 64 ~ 1048576 之间' }
    return
  }
  if (!Number.isFinite(lazyCacheTtl) || lazyCacheTtl < 0 || lazyCacheTtl > 604800) {
    engineFeedback.value = { type: 'err', text: '乐观保活 TTL 需在 0 ~ 604800 秒之间' }
    return
  }
  if (!Number.isFinite(cnFallbackThresholdMs) || cnFallbackThresholdMs < 30 || cnFallbackThresholdMs > 3000) {
    engineFeedback.value = { type: 'err', text: 'CN 校验回退阈值需在 30 ~ 3000 ms 之间' }
    return
  }
  if (isDualCore.value && (!Number.isFinite(queryRetentionDays) || queryRetentionDays < 1 || queryRetentionDays > 30)) {
    engineFeedback.value = { type: 'err', text: '审计日志保留天数需在 1 ~ 30 天之间' }
    return
  }

  engineBusy.value = 'save'
  engineFeedback.value = null
  try {
    const payload = {
      cn_upstreams: cnUpstreams,
      remote_upstreams: remoteUpstreams,
      cache_size_cn: cacheSizeCn,
      cache_size_remote: cacheSizeRemote,
      lazy_cache_ttl: lazyCacheTtl,
      cn_ip_guard: Boolean(engineForm.value.cnIpGuard),
      cn_fallback_threshold_ms: cnFallbackThresholdMs,
      cn_ip_auto_update: Boolean(engineForm.value.cnIpAutoUpdate),
      warmup_packs: [...engineForm.value.warmupPacks],
      custom_warmup_domains: parseDomains(engineForm.value.customWarmupText),
    }
    if (isDualCore.value) {
      payload.mode = 'frontend'
      payload.cache_size_main = cacheSizeMain
      payload.adblock_enabled = Boolean(engineForm.value.adblockEnabled)
      payload.block_aaaa_https = Boolean(engineForm.value.blockAaaaHttps)
      payload.ip_selector_enabled = Boolean(engineForm.value.ipSelectorEnabled)
      payload.learn_domain_enabled = Boolean(engineForm.value.learnDomainEnabled)
      payload.query_recorder_enabled = Boolean(engineForm.value.queryRecorderEnabled)
      payload.query_retention_days = queryRetentionDays
    }
    const st = await updateSysDnsEngineConfig(payload)
    engine.value = st
    syncEngineForm(st)
    emit('status-loaded', st)
    engineFeedback.value = {
      type: 'ok',
      text: customSuccessText || (st?.service_active ? `配置已保存并已重启 ${engineBrandName.value} 生效` : '配置已保存'),
    }
    emit('changed', 'config', st)
  } catch (e) {
    engineFeedback.value = { type: 'err', text: '保存配置失败：' + (e.message || '未知错误') }
  } finally {
    engineBusy.value = ''
  }
}

async function doReloadEngine() {
  await doSaveEngineConfig({ customSuccessText: `${engineBrandName.value} 已重载配置并重启生效` })
}

onMounted(() => {
  loadDnsEngine()
})

defineExpose({
  refresh: () => loadDnsEngine({ syncForm: !showEngineConfig.value }),
})
</script>

<template>
  <!-- 抽屉专用模式：首标签突出 CN IP 规则库升级 + 防污染 + 上游 + 预热 -->
  <div v-if="engine && props.drawerMode" class="mosdns-drawer-shell">
    <!-- 顶部状态与快捷运维栏 -->
    <section class="mosdns-card is-panel de-drawer-head-card">
      <div class="de-head">
        <div class="de-head-main">
          <div class="de-title-row">
            <span class="de-title">{{ engineBrandName }} 运行状态</span>
            <span class="badge" :class="engineStatusBadge.cls">
              <span class="dot"></span>
              {{ engineStatusBadge.text }}
            </span>
          </div>
          <div class="de-meta">
            <span v-if="engineVersionLabel" class="de-pill mono">{{ engineVersionLabel }}</span>
            <span class="de-pill mono" :class="{ linked: isDualCore }">{{ enginePortsLabel }}</span>
            <span class="de-pill" :class="{ linked: engine.honk_linked }">{{ engineLinkLabel }}</span>
            <span v-if="engineMetricsLabel" class="de-pill mono linked">{{ engineMetricsLabel }}</span>
            <span class="de-pill mono">{{ engineDumpLabel }}</span>
          </div>
        </div>
        <div class="de-actions">
          <button
            v-if="!engine.enabled"
            class="primary"
            :disabled="!!engineBusy"
            @click="doEnableEngine"
          >
            {{ engineBusy === 'enable' ? '启用中…' : '启用引擎' }}
          </button>
          <button
            v-else
            class="danger"
            :disabled="!!engineBusy"
            @click="doDisableEngine"
          >
            {{ engineBusy === 'disable' ? '关闭中…' : '关闭引擎' }}
          </button>
          <button
            v-if="engineRunning"
            :disabled="!!engineBusy"
            @click="doFlushEngineCache"
          >
            {{ engineBusy === 'flush' ? '清理中…' : '清缓存' }}
          </button>
          <button
            v-if="engineRunning"
            :disabled="!!engineBusy"
            @click="doReloadEngine"
          >
            {{ engineBusy === 'save' ? '重载中…' : '重载引擎' }}
          </button>
        </div>
      </div>

      <div
        v-if="engineFeedback"
        class="alert"
        :class="{ ok: engineFeedback.type === 'ok' }"
        style="margin-top: 10px"
      >
        {{ engineFeedback.text }}
      </div>
    </section>

    <!-- 子页签切换：CN IP 规则库升级放首标签 -->
    <div class="de-subtabs" role="tablist" aria-label="mosdns 引擎配置分区">
      <button
        type="button"
        role="tab"
        class="de-subtab"
        :class="{ active: drawerSubTab === 'cnip' }"
        :aria-selected="drawerSubTab === 'cnip'"
        @click="drawerSubTab = 'cnip'"
      >
        <span>CN IP 防污染</span>
        <span class="de-subtab-dot" :class="cnIpGuardActive ? 'ok' : 'warn'"></span>
      </button>
      <button
        type="button"
        role="tab"
        class="de-subtab"
        :class="{ active: drawerSubTab === 'upstreams' }"
        :aria-selected="drawerSubTab === 'upstreams'"
        @click="drawerSubTab = 'upstreams'"
      >
        上游与缓存
      </button>
      <button
        type="button"
        role="tab"
        class="de-subtab"
        :class="{ active: drawerSubTab === 'warmup' }"
        :aria-selected="drawerSubTab === 'warmup'"
        @click="drawerSubTab = 'warmup'"
      >
        缓存预热
        <span v-if="engineForm.warmupPacks.length" class="de-subtab-cnt mono">{{ engineForm.warmupPacks.length }}</span>
      </button>
    </div>

    <!-- 子页签 1：CN IP 规则库升级与防污染守护 -->
    <section v-if="drawerSubTab === 'cnip'" class="mosdns-card is-panel de-drawer-section">
      <div class="de-cnip-hero de-cnip-compact" :class="{ active: cnIpGuardActive }">
        <div class="de-cnip-hero-top" style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
          <div class="de-title-row">
            <span class="de-section-title">CN IP 规则库</span>
            <span class="badge" :class="cnIpGuardActive ? 'ok' : 'warn'">
              <span class="dot"></span>
              {{ cnIpGuardActive ? '防污染已激活' : '未启用' }}
            </span>
          </div>
          <button
            type="button"
            class="primary"
            :disabled="!!engineBusy"
            @click="doUpdateCnIp"
          >
            {{ engineBusy === 'cnip' ? '更新中…' : '立即更新' }}
          </button>
        </div>

        <div class="de-meta" style="margin-top:8px;">
          <span class="de-pill mono">{{ cnIpEntryCountText }}</span>
          <span class="de-pill mono">更新 {{ cnIpModifiedText || '未记录' }}</span>
          <span class="de-pill mono">阈值 {{ cnIpThresholdMs }} ms</span>
          <span class="de-pill">{{ cnIpAutoUpdateEnabled ? '每日 04:00 自动' : '手动更新' }}</span>
        </div>
      </div>

      <div class="de-drawer-form-stack">
        <label class="de-switch-field">
          <div class="de-switch-meta">
            <span class="de-label">CN IP 防污染</span>
            <span class="de-hint">非中国 IPv4 自动回落海外 DoH</span>
          </div>
          <input v-model="engineForm.cnIpGuard" type="checkbox" class="drawer-switch" role="switch" />
        </label>

        <label class="de-switch-field">
          <div class="de-switch-meta">
            <span class="de-label">每日 04:00 自动更新</span>
            <span class="de-hint">自动校验并热更新 CN IP 段</span>
          </div>
          <input v-model="engineForm.cnIpAutoUpdate" type="checkbox" class="drawer-switch" role="switch" />
        </label>

        <label class="de-field">
          <span class="de-label">分流 / 回落阈值 ms <span class="mono mute">(cn_fallback_threshold_ms, 30~3000)</span></span>
          <input
            v-model.number="engineForm.cnFallbackThresholdMs"
            type="number"
            min="30"
            max="3000"
            step="10"
            class="mono"
          />
        </label>

        <div class="de-editor-foot">
          <span class="mute small">保存后写入 {{ engineYamlName }}，运行中将自动校验并重载生效</span>
          <button class="primary" :disabled="!!engineBusy" @click="doSaveEngineConfig()">
            {{ engineBusy === 'save' ? '保存中…' : '保存防污染配置' }}
          </button>
        </div>
      </div>
    </section>

    <!-- 子页签 2：上游与缓存配置 -->
    <section v-else-if="drawerSubTab === 'upstreams'" class="mosdns-card is-panel de-drawer-section">
      <div class="de-drawer-form-stack">
        <label class="de-field">
          <span class="de-label">国内上游（每行一个，并发竞速）</span>
          <textarea
            v-model="engineForm.cnUpstreamsText"
            rows="4"
            spellcheck="false"
            placeholder="223.5.5.5&#10;119.29.29.29"
          />
        </label>
        <label class="de-field">
          <span class="de-label">海外上游（每行一个，并发竞速，自动防回环）</span>
          <textarea
            v-model="engineForm.remoteUpstreamsText"
            rows="4"
            spellcheck="false"
            placeholder="https://1.1.1.1/dns-query&#10;https://8.8.8.8/dns-query"
          />
        </label>

        <div class="de-drawer-num-grid">
          <label v-if="isDualCore" class="de-field">
            <span class="de-label">统一缓存 <span class="mono mute">(cache_size_main)</span></span>
            <input
              v-model.number="engineForm.cacheSizeMain"
              type="number"
              min="64"
              max="1048576"
              step="4096"
              class="mono"
            />
          </label>
          <template v-else>
            <label class="de-field">
              <span class="de-label">国内缓存 <span class="mono mute">(cache_size_cn)</span></span>
              <input
                v-model.number="engineForm.cacheSizeCn"
                type="number"
                min="64"
                max="1048576"
                step="1024"
                class="mono"
              />
            </label>
            <label class="de-field">
              <span class="de-label">海外缓存 <span class="mono mute">(cache_size_remote)</span></span>
              <input
                v-model.number="engineForm.cacheSizeRemote"
                type="number"
                min="64"
                max="1048576"
                step="1024"
                class="mono"
              />
            </label>
          </template>
          <label class="de-field">
            <span class="de-label">乐观保活 TTL <span class="mono mute">(秒)</span></span>
            <input
              v-model.number="engineForm.lazyCacheTtl"
              type="number"
              min="0"
              max="604800"
              step="60"
              class="mono"
            />
          </label>
          <label v-if="isDualCore" class="de-field">
            <span class="de-label">审计保留 <span class="mono mute">(天)</span></span>
            <input
              v-model.number="engineForm.queryRetentionDays"
              type="number"
              min="1"
              max="30"
              step="1"
              class="mono"
            />
          </label>
        </div>

        <template v-if="isDualCore">
          <label class="de-switch-field">
            <div class="de-switch-meta">
              <span class="de-label">去广告拦截 <span class="mono mute">(geosite + AdGuard)</span></span>
              <span class="de-hint">前置拦截广告与追踪域名</span>
            </div>
            <input v-model="engineForm.adblockEnabled" type="checkbox" class="drawer-switch" role="switch" />
          </label>
          <label class="de-switch-field">
            <div class="de-switch-meta">
              <span class="de-label">CN IP 优选 <span class="mono mute">(tcp:443)</span></span>
              <span class="de-hint">自动探测国内最优边缘 IP</span>
            </div>
            <input v-model="engineForm.ipSelectorEnabled" type="checkbox" class="drawer-switch" role="switch" />
          </label>
          <label class="de-switch-field">
            <div class="de-switch-meta">
              <span class="de-label">未知域名自学习 <span class="mono mute">(learned_cn)</span></span>
              <span class="de-hint">验证 CN IPv4 后沉淀为国内域名</span>
            </div>
            <input v-model="engineForm.learnDomainEnabled" type="checkbox" class="drawer-switch" role="switch" />
          </label>
        </template>

        <div class="de-editor-foot">
          <span class="mute small">保存后更新 {{ engineYamlName }} 并自动校验重启生效</span>
          <button class="primary" :disabled="!!engineBusy" @click="doSaveEngineConfig()">
            {{ engineBusy === 'save' ? '保存中…' : '保存上游与缓存配置' }}
          </button>
        </div>
      </div>
    </section>

    <!-- 子页签 3：缓存预热包与维护 -->
    <section v-else class="mosdns-card is-panel de-drawer-section">
      <div class="de-drawer-form-stack">
        <div class="de-field">
          <span class="de-label">缓存预热场景包（点击切换启用项）</span>
          <div class="de-chips">
            <button
              v-for="pack in availablePacks"
              :key="pack.id"
              type="button"
              class="de-chip"
              :class="{ active: engineForm.warmupPacks.includes(pack.id) }"
              :title="pack.description || ''"
              @click="toggleWarmupPack(pack.id)"
            >
              <span>{{ packDisplayLabel(pack) }}</span>
              <span v-if="pack.domains?.length" class="de-chip-cnt mono">{{ pack.domains.length }}</span>
            </button>
          </div>
        </div>

        <label class="de-field">
          <span class="de-label">自定义预热域名（逗号或换行分隔）</span>
          <textarea
            v-model="engineForm.customWarmupText"
            rows="3"
            spellcheck="false"
            placeholder="example.com, api.example.org"
          />
        </label>

        <div class="de-editor-foot">
          <div class="de-actions">
            <button class="primary" :disabled="!!engineBusy" @click="doWarmupEngine">
              {{ engineBusy === 'warmup' ? '预热中…' : '立即预热选中包' }}
            </button>
            <button :disabled="!!engineBusy" @click="doSaveEngineConfig()">
              {{ engineBusy === 'save' ? '保存中…' : '保存预热配置' }}
            </button>
            <button
              v-if="engineRunning"
              class="danger"
              :disabled="!!engineBusy"
              @click="doFlushEngineCache"
            >
              {{ engineBusy === 'flush' ? '清理中…' : '清持久化缓存' }}
            </button>
          </div>
        </div>
      </div>
    </section>
  </div>

  <!-- 经典卡片模式（保留供 Dns.vue / Rules.vue 无缝复用） -->
  <section
    v-else-if="engine"
    class="mosdns-card"
    :class="props.variant === 'panel' ? 'is-panel' : 'card is-card'"
  >
    <div class="de-head">
      <div class="de-head-main">
        <div class="de-title-row">
          <span class="de-title">{{ engineTitleText }}</span>
          <span class="badge" :class="engineStatusBadge.cls">
            <span class="dot"></span>
            {{ engineStatusBadge.text }}
          </span>
        </div>
        <div class="de-meta">
          <span v-if="engineVersionLabel" class="de-pill mono">{{ engineVersionLabel }}</span>
          <span class="de-pill mono" :class="{ linked: isDualCore }">{{ enginePortsLabel }}</span>
          <span class="de-pill" :class="{ linked: engine.honk_linked }">{{ engineLinkLabel }}</span>
          <span v-if="engineMetricsLabel" class="de-pill mono linked">{{ engineMetricsLabel }}</span>
          <span class="de-pill mono">{{ engineDumpLabel }}</span>
        </div>
      </div>

      <div class="de-actions">
        <button
          v-if="!engine.enabled"
          class="primary"
          :disabled="!!engineBusy"
          @click="doEnableEngine"
        >
          {{ engineBusy === 'enable' ? '启用中…' : '启用引擎' }}
        </button>
        <button
          v-else
          class="danger"
          :disabled="!!engineBusy"
          @click="doDisableEngine"
        >
          {{ engineBusy === 'disable' ? '关闭中…' : '关闭引擎' }}
        </button>
        <button :disabled="!!engineBusy" @click="doWarmupEngine">
          {{ engineBusy === 'warmup' ? '预热中…' : '一键预热' }}
        </button>
        <button
          v-if="engineRunning"
          :disabled="!!engineBusy"
          @click="doFlushEngineCache"
        >
          {{ engineBusy === 'flush' ? '清理中…' : '清持久化缓存' }}
        </button>
        <button
          :class="{ 'de-toggle-active': showEngineConfig }"
          :disabled="!!engineBusy"
          @click="toggleEngineConfig"
        >
          {{ showEngineConfig ? '收起配置' : '配置引擎' }}
        </button>
      </div>
    </div>

    <!-- 双核解耦实时健康条（独立前置 OxiDNS :53 + 纯代理 honk-core） -->
    <div v-if="isDualCore && dualCore" class="de-dualcore-bar">
      <span class="de-dc-pill" :class="dualCore.dns_redirect_active ? 'ok' : 'warn'">
        <span class="dot"></span>
        nftables 劫持 :53 {{ dualCore.dns_redirect_active ? '生效' : '未启用' }}
      </span>
      <span
        v-if="projectionStats"
        class="de-dc-pill mono"
        :class="projectionStats.active ? 'ok' : 'warn'"
        :title="`监听 ${projectionStats.listen} · 种子域名 ${projectionStats.seeded_domains} · 错误 ${projectionStats.errors}`"
      >
        <span class="dot"></span>
        eBPF 投影桥 {{ projectionStats.active ? `已注入 ${projectionStats.injected_ips} IP` : '未连通' }}
      </span>
      <span v-if="dualCore.mux_warm_carriers > 0" class="de-dc-pill ok mono">
        <span class="dot"></span>
        Mux 热载体 {{ dualCore.mux_warm_carriers }} 路
      </span>
      <span class="de-dc-pill mono">{{ ipSelectorLabel }}</span>
      <span v-if="engine.metrics?.adblock_hits != null" class="de-dc-pill mono">
        广告拦截 {{ Number(engine.metrics.adblock_hits || 0).toLocaleString('en-US') }} 次
      </span>
      <span class="de-dc-pill mono">自学习 CN {{ dualCore.learned_cn_count || 0 }}</span>
    </div>

    <!-- CN IP 防污染状态条 -->
    <div v-if="!props.hideCnipBar" class="de-cnip-bar" :class="{ active: cnIpGuardActive }">
      <div class="de-cnip-main">
        <span class="badge" :class="cnIpGuardActive ? 'ok' : 'warn'">
          <span class="dot"></span>
          {{ cnIpGuardActive ? 'CN IP 防污染已激活' : '防污染未启用 / 缺少列表' }}
        </span>
        <span class="de-cnip-item mono">{{ cnIpEntryCountText }}</span>
        <span class="de-cnip-sep">·</span>
        <span class="de-cnip-item mono">回退阈值 {{ cnIpThresholdMs }}ms</span>
        <span class="de-cnip-sep">·</span>
        <span class="de-pill" :class="{ linked: cnIpAutoUpdateEnabled }">
          {{ cnIpAutoUpdateEnabled ? '每日 04:00 自动更新' : '自动更新已关闭' }}
        </span>
        <span v-if="cnIpModifiedText" class="de-cnip-time mono">
          更新于 {{ cnIpModifiedText }}
        </span>
      </div>
      <button
        type="button"
        class="de-cnip-btn"
        :disabled="!!engineBusy"
        @click="doUpdateCnIp"
      >
        {{ engineBusy === 'cnip' ? '更新中…' : '更新 CN IP' }}
      </button>
    </div>

    <div
      v-if="engineFeedback"
      class="alert"
      :class="{ ok: engineFeedback.type === 'ok' }"
      style="margin-top: 12px"
    >
      {{ engineFeedback.text }}
    </div>

    <div v-if="showEngineConfig" class="de-editor">
      <div class="de-upstreams-grid">
        <label class="de-field">
          <span class="de-label">国内上游（每行一个，并发竞速）</span>
          <textarea
            v-model="engineForm.cnUpstreamsText"
            rows="4"
            spellcheck="false"
            placeholder="223.5.5.5&#10;119.29.29.29"
          />
        </label>
        <label class="de-field">
          <span class="de-label">海外上游（每行一个，并发竞速，自动防回环）</span>
          <textarea
            v-model="engineForm.remoteUpstreamsText"
            rows="4"
            spellcheck="false"
            placeholder="https://1.1.1.1/dns-query&#10;https://8.8.8.8/dns-query"
          />
        </label>
      </div>

      <div class="de-num-grid">
        <label v-if="isDualCore" class="de-field">
          <span class="de-label">统一缓存容量 <span class="mono mute">(cache_size_main)</span></span>
          <input
            v-model.number="engineForm.cacheSizeMain"
            type="number"
            min="64"
            max="1048576"
            step="4096"
            class="mono"
          />
        </label>
        <template v-else>
          <label class="de-field">
            <span class="de-label">国内缓存条数 <span class="mono mute">(cache_size_cn)</span></span>
            <input
              v-model.number="engineForm.cacheSizeCn"
              type="number"
              min="64"
              max="1048576"
              step="1024"
              class="mono"
            />
          </label>
          <label class="de-field">
            <span class="de-label">海外缓存条数 <span class="mono mute">(cache_size_remote)</span></span>
            <input
              v-model.number="engineForm.cacheSizeRemote"
              type="number"
              min="64"
              max="1048576"
              step="1024"
              class="mono"
            />
          </label>
        </template>
        <label class="de-field">
          <span class="de-label">乐观保活 TTL 秒 <span class="mono mute">(lazy_cache_ttl)</span></span>
          <input
            v-model.number="engineForm.lazyCacheTtl"
            type="number"
            min="0"
            max="604800"
            step="60"
            class="mono"
          />
        </label>
        <label v-if="isDualCore" class="de-field">
          <span class="de-label">审计日志保留天数 <span class="mono mute">(1~30 天)</span></span>
          <input
            v-model.number="engineForm.queryRetentionDays"
            type="number"
            min="1"
            max="30"
            step="1"
            class="mono"
          />
        </label>
      </div>

      <!-- 双核前置特性开关 -->
      <div v-if="isDualCore" class="de-cnip-cfg-grid">
        <label class="de-switch-field">
          <div class="de-switch-meta">
            <span class="de-label">去广告拦截 <span class="mono mute">(geosite + AdGuard)</span></span>
            <span class="de-hint">前置拦截广告与追踪域名，支持白名单优先放行</span>
          </div>
          <input v-model="engineForm.adblockEnabled" type="checkbox" class="drawer-switch" role="switch" />
        </label>

        <label class="de-switch-field">
          <div class="de-switch-meta">
            <span class="de-label">CN IP 优选 <span class="mono mute">(tcp:443)</span></span>
            <span class="de-hint">SmartDNS 式对国内多 A 记录探测优选最低延迟边缘 IP</span>
          </div>
          <input v-model="engineForm.ipSelectorEnabled" type="checkbox" class="drawer-switch" role="switch" />
        </label>

        <label class="de-switch-field">
          <div class="de-switch-meta">
            <span class="de-label">未知域名自学习 <span class="mono mute">(learned_cn)</span></span>
            <span class="de-hint">验证返回中国 IPv4 后自动沉淀，下次直走国内路径</span>
          </div>
          <input v-model="engineForm.learnDomainEnabled" type="checkbox" class="drawer-switch" role="switch" />
        </label>

        <label class="de-switch-field">
          <div class="de-switch-meta">
            <span class="de-label">过滤 AAAA / HTTPS 记录</span>
            <span class="de-hint">返回 NODATA，避免纯 IPv4 环境下双栈回退抖动</span>
          </div>
          <input v-model="engineForm.blockAaaaHttps" type="checkbox" class="drawer-switch" role="switch" />
        </label>

        <label class="de-switch-field">
          <div class="de-switch-meta">
            <span class="de-label">SQLite 查询审计 <span class="mono mute">(query.db)</span></span>
            <span class="de-hint">记录客户端查询、拦截统计与热启动 eBPF 种子</span>
          </div>
          <input v-model="engineForm.queryRecorderEnabled" type="checkbox" class="drawer-switch" role="switch" />
        </label>
      </div>

      <!-- CN IP 防污染配置 -->
      <div class="de-cnip-cfg-grid">
        <label class="de-switch-field">
          <div class="de-switch-meta">
            <span class="de-label">CN IP 防污染开关 <span class="mono mute">(cn_ip_guard)</span></span>
            <span class="de-hint">校验国内上游返回结果，非中国 IPv4 自动回退海外 DoH</span>
          </div>
          <input v-model="engineForm.cnIpGuard" type="checkbox" class="drawer-switch" role="switch" />
        </label>

        <label class="de-field">
          <span class="de-label">CN 校验回退阈值 ms <span class="mono mute">(30~3000)</span></span>
          <input
            v-model.number="engineForm.cnFallbackThresholdMs"
            type="number"
            min="30"
            max="3000"
            step="10"
            class="mono"
          />
        </label>

        <label class="de-switch-field">
          <div class="de-switch-meta">
            <span class="de-label">每日自动更新 CN IP <span class="mono mute">(cn_ip_auto_update)</span></span>
            <span class="de-hint">每日 04:00 校检 SHA256 并自动更新路由段</span>
          </div>
          <input v-model="engineForm.cnIpAutoUpdate" type="checkbox" class="drawer-switch" role="switch" />
        </label>
      </div>

      <div class="de-warmup-block">
        <div class="de-field">
          <span class="de-label">预热场景包</span>
          <div class="de-chips">
            <button
              v-for="pack in engine.available_packs || []"
              :key="pack.id"
              type="button"
              class="de-chip"
              :class="{ active: engineForm.warmupPacks.includes(pack.id) }"
              :title="pack.description || ''"
              @click="toggleWarmupPack(pack.id)"
            >
              <span>{{ packDisplayLabel(pack) }}</span>
              <span v-if="pack.domains?.length" class="de-chip-cnt mono">{{ pack.domains.length }}</span>
            </button>
          </div>
        </div>

        <label class="de-field">
          <span class="de-label">自定义预热域名（逗号或换行分隔）</span>
          <textarea
            v-model="engineForm.customWarmupText"
            rows="2"
            spellcheck="false"
            placeholder="example.com, api.example.org"
          />
        </label>
      </div>

      <div class="de-editor-foot">
        <span class="mute small">保存后将更新 {{ engineYamlName }}，若引擎运行中会自动校验并重启生效</span>
        <button class="primary" :disabled="!!engineBusy" @click="doSaveEngineConfig">
          {{ engineBusy === 'save' ? '保存中…' : '保存配置并生效' }}
        </button>
      </div>
    </div>
  </section>

  <section
    v-else-if="engineUnavailable"
    class="mosdns-card is-unavailable"
    :class="props.variant === 'panel' ? 'is-panel' : 'card is-card'"
  >
    <div class="de-unavail-row">
      <div class="de-title-row">
        <span class="de-title">DNS 后端引擎</span>
        <span class="badge">暂不可用</span>
      </div>
      <span class="mute small">{{ engineUnavailableMsg }}</span>
    </div>
  </section>
</template>

<style scoped>
.mosdns-card.is-card {
  margin-bottom: 14px;
}

.mosdns-card.is-panel {
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
  border-radius: 12px;
  padding: 16px 20px;
  box-shadow: var(--card-shadow);
}

.mosdns-card.is-unavailable {
  padding: 12px 18px;
}

.de-unavail-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.de-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}

.de-head-main {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.de-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.de-title {
  font-size: var(--fs-md);
  font-weight: 650;
  color: var(--ink);
}

.de-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.de-pill {
  display: inline-flex;
  align-items: center;
  font-size: var(--fs-xs);
  line-height: 1.3;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
  white-space: nowrap;
}

.de-pill.linked {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 35%, transparent);
  background: color-mix(in srgb, var(--ok) 10%, transparent);
}

.de-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.de-toggle-active {
  border-color: color-mix(in srgb, var(--accent) 55%, var(--line));
  background: var(--accent-wash);
  color: var(--ink);
}

/* 双核解耦实时健康条 */
.de-dualcore-bar {
  margin-top: 10px;
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.de-dc-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: var(--fs-xs);
  line-height: 1.3;
  padding: 3px 9px;
  border-radius: 999px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
  white-space: nowrap;
}

.de-dc-pill .dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ink-3);
}

.de-dc-pill.ok {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 32%, var(--line-soft));
  background: color-mix(in srgb, var(--ok) 8%, var(--sunk));
}

.de-dc-pill.ok .dot {
  background: var(--ok);
}

.de-dc-pill.warn {
  color: var(--warn);
  border-color: color-mix(in srgb, var(--warn) 35%, var(--line-soft));
  background: color-mix(in srgb, var(--warn) 8%, var(--sunk));
}

.de-dc-pill.warn .dot {
  background: var(--warn);
}

/* CN IP 防污染状态条 */
.de-cnip-bar {
  margin-top: 12px;
  padding: 9px 12px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px 14px;
  flex-wrap: wrap;
}

.de-cnip-bar.active {
  border-color: color-mix(in srgb, var(--ok) 30%, var(--line-soft));
  background: color-mix(in srgb, var(--ok) 5%, var(--sunk));
}

.de-cnip-main {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
}

.de-cnip-item {
  font-size: var(--fs-sm);
  color: var(--ink-2);
}

.de-cnip-sep {
  color: var(--ink-3);
  font-size: var(--fs-sm);
}

.de-cnip-time {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.de-cnip-btn {
  padding: 4px 11px;
  font-size: var(--fs-sm);
  white-space: nowrap;
  flex-shrink: 0;
}

.de-editor {
  margin-top: 14px;
  padding-top: 14px;
  border-top: 1px solid var(--line-soft);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.de-upstreams-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.de-num-grid,
.de-cnip-cfg-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  align-items: stretch;
}

.de-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.de-label {
  font-size: var(--fs-sm);
  font-weight: 500;
  color: var(--ink-2);
}

.de-hint {
  font-size: var(--fs-xs);
  color: var(--ink-3);
  line-height: 1.4;
}

.de-switch-field {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 11px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  cursor: pointer;
}

.de-switch-meta {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}

.de-checkbox {
  width: 17px;
  height: 17px;
  flex: 0 0 auto;
  accent-color: var(--accent);
  cursor: pointer;
}

.de-warmup-block {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.de-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 7px;
}

.de-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: var(--fs-sm);
  color: var(--ink-2);
  background: var(--subtle-fill);
  border: 1px solid var(--line);
}

.de-chip:hover:not(:disabled) {
  background: var(--subtle-hover);
  color: var(--ink);
}

.de-chip.active {
  background: var(--accent-wash);
  border-color: var(--accent);
  color: var(--ink);
  font-weight: 600;
}

.de-chip-cnt {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.de-chip.active .de-chip-cnt {
  color: var(--accent);
}

.de-editor-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding-top: 4px;
}

.small {
  font-size: var(--fs-sm);
  margin: 0;
}

/* ---------- 抽屉专用模式样式（统一 460px 悬浮抽屉与全局 12px 卡片/12.5px 控件体系） ---------- */
.mosdns-drawer-shell {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.mosdns-drawer-shell .de-head {
  gap: 10px;
}

.mosdns-drawer-shell .de-title {
  font-size: var(--fs-base);
  font-weight: 600;
}

.mosdns-drawer-shell .de-meta {
  gap: 6px;
  margin-top: 4px;
}

.mosdns-drawer-shell .de-pill {
  font-size: var(--fs-xs);
  padding: 2px 8px;
  border-radius: 6px;
}

.mosdns-drawer-shell .de-actions {
  gap: 8px;
}

.mosdns-drawer-shell button:not(.de-subtab):not(.de-chip) {
  padding: 6px 12px;
  font-size: var(--fs-sm);
  line-height: 1.4;
  border-radius: 8px;
  min-height: 32px;
}

.mosdns-drawer-shell input:not([type="checkbox"]),
.mosdns-drawer-shell textarea,
.mosdns-drawer-shell select {
  padding: 7px 10px;
  font-size: var(--fs-sm);
  border-radius: 8px;
}

.mosdns-drawer-shell textarea {
  line-height: 1.5;
}

.mosdns-drawer-shell .de-field {
  gap: 6px;
}

.mosdns-drawer-shell .de-label {
  font-size: var(--fs-sm);
  font-weight: 550;
}

.mosdns-drawer-shell .de-hint {
  font-size: var(--fs-sm);
  line-height: 1.45;
  margin: 0;
}

.mosdns-drawer-shell .de-switch-field {
  padding: 10px 12px;
  gap: 10px;
  border-radius: 8px;
}

.mosdns-drawer-shell .de-switch-meta {
  gap: 3px;
}

.mosdns-drawer-shell .de-checkbox {
  width: 16px;
  height: 16px;
}

.mosdns-drawer-shell .de-chips {
  gap: 6px;
}

.mosdns-drawer-shell .de-chip {
  padding: 4px 10px;
  font-size: var(--fs-sm);
  gap: 5px;
}

.mosdns-drawer-shell .de-chip-cnt {
  font-size: var(--fs-xs);
}

.mosdns-drawer-shell .de-editor-foot {
  gap: 10px;
  padding-top: 4px;
}

.mosdns-drawer-shell .small {
  font-size: var(--fs-sm);
}

.de-drawer-head-card {
  padding: 12px !important;
  border-radius: 8px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: none;
}

.de-drawer-section {
  padding: 12px !important;
  border-radius: 8px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: none;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.de-subtabs {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 2px;
  padding: 2px;
  border-radius: 7px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
}

.de-subtab {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  height: 26px;
  min-height: 26px;
  padding: 0 8px;
  border-radius: 5px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--ink-2);
  font-size: 12px;
  line-height: 1;
  font-weight: 500;
  white-space: nowrap;
  min-width: 0;
  cursor: pointer;
  transition: background 0.14s, color 0.14s, border-color 0.14s, box-shadow 0.14s;
}

.de-subtab:hover:not(.active) {
  color: var(--ink);
}

.de-subtab.active {
  background: var(--card-bg);
  border-color: var(--line-soft);
  color: var(--ink);
  font-weight: 600;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.08);
}

.de-subtab-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
}

.de-subtab-dot.ok { background: var(--ok); }
.de-subtab-dot.warn { background: var(--warn); }

.de-subtab-cnt {
  font-size: var(--fs-2xs);
  padding: 0 5px;
  line-height: 1.35;
  border-radius: 999px;
  background: var(--accent-wash);
  color: var(--accent);
  flex-shrink: 0;
}

.de-cnip-hero {
  border-radius: 6px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.de-cnip-hero.active {
  border-color: var(--line-soft);
  background: var(--sunk);
}

.de-cnip-hero-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.de-cnip-hero-meta {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  flex: 1 1 180px;
}

.de-section-title {
  font-size: var(--fs-base);
  font-weight: 600;
  color: var(--ink);
}

.de-cnip-hero-acts {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.de-ghost-btn {
  padding: 6px 12px;
  font-size: var(--fs-sm);
  color: var(--ink-2);
}

.de-cnip-stats {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.de-cnip-stat {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
}

.de-cnip-stat .k {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.de-cnip-stat .v {
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--ink);
}

.de-drawer-form-stack {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.de-drawer-num-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
}

@media (max-width: 768px) {
  .de-drawer-num-grid,
  .de-cnip-stats {
    grid-template-columns: 1fr;
  }

  .de-subtabs {
    grid-template-columns: 1fr;
  }

  .de-head {
    flex-direction: column;
    align-items: stretch;
  }

  .de-actions {
    width: 100%;
  }

  .de-actions button {
    flex: 1 1 auto;
    min-height: 38px;
    white-space: nowrap;
  }

  .de-cnip-bar {
    flex-direction: column;
    align-items: stretch;
  }

  .de-cnip-btn {
    width: 100%;
    min-height: 36px;
  }

  .de-upstreams-grid,
  .de-num-grid,
  .de-cnip-cfg-grid {
    grid-template-columns: 1fr;
  }

  .de-editor-foot {
    flex-direction: column;
    align-items: stretch;
  }

  .de-editor-foot button {
    width: 100%;
    min-height: 40px;
  }
}

.mosdns-drawer-shell .de-cnip-hero,
.mosdns-drawer-shell .de-cnip-hero.active { padding: 0; border: 0; border-radius: 0; background: transparent; }
.mosdns-drawer-shell .de-cnip-hero-acts { width: 100%; padding-top: 12px; border-top: 1px solid var(--line-soft); }
.mosdns-drawer-shell .de-switch-field { padding: 10px 0; background: transparent; border: 0; border-radius: 0; }
</style>
