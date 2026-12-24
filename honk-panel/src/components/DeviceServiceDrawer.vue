<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import ServiceIcon from './ServiceIcon.vue'
import { granularServices } from '../serviceRouting'
import { computeAppOccupancy, shouldShowIpMeta } from '../appTelemetry'

const props = defineProps({
  open: { type: Boolean, default: false },
  device: { type: Object, default: null },
  wave: { type: Object, default: null },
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
  'clear-all-services',
  'remove-device',
])

const CATEGORY_TABS = [
  { key: 'media', label: '流媒体' },
  { key: 'ai', label: 'AI 服务' },
  { key: 'social', label: '社交' },
  { key: 'dev', label: '开发' },
]

const activeGroup = ref('media')
const batchOutbound = ref(props.defaultProxyOutbound || 'Proxy')

// 原地编辑设备备注名
const editingName = ref(false)
const nameDraft = ref('')
const nameInputRef = ref(null)

watch(
  () => props.defaultProxyOutbound,
  (val) => {
    if (val && !props.serviceOptions.some((o) => o.value === batchOutbound.value)) {
      batchOutbound.value = val
    }
  }
)

watch(
  [() => props.open, () => props.device?.id],
  ([isOpen, nextId], [prevOpen, prevId]) => {
    if (!isOpen) {
      editingName.value = false
      return
    }
    if (!prevOpen || nextId !== prevId) {
      editingName.value = false
      batchOutbound.value = props.defaultProxyOutbound || 'Proxy'
      // 仅在首次打开或切换到另一台设备时定位分类，实时连接轮询与保存规则绝不重置当前页签
      const svcs = props.device?.services || {}
      const firstHit = CATEGORY_TABS.find((t) =>
        granularServices.some((s) => s.group === t.key && svcs[s.key] && svcs[s.key] !== 'none')
      )
      activeGroup.value = firstHit ? firstHit.key : 'media'
    }
  },
  { immediate: true }
)

const groupLabelMap = Object.fromEntries(CATEGORY_TABS.map((t) => [t.key, t.label]))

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

const activeGroupServices = computed(() =>
  granularServices.filter((s) => s.group === activeGroup.value)
)

const activeGroupConfiguredCount = computed(() => {
  const svcs = props.device?.services || {}
  return activeGroupServices.value.filter((s) => svcs[s.key] && svcs[s.key] !== 'none').length
})

const hasAnyRule = computed(() => {
  if (!props.device) return false
  return Boolean(
    configuredServices.value.length > 0 ||
      (props.device.base && props.device.base !== 'none')
  )
})

function formatUnknownOutbound(val) {
  const raw = String(val || '').trim()
  if (!raw || raw === 'none') return '跟随默认'
  if (raw === 'direct') return '直连'
  if (raw === 'block') return '拦截'
  if (raw === 'Proxy' || raw === props.defaultProxyOutbound) return '代理池'
  if (raw.startsWith('G_')) return raw.slice(2)
  return raw
}

function hasOption(options, val) {
  if (!val || val === 'none') return true
  return (options || []).some((o) => o.value === val)
}

function groupCount(groupKey) {
  const svcs = props.device?.services || {}
  const all = granularServices.filter((s) => s.group === groupKey)
  const active = all.filter((s) => svcs[s.key] && svcs[s.key] !== 'none').length
  return { active, total: all.length }
}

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

function applyBatchToGroup() {
  if (!props.device || !batchOutbound.value) return
  const keys = activeGroupServices.value.map((s) => s.key)
  emit('set-group', {
    device: props.device,
    groupKey: activeGroup.value,
    groupLabel: groupLabelMap[activeGroup.value] || '',
    serviceKeys: keys,
    outbound: batchOutbound.value,
  })
}

function clearCurrentGroup() {
  if (!props.device) return
  const keys = activeGroupServices.value.map((s) => s.key)
  emit('set-group', {
    device: props.device,
    groupKey: activeGroup.value,
    groupLabel: groupLabelMap[activeGroup.value] || '',
    serviceKeys: keys,
    outbound: 'none',
  })
}

function clearAllConfiguredServices() {
  if (!props.device || !configuredServices.value.length) return
  const keys = configuredServices.value.map((s) => s.key)
  emit('clear-all-services', { device: props.device, serviceKeys: keys })
}

const appOccupancy = computed(() =>
  computeAppOccupancy(props.device?.apps || [], { maxLegend: 5 }),
)

function formatAppBytes(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GB`
  if (n >= 1048576) return `${(n / 1048576).toFixed(n >= 104857600 ? 0 : 1)} MB`
  if (n >= 1024) return `${(n / 1024).toFixed(n >= 102400 ? 0 : 1)} KB`
  return `${Math.round(n)} B`
}

function formatSingleAppTag(app) {
  if (Number(app?.active_conns) > 0) return { text: '运行中', cls: 'live' }
  if (app?.outbound === 'proxy') return { text: '代理', cls: 'proxy' }
  if (app?.outbound === 'direct') return { text: '直连', cls: 'direct' }
  if (app?.outbound === 'mixed') return { text: '混合', cls: 'mixed' }
  return { text: 'DNS', cls: 'dns' }
}

function formatOccRowMetric(app) {
  const pct = Math.round(Number(app?.pct) || 0)
  if (Number(app?.bytes) > 0) return `${formatAppBytes(app.bytes)} · ${pct}%`
  return `${pct}%`
}

function handleKeydown(e) {
  if (e.key === 'Escape' && props.open) {
    if (editingName.value) {
      cancelRename()
    } else {
      emit('close')
    }
  }
}

onMounted(() => {
  if (typeof window !== 'undefined') window.addEventListener('keydown', handleKeydown)
})

onBeforeUnmount(() => {
  if (typeof window !== 'undefined') window.removeEventListener('keydown', handleKeydown)
})
</script>

<template>
  <div v-if="open && device" class="dsd-backdrop" @click="$emit('close')"></div>
  <transition name="dsd-slide">
    <aside
      v-if="open && device"
      class="dsd-drawer"
      role="dialog"
      aria-modal="true"
      aria-label="设备细分分流配置"
    >
      <!-- 抽屉顶栏 -->
      <header class="dsd-head">
        <div class="dsd-head-main">
          <div class="dsd-name-row">
            <template v-if="editingName">
              <input
                ref="nameInputRef"
                v-model="nameDraft"
                class="dsd-name-input"
                maxlength="32"
                placeholder="输入设备备注名，留空恢复 IP"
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
                <svg class="dsd-edit-ico" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M12 20h9" />
                  <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
                </svg>
              </button>
            </template>
            <span class="dsd-status-pill" :class="device.online ? 'on' : 'off'">
              <i class="dot"></i>
              {{ device.online ? '在线' : '离线' }}
            </span>
          </div>

          <div class="dsd-meta mono">
            <span v-if="shouldShowIpMeta(device.label, device.ip)">{{ device.ip }}</span>
            <span v-if="shouldShowIpMeta(device.label, device.ip) && device.mac" class="sep">·</span>
            <span v-if="device.mac">{{ device.mac }}</span>
            <span v-else-if="device.kind === 'ip'" class="tag">按 IP 匹配</span>
            <template v-if="device.stats && device.stats.conns > 0">
              <span class="sep">·</span>
              <span class="live-chip">{{ device.stats.conns }} 连接 · {{ device.stats.totalLabel }}</span>
            </template>
          </div>
        </div>

        <button
          type="button"
          class="dsd-close"
          title="关闭"
          aria-label="关闭抽屉"
          @click="$emit('close')"
        >
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M18 6L6 18M6 6l12 12" />
          </svg>
        </button>
      </header>

      <!-- 抽屉正文 -->
      <div class="dsd-body">
        <div
          v-if="busy"
          class="dsd-banner saving"
          role="status"
        >
          正在保存并应用分流规则…
        </div>
        <div
          v-else-if="statusMsg"
          class="dsd-banner"
          :class="statusKind === 'bad' ? 'bad' : 'ok'"
          role="status"
        >
          {{ statusMsg }}
        </div>

        <!-- 1. 实时流量与默认出口 -->
        <section class="dsd-card">
          <div class="dsd-card-head">
            <div class="dsd-head-title-row">
              <h3>实时流量 & 默认出口</h3>
              <span class="dsd-rate-badge mono" :class="{ active: wave?.active }">
                <template v-if="wave?.drawerBars">
                  <span style="color: #3b82f6">↑ {{ wave.upRateCompact }}</span>
                  <span style="opacity: 0.45; margin: 0 4px">/</span>
                  <span style="color: #22c55e">↓ {{ wave.downRateCompact }}</span>
                </template>
                <template v-else>{{ wave?.rateLabel || '空闲' }}</template>
              </span>
            </div>
            <span class="dsd-hint mono">
              <template v-if="device.stats && (device.stats.totalBytes > 0 || device.stats.conns > 0)">
                ↑{{ device.stats.upCompact || device.stats.upLabel }} ↓{{ device.stats.downCompact || device.stats.downLabel }} · {{ device.stats.conns }} 连接
              </template>
              <template v-else>未单独指定平台的流量走向</template>
            </span>
          </div>

          <div class="dsd-wave-wrap">
            <svg v-if="wave?.drawerBars?.length" class="dsd-wave-svg" viewBox="0 0 320 44" preserveAspectRatio="none" aria-hidden="true">
              <template v-for="(bar, bi) in wave.drawerBars" :key="bi">
                <rect :x="bar.x" :y="bar.yUp" :width="bar.w" :height="bar.hUp" rx="1.1" fill="#3b82f6" :opacity="bar.upActive ? 0.95 : 0.28" />
                <rect :x="bar.x" :y="bar.yDown" :width="bar.w" :height="bar.hDown" rx="1.1" fill="#22c55e" :opacity="bar.downActive ? 0.95 : 0.25" />
              </template>
            </svg>
            <svg v-else class="dsd-wave-svg" viewBox="0 0 320 42" preserveAspectRatio="none" aria-hidden="true">
              <defs>
                <linearGradient id="dsd-wf-grad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stop-color="currentColor" stop-opacity="0.32" />
                  <stop offset="100%" stop-color="currentColor" stop-opacity="0.02" />
                </linearGradient>
              </defs>
              <line x1="0" y1="21" x2="320" y2="21" class="wf-grid" />
              <path
                :d="wave?.drawerAreaPath || 'M 0 38 L 320 38 L 320 42 L 0 42 Z'"
                fill="url(#dsd-wf-grad)"
                :class="wave?.active ? 'wf-area active' : 'wf-area'"
              />
              <path
                :d="wave?.drawerLinePath || 'M 0 38 L 320 38'"
                fill="none"
                :class="wave?.active ? 'wf-line active' : 'wf-line'"
              />
            </svg>
          </div>

          <div class="dsd-base-row">
            <span class="dsd-base-lbl">基础默认流量</span>
            <select
              :key="`base-${device.id}-${syncVersion}`"
              class="dsd-select full"
              :value="device.base || 'none'"
              :disabled="!!busy"
              aria-label="基础默认流量"
              @change="onServiceChange('base', $event.target.value)"
            >
              <option v-for="opt in baseOptions" :key="opt.value" :value="opt.value">
                {{ opt.label }}
              </option>
              <option
                v-if="device.base && !hasOption(baseOptions, device.base)"
                :value="device.base"
              >
                {{ formatUnknownOutbound(device.base) }}
              </option>
            </select>
          </div>
        </section>

        <!-- 2. 已配置平台（置顶高亮） -->
        <section v-if="configuredServices.length" class="dsd-card pinned-card">
          <div class="dsd-card-head">
            <div class="dsd-head-title-row">
              <h3>已配置平台</h3>
              <span class="dsd-count mono">{{ configuredServices.length }}</span>
            </div>
            <button
              v-if="configuredServices.length >= 2"
              type="button"
              class="dsd-link-btn danger"
              :disabled="!!busy"
              @click="clearAllConfiguredServices"
            >
              清空细分
            </button>
          </div>

          <div class="dsd-pinned-list">
            <div v-for="item in configuredServices" :key="item.key" class="dsd-svc-row active">
              <div class="dsd-svc-left">
                <ServiceIcon :name="item.key" :size="18" />
                <span class="dsd-svc-name">{{ item.shortName || item.name }}</span>
                <span class="dsd-svc-grp">{{ item.groupLabel }}</span>
              </div>
              <div class="dsd-svc-right">
                <select
                  class="dsd-select sm"
                  :value="item.outbound"
                  :disabled="!!busy"
                  :aria-label="`${item.name} 出口`"
                  @change="onServiceChange(item.key, $event.target.value)"
                >
                  <option value="none">跟随默认</option>
                  <option v-for="opt in serviceOptions" :key="opt.value" :value="opt.value">
                    {{ opt.label }}
                  </option>
                  <option
                    v-if="!hasOption(serviceOptions, item.outbound)"
                    :value="item.outbound"
                  >
                    {{ formatUnknownOutbound(item.outbound) }}
                  </option>
                </select>
                <button
                  type="button"
                  class="dsd-clear-one"
                  title="恢复跟随默认"
                  :disabled="!!busy"
                  @click="onServiceChange(item.key, 'none')"
                >
                  ×
                </button>
              </div>
            </div>
          </div>
        </section>

        <!-- 2.5 实时应用占用 -->
        <section v-if="appOccupancy.items.length" class="dsd-card">
          <div class="dsd-card-head">
            <div class="dsd-head-title-row">
              <h3>实时应用占用</h3>
              <span class="dsd-count mono">{{ appOccupancy.items.length }}</span>
            </div>
            <span v-if="device.ja4_count > 0" class="dsd-hint mono">{{ device.ja4_count }} 个 JA4 指纹</span>
          </div>

          <div class="dsd-occ-list">
            <div
              v-for="app in appOccupancy.items"
              :key="app.app_id"
              class="dsd-occ-row"
              :class="{ live: Number(app.active_conns) > 0, idle: !(Number(app.active_conns) > 0) }"
            >
              <div
                class="dsd-occ-fill"
                :style="{ width: `${Math.max(Number(app.pct) || 0, 0)}%` }"
                aria-hidden="true"
              ></div>
              <div class="dsd-occ-top">
                <div class="dsd-occ-left">
                  <span class="dsd-occ-ico">
                    <ServiceIcon v-if="app.icon_key" :name="app.icon_key" :size="16" />
                    <span v-else class="dsd-app-dot" :style="{ background: app.color }"></span>
                  </span>
                  <span v-if="Number(app.active_conns) > 0" class="dsd-eq" aria-hidden="true">
                    <i></i>
                    <i></i>
                    <i></i>
                  </span>
                  <span class="dsd-svc-name">{{ app.app_name }}</span>
                  <span class="dsd-app-tag" :class="formatSingleAppTag(app).cls">
                    {{ formatSingleAppTag(app).text }}
                  </span>
                </div>
                <div class="dsd-occ-right">
                  <span class="dsd-occ-metric mono">{{ formatOccRowMetric(app) }}</span>
                  <select
                    v-if="app.service_key"
                    class="dsd-select occ-sel"
                    :value="device.services?.[app.service_key] || 'none'"
                    :disabled="!!busy"
                    :aria-label="`${app.app_name} 出口`"
                    @change="onServiceChange(app.service_key, $event.target.value)"
                  >
                    <option value="none">跟随默认</option>
                    <option v-for="opt in serviceOptions" :key="opt.value" :value="opt.value">
                      {{ opt.label }}
                    </option>
                  </select>
                  <span v-else class="dsd-occ-auto mono">自动跟随</span>
                </div>
              </div>
              <div
                v-if="app.ja4_samples?.length || app.sample_domains?.length"
                class="dsd-occ-sub mono"
                :title="[app.ja4_samples?.[0] ? `JA4 ${app.ja4_samples[0]}` : '', ...(app.sample_domains || [])].filter(Boolean).join(' · ')"
              >
                <template v-if="app.sample_domains?.length">{{ app.sample_domains.join(' · ') }}</template>
                <template v-if="app.sample_domains?.length && app.ja4_samples?.length"> · </template>
                <template v-if="app.ja4_samples?.length">JA4 {{ app.ja4_samples[0].slice(0, 14) }}…</template>
              </div>
            </div>
          </div>
        </section>

        <!-- 3. 按分类配置 + 整组一键指派 -->
        <section class="dsd-card">
          <div class="dsd-card-head">
            <h3>按分类指定平台出口</h3>
          </div>

          <div class="dsd-tabs" role="tablist">
            <button
              v-for="t in CATEGORY_TABS"
              :key="t.key"
              type="button"
              role="tab"
              class="dsd-tab"
              :class="{ active: activeGroup === t.key, 'has-val': groupCount(t.key).active > 0 }"
              :aria-selected="activeGroup === t.key"
              @click="activeGroup = t.key"
            >
              <span>{{ t.label }}</span>
              <span class="dsd-tab-num mono">
                {{ groupCount(t.key).active > 0 ? `${groupCount(t.key).active}/${groupCount(t.key).total}` : groupCount(t.key).total }}
              </span>
            </button>
          </div>

          <!-- 整组一键指派条 -->
          <div class="dsd-batch-bar">
            <span class="dsd-batch-lbl">整组指派</span>
            <select
              v-model="batchOutbound"
              class="dsd-select sm batch-sel"
              :disabled="!!busy"
              aria-label="整组目标出口"
            >
              <option v-for="opt in serviceOptions" :key="opt.value" :value="opt.value">
                {{ opt.label }}
              </option>
            </select>
            <button
              type="button"
              class="dsd-batch-btn"
              :disabled="!!busy || !batchOutbound"
              @click="applyBatchToGroup"
            >
              应用本组
            </button>
            <button
              v-if="activeGroupConfiguredCount > 0"
              type="button"
              class="dsd-batch-btn subtle"
              :disabled="!!busy"
              @click="clearCurrentGroup"
            >
              清空本组
            </button>
          </div>

          <!-- 当前分类服务网格（2列紧凑卡片） -->
          <div class="dsd-svc-grid">
            <div
              v-for="svc in activeGroupServices"
              :key="svc.key"
              class="dsd-svc-tile"
              :class="{ active: device.services?.[svc.key] && device.services[svc.key] !== 'none' }"
            >
              <div class="dsd-tile-top">
                <ServiceIcon :name="svc.key" :size="16" />
                <span class="dsd-svc-name">{{ svc.shortName || svc.name }}</span>
              </div>
              <select
                :key="`svc-${device.id}-${svc.key}-${syncVersion}`"
                class="dsd-select tile-sel"
                :value="device.services?.[svc.key] || 'none'"
                :disabled="!!busy"
                :aria-label="`${svc.name} 出口`"
                @change="onServiceChange(svc.key, $event.target.value)"
              >
                <option value="none">跟随默认</option>
                <option v-for="opt in serviceOptions" :key="opt.value" :value="opt.value">
                  {{ opt.label }}
                </option>
                <option
                  v-if="device.services?.[svc.key] && !hasOption(serviceOptions, device.services[svc.key])"
                  :value="device.services[svc.key]"
                >
                  {{ formatUnknownOutbound(device.services[svc.key]) }}
                </option>
              </select>
            </div>
          </div>
        </section>

        <!-- 底部移除操作 -->
        <div v-if="hasAnyRule" class="dsd-danger-foot">
          <button
            type="button"
            class="dsd-remove-btn"
            :disabled="!!busy"
            @click="$emit('remove-device', device.id)"
          >
            清除此设备全部专属规则
          </button>
        </div>
      </div>
    </aside>
  </transition>
</template>

<style scoped>
.mono {
  font-family: var(--mono);
  font-variant-numeric: tabular-nums;
}

.dsd-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(8, 10, 12, 0.48);
  backdrop-filter: blur(2px);
  z-index: 940;
}

.dsd-drawer {
  position: fixed;
  top: 12px;
  right: 12px;
  bottom: 12px;
  width: 520px;
  max-width: calc(100vw - 24px);
  z-index: 950;
  display: flex;
  flex-direction: column;
  background: var(--panel-solid);
  border: 1px solid var(--line-soft);
  border-radius: 15px;
  box-shadow: var(--shadow-elevated);
  overflow: hidden;
}

.dsd-head {
  flex: 0 0 auto;
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 16px 18px;
  border-bottom: 1px solid var(--line-soft);
  background: var(--panel-solid);
}

.dsd-head-main {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.dsd-name-row {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}

.dsd-name-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 6px 2px 0;
  border: 0;
  background: transparent;
  color: var(--ink);
  cursor: pointer;
  max-width: 100%;
  min-width: 0;
}

.dsd-name-btn:hover .dsd-edit-ico {
  opacity: 1;
  color: var(--accent);
}

.dsd-title {
  font-size: var(--fs-lg);
  font-weight: 700;
  line-height: 1.3;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dsd-edit-ico {
  flex: 0 0 auto;
  color: var(--ink-3);
  opacity: 0.55;
  transition: opacity 0.14s ease, color 0.14s ease;
}

.dsd-name-input {
  width: 240px;
  max-width: 100%;
  padding: 4px 10px;
  border-radius: 8px;
  border: 1px solid var(--accent);
  background: var(--input-bg);
  color: var(--ink);
  font-size: var(--fs-md);
  font-weight: 600;
  outline: none;
}

.dsd-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 1px 8px;
  border-radius: 999px;
  font-size: var(--fs-2xs);
  font-weight: 600;
}

.dsd-status-pill .dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
}

.dsd-status-pill.on {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 12%, transparent);
  border: 1px solid color-mix(in srgb, var(--ok) 28%, transparent);
}

.dsd-status-pill.on .dot {
  background: var(--ok);
}

.dsd-status-pill.off {
  color: var(--ink-3);
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
}

.dsd-status-pill.off .dot {
  background: var(--ink-3);
}

.dsd-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.dsd-meta .sep {
  opacity: 0.45;
}

.dsd-meta .tag {
  padding: 0 6px;
  border-radius: 4px;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
}

.dsd-meta .live-chip {
  color: var(--accent);
  font-weight: 600;
}

.dsd-close {
  flex: 0 0 auto;
  width: 28px;
  height: 28px;
  padding: 0;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--btn-bg);
  color: var(--ink-2);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}

.dsd-close:hover {
  background: var(--btn-hover);
  color: var(--ink);
  border-color: color-mix(in srgb, var(--accent) 45%, var(--line));
}

.dsd-body {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 14px 16px 32px;
  background: var(--ground);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.dsd-banner {
  padding: 9px 12px;
  border-radius: 10px;
  font-size: var(--fs-xs);
  font-weight: 600;
  line-height: 1.4;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  color: var(--ink);
}

.dsd-banner.saving {
  border-color: color-mix(in srgb, var(--accent) 42%, var(--line-soft));
  background: color-mix(in srgb, var(--accent) 10%, var(--card-bg));
  color: var(--accent);
}

.dsd-banner.ok {
  border-color: color-mix(in srgb, var(--ok) 42%, var(--line-soft));
  background: color-mix(in srgb, var(--ok) 10%, var(--card-bg));
  color: var(--ok);
}

.dsd-banner.bad {
  border-color: color-mix(in srgb, var(--bad) 45%, var(--line-soft));
  background: color-mix(in srgb, var(--bad) 10%, var(--card-bg));
  color: var(--bad);
}

.dsd-card {
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
  border-radius: 12px;
  padding: 13px 14px;
  box-shadow: var(--card-shadow);
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.dsd-card.pinned-card {
  border-color: color-mix(in srgb, var(--accent) 32%, var(--line-soft));
}

.dsd-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.dsd-head-title-row {
  display: flex;
  align-items: center;
  gap: 7px;
}

.dsd-card-head h3 {
  margin: 0;
  font-size: var(--fs-sm);
  font-weight: 700;
  color: var(--ink);
}

.dsd-hint {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.dsd-count {
  font-size: var(--fs-2xs);
  font-weight: 600;
  padding: 0 6px;
  border-radius: 999px;
  background: var(--accent-wash);
  color: var(--accent);
}

.dsd-link-btn {
  border: 0;
  background: transparent;
  padding: 2px 6px;
  border-radius: 6px;
  font-size: var(--fs-xs);
  font-weight: 600;
  cursor: pointer;
  color: var(--ink-2);
}

.dsd-link-btn.danger {
  color: var(--bad);
}

.dsd-link-btn.danger:hover:not(:disabled) {
  background: color-mix(in srgb, var(--bad) 10%, transparent);
}

.dsd-select {
  border: 1px solid var(--line);
  border-radius: 8px;
  background: var(--input-bg);
  color: var(--ink);
  font-size: var(--fs-sm);
  padding: 6px 10px;
  cursor: pointer;
}

.dsd-select option {
  background: var(--panel-solid);
  color: var(--ink);
}

.dsd-select.full {
  width: 100%;
}

.dsd-select.sm {
  padding: 4px 8px;
  font-size: var(--fs-xs);
  max-width: 176px;
}

.dsd-tabs {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 6px;
}

.dsd-tab {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  padding: 6px 8px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: var(--subtle-fill);
  color: var(--ink-2);
  font-size: var(--fs-xs);
  font-weight: 600;
  cursor: pointer;
  transition: all 0.14s ease;
}

.dsd-tab:hover {
  color: var(--ink);
  border-color: var(--line);
}

.dsd-tab.active {
  background: var(--accent-wash);
  border-color: color-mix(in srgb, var(--accent) 46%, var(--line));
  color: var(--accent);
}

.dsd-tab-num {
  font-size: var(--fs-2xs);
  opacity: 0.8;
}

.dsd-tab.has-val .dsd-tab-num {
  color: var(--accent);
  font-weight: 700;
  opacity: 1;
}

.dsd-batch-bar {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  padding: 8px 10px;
  border-radius: 9px;
  background: color-mix(in srgb, var(--sunk) 70%, transparent);
  border: 1px solid var(--line-soft);
}

.dsd-batch-lbl {
  font-size: var(--fs-xs);
  color: var(--ink-3);
  font-weight: 600;
  white-space: nowrap;
}

.dsd-select.batch-sel {
  flex: 1 1 130px;
  max-width: none;
}

.dsd-batch-btn {
  padding: 4px 10px;
  border-radius: 7px;
  border: 1px solid color-mix(in srgb, var(--accent) 42%, var(--line));
  background: var(--accent-wash);
  color: var(--accent);
  font-size: var(--fs-xs);
  font-weight: 600;
  white-space: nowrap;
  cursor: pointer;
}

.dsd-batch-btn:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 20%, transparent);
}

.dsd-batch-btn.subtle {
  border-color: var(--line);
  background: var(--card-bg);
  color: var(--ink-2);
}

.dsd-batch-btn.subtle:hover:not(:disabled) {
  color: var(--bad);
  border-color: color-mix(in srgb, var(--bad) 40%, var(--line));
}

.dsd-pinned-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.dsd-rate-badge {
  font-size: var(--fs-2xs);
  font-weight: 700;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--subtle-fill);
  color: var(--ink-3);
}
.dsd-rate-badge.active {
  background: var(--accent-wash);
  color: var(--accent);
}
.dsd-wave-wrap {
  padding: 6px 10px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 68%, transparent);
}
.dsd-wave-svg {
  width: 100%;
  height: 42px;
  display: block;
  color: var(--accent);
}
.dsd-wave-svg .wf-grid { stroke: var(--line-soft); stroke-width: 1; stroke-dasharray: 3 4; opacity: 0.55; }
.dsd-wave-svg .wf-area { opacity: 0.4; color: var(--ink-3); }
.dsd-wave-svg .wf-area.active { opacity: 1; color: var(--accent); }
.dsd-wave-svg .wf-line { stroke: var(--ink-3); stroke-width: 1.3; opacity: 0.45; }
.dsd-wave-svg .wf-line.active { stroke: var(--accent); stroke-width: 1.8; opacity: 1; }
.dsd-base-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.dsd-base-lbl {
  font-size: var(--fs-xs);
  color: var(--ink-2);
  font-weight: 600;
  white-space: nowrap;
}
.dsd-base-row .dsd-select.full {
  flex: 1 1 auto;
  min-width: 0;
}

.dsd-occ-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.dsd-occ-row {
  position: relative;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 8px 10px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 35%, var(--card-bg));
}
.dsd-occ-row.live {
  border-color: color-mix(in srgb, var(--ok) 32%, var(--line-soft));
}
.dsd-occ-fill {
  position: absolute;
  left: 0;
  top: 0;
  bottom: 0;
  background: var(--accent);
  opacity: 0.07;
  pointer-events: none;
  transition: width 0.3s ease;
}
.dsd-occ-row.live .dsd-occ-fill {
  opacity: 0.13;
}
.dsd-occ-top,
.dsd-occ-sub {
  position: relative;
}
.dsd-occ-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.dsd-occ-left {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
  flex: 1 1 auto;
}
.dsd-occ-ico {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
}
.dsd-occ-row.idle .dsd-occ-ico {
  opacity: 0.68;
}
.dsd-occ-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 0 0 auto;
}
.dsd-app-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex: 0 0 auto;
}
.dsd-app-tag {
  font-size: 10.5px;
  font-weight: 600;
  padding: 0 6px;
  border-radius: 999px;
  border: 1px solid var(--line-soft);
  color: var(--ink-3);
  white-space: nowrap;
  flex: 0 0 auto;
}
.dsd-app-tag.live {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 12%, transparent);
  border-color: color-mix(in srgb, var(--ok) 36%, transparent);
}
.dsd-app-tag.proxy,
.dsd-app-tag.mixed {
  color: var(--accent);
  border-color: color-mix(in srgb, var(--accent) 36%, var(--line-soft));
}
.dsd-app-tag.direct {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 36%, var(--line-soft));
}
.dsd-occ-metric {
  font-size: var(--fs-2xs);
  color: var(--ink-2);
  white-space: nowrap;
}
.dsd-select.occ-sel {
  width: 96px;
  padding: 3px 6px;
  font-size: var(--fs-xs);
}
.dsd-occ-auto {
  width: 96px;
  text-align: right;
  font-size: var(--fs-2xs);
  color: var(--ink-3);
}
.dsd-occ-sub {
  font-size: 10.5px;
  color: var(--ink-3);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@keyframes dsdEq1 {
  0%, 100% { transform: scaleY(0.32); opacity: 0.72; }
  50% { transform: scaleY(1); opacity: 1; }
}
@keyframes dsdEq2 {
  0%, 100% { transform: scaleY(0.95); opacity: 1; }
  50% { transform: scaleY(0.38); opacity: 0.7; }
}
@keyframes dsdEq3 {
  0%, 100% { transform: scaleY(0.55); opacity: 0.85; }
  45% { transform: scaleY(0.25); opacity: 0.65; }
  80% { transform: scaleY(1); opacity: 1; }
}
.dsd-eq {
  display: inline-flex;
  align-items: flex-end;
  gap: 1.5px;
  height: 11px;
  flex: 0 0 auto;
}
.dsd-eq i {
  display: block;
  width: 2px;
  height: 100%;
  border-radius: 999px;
  transform-origin: bottom center;
  will-change: transform, opacity;
}
.dsd-eq i:nth-child(1) { animation: dsdEq1 0.8s ease-in-out infinite; }
.dsd-eq i:nth-child(2) { animation: dsdEq2 0.72s ease-in-out infinite; }
.dsd-eq i:nth-child(3) { animation: dsdEq3 0.9s ease-in-out infinite; }

.dsd-svc-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}
.dsd-svc-tile {
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding: 9px 10px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 35%, var(--card-bg));
  transition: border-color 0.14s ease, background 0.14s ease;
  min-width: 0;
}
.dsd-svc-tile.active {
  border-color: color-mix(in srgb, var(--accent) 36%, var(--line-soft));
  background: color-mix(in srgb, var(--accent) 7%, var(--card-bg));
}
.dsd-tile-top {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
}
.dsd-select.tile-sel {
  width: 100%;
  padding: 4px 8px;
  font-size: var(--fs-xs);
}

.dsd-svc-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 8px 10px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 35%, var(--card-bg));
  transition: border-color 0.14s ease, background 0.14s ease;
}

.dsd-svc-row.active {
  border-color: color-mix(in srgb, var(--accent) 34%, var(--line-soft));
  background: color-mix(in srgb, var(--accent) 6%, var(--card-bg));
}

.dsd-svc-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1 1 auto;
}

.dsd-svc-name {
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--ink);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dsd-svc-grp {
  font-size: var(--fs-2xs);
  color: var(--ink-3);
  padding: 0 6px;
  border-radius: 999px;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  flex: 0 0 auto;
}

.dsd-svc-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: 0 0 auto;
}

.dsd-clear-one {
  width: 24px;
  height: 24px;
  padding: 0;
  border-radius: 6px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  color: var(--ink-3);
  font-size: 15px;
  line-height: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}

.dsd-clear-one:hover:not(:disabled) {
  color: var(--bad);
  border-color: color-mix(in srgb, var(--bad) 42%, var(--line));
}

.dsd-danger-foot {
  display: flex;
  justify-content: flex-end;
  padding-top: 2px;
}

.dsd-remove-btn {
  padding: 7px 14px;
  border-radius: 9px;
  border: 1px solid color-mix(in srgb, var(--bad) 36%, var(--line));
  background: color-mix(in srgb, var(--bad) 7%, var(--card-bg));
  color: var(--bad);
  font-size: var(--fs-xs);
  font-weight: 600;
  cursor: pointer;
}

.dsd-remove-btn:hover:not(:disabled) {
  background: color-mix(in srgb, var(--bad) 14%, var(--card-bg));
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
  .dsd-eq i {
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
    max-height: 90dvh;
    border-radius: 16px 16px 0 0;
    border-bottom: 0;
    padding-bottom: env(safe-area-inset-bottom);
  }

  .dsd-slide-enter-from,
  .dsd-slide-leave-to {
    transform: translateY(28px);
    opacity: 0;
  }

  .dsd-head {
    padding: 14px 16px;
  }

  .dsd-body {
    padding: 12px 14px 18px;
    -webkit-overflow-scrolling: touch;
  }

  .dsd-tabs {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .dsd-tab,
  .dsd-batch-btn,
  .dsd-select,
  .dsd-remove-btn,
  .dsd-close {
    min-height: 40px;
  }
}

@media (max-width: 480px) {
  .dsd-base-row {
    flex-direction: column;
    align-items: stretch;
    gap: 6px;
  }

  .dsd-occ-top {
    flex-wrap: wrap;
    row-gap: 6px;
  }

  .dsd-occ-right {
    width: 100%;
    justify-content: space-between;
  }

  .dsd-select.occ-sel {
    flex: 1 1 110px;
    width: auto;
    max-width: none;
    min-height: 36px;
  }

  .dsd-occ-auto {
    width: auto;
  }
}

@media (max-width: 349px) {
  .dsd-svc-grid {
    grid-template-columns: 1fr;
  }
}
</style>
