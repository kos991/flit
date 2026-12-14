<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import ServiceIcon from './ServiceIcon.vue'
import { granularServices } from '../serviceRouting'

const props = defineProps({
  open: { type: Boolean, default: false },
  device: { type: Object, default: null },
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

function formatAppBytes(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GB`
  if (n >= 1048576) return `${(n / 1048576).toFixed(n >= 104857600 ? 0 : 1)} MB`
  if (n >= 1024) return `${(n / 1024).toFixed(n >= 102400 ? 0 : 1)} KB`
  return `${Math.round(n)} B`
}

function formatAppOutboundTag(outbound) {
  if (outbound === 'proxy') return { text: '代理', cls: 'proxy' }
  if (outbound === 'direct') return { text: '直连', cls: 'direct' }
  if (outbound === 'mixed') return { text: '混合', cls: 'mixed' }
  return { text: '仅DNS', cls: 'dns' }
}

function formatRelativeTime(tsMs) {
  const ts = Number(tsMs || 0)
  if (!ts) return ''
  const diffMin = Math.floor((Date.now() - ts) / 60000)
  if (diffMin < 1) return '刚刚'
  if (diffMin < 60) return `${diffMin}分钟前`
  const diffHr = Math.floor(diffMin / 60)
  if (diffHr < 24) return `${diffHr}小时前`
  return ''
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
            <span v-if="device.ip">{{ device.ip }}</span>
            <span v-if="device.ip && device.mac" class="sep">·</span>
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

        <!-- 1. 默认流量 -->
        <section class="dsd-card">
          <div class="dsd-card-head">
            <h3>基础默认流量</h3>
            <span class="dsd-hint">未单独指定平台的流量走向</span>
          </div>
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

        <!-- 2.5 应用流量指纹 -->
        <section v-if="device.apps?.length" class="dsd-card">
          <div class="dsd-card-head">
            <div class="dsd-head-title-row">
              <h3>应用流量指纹</h3>
              <span class="dsd-count mono">{{ device.apps.length }}</span>
            </div>
            <span v-if="device.ja4_count > 0" class="dsd-hint mono">{{ device.ja4_count }} 个 JA4</span>
          </div>
          <div class="dsd-app-list">
            <div v-for="app in device.apps" :key="app.app_id" class="dsd-app-row">
              <div class="dsd-app-top">
                <div class="dsd-svc-left">
                  <ServiceIcon v-if="app.service_key" :name="app.service_key" :size="17" />
                  <span v-else class="dsd-app-dot" :class="app.category"></span>
                  <span class="dsd-svc-name">{{ app.app_name }}</span>
                  <span v-if="Number(app.active_conns) > 0" class="dsd-live-pill">运行中</span>
                  <span class="dsd-app-ob" :class="formatAppOutboundTag(app.outbound).cls">
                    {{ formatAppOutboundTag(app.outbound).text }}
                  </span>
                  <span v-for="p in (app.protocols || []).slice(0, 3)" :key="p" class="dsd-proto-pill mono">{{ p }}</span>
                </div>
                <div class="dsd-svc-right">
                  <span class="dsd-app-stat mono">
                    {{
                      Number(app.conns) > 0
                        ? `${formatAppBytes(app.bytes)} · ${app.conns}连接`
                        : `DNS ${app.dns_hits || 0}次${formatRelativeTime(app.last_seen_ms) ? ' · ' + formatRelativeTime(app.last_seen_ms) : ''}`
                    }}
                  </span>
                  <select
                    v-if="app.service_key"
                    class="dsd-select sm"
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
                </div>
              </div>
              <div v-if="app.ja4_samples?.length || app.sample_domains?.length" class="dsd-app-sub mono">
                <span v-for="j in app.ja4_samples || []" :key="j" class="dsd-ja4-pill" :title="`JA4: ${j}`">
                  JA4 {{ j.slice(0, 18) }}…
                </span>
                <span v-if="app.sample_domains?.length" class="dsd-app-doms" :title="app.sample_domains.join(', ')">
                  {{ app.sample_domains.join(' · ') }}
                </span>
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

          <!-- 当前分类服务列表 -->
          <div class="dsd-svc-list">
            <div
              v-for="svc in activeGroupServices"
              :key="svc.key"
              class="dsd-svc-row"
              :class="{ active: device.services?.[svc.key] && device.services[svc.key] !== 'none' }"
            >
              <div class="dsd-svc-left">
                <ServiceIcon :name="svc.key" :size="18" />
                <span class="dsd-svc-name">{{ svc.name }}</span>
              </div>
              <div class="dsd-svc-right">
                <select
                  :key="`svc-${device.id}-${svc.key}-${syncVersion}`"
                  class="dsd-select sm"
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

.dsd-pinned-list,
.dsd-svc-list,
.dsd-app-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.dsd-app-row {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 8px 10px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--sunk) 35%, var(--card-bg));
}
.dsd-app-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.dsd-app-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex: 0 0 auto;
  background: var(--ink-3);
}
.dsd-app-dot.cn_app { background: var(--ok); }
.dsd-app-dot.proto,
.dsd-app-dot.game { background: var(--accent); }
.dsd-app-ob {
  font-size: 10.5px;
  padding: 0 5px;
  border-radius: 4px;
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
}
.dsd-app-ob.proxy,
.dsd-app-ob.mixed { color: var(--accent); border-color: color-mix(in srgb, var(--accent) 36%, var(--line-soft)); }
.dsd-app-ob.direct { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 36%, var(--line-soft)); }
.dsd-proto-pill {
  font-size: 10px;
  padding: 0 5px;
  border-radius: 4px;
  background: var(--subtle-fill);
  color: var(--ink-3);
}
.dsd-app-stat {
  font-size: var(--fs-2xs);
  color: var(--ink-2);
  white-space: nowrap;
}
.dsd-app-sub {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  font-size: 10.5px;
  color: var(--ink-3);
}
.dsd-ja4-pill {
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
}
.dsd-app-doms {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 100%;
}
.dsd-live-pill {
  font-size: 10px;
  font-weight: 600;
  padding: 0 6px;
  border-radius: 999px;
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 14%, transparent);
  border: 1px solid color-mix(in srgb, var(--ok) 40%, transparent);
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

@media (max-width: 600px) {
  .dsd-drawer {
    top: 8px;
    right: 8px;
    bottom: 8px;
    width: calc(100vw - 16px);
  }

  .dsd-tabs {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
