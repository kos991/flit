<script setup>
import { computed } from 'vue'

const props = defineProps({
  /** 'full' for Unified Upgrade Center drawer; 'core-geo' for 02 Data Plane upgrade sub-tab */
  mode: {
    type: String,
    default: 'full',
  },
  engineVer: {
    type: String,
    default: '—',
  },
  coreUpdateInfo: {
    type: Object,
    default: null,
  },
  geodataInfo: {
    type: Object,
    default: null,
  },
  geodataDesc: {
    type: String,
    default: '',
  },
  geoUpdated: {
    type: String,
    default: '',
  },
  dnsEngine: {
    type: Object,
    default: null,
  },
  sysAvailable: {
    type: Boolean,
    default: false,
  },
  sysKernelText: {
    type: String,
    default: '—',
  },
  sysKernelSummary: {
    type: String,
    default: '',
  },
  kernelRunning: {
    type: Boolean,
    default: false,
  },
  upgradeSummary: {
    type: Object,
    required: true,
  },
  checkingAllUpdates: {
    type: Boolean,
    default: false,
  },
  checkingCoreUpdate: {
    type: Boolean,
    default: false,
  },
  upgradingCore: {
    type: Boolean,
    default: false,
  },
  updatingGeo: {
    type: Boolean,
    default: false,
  },
  updatingCnIp: {
    type: Boolean,
    default: false,
  },
  savingCnIpSwitch: {
    type: Boolean,
    default: false,
  },
  coreUpgradeLogs: {
    type: Array,
    default: () => [],
  },
  showKernelRow: {
    type: Boolean,
    default: true,
  },
  manifestUrl: {
    type: String,
    default: '',
  },
})

const emit = defineEmits([
  'check-all',
  'check-core',
  'upgrade-core',
  'save-manifest',
  'upload-deb',
  'update-geo',
  'update-cnip',
  'toggle-cnip-guard',
  'toggle-cnip-auto',
  'open-host-kernel',
  'open-dns-drawer',
  'open-upgrade-center',
])

const isFull = computed(() => props.mode === 'full')

const coreHasUpdate = computed(() => Boolean(props.coreUpdateInfo?.has_update))
const geoHasUpdate = computed(() => Boolean(props.coreUpdateInfo?.geodata?.has_update))

function formatCompactDate(raw) {
  if (!raw) return ''
  const d = new Date(raw)
  if (Number.isNaN(d.getTime())) return String(raw)
  const pad = (n) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

const geoMetaText = computed(() => {
  const parts = []
  const list = Array.isArray(props.geodataInfo?.assets) ? props.geodataInfo.assets : []
  const totalBytes = list.reduce((sum, a) => sum + Number(a?.size_bytes || 0), 0)
  if (totalBytes > 0) {
    parts.push(`${(totalBytes / 1048576).toFixed(1)} MB`)
  } else if (props.geodataDesc) {
    parts.push(props.geodataDesc)
  }

  let updatedRaw = props.geoUpdated
  if (!updatedRaw && list.length > 0) {
    updatedRaw = list.map((a) => a?.updated_at || a?.modified_at).filter(Boolean).sort().pop() || ''
  }
  const dt = formatCompactDate(updatedRaw)
  if (dt) {
    parts.push(`更新于 ${dt}`)
  }

  return parts.length ? parts.join(' · ') : '尚未记录'
})

const cnIpInfo = computed(() => props.dnsEngine?.cn_ip || null)
const cnIpEnabled = computed(() => Boolean(props.sysAvailable && props.dnsEngine))

const cnIpMetaText = computed(() => {
  if (!cnIpEnabled.value) return '未启用'
  const cnt = Number(cnIpInfo.value?.entry_count || 0)
  if (cnt <= 0) return '未启用'
  const dt = formatCompactDate(cnIpInfo.value?.modified_at)
  return dt ? `${cnt.toLocaleString('en-US')} 条 · 更新于 ${dt}` : `${cnt.toLocaleString('en-US')} 条`
})
</script>

<template>
  <section class="uc-card">
    <!-- 内置卡片标题栏 -->
    <div v-if="isFull" class="uc-card-head">
      <div class="uc-title-row">
        <span class="uc-ico" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="9" />
            <path d="M12 16V8M8.5 11.5L12 8l3.5 3.5" />
          </svg>
        </span>
        <span class="uc-card-title">组件与规则库</span>
        <span class="uc-status-pill" :class="upgradeSummary.totalUpdates > 0 ? 'warn' : 'ok'">
          <span class="uc-dot" :class="upgradeSummary.totalUpdates > 0 ? 'warn' : 'ok'"></span>
          <span>
            {{ upgradeSummary.totalUpdates > 0 ? `${upgradeSummary.totalUpdates} 项可更新` : '全部最新' }}
          </span>
        </span>
      </div>
      <button
        type="button"
        class="uc-btn"
        :disabled="checkingAllUpdates || checkingCoreUpdate"
        @click="emit('check-all')"
      >
        {{ checkingAllUpdates ? '检查中…' : '检查更新' }}
      </button>
    </div>

    <!-- 扁平分组列表 -->
    <div class="uc-group">
      <!-- 1. honk-core -->
      <div class="uc-row">
        <div class="uc-row-left">
          <div class="uc-row-title">
            <span>honk-core 数据面核心</span>
            <a
              v-if="coreHasUpdate && coreUpdateInfo?.html_url"
              :href="coreUpdateInfo.html_url"
              target="_blank"
              rel="noopener noreferrer"
              class="uc-release-link"
              title="查看发行说明"
            >
              发行说明 ↗
            </a>
          </div>
          <div class="uc-row-meta mono">
            <span>{{ engineVer }}</span>
            <span v-if="coreHasUpdate && coreUpdateInfo?.latest" class="uc-ver-next">
              → {{ coreUpdateInfo.latest }}
            </span>
          </div>
        </div>
        <div class="uc-row-right">
          <button
            type="button"
            class="uc-btn ghost"
            :disabled="checkingCoreUpdate || upgradingCore || checkingAllUpdates"
            @click="emit('check-core')"
          >
            {{ checkingCoreUpdate ? '检查中…' : '检查' }}
          </button>
          <button
            type="button"
            class="uc-btn"
            :class="{ primary: coreHasUpdate }"
            :disabled="upgradingCore || checkingCoreUpdate"
            @click="emit('upgrade-core')"
          >
            {{ upgradingCore ? '升级中…' : '升级' }}
          </button>
          <label class="uc-btn ghost" style="cursor: pointer;">
            <span>上传 .deb</span>
            <input
              type="file"
              accept=".deb"
              style="display: none"
              :disabled="upgradingCore"
              @change="(e) => { const f = e.target.files?.[0]; if (f) emit('upload-deb', f); e.target.value = '' }"
            />
          </label>
        </div>
      </div>

      <div v-if="isFull" class="uc-row">
        <div class="uc-row-left">
          <div class="uc-row-title">发布源地址（release.json）</div>
          <div class="uc-row-meta mono">{{ manifestUrl || '未配置（可使用 Alma Relay HTTPS 或 http://192.168.0.111/flit/release.json）' }}</div>
        </div>
        <div class="uc-row-right">
          <button type="button" class="uc-btn" @click="emit('save-manifest')">配置</button>
        </div>
      </div>

      <!-- honk-core 升级日志条 -->
      <div v-if="upgradingCore || coreUpgradeLogs.length" class="uc-log-strip mono">
        <div v-if="upgradingCore" class="uc-progress-bar">
          <div class="uc-progress-indeterminate"></div>
        </div>
        <div v-for="(line, idx) in coreUpgradeLogs" :key="idx" class="uc-log-line" :class="line.kind || ''">
          <span class="ts">{{ line.time }}</span>
          <span class="txt">{{ line.text }}</span>
        </div>
      </div>

      <!-- 2. GeoIP / GeoSite -->
      <div class="uc-row">
        <div class="uc-row-left">
          <div class="uc-row-title">GeoIP / GeoSite 分流规则库</div>
          <div class="uc-row-meta mono" :title="geoMetaText">
            <span>{{ geoMetaText }}</span>
            <span v-if="geoHasUpdate" class="uc-ver-next"> · 有更新</span>
          </div>
        </div>
        <div class="uc-row-right">
          <button
            type="button"
            class="uc-btn"
            :class="{ primary: geoHasUpdate }"
            :disabled="updatingGeo"
            @click="emit('update-geo')"
          >
            {{ updatingGeo ? '更新中…' : '更新' }}
          </button>
        </div>
      </div>

      <!-- 3. DNS 引擎 CN IP（完整模式） -->
      <div v-if="isFull" class="uc-row">
        <div class="uc-row-left">
          <div class="uc-row-title">CN IP 国内地址段列表</div>
          <div class="uc-row-meta mono" :title="cnIpMetaText">{{ cnIpMetaText }}</div>
        </div>
        <div class="uc-row-right">
          <button
            type="button"
            class="uc-btn"
            :class="{ primary: upgradeSummary.cnIpMissing }"
            :disabled="!cnIpEnabled || updatingCnIp || savingCnIpSwitch"
            @click="emit('update-cnip')"
          >
            {{ updatingCnIp ? '更新中…' : '更新' }}
          </button>
        </div>
      </div>

      <!-- 4. 宿主机 Linux 内核（可选展示；并排布局时在右侧独立呈现） -->
      <div v-if="isFull && showKernelRow" class="uc-row">
        <div class="uc-row-left">
          <div class="uc-row-title">
            <span>宿主机 Linux 内核</span>
            <span v-if="kernelRunning" class="uc-running-tag">升级中</span>
          </div>
          <div class="uc-row-meta mono" :title="sysAvailable ? sysKernelText : '未接入控制面'">
            {{ sysAvailable ? sysKernelText : '未接入控制面' }}
          </div>
        </div>
        <div class="uc-row-right">
          <button
            type="button"
            class="uc-btn"
            :disabled="!sysAvailable"
            @click="emit('open-host-kernel')"
          >
            管理 →
          </button>
        </div>
      </div>
    </div>

    <div v-if="!isFull" class="uc-footer">
      <button
        type="button"
        class="uc-btn ghost"
        @click="emit('open-upgrade-center')"
      >
        全部组件升级 →
      </button>
    </div>
  </section>
</template>

<style scoped>
.uc-card {
  border-radius: 14px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.uc-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 13px 18px;
  border-bottom: 1px solid var(--line-soft);
}

.uc-title-row {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
  flex-wrap: wrap;
}

.uc-ico {
  width: 28px;
  height: 28px;
  border-radius: 8px;
  display: grid;
  place-items: center;
  background: var(--accent-wash);
  color: var(--accent);
  flex: 0 0 auto;
}

.uc-card-title {
  font-size: var(--fs-md);
  font-weight: 650;
  color: var(--ink);
  letter-spacing: -0.01em;
}

.uc-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  border: 1px solid var(--line-soft);
  background: var(--subtle-fill);
  color: var(--ink-2);
}

.uc-status-pill.ok {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 11%, transparent);
  border-color: color-mix(in srgb, var(--ok) 28%, transparent);
}

.uc-status-pill.warn {
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 12%, transparent);
  border-color: color-mix(in srgb, var(--warn) 32%, transparent);
}

.uc-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
}

.uc-dot.ok {
  background: var(--ok);
}

.uc-dot.warn {
  background: var(--warn);
}

.uc-group {
  display: flex;
  flex-direction: column;
}

.uc-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  min-height: 54px;
  padding: 12px 18px;
}

.uc-row + .uc-row,
.uc-log-strip + .uc-row {
  border-top: 1px solid var(--line-soft);
}

.uc-row-left {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1;
}

.uc-row-title {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 500;
  color: var(--ink);
  line-height: 1.3;
}

.uc-row-meta {
  font-size: 11.5px;
  color: var(--ink-3);
  line-height: 1.35;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.uc-ver-next {
  color: var(--accent);
  font-weight: 600;
}

.uc-release-link {
  font-size: 11px;
  font-weight: 400;
  color: var(--accent);
  text-decoration: none;
}

.uc-release-link:hover {
  text-decoration: underline;
}

.uc-running-tag {
  font-size: 11px;
  font-weight: 500;
  color: var(--warn);
}

.uc-row-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}

.uc-btn {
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

.uc-btn:hover:not(:disabled) {
  background: var(--btn-hover);
  color: var(--ink);
  border-color: color-mix(in srgb, var(--accent) 45%, var(--line));
}

.uc-btn.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
  font-weight: 500;
}

.uc-btn.primary:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 86%, #fff);
  border-color: var(--accent);
  color: #fff;
}

html[data-theme="light"] .uc-btn.primary:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 88%, #0f172a);
  border-color: color-mix(in srgb, var(--accent) 88%, #0f172a);
  color: #fff;
}

.uc-btn.ghost {
  background: transparent;
  border-color: transparent;
  color: var(--ink-2);
  padding: 0 7px;
}

.uc-btn.ghost:hover:not(:disabled) {
  background: var(--subtle-fill);
  border-color: transparent;
  color: var(--ink);
}

.uc-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.uc-log-strip {
  border-top: 1px solid var(--line-soft);
  background: var(--sunk);
  padding: 8px 12px;
  font-size: 11px;
  max-height: 128px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.uc-progress-bar {
  height: 2px;
  width: 100%;
  background: var(--line-soft);
  border-radius: 99px;
  overflow: hidden;
  margin-bottom: 4px;
}

.uc-progress-indeterminate {
  width: 36%;
  height: 100%;
  background: var(--accent);
  border-radius: 99px;
  animation: ucSlide 1.2s ease-in-out infinite;
}

@keyframes ucSlide {
  0% { transform: translateX(-100%); }
  100% { transform: translateX(300%); }
}

.uc-log-line {
  display: flex;
  gap: 8px;
  color: var(--ink-2);
  line-height: 1.4;
}

.uc-log-line .ts {
  color: var(--ink-3);
  flex-shrink: 0;
}

.uc-log-line.ok .txt { color: var(--ok); }
.uc-log-line.bad .txt { color: var(--bad); }
.uc-log-line.warn .txt { color: var(--warn); }

.uc-footer {
  display: flex;
  justify-content: flex-end;
}
</style>
