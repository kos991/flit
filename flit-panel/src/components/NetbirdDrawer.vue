<script setup>
import { computed, onMounted, ref } from 'vue'
import {
  getSysNetbird,
  installSysNetbird,
  connectSysNetbird,
  disconnectSysNetbird,
  updateSysNetbirdConfig,
} from '../api/sys'

const DRAFT_KEY = 'flit.netbird.draft.v1'

const emit = defineEmits(['changed'])

const loading = ref(false)
const busy = ref('')
const backendReady = ref(false)
const statusData = ref(null)
const feedback = ref(null) // { kind: 'ok' | 'warn' | 'err', text: string }
const showKey = ref(false)

const form = ref({
  management_url: '',
  setup_key: '',
  hostname: '',
  disable_dns: true,
})

function loadLocalDraft() {
  try {
    const raw = localStorage.getItem(DRAFT_KEY)
    if (!raw) return
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object') return
    form.value = {
      management_url: String(parsed.management_url || ''),
      setup_key: String(parsed.setup_key || ''),
      hostname: String(parsed.hostname || ''),
      disable_dns: parsed.disable_dns !== false,
    }
  } catch {
    // ignore storage parse error
  }
}

function saveLocalDraft() {
  try {
    localStorage.setItem(DRAFT_KEY, JSON.stringify({
      management_url: form.value.management_url.trim(),
      setup_key: form.value.setup_key.trim(),
      hostname: form.value.hostname.trim(),
      disable_dns: Boolean(form.value.disable_dns),
    }))
  } catch {
    // ignore storage error
  }
}

function syncFromBackend(data) {
  if (!data || typeof data !== 'object') return
  const cfg = data.config || {}
  if (cfg.management_url || data.management_url) {
    form.value.management_url = String(cfg.management_url || data.management_url || '')
  }
  if (cfg.hostname || data.hostname) {
    form.value.hostname = String(cfg.hostname || data.hostname || '')
  }
  if (typeof cfg.disable_dns === 'boolean') form.value.disable_dns = cfg.disable_dns
}

const managementHost = computed(() => {
  const raw = form.value.management_url.trim()
  if (!raw) return '<你的管理端域名>'
  try {
    const u = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`)
    return u.hostname || '<你的管理端域名>'
  } catch {
    return raw.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0] || '<你的管理端域名>'
  }
})

const statusBadge = computed(() => {
  if (!backendReady.value) {
    return { cls: 'pending', dot: 'warn', text: '后端待接入 · 面板就绪' }
  }
  const s = statusData.value
  if (!s || !s.installed) {
    return { cls: 'warn', dot: 'warn', text: '未安装 netbird' }
  }
  if (s.connected) {
    return { cls: 'ok', dot: 'ok', text: '已接入组网' }
  }
  if (s.service_active) {
    return { cls: 'warn', dot: 'warn', text: '服务运行中（未登录）' }
  }
  return { cls: '', dot: '', text: '未连接' }
})

const peersList = computed(() => {
  const list = statusData.value?.peers
  return Array.isArray(list) ? list : []
})

const connectedPeersCount = computed(() => {
  if (typeof statusData.value?.peers_connected === 'number') {
    return statusData.value.peers_connected
  }
  return peersList.value.filter((p) => p?.connected).length
})

const totalPeersCount = computed(() => {
  if (typeof statusData.value?.peers_total === 'number') {
    return statusData.value.peers_total
  }
  return peersList.value.length
})

async function refresh() {
  loading.value = true
  try {
    const data = await getSysNetbird()
    backendReady.value = true
    statusData.value = data
    syncFromBackend(data)
  } catch (err) {
    if (err?.status === 404 || err?.status === 501 || err?.code === 'not_found') {
      backendReady.value = false
      statusData.value = null
    } else {
      backendReady.value = false
      feedback.value = { kind: 'warn', text: err?.message || '暂未检测到 /sys/netbird 接口，已切换为预配置模式' }
    }
  } finally {
    loading.value = false
  }
}

async function handleSaveConfig() {
  feedback.value = null
  saveLocalDraft()
  if (!backendReady.value) {
    feedback.value = { kind: 'ok', text: '预配置已暂存到本地浏览器，等后端 /sys/netbird 接入后可直接一键连接。' }
    return
  }
  busy.value = 'save'
  try {
    const res = await updateSysNetbirdConfig({
      management_url: form.value.management_url.trim(),
      hostname: form.value.hostname.trim(),
      disable_dns: Boolean(form.value.disable_dns),
    })
    statusData.value = res
    syncFromBackend(res)
    feedback.value = { kind: 'ok', text: 'NetBird 配置已保存。' }
    emit('changed', 'config', res)
  } catch (err) {
    feedback.value = { kind: 'err', text: err?.message || '保存 NetBird 配置失败' }
  } finally {
    busy.value = ''
  }
}

async function handleConnect() {
  feedback.value = null
  const url = form.value.management_url.trim()
  if (!url) {
    feedback.value = { kind: 'warn', text: '请先填写自建管理端地址（Management URL）' }
    return
  }
  saveLocalDraft()
  if (!backendReady.value) {
    feedback.value = { kind: 'warn', text: '网关后端 /sys/netbird 尚未接入，配置已先保存在本地。' }
    return
  }
  busy.value = 'up'
  try {
    const res = await connectSysNetbird({
      management_url: url,
      setup_key: form.value.setup_key.trim(),
      hostname: form.value.hostname.trim(),
      disable_dns: Boolean(form.value.disable_dns),
    })
    statusData.value = res
    syncFromBackend(res)
    form.value.setup_key = ''
    feedback.value = { kind: 'ok', text: '已接入 NetBird 组网。' }
    emit('changed', 'up', res)
  } catch (err) {
    feedback.value = { kind: 'err', text: err?.message || '接入 NetBird 失败' }
  } finally {
    busy.value = ''
  }
}

async function handleInstall() {
  feedback.value = null
  if (!backendReady.value) return
  busy.value = 'install'
  try {
    const res = await installSysNetbird()
    const nextStatus = res?.status || res
    statusData.value = nextStatus
    syncFromBackend(nextStatus)
    feedback.value = {
      kind: 'ok',
      text: res?.message || 'NetBird 客户端已安装并启动服务，现在可填写管理端地址接入组网。',
    }
    emit('changed', 'install', nextStatus)
  } catch (err) {
    feedback.value = { kind: 'err', text: err?.message || '安装 NetBird 失败' }
  } finally {
    busy.value = ''
  }
}

async function handleDisconnect() {
  feedback.value = null
  if (!backendReady.value) return
  busy.value = 'down'
  try {
    const res = await disconnectSysNetbird()
    statusData.value = res
    feedback.value = { kind: 'ok', text: '已断开 NetBird 组网。' }
    emit('changed', 'down', res)
  } catch (err) {
    feedback.value = { kind: 'err', text: err?.message || '断开 NetBird 失败' }
  } finally {
    busy.value = ''
  }
}

onMounted(() => {
  loadLocalDraft()
  refresh()
})
</script>

<template>
  <div class="nb-wrap">
    <!-- 顶部操作条 -->
    <div class="nb-status-bar">
      <div class="nb-status">
        <span class="nb-dot" :class="statusBadge.dot"></span>
        <span class="nb-status-text">{{ statusBadge.text }}</span>
        <span v-if="!backendReady" class="nb-inline-hint">当前 flitd 尚未启用 /sys/netbird</span>
        <span v-else-if="statusData && !statusData.installed" class="nb-inline-hint">
          点击右侧按钮自动配置官方 APT 源并安装 NetBird 客户端
        </span>
      </div>
      <div class="nb-status-acts">
        <button
          v-if="backendReady && statusData && !statusData.installed"
          type="button"
          class="nb-btn primary"
          :disabled="loading || Boolean(busy)"
          @click="handleInstall"
        >
          {{ busy === 'install' ? '安装中…' : '一键安装 NetBird' }}
        </button>
        <button
          type="button"
          class="nb-btn"
          :disabled="loading || Boolean(busy)"
          @click="refresh"
        >
          {{ loading ? '检测中…' : '刷新' }}
        </button>
      </div>
    </div>

    <!-- 单卡：连接配置与真实支持参数 -->
    <section class="nb-card">
      <div class="nb-form">
        <label class="nb-field">
          <span class="nb-lbl">管理端地址 (Management URL)</span>
          <input
            v-model="form.management_url"
            type="text"
            class="nb-input mono"
            placeholder="https://netbird.yourdomain.com"
            autocomplete="off"
          />
        </label>

        <label class="nb-field">
          <span class="nb-lbl">接入密钥 (Setup Key)</span>
          <div class="nb-input-row">
            <input
              v-model="form.setup_key"
              :type="showKey ? 'text' : 'password'"
              class="nb-input mono"
              placeholder="XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX"
              autocomplete="new-password"
            />
            <button
              type="button"
              class="nb-btn nb-eye"
              @click="showKey = !showKey"
            >
              {{ showKey ? '隐藏' : '显示' }}
            </button>
          </div>
        </label>

        <label class="nb-field">
          <span class="nb-lbl">节点名称（可选，留空沿用宿主机名）</span>
          <input
            v-model="form.hostname"
            type="text"
            class="nb-input mono"
            placeholder="flit-gw"
            autocomplete="off"
          />
        </label>

        <label class="nb-switch-row">
          <div class="nb-switch-copy">
            <span class="nb-switch-title">禁用 NetBird 接管 DNS（<code>--disable-dns</code>）</span>
            <span class="nb-switch-sub">防止抢占本机 <code>:53</code> 端口，继续由 <code>flit-core</code> + <code>OxiDNS</code> 负责解析。</span>
          </div>
          <input v-model="form.disable_dns" type="checkbox" class="nb-check" />
        </label>
      </div>

      <div class="nb-card-foot">
        <button
          type="button"
          class="nb-btn"
          :disabled="Boolean(busy)"
          @click="handleSaveConfig"
        >
          {{ busy === 'save' ? '保存中…' : '保存配置' }}
        </button>

        <button
          v-if="backendReady && statusData?.connected"
          type="button"
          class="nb-btn danger"
          :disabled="Boolean(busy)"
          @click="handleDisconnect"
        >
          {{ busy === 'down' ? '断开中…' : '断开组网' }}
        </button>

        <button
          type="button"
          class="nb-btn primary"
          :disabled="Boolean(busy) || !backendReady || !statusData?.installed"
          :title="!backendReady ? '等待网关后端接入 /sys/netbird 后启用' : (!statusData?.installed ? '请先点击顶部「一键安装 NetBird」' : '使用当前配置连接 NetBird 自建管理端')"
          @click="handleConnect"
        >
          {{ busy === 'up' ? '接入中…' : (statusData?.connected ? '重新接入' : '一键接入组网') }}
        </button>
      </div>

      <div v-if="feedback" class="nb-feedback" :class="feedback.kind">
        {{ feedback.text }}
      </div>
    </section>

    <!-- 在线 Peers 列表（后端返回时展示） -->
    <section v-if="backendReady && peersList.length > 0" class="nb-card">
      <div class="nb-card-head">
        <span class="nb-card-title">组网节点列表</span>
        <span class="nb-chip mono">{{ connectedPeersCount }}/{{ totalPeersCount }} 在线</span>
      </div>
      <div class="nb-peers">
        <div v-for="p in peersList" :key="p.ip || p.fqdn || p.name" class="nb-peer-row">
          <div class="nb-peer-main">
            <span class="nb-dot" :class="p.connected ? 'ok' : ''"></span>
            <span class="nb-peer-name">{{ p.name || p.fqdn || 'peer' }}</span>
            <span class="nb-peer-ip mono">{{ p.ip || '—' }}</span>
          </div>
          <div class="nb-peer-meta mono">
            <span>{{ p.connection_type || (p.connected ? 'P2P' : '离线') }}</span>
            <span v-if="p.latency_ms != null">· {{ p.latency_ms }}ms</span>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.nb-wrap {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.nb-status-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 16px;
  border-radius: 12px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}

.nb-status {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: var(--fs-sm);
  color: var(--ink-2);
}

.nb-status-text {
  font-weight: 600;
  color: var(--ink);
}

.nb-status-acts {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.nb-inline-hint {
  font-size: var(--fs-xs);
  color: var(--ink-3);
  padding-left: 4px;
}

.nb-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--ink-3);
  flex-shrink: 0;
}

.nb-dot.ok {
  background: var(--ok);
  box-shadow: 0 0 6px color-mix(in srgb, var(--ok) 60%, transparent);
}

.nb-dot.warn {
  background: var(--warn);
}

.nb-tag {
  font-size: 11px;
  padding: 1px 7px;
  border-radius: 999px;
  border: 1px solid var(--line-soft);
  background: var(--subtle-fill);
  color: var(--ink-2);
}

.nb-metrics {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.nb-metric {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 12px 16px;
  border-radius: 12px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
}

.nb-metric-k {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.nb-metric-v {
  font-size: var(--fs-md);
  font-weight: 650;
  color: var(--ink);
}

.nb-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 18px;
  align-items: start;
}

.nb-right-col {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

.nb-card {
  border-radius: 12px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
}

.nb-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 13px 18px;
  border-bottom: 1px solid var(--line-soft);
}

.nb-card-title-row {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.nb-card-ico {
  width: 28px;
  height: 28px;
  border-radius: 8px;
  display: grid;
  place-items: center;
  background: var(--accent-wash);
  color: var(--accent);
  flex: 0 0 auto;
}

.nb-card-title {
  font-size: var(--fs-md);
  font-weight: 650;
  color: var(--ink);
}

.nb-chip {
  font-size: 11px;
  font-weight: 500;
  padding: 2px 9px;
  border-radius: 999px;
  border: 1px solid var(--line-soft);
  background: var(--subtle-fill);
  color: var(--ink-2);
}

.nb-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 16px 18px;
}

.nb-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.nb-lbl {
  font-size: var(--fs-xs);
  font-weight: 600;
  color: var(--ink-2);
}

.nb-input-row {
  display: flex;
  gap: 8px;
}

.nb-input {
  width: 100%;
  box-sizing: border-box;
  min-width: 0;
  height: 36px;
  padding: 0 11px;
  border-radius: 9px;
  border: 1px solid var(--line);
  background: var(--input-bg);
  color: var(--ink);
  font-size: 13px;
  outline: none;
  transition: border-color 0.14s ease, box-shadow 0.14s ease;
}

.nb-input:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 16%, transparent);
}

.nb-eye {
  flex-shrink: 0;
  padding: 0 12px;
  height: 36px;
}

.nb-card-foot {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding: 12px 18px;
  border-top: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--subtle-fill) 55%, transparent);
}

.nb-switches {
  display: flex;
  flex-direction: column;
}

.nb-switch-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  padding: 14px 18px;
  cursor: pointer;
}

.nb-switch-row + .nb-switch-row {
  border-top: 1px solid var(--line-soft);
}

.nb-switch-copy {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.nb-switch-title {
  font-size: 13px;
  font-weight: 550;
  color: var(--ink);
}

.nb-switch-sub {
  font-size: 11.5px;
  line-height: 1.5;
  color: var(--ink-3);
}

.nb-check {
  appearance: none;
  -webkit-appearance: none;
  position: relative;
  width: 34px;
  height: 20px;
  margin-top: 2px;
  flex-shrink: 0;
  border-radius: 999px;
  border: 1px solid var(--line);
  background: var(--switch-track, var(--subtle-fill));
  cursor: pointer;
  transition: background 0.16s ease, border-color 0.16s ease;
}

.nb-check::after {
  content: '';
  position: absolute;
  top: 2px;
  left: 2px;
  width: 14px;
  height: 14px;
  border-radius: 50%;
  background: #fff;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.28);
  transition: transform 0.16s ease;
}

.nb-check:checked {
  background: var(--accent);
  border-color: var(--accent);
}

.nb-check:checked::after {
  transform: translateX(14px);
}

.nb-preview-box {
  border-top: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--subtle-fill) 40%, transparent);
}

.nb-preview-toggle {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 18px;
  border: 0;
  background: transparent;
  color: var(--ink-2);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}

.nb-preview-toggle:hover {
  color: var(--ink);
}

.nb-code {
  margin: 0;
  padding: 12px 18px;
  border-top: 1px solid var(--line-soft);
  font-size: 11.5px;
  line-height: 1.55;
  color: var(--ink-2);
  background: var(--sunk);
  overflow-x: auto;
  white-space: pre;
}

.nb-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 32px;
  padding: 0 13px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--btn-bg);
  color: var(--ink-2);
  font-size: 12.5px;
  font-weight: 550;
  cursor: pointer;
  white-space: nowrap;
  transition: background 0.14s, border-color 0.14s, color 0.14s;
}

.nb-btn:hover:not(:disabled) {
  background: var(--btn-hover);
  color: var(--ink);
  border-color: color-mix(in srgb, var(--accent) 45%, var(--line));
}

.nb-btn:disabled {
  opacity: 0.48;
  cursor: not-allowed;
}

.nb-btn.primary {
  border-color: var(--accent);
  background: var(--accent);
  color: #fff;
}

.nb-btn.primary:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 88%, #000);
  color: #fff;
}

.nb-btn.danger {
  border-color: color-mix(in srgb, var(--bad) 40%, transparent);
  color: var(--bad);
}

.nb-feedback {
  padding: 10px 18px;
  font-size: 12px;
  line-height: 1.45;
  border-top: 1px solid var(--line-soft);
  background: var(--sunk);
  color: var(--ink);
}

.nb-feedback.ok {
  color: var(--ok);
}

.nb-feedback.warn {
  color: var(--warn);
}

.nb-feedback.err {
  color: var(--bad);
}

.nb-peers {
  display: flex;
  flex-direction: column;
}

.nb-peer-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 18px;
  font-size: 12.5px;
}

.nb-peer-row + .nb-peer-row {
  border-top: 1px solid var(--line-soft);
}

.nb-peer-main {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.nb-peer-name {
  font-weight: 550;
  color: var(--ink);
}

.nb-peer-ip,
.nb-peer-meta {
  font-size: 11.5px;
  color: var(--ink-3);
}

@media (max-width: 960px) {
  .nb-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 640px) {
  .nb-metrics {
    grid-template-columns: 1fr;
  }
}
</style>
