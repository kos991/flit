<script setup>
import { provide, computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore, useDataStore } from './store'
import { theme, toggleTheme, consoleTitle, setConsoleTitle } from './theme'
import { fetchUiMeta } from './api/updater'
import {
  upgradeState,
  resumeUpgradeTracking,
  dismissUpgradeBanner,
  stopUpgradeTracking,
} from './upgradeTracker'
import BrandPlaneLogo from './components/BrandPlaneLogo.vue'

const auth = useAuthStore()
const data = useDataStore()
const route = useRoute()
const router = useRouter()
const navOpen = ref(false)
const cmdOpen = ref(false)
const cmdQuery = ref('')
const cmdInputEl = ref(null)
const brandLogoRef = ref(null)
const isLight = computed(() => theme.value === 'light')
const themeLabel = computed(() => (isLight.value ? '切换深色模式' : '切换白天模式'))

const cmdItems = computed(() => {
  const q = cmdQuery.value.trim().toLowerCase()
  const items = [
    { id: 'nav-overview', group: '页面', label: '概览拓扑', run: () => router.push('/overview') },
    { id: 'nav-nodes', group: '页面', label: '节点管理', run: () => router.push('/nodes') },
    { id: 'nav-rules', group: '页面', label: '设备分流', run: () => router.push('/rules') },
    { id: 'nav-settings', group: '页面', label: '系统设置', run: () => router.push('/settings') },
    { id: 'act-theme', group: '操作', label: themeLabel.value, run: () => toggleTheme() },
    { id: 'act-refresh', group: '操作', label: '刷新网关状态', run: () => data.refreshAll() },
  ]
  for (const n of data.realNodes || []) {
    if (!n?.name) continue
    items.push({
      id: `node-${n.id}`,
      group: '切换节点',
      label: `切换主出口 → ${n.name}`,
      active: n.id === data.activeNode?.id,
      run: () => data.selectNode(n.id),
    })
  }
  if (!q) return items
  return items.filter((it) => it.label.toLowerCase().includes(q) || it.group.toLowerCase().includes(q))
})

function openCmdPalette() {
  if (!auth.authed || isLogin.value) return
  cmdQuery.value = ''
  cmdOpen.value = true
  nextTick(() => cmdInputEl.value?.focus?.())
}

function runCmdItem(item) {
  cmdOpen.value = false
  item?.run?.()
}

function handleGlobalKeydown(e) {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    if (cmdOpen.value) cmdOpen.value = false
    else openCmdPalette()
  } else if (e.key === 'Escape' && cmdOpen.value) {
    cmdOpen.value = false
  }
}

const nav = [
  { path: '/overview', label: '概览' },
  { path: '/nodes', label: '节点' },
  { path: '/rules', label: '规则' },
  { path: '/settings', label: '设置' },
]

const sideStatusTooltip = computed(() => {
  const nodePart = healthState.value === 'ok' ? `运行中 · ${activeNode.value}` : '状态待确认'
  return `${nodePart} · ${syncBadgeTooltip.value}`
})

const isLogin = computed(() => route.path === '/login')
const isOverview = computed(() => route.path.startsWith('/overview'))
const activeNode = computed(() => data.activeNode?.name || '—')
const healthState = computed(() => (data.activeGroup ? 'ok' : 'warn'))
const isSseLive = computed(() => data.eventsStatus === 'open')
const syncBadgeClass = computed(() => {
  if (data.eventsStatus === 'open') return 'live'
  if (data.eventsStatus === 'reconnecting' || data.eventsStatus === 'connecting') return 'warn'
  return 'poll'
})
const syncBadgeTooltip = computed(() => {
  if (data.eventsStatus === 'open') return 'SSE 实时推送已连接 · 6s 心跳'
  if (data.eventsStatus === 'reconnecting') return 'SSE 重连中 · 2.5s 轮询兜底'
  if (data.eventsStatus === 'connecting') return 'SSE 连接中 · 2.5s 轮询'
  return '轮询同步模式 · 2.5s'
})

let lightTimer = null
let historyTimer = null
let signingOut = false

async function signOut() {
  if (signingOut) return
  signingOut = true
  stopPolling()
  try {
    await auth.signOut()
    await router.push('/login')
  } finally {
    signingOut = false
    if (auth.authed) startPolling()
  }
}
provide('signOut', signOut)

function scheduleLightTimer() {
  if (lightTimer) clearInterval(lightTimer)
  lightTimer = null
  if (!auth.authed || signingOut) return
  const intervalMs = data.eventsStatus === 'open' ? 6000 : 2500
  lightTimer = setInterval(() => data.refreshLight(), intervalMs)
}

function startPolling() {
  stopPolling()
  data.refreshAll()
  data.startEventStream()
  resumeUpgradeTracking()
  scheduleLightTimer()
  historyTimer = setInterval(() => data.refreshHistory(), 10000)
}

function stopPolling() {
  if (lightTimer) clearInterval(lightTimer)
  if (historyTimer) clearInterval(historyTimer)
  lightTimer = null
  historyTimer = null
  data.stopEventStream()
  stopUpgradeTracking()
}

function reloadForNewVersion() {
  dismissUpgradeBanner()
  if (typeof window !== 'undefined') window.location.reload()
}

watch(
  () => auth.authed,
  (authed) => {
    if (authed) startPolling()
    else stopPolling()
  },
  { immediate: true }
)

watch(
  () => data.eventsStatus === 'open',
  () => {
    if (auth.authed) scheduleLightTimer()
  }
)

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', handleGlobalKeydown)
  }
  fetchUiMeta()
    .then((meta) => {
      if (meta?.console_title) setConsoleTitle(meta.console_title)
    })
    .catch(() => {})
})

function clearNetConfirmBanner() {
  data.clearNetworkConfirmToast()
}

let netConfirmAutoHideTimer = null
watch(
  () => data.networkConfirmToast,
  (toast) => {
    if (netConfirmAutoHideTimer) {
      clearTimeout(netConfirmAutoHideTimer)
      netConfirmAutoHideTimer = null
    }
    if (toast && (toast.kind === 'ok' || toast.kind === 'warn')) {
      netConfirmAutoHideTimer = setTimeout(() => {
        data.clearNetworkConfirmToast()
      }, 9000)
    }
  }
)

onUnmounted(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleGlobalKeydown)
  }
  stopPolling()
  if (netConfirmAutoHideTimer) {
    clearTimeout(netConfirmAutoHideTimer)
    netConfirmAutoHideTimer = null
  }
})
</script>

<template>
  <div
    v-if="data.networkConfirmToast"
    class="global-net-toast"
    :class="data.networkConfirmToast.kind"
    role="status"
  >
    <span class="global-net-toast-dot"></span>
    <span class="global-net-toast-text">{{ data.networkConfirmToast.text }}</span>
    <button
      type="button"
      class="global-net-toast-close"
      aria-label="关闭提示"
      @click="clearNetConfirmBanner"
    >×</button>
  </div>

  <div
    v-if="auth.authed && !isLogin && upgradeState.visible"
    class="global-upgrade-capsule"
    :class="[upgradeState.status, { stacked: !!data.networkConfirmToast }]"
    role="status"
    aria-live="polite"
    :title="upgradeState.detail"
  >
    <span class="guc-dot" :class="{ pulse: upgradeState.status === 'running' || upgradeState.status === 'recovering' }"></span>
    <span class="guc-title">{{ upgradeState.title }}</span>
    <div class="guc-track" aria-hidden="true">
      <div
        class="guc-fill"
        :class="{ indet: upgradeState.status === 'recovering' }"
        :style="upgradeState.status === 'recovering' ? undefined : { width: `${upgradeState.progress}%` }"
      ></div>
    </div>
    <span class="guc-pct mono">{{ upgradeState.pctLabel }}</span>
    <button
      v-if="upgradeState.status === 'done'"
      type="button"
      class="guc-btn primary"
      @click="reloadForNewVersion"
    >刷新页面</button>
    <button
      v-else-if="upgradeState.status === 'error'"
      type="button"
      class="guc-btn"
      @click="dismissUpgradeBanner"
    >关闭</button>
  </div>

  <div v-if="isLogin" class="login-shell">
    <router-view />
  </div>

  <div v-else class="shell">
    <aside class="side" :class="{ open: navOpen }">
      <div
        class="brand"
        :data-label="consoleTitle"
        :title="consoleTitle"
        @mouseenter="brandLogoRef?.triggerReveal?.()"
      >
        <div class="brand-mark">
          <BrandPlaneLogo ref="brandLogoRef" :size="28" animated />
        </div>
      </div>

      <span class="side-sep" aria-hidden="true"></span>

      <nav class="nav">
        <router-link
          v-for="item in nav"
          :key="item.path"
          :to="item.path"
          class="nav-item"
          active-class="active"
          :data-label="item.label"
          @click="navOpen = false"
        >
          <svg v-if="item.path === '/overview'" viewBox="0 0 24 24">
            <path d="M3 12h3l2.5-7 3.5 14 3-9 2 2h4" />
          </svg>
          <svg v-else-if="item.path === '/nodes'" viewBox="0 0 24 24">
            <rect x="3" y="3" width="7" height="7" rx="1.5" />
            <rect x="14" y="3" width="7" height="7" rx="1.5" />
            <rect x="3" y="14" width="7" height="7" rx="1.5" />
            <rect x="14" y="14" width="7" height="7" rx="1.5" />
          </svg>
          <svg v-else-if="item.path === '/rules'" viewBox="0 0 24 24">
            <circle cx="6" cy="6" r="2.2" />
            <circle cx="18" cy="18" r="2.2" />
            <circle cx="18" cy="6" r="2.2" />
            <path d="M8.2 6H15.8M6 8.2v3.6a4 4 0 0 0 4 4h5.8" />
          </svg>
          <svg v-else viewBox="0 0 24 24" class="settings-sliders-ico">
            <path d="M4 6h6M14 6h6" />
            <circle cx="12" cy="6" r="2" />
            <path d="M4 12h10M18 12h2" />
            <circle cx="16" cy="12" r="2" />
            <path d="M4 18h3M11 18h9" />
            <circle cx="9" cy="18" r="2" />
          </svg>
          <span class="nav-label">{{ item.label }}</span>
        </router-link>

        <button
          type="button"
          class="nav-item mobile-theme-btn"
          :title="themeLabel"
          :aria-label="themeLabel"
          @click="toggleTheme"
        >
          <svg v-if="isLight" viewBox="0 0 24 24">
            <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />
          </svg>
          <svg v-else viewBox="0 0 24 24">
            <circle cx="12" cy="12" r="4" />
            <path d="M12 2.5v2.2M12 19.3v2.2M4.9 4.9l1.6 1.6M17.5 17.5l1.6 1.6M2.5 12h2.2M19.3 12h2.2M4.9 19.1l1.6-1.6M17.5 6.5l1.6-1.6" />
          </svg>
          <span class="nav-label">{{ isLight ? '深色' : '白天' }}</span>
        </button>
      </nav>

      <div class="side-foot">
        <div
          class="side-status-pill"
          :class="syncBadgeClass"
          :data-label="sideStatusTooltip"
          :aria-label="sideStatusTooltip"
        >
          <span class="status-dot" :class="healthState"></span>
          <span class="side-status-code">{{ isSseLive ? 'SSE' : 'POLL' }}</span>
        </div>

        <div class="side-tools">
          <button
            type="button"
            class="icon-btn"
            :title="themeLabel"
            :aria-label="themeLabel"
            :data-label="themeLabel"
            @click="toggleTheme"
          >
            <svg v-if="isLight" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor"
                 stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />
            </svg>
            <svg v-else viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor"
                 stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="4" />
              <path d="M12 2.5v2.2M12 19.3v2.2M4.9 4.9l1.6 1.6M17.5 17.5l1.6 1.6M2.5 12h2.2M19.3 12h2.2M4.9 19.1l1.6-1.6M17.5 6.5l1.6-1.6" />
            </svg>
          </button>
          <button class="icon-btn" title="刷新" data-label="刷新" :disabled="data.loading" @click="data.refreshAll()">
            <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor"
                 stroke-width="1.8" stroke-linecap="round">
              <path d="M20 11a8 8 0 1 0-2.3 5.7" />
              <path d="M20 5v6h-6" />
            </svg>
          </button>
          <button class="icon-btn danger-btn" title="退出登录" data-label="退出登录" @click="signOut">
            <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor"
                 stroke-width="1.8" stroke-linecap="round">
              <path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4" />
              <path d="M10 8l-4 4 4 4M6 12h9" />
            </svg>
          </button>
        </div>
      </div>
    </aside>

    <main class="main" :class="{ 'is-overview': isOverview }">
      <div v-if="data.error" class="alert main-error-alert">{{ data.error }}</div>
      <router-view />
    </main>

    <div v-if="cmdOpen" class="cmd-backdrop" @click="cmdOpen = false">
      <div class="cmd-box" role="dialog" aria-modal="true" aria-label="快捷命令面板" @click.stop>
        <input
          ref="cmdInputEl"
          v-model="cmdQuery"
          type="text"
          class="cmd-input"
          placeholder="搜索页面、节点或快捷操作… (Esc 关闭)"
          @keydown.enter.prevent="cmdItems.length && runCmdItem(cmdItems[0])"
        />
        <div class="cmd-list">
          <button
            v-for="item in cmdItems"
            :key="item.id"
            type="button"
            class="cmd-item"
            @click="runCmdItem(item)"
          >
            <span class="cmd-group">{{ item.group }}</span>
            <span class="cmd-label">{{ item.label }}</span>
            <span v-if="item.active" class="cmd-active">当前</span>
          </button>
          <div v-if="!cmdItems.length" class="cmd-empty">无匹配命令</div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.shell {
  display: flex;
  height: 100%;
  height: 100vh;
  height: 100dvh;
  background: var(--ground);
  overflow: hidden;
}

.login-shell {
  width: 100%;
  min-height: 100%;
  min-height: 100vh;
  min-height: 100dvh;
  height: 100%;
  padding: 0;
  overflow-x: hidden;
  overflow-y: auto;
  -webkit-overflow-scrolling: touch;
  position: relative;
  background: #e8edf2;
}

.global-net-toast {
  position: fixed;
  top: 16px;
  left: 50%;
  transform: translateX(-50%);
  z-index: 2000;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  max-width: min(560px, calc(100vw - 24px));
  padding: 9px 12px 9px 14px;
  border-radius: 10px;
  background: var(--panel-solid);
  border: 1px solid var(--line);
  color: var(--ink);
  font-size: var(--fs-sm);
  box-shadow: var(--shadow-elevated);
}

.global-net-toast.ok {
  border-color: color-mix(in srgb, var(--ok) 55%, var(--line));
}

.global-net-toast.warn {
  border-color: color-mix(in srgb, var(--warn) 55%, var(--line));
}

.global-net-toast.bad {
  border-color: color-mix(in srgb, var(--bad) 55%, var(--line));
}

.global-net-toast-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex: 0 0 auto;
  background: var(--accent);
}

.global-net-toast.ok .global-net-toast-dot {
  background: var(--ok);
}

.global-net-toast.warn .global-net-toast-dot {
  background: var(--warn);
}

.global-net-toast.bad .global-net-toast-dot {
  background: var(--bad);
}

.global-net-toast-text {
  line-height: 1.4;
}

.global-net-toast-close {
  flex: 0 0 auto;
  width: 22px;
  height: 22px;
  padding: 0;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--ink-3);
  font-size: 16px;
  line-height: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.global-net-toast-close:hover {
  background: var(--subtle-fill);
  color: var(--ink);
}

/* ---------- 左侧悬浮毛玻璃小胶囊导航 ---------- */
.side {
  position: fixed;
  left: 14px;
  top: 14px;
  z-index: 80;
  width: 48px;
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 10px 0 9px;
  border-radius: 16px;
  border: 1px solid rgba(255, 255, 255, 0.09);
  background: rgba(17, 21, 26, 0.72);
  backdrop-filter: blur(18px) saturate(150%);
  -webkit-backdrop-filter: blur(18px) saturate(150%);
  box-shadow:
    0 10px 30px rgba(0, 0, 0, 0.36),
    inset 0 1px 0 rgba(255, 255, 255, 0.07);
}

html[data-theme="light"] .side {
  border-color: rgba(15, 23, 42, 0.08);
  background: rgba(255, 255, 255, 0.78);
  box-shadow:
    0 8px 26px rgba(15, 23, 42, 0.09),
    inset 0 1px 0 rgba(255, 255, 255, 0.88);
}

.brand {
  position: relative;
  margin-bottom: 0;
}

.brand-mark {
  position: relative;
  isolation: isolate;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: transparent;
  display: grid;
  place-items: center;
  cursor: pointer;
  transition: transform 0.22s ease;
}

.brand-mark::before {
  content: '';
  position: absolute;
  inset: -3px;
  z-index: 0;
  border-radius: 50%;
  background: radial-gradient(circle at 58% 42%, rgba(96, 165, 250, 0.13), transparent 68%);
  opacity: 0.7;
  pointer-events: none;
  transition: opacity 0.32s ease, transform 0.32s ease;
}

.brand:hover .brand-mark::before {
  opacity: 1;
  transform: scale(1.12);
}

html[data-theme="light"] .brand-mark::before {
  background: radial-gradient(circle at 55% 42%, rgba(37, 99, 235, 0.10), transparent 68%);
}

.side-sep {
  width: 22px;
  height: 1px;
  margin: 6px 0;
  background: var(--line-soft);
  flex: 0 0 auto;
}

.nav {
  position: relative;
  width: 100%;
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 0;
  gap: 4px;
  flex: 0 0 auto;
}

.nav-item {
  position: relative;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  border: 1px solid transparent;
  display: grid;
  place-items: center;
  color: var(--ink-3);
  transition: background 0.16s, color 0.16s, border-color 0.16s;
}

.nav-item.mobile-theme-btn {
  display: none;
  background: transparent;
  border: none;
  padding: 0;
}

.nav-label {
  display: none;
}

.nav-item svg {
  width: 17px;
  height: 17px;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.6;
  stroke-linecap: round;
  stroke-linejoin: round;
}

.nav-item:hover {
  background: var(--subtle-fill);
  color: var(--ink-2);
}

html[data-theme="light"] .nav-item:hover {
  color: var(--ink);
}

.nav-item.active {
  background: color-mix(in srgb, var(--accent) 14%, transparent);
  border-color: color-mix(in srgb, var(--accent) 26%, transparent);
  color: #9cb2f2;
}

.nav-item.active svg {
  stroke-width: 1.78;
}

html[data-theme="light"] .nav-item.active {
  background: color-mix(in srgb, var(--accent) 11%, transparent);
  border-color: color-mix(in srgb, var(--accent) 22%, transparent);
  color: var(--accent);
}

/* 悬停提示 */
.brand[data-label]::after,
.nav-item::after,
.side-status-pill[data-label]::after,
.icon-btn[data-label]::after {
  content: attr(data-label);
  position: absolute;
  left: calc(100% + 10px);
  top: 50%;
  transform: translateY(-50%) scale(0.96);
  background: var(--tooltip-bg);
  border: 1px solid var(--line);
  color: var(--ink-2);
  font-size: var(--fs-xs);
  padding: 3px 9px;
  border-radius: 6px;
  white-space: nowrap;
  opacity: 0;
  pointer-events: none;
  box-shadow: var(--tooltip-shadow);
  transition: opacity 0.14s, transform 0.14s;
  z-index: 60;
}

html[data-theme="light"] .brand[data-label]::after,
html[data-theme="light"] .nav-item::after,
html[data-theme="light"] .side-status-pill[data-label]::after,
html[data-theme="light"] .icon-btn[data-label]::after {
  color: var(--ink);
}

.brand[data-label]:hover::after,
.nav-item:hover::after,
.side-status-pill[data-label]:hover::after,
.icon-btn[data-label]:hover::after {
  opacity: 1;
  transform: translateY(-50%) scale(1);
}

.side-foot {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  margin-top: 7px;
  padding-top: 8px;
  border-top: 1px solid var(--line-soft);
  width: 28px;
}

.side-status-pill {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 3px;
  width: 34px;
  padding: 5px 0 4px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  user-select: none;
  cursor: default;
  transition: border-color 0.15s;
}

.side-status-pill.live {
  border-color: color-mix(in srgb, var(--ok) 30%, var(--line-soft));
  background: color-mix(in srgb, var(--ok) 8%, var(--sunk));
}

.side-status-pill.warn {
  border-color: color-mix(in srgb, var(--warn) 32%, var(--line-soft));
}

.side-status-code {
  font-family: var(--mono);
  font-size: 8.5px;
  font-weight: 650;
  letter-spacing: 0.04em;
  line-height: 1;
  color: var(--ink-3);
}

.side-status-pill.live .side-status-code {
  color: var(--ok);
}

.side-status-pill.warn .side-status-code {
  color: var(--warn);
}

.status-dot {
  width: 5.5px;
  height: 5.5px;
  border-radius: 50%;
  background: var(--ink-3);
}

.status-dot.ok {
  background: var(--ok);
  box-shadow: 0 0 6px color-mix(in srgb, var(--ok) 65%, transparent);
}

.status-dot.warn {
  background: var(--warn);
  box-shadow: 0 0 6px color-mix(in srgb, var(--warn) 60%, transparent);
}

.side-tools {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 2px;
  width: 34px;
}

.icon-btn {
  position: relative;
  width: 30px;
  height: 30px;
  padding: 0;
  display: grid;
  place-items: center;
  background: transparent;
  border: none;
  color: var(--ink-3);
  border-radius: 8px;
}

.icon-btn:hover:not(:disabled) {
  background: var(--subtle-fill);
  color: var(--ink-2);
}

.icon-btn.danger-btn:hover:not(:disabled) {
  background: color-mix(in srgb, var(--bad) 14%, transparent);
  color: var(--bad);
}

html[data-theme="light"] .icon-btn:hover:not(:disabled) {
  color: var(--ink);
}

html[data-theme="light"] .icon-btn.danger-btn:hover:not(:disabled) {
  color: var(--bad);
}

.main {
  flex: 1;
  width: 100%;
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow-y: auto;
  overflow-x: clip;
  -webkit-overflow-scrolling: touch;
  background: radial-gradient(1000px 520px at 92% -10%, var(--accent-wash), transparent 64%);
}

@media (min-width: 769px) and (max-width: 1620px) {
  .main:not(.is-overview) {
    padding-left: 64px;
  }
}

.main > * {
  flex: 0 0 auto;
}

.main-error-alert {
  margin: 12px 16px 0;
}

@media (min-width: 769px) {
  .main.is-overview > .main-error-alert {
    margin-left: 78px;
  }
}

@media (hover: none), (pointer: coarse) {
  .brand[data-label]::after,
  .nav-item::after,
  .side-status-pill[data-label]::after,
  .icon-btn[data-label]::after {
    display: none !important;
  }
}

/* ---------- 手机端：底部导航 ---------- */
@media (max-width: 768px) {
  .shell {
    flex-direction: column;
    height: 100vh;
    height: 100dvh;
  }

  .side {
    position: fixed;
    left: 0;
    right: 0;
    top: auto;
    bottom: 0;
    width: 100%;
    height: calc(56px + env(safe-area-inset-bottom));
    flex: 0 0 auto;
    flex-direction: row;
    align-items: center;
    justify-content: space-around;
    padding: 0 max(8px, env(safe-area-inset-left)) env(safe-area-inset-bottom) max(8px, env(safe-area-inset-right));
    border-radius: 0;
    border: none;
    border-top: 1px solid var(--line-soft);
    background: rgba(20, 24, 28, 0.94);
    backdrop-filter: blur(20px);
    -webkit-backdrop-filter: blur(20px);
    box-shadow: none;
    z-index: 100;
  }

  html[data-theme="light"] .side {
    background: rgba(255, 255, 255, 0.94);
    box-shadow: 0 -2px 14px rgba(15, 23, 42, 0.06);
  }

  .brand,
  .side-sep,
  .side-foot {
    display: none;
  }

  .nav {
    flex-direction: row;
    align-items: center;
    justify-content: space-around;
    width: 100%;
    height: 56px;
    padding: 0;
    gap: 2px;
  }

  .nav-item {
    min-width: 48px;
    min-height: 44px;
    width: auto;
    height: 46px;
    padding: 0 10px;
    border-radius: 10px;
    display: inline-flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 2px;
    -webkit-tap-highlight-color: transparent;
  }

  .nav-item.mobile-theme-btn {
    display: inline-flex;
  }

  .nav-label {
    display: block;
    font-size: var(--fs-2xs);
    line-height: 1.1;
    font-weight: 500;
    white-space: nowrap;
  }

  .nav-item.active::before {
    display: none;
  }

  .nav-item::after {
    display: none !important;
  }

  .main {
    flex: 1 1 auto;
    height: 100%;
    min-height: 0;
    padding-bottom: 0;
  }
}

.cmd-backdrop {
  position: fixed;
  inset: 0;
  z-index: 990;
  background: rgba(8, 10, 12, 0.56);
  backdrop-filter: blur(3px);
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding-top: 14vh;
}

.cmd-box {
  width: min(520px, calc(100vw - 32px));
  background: var(--panel-solid);
  border: 1px solid var(--line);
  border-radius: 14px;
  box-shadow: var(--shadow-elevated);
  overflow: hidden;
}

.cmd-input {
  width: 100%;
  box-sizing: border-box;
  border: none;
  border-bottom: 1px solid var(--line-soft);
  background: transparent;
  padding: 13px 16px;
  font-size: var(--fs-md);
  color: var(--ink);
  outline: none;
}

.cmd-list {
  max-height: 320px;
  overflow-y: auto;
  padding: 6px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.cmd-item {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border: none;
  border-radius: 8px;
  background: transparent;
  color: var(--ink);
  font-size: var(--fs-sm);
  text-align: left;
  cursor: pointer;
}

.cmd-item:hover {
  background: var(--subtle-hover);
}

.cmd-group {
  font-size: var(--fs-2xs);
  color: var(--ink-3);
  min-width: 52px;
}

.cmd-label {
  flex: 1 1 auto;
}

.cmd-active {
  font-size: var(--fs-2xs);
  color: var(--ok);
}

.cmd-empty {
  padding: 18px;
  text-align: center;
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

/* Style C: global top-center floating upgrade progress capsule */
.global-upgrade-capsule {
  position: fixed;
  top: 14px;
  left: 50%;
  transform: translateX(-50%);
  z-index: 950;
  display: inline-flex;
  align-items: center;
  gap: 10px;
  max-width: min(600px, calc(100vw - 24px));
  padding: 8px 14px;
  border-radius: 999px;
  background: var(--panel-solid);
  border: 1px solid color-mix(in srgb, var(--accent) 45%, var(--line));
  color: var(--ink);
  font-size: var(--fs-xs);
  box-shadow: var(--shadow-elevated);
}

.global-upgrade-capsule.stacked {
  top: 64px;
}

.global-upgrade-capsule.recovering {
  border-color: color-mix(in srgb, var(--warn) 55%, var(--line));
}

.global-upgrade-capsule.done {
  border-color: color-mix(in srgb, var(--ok) 60%, var(--line));
}

.global-upgrade-capsule.error {
  border-color: color-mix(in srgb, var(--bad) 60%, var(--line));
}

.guc-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex: 0 0 auto;
  background: var(--accent);
}

.guc-dot.pulse {
  animation: guc-pulse 1.15s ease-in-out infinite;
}

.global-upgrade-capsule.recovering .guc-dot { background: var(--warn); }
.global-upgrade-capsule.done .guc-dot { background: var(--ok); }
.global-upgrade-capsule.error .guc-dot { background: var(--bad); }

.guc-title {
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  min-width: 0;
}

.guc-track {
  width: 112px;
  height: 5px;
  border-radius: 999px;
  background: var(--line);
  overflow: hidden;
  flex: 0 0 auto;
}

.guc-fill {
  height: 100%;
  border-radius: 999px;
  background: var(--accent);
  transition: width 0.4s ease;
}

.global-upgrade-capsule.recovering .guc-fill { background: var(--warn); }
.global-upgrade-capsule.done .guc-fill { background: var(--ok); }
.global-upgrade-capsule.error .guc-fill { background: var(--bad); }

.guc-fill.indet {
  width: 42%;
  animation: guc-shimmer 1.25s ease-in-out infinite;
}

.guc-pct {
  font-variant-numeric: tabular-nums;
  font-weight: 600;
  color: var(--accent);
  flex: 0 0 auto;
  white-space: nowrap;
}

.global-upgrade-capsule.recovering .guc-pct { color: var(--warn); }
.global-upgrade-capsule.done .guc-pct { color: var(--ok); }
.global-upgrade-capsule.error .guc-pct { color: var(--bad); }

.guc-btn {
  flex: 0 0 auto;
  padding: 3px 10px;
  border-radius: 999px;
  border: 1px solid var(--line);
  background: transparent;
  color: var(--ink);
  font-size: var(--fs-2xs);
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}

.guc-btn.primary {
  border-color: var(--ok);
  background: var(--ok);
  color: #fff;
}

@keyframes guc-pulse {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.4; transform: scale(0.8); }
}

@keyframes guc-shimmer {
  0% { transform: translateX(-100%); }
  100% { transform: translateX(260%); }
}

@media (max-width: 640px) {
  .global-upgrade-capsule {
    padding: 7px 11px;
    gap: 8px;
  }
  .guc-track {
    display: none;
  }
}
</style>
