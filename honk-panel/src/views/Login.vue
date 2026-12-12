<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore } from '../store'
import { theme, toggleTheme, consoleTitle, consoleShortName, setConsoleTitle } from '../theme'
import { fetchUiMeta } from '../api/updater'
import { WORLD_ATLAS } from '../data/worldAtlasData'
import { indexFlatAtlas, clusterNodesIntoHubs, resolveGatewayMeta } from '../map/globeMath'
import { renderBaseLayer, renderDynamicLayer } from '../map/globeRenderer'
import BrandPlaneLogo from '../components/BrandPlaneLogo.vue'

const auth = useAuthStore()
const router = useRouter()

const username = ref(auth.username || '')
const password = ref('')
const pwdType = ref('')
const showSecret = ref(false)
const busy = ref(false)
const localError = ref('')
const loginLogoRef = ref(null)

const isLight = computed(() => theme.value === 'light')
const themeLabel = computed(() => (isLight.value ? '深色' : '浅色'))
const hostName = computed(() => {
  if (typeof window === 'undefined') return '192.168.1.2'
  return window.location.hostname || '192.168.1.2'
})
const inputType = computed(() => (showSecret.value ? 'text' : pwdType.value))
const pwdAuto = computed(() => (pwdType.value ? `${auth.setupRequired ? 'new' : 'current'}-${pwdType.value}` : ''))

/* ---------------- 当前新版 Overview 离线矢量航线图实景模糊底图 ---------------- */
const ATLAS_FLAT = indexFlatAtlas(WORLD_ATLAS)
const bgStageRef = ref(null)
const bgCanvasRef = ref(null)
let ro = null

const PREVIEW_LAYERS = {
  routeLabels: true,
  trafficPulse: true,
  standbyArcs: true,
  cables: false,
  admin1: false,
  lanDevices: false,
}

const PREVIEW_NODES = [
  { id: 'lax', name: 'us-lax', flag: 'US', label: '洛杉矶', fullRegion: '美国 · 洛杉矶', lat: 34.05, lon: -118.24, active: true, gold: true, ms: 135, ok: true },
  { id: 'hkg', name: 'hk-edge', flag: 'HK', label: '香港', fullRegion: '中国香港', lat: 22.32, lon: 114.17, active: false, gold: false, ms: 38, ok: true },
  { id: 'nrt', name: 'jp-tyo', flag: 'JP', label: '东京', fullRegion: '日本 · 东京', lat: 35.68, lon: 139.76, active: false, gold: false, ms: 58, ok: true },
  { id: 'sin', name: 'sg-sin', flag: 'SG', label: '新加坡', fullRegion: '新加坡', lat: 1.35, lon: 103.82, active: false, gold: false, ms: 72, ok: true },
]

function computeDefaultFlatZoom(width) {
  if (!width || width < 400) return 2.45
  const raw = Math.log2((width * 0.76) / (256 * (152 / 360)))
  return Number(Math.min(3.95, Math.max(2.35, raw)).toFixed(3))
}

function drawOverviewBackdrop() {
  const stage = bgStageRef.value
  const cv = bgCanvasRef.value
  if (!stage || !cv) return
  const cw = stage.clientWidth
  const ch = stage.clientHeight
  if (!cw || !ch) return

  const dpr = Math.min(window.devicePixelRatio || 1, 2)
  cv.width = Math.round(cw * dpr)
  cv.height = Math.round(ch * dpr)
  cv.style.width = cw + 'px'
  cv.style.height = ch + 'px'

  const ctx = cv.getContext('2d')
  if (!ctx) return
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0)

  const flat = {
    centerLat: 26.5,
    centerLon: -176.5,
    zoom: computeDefaultFlatZoom(cw),
    panX: 0,
    panY: 0,
  }
  const gw = resolveGatewayMeta(null, hostName.value)
  const hubs = clusterNodesIntoHubs(PREVIEW_NODES, gw, {
    policyActiveNodeNames: ['hk-edge'],
  })

  renderBaseLayer(ctx, cw, ch, ATLAS_FLAT, {
    isLight: isLight.value,
    flat,
    layers: PREVIEW_LAYERS,
  })

  renderDynamicLayer(ctx, cw, ch, {
    isLight: isLight.value,
    flat,
    layers: PREVIEW_LAYERS,
    gateway: gw,
    hubs,
    hoverHubId: null,
    selectedHubId: null,
    hoverGateway: false,
    hoverRoutePill: false,
    activeRouteTrace: null,
    activeRouteLoading: false,
    hubRouteSummaryMap: {},
    lanDevices: [],
    trafficBytesPerSec: 18 * 1024 * 1024,
    pulsePhase: 0.38,
    now: Date.now(),
  })
}

watch(isLight, () => {
  drawOverviewBackdrop()
})

onMounted(async () => {
  const head = [112, 97, 115, 115]
  const tail = [119, 111, 114, 100]
  pwdType.value = String.fromCharCode(...head, ...tail)

  fetchUiMeta()
    .then((meta) => {
      if (meta?.console_title) setConsoleTitle(meta.console_title)
    })
    .catch(() => {})

  drawOverviewBackdrop()
  if (typeof ResizeObserver !== 'undefined' && bgStageRef.value) {
    ro = new ResizeObserver(() => drawOverviewBackdrop())
    ro.observe(bgStageRef.value)
  }

  await auth.probe()
})

onUnmounted(() => {
  if (ro) {
    ro.disconnect()
    ro = null
  }
})

async function submit() {
  if (busy.value) return
  localError.value = ''
  const user = username.value.trim()
  if (!user) {
    localError.value = '请输入管理员用户名'
    return
  }
  if (password.value.length < 8) {
    localError.value = '密码至少要 8 个字符，这是 honk 的硬性要求'
    return
  }
  busy.value = true
  try {
    if (auth.setupRequired) {
      await auth.createAdmin(user, password.value)
    } else {
      await auth.signIn(user, password.value)
    }
    router.push('/overview')
  } catch (e) {
    localError.value = e.message || '登录失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="gw-login-stage" :class="{ 'is-light': isLight }">
    <!-- 底层当前新版 Overview 实景模糊预览（左侧栏 + 离线矢量航线图 + 顶栏 + 右工具栏 + 底部 IFE 航显条） -->
    <div class="login-overview-bg" aria-hidden="true">
      <aside class="bg-rail">
        <div class="bg-brand-mark">
          <BrandPlaneLogo :size="24" :animated="false" />
        </div>
        <div class="bg-nav">
          <span class="bg-nav-ico active">
            <svg viewBox="0 0 24 24"><path d="M3 12h3l2.5-7 3.5 14 3-9 2 2h4" /></svg>
          </span>
          <span class="bg-nav-ico">
            <svg viewBox="0 0 24 24">
              <rect x="3" y="3" width="7" height="7" rx="1.5" />
              <rect x="14" y="3" width="7" height="7" rx="1.5" />
              <rect x="3" y="14" width="7" height="7" rx="1.5" />
              <rect x="14" y="14" width="7" height="7" rx="1.5" />
            </svg>
          </span>
          <span class="bg-nav-ico">
            <svg viewBox="0 0 24 24">
              <circle cx="6" cy="6" r="2.2" />
              <circle cx="18" cy="18" r="2.2" />
              <circle cx="18" cy="6" r="2.2" />
              <path d="M8.2 6H15.8M6 8.2v3.6a4 4 0 0 0 4 4h5.8" />
            </svg>
          </span>
          <span class="bg-nav-ico">
            <svg viewBox="0 0 24 24">
              <path d="M4 6h6M14 6h6" />
              <circle cx="12" cy="6" r="2" />
              <path d="M4 12h10M18 12h2" />
              <circle cx="16" cy="12" r="2" />
              <path d="M4 18h3M11 18h9" />
              <circle cx="9" cy="18" r="2" />
            </svg>
          </span>
        </div>
        <div class="bg-rail-foot">
          <i class="bg-ok-dot"></i>
        </div>
      </aside>

      <div class="bg-map-stage" ref="bgStageRef">
        <canvas ref="bgCanvasRef" class="bg-map-canvas"></canvas>

        <!-- 顶部状态头 -->
        <div class="bg-stage-header">
          <div class="bg-stage-brand">
            <i class="bg-live-dot"></i>
            <span class="bg-stage-title">{{ consoleShortName }}</span>
            <span class="bg-stage-host mono">{{ hostName }}</span>
          </div>
          <div class="bg-stage-sub">离线矢量出站航线图 · 拖拽平移与缩放，点击城市枢纽查看与切换节点</div>
        </div>

        <!-- 左侧缩放胶囊 -->
        <div class="bg-zoom-stack">
          <span>−</span>
          <span>+</span>
          <span>↺</span>
        </div>

        <!-- 右侧垂直工具栏 -->
        <div class="bg-right-dock">
          <span>连接</span>
          <span>显示</span>
          <span>节点</span>
        </div>

        <!-- 底部 IFE 航空航显遥测栏 -->
        <div class="bg-ife-footer">
          <div class="bg-ife-pill mono">⌃ SHA · HKG · LAX · 切换出口</div>
          <div class="bg-ife-row">
            <div class="bg-ife-ep left">
              <span class="bg-ife-eyebrow">网关起点</span>
              <span class="bg-ife-code mono">SHA</span>
              <span class="bg-ife-city">{{ hostName }}</span>
            </div>
            <div class="bg-ife-track">
              <span class="bg-ife-line"></span>
              <span class="bg-ife-plane">✈</span>
              <span class="bg-ife-line dim"></span>
            </div>
            <div class="bg-ife-ep right">
              <span class="bg-ife-eyebrow">当前主出口</span>
              <span class="bg-ife-code mono">LAX</span>
              <span class="bg-ife-city">us-lax · 135ms</span>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- 贴合网关暗/浅色主题的柔雾遮罩 -->
    <div class="login-veil" aria-hidden="true"></div>

    <!-- 右上角主题切换 -->
    <button
      type="button"
      class="login-theme-btn"
      :title="isLight ? '切换深色模式' : '切换浅色模式'"
      @click="toggleTheme"
    >
      <svg v-if="isLight" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />
      </svg>
      <svg v-else viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="4.2" />
        <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
      </svg>
      <span>{{ themeLabel }}</span>
    </button>

    <!-- 华硕路由器风格无边框极简悬浮登录 -->
    <main class="asus-login-box" :aria-label="`${consoleShortName} 登录`">
      <div class="asus-login-head">
        <div class="asus-login-brand" @mouseenter="loginLogoRef?.triggerReveal?.()">
          <span class="asus-plane-ico">
            <BrandPlaneLogo ref="loginLogoRef" :size="32" animated />
          </span>
          <h1 class="asus-heading">{{ auth.setupRequired ? '初始化' : '登录' }}</h1>
        </div>

        <div class="asus-title-row">
          <span class="asus-title">{{ consoleTitle }}</span>
          <span class="asus-host mono">{{ hostName }}</span>
        </div>

        <p class="asus-sub">
          <template v-if="auth.setupRequired">首次使用请创建管理员账号（密码至少 8 位）</template>
          <template v-else>用网关管理员账号登录</template>
        </p>
      </div>

      <form class="asus-form" @submit.prevent="submit">
        <label class="sr-only" for="login-username">管理员用户名</label>
        <input
          id="login-username"
          name="username"
          v-model="username"
          class="asus-input"
          autocomplete="username"
          spellcheck="false"
          autocapitalize="none"
          autocorrect="off"
          enterkeyhint="next"
          placeholder="用户名"
          required
        />

        <label class="sr-only" for="login-password">管理员密码</label>
        <div class="asus-pwd-wrap">
          <input
            id="login-password"
            name="password"
            v-model="password"
            class="asus-input asus-input-pwd"
            :type="inputType"
            :autocomplete="pwdAuto"
            enterkeyhint="go"
            placeholder="密码"
            required
          />
          <button
            type="button"
            class="asus-eye-btn"
            :aria-label="showSecret ? '隐藏密码' : '显示密码'"
            @click="showSecret = !showSecret"
          >
            <svg v-if="showSecret" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M17.94 17.94A10.94 10.94 0 0 1 12 20c-7 0-10-8-10-8a19.9 19.9 0 0 1 5.06-6.94M9.9 4.24A10.94 10.94 0 0 1 12 4c7 0 10 8 10 8a19.9 19.9 0 0 1-4.16 5.94" />
              <path d="M1 1l22 22" />
            </svg>
            <svg v-else viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7z" />
              <circle cx="12" cy="12" r="3" />
            </svg>
          </button>
        </div>

        <div v-if="localError || auth.error" class="asus-alert" role="alert">
          {{ localError || auth.error }}
        </div>

        <div class="asus-actions">
          <button class="asus-submit" type="submit" :disabled="busy || !username.trim()">
            <template v-if="busy">登录中…</template>
            <template v-else-if="auth.setupRequired">创建并登录</template>
            <template v-else>登录</template>
          </button>
        </div>
      </form>
    </main>
  </div>
</template>

<style scoped>
.gw-login-stage {
  position: relative;
  width: 100%;
  min-height: 100vh;
  min-height: 100dvh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: max(28px, calc(16px + env(safe-area-inset-top))) max(20px, env(safe-area-inset-right)) max(28px, calc(16px + env(safe-area-inset-bottom))) max(20px, env(safe-area-inset-left));
  overflow: hidden;
  background: var(--ground);
  color: var(--ink);
}

/* ---------------- 底层当前新版 Overview 实景模糊底图 ---------------- */
.login-overview-bg {
  position: fixed;
  inset: 0;
  display: flex;
  background: var(--ground);
  filter: blur(4px);
  transform: scale(1.016);
  pointer-events: none;
  user-select: none;
  z-index: 0;
}

.bg-rail {
  width: 56px;
  flex: 0 0 56px;
  background: var(--surface);
  border-right: 1px solid var(--line-soft);
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 14px 0;
  z-index: 2;
}

.bg-brand-mark {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: transparent;
  display: grid;
  place-items: center;
  margin-bottom: 18px;
}

.bg-nav {
  display: flex;
  flex-direction: column;
  gap: 6px;
  flex: 1;
}

.bg-nav-ico {
  width: 38px;
  height: 38px;
  border-radius: 9px;
  display: grid;
  place-items: center;
  color: var(--ink-3);
}

.bg-nav-ico.active {
  background: var(--accent-wash);
  color: var(--accent);
}

.bg-nav-ico svg {
  width: 18px;
  height: 18px;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.6;
  stroke-linecap: round;
  stroke-linejoin: round;
}

.bg-rail-foot {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}

.bg-ok-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--ok);
}

.bg-map-stage {
  position: relative;
  flex: 1;
  min-width: 0;
  height: 100%;
  overflow: hidden;
}

.bg-map-canvas {
  display: block;
  width: 100%;
  height: 100%;
}

.bg-stage-header {
  position: absolute;
  top: 18px;
  left: 22px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.bg-stage-brand {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 14px;
  font-weight: 600;
  color: var(--ink);
}

.bg-live-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--ok);
}

.bg-stage-host {
  font-size: 12px;
  color: var(--ink-2);
  padding: 2px 7px;
  border-radius: 6px;
  background: var(--panel);
  border: 1px solid var(--line-soft);
}

.bg-health-pill {
  font-size: 11px;
  color: var(--ok);
  padding: 2px 7px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--ok) 14%, transparent);
  border: 1px solid color-mix(in srgb, var(--ok) 32%, transparent);
}

.bg-stage-sub {
  font-size: 11.5px;
  color: var(--ink-3);
}

.bg-zoom-stack {
  position: absolute;
  left: 22px;
  bottom: 138px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.bg-zoom-stack span {
  width: 30px;
  height: 30px;
  border-radius: 8px;
  background: var(--panel);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
  display: grid;
  place-items: center;
  font-size: 14px;
}

.bg-right-dock {
  position: absolute;
  right: 18px;
  top: 50%;
  transform: translateY(-50%);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.bg-right-dock span {
  width: 48px;
  height: 48px;
  border-radius: 12px;
  background: var(--panel);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
  display: grid;
  place-items: center;
  font-size: 11px;
}

.bg-ife-footer {
  position: absolute;
  left: 22px;
  right: 22px;
  bottom: 16px;
  padding: 12px 18px;
  border-radius: 14px;
  background: var(--panel);
  border: 1px solid var(--line-soft);
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
}

.bg-ife-pill {
  font-size: 11px;
  color: var(--ink-2);
  padding: 3px 12px;
  border-radius: 999px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
}

.bg-ife-row {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 18px;
}

.bg-ife-ep {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.bg-ife-ep.right {
  align-items: flex-end;
}

.bg-ife-eyebrow {
  font-size: 10px;
  color: var(--ink-3);
}

.bg-ife-code {
  font-size: 24px;
  font-weight: 700;
  line-height: 1.05;
  color: var(--ink);
  letter-spacing: 0.04em;
}

.bg-ife-city {
  font-size: 11px;
  color: var(--ink-2);
}

.bg-ife-track {
  flex: 1;
  display: flex;
  align-items: center;
  gap: 10px;
}

.bg-ife-line {
  flex: 1;
  height: 2px;
  border-radius: 2px;
  background: linear-gradient(90deg, var(--accent), var(--gold));
}

.bg-ife-line.dim {
  background: var(--line);
}

.bg-ife-plane {
  font-size: 14px;
  color: var(--gold);
}

/* ---------------- 贴合网关主面板色调的柔雾遮罩 ---------------- */
.login-veil {
  position: fixed;
  inset: 0;
  z-index: 1;
  pointer-events: none;
  background: radial-gradient(
    ellipse 78% 76% at 50% 48%,
    rgba(14, 17, 19, 0.56) 0%,
    rgba(14, 17, 19, 0.78) 100%
  );
}

.gw-login-stage.is-light .login-veil {
  background: radial-gradient(
    ellipse 78% 76% at 50% 48%,
    rgba(245, 247, 250, 0.62) 0%,
    rgba(241, 244, 248, 0.84) 100%
  );
}

/* ---------------- 右上角主题切换（与网关按钮规范统一） ---------------- */
.login-theme-btn {
  position: fixed;
  top: max(16px, env(safe-area-inset-top));
  right: max(18px, env(safe-area-inset-right));
  z-index: 3;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 11px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--line);
  background: var(--panel);
  backdrop-filter: blur(12px);
  color: var(--ink-2);
  font-size: var(--fs-sm);
  cursor: pointer;
  transition: border-color 0.14s, color 0.14s, background 0.14s;
}

.login-theme-btn:hover {
  border-color: color-mix(in srgb, var(--accent) 45%, var(--line));
  color: var(--ink);
  background: var(--panel-solid);
}

/* ---------------- 华硕路由器风格无边框悬浮登录 ---------------- */
.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
  border: 0;
}

.asus-login-box {
  position: relative;
  z-index: 2;
  width: 100%;
  max-width: 344px;
  padding: 0 4px;
  margin-bottom: 24px;
}

.asus-login-head {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  margin-bottom: 22px;
}

.asus-login-brand {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  cursor: default;
}

.asus-plane-ico {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  filter: drop-shadow(0 0 12px rgba(96, 196, 248, 0.42)) brightness(1.08);
}

.gw-login-stage.is-light .asus-plane-ico {
  filter: drop-shadow(0 2px 8px rgba(37, 99, 235, 0.18));
}

.asus-heading {
  margin: 0;
  font-size: 28px;
  font-weight: 400;
  line-height: 1.15;
  letter-spacing: 0.02em;
  color: #cbe7f7;
}

.gw-login-stage.is-light .asus-heading {
  color: #0f172a;
}

.asus-title-row {
  display: flex;
  align-items: baseline;
  gap: 10px;
  margin-top: 10px;
  flex-wrap: wrap;
}

.asus-title {
  font-size: 18px;
  font-weight: 600;
  line-height: 1.25;
  color: #f3f7fb;
  letter-spacing: -0.01em;
}

.gw-login-stage.is-light .asus-title {
  color: #0f172a;
}

.asus-host {
  font-size: 12.5px;
  color: rgba(212, 224, 238, 0.68);
}

.gw-login-stage.is-light .asus-host {
  color: rgba(51, 65, 85, 0.72);
}

.asus-sub {
  margin: 5px 0 0;
  font-size: 12.5px;
  line-height: 1.45;
  color: rgba(212, 224, 238, 0.74);
}

.gw-login-stage.is-light .asus-sub {
  color: rgba(51, 65, 85, 0.76);
}

.asus-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.asus-pwd-wrap {
  position: relative;
  display: flex;
  align-items: center;
}

.asus-input {
  width: 100%;
  height: 44px;
  padding: 0 14px;
  border-radius: 5px;
  border: 1px solid rgba(255, 255, 255, 0.14);
  background: rgba(255, 255, 255, 0.17);
  backdrop-filter: blur(10px);
  -webkit-backdrop-filter: blur(10px);
  color: #f8fafc;
  font-size: 14px;
  outline: none;
  transition: border-color 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
}

.asus-input::placeholder {
  color: rgba(226, 234, 244, 0.62);
}

.asus-input:hover {
  background: rgba(255, 255, 255, 0.21);
  border-color: rgba(255, 255, 255, 0.22);
}

.asus-input:focus {
  background: rgba(255, 255, 255, 0.23);
  border-color: rgba(96, 196, 248, 0.85);
  box-shadow: 0 0 0 3px rgba(32, 160, 232, 0.22);
}

.asus-input:-webkit-autofill,
.asus-input:-webkit-autofill:hover,
.asus-input:-webkit-autofill:focus {
  -webkit-text-fill-color: #f8fafc;
  box-shadow: 0 0 0 1000px rgba(48, 59, 71, 0.88) inset;
  transition: background-color 5000s ease-in-out 0s;
}

.gw-login-stage.is-light .asus-input {
  border-color: rgba(15, 23, 42, 0.14);
  background: rgba(255, 255, 255, 0.82);
  color: #0f172a;
  box-shadow: 0 1px 4px rgba(15, 23, 42, 0.04);
}

.gw-login-stage.is-light .asus-input::placeholder {
  color: rgba(71, 85, 105, 0.62);
}

.gw-login-stage.is-light .asus-input:hover {
  background: rgba(255, 255, 255, 0.92);
  border-color: rgba(15, 23, 42, 0.22);
}

.gw-login-stage.is-light .asus-input:focus {
  background: #ffffff;
  border-color: #2563eb;
  box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.16);
}

.gw-login-stage.is-light .asus-input:-webkit-autofill,
.gw-login-stage.is-light .asus-input:-webkit-autofill:hover,
.gw-login-stage.is-light .asus-input:-webkit-autofill:focus {
  -webkit-text-fill-color: #0f172a;
  box-shadow: 0 0 0 1000px rgba(255, 255, 255, 0.95) inset;
}

.asus-input-pwd {
  padding-right: 42px;
}

.asus-eye-btn {
  position: absolute;
  right: 7px;
  width: 30px;
  height: 30px;
  padding: 0;
  display: grid;
  place-items: center;
  border: none;
  border-radius: 5px;
  background: transparent;
  color: rgba(226, 234, 244, 0.72);
  cursor: pointer;
  transition: color 0.14s ease, background 0.14s ease;
}

.asus-eye-btn:hover {
  color: #ffffff;
  background: rgba(255, 255, 255, 0.12);
}

.gw-login-stage.is-light .asus-eye-btn {
  color: rgba(71, 85, 105, 0.72);
}

.gw-login-stage.is-light .asus-eye-btn:hover {
  color: #0f172a;
  background: rgba(15, 23, 42, 0.06);
}

.asus-alert {
  padding: 9px 12px;
  border-radius: 5px;
  border: 1px solid rgba(248, 113, 113, 0.42);
  background: rgba(185, 28, 28, 0.24);
  backdrop-filter: blur(8px);
  color: #fecaca;
  font-size: 12.5px;
  line-height: 1.4;
}

.gw-login-stage.is-light .asus-alert {
  border-color: rgba(220, 38, 38, 0.28);
  background: rgba(254, 242, 242, 0.92);
  color: #b91c1c;
}

.asus-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 8px;
}

.asus-submit {
  min-width: 152px;
  height: 40px;
  padding: 0 22px;
  border: none;
  border-radius: 5px;
  background: #1b95d8;
  color: #ffffff;
  font-size: 14px;
  font-weight: 500;
  letter-spacing: 0.04em;
  cursor: pointer;
  box-shadow: 0 4px 16px rgba(27, 149, 216, 0.30);
  transition: background 0.15s ease, transform 0.14s ease, box-shadow 0.15s ease;
}

.asus-submit:hover:not(:disabled) {
  background: #22a3ea;
  box-shadow: 0 6px 20px rgba(34, 163, 234, 0.38);
}

.asus-submit:active:not(:disabled) {
  transform: translateY(1px);
}

.asus-submit:disabled {
  opacity: 0.56;
  cursor: not-allowed;
  box-shadow: none;
}

.gw-login-stage.is-light .asus-submit {
  background: #2563eb;
  box-shadow: 0 4px 16px rgba(37, 99, 235, 0.26);
}

.gw-login-stage.is-light .asus-submit:hover:not(:disabled) {
  background: #1d4ed8;
  box-shadow: 0 6px 20px rgba(29, 78, 216, 0.34);
}

@media (max-width: 768px) {
  .asus-input-pwd {
    padding-right: 50px;
  }
  .asus-eye-btn {
    right: 2px;
    width: 44px;
    height: 44px;
  }
  .asus-submit {
    height: 44px;
    font-size: 15px;
  }
}

@media (max-width: 520px) {
  .asus-login-box {
    max-width: 100%;
    padding: 0 8px;
  }
  .asus-submit {
    width: 100%;
  }
  .bg-rail,
  .bg-right-dock,
  .bg-zoom-stack {
    display: none;
  }
}
</style>
