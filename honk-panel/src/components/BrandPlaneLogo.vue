<script setup>
import { computed, onMounted, onUnmounted, ref, useId } from 'vue'
import { theme } from '../theme'

const props = defineProps({
  size: {
    type: [Number, String],
    default: 34,
  },
  animated: {
    type: Boolean,
    default: true,
  },
  tone: {
    type: String,
    default: 'brand', // 'brand' | 'mono'
  },
})

const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '')
const arcGradId = `plane-arc-${uid}`
const jetGradId = `plane-jet-${uid}`
const glowFilterId = `plane-glow-${uid}`

const isLight = computed(() => theme.value === 'light')

const palette = computed(() => {
  if (props.tone === 'mono') {
    return {
      arcStart: 'currentColor',
      arcMid: 'currentColor',
      arcEnd: 'currentColor',
      jetStart: 'currentColor',
      jetMid: 'currentColor',
      jetEnd: 'currentColor',
      spine: 'rgba(255, 255, 255, 0.35)',
    }
  }
  if (isLight.value) {
    return {
      arcStart: '#93c5fd',
      arcMid: '#3b82f6',
      arcEnd: '#1d4ed8',
      jetStart: '#3b82f6',
      jetMid: '#2563eb',
      jetEnd: '#1e3a8a',
      spine: 'rgba(255, 255, 255, 0.52)',
    }
  }
  return {
    arcStart: '#38bdf8',
    arcMid: '#60a5fa',
    arcEnd: '#bae6fd',
    jetStart: '#ffffff',
    jetMid: '#dbeafe',
    jetEnd: '#7db4ff',
    spine: 'rgba(255, 255, 255, 0.72)',
  }
})

// 阶段：'idle'（稳重静止）| 'fade'（悬停前轻柔淡出）| 'pre'（隐藏就位）| 'show'（1.85s 缓缓渐现滑入）
const phase = ref('idle')
let timers = []
let rafIds = []
let busyUntil = 0

function clearPending() {
  for (const t of timers) clearTimeout(t)
  for (const id of rafIds) cancelAnimationFrame(id)
  timers = []
  rafIds = []
}

function prefersReducedMotion() {
  if (typeof window === 'undefined' || !window.matchMedia) return false
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

function startSlowEmerge(withSoftFade = false) {
  if (!props.animated || prefersReducedMotion()) {
    phase.value = 'idle'
    return
  }
  clearPending()
  const beginReveal = () => {
    phase.value = 'pre'
    const id1 = requestAnimationFrame(() => {
      const id2 = requestAnimationFrame(() => {
        phase.value = 'show'
        timers.push(
          setTimeout(() => {
            phase.value = 'idle'
          }, 2100)
        )
      })
      rafIds.push(id2)
    })
    rafIds.push(id1)
  }

  if (withSoftFade) {
    phase.value = 'fade'
    timers.push(setTimeout(beginReveal, 180))
  } else {
    beginReveal()
  }
}

function triggerReveal() {
  if (!props.animated || prefersReducedMotion()) return
  const now = Date.now()
  if (now < busyUntil) return
  busyUntil = now + 2350
  startSlowEmerge(true)
}

onMounted(() => {
  if (props.animated && !prefersReducedMotion()) {
    busyUntil = Date.now() + 2150
    startSlowEmerge(false)
  }
})

onUnmounted(() => {
  clearPending()
})

defineExpose({ triggerReveal })
</script>

<template>
  <svg
    class="brand-plane-svg"
    :class="`phase-${phase}`"
    :width="size"
    :height="size"
    viewBox="0 0 36 36"
    fill="none"
    aria-hidden="true"
    @mouseenter="triggerReveal"
  >
    <defs>
      <!-- 航迹微弧：从左下柔雾渐显至机尾亮点 -->
      <linearGradient :id="arcGradId" x1="3.4" y1="29.6" x2="17.2" y2="16.2" gradientUnits="userSpaceOnUse">
        <stop offset="0%" :stop-color="palette.arcStart" stop-opacity="0" />
        <stop offset="48%" :stop-color="palette.arcMid" stop-opacity="0.56" />
        <stop offset="100%" :stop-color="palette.arcEnd" stop-opacity="0.98" />
      </linearGradient>

      <!-- 流线飞机双色调渐变（objectBoundingBox 精确覆盖机身与后掠双翼） -->
      <linearGradient :id="jetGradId" x1="15%" y1="5%" x2="88%" y2="95%">
        <stop offset="0%" :stop-color="palette.jetStart" />
        <stop offset="52%" :stop-color="palette.jetMid" />
        <stop offset="100%" :stop-color="palette.jetEnd" />
      </linearGradient>

      <filter :id="glowFilterId" filterUnits="userSpaceOnUse" x="-4" y="-4" width="44" height="44">
        <feGaussianBlur stdDeviation="1.35" />
      </filter>
    </defs>

    <g class="emblem-stage">
      <!-- 下方大圆微弧航迹（柔和光晕 + 纤细主线） -->
      <path
        class="flight-arc-glow"
        d="M 3.4 29.6 Q 9.8 20.6 16.8 16.5"
        :stroke="`url(#${arcGradId})`"
        stroke-width="3.2"
        stroke-linecap="round"
        :filter="`url(#${glowFilterId})`"
        pathLength="100"
      />
      <path
        class="flight-arc"
        d="M 3.4 29.6 Q 9.8 20.6 16.8 16.5"
        :stroke="`url(#${arcGradId})`"
        stroke-width="1.65"
        stroke-linecap="round"
        pathLength="100"
      />

      <!-- 极简后掠翼流线飞机（与航迹切线 -28° 无缝衔接，从柔雾中缓缓滑入定格） -->
      <g class="plane-glide">
        <g transform="translate(23.4 13.0) rotate(-28) scale(0.96)">
          <path
            class="plane-body"
            d="M 9.4 0 C 8.2 -1.05 5.8 -1.35 3.2 -1.35 L -2.4 -8.2 C -2.85 -8.75 -3.7 -8.55 -3.65 -7.85 L -1.55 -1.35 L -5.4 -1.05 L -7.8 -3.65 C -8.15 -4.0 -8.75 -3.82 -8.65 -3.32 L -7.45 -0.45 C -7.95 -0.15 -7.95 0.15 -7.45 0.45 L -8.65 3.32 C -8.75 3.82 -8.15 4.0 -7.8 3.65 L -5.4 1.05 L -1.55 1.35 L -3.65 7.85 C -3.7 8.55 -2.85 8.75 -2.4 8.2 L 3.2 1.35 C 5.8 1.35 8.2 1.05 9.4 0 Z"
            :fill="`url(#${jetGradId})`"
          />
          <!-- 机身脊线微高光，勾勒精致航电立体感 -->
          <path
            class="plane-spine"
            d="M 7.8 0 C 5.0 -0.32 0.4 -0.32 -5.8 -0.14"
            :stroke="palette.spine"
            stroke-width="0.65"
            stroke-linecap="round"
          />
        </g>
      </g>
    </g>
  </svg>
</template>

<style scoped>
.brand-plane-svg {
  display: block;
  position: relative;
  z-index: 1;
  overflow: visible;
}

.emblem-stage {
  opacity: 1;
}

.flight-arc,
.flight-arc-glow {
  stroke-dasharray: 100;
  stroke-dashoffset: 0;
}

.flight-arc {
  opacity: 1;
}

.flight-arc-glow {
  opacity: 0.34;
}

.plane-glide {
  opacity: 1;
  transform: translate(0, 0) scale(1);
  transform-box: fill-box;
  transform-origin: center;
}

/* 悬停重播前轻柔融入雾气（0.18s） */
.brand-plane-svg.phase-fade .emblem-stage {
  opacity: 0;
  transition: opacity 0.18s ease-out;
}

/* 隐藏就位帧（无过渡，瞬时归位到航迹起点） */
.brand-plane-svg.phase-pre .flight-arc,
.brand-plane-svg.phase-pre .flight-arc-glow {
  stroke-dashoffset: 100;
  opacity: 0;
  transition: none;
}

.brand-plane-svg.phase-pre .plane-glide {
  opacity: 0;
  transform: translate(-11.5px, 6.8px) scale(0.84);
  transition: none;
}

/* 缓缓渐现滑入阶段（约 1.85s 丝滑缓出，不晃不跳） */
.brand-plane-svg.phase-show .flight-arc {
  stroke-dashoffset: 0;
  opacity: 1;
  transition:
    stroke-dashoffset 1.75s cubic-bezier(0.22, 1, 0.36, 1),
    opacity 1.1s ease-out;
}

.brand-plane-svg.phase-show .flight-arc-glow {
  stroke-dashoffset: 0;
  opacity: 0.34;
  transition:
    stroke-dashoffset 1.75s cubic-bezier(0.22, 1, 0.36, 1),
    opacity 1.2s ease-out;
}

.brand-plane-svg.phase-show .plane-glide {
  opacity: 1;
  transform: translate(0, 0) scale(1);
  transition:
    transform 1.85s cubic-bezier(0.22, 1, 0.36, 1) 0.1s,
    opacity 1.35s ease-out 0.1s;
}
</style>
