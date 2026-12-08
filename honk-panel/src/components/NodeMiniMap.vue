<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { WORLD_ATLAS } from '../data/worldAtlasData'
import { indexFlatAtlas } from '../map/globeMath'
import { theme } from '../theme'

const props = defineProps({
  lat: { type: Number, required: true },
  lon: { type: Number, required: true },
  zoom: { type: Number, default: 5.2 },
  accent: { type: String, default: '' },
  active: { type: Boolean, default: false },
  showCoords: { type: Boolean, default: true },
  pinXRatio: { type: Number, default: 0.54 },
})

// Module-level singleton flat atlas index so N node rows share one precomputed geometry set
let cachedAtlas = null
function getAtlas() {
  if (!cachedAtlas) cachedAtlas = indexFlatAtlas(WORLD_ATLAS)
  return cachedAtlas
}

const wrapRef = ref(null)
const canvasRef = ref(null)
let ro = null

const TILE_SIZE = 256

function lonToWorld(lon, w) {
  return ((lon + 180) / 360) * w
}

function latToWorld(lat, w) {
  const c = Math.max(-85.05112878, Math.min(85.05112878, lat))
  const rad = (c * Math.PI) / 180
  return ((1 - Math.log(Math.tan(rad) + 1 / Math.cos(rad)) / Math.PI) / 2) * w
}

function strokeItems(ctx, items, scaleAtlas, copyOx, oy, cw, ch, padAtlas = 90) {
  const leftAtlas = -copyOx / scaleAtlas - padAtlas
  const rightAtlas = (cw - copyOx) / scaleAtlas + padAtlas
  const topAtlas = -oy / scaleAtlas - padAtlas
  const botAtlas = (ch - oy) / scaleAtlas + padAtlas

  for (const item of items) {
    if (
      item.maxX < leftAtlas ||
      item.minX > rightAtlas ||
      item.maxY < topAtlas ||
      item.minY > botAtlas
    ) {
      continue
    }
    const pts = item.pts
    if (pts.length < 4) continue
    ctx.moveTo(copyOx + pts[0] * scaleAtlas, oy + pts[1] * scaleAtlas)
    for (let i = 2; i < pts.length; i += 2) {
      ctx.lineTo(copyOx + pts[i] * scaleAtlas, oy + pts[i + 1] * scaleAtlas)
    }
    if (item.closed) ctx.closePath()
  }
}

function fmtCoord(lat, lon) {
  const ns = lat >= 0 ? 'N' : 'S'
  const ew = lon >= 0 ? 'E' : 'W'
  return `${Math.abs(lat).toFixed(2)}°${ns} ${Math.abs(lon).toFixed(2)}°${ew}`
}

function draw() {
  const wrap = wrapRef.value
  const cv = canvasRef.value
  if (!wrap || !cv) return

  const cw = wrap.clientWidth
  const ch = wrap.clientHeight
  if (!cw || !ch) return

  const dpr = Math.min(window.devicePixelRatio || 1, 2)
  const tw = Math.max(1, Math.round(cw * dpr))
  const th = Math.max(1, Math.round(ch * dpr))
  if (cv.width !== tw || cv.height !== th) {
    cv.width = tw
    cv.height = th
  }

  const ctx = cv.getContext('2d')
  if (!ctx) return
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
  ctx.clearRect(0, 0, cw, ch)

  const isLight = theme.value === 'light'
  const atlas = getAtlas()
  const w = TILE_SIZE * Math.pow(2, props.zoom)
  const scaleAtlas = w / atlas.W

  const cxWorld = lonToWorld(props.lon, w)
  const cyWorld = latToWorld(props.lat, w)
  const pinX = cw * props.pinXRatio
  const pinY = ch * 0.52
  const ox = pinX - cxWorld
  const oy = pinY - cyWorld

  const minCopy = Math.floor(-ox / w) - 1
  const maxCopy = Math.ceil((cw - ox) / w) + 1

  // 1. Subtle cartographic ocean background
  const oceanGrad = ctx.createLinearGradient(0, 0, cw, ch)
  if (isLight) {
    oceanGrad.addColorStop(0, '#dbeaf8')
    oceanGrad.addColorStop(1, '#cde0f3')
  } else {
    oceanGrad.addColorStop(0, '#0f2035')
    oceanGrad.addColorStop(1, '#091524')
  }
  ctx.fillStyle = oceanGrad
  ctx.fillRect(0, 0, cw, ch)

  // 2. Subtle graticule hairlines
  ctx.strokeStyle = isLight ? 'rgba(37, 99, 235, 0.08)' : 'rgba(148, 196, 242, 0.07)'
  ctx.lineWidth = 0.7
  const stepDeg = 5
  const startLon = Math.floor((props.lon - 25) / stepDeg) * stepDeg
  for (let lon = startLon; lon <= props.lon + 25; lon += stepDeg) {
    const sx = ox + lonToWorld(lon, w)
    if (sx < 0 || sx > cw) continue
    ctx.beginPath()
    ctx.moveTo(sx, 0)
    ctx.lineTo(sx, ch)
    ctx.stroke()
  }
  const startLat = Math.floor((props.lat - 15) / stepDeg) * stepDeg
  for (let lat = startLat; lat <= props.lat + 15; lat += stepDeg) {
    if (lat < -80 || lat > 80) continue
    const sy = oy + latToWorld(lat, w)
    if (sy < 0 || sy > ch) continue
    ctx.beginPath()
    ctx.moveTo(0, sy)
    ctx.lineTo(cw, sy)
    ctx.stroke()
  }

  // 3. Natural Earth 50m Land, Admin1, Lakes & Borders
  const landFill = isLight ? '#f4f8fc' : '#234465'
  const coastStroke = isLight ? 'rgba(71, 108, 148, 0.56)' : 'rgba(122, 178, 228, 0.42)'
  const borderStroke = isLight ? 'rgba(100, 126, 158, 0.38)' : 'rgba(10, 22, 36, 0.55)'
  const adminStroke = isLight ? 'rgba(120, 145, 174, 0.28)' : 'rgba(130, 180, 224, 0.16)'
  const lakeFill = isLight ? '#cde0f3' : '#0b192a'

  for (let c = minCopy; c <= maxCopy; c++) {
    const copyOx = ox + c * w

    ctx.beginPath()
    strokeItems(ctx, atlas.land, scaleAtlas, copyOx, oy, cw, ch, 100)
    ctx.fillStyle = landFill
    ctx.fill()
    ctx.strokeStyle = coastStroke
    ctx.lineWidth = 0.85
    ctx.stroke()

    ctx.beginPath()
    strokeItems(ctx, atlas.admin1, scaleAtlas, copyOx, oy, cw, ch, 70)
    ctx.strokeStyle = adminStroke
    ctx.lineWidth = 0.55
    ctx.stroke()

    ctx.beginPath()
    strokeItems(ctx, atlas.lakes, scaleAtlas, copyOx, oy, cw, ch, 50)
    ctx.fillStyle = lakeFill
    ctx.fill()

    ctx.beginPath()
    strokeItems(ctx, atlas.borders, scaleAtlas, copyOx, oy, cw, ch, 70)
    ctx.strokeStyle = borderStroke
    ctx.lineWidth = 0.8
    ctx.stroke()
  }

  // 4. Subtle approach flight vector curve entering pin from the left
  const accentColor = props.accent || (isLight ? '#2563eb' : '#60a5fa')
  ctx.save()
  const arcGrad = ctx.createLinearGradient(0, pinY + 8, pinX, pinY)
  arcGrad.addColorStop(0, 'rgba(0,0,0,0)')
  arcGrad.addColorStop(0.55, accentColor)
  arcGrad.addColorStop(1, accentColor)
  ctx.strokeStyle = arcGrad
  ctx.globalAlpha = props.active ? 0.85 : 0.48
  ctx.lineWidth = props.active ? 1.8 : 1.25
  if (!props.active) ctx.setLineDash([4, 4])
  ctx.beginPath()
  ctx.moveTo(-10, pinY + ch * 0.16)
  ctx.quadraticCurveTo(pinX * 0.48, pinY - ch * 0.24, pinX, pinY)
  ctx.stroke()
  ctx.restore()

  // 5. Soft radial highlight behind pin
  ctx.save()
  const rad = ctx.createRadialGradient(pinX, pinY, 1, pinX, pinY, props.active ? 26 : 18)
  rad.addColorStop(0, accentColor)
  rad.addColorStop(1, 'rgba(0,0,0,0)')
  ctx.globalAlpha = props.active ? 0.34 : 0.18
  ctx.fillStyle = rad
  ctx.beginPath()
  ctx.arc(pinX, pinY, props.active ? 26 : 18, 0, Math.PI * 2)
  ctx.fill()
  ctx.restore()
}

onMounted(() => {
  draw()
  if (typeof ResizeObserver !== 'undefined' && wrapRef.value) {
    ro = new ResizeObserver(() => draw())
    ro.observe(wrapRef.value)
  }
})

onBeforeUnmount(() => {
  if (ro) ro.disconnect()
})

watch(
  () => [props.lat, props.lon, props.zoom, props.accent, props.active, props.pinXRatio, theme.value],
  () => draw()
)
</script>

<template>
  <div
    ref="wrapRef"
    class="node-mini-map"
    :class="{ active }"
    :style="accent ? { '--pin-color': accent } : null"
    aria-hidden="true"
  >
    <canvas ref="canvasRef" class="nmm-canvas"></canvas>
    <span class="nmm-pin" :style="{ left: `${(pinXRatio * 100).toFixed(1)}%` }">
      <i class="nmm-halo"></i>
      <i class="nmm-core"></i>
    </span>
    <span v-if="showCoords" class="nmm-coord mono">{{ fmtCoord(lat, lon) }}</span>
  </div>
</template>

<style scoped>
.node-mini-map {
  position: relative;
  width: 100%;
  height: 100%;
  overflow: hidden;
  pointer-events: none;
  user-select: none;
}

.nmm-canvas {
  display: block;
  width: 100%;
  height: 100%;
}

.nmm-pin {
  position: absolute;
  left: 56%;
  top: 52%;
  width: 8px;
  height: 8px;
  transform: translate(-50%, -50%);
}

.nmm-core {
  position: absolute;
  inset: 0;
  border-radius: 50%;
  background: var(--pin-color, var(--accent));
  border: 1.5px solid #ffffff;
  box-shadow: 0 0 10px var(--pin-color, var(--accent));
}

.nmm-halo {
  position: absolute;
  inset: -6px;
  border-radius: 50%;
  border: 1.4px solid var(--pin-color, var(--accent));
  opacity: 0.7;
  animation: nmmPulse 2.4s ease-out infinite;
}

.node-mini-map.active .nmm-halo {
  inset: -8px;
  border-width: 1.8px;
  animation-duration: 1.8s;
}

@keyframes nmmPulse {
  0% {
    transform: scale(0.55);
    opacity: 0.9;
  }
  75% {
    transform: scale(1.65);
    opacity: 0;
  }
  100% {
    transform: scale(1.65);
    opacity: 0;
  }
}

.nmm-coord {
  position: absolute;
  bottom: 4px;
  right: 10px;
  font-size: 9px;
  letter-spacing: 0.03em;
  color: rgba(206, 224, 244, 0.58);
  text-shadow: 0 1px 4px rgba(5, 10, 18, 0.85);
}

html[data-theme='light'] .nmm-coord {
  color: rgba(51, 78, 112, 0.65);
  text-shadow: 0 1px 3px rgba(255, 255, 255, 0.92);
}

@media (prefers-reduced-motion: reduce) {
  .nmm-halo {
    animation: none;
    opacity: 0.35;
  }
}
</style>
