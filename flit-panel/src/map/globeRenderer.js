/**
 * Offline 2D Flat Mercator Vector Map Renderer (Natural Earth 50m).
 * Clean aviation cartography with sleek low-profile route arcs, carrier-tier color coding,
 * traffic-reactive light pulse, dual Dark/Light themes, and zero external map tile requests.
 */

import { getCarrierTierStyle } from './globeMath'

export const SUBMARINE_CABLES = [
  {
    name: 'FASTER · 60T',
    labelIdx: 3,
    pts: [
      [31.55, 121.92],
      [33.2, 130.2],
      [34.98, 139.95],
      [41.8, 165.0],
      [45.6, -162.0],
      [44.2, -138.0],
      [43.12, -124.42],
    ],
  },
  {
    name: 'NCP / TPE',
    labelIdx: 3,
    pts: [
      [30.92, 122.18],
      [25.18, 121.44],
      [28.6, 146.0],
      [33.5, 176.0],
      [35.2, -152.0],
      [34.4, -132.0],
      [33.86, -118.4],
    ],
  },
  {
    name: 'JUPITER',
    labelIdx: 2,
    pts: [
      [34.98, 139.95],
      [38.2, 166.0],
      [39.4, -164.0],
      [37.2, -138.0],
      [33.86, -118.4],
    ],
  },
  {
    name: 'PLCN / AAG',
    labelIdx: 3,
    pts: [
      [22.22, 114.22],
      [19.8, 122.4],
      [13.48, 144.78],
      [18.2, 174.0],
      [21.3, -157.85],
      [28.4, -136.0],
      [33.86, -118.4],
    ],
  },
  {
    name: 'SJC / APCN-2',
    labelIdx: 2,
    pts: [
      [1.32, 103.86],
      [7.8, 108.6],
      [15.4, 112.8],
      [22.22, 114.22],
      [24.6, 120.8],
      [31.2, 122.1],
      [35.12, 129.06],
      [34.98, 139.95],
    ],
  },
]

const TILE_SIZE = 256

function getPalette(isLight) {
  if (isLight) {
    return {
      oceanTop: '#cde0f3',
      oceanMid: '#d6e5f5',
      oceanDeep: '#c7dbf0',
      landTop: '#f6f9fd',
      landBottom: '#eaf1f8',
      coastStroke: 'rgba(84, 114, 148, 0.56)',
      borderStroke: 'rgba(100, 124, 152, 0.42)',
      admin1Stroke: 'rgba(120, 142, 168, 0.30)',
      lakeFill: '#cde0f3',
      gratStroke: 'rgba(37, 79, 135, 0.065)',
      gratSpecial: 'rgba(37, 99, 235, 0.14)',
      cableStroke: 'rgba(37, 99, 235, 0.32)',
      cableLabel: 'rgba(29, 78, 216, 0.62)',
      bottomFadeStart: 'rgba(238, 244, 251, 0)',
      bottomFadeMid: 'rgba(238, 244, 251, 0.78)',
      bottomFadeEnd: 'rgba(238, 244, 251, 0.96)',
      primaryArcGlow: 'rgba(37, 99, 235, 0.24)',
      primaryArcCore: 'rgba(29, 78, 216, 0.95)',
      policyArcCore: 'rgba(16, 150, 102, 0.72)',
      standbyArc: 'rgba(51, 82, 124, 0.24)',
      standbyArcHover: 'rgba(37, 99, 235, 0.68)',
      pulseHead: '#1d4ed8',
      pulseHalo: 'rgba(59, 130, 246, 0.55)',
      hubActiveFill: '#1d4ed8',
      hubActiveRing: 'rgba(29, 78, 216, 0.30)',
      hubPolicyFill: '#0f9f6e',
      hubStandbyFill: '#f8fafc',
      hubStandbyStroke: '#33537a',
      gwFill: '#0f172a',
      gwRing: 'rgba(37, 99, 235, 0.38)',
      labelPrimary: '#0f172a',
      labelSecondary: '#475569',
      labelHalo: 'rgba(244, 248, 253, 0.90)',
      badgeBg: 'rgba(15, 23, 42, 0.84)',
      badgeInk: '#ffffff',
      lanStroke: 'rgba(16, 150, 102, 0.48)',
      lanFill: '#059669',
    }
  }
  return {
    oceanTop: '#0d1f35',
    oceanMid: '#091525',
    oceanDeep: '#060d18',
    landTop: '#2b5378',
    landBottom: '#1c3a57',
    coastStroke: 'rgba(116, 174, 224, 0.38)',
    borderStroke: 'rgba(9, 20, 34, 0.52)',
    admin1Stroke: 'rgba(130, 178, 220, 0.16)',
    lakeFill: '#0b1a2d',
    gratStroke: 'rgba(148, 196, 242, 0.065)',
    gratSpecial: 'rgba(148, 196, 242, 0.13)',
    cableStroke: 'rgba(96, 176, 250, 0.28)',
    cableLabel: 'rgba(147, 197, 253, 0.52)',
    bottomFadeStart: 'rgba(5, 8, 15, 0)',
    bottomFadeMid: 'rgba(5, 8, 15, 0.78)',
    bottomFadeEnd: 'rgba(5, 8, 15, 0.97)',
    primaryArcGlow: 'rgba(176, 222, 255, 0.34)',
    primaryArcCore: 'rgba(255, 255, 255, 0.96)',
    policyArcCore: 'rgba(94, 234, 212, 0.72)',
    standbyArc: 'rgba(168, 206, 244, 0.22)',
    standbyArcHover: 'rgba(226, 242, 255, 0.78)',
    pulseHead: '#ffffff',
    pulseHalo: 'rgba(125, 211, 252, 0.85)',
    hubActiveFill: '#ffffff',
    hubActiveRing: 'rgba(186, 230, 253, 0.42)',
    hubPolicyFill: '#5eead4',
    hubStandbyFill: '#0a1626',
    hubStandbyStroke: 'rgba(226, 238, 252, 0.86)',
    gwFill: '#ffffff',
    gwRing: 'rgba(125, 211, 252, 0.45)',
    labelPrimary: '#f8fbff',
    labelSecondary: 'rgba(186, 206, 228, 0.80)',
    labelHalo: 'rgba(5, 10, 18, 0.85)',
    badgeBg: 'rgba(186, 230, 253, 0.20)',
    badgeInk: '#e0f2fe',
    lanStroke: 'rgba(94, 234, 212, 0.42)',
    lanFill: '#5eead4',
  }
}

/* ---------------- 2D Mercator Projection ---------------- */

export function getWorldW2D(zoom) {
  return TILE_SIZE * Math.pow(2, zoom)
}

function lonToWorld2D(lon, w) {
  return ((lon + 180) / 360) * w
}

function latToWorld2D(lat, w) {
  const c = Math.max(-85.05112878, Math.min(85.05112878, lat))
  const rad = (c * Math.PI) / 180
  return ((1 - Math.log(Math.tan(rad) + 1 / Math.cos(rad)) / Math.PI) / 2) * w
}

export function project2D(lat, lon, cw, ch, flatState) {
  const w = getWorldW2D(flatState.zoom)
  const cxWorld = lonToWorld2D(flatState.centerLon, w) - flatState.panX
  const cyWorld = latToWorld2D(flatState.centerLat, w) - flatState.panY
  let dx = lonToWorld2D(lon, w) - cxWorld
  dx = ((((dx + w / 2) % w) + w) % w) - w / 2
  return {
    x: cw / 2 + dx,
    y: ch / 2 + (latToWorld2D(lat, w) - cyWorld),
  }
}

/* ---------------- Offscreen Base Layer Rendering ---------------- */

function strokeFlatAtlasItems(c2d, items, scaleAtlas, copyOx, oy, cw, ch, padAtlas = 80) {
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
    c2d.moveTo(copyOx + pts[0] * scaleAtlas, oy + pts[1] * scaleAtlas)
    for (let i = 2; i < pts.length; i += 2) {
      c2d.lineTo(copyOx + pts[i] * scaleAtlas, oy + pts[i + 1] * scaleAtlas)
    }
    if (item.closed) c2d.closePath()
  }
}

export function renderBaseLayer(c2d, cw, ch, atlas, state) {
  const { isLight, flat, layers } = state
  const pal = getPalette(isLight)
  c2d.clearRect(0, 0, cw, ch)

  const w = getWorldW2D(flat.zoom)
  const cxWorld = lonToWorld2D(flat.centerLon, w) - flat.panX
  const cyWorld = latToWorld2D(flat.centerLat, w) - flat.panY
  const scaleAtlas = w / atlas.W
  const ox = cw / 2 - cxWorld
  const oy = ch / 2 - cyWorld
  const minCopy = Math.floor(-ox / w) - 1
  const maxCopy = Math.ceil((cw - ox) / w) + 1

  // 1. Ocean backdrop
  const oceanGrad = c2d.createRadialGradient(
    cw * 0.5,
    ch * 0.36,
    Math.min(cw, ch) * 0.08,
    cw * 0.5,
    ch * 0.48,
    Math.max(cw, ch) * 0.82
  )
  oceanGrad.addColorStop(0, pal.oceanTop)
  oceanGrad.addColorStop(0.6, pal.oceanMid)
  oceanGrad.addColorStop(1, pal.oceanDeep)
  c2d.fillStyle = oceanGrad
  c2d.fillRect(0, 0, cw, ch)

  // 2. Subtle graticule
  const lonStep = flat.zoom >= 4.2 ? 15 : 30
  for (let c = minCopy; c <= maxCopy; c++) {
    for (let lon = -180; lon < 180; lon += lonStep) {
      const sx = ox + c * w + lonToWorld2D(lon, w)
      if (sx < -10 || sx > cw + 10) continue
      const isSpecial = lon === 0 || Math.abs(lon) === 180
      c2d.strokeStyle = isSpecial ? pal.gratSpecial : pal.gratStroke
      c2d.lineWidth = isSpecial ? 0.9 : 0.7
      c2d.beginPath()
      c2d.moveTo(sx, 0)
      c2d.lineTo(sx, ch)
      c2d.stroke()
    }
  }
  for (const lat of [-45, -30, -15, 0, 15, 30, 45, 60]) {
    const sy = ch / 2 + (latToWorld2D(lat, w) - cyWorld)
    if (sy < 0 || sy > ch) continue
    c2d.strokeStyle = lat === 0 ? pal.gratSpecial : pal.gratStroke
    c2d.lineWidth = lat === 0 ? 0.9 : 0.7
    c2d.beginPath()
    c2d.moveTo(0, sy)
    c2d.lineTo(cw, sy)
    c2d.stroke()
  }

  // 3. Natural Earth 50m vector land, lakes, borders
  const landGrad = c2d.createLinearGradient(0, 0, 0, ch * 0.85)
  landGrad.addColorStop(0, pal.landTop)
  landGrad.addColorStop(1, pal.landBottom)

  for (let c = minCopy; c <= maxCopy; c++) {
    const copyOx = ox + c * w

    c2d.beginPath()
    strokeFlatAtlasItems(c2d, atlas.land, scaleAtlas, copyOx, oy, cw, ch, 120)
    c2d.fillStyle = landGrad
    c2d.fill()
    c2d.strokeStyle = pal.coastStroke
    c2d.lineWidth = 0.85
    c2d.stroke()

    if (layers.admin1) {
      c2d.beginPath()
      strokeFlatAtlasItems(c2d, atlas.admin1, scaleAtlas, copyOx, oy, cw, ch, 80)
      c2d.strokeStyle = pal.admin1Stroke
      c2d.lineWidth = 0.6
      c2d.stroke()
    }

    c2d.beginPath()
    strokeFlatAtlasItems(c2d, atlas.lakes, scaleAtlas, copyOx, oy, cw, ch, 60)
    c2d.fillStyle = pal.lakeFill
    c2d.fill()

    c2d.beginPath()
    strokeFlatAtlasItems(c2d, atlas.borders, scaleAtlas, copyOx, oy, cw, ch, 80)
    c2d.strokeStyle = pal.borderStroke
    c2d.lineWidth = 0.85
    c2d.stroke()
  }

  // 4. Optional Submarine Cables
  if (layers.cables) {
    c2d.save()
    c2d.strokeStyle = pal.cableStroke
    c2d.lineWidth = 1.05
    c2d.setLineDash([3, 4])
    for (const cable of SUBMARINE_CABLES) {
      const chain = []
      for (let i = 0; i < cable.pts.length; i++) {
        const raw = project2D(cable.pts[i][0], cable.pts[i][1], cw, ch, flat)
        let px = raw.x
        if (i > 0) {
          const prevX = chain[i - 1].x
          while (px - prevX > w / 2) px -= w
          while (px - prevX < -w / 2) px += w
        }
        chain.push({ x: px, y: raw.y })
      }
      for (const shift of [-w, 0, w]) {
        const shifted = chain.map((p) => ({ x: p.x + shift, y: p.y }))
        const minX = Math.min(...shifted.map((p) => p.x))
        const maxX = Math.max(...shifted.map((p) => p.x))
        if (maxX < -40 || minX > cw + 40) continue
        c2d.beginPath()
        c2d.moveTo(shifted[0].x, shifted[0].y)
        for (let i = 1; i < shifted.length; i++) {
          c2d.lineTo(shifted[i].x, shifted[i].y)
        }
        c2d.stroke()

        const lp = shifted[cable.labelIdx]
        if (lp && lp.x > 64 && lp.x < cw - 64 && lp.y > 40 && lp.y < ch - 200) {
          c2d.setLineDash([])
          c2d.font = '600 8.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'
          c2d.textAlign = 'center'
          c2d.textBaseline = 'bottom'
          c2d.fillStyle = pal.cableLabel
          c2d.fillText(cable.name, lp.x, lp.y - 4)
          c2d.setLineDash([3, 4])
        }
      }
    }
    c2d.restore()
  }

  // 5. Soft bottom vignette fade behind IFE bar
  const fadeStart = ch * 0.62
  const fadeGrad = c2d.createLinearGradient(0, fadeStart, 0, ch)
  fadeGrad.addColorStop(0, pal.bottomFadeStart)
  fadeGrad.addColorStop(0.55, pal.bottomFadeMid)
  fadeGrad.addColorStop(1, pal.bottomFadeEnd)
  c2d.fillStyle = fadeGrad
  c2d.fillRect(0, fadeStart, cw, ch - fadeStart)
}

/* ---------------- Low-Profile Sleek 2D Route Arc Geometry ---------------- */

function computeGentleArc(p0, p2, cw, ch) {
  const dx = p2.x - p0.x
  const dy = p2.y - p0.y
  const span = Math.hypot(dx, dy) || 1
  const midX = (p0.x + p2.x) / 2
  const midY = (p0.y + p2.y) / 2

  // Wide trans-Pacific / intercontinental routes: sleek gentle northern arch (never shoots to top edge!)
  if (Math.abs(dx) > 130) {
    const arch = Math.min(ch * 0.145, span * 0.115)
    return {
      x0: p0.x,
      y0: p0.y,
      cx: midX,
      cy: Math.min(p0.y, p2.y) - arch,
      x2: p2.x,
      y2: p2.y,
    }
  }

  // Regional short hops (e.g. CZX -> TPE / HKG / NRT): subtle seaward bow
  const nx = -dy / span
  const ny = dx / span
  const sign = nx >= 0 ? 1 : -1
  const arch = Math.min(38, Math.max(14, span * 0.16))
  return {
    x0: p0.x,
    y0: p0.y,
    cx: midX + nx * arch * sign,
    cy: midY + ny * arch * sign,
    x2: p2.x,
    y2: p2.y,
  }
}

function quadPoint(arc, t) {
  const inv = 1 - t
  return {
    x: inv * inv * arc.x0 + 2 * inv * t * arc.cx + t * t * arc.x2,
    y: inv * inv * arc.y0 + 2 * inv * t * arc.cy + t * t * arc.y2,
  }
}

function strokeQuadArc(ctx, arc, style, width, dash = null, glowColor = null, glowBlur = 0) {
  ctx.save()
  ctx.strokeStyle = style
  ctx.lineWidth = width
  ctx.lineCap = 'round'
  if (dash) ctx.setLineDash(dash)
  if (glowColor && glowBlur > 0) {
    ctx.shadowColor = glowColor
    ctx.shadowBlur = glowBlur
  }
  ctx.beginPath()
  ctx.moveTo(arc.x0, arc.y0)
  ctx.quadraticCurveTo(arc.cx, arc.cy, arc.x2, arc.y2)
  ctx.stroke()
  ctx.restore()
}

function drawTrafficLightPulse(ctx, arc, headT, intensity, pal, isLight, routeStyle = null) {
  const tailLen = 0.08 + intensity * 0.13
  const steps = 14
  const pulseRgb = routeStyle?.pulseRgb || (isLight ? '37, 99, 235' : '186, 232, 255')
  const pulseHead = routeStyle?.pulseHead || pal.pulseHead
  const pulseHalo = routeStyle?.pulseHalo || pal.pulseHalo

  ctx.save()
  ctx.lineCap = 'round'
  for (let i = steps; i >= 1; i--) {
    const tA = headT - (i / steps) * tailLen
    const tB = headT - ((i - 1) / steps) * tailLen
    if (tB <= 0 || tA >= 1) continue
    const pA = quadPoint(arc, Math.max(0, tA))
    const pB = quadPoint(arc, Math.min(1, tB))
    const ratio = 1 - i / steps
    const alpha = (0.08 + intensity * 0.35) * ratio * ratio + 0.16 * ratio
    ctx.strokeStyle = `rgba(${pulseRgb}, ${Math.min(0.94, alpha)})`
    ctx.lineWidth = 1.5 + ratio * (1.8 + intensity * 1.4)
    ctx.beginPath()
    ctx.moveTo(pA.x, pA.y)
    ctx.lineTo(pB.x, pB.y)
    ctx.stroke()
  }

  const head = quadPoint(arc, headT)
  ctx.fillStyle = pulseHead
  ctx.shadowColor = pulseHalo
  ctx.shadowBlur = 7 + intensity * 9
  ctx.beginPath()
  ctx.arc(head.x, head.y, 2.3 + intensity * 1.3, 0, Math.PI * 2)
  ctx.fill()
  ctx.restore()
}

function drawHaloText(ctx, text, x, y, font, fill, halo, align = 'center', baseline = 'top') {
  ctx.font = font
  ctx.textAlign = align
  ctx.textBaseline = baseline
  ctx.lineJoin = 'round'
  ctx.lineWidth = 3.2
  ctx.strokeStyle = halo
  ctx.strokeText(text, x, y)
  ctx.fillStyle = fill
  ctx.fillText(text, x, y)
}

function roundRectPath(ctx, x, y, w, h, r) {
  ctx.beginPath()
  ctx.moveTo(x + r, y)
  ctx.arcTo(x + w, y, x + w, y + h, r)
  ctx.arcTo(x + w, y + h, x, y + h, r)
  ctx.arcTo(x, y + h, x, y, r)
  ctx.arcTo(x, y, x + w, y, r)
  ctx.closePath()
}

function drawOnLineRouteBadge(ctx, apex, routeInfo, isLoading, isHovered, isLight, bounds = null) {
  const tier = routeInfo?.tier || 'other'
  const tc = getCarrierTierStyle(tier, isLight)

  const headText = routeInfo ? routeInfo.carrierLabel : 'NextTrace'
  const metaText = routeInfo
    ? `${routeInfo.exitCity ? `经${routeInfo.exitCity}${routeInfo.carrierCode ? ' ' + routeInfo.carrierCode : ''}` : routeInfo.carrierCode || ''} · ${routeInfo.hopCount}跳`.replace(/^\s*·\s*/, '')
    : isLoading
      ? '路由追踪中…'
      : '点击追踪路由'

  ctx.save()
  ctx.font = '700 10.5px Inter, system-ui, -apple-system, sans-serif'
  const wHead = ctx.measureText(headText).width
  ctx.font = '500 10px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'
  const wMeta = metaText ? ctx.measureText(metaText).width : 0

  const padX = 10
  const dotSpace = 12
  const gap = metaText ? 7 : 0
  const pw = Math.round(padX * 2 + dotSpace + wHead + gap + wMeta)
  const ph = 24
  const px = Math.round(apex.x - pw / 2)
  const py = Math.round(apex.y - ph / 2)

  if (bounds && (px < 8 || px + pw > bounds.width - 8)) {
    ctx.restore()
    return null
  }

  roundRectPath(ctx, px, py, pw, ph, ph / 2)
  ctx.shadowColor = isLight ? 'rgba(15, 23, 42, 0.14)' : 'rgba(0, 0, 0, 0.45)'
  ctx.shadowBlur = isHovered ? 14 : 9
  ctx.shadowOffsetY = 2
  ctx.fillStyle = tc.bg
  ctx.fill()

  ctx.shadowColor = 'transparent'
  ctx.shadowBlur = 0
  ctx.shadowOffsetY = 0
  ctx.strokeStyle = isHovered ? tc.dot : tc.border
  ctx.lineWidth = isHovered ? 1.4 : 1.0
  ctx.stroke()

  // Carrier tier dot
  ctx.fillStyle = tc.dot
  ctx.beginPath()
  ctx.arc(px + padX + 3, py + ph / 2, 3.1, 0, Math.PI * 2)
  ctx.fill()

  // Carrier bold tag
  ctx.textAlign = 'left'
  ctx.textBaseline = 'middle'
  ctx.font = '700 10.5px Inter, system-ui, -apple-system, sans-serif'
  ctx.fillStyle = tc.text
  ctx.fillText(headText, px + padX + dotSpace, py + ph / 2 + 0.5)

  // Exit gateway + hops
  if (metaText) {
    ctx.font = '500 10px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'
    ctx.fillStyle = isLight ? '#475569' : 'rgba(204, 220, 238, 0.85)'
    ctx.fillText(metaText, px + padX + dotSpace + wHead + gap, py + ph / 2 + 0.5)
  }

  ctx.restore()
  return { x: px, y: py, w: pw, h: ph }
}

/* ---------------- Dynamic Foreground Layer (60fps Arcs, Pulses, NextTrace Badges & Hub Beacons) ---------------- */

export function renderDynamicLayer(ctx, cw, ch, state) {
  const {
    isLight,
    flat,
    layers,
    gateway,
    hubs,
    hoverHubId,
    selectedHubId,
    hoverGateway,
    hoverRoutePill,
    activeRouteTrace,
    activeRouteLoading,
    hubRouteSummaryMap,
    lanDevices,
    trafficBytesPerSec,
    pulsePhase,
    now,
  } = state

  const pal = getPalette(isLight)
  const w = getWorldW2D(flat.zoom)
  const gwScreen = project2D(gateway.lat, gateway.lon, cw, ch, flat)

  // Normalized traffic intensity [0..1] on a log scale
  const bps = Math.max(0, Number(trafficBytesPerSec) || 0)
  const trafficIntensity = bps < 512 ? 0.06 : Math.min(1, Math.log10(bps / 512) / 4.7)

  // Project hubs unwrapped smoothly relative to gateway across Pacific dateline
  const projectedHubs = (hubs || []).map((hub) => {
    const raw = project2D(hub.lat, hub.lon, cw, ch, flat)
    let x = raw.x
    while (x - gwScreen.x > w / 2) x -= w
    while (x - gwScreen.x < -w / 2) x += w
    return { hub, pt: { x, y: raw.y } }
  })

  let routePillHit = null
  let primaryArc = null
  const primaryRouteStyle = activeRouteTrace?.tier
    ? getCarrierTierStyle(activeRouteTrace.tier, isLight)
    : null

  // 1. Standby & Policy arcs first, Primary active arc on top (colored by real NextTrace carrier tier)
  for (const { hub, pt } of projectedHubs) {
    const isPrimary = hub.hasActive
    const isHovered = hoverHubId === hub.id || selectedHubId === hub.id
    const isPolicy = hub.hasPolicyActive && !isPrimary

    if (!isPrimary && !isHovered && !isPolicy && !layers.standbyArcs) continue

    const arc = computeGentleArc(gwScreen, pt, cw, ch)
    const standbyTrace = hubRouteSummaryMap?.[hub.id]
    const standbyStyle = standbyTrace?.tier
      ? getCarrierTierStyle(standbyTrace.tier, isLight)
      : null

    if (isPrimary) {
      primaryArc = arc
      const glowColor = primaryRouteStyle ? primaryRouteStyle.glow : pal.primaryArcGlow
      const coreColor = primaryRouteStyle ? primaryRouteStyle.core : pal.primaryArcCore
      strokeQuadArc(ctx, arc, glowColor, 5.6, null, glowColor, 11)
      strokeQuadArc(ctx, arc, coreColor, 2.35)

      if (layers.trafficPulse) {
        const t1 = pulsePhase % 1
        drawTrafficLightPulse(ctx, arc, t1, trafficIntensity, pal, isLight, primaryRouteStyle)
        if (trafficIntensity > 0.35) {
          drawTrafficLightPulse(
            ctx,
            arc,
            (t1 + 0.5) % 1,
            trafficIntensity * 0.8,
            pal,
            isLight,
            primaryRouteStyle
          )
        }
      }
    } else if (isPolicy) {
      const pColor = standbyStyle ? standbyStyle.core : pal.policyArcCore
      strokeQuadArc(ctx, arc, pColor, isHovered ? 2.0 : 1.5, [5, 4], standbyStyle?.glow || null, isHovered ? 7 : 0)
    } else {
      const sColor = standbyStyle
        ? isHovered
          ? standbyStyle.core
          : standbyStyle.standby
        : isHovered
          ? pal.standbyArcHover
          : pal.standbyArc
      strokeQuadArc(
        ctx,
        arc,
        sColor,
        isHovered ? 1.85 : standbyStyle ? 1.3 : 1.0,
        isHovered ? null : [4, 5],
        isHovered && standbyStyle ? standbyStyle.glow : null,
        isHovered && standbyStyle ? 7 : 0
      )
      // If hovering a standby hub that has a cached NextTrace summary, annotate its line subtly
      if (isHovered && layers.routeLabels && standbyTrace) {
        const apex = quadPoint(arc, 0.5)
        drawOnLineRouteBadge(ctx, apex, standbyTrace, false, false, isLight)
      }
    }
  }

  // 1b. Plot real intermediate NextTrace transit waypoints (>450km from both ends) & active on-line route badge
  if (primaryArc && layers.routeLabels) {
    const transits = activeRouteTrace?.transitPoints || []
    for (const tp of transits) {
      const rawTp = project2D(tp.lat, tp.lon, cw, ch, flat)
      let tx = rawTp.x
      while (tx - gwScreen.x > w / 2) tx -= w
      while (tx - gwScreen.x < -w / 2) tx += w
      if (tx < 36 || tx > cw - 36 || rawTp.y < 36 || rawTp.y > ch - 210) continue
      ctx.save()
      ctx.fillStyle = primaryRouteStyle ? primaryRouteStyle.dot : isLight ? '#2563eb' : '#7dd3fc'
      ctx.beginPath()
      ctx.arc(tx, rawTp.y, 3.3, 0, Math.PI * 2)
      ctx.fill()
      drawHaloText(
        ctx,
        tp.tag ? `${tp.city} · ${tp.tag}` : tp.city,
        tx,
        rawTp.y - 14,
        '600 9.5px Inter, system-ui, sans-serif',
        pal.labelSecondary,
        pal.labelHalo,
        'center',
        'top'
      )
      ctx.restore()
    }

    const p0 = quadPoint(primaryArc, 0)
    const p1 = quadPoint(primaryArc, 1)
    const arcSpan = Math.hypot(p1.x - p0.x, p1.y - p0.y)
    const apex = quadPoint(primaryArc, 0.5)
    if (arcSpan >= 130 && apex.y > 54 && apex.y < ch - 220) {
      routePillHit = drawOnLineRouteBadge(
        ctx,
        apex,
        activeRouteTrace,
        Boolean(activeRouteLoading),
        Boolean(hoverRoutePill),
        isLight,
        { width: cw }
      )
    }
  }

  // 2. Optional LAN active devices orbiting Gateway
  const clientHits = []
  if (layers.lanDevices && (lanDevices || []).length > 0) {
    const shown = lanDevices.slice(0, 8)
    const orbitR = 34
    ctx.save()
    for (let i = 0; i < shown.length; i++) {
      const dev = shown[i]
      const angle = Math.PI * 0.72 + (i / Math.max(1, shown.length - 1)) * Math.PI * 0.65
      const dx = gwScreen.x + Math.cos(angle) * orbitR
      const dy = gwScreen.y + Math.sin(angle) * orbitR
      ctx.strokeStyle = pal.lanStroke
      ctx.lineWidth = 0.9
      ctx.setLineDash([2, 2])
      ctx.beginPath()
      ctx.moveTo(gwScreen.x, gwScreen.y)
      ctx.lineTo(dx, dy)
      ctx.stroke()
      ctx.setLineDash([])

      ctx.fillStyle = pal.lanFill
      ctx.beginPath()
      ctx.arc(dx, dy, 2.8, 0, Math.PI * 2)
      ctx.fill()

      drawHaloText(
        ctx,
        dev.label,
        dx - 6,
        dy,
        '600 9px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
        pal.labelSecondary,
        pal.labelHalo,
        'right',
        'middle'
      )
      clientHits.push({ ip: dev.ip, x: dx, y: dy })
    }
    ctx.restore()
  }

  // 3. Gateway + City-Hub Markers with collision-free labels
  const footerSafeY = cw < 768 ? ch - 245 : ch - 205
  const occupiedLabels = []
  const hubHits = []
  let gatewayHit = null

  const placeLabel = (anchorX, anchorY, title, subtitle, preferOrder = ['bottom', 'top', 'right', 'left'], padX = 12) => {
    ctx.font = '700 12.5px Inter, system-ui, -apple-system, sans-serif'
    const w1 = ctx.measureText(title).width
    ctx.font = '500 10px Inter, system-ui, -apple-system, sans-serif'
    const w2 = subtitle ? ctx.measureText(subtitle).width : 0
    const boxW = Math.max(w1, w2) + 8
    const boxH = subtitle ? 28 : 15

    const candidates = {
      bottom: { x: anchorX, y: anchorY + 12, align: 'center', bx: anchorX - boxW / 2, by: anchorY + 11 },
      top: { x: anchorX, y: anchorY - boxH - 11, align: 'center', bx: anchorX - boxW / 2, by: anchorY - boxH - 12 },
      right: { x: anchorX + padX, y: anchorY - boxH / 2, align: 'left', bx: anchorX + padX - 2, by: anchorY - boxH / 2 },
      left: { x: anchorX - padX, y: anchorY - boxH / 2, align: 'right', bx: anchorX - padX + 2 - boxW, by: anchorY - boxH / 2 },
    }
    const minLeft = cw < 768 ? 10 : 62
    const maxRight = cw < 768 ? cw - 10 : cw - 86

    let chosen = null
    for (const key of preferOrder) {
      const c = candidates[key]
      const outOfBounds = c.bx < minLeft || c.bx + boxW > maxRight || c.by < 44 || c.by + boxH > footerSafeY + 12
      if (outOfBounds) continue
      const collides = occupiedLabels.some(
        (o) => !(c.bx + boxW < o.x1 || c.bx > o.x2 || c.by + boxH < o.y1 || c.by > o.y2)
      )
      if (!collides) {
        chosen = c
        break
      }
    }
    if (!chosen) return null
    occupiedLabels.push({
      x1: chosen.bx - 4,
      y1: chosen.by - 3,
      x2: chosen.bx + boxW + 4,
      y2: chosen.by + boxH + 3,
    })
    return chosen
  }

  // 3a. Local Gateway Beacon (with real WAN Public IP + city)
  if (gwScreen.x > -24 && gwScreen.x < cw + 24 && gwScreen.y > -24 && gwScreen.y < footerSafeY + 18) {
    ctx.save()
    const breath = (Math.sin(now / 950) + 1) / 2
    ctx.strokeStyle = pal.gwRing
    ctx.lineWidth = 1.2
    ctx.beginPath()
    ctx.arc(gwScreen.x, gwScreen.y, 7.5 + breath * 3.5, 0, Math.PI * 2)
    ctx.stroke()

    ctx.fillStyle = pal.gwFill
    ctx.shadowColor = pal.pulseHalo
    ctx.shadowBlur = hoverGateway ? 14 : 9
    ctx.beginPath()
    ctx.arc(gwScreen.x, gwScreen.y, hoverGateway ? 5.2 : 4.4, 0, Math.PI * 2)
    ctx.fill()
    ctx.restore()

    const gwSub = cw < 768 ? gateway.city : `${gateway.city} · ${gateway.displayHost}`
    const gwOrder = cw < 768 ? ['top', 'right', 'bottom', 'left'] : ['left', 'top', 'bottom', 'right']
    const lbl = placeLabel(gwScreen.x, gwScreen.y, gateway.iata, gwSub, gwOrder, 13)
    if (lbl) {
      drawHaloText(
        ctx,
        gateway.iata,
        lbl.x,
        lbl.y,
        '700 12.5px Inter, system-ui, -apple-system, sans-serif',
        pal.labelPrimary,
        pal.labelHalo,
        lbl.align,
        'top'
      )
      drawHaloText(
        ctx,
        gwSub,
        lbl.x,
        lbl.y + 15,
        '500 10px Inter, system-ui, -apple-system, sans-serif',
        pal.labelSecondary,
        pal.labelHalo,
        lbl.align,
        'top'
      )
    }
    gatewayHit = { x: gwScreen.x, y: gwScreen.y, r: 22 }
  }

  // 3b. City-Hub Beacons
  for (const { hub, pt } of projectedHubs) {
    if (pt.x < -24 || pt.x > cw + 24 || pt.y < -24 || pt.y > footerSafeY + 26) continue

    const isActive = hub.hasActive
    const isPolicy = hub.hasPolicyActive && !isActive
    const isHovered = hoverHubId === hub.id
    const isSelected = selectedHubId === hub.id
    const emphasized = isActive || isHovered || isSelected

    const footerFade =
      pt.y <= footerSafeY - 24
        ? 1
        : Math.max(0, 1 - (pt.y - (footerSafeY - 24)) / 42)
    if (footerFade <= 0.04) continue

    ctx.save()
    ctx.globalAlpha = footerFade

    const hubRouteTrace = isActive ? activeRouteTrace : hubRouteSummaryMap?.[hub.id]
    const hubRouteStyle = hubRouteTrace?.tier ? getCarrierTierStyle(hubRouteTrace.tier, isLight) : null

    if (isActive || isSelected) {
      const pulse = (Math.sin(now / 800) + 1) / 2
      ctx.strokeStyle = isActive && primaryRouteStyle ? primaryRouteStyle.border : pal.hubActiveRing
      ctx.lineWidth = 1.5
      ctx.beginPath()
      ctx.arc(pt.x, pt.y, 8 + pulse * 4.5, 0, Math.PI * 2)
      ctx.stroke()
    }

    if (isActive) {
      ctx.fillStyle = primaryRouteStyle ? primaryRouteStyle.core : pal.hubActiveFill
      ctx.shadowColor = primaryRouteStyle ? primaryRouteStyle.pulseHalo : pal.pulseHalo
      ctx.shadowBlur = isHovered ? 15 : 10
      ctx.beginPath()
      ctx.arc(pt.x, pt.y, isHovered || isSelected ? 5.4 : 4.7, 0, Math.PI * 2)
      ctx.fill()
    } else if (isPolicy) {
      const pFill = hubRouteStyle ? hubRouteStyle.core : pal.hubPolicyFill
      ctx.fillStyle = pFill
      ctx.shadowColor = pFill
      ctx.shadowBlur = 7
      ctx.beginPath()
      ctx.arc(pt.x, pt.y, isHovered || isSelected ? 4.4 : 3.6, 0, Math.PI * 2)
      ctx.fill()
    } else {
      ctx.fillStyle = pal.hubStandbyFill
      ctx.strokeStyle = hubRouteStyle
        ? hubRouteStyle.dot
        : isHovered || isSelected
          ? pal.hubActiveFill
          : pal.hubStandbyStroke
      ctx.lineWidth = isHovered || isSelected ? 2.1 : 1.6
      ctx.beginPath()
      ctx.arc(pt.x, pt.y, isHovered || isSelected ? 4.4 : 3.6, 0, Math.PI * 2)
      ctx.fill()
      ctx.stroke()
    }

    const preferOrder =
      pt.x > cw - 82
        ? ['left', 'bottom', 'top', 'right']
        : pt.x > cw * 0.62
          ? ['right', 'left', 'bottom', 'top']
          : pt.y > gwScreen.y + 10 && Math.abs(pt.x - gwScreen.x) < 110
            ? ['right', 'bottom', 'left', 'top']
            : pt.x < cw * 0.38
              ? ['bottom', 'right', 'left', 'top']
              : ['top', 'right', 'bottom', 'left']

    const subParts = [hub.city]
    if (isActive && hub.activeNode?.ms != null) {
      subParts.push(`${Math.round(hub.activeNode.ms)}ms`)
    } else if (hub.bestMs != null && (isHovered || isSelected)) {
      subParts.push(`${hub.bestMs}ms`)
    }
    const subText = subParts.filter(Boolean).join(' · ')
    const lbl = placeLabel(pt.x, pt.y, hub.iata, subText, preferOrder, hub.totalCount > 1 ? 15 : 12)

    if (hub.totalCount > 1) {
      const badgeSide = lbl?.align === 'left' ? -1 : 1
      const bx = pt.x + badgeSide * 10
      const by = pt.y - 9
      ctx.shadowBlur = 0
      ctx.fillStyle = pal.badgeBg
      ctx.beginPath()
      ctx.arc(bx, by, 6.4, 0, Math.PI * 2)
      ctx.fill()
      ctx.font = '700 8.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'
      ctx.fillStyle = pal.badgeInk
      ctx.textAlign = 'center'
      ctx.textBaseline = 'middle'
      ctx.fillText(String(hub.totalCount), bx, by + 0.5)
    }

    if (lbl) {
      drawHaloText(
        ctx,
        hub.iata,
        lbl.x,
        lbl.y,
        emphasized
          ? '700 12.5px Inter, system-ui, -apple-system, sans-serif'
          : '600 11px Inter, system-ui, -apple-system, sans-serif',
        emphasized ? pal.labelPrimary : pal.labelSecondary,
        pal.labelHalo,
        lbl.align,
        'top'
      )
      if (subText) {
        drawHaloText(
          ctx,
          subText,
          lbl.x,
          lbl.y + (emphasized ? 15 : 13),
          '500 10px Inter, system-ui, -apple-system, sans-serif',
          pal.labelSecondary,
          pal.labelHalo,
          lbl.align,
          'top'
        )
      }
    }

    ctx.restore()

    hubHits.push({
      hubId: hub.id,
      hub,
      x: pt.x,
      y: pt.y,
      r: 22,
    })
  }

  return { hubHits, gatewayHit, clientHits, routePillHit }
}
