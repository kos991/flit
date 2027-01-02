import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

import {
  buildAppSpotlight,
  buildBidirectionalImpulseBars,
  buildSparklinePaths,
  computeAppOccupancy,
  formatCompactBytes,
  formatCompactRate,
  formatRate,
  getAppColor,
  sampleAppWaves,
  shouldShowIpMeta,
} from '../src/appTelemetry.js'

test('computeAppOccupancy prioritizes byte share when traffic bytes exist', () => {
  const occ = computeAppOccupancy([
    { id: 'youtube', name: 'YouTube', bytes: 750, dns_hits: 10, active_conns: 2, service_key: 'youtube' },
    { id: 'apple', name: 'Apple', bytes: 250, dns_hits: 90, active_conns: 0, service_key: null },
    { id: 'google', name: 'Google', bytes: 0, dns_hits: 44, active_conns: 0, service_key: 'google' },
  ])

  assert.equal(occ.mode, 'bytes')
  assert.equal(occ.totalBytes, 1000)
  assert.equal(occ.items[0].pct, 75)
  assert.equal(occ.items[1].pct, 25)
  assert.equal(occ.items[2].pct, 0)
  assert.equal(occ.segments.length, 2)
  assert.equal(occ.segments[0].color, getAppColor('youtube'))
})

test('computeAppOccupancy falls back to weighted DNS/connection activity when bytes are zero', () => {
  const occ = computeAppOccupancy([
    { id: 'apple', name: 'Apple', bytes: 0, dns_hits: 80, active_conns: 0 },
    { id: 'youtube', name: 'YouTube', bytes: 0, dns_hits: 20, active_conns: 0, service_key: 'youtube' },
  ])

  assert.equal(occ.mode, 'activity')
  assert.equal(occ.items[0].pct, 80)
  assert.equal(occ.items[1].pct, 20)
  assert.equal(occ.segments.length, 2)
})

test('computeAppOccupancy groups trailing apps beyond maxLegend into 其他', () => {
  const apps = Array.from({ length: 7 }, (_, i) => ({
    id: `app-${i}`,
    name: `App ${i}`,
    bytes: 100,
  }))
  const occ = computeAppOccupancy(apps, { maxLegend: 5 })

  assert.equal(occ.overflowCount, 2)
  assert.equal(occ.segments.length, 6)
  assert.equal(occ.segments[5].isOther, true)
  assert.equal(occ.segments[5].name, '其他 2')
})

test('buildSparklinePaths builds smooth clamped paths and flat baseline for zero samples', () => {
  const calm = buildSparklinePaths([0, 0, 0, 0], 112, 28, 3)
  assert.equal(calm.active, false)
  assert.ok(calm.linePath.startsWith('M 0 25 L 112 25'))
  assert.ok(calm.areaPath.endsWith('Z'))

  const busy = buildSparklinePaths([100, 400, 200, 800], 112, 28, 3)
  assert.equal(busy.active, true)
  assert.equal(busy.peak, 800)
  assert.equal(busy.latest, 800)
  assert.ok(busy.linePath.includes(' C '))
  assert.ok(busy.areaPath.includes('L 112 28 L 0 28 Z'))
})

test('formatRate formats B/s, KB/s, MB/s cleanly', () => {
  assert.equal(formatRate(0), '0 B/s')
  assert.equal(formatRate(512), '512 B/s')
  assert.equal(formatRate(2048), '2.0 KB/s')
  assert.equal(formatRate(3 * 1024 * 1024), '3.00 MB/s')
})

test('computeAppOccupancy maps backend app_id, app_name, and conns fields cleanly', () => {
  const occ = computeAppOccupancy([
    { app_id: 'apple', app_name: 'Apple', conns: 0, active_conns: 0, dns_hits: 88, bytes: 0, service_key: null },
    { app_id: 'youtube', app_name: 'YouTube', conns: 2, active_conns: 1, dns_hits: 10, bytes: 0, service_key: 'youtube' },
  ])

  assert.equal(occ.mode, 'activity')
  assert.equal(occ.segments[0].key, 'youtube')
  assert.equal(occ.segments[0].name, 'YouTube')
  assert.equal(occ.segments[0].icon_key, 'youtube')
  assert.equal(occ.segments[1].key, 'apple')
  assert.equal(occ.segments[1].name, 'Apple')
  assert.equal(occ.segments[1].icon_key, 'apple')
  assert.equal(occ.segments[0].color, getAppColor('youtube'))
  // YouTube weight = 1*12 + 2*3 + 10 = 28; Apple weight = 88 -> total 116
  assert.equal(occ.items[0].pct, 24.1)
  assert.equal(occ.items[1].pct, 75.9)
})

test('computeAppOccupancy sorts unsorted apps strictly descending and populates icon_key', () => {
  const occ = computeAppOccupancy([
    { app_id: 'taobao', app_name: '淘宝', dns_hits: 2, active_conns: 0, bytes: 0, service_key: null },
    { app_id: 'apple', app_name: 'Apple', dns_hits: 88, active_conns: 0, bytes: 0, service_key: null },
    { app_id: 'wechat', app_name: '微信', dns_hits: 8, active_conns: 0, bytes: 0, service_key: null },
    { app_id: 'x', app_name: 'X', dns_hits: 18, active_conns: 0, bytes: 0, service_key: 'x' },
    { app_id: 'youtube', app_name: 'YouTube', dns_hits: 86, active_conns: 0, bytes: 0, service_key: 'youtube' },
    { app_id: 'google', app_name: 'Google', dns_hits: 44, active_conns: 0, bytes: 0, service_key: 'google' },
    { app_id: 'cloudflare', app_name: 'Cloudflare', dns_hits: 1, active_conns: 0, bytes: 0, service_key: null },
    { app_id: 'steam', app_name: 'Steam', dns_hits: 1, active_conns: 0, bytes: 0, service_key: null },
  ])

  assert.deepEqual(
    occ.segments.map((s) => s.name),
    ['Apple', 'YouTube', 'Google', 'X', '微信', '其他 3'],
  )
  assert.equal(occ.segments[0].icon_key, 'apple')
  assert.equal(occ.segments[4].icon_key, 'wechat')
  const taobao = occ.items.find((i) => i.app_id === 'taobao')
  assert.equal(taobao.icon_key, 'taobao')
})

test('shouldShowIpMeta avoids duplicate IP when label is IP or embeds IP', () => {
  assert.equal(shouldShowIpMeta('192.168.0.28', '192.168.0.28'), false)
  assert.equal(shouldShowIpMeta('VMware (192.168.0.142)', '192.168.0.142'), false)
  assert.equal(shouldShowIpMeta('客厅 Apple TV', '192.168.0.52'), true)
})

test('buildAppSpotlight builds UniFi overlapping icon stack & lead/idle summary', () => {
  const liveOcc = computeAppOccupancy([
    { app_id: 'youtube', app_name: 'YouTube', bytes: 18400000, active_conns: 2, service_key: 'youtube' },
    { app_id: 'apple', app_name: 'Apple', bytes: 6200000, active_conns: 0, service_key: null },
    { app_id: 'google', app_name: 'Google', bytes: 4100000, active_conns: 0, service_key: 'google' },
    { app_id: 'x', app_name: 'X', bytes: 2100000, active_conns: 0, service_key: 'x' },
    { app_id: 'wechat', app_name: '微信', bytes: 1100000, active_conns: 0, service_key: null },
    { app_id: 'taobao', app_name: '淘宝', bytes: 500000, active_conns: 0, service_key: null },
  ])
  const liveSpot = buildAppSpotlight(liveOcc, 5)
  assert.equal(liveSpot.isLive, true)
  assert.equal(liveSpot.icons.length, 5)
  assert.equal(liveSpot.overflowCount, 1)
  assert.equal(liveSpot.totalCount, 6)
  assert.equal(liveSpot.leadApp.app_name, 'YouTube')

  const idleOcc = computeAppOccupancy([
    { app_id: 'apple', app_name: 'Apple', dns_hits: 88, active_conns: 0, bytes: 0 },
    { app_id: 'youtube', app_name: 'YouTube', dns_hits: 86, active_conns: 0, bytes: 0, service_key: 'youtube' },
  ])
  const idleSpot = buildAppSpotlight(idleOcc, 5)
  assert.equal(idleSpot.isLive, false)
  assert.equal(idleSpot.topNames, 'Apple / YouTube')
})

test('buildBidirectionalImpulseBars renders mirrored up/down bars with nonlinear scaling', () => {
  const idle = buildBidirectionalImpulseBars([], [], { count: 28, width: 92, height: 28 })
  assert.equal(idle.bars.length, 28)
  assert.equal(idle.peak, 0)
  assert.equal(idle.active, false)
  assert.equal(idle.bars.every((b) => !b.upActive && !b.downActive), true)
  assert.equal(idle.bars.every((b) => b.hUp === 1.2 && b.hDown === 1.2), true)

  const busy = buildBidirectionalImpulseBars(
    [172 * 1024, 3.4 * 1048576],
    [13.3 * 1048576, 3.5 * 1048576],
    { count: 28, width: 92, height: 28 },
  )
  assert.equal(busy.active, true)
  assert.equal(busy.bars.length, 28)
  const last = busy.bars[27]
  const prev = busy.bars[26]
  assert.equal(prev.upActive, true)
  assert.equal(prev.downActive, true)
  assert.ok(prev.hUp >= 2, '172K upload must stay clearly visible against 13.3M download')
  assert.ok(prev.hDown > prev.hUp, '13.3M download bar must be taller than 172K upload bar')
  assert.ok(last.yUp + last.hUp <= 14, 'upload bar stays strictly above center baseline')
  assert.ok(last.yDown >= 14, 'download bar stays strictly below center baseline')
})

test('formatCompactRate and formatCompactBytes format values cleanly', () => {
  assert.equal(formatCompactRate(0), '0 B')
  assert.equal(formatCompactRate(512), '512B')
  assert.equal(formatCompactRate(172 * 1024), '172K')
  assert.equal(formatCompactRate(3.4 * 1048576), '3.4M')
  assert.equal(formatCompactRate(13.3 * 1048576), '13.3M')
  assert.equal(formatCompactRate(1.2 * 1073741824), '1.2G')

  assert.equal(formatCompactBytes(0), '0 B')
  assert.equal(formatCompactBytes(820 * 1024), '820 KB')
  assert.equal(formatCompactBytes(428 * 1048576), '428 MB')
  assert.equal(formatCompactBytes(10.8 * 1073741824), '10.8 GB')
  assert.equal(formatCompactBytes(155 * 1073741824), '155 GB')
  assert.equal(formatCompactBytes(1.25 * 1099511627776), '1.25 TB')
})

test('Rules.vue uses Layout 1B 5-column table with mirrored impulse bars and omits AP Wi-Fi columns', () => {
  const sfc = fs.readFileSync(path.join(__dirname, '../src/views/Rules.vue'), 'utf8')
  for (const label of ['终端设备', 'IP / MAC', '代理出口', '实时速率', '累计流量']) {
    assert.ok(sfc.includes(label), `missing column header: ${label}`)
  }
  assert.ok(sfc.includes('getDeviceTraffic'))
  assert.ok(sfc.includes('rl-impulse-svg'))
  assert.ok(sfc.includes('rl-dev-card'))
  assert.ok(sfc.includes('rl-lan-row'))
  assert.ok(!sfc.includes('接入上联'))
  assert.ok(!sfc.includes('信号体验'))
})

test('sampleAppWaves computes directional rates and safely clamps counter resets without NaN', () => {
  const t0 = 10000
  const s1 = sampleAppWaves(
    {},
    [
      { app_id: 'steam', service_key: 'steam', upload_bytes: 1000, download_bytes: 5000, active_conns: 2 },
      { app_id: 'wechat', service_key: 'tencent', upload_bytes: 200, download_bytes: 400, active_conns: 1 },
    ],
    t0,
  )
  assert.equal(s1.waves.steam.upBps, 0)
  assert.equal(s1.waves.steam.downBps, 0)
  assert.equal(s1.waves.steam.live, true)
  assert.equal(s1.waves.steam.histU.length, 12)
  assert.equal(s1.waves.tencent.live, true)

  // +2s normal traffic increment
  const s2 = sampleAppWaves(
    s1,
    [
      { app_id: 'steam', service_key: 'steam', upload_bytes: 5000, download_bytes: 25000, active_conns: 2 },
      { app_id: 'wechat', service_key: 'tencent', upload_bytes: 600, download_bytes: 1400, active_conns: 1 },
    ],
    t0 + 2000,
  )
  assert.equal(s2.waves.steam.upBps, 2000)
  assert.equal(s2.waves.steam.downBps, 10000)
  assert.equal(s2.waves.wechat.upBps, 200)
  assert.equal(s2.waves.tencent.downBps, 500)

  // +4s connection closed & reopened -> counters drop below previous snapshot
  const s3 = sampleAppWaves(
    s2,
    [
      { app_id: 'steam', service_key: 'steam', upload_bytes: 300, download_bytes: 1000, active_conns: 1 },
    ],
    t0 + 4000,
  )
  assert.equal(s3.waves.steam.upBps, 0)
  assert.equal(s3.waves.steam.downBps, 0)
  assert.ok(Number.isFinite(s3.waves.steam.upBps) && Number.isFinite(s3.waves.steam.downBps))

  // +6s resumes positive delta from new lower baseline immediately
  const s4 = sampleAppWaves(
    s3,
    [
      { app_id: 'steam', service_key: 'steam', upload_bytes: 2300, download_bytes: 9000, active_conns: 1 },
    ],
    t0 + 6000,
  )
  assert.equal(s4.waves.steam.upBps, 1000)
  assert.equal(s4.waves.steam.downBps, 4000)
})

test('computeAppOccupancy prefers app_id icon_key over shared service_key alias', () => {
  const occ = computeAppOccupancy([
    { app_id: 'qq', app_name: 'QQ', service_key: 'tencent', active_conns: 1, bytes: 100 },
    { app_id: 'wechat', app_name: '微信', service_key: 'tencent', active_conns: 1, bytes: 80 },
    { app_id: 'taobao', app_name: '淘宝', service_key: 'alibaba', active_conns: 0, bytes: 60 },
  ])
  const qq = occ.items.find((i) => i.app_id === 'qq')
  const wechat = occ.items.find((i) => i.app_id === 'wechat')
  const taobao = occ.items.find((i) => i.app_id === 'taobao')
  assert.equal(qq.icon_key, 'qq')
  assert.equal(qq.service_key, 'tencent')
  assert.equal(wechat.icon_key, 'wechat')
  assert.equal(taobao.icon_key, 'taobao')
})

test('computeAppOccupancy ranks live throughput apps above 6 idle high-byte background apps in top-6 dock', () => {
  const nowMs = 1_700_000_000_000
  const apps = [
    { app_id: 'icloud', app_name: 'iCloud', active_conns: 1, bytes: 90_000_000, last_seen_ms: nowMs - 600_000, service_key: 'icloud' },
    { app_id: 'apple', app_name: 'Apple', active_conns: 2, bytes: 80_000_000, last_seen_ms: nowMs - 600_000, service_key: 'apple' },
    { app_id: 'douyin', app_name: '抖音', active_conns: 1, bytes: 70_000_000, last_seen_ms: nowMs - 500_000, service_key: 'douyin' },
    { app_id: 'taobao', app_name: '淘宝', active_conns: 1, bytes: 60_000_000, last_seen_ms: nowMs - 500_000, service_key: 'alibaba' },
    { app_id: 'xiaohongshu', app_name: '小红书', active_conns: 1, bytes: 50_000_000, last_seen_ms: nowMs - 400_000, service_key: 'xiaohongshu' },
    { app_id: 'qq', app_name: 'QQ', active_conns: 1, bytes: 40_000_000, last_seen_ms: nowMs - 400_000, service_key: 'tencent' },
    // Newly opened foreground apps with small cumulative bytes so far, but active real-time traffic!
    { app_id: 'x', app_name: 'X', active_conns: 2, bytes: 180_000, last_seen_ms: nowMs - 2_000, service_key: 'x' },
    { app_id: 'hongguo', app_name: '红果短剧', active_conns: 2, bytes: 320_000, last_seen_ms: nowMs - 1_000, service_key: 'hongguo' },
  ]
  const appWaves = {
    icloud: { upBps: 0, downBps: 0, histU: [0, 0, 0], histD: [0, 0, 0], live: true },
    apple: { upBps: 0, downBps: 0, histU: [0, 0, 0], histD: [0, 0, 0], live: true },
    douyin: { upBps: 0, downBps: 0, histU: [0, 0, 0], histD: [0, 0, 0], live: true },
    taobao: { upBps: 0, downBps: 0, histU: [0, 0, 0], histD: [0, 0, 0], live: true },
    xiaohongshu: { upBps: 0, downBps: 0, histU: [0, 0, 0], histD: [0, 0, 0], live: true },
    qq: { upBps: 0, downBps: 0, histU: [0, 0, 0], histD: [0, 0, 0], live: true },
    x: { upBps: 40_000, downBps: 1_800_000, histU: [0, 10_000, 40_000], histD: [0, 600_000, 1_800_000], live: true },
    hongguo: { upBps: 60_000, downBps: 4_200_000, histU: [0, 20_000, 60_000], histD: [0, 1_500_000, 4_200_000], live: true },
  }

  const occ = computeAppOccupancy(apps, { maxLegend: 6, appWaves, nowMs })
  const top6 = occ.items.slice(0, 6).map((i) => i.app_id)
  assert.equal(top6[0], 'hongguo', `expected hongguo (4.26MB/s) at #1, got ${top6.join(',')}`)
  assert.equal(top6[1], 'x', `expected x (1.84MB/s) at #2, got ${top6.join(',')}`)
  assert.equal(top6.length, 6, 'Live dock stays strictly 6 icons single-row')
  assert.equal(occ.items[0].icon_key, 'hongguo')
})

test('sampleAppWaves tracks per-connection real-time deltas even when historical closed bytes are much larger', () => {
  const t0 = 1_700_000_000_000
  // App has 25 MB of historical closed-connection bytes from /sys/trace/devices,
  // while active connection c1 currently has only 100 KB and grows to 700 KB (+600 KB in 1.5s),
  // plus a brand-new connection c2 opens during the interval and transfers 300 KB.
  const appsSnap = [
    { app_id: 'x', service_key: 'x', upload_bytes: 2_000_000, download_bytes: 25_000_000, bytes: 27_000_000, active_conns: 1 },
  ]
  const s1 = sampleAppWaves(
    {},
    appsSnap,
    t0,
    {
      connections: [
        { id: 'c1', app_id: 'x', upload_bytes: 10_000, download_bytes: 100_000, opened_at_unix: Math.floor((t0 - 10_000) / 1000) },
      ],
    },
  )
  assert.equal(s1.waves.x.downBps, 0)

  const s2 = sampleAppWaves(
    s1,
    appsSnap, // Even before /sys/trace/devices refreshes its 25 MB summary!
    t0 + 1500,
    {
      connections: [
        { id: 'c1', app_id: 'x', upload_bytes: 25_000, download_bytes: 700_000, opened_at_unix: Math.floor((t0 - 10_000) / 1000) },
        { id: 'c2', app_id: 'x', upload_bytes: 15_000, download_bytes: 300_000, opened_at_unix: Math.floor((t0 + 500) / 1000) },
      ],
    },
  )
  // c1 grew +600,000 down / +15,000 up; c2 opened in-window with +300,000 down / +15,000 up -> total 900,000 down / 30,000 up over 1.5s = 600,000 B/s down, 20,000 B/s up
  assert.equal(s2.waves.x.downBps, 600_000)
  assert.equal(s2.waves.x.upBps, 20_000)

  // When c1/c2 close and delayed /sys/trace/devices summary oscillates 25MB -> 26MB with 0 active conns, no phantom echo spike occurs
  const s3 = sampleAppWaves(
    s2,
    [{ app_id: 'x', service_key: 'x', upload_bytes: 2_000_000, download_bytes: 25_000_000, bytes: 27_000_000, active_conns: 0 }],
    t0 + 3000,
    { connections: [] },
  )
  const s4 = sampleAppWaves(
    s3,
    [{ app_id: 'x', service_key: 'x', upload_bytes: 2_040_000, download_bytes: 26_000_000, bytes: 28_040_000, active_conns: 0 }],
    t0 + 4500,
    { connections: [] },
  )
  assert.equal(s3.waves.x.downBps, 0)
  assert.equal(s4.waves.x.downBps, 0)
})

test('buildBidirectionalImpulseBars honors small heights without clipping download bars below viewBox', () => {
  const dock = buildBidirectionalImpulseBars([12_000], [80_000], {
    count: 10,
    width: 44,
    height: 18,
    minPeak: 16 * 1024,
    activeThreshold: 64,
  })
  assert.equal(dock.height, 18)
  const lastDock = dock.bars[dock.bars.length - 1]
  assert.equal(lastDock.upActive, true)
  assert.equal(lastDock.downActive, true)
  assert.ok(lastDock.yUp >= 0, `upload bar clipped at top: yUp=${lastDock.yUp}`)
  assert.ok(lastDock.yDown + lastDock.hDown <= 18, `download bar clipped below 18px viewBox: bottom=${lastDock.yDown + lastDock.hDown}`)

  const tile = buildBidirectionalImpulseBars([4_000], [40_000], {
    count: 8,
    width: 28,
    height: 12,
    minPeak: 16 * 1024,
    activeThreshold: 64,
  })
  assert.equal(tile.height, 12)
  const lastTile = tile.bars[tile.bars.length - 1]
  assert.ok(lastTile.yUp >= 0, `tile upload clipped: yUp=${lastTile.yUp}`)
  assert.ok(lastTile.yDown + lastTile.hDown <= 12, `tile download clipped below 12px viewBox: bottom=${lastTile.yDown + lastTile.hDown}`)
  assert.ok(lastTile.hDown >= 2, `tile download bar too tiny: hDown=${lastTile.hDown}`)
})

test('sampleAppWaves captures skewed-clock new connections via duration_ms and short-lived recentConnections once', () => {
  const browserT0 = 1_700_000_030_000
  const routerSkewedUnix = Math.floor((browserT0 - 30_000) / 1000) // router clock 30s behind browser

  // Baseline poll seeds historical closed connection c_hist so it must not spike
  const s1 = sampleAppWaves(
    {},
    [{ app_id: 'x', service_key: 'x', bytes: 100_000, active_conns: 0 }],
    browserT0,
    {
      connections: [],
      recentConnections: [
        { id: 'c_hist', state: 'closed', app_id: 'x', upload_bytes: 50_000, download_bytes: 500_000, opened_at_unix: routerSkewedUnix - 60, duration_ms: 400 },
      ],
    },
  )
  assert.equal(s1.waves.x?.downBps || 0, 0)

  // +1.5s: brand-new active connection c_skew (duration_ms=800 despite router clock 30s behind)
  // AND short-lived c_short opened & closed within the poll interval!
  const s2 = sampleAppWaves(
    s1,
    [{ app_id: 'x', service_key: 'x', bytes: 850_000, active_conns: 1 }],
    browserT0 + 1500,
    {
      connections: [
        { id: 'c_skew', state: 'active', app_id: 'x', upload_bytes: 15_000, download_bytes: 300_000, opened_at_unix: routerSkewedUnix, duration_ms: 800 },
      ],
      recentConnections: [
        { id: 'c_hist', state: 'closed', app_id: 'x', upload_bytes: 50_000, download_bytes: 500_000, opened_at_unix: routerSkewedUnix - 60, duration_ms: 400 },
        { id: 'c_short', state: 'closed', app_id: 'x', upload_bytes: 30_000, download_bytes: 450_000, opened_at_unix: routerSkewedUnix, duration_ms: 500 },
      ],
    },
  )
  assert.equal(s2.waves.x.upBps, 30_000, 'must sum skewed new active + short-lived closed upload bytes')
  assert.equal(s2.waves.x.downBps, 500_000, 'must sum skewed new active + short-lived closed download bytes')
  assert.equal(s2.waves.x.live, true)

  // +3.0s: c_short remains in recent ring buffer -> must NOT double-count
  const s3 = sampleAppWaves(
    s2,
    [{ app_id: 'x', service_key: 'x', bytes: 850_000, active_conns: 1 }],
    browserT0 + 3000,
    {
      connections: [
        { id: 'c_skew', state: 'active', app_id: 'x', upload_bytes: 15_000, download_bytes: 300_000, opened_at_unix: routerSkewedUnix, duration_ms: 2300 },
      ],
      recentConnections: [
        { id: 'c_short', state: 'closed', app_id: 'x', upload_bytes: 30_000, download_bytes: 450_000, opened_at_unix: routerSkewedUnix, duration_ms: 500 },
      ],
    },
  )
  assert.equal(s3.waves.x.upBps, 0)
  assert.equal(s3.waves.x.downBps, 0)
})

test('sampleAppWaves tracks eBPF direct DNS bursts and promotes them in occupancy & spotlight', () => {
  const t0 = 1_700_000_000_000
  const baseApps = [
    { app_id: 'icloud', app_name: 'iCloud', bytes: 90_000_000, active_conns: 0, dns_hits: 40, last_seen_ms: t0 - 300_000, service_key: 'icloud' },
    { app_id: 'apple', app_name: 'Apple', bytes: 80_000_000, active_conns: 0, dns_hits: 30, last_seen_ms: t0 - 300_000, service_key: 'apple' },
    { app_id: 'google', app_name: 'Google', bytes: 70_000_000, active_conns: 0, dns_hits: 20, last_seen_ms: t0 - 300_000, service_key: 'google' },
    { app_id: 'x', app_name: 'X', bytes: 60_000_000, active_conns: 0, dns_hits: 15, last_seen_ms: t0 - 300_000, service_key: 'x' },
    { app_id: 'qq', app_name: 'QQ', bytes: 50_000_000, active_conns: 0, dns_hits: 10, last_seen_ms: t0 - 300_000, service_key: 'tencent' },
    { app_id: 'douyin', app_name: '抖音', bytes: 40_000_000, active_conns: 0, dns_hits: 10, last_seen_ms: t0 - 300_000, service_key: 'douyin' },
    { app_id: 'taobao', app_name: '淘宝', bytes: 0, active_conns: 0, dns_hits: 5, last_seen_ms: t0 - 250_000, outbound: 'dns_only', service_key: 'alibaba' },
  ]
  const s1 = sampleAppWaves({}, baseApps, t0, { connections: [] })
  assert.equal(s1.waves.taobao?.dnsDelta || 0, 0)

  const nextApps = baseApps.map((a) =>
    a.app_id === 'taobao' ? { ...a, dns_hits: 8, last_seen_ms: t0 + 1400 } : a,
  )
  const s2 = sampleAppWaves(s1, nextApps, t0 + 1500, { connections: [] })
  assert.equal(s2.waves.taobao.dnsDelta, 3)
  assert.equal(s2.waves.taobao.dnsActive, true)
  assert.equal(s2.waves.taobao.live, true)
  assert.equal(s2.waves.taobao.histDns[s2.waves.taobao.histDns.length - 1], 3)

  const occ = computeAppOccupancy(nextApps, { maxLegend: 6, appWaves: s2.waves, nowMs: t0 + 1500 })
  assert.equal(occ.items[0].app_id, 'taobao', `expected fresh direct DNS app taobao at #1, got ${occ.items[0].app_id}`)
  assert.equal(occ.items[0].isLive, true)
  assert.equal(occ.items[0].liveKind, 'dns')

  const spot = buildAppSpotlight(occ, 5)
  assert.equal(spot.isLive, true, 'spotlight must mark device live on fresh direct DNS activity')
  assert.equal(spot.leadApp.app_id, 'taobao')
  assert.equal(spot.icons[0].isLive, true)
})

test('computeAppOccupancy freshness ranking tolerates large router-vs-browser clock skew', () => {
  const routerNowMs = 1_700_000_000_000
  const browserNowMs = routerNowMs + 600_000 // browser 10 minutes ahead of router!
  const apps = [
    { app_id: 'icloud', app_name: 'iCloud', bytes: 90_000_000, active_conns: 0, last_seen_ms: routerNowMs - 300_000, service_key: 'icloud' },
    { app_id: 'hongguo', app_name: '红果短剧', bytes: 50_000, active_conns: 0, last_seen_ms: routerNowMs - 2_000, service_key: 'hongguo' },
  ]
  const occ = computeAppOccupancy(apps, { maxLegend: 6, appWaves: {}, nowMs: browserNowMs })
  assert.equal(occ.items[0].app_id, 'hongguo', 'relative freshness anchor must promote hongguo even when browser clock is 10m ahead')
})

test('DeviceServiceDrawer replaces idle dashed line with inline metrics, unclipped spectrum, and reduced-motion guard', () => {
  const drawer = fs.readFileSync(path.join(__dirname, '../src/components/DeviceServiceDrawer.vue'), 'utf8')
  assert.ok(!drawer.includes('stroke-dasharray="2 2"'), 'idle dashed grey line must be removed')
  assert.ok(drawer.includes('dsd-dock-metric'), 'dock cards must render direct metric readout')
  assert.ok(drawer.includes('viewBox="0 0 44 18"'), 'live dock spectrum must use unclipped 44x18 viewBox')
  assert.ok(drawer.includes('buildDnsPulseBars'), 'live dock must render eBPF direct DNS pulse bars')
  assert.ok(drawer.includes('prefers-reduced-motion: no-preference'), 'live breath animation must respect reduced motion')

  const store = fs.readFileSync(path.join(__dirname, '../src/store.js'), 'utf8')
  assert.ok(!store.includes("api.connections({ limit: '60' })"), 'refreshLight must not truncate connections to 60')
  assert.ok(store.includes("include_recent: '1'"), 'store connection polls must request recent closed flows')
})
