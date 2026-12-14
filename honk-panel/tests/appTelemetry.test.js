import test from 'node:test'
import assert from 'node:assert/strict'

import {
  buildAppSpotlight,
  buildSparklinePaths,
  computeAppOccupancy,
  formatRate,
  getAppColor,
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
