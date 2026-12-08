import test from 'node:test'
import assert from 'node:assert/strict'
import { WORLD_ATLAS } from '../src/data/worldAtlasData.js'
import {
  haversineKm,
  fiberMinRttMs,
  routeEfficiencyPct,
  indexFlatAtlas,
  clusterNodesIntoHubs,
  inferIataAndCity,
  findNearestAirport,
  resolveGatewayMeta,
  classifyHopCarrier,
  analyzeTraceRoute,
  getCarrierTierStyle,
  CARRIER_LEGEND_ITEMS,
} from '../src/map/globeMath.js'

test('haversineKm, fiberMinRttMs, and routeEfficiencyPct compute accurate CZX-LAX metrics', () => {
  const km = haversineKm(31.8112, 119.9741, 34.0522, -118.2437)
  assert.ok(km > 10400 && km < 10700, `expected ~10530km, got ${km}`)
  const minRtt = fiberMinRttMs(km)
  assert.ok(minRtt > 104 && minRtt < 108, `expected ~105ms, got ${minRtt}`)
  const eff = routeEfficiencyPct(km, 141)
  assert.ok(eff >= 73 && eff <= 77, `expected ~75%, got ${eff}%`)
})

test('indexFlatAtlas precomputes bounding boxes for all 50m vector layers', () => {
  const atlas = indexFlatAtlas(WORLD_ATLAS)
  assert.equal(atlas.W, 16384)
  assert.ok(atlas.land.length > 1000)
  assert.ok(atlas.borders.length > 300)
  for (const item of atlas.land.slice(0, 20)) {
    assert.ok(item.minX <= item.maxX)
    assert.ok(item.minY <= item.maxY)
    assert.equal(item.closed, true)
  }
})

test('inferIataAndCity and nearest airport never mislabel Kent WA or Bay Area as LAX', () => {
  assert.deepEqual(
    inferIataAndCity({ name: 'vm', fullRegion: '美国 · 肯特', label: '肯特', flag: 'us', lat: 47.3809, lon: -122.2348 }),
    { iata: 'SEA', city: '肯特' }
  )
  assert.deepEqual(
    inferIataAndCity({ name: 'dmit', fullRegion: '美国 · 洛杉矶', label: '洛杉矶', flag: 'us', lat: 34.0522, lon: -118.2437 }),
    { iata: 'LAX', city: '洛杉矶' }
  )
  // Unknown city name in Bay Area uses nearest airport (SFO/SJC), not LAX
  const bay = inferIataAndCity({ name: 'us-node', fullRegion: '美国 · 帕洛阿尔托', label: '帕洛阿尔托', flag: 'us', lat: 37.4419, lon: -122.143 })
  assert.ok(bay.iata === 'SJC' || bay.iata === 'SFO', `expected SJC/SFO, got ${bay.iata}`)
  assert.equal(findNearestAirport(47.3809, -122.2348)?.iata, 'SEA')
})

test('resolveGatewayMeta uses real WAN IP, city, ISP, and IATA code', () => {
  const gw = resolveGatewayMeta(
    {
      ip: '180.115.102.190',
      country: '中国',
      prov: '江苏',
      city: '常州',
      owner: '电信',
      region: '中国 · 常州',
      flag: 'cn',
      lat: 31.8112,
      lon: 119.9741,
    },
    '192.168.0.142'
  )
  assert.equal(gw.iata, 'CZX')
  assert.equal(gw.city, '常州')
  assert.equal(gw.owner, '电信')
  assert.equal(gw.wanIp, '180.115.102.190')
  assert.equal(gw.displayHost, '180.115.102.190')
  assert.equal(gw.lanHost, '192.168.0.142')
  assert.equal(gw.ispRegion, '常州 · 电信')

  const fallback = resolveGatewayMeta(null, '192.168.0.142')
  assert.equal(fallback.iata, 'SHA')
  assert.equal(fallback.displayHost, '192.168.0.142')
})

test('clusterNodesIntoHubs merges co-located LAX nodes while separating SEA Kent and TPE', () => {
  const gw = { lat: 31.8112, lon: 119.9741 }
  const nodes = [
    { id: '1', key: 'bwg_vless', name: 'bwg_vless', flag: 'us', fullRegion: '美国 · 洛杉矶', label: '洛杉矶', lat: 34.0522, lon: -118.2437, active: true, ms: 141, ok: true },
    { id: '2', key: 'dmit', name: 'dmit', flag: 'us', fullRegion: '美国 · 洛杉矶', label: '洛杉矶', lat: 34.05, lon: -118.24, active: false, ms: 152, ok: true },
    { id: '3', key: 'kent-node', name: 'kent-node', flag: 'us', fullRegion: '美国 · 肯特', label: '肯特', lat: 47.3809, lon: -122.2348, active: false, ms: 132, ok: true },
    { id: '4', key: 'tw_nat_vless', name: 'tw_nat_vless', flag: 'tw', fullRegion: '中国台湾 · 彰化', label: '彰化', lat: 23.9833, lon: 120.45, gold: true, active: false, ms: 38, ok: true },
  ]

  const hubs = clusterNodesIntoHubs(nodes, gw, { policyActiveNodeNames: ['tw_nat_vless'] })
  assert.equal(hubs.length, 3)

  const lax = hubs.find((h) => h.iata === 'LAX')
  const sea = hubs.find((h) => h.iata === 'SEA')
  const tpe = hubs.find((h) => h.iata === 'TPE')
  assert.equal(lax?.totalCount, 2)
  assert.equal(lax?.onlineCount, 2)
  assert.equal(sea?.totalCount, 1)
  assert.equal(tpe?.hasPolicyActive, true)

  // Untested (ok: null) and failed (ok: false) nodes must NOT be counted as online
  const mixedHubs = clusterNodesIntoHubs(
    [
      { id: '1', key: 'ok-node', name: 'ok-node', flag: 'us', fullRegion: '美国 · 洛杉矶', label: '洛杉矶', lat: 34.05, lon: -118.24, active: true, ms: 140, ok: true },
      { id: '2', key: 'idle-node', name: 'idle-node', flag: 'us', fullRegion: '美国 · 洛杉矶', label: '洛杉矶', lat: 34.05, lon: -118.24, active: false, ms: null, ok: null },
      { id: '3', key: 'dead-node', name: 'dead-node', flag: 'us', fullRegion: '美国 · 洛杉矶', label: '洛杉矶', lat: 34.05, lon: -118.24, active: false, ms: null, ok: false },
    ],
    gw
  )
  assert.equal(mixedHubs[0].totalCount, 3)
  assert.equal(mixedHubs[0].onlineCount, 1)
})

test('analyzeTraceRoute classifies CN2 GIA from real dmit/bwg hops and filters GeoIP outliers', () => {
  assert.equal(classifyHopCarrier({ ip: '59.43.22.6' }).tag, 'CN2')
  assert.equal(classifyHopCarrier({ ip: '202.97.127.66', as: '4134' }).tag, '163')
  assert.equal(classifyHopCarrier({ ip: '223.120.1.1', as: 'AS58807' }).tag, 'CMIN2')

  const bwgTrace = {
    node_id: 'node:bwg',
    target: '104.194.84.105',
    trace: {
      target: '104.194.84.105',
      hops: [
        { hop: 1, ip: '192.168.0.254', rtt_ms: 0.35, country: 'RFC1918' },
        { hop: 2, ip: '114.226.99.110', rtt_ms: 3.27, as: '4134', country: '中国', prov: '江苏省', city: '常州市', owner: '电信', lat: 31.8107, lon: 119.9736 },
        { hop: 6, ip: '202.97.127.62', rtt_ms: 6.6, as: '4134', country: '中国', prov: '江苏', city: '南京', owner: '电信', lat: 32.0584, lon: 118.7965 },
        { hop: 7, ip: '59.43.139.137', rtt_ms: 12.18, country: '中国', prov: '上海', city: null, owner: 'chinatelecom.cn', lat: 31.2304, lon: 121.4737 },
        { hop: 9, ip: '59.43.39.118', rtt_ms: 15.16, country: '中国', prov: '上海', city: 'I-X', owner: 'chinatelecom.cn', lat: 31.2304, lon: 121.4737 },
        { hop: 10, ip: '59.43.189.38', rtt_ms: 148.58, country: '美国', prov: '加利福尼亚', city: '洛杉矶', owner: 'chinatelecom.cn', lat: 34.0549, lon: -118.2426 },
        // IT7 GeoIP outlier (NY registered IP right between two LAX hops at same ~145ms RTT)
        { hop: 11, ip: '142.0.32.75', rtt_ms: 144.76, as: '25820', country: '美国', prov: '纽约州', city: '纽约', owner: 'it7.net', lat: 40.7128, lon: -74.006 },
        { hop: 14, ip: '104.194.84.105', rtt_ms: 139.67, as: '25820', country: '美国', prov: '加利福尼亚州', city: '洛杉矶', owner: 'it7.net', lat: 34.0522, lon: -118.2437 },
      ],
    },
  }

  const parsed = analyzeTraceRoute(bwgTrace, { lat: 31.8112, lon: 119.9741 }, { lat: 34.0522, lon: -118.2437 })
  assert.ok(parsed)
  assert.equal(parsed.carrierLabel, 'CN2 GIA')
  assert.equal(parsed.tier, 'cn2gia')
  assert.equal(parsed.exitCity, '上海')
  assert.equal(parsed.entryCity, '洛杉矶')
  assert.equal(parsed.hopCount, 14)
  assert.equal(parsed.pathSummary, '常州 → 南京 → 上海 CN2 → 洛杉矶')
  assert.ok(parsed.lineLabel.includes('CN2 GIA'))
  assert.ok(parsed.lineLabel.includes('经上海 59.43'))
  // Outlier NY hop must NOT pollute transitPoints
  assert.equal(parsed.transitPoints.length, 0)
})

test('each NextTrace carrier family maps to a distinct route line color in both dark and light themes', () => {
  const mkTrace = (hop) =>
    analyzeTraceRoute({
      node_id: 'test',
      target: '1.2.3.4',
      trace: {
        hops: [
          { hop: 1, ip: '114.226.1.1', rtt_ms: 4, country: '中国', prov: '江苏', city: '常州', lat: 31.8, lon: 119.9 },
          hop,
        ],
      },
    })

  assert.equal(mkTrace({ hop: 2, ip: '59.43.189.38', rtt_ms: 140, country: '美国', city: '洛杉矶' }).tier, 'cn2gia')
  assert.equal(mkTrace({ hop: 2, ip: '59.43.10.1', rtt_ms: 15, country: '中国', city: '上海' }).tier, 'cn2gt')
  assert.equal(mkTrace({ hop: 2, ip: '223.120.1.1', as: '58807', rtt_ms: 120, country: '美国', city: '洛杉矶' }).tier, 'cmin2')
  assert.equal(mkTrace({ hop: 2, ip: '218.105.1.1', as: '9929', rtt_ms: 130, country: '美国', city: '洛杉矶' }).tier, 'cu9929')
  assert.equal(mkTrace({ hop: 2, ip: '223.120.2.2', as: '58453', rtt_ms: 35, country: '中国', prov: '广东', city: '广州' }).exitCity, '广州')
  assert.equal(mkTrace({ hop: 2, ip: '223.120.2.2', as: '58453', rtt_ms: 35, country: '中国', prov: '香港', city: '香港' }).tier, 'cmi')
  assert.equal(mkTrace({ hop: 2, ip: '219.158.1.1', as: '4837', rtt_ms: 155, country: '美国', city: '洛杉矶' }).tier, 'cu4837')
  assert.equal(mkTrace({ hop: 2, ip: '202.97.1.1', as: '4134', rtt_ms: 165, country: '美国', city: '洛杉矶' }).tier, 'ct163')
  // 2-character Chinese city names ending in 州 must stay intact
  assert.equal(
    mkTrace({ hop: 2, ip: '59.43.189.38', rtt_ms: 140, country: '美国', city: '洛杉矶', lat: 34.05, lon: -118.24 }).pathSummary,
    '常州 CN2 → 洛杉矶'
  )

  const darkColors = new Set(CARRIER_LEGEND_ITEMS.map((i) => getCarrierTierStyle(i.tier, false).core))
  const lightColors = new Set(CARRIER_LEGEND_ITEMS.map((i) => getCarrierTierStyle(i.tier, true).core))
  assert.equal(darkColors.size, CARRIER_LEGEND_ITEMS.length)
  assert.equal(lightColors.size, CARRIER_LEGEND_ITEMS.length)
})
