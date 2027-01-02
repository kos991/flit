import test from 'node:test'
import assert from 'node:assert/strict'
import {
  toNum,
  extractClientIp,
  shortClientLabel,
  isDnsConnection,
  classifyConnectionEgress,
  normalizeConnectionRow,
  buildClientTopology,
  resolveReverseLookup,
  computeUpgradeSummary,
} from '../src/topologyModel.js'

test('toNum converts finite numeric inputs and falls back to 0', () => {
  assert.equal(toNum(42), 42)
  assert.equal(toNum('128.5'), 128.5)
  assert.equal(toNum(0), 0)
  assert.equal(toNum(null), 0)
  assert.equal(toNum(undefined), 0)
  assert.equal(toNum('not-a-number'), 0)
  assert.equal(toNum(Number.NaN), 0)
  assert.equal(toNum(Number.POSITIVE_INFINITY), 0)
})

test('extractClientIp and shortClientLabel normalize IPv4, IPv6, and host:port forms', () => {
  assert.equal(extractClientIp({ src_ip: '192.168.1.42' }), '192.168.1.42')
  assert.equal(extractClientIp({ client_ip: ' 10.0.0.8:51234 ' }), '10.0.0.8')
  assert.equal(extractClientIp({ src: '[2001:db8::a1]:44300' }), '2001:db8::a1')
  assert.equal(extractClientIp({ source: 'fe80::1' }), 'fe80::1')
  assert.equal(extractClientIp({}), '')

  assert.equal(shortClientLabel('192.168.1.42'), '.42')
  assert.equal(shortClientLabel('fe80::1'), 'fe80::1')
  assert.equal(shortClientLabel('2001:db8:85a3::8a2e:370:7334'), '2001:db8:85…')
  assert.equal(shortClientLabel(''), '—')
})

test('isDnsConnection and classifyConnectionEgress classify ports, chains, and actions accurately', () => {
  assert.equal(isDnsConnection({ dst_port: 53 }), true)
  assert.equal(isDnsConnection({ dst_port: 5353 }), true)
  assert.equal(isDnsConnection({ dst_port: 5354 }), true)
  assert.equal(isDnsConnection({ dst_port: 853 }), true)
  assert.equal(isDnsConnection({ dst: '223.5.5.5:53' }), true)
  assert.equal(isDnsConnection({ destination: '127.0.0.1:5354' }), true)
  assert.equal(isDnsConnection({ outbound: 'mosdns-remote' }), true)
  assert.equal(isDnsConnection({ chain: ['DNS-Out'] }), true)
  assert.equal(isDnsConnection({ dst: '1.1.1.1:443', outbound: 'Proxy' }), false)

  assert.equal(classifyConnectionEgress({ outbound: 'direct' }), 'direct')
  assert.equal(classifyConnectionEgress({ chain: ['must_direct'] }), 'direct')
  assert.equal(classifyConnectionEgress({ outbound: 'block' }), 'block')
  assert.equal(classifyConnectionEgress({ action: 'reject' }), 'block')
  assert.equal(classifyConnectionEgress({ outbound: 'must_block' }), 'block')
  assert.equal(classifyConnectionEgress({ outbound: 'mosdns-cn' }), 'dns')
  assert.equal(classifyConnectionEgress({ chain: ['dns-fallback'] }), 'dns')
  assert.equal(classifyConnectionEgress({ outbound: 'HK-Relay-01' }), 'proxy')
  assert.equal(classifyConnectionEgress({}), 'proxy')
})

test('normalizeConnectionRow formats host, chain, protocol, bytes, and metadata', () => {
  const row = normalizeConnectionRow(
    {
      id: 'c-101',
      src: '192.168.50.12:55100',
      src_port: 55100,
      domain: 'api.github.com',
      dst_ip: '140.82.121.6',
      dst_port: 443,
      network: 'tcp',
      chain: ['Proxy', 'JP-Tokyo'],
      upload_bytes: '1024',
      download_bytes: 4096,
      pname: 'git',
      matched_rule: 'geosite:github -> Proxy',
    },
    0
  )

  assert.equal(row.key, 'c-101')
  assert.equal(row.srcIp, '192.168.50.12')
  assert.equal(row.host, 'api.github.com')
  assert.equal(row.dest, '140.82.121.6:443')
  assert.equal(row.protocol, 'TCP')
  assert.equal(row.outbound, 'Proxy → JP-Tokyo')
  assert.equal(row.primaryOutbound, 'Proxy')
  assert.equal(row.egressKind, 'proxy')
  assert.equal(row.isDns, false)
  assert.equal(row.upBytes, 1024)
  assert.equal(row.downBytes, 4096)
  assert.equal(row.totalBytes, 5120)
  assert.equal(row.processName, 'git')
  assert.equal(row.rule, 'geosite:github -> Proxy')

  const fallbackRow = normalizeConnectionRow({}, 7)
  assert.equal(fallbackRow.key, 'conn-7')
  assert.equal(fallbackRow.host, '—')
  assert.equal(fallbackRow.outbound, '—')
  assert.equal(fallbackRow.protocol, 'TCP')
})

test('buildClientTopology aggregates per-client stats, sorts deterministically, and tracks overflow', () => {
  const conns = [
    // 192.168.1.10: 2 connections, 3000 bytes total (1 proxy + 1 direct UDP/53 DNS hit)
    { id: '1', src_ip: '192.168.1.10', domain: 'google.com', dst_port: 443, outbound: 'Proxy', upload_bytes: 500, download_bytes: 1500 },
    { id: '2', src_ip: '192.168.1.10', dst: '223.5.5.5:53', dst_port: 53, outbound: 'direct', upload_bytes: 200, download_bytes: 800 },
    // 192.168.1.20: 2 connections, 9000 bytes total (higher bytes -> ranks above .10)
    { id: '3', src_ip: '192.168.1.20', domain: 'youtube.com', dst_port: 443, outbound: 'Proxy', upload_bytes: 1000, download_bytes: 7000 },
    { id: '4', src_ip: '192.168.1.20', domain: 'ads.example.com', dst_port: 443, outbound: 'block', upload_bytes: 500, download_bytes: 500 },
    // 192.168.1.30: 1 connection
    { id: '5', src_ip: '192.168.1.30', domain: 'baidu.com', dst_port: 443, outbound: 'direct', upload_bytes: 100, download_bytes: 400 },
    // Missing src_ip -> ignored in client aggregation
    { id: '6', domain: 'orphan.test', outbound: 'direct', upload_bytes: 10, download_bytes: 10 },
  ]

  const topo = buildClientTopology(conns, 2)
  assert.equal(topo.rows.length, 6)
  assert.equal(topo.totalClients, 3)
  assert.equal(topo.visible.length, 2)
  assert.equal(topo.overflowCount, 1)

  assert.deepEqual(
    topo.allClients.map((c) => c.ip),
    ['192.168.1.20', '192.168.1.10', '192.168.1.30']
  )

  const cli10 = topo.byIp.get('192.168.1.10')
  assert.equal(cli10.shortLabel, '.10')
  assert.equal(cli10.conns, 2)
  assert.equal(cli10.totalBytes, 3000)
  // UDP/53 over direct counts toward both direct and dns!
  assert.deepEqual(cli10.outboundCounts, { proxy: 1, direct: 1, dns: 1, block: 0 })

  const cli20 = topo.byIp.get('192.168.1.20')
  assert.deepEqual(cli20.outboundCounts, { proxy: 1, direct: 0, dns: 0, block: 1 })

  // Guard against non-array input and maxVisible < 1
  const emptyTopo = buildClientTopology(null, 0)
  assert.equal(emptyTopo.totalClients, 0)
  assert.equal(emptyTopo.overflowCount, 0)
  assert.equal(buildClientTopology(conns, 0).visible.length, 1)
})

test('resolveReverseLookup filters by egress kind and supports inferred DNS fallback', () => {
  const topo = buildClientTopology([
    { id: '1', src_ip: '192.168.1.10', outbound: 'Proxy', download_bytes: 1000 },
    { id: '2', src_ip: '192.168.1.20', outbound: 'direct', download_bytes: 500 },
    { id: '3', src_ip: '192.168.1.20', outbound: 'block', download_bytes: 0 },
  ])

  const proxyRes = resolveReverseLookup('PROXY', topo.allClients)
  assert.equal(proxyRes.kind, 'proxy')
  assert.deepEqual([...proxyRes.matchedIps], ['192.168.1.10'])
  assert.equal(proxyRes.inferredDns, false)

  const blockRes = resolveReverseLookup('block', topo.allClients)
  assert.deepEqual([...blockRes.matchedIps], ['192.168.1.20'])

  // No explicit DNS connections, engine inactive -> no inferred matches
  const dnsInactive = resolveReverseLookup('dns', topo.allClients, { dnsEngineActive: false })
  assert.equal(dnsInactive.matchedClients.length, 0)
  assert.equal(dnsInactive.inferredDns, false)

  // No explicit DNS connections, engine active -> highlights online LAN clients with inferredDns = true
  const dnsInferred = resolveReverseLookup('dns', topo.allClients, { dnsEngineActive: true })
  assert.equal(dnsInferred.inferredDns, true)
  assert.equal(dnsInferred.matchedClients.length, 2)
  assert.ok(dnsInferred.matchedIps.has('192.168.1.10'))
  assert.ok(dnsInferred.matchedIps.has('192.168.1.20'))

  // Explicit DNS connection present -> only matching client, inferredDns = false
  const topoWithDns = buildClientTopology([
    { id: '1', src_ip: '192.168.1.10', dst_port: 53, outbound: 'mosdns-cn' },
    { id: '2', src_ip: '192.168.1.20', outbound: 'Proxy' },
  ])
  const dnsExplicit = resolveReverseLookup('dns', topoWithDns.allClients, { dnsEngineActive: true })
  assert.equal(dnsExplicit.inferredDns, false)
  assert.deepEqual([...dnsExplicit.matchedIps], ['192.168.1.10'])

  // Unsupported kind returns empty state
  const invalid = resolveReverseLookup('unknown', topo.allClients)
  assert.equal(invalid.kind, '')
  assert.equal(invalid.matchedClients.length, 0)
  assert.equal(invalid.matchedIps.size, 0)
})

test('computeUpgradeSummary aggregates core, geodata, and mosdns CN-IP update states', () => {
  const empty = computeUpgradeSummary()
  assert.deepEqual(empty, {
    coreHasUpdate: false,
    geoHasUpdate: false,
    cnIpMissing: false,
    cnIpGuardActive: false,
    cnIpCount: 0,
    geodataAssetCount: 0,
    totalUpdates: 0,
    coreNodeUpdates: 0,
    dnsNodeNeedsAttention: false,
  })

  const allPending = computeUpgradeSummary({
    coreUpdateInfo: {
      has_update: true,
      geodata: { has_update: true },
    },
    geodataInfo: {
      assets: [{ kind: 'geoip' }, { kind: 'geosite' }],
    },
    dnsEngine: {
      installed: true,
      enabled: true,
      cn_ip: { entry_count: 0, guard_active: false },
    },
  })
  assert.equal(allPending.coreHasUpdate, true)
  assert.equal(allPending.geoHasUpdate, true)
  assert.equal(allPending.cnIpMissing, true)
  assert.equal(allPending.coreNodeUpdates, 2)
  assert.equal(allPending.dnsNodeNeedsAttention, true)
  assert.equal(allPending.totalUpdates, 3)
  assert.equal(allPending.geodataAssetCount, 2)

  // Disabled mosdns or populated CN-IP list should not flag cnIpMissing
  const disabledEngine = computeUpgradeSummary({
    dnsEngine: { installed: true, enabled: false, cn_ip: { entry_count: 0, guard_active: false } },
  })
  assert.equal(disabledEngine.cnIpMissing, false)
  assert.equal(disabledEngine.totalUpdates, 0)

  const healthyEngine = computeUpgradeSummary({
    dnsEngine: { installed: true, enabled: true, cn_ip: { entry_count: 8420, guard_active: true } },
  })
  assert.equal(healthyEngine.cnIpMissing, false)
  assert.equal(healthyEngine.cnIpGuardActive, true)
  assert.equal(healthyEngine.cnIpCount, 8420)
  assert.equal(healthyEngine.totalUpdates, 0)
})
