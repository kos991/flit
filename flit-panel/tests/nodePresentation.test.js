import assert from 'node:assert/strict'
import test from 'node:test'
import { mapTiles, probeResults, backgroundHealth, nodePresentation, presentationSource, SUPPORTED_NODE_SCHEMES, parseNodeLink, normalizeNodeLinkForGateway, describeNodeProtocol, parseMistgateNodeMeta, extractNodesFromConfig, insertNodeIntoDaeContent } from '../src/nodePresentation.js'
import { performRemoveNode, removeNodeLineFromContent, buildGroupsConfigContent } from '../src/store.js'

test('failed and cancelled operations cannot publish a successful latency', () => {
  for (const status of ['failed', 'cancelled']) {
    const result = probeResults({ status, result: { results: [{ node_id: 'fixture', latency_ms: 15 }] } }, ['fixture']).fixture
    assert.equal(result.ms, null)
    assert.equal(result.cls, 'bad')
  }
})
test('successful manual TCP results are independent of HTTP health', () => {
  const result = probeResults({ status: 'succeeded', result: { results: [{ node_id: 'fixture', latency_ms: 15 }] } }, ['fixture']).fixture
  assert.equal(result.ms, 15)
  assert.equal(result.source, '手动 TCP 测速')
  const health = backgroundHealth({ health: [
    { purpose: 'data', state: 'healthy', sample_source: 'probe', warmth: 'cold', latency_ms: 15, observed_at: '2026-11-11T00:03:00Z' },
    { purpose: 'data', state: 'healthy', sample_source: 'probe', latency_ms: 70, observed_at: '2026-11-11T00:01:00Z' },
    { purpose: 'data', state: 'healthy', sample_source: 'probe', latency_ms: 90, observed_at: '2026-11-11T00:02:00Z' },
  ] })
  assert.equal(health.ms, 90)
  // A dead node with only a failed cold probe should report bad (not untested)
  const deadCold = backgroundHealth({ health: [
    { purpose: 'data', state: 'unhealthy', sample_source: 'probe', warmth: 'cold', error: 'deadline', latency_ms: null, observed_at: '2026-11-11T00:04:00Z' },
  ] })
  assert.equal(deadCold.cls, 'bad')
  assert.equal(deadCold.label, '超时')
  assert.equal(deadCold.ms, null)
  assert.equal(probeResults({ status: 'succeeded' }, ['fixture']).fixture.ms, null)

  // C1 status distinction: not_probed vs probe_failed vs node_unreachable
  const pending = backgroundHealth({ health: [
    { purpose: 'data', state: 'not_probed', probe_status: 'not_probed', error: null, latency_ms: null },
  ] })
  assert.equal(pending.label, '未测')
  assert.equal(pending.cls, '')

  const probeFailed = backgroundHealth({ health: [
    { purpose: 'data', state: 'probe_failed', probe_status: 'probe_failed', error: 'probe_failed', reason: 'timeout', latency_ms: null, observed_at: '2026-12-12T00:00:00Z' },
  ] })
  assert.equal(probeFailed.label, '探测失败')
  assert.equal(probeFailed.cls, 'warn')
  assert.equal(probeFailed.reason, 'timeout')

  const unreachable = backgroundHealth({ health: [
    { purpose: 'data', state: 'unavailable', probe_status: 'node_unreachable', error: 'node_unreachable', reason: 'connection_refused', latency_ms: null, observed_at: '2026-12-12T00:00:00Z' },
  ] })
  assert.equal(unreachable.label, '不可用')
  assert.equal(unreachable.cls, 'bad')
  assert.equal(unreachable.reason, 'connection_refused')

  const manualProbeFailed = probeResults({
    status: 'succeeded',
    result: { results: [{ node_id: 'n1', state: 'probe_failed', error: 'probe_failed', reason: 'timeout', latency_ms: null }] },
  }, ['n1'], { kind: 'http' }).n1
  assert.equal(manualProbeFailed.label, '探测失败')
  assert.equal(manualProbeFailed.cls, 'warn')
  assert.equal(manualProbeFailed.reason, 'timeout')

  const manualUnreachable = probeResults({
    status: 'succeeded',
    result: { results: [{ node_id: 'n2', state: 'unavailable', error: 'node_unreachable', reason: 'connection_refused', latency_ms: null }] },
  }, ['n2'], { kind: 'tcp_connect' }).n2
  assert.equal(manualUnreachable.label, '不可用')
  assert.equal(manualUnreachable.cls, 'bad')
  assert.equal(manualUnreachable.reason, 'connection_refused')
})
test('Mercator tiles retain 256px spacing and place the coordinate at the center', () => {
  const geo = { lat: 22.356, lon: 114.13, z: 11 }
  const tiles = mapTiles(geo)
  assert.equal(tiles.length, 15)
  const center = tiles.find(t => t.left <= 0 && t.left > -256 && t.top <= 0 && t.top > -256)
  assert.ok(center)
  const [x, y] = center.key.split('/').map(Number)
  const pixelX = x * 256 - center.left
  const pixelY = y * 256 - center.top
  const lon = pixelX / (256 * 2 ** geo.z) * 360 - 180
  const lat = Math.atan(Math.sinh(Math.PI * (1 - 2 * pixelY / (256 * 2 ** geo.z)))) * 180 / Math.PI
  assert.ok(Math.abs(lon - geo.lon) < 1e-9)
  assert.ok(Math.abs(lat - geo.lat) < 1e-9)
  assert.equal(tiles[3].left - tiles[0].left, 256)
})
test('unknown node names do not infer geographic or residential metadata', () => {
  assert.equal(nodePresentation({ name: 'hk-home-residential' }), null)
  assert.equal(nodePresentation({ name: 'tw' }).region, '新加坡')
})
test('parseNodeLink supports vmess, vless REALITY and hysteria2/hy2 links', () => {
  const vmessPayload = btoa(JSON.stringify({ v: '2', ps: 'local-vmess', add: 'vmess.example.com', port: 8443, id: '11111111-2222-3333-4444-555555555555', net: 'ws', tls: 'tls', sni: 'vmess.example.com', path: '/ws' }))
  const vm = parseNodeLink(`vmess://${vmessPayload}`)
  assert.equal(vm.proto, 'vmess')
  assert.equal(vm.host, 'vmess.example.com')
  assert.equal(vm.port, 8443)

  const vless = parseNodeLink('vless://uuid-123@de.mistgate.example:443?security=reality&type=xhttp&sni=www.microsoft.com&pbk=PUBKEY123&sid=a1b2&fp=chrome&flow=xtls-rprx-vision#%F0%9F%87%A9%F0%9F%87%AA%20%E5%BE%B7%E5%9B%BD%20%C2%B7%20IPv6%20%C2%B7%20%E7%BB%8F%20RU')
  assert.equal(vless.proto, 'vless')
  assert.equal(vless.host, 'de.mistgate.example')
  assert.equal(vless.port, 443)
  assert.equal(vless.security, 'reality')
  assert.equal(vless.reality, true)
  assert.equal(vless.pbk, 'PUBKEY123')
  assert.equal(vless.sid, 'a1b2')
  assert.equal(vless.fp, 'chrome')
  assert.equal(vless.sni, 'www.microsoft.com')
  assert.equal(vless.type, 'xhttp')

  const hy2 = parseNodeLink('hy2://pass123@hy2.mistgate.example:8443?sni=hy2.mistgate.example&obfs=salamander&obfs-password=secret#HY2-Node')
  assert.equal(hy2.proto, 'hysteria2')
  assert.equal(hy2.host, 'hy2.mistgate.example')
  assert.equal(hy2.port, 8443)
  assert.equal(hy2.sni, 'hy2.mistgate.example')
  assert.equal(hy2.obfs, 'salamander')
  assert.equal(hy2.obfsPassword, 'secret')
})
test('parseMistgateNodeMeta extracts IPv6 and relay suffixes', () => {
  const meta = parseMistgateNodeMeta('hk · IPv6 · 经 RU')
  assert.equal(meta.baseName, 'hk')
  assert.equal(meta.ipv6, true)
  assert.equal(meta.relay, 'RU')
  assert.deepEqual(meta.badges, ['IPv6', '经 RU'])
  assert.equal(nodePresentation({ name: 'hk · IPv6 · 经 RU' })?.region, '中国香港 · 葵涌')
})
test('presentationSource and extractNodesFromConfig parse multi-source configs cleanly', () => {
  assert.equal(presentationSource, '网关节点地理与家宽标识库')
  const vmessPayload = btoa(JSON.stringify({ v: '2', ps: 'dmit-node', add: 'node-a.example.com', port: 443, id: '11111111-2222-3333-4444-555555555555', net: 'ws', tls: 'tls', sni: 'node-a.example.com', path: '/d56094' }))
  const cfg = {
    sources: [
      {
        id: 'src-main',
        path: 'config.dae',
        content: `node {\n    tws: 'vless://8e371e3f@relay.example.net:20002?encryption=none&security=reality&type=xhttp&path=%2Fxh&mode=auto&sni=relay.example.net&fp=chrome&pbk=PUBKEY&sid=cb2a#twnnat-reality-xhttp'\n}\n`,
      },
      {
        id: 'src-nodes',
        path: 'config.d/10-nodes.dae',
        content: `node {\n    dmit: 'vmess://${vmessPayload}'\n}\n`,
      },
      {
        id: 'src-dns',
        path: 'config.d/40-dns.dae',
        content: `dns {\n    upstream {\n        dmit: 'https://node-a.example.com/dq'\n    }\n}\n`,
      },
    ],
  }
  const map = extractNodesFromConfig(cfg)
  assert.equal(map.tws.sourceId, 'src-main')
  assert.equal(map.tws.sourcePath, 'config.dae')
  assert.equal(map.tws.host, 'relay.example.net')
  assert.equal(map.tws.port, 20002)
  assert.equal(map.tws.type, 'xhttp')
  assert.equal(map.tws.reality, true)
  assert.equal(map.tws.path, '/xh')
  assert.equal(map.tws.mode, 'auto')
  assert.equal(map.dmit.sourceId, 'src-nodes')
  assert.equal(map.dmit.sourcePath, 'config.d/10-nodes.dae')
  assert.equal(map.dmit.proto, 'vmess')
  assert.equal(map.dmit.host, 'node-a.example.com')
  assert.equal(map.dmit.port, 443)
  assert.equal(map.dmit.path, '/d56094')
})

test('removeNode deletes sub-config nodes (e.g. tw in 10-nodes.dae) in safe order without 422', async () => {
  const vmessDmit = btoa(JSON.stringify({ v: '2', ps: 'dmit', add: 'node-a.example.com', port: 443, id: '111', net: 'ws', tls: 'tls' }))
  const vmessTw = btoa(JSON.stringify({ v: '2', ps: 'tw', add: 'node-b.example.com', port: 20086, id: '222', net: 'ws', tls: 'tls' }))
  const writeOrder = []
  const waitedOps = []

  const mockApi = {
    deleteNode: async () => {
      throw new Error('422 This resource is not managed by the writable main source')
    },
    config: async () => ({
      sources: [
        {
          id: 'src-nodes',
          path: 'config.d/10-nodes.dae',
          content: `# managed: nodes\nnode {\n    dmit: 'vmess://${vmessDmit}'\n    tw: 'vmess://${vmessTw}'\n}\n`,
        },
        {
          id: 'src-groups',
          path: 'config.d/20-groups.dae',
          content: `# managed: groups\ngroup {\n    Proxy {\n        filter: name(dmit, tw)\n    }\n    G_dmit {\n        filter: name(dmit)\n    }\n    G_tw {\n        filter: name(tw)\n    }\n}\n`,
        },
        {
          id: 'src-routing',
          path: 'config.d/30-routing.dae',
          content: `# managed: routing\nrouting {\n    domain(geosite:netflix) -> G_tw\n    fallback: Proxy\n}\n`,
        },
      ],
    }),
    writeConfigSource: async (sourceId, content) => {
      writeOrder.push({ sourceId, content })
      return { operation_id: `op-${sourceId}` }
    },
    waitOperation: async (opId) => {
      waitedOps.push(opId)
      return { status: 'succeeded' }
    },
  }

  const nodes = [
    { id: 'node:dmit', name: 'dmit', protocol: 'vmess' },
    { id: 'node:tw', name: 'tw', protocol: 'vmess' },
  ]

  const res = await performRemoveNode('node:tw', { nodes, apiClient: mockApi })
  assert.equal(res.deletedFromSource, 'config.d/10-nodes.dae')
  assert.deepEqual(res.remainingNames, ['dmit'])

  // 严格校验写入顺序：30-routing.dae -> 20-groups.dae -> 10-nodes.dae
  assert.deepEqual(
    writeOrder.map((w) => w.sourceId),
    ['src-routing', 'src-groups', 'src-nodes']
  )
  assert.deepEqual(waitedOps, ['op-src-routing', 'op-src-groups', 'op-src-nodes'])

  // 路由中的 G_tw 已安全替换为 Proxy
  assert.ok(!writeOrder[0].content.includes('G_tw'))
  assert.ok(writeOrder[0].content.includes('domain(geosite:netflix) -> Proxy'))

  // 分组中的 tw 和 G_tw 已移除，保留 dmit 和 G_dmit
  assert.ok(!writeOrder[1].content.includes('tw'))
  assert.ok(!writeOrder[1].content.includes('G_tw'))
  assert.ok(writeOrder[1].content.includes('filter: name(dmit)'))
  assert.ok(writeOrder[1].content.includes('G_dmit'))

  // 节点源文件中的 tw 已移除，保留 dmit
  assert.ok(!writeOrder[2].content.includes('tw:'))
  assert.ok(writeOrder[2].content.includes('dmit:'))
})

test('nodePresentation resolves dynamic NextTrace geoMap by id and name fallback', () => {
  const geoMap = {
    'node:bwg_vless': {
      name: 'bwg_vless',
      host: 'node-c.example.org',
      ip: '192.0.2.10',
      as: 'AS64500',
      country: '美国',
      prov: '加利福尼亚州',
      city: '洛杉矶',
      owner: 'example-owner',
      region: '美国 · 洛杉矶',
      flag: 'US',
      kind: '机房 IP',
      lat: 34.0522,
      lon: -118.2437,
      z: 10,
      source: 'nexttrace',
    },
    'node:minimal_jp': {
      name: 'minimal_jp',
      country: '日本',
      city: '东京',
      flag: 'jp',
      lat: 35.6762,
      lon: 139.6503,
    },
  }

  // Exact match by node.id
  const byId = nodePresentation({ id: 'node:bwg_vless', name: 'bwg_vless' }, geoMap)
  assert.equal(byId.region, '美国 · 洛杉矶')
  assert.equal(byId.kind, '机房 IP')
  assert.equal(byId.flag, 'us')
  assert.equal(byId.lat, 34.0522)
  assert.equal(byId.lon, -118.2437)
  assert.equal(byId.z, 10)
  assert.equal(byId.as, 'AS64500')
  assert.equal(byId.owner, 'example-owner')
  assert.equal(byId.ip, '192.0.2.10')
  assert.equal(byId.source, 'nexttrace')
  assert.equal(byId.ipv6, false)
  assert.equal(byId.relay, null)
  assert.deepEqual(byId.badges, [])
  assert.ok(mapTiles(byId).length > 0)

  // Fallback match by node.name in Object.values(geoMap) when node.id is absent
  const byName = nodePresentation({ name: 'bwg_vless' }, geoMap)
  assert.equal(byName.region, '美国 · 洛杉矶')
  assert.equal(byName.as, 'AS64500')

  // Default kind/z and country·city region fallback
  const minimal = nodePresentation({ id: 'node:minimal_jp', name: 'minimal_jp' }, geoMap)
  assert.equal(minimal.region, '日本 · 东京')
  assert.equal(minimal.kind, '机房 IP')
  assert.equal(minimal.z, 10)
  assert.equal(minimal.as, null)
  assert.equal(minimal.owner, null)
  assert.equal(minimal.ip, null)
  assert.equal(minimal.source, 'nexttrace')
})

test('nodePresentation preserves curated static overrides while enriching AS/owner/ip from geoMap', () => {
  const geoMap = {
    'node:hk': {
      name: 'hk',
      region: '中国香港 · 九龙',
      kind: '机房 IP',
      flag: 'hk',
      lat: 22.3,
      lon: 114.17,
      as: 'AS4760',
      owner: 'HKT',
      ip: '203.0.113.10',
      source: 'nexttrace',
    },
  }

  const hk = nodePresentation({ id: 'node:hk', name: 'hk' }, geoMap)
  assert.equal(hk.region, '中国香港 · 葵涌')
  assert.equal(hk.kind, '家庭住宅 IP')
  assert.equal(hk.gold, true)
  assert.equal(hk.port, 443)
  assert.equal(hk.as, 'AS4760')
  assert.equal(hk.owner, 'HKT')
  assert.equal(hk.ip, '203.0.113.10')

  // Without geoMap, static entry stays backward compatible without undefined dynamic keys
  const hkStaticOnly = nodePresentation({ id: 'node:hk', name: 'hk' })
  assert.equal(hkStaticOnly.region, '中国香港 · 葵涌')
  assert.equal(hkStaticOnly.gold, true)
  assert.equal('as' in hkStaticOnly, false)
})

test('nodePresentation preserves Mistgate badges alongside dynamic geo and falls back cleanly', () => {
  const geoMap = {
    'node:edge_v6': {
      name: '🇺🇸 edge_v6 · IPv6 · 经 JP',
      region: '美国 · 圣何塞',
      kind: '机房 IP',
      flag: 'us',
      lat: 37.3382,
      lon: -121.8863,
      z: 10,
      as: 'AS64500',
      owner: 'example-owner',
      ip: '198.51.100.7',
    },
  }

  const dynMistgate = nodePresentation({ id: 'node:edge_v6', name: '🇺🇸 edge_v6 · IPv6 · 经 JP' }, geoMap)
  assert.equal(dynMistgate.region, '美国 · 圣何塞')
  assert.equal(dynMistgate.ipv6, true)
  assert.equal(dynMistgate.relay, 'JP')
  assert.deepEqual(dynMistgate.badges, ['IPv6', '经 JP'])
  assert.equal(dynMistgate.source, 'nexttrace')

  // Unknown node not in geoMap falls back to Mistgate flag emoji or null
  const emojiFallback = nodePresentation({ id: 'node:jp_sub', name: '🇯🇵 Tokyo · IPv6' }, geoMap)
  assert.equal(emojiFallback.flag, 'jp')
  assert.equal(emojiFallback.region, '日本 · 东京')
  assert.equal(emojiFallback.ipv6, true)

  assert.equal(nodePresentation({ id: 'node:unknown', name: 'random_unknown' }, geoMap), null)
})

test('parseNodeLink and describeNodeProtocol recognize all 9 honk-core protocols and advanced usage params', () => {
  // 1. VMess base64 with trailing ?mux=xray&concurrency=8#remark
  const vmJson = btoa(JSON.stringify({ v: '2', ps: 'dmit', add: 'node-a.example.com', port: 443, id: '111', net: 'ws', tls: 'tls' }))
  const vm = parseNodeLink(`vmess://${vmJson}?mux=xray&concurrency=8#dmit-mux`)
  assert.equal(vm.proto, 'vmess')
  assert.equal(vm.host, 'node-a.example.com')
  assert.equal(vm.mux, 'xray')
  assert.equal(vm.concurrency, 8)
  assert.equal(vm.name, 'dmit-mux')
  const vmSpec = describeNodeProtocol(null, vm)
  assert.equal(vmSpec.muxLabel, 'Mux×8')
  assert.ok(vmSpec.featureBadges.includes('Mux×8'))

  // 2. Live bwg_vless REALITY + Mux.Cool + XUDP
  const vl = parseNodeLink('vless://uuid@node-c.example.org:25305?encryption=none&security=reality&sni=node-c.example.org&fp=chrome&pbk=PUB&sid=abcd&type=tcp&mux=xray&concurrency=8&xudpConcurrency=4&xudpProxyUDP443=skip#bwg')
  assert.equal(vl.mux, 'xray')
  assert.equal(vl.concurrency, 8)
  assert.equal(vl.xudpConcurrency, 4)
  const vlSpec = describeNodeProtocol(null, vl)
  assert.deepEqual(vlSpec.featureBadges, ['Mux×8', 'XUDP×4'])
  assert.equal(vlSpec.securityLabel, 'REALITY')

  // 3. Hysteria2 hop ports touching UDP/443 + Salamander
  const hy = parseNodeLink('hy2://pass@hy.example.com:443,5000-6000/?obfs=salamander&sni=hy.example.com#hy-hop')
  assert.equal(hy.proto, 'hysteria2')
  assert.equal(hy.host, 'hy.example.com')
  assert.equal(hy.port, 443)
  assert.equal(hy.hopPorts, '443,5000-6000')
  const hySpec = describeNodeProtocol(null, hy)
  assert.equal(hySpec.udp443, true)
  assert.ok(hySpec.featureBadges.includes('跳端口'))
  assert.ok(hySpec.featureBadges.includes('Salamander'))

  // 4. TUIC, AnyTLS, Juicity, SS-2022, SOCKS5
  const tuic = parseNodeLink('tuic://uuid:pass@tuic.example.net:443?alpn=h3&congestion_control=bbr#tuic-1')
  assert.equal(tuic.proto, 'tuic')
  assert.equal(describeNodeProtocol(null, tuic).udp443, true)

  const anytls = parseNodeLink('anytls://pass@any.example.org:443?sni=any.example.org&ech=1#any-1')
  assert.equal(anytls.proto, 'anytls')
  assert.equal(describeNodeProtocol(null, anytls).securityLabel, 'TLS+ECH')

  const juicity = parseNodeLink('juicity://uuid:pass@198.51.100.7:443?sni=jc.example.net#jc-1')
  assert.equal(juicity.proto, 'juicity')
  assert.equal(describeNodeProtocol(null, juicity).udp443, true)

  const ss2022 = parseNodeLink(`ss://${btoa('2022-blake3-aes-128-gcm:key')}@ss.example.org:8388?uot=1#ss-1`)
  assert.equal(ss2022.proto, 'ss')
  assert.equal(ss2022.cipher, '2022-blake3-aes-128-gcm')
  assert.equal(ss2022.uot, true)
  assert.equal(describeNodeProtocol(null, ss2022).securityLabel, 'SS-2022')

  const socks5 = parseNodeLink('socks5://u:p@192.0.2.2:1080#s5')
  assert.equal(socks5.proto, 'socks5')
  assert.equal(socks5.port, 1080)
})

test('normalizeNodeLinkForGateway upgrades raw VLESS and VMess links to gateway Mux.Cool + XUDP protocol stack', () => {
  // 1. Raw VLESS REALITY Vision link -> strips flow=xtls-rprx-vision and injects mux=xray&concurrency=8&xudpConcurrency=4&xudpProxyUDP443=skip
  const rawVlessVision =
    'vless://11111111-2222-3333-4444-555555555555@hk.example.org:443?flow=xtls-rprx-vision&security=reality&sni=www.apple.com&pbk=PUBKEY&sid=a1b2&type=tcp#hk_vless'
  const normVless = normalizeNodeLinkForGateway(rawVlessVision)
  assert.ok(!normVless.includes('flow='), `expected Vision flow stripped: ${normVless}`)
  const parsedVl = parseNodeLink(normVless)
  assert.equal(parsedVl.proto, 'vless')
  assert.equal(parsedVl.security, 'reality')
  assert.equal(parsedVl.fp, 'chrome')
  assert.equal(parsedVl.mux, 'xray')
  assert.equal(parsedVl.concurrency, 8)
  assert.equal(parsedVl.xudpConcurrency, 4)
  assert.equal(parsedVl.xudpProxyUDP443, 'skip')
  assert.equal(parsedVl.name, 'hk_vless')
  const specVl = describeNodeProtocol(null, parsedVl)
  assert.deepEqual(specVl.featureBadges, ['Mux×8', 'XUDP×4'])

  // 2. VLESS XHTTP link -> NOT given TCP Mux.Cool (XHTTP uses native session pool)
  const rawVlessXhttp =
    'vless://11111111-2222-3333-4444-555555555555@tw.example.org:20002?encryption=none&security=reality&type=xhttp&path=%2Fxh&sni=tw.example.org&pbk=PUB&sid=cc#tw_xh'
  assert.equal(normalizeNodeLinkForGateway(rawVlessXhttp), rawVlessXhttp)

  // 3. Explicit mux=off is respected
  const rawExplicitOff =
    'vless://11111111-2222-3333-4444-555555555555@us.example.org:443?security=reality&pbk=PUB&type=tcp&mux=off#us_raw'
  assert.equal(normalizeNodeLinkForGateway(rawExplicitOff), rawExplicitOff)

  // 4. Raw VMess WS TLS base64 JSON -> injects mux="xray", concurrency=8 matching live gateway dmit node
  const rawVmessJson = btoa(
    JSON.stringify({
      v: '2',
      ps: 'us_ws',
      add: 'us.example.com',
      port: 443,
      id: '11111111-2222-3333-4444-555555555555',
      aid: '0',
      scy: 'auto',
      net: 'ws',
      type: 'none',
      host: 'us.example.com',
      path: '/ws',
      tls: 'tls',
    })
  )
  const normVmess = normalizeNodeLinkForGateway(`vmess://${rawVmessJson}#us-node`)
  assert.ok(normVmess.endsWith('#us-node'))
  const parsedVm = parseNodeLink(normVmess)
  assert.equal(parsedVm.proto, 'vmess')
  assert.equal(parsedVm.transport, 'ws')
  assert.equal(parsedVm.tls, true)
  assert.equal(parsedVm.mux, 'xray')
  assert.equal(parsedVm.concurrency, 8)
  assert.equal(parsedVm.name, 'us-node')
  assert.equal(describeNodeProtocol(null, parsedVm).muxLabel, 'Mux×8')

  // 5. Deleting the last node resets 20-groups.dae cleanly to empty Proxy selector group
  assert.equal(
    buildGroupsConfigContent([]),
    '# managed: groups\ngroup {\n    Proxy {\n        policy: selector\n    }\n}\n'
  )
  assert.equal(
    buildGroupsConfigContent([], { subtags: ['sub_a'] }),
    '# managed: groups\ngroup {\n    Proxy {\n        filter: subtag(sub_a)\n    }\n}\n'
  )
})



test('de-gwd hides TCP Mux while preserving Vision and XUDP', () => {
  const link = 'vless://fixture@example.test:443?security=reality&flow=xtls-rprx-vision&mux=xray&concurrency=8&xudpConcurrency=4'
  const cfg = parseNodeLink(link)
  const configured = describeNodeProtocol(null, cfg)
  const lossTolerant = describeNodeProtocol(null, cfg, { linkProfile: 'de-gwd' })
  assert.ok(configured.featureBadges.includes('Mux×8'))
  assert.deepEqual(lossTolerant.featureBadges, ['Vision', 'XUDP×4'])
})

test('de-gwd unified warm pool displays Muxx1 for non-Vision VLESS mux and VMess', () => {
  const vlessMuxLink = 'vless://fixture@example.test:8443?security=reality&type=tcp&mux=xray&concurrency=8&xudpConcurrency=4'
  const vlessDesc = describeNodeProtocol(null, parseNodeLink(vlessMuxLink), { linkProfile: 'de-gwd' })
  assert.equal(vlessDesc.muxLabel, 'Mux×1')
  assert.equal(vlessDesc.xudpLabel, 'XUDP×1')
  assert.ok(vlessDesc.featureBadges.includes('Mux×1'))
  assert.ok(vlessDesc.featureBadges.includes('XUDP×1'))
  assert.equal(vlessDesc.capabilitiesNote, '单流隔离预热池（Mux×1 · 零队头阻塞）')

  const vlessXhttpLink = 'vless://fixture@example.test:443?security=reality&type=xhttp&mux=xray&concurrency=8'
  const xhttpDesc = describeNodeProtocol(null, parseNodeLink(vlessXhttpLink), { linkProfile: 'de-gwd' })
  assert.equal(xhttpDesc.transportLabel, 'XHTTP')
  assert.equal(xhttpDesc.muxLabel, '')

  const rawVmessJson = btoa(
    JSON.stringify({
      v: '2',
      ps: 'bwg-vmess',
      add: 'bwg.example.test',
      port: 443,
      id: '11111111-2222-3333-4444-555555555555',
      net: 'ws',
      tls: 'tls',
      sni: 'bwg.example.test',
      path: '/ws',
    })
  )
  const vmessDesc = describeNodeProtocol(null, parseNodeLink(`vmess://${rawVmessJson}`), { linkProfile: 'de-gwd' })
  assert.equal(vmessDesc.muxLabel, 'Mux×1')
  assert.ok(vmessDesc.featureBadges.includes('Mux×1'))
  assert.equal(vmessDesc.capabilitiesNote, '单流隔离预热池（Mux×1 · 零队头阻塞）')
})
test('probeResults prioritizes probe_status independently when error is omitted', () => {
  const res = probeResults(
    {
      status: 'succeeded',
      result: {
        kind: 'http',
        results: [
          { node_id: 'n1', status: 'failed', probe_status: 'probe_failed' },
          { node_id: 'n2', status: 'succeeded', state: 'not_probed' },
          { node_id: 'n3', status: 'failed', probe_status: 'node_unreachable' },
          { node_id: 'n4', status: 'failed', probe_status: 'probe_failed', error: 'deadline' },
          { node_id: 'n5', status: 'failed', probe_status: 'node_unreachable', error: 'probe_failed' },
          { node_id: 'n6', status: 'succeeded', probe_status: 'not_probed', error: 'deadline' },
          { node_id: 'n7', status: 'probe_failed' },
          { node_id: 'n8', probe_status: 'succeeded', state: 'healthy', status: 'probe_failed', latency_ms: 23 },
          { node_id: 'n9', probe_status: 'succeeded', state: 'healthy', status: 'not_probed', latency_ms: 23 },
        ],
      },
    },
    ['n1', 'n2', 'n3', 'n4', 'n5', 'n6', 'n7', 'n8', 'n9'],
  )
  assert.equal(res.n1.label, '探测失败')
  assert.equal(res.n1.cls, 'warn')
  assert.equal(res.n2.label, '未测')
  assert.equal(res.n2.cls, '')
  assert.equal(res.n3.label, '不可用')
  assert.equal(res.n3.cls, 'bad')
  assert.equal(res.n4.label, '探测失败')
  assert.equal(res.n4.cls, 'warn')
  assert.equal(res.n5.label, '不可用')
  assert.equal(res.n5.cls, 'bad')
  assert.equal(res.n6.label, '未测')
  assert.equal(res.n6.cls, '')
  assert.equal(res.n7.label, '探测失败')
  assert.equal(res.n7.cls, 'warn')
  assert.equal(res.n8.ms, 23)
  assert.equal(res.n8.cls, 'ok')
  assert.equal(res.n9.ms, 23)
  assert.equal(res.n9.cls, 'ok')
})

test('insertNodeIntoDaeContent inserts into node {} block and never touches trailing subscription {}', () => {
  const withSub = [
    '# managed: nodes',
    'node {',
    "    bwg_vless: 'vless://uuid@bwg.example:8443?x=1#bwg_vless'",
    '}',
    '',
    'subscription {',
    '}',
    '',
  ].join('\n')
  const hy2 = 'hy2://pw@cao.wwa.im:15300/?sni=cao.wwa.im#cao_hy2'
  const out = insertNodeIntoDaeContent(withSub, 'cao_hy2', hy2)
  assert.ok(out.includes(`    bwg_vless: 'vless://uuid@bwg.example:8443?x=1#bwg_vless'\n    cao_hy2: '${hy2}'\n}\n\nsubscription {\n}`))

  // Empty node {} block + trailing subscription {}
  const emptyNode = 'node {}\n\nsubscription {\n}\n'
  const outEmpty = insertNodeIntoDaeContent(emptyNode, 'cao_hy2', hy2)
  assert.equal(outEmpty, `node {\n    cao_hy2: '${hy2}'\n}\n\nsubscription {\n}\n`)

  // Quoted brace inside link must not close node {} prematurely
  const withBrace = "node {\n    a: 'vless://u@h:443#a}b'\n}\n\nsubscription {\n}\n"
  const outBrace = insertNodeIntoDaeContent(withBrace, 'cao_hy2', hy2)
  assert.ok(outBrace.includes(`    cao_hy2: '${hy2}'\n}\n\nsubscription {\n}`))

  // Commented node { } must be ignored
  const onlyComment = '# node {\n# }\nsubscription {\n}\n'
  assert.equal(insertNodeIntoDaeContent(onlyComment, 'cao_hy2', hy2), null)
})

test('parseNodeLink, describeNodeProtocol, extractNodesFromConfig and removeNodeLineFromContent support flit:// nodes', () => {
  assert.ok(SUPPORTED_NODE_SCHEMES.includes('flit'))
  const token = '0123456789abcdef'.repeat(4)
  const pin = 'fedcba9876543210'.repeat(4)
  const link = `flit://${token}@bwg.wwa.im:8443?sni=bwg.wwa.im&lanes=5&pin=${pin}#bwg_lane`

  assert.equal(normalizeNodeLinkForGateway(link), link)

  const parsed = parseNodeLink(link)
  assert.ok(parsed)
  assert.equal(parsed.proto, 'flit')
  assert.equal(parsed.host, 'bwg.wwa.im')
  assert.equal(parsed.port, 8443)
  assert.equal(parsed.sni, 'bwg.wwa.im')
  assert.equal(parsed.lanes, 5)
  assert.equal(parsed.pin, pin)
  assert.equal(parsed.tls, true)
  assert.equal(parsed.security, 'tls')
  assert.equal(parsed.insecure, false)
  assert.equal(parsed.name, 'bwg_lane')

  const spec = describeNodeProtocol(null, parsed)
  assert.equal(spec.proto, 'flit')
  assert.equal(spec.protoLabel, 'Flit')
  assert.equal(spec.securityLabel, 'TLS')
  assert.equal(spec.transportLabel, 'TCP')
  assert.equal(spec.warmCapable, true)
  assert.equal(spec.udpCapable, true)
  assert.ok(spec.featureBadges.includes('Lane×5'))
  assert.ok(spec.featureBadges.includes('Pin'))

  const cfg = {
    sources: [
      {
        id: 'src-nodes',
        path: 'config.d/10-nodes.dae',
        content: `# managed: nodes\nnode {\n    bwg_lane: '${link}'\n}\n`,
      },
    ],
  }
  const extracted = extractNodesFromConfig(cfg)
  assert.ok(extracted.bwg_lane)
  assert.equal(extracted.bwg_lane.proto, 'flit')
  assert.equal(extracted.bwg_lane.lanes, 5)

  const removed = removeNodeLineFromContent(cfg.sources[0].content, 'bwg_lane')
  assert.ok(!removed.includes('bwg_lane'))

  // Invalid flit:// links are rejected cleanly
  assert.equal(parseNodeLink('flit://shorttoken@bwg.wwa.im:8443#bad'), null)
  assert.equal(parseNodeLink(`flit://${token}@bwg.wwa.im:8443?lanes=0#bad`), null)
  assert.equal(parseNodeLink(`flit://${token}@bwg.wwa.im:8443?lanes=9#bad`), null)
  assert.equal(parseNodeLink(`flit://${token}@bwg.wwa.im:8443?pin=not64hex#bad`), null)
  const colonPin = pin.match(/.{2}/g).join(':')
  assert.equal(parseNodeLink(`flit://${token}@bwg.wwa.im:8443?pin=${colonPin}#bad`), null)

  // flit:// QUIC/H3 UDP + port-hopping parameters
  const hopLink = `flit://${token}@flit.wwa.im:443?sni=flit.wwa.im&lanes=8&quic=1&hop=20000-29999&hop_interval=45#flit_wwa`
  const hopParsed = parseNodeLink(hopLink)
  assert.ok(hopParsed)
  assert.equal(hopParsed.udpQuic, true)
  assert.equal(hopParsed.hopPorts, '20000-29999')
  assert.equal(hopParsed.hopInterval, 45)
  const hopSpec = describeNodeProtocol(null, hopParsed)
  assert.ok(hopSpec.featureBadges.includes('Lane×8'))
  assert.ok(hopSpec.featureBadges.includes('QUIC/H3'))
  assert.ok(hopSpec.featureBadges.includes('跳端口'))

  const quicOff = parseNodeLink(`flit://${token}@flit.wwa.im:443?quic=0#tcp_only`)
  assert.ok(quicOff)
  assert.equal(quicOff.udpQuic, false)
  const quicOffSpec = describeNodeProtocol(null, quicOff)
  assert.ok(!quicOffSpec.featureBadges.includes('QUIC/H3'))

  assert.equal(parseNodeLink(`flit://${token}@flit.wwa.im:443?hop=30000-20000#bad`), null)
  assert.equal(parseNodeLink(`flit://${token}@flit.wwa.im:443?hop_interval=0#bad`), null)
  assert.equal(parseNodeLink(`flit://${token}@flit.wwa.im:443?quic=maybe#bad`), null)
})

