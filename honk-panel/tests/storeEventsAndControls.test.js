import test from 'node:test'
import assert from 'node:assert/strict'
import { createPinia, setActivePinia } from 'pinia'
import * as api from '../src/api/honk.js'
import {
  useDataStore,
  classifyEventRefreshTasks,
  GROUP_POLICY_OPTIONS,
  extractGroupPolicy,
  getGroupPolicyOptions,
  inspectGroupSelection,
} from '../src/store.js'
import {
  PROBE_PROTOCOLS,
  probeProtocolLabel,
  buildProbeOptions,
  probeResults,
} from '../src/nodePresentation.js'

function installMockEnv(handler) {
  const storage = new Map([
    ['honk.origin', 'http://127.0.0.1:9527'],
    ['honk.token', 'test-store-token'],
  ])
  const prevLocalStorage = globalThis.localStorage
  const prevFetch = globalThis.fetch
  const calls = []

  globalThis.localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
  }

  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, init })
    const custom = handler ? await handler(url, init, calls.length - 1) : null
    const status = custom?.status ?? 200
    const headers = new Headers(custom?.headers || { 'content-type': 'application/json' })
    const body =
      custom?.body !== undefined
        ? typeof custom.body === 'string'
          ? custom.body
          : JSON.stringify(custom.body)
        : JSON.stringify({ ok: true })
    return {
      ok: status >= 200 && status < 300,
      status,
      headers,
      text: async () => body,
    }
  }

  setActivePinia(createPinia())

  return {
    calls,
    restore() {
      if (prevLocalStorage === undefined) delete globalThis.localStorage
      else globalThis.localStorage = prevLocalStorage
      globalThis.fetch = prevFetch
    },
  }
}

test('classifyEventRefreshTasks maps SSE topics to targeted refresh tasks with fallback', () => {
  assert.deepEqual(
    classifyEventRefreshTasks({ event: 'group.selection.changed', json: {} }).sort(),
    ['groups', 'outbounds']
  )
  assert.deepEqual(
    classifyEventRefreshTasks({ event: 'message', json: { topic: 'node.probe.completed' } }),
    ['nodes']
  )
  assert.deepEqual(
    classifyEventRefreshTasks({ event: 'config.reloaded', json: {} }).sort(),
    ['config', 'groups', 'rules']
  )
  assert.deepEqual(
    classifyEventRefreshTasks({ event: 'message', json: { type: 'rule.updated' } }).sort(),
    ['config', 'groups', 'rules']
  )
  assert.deepEqual(
    classifyEventRefreshTasks({ event: 'provider.refreshed', json: {} }).sort(),
    ['nodes', 'providers']
  )
  assert.deepEqual(
    classifyEventRefreshTasks({ event: 'runtime.lifecycle', json: {} }).sort(),
    ['light', 'runtimeSettings']
  )
  assert.deepEqual(
    classifyEventRefreshTasks({ event: 'message', json: { kind: 'settings.changed' } }).sort(),
    ['light', 'runtimeSettings']
  )
  assert.deepEqual(
    classifyEventRefreshTasks({ event: 'message', data: 'ping', json: null }),
    ['light']
  )
})

test('useDataStore event stream tracks lifecycle status, debounces bursts, and cleans up on stop', async () => {
  const env = installMockEnv()
  try {
    const store = useDataStore()
    const called = []
    store.refreshGroups = async () => { called.push('groups') }
    store.refreshOutbounds = async () => { called.push('outbounds') }
    store.refreshNodes = async (opts) => { called.push(`nodes:${opts?.skipGeo ? 'skipGeo' : 'geo'}`) }
    store.refreshConfig = async () => { called.push('config') }
    store.refreshRules = async () => { called.push('rules') }
    store.refreshProviders = async () => { called.push('providers') }
    store.refreshRuntimeSettings = async () => { called.push('runtimeSettings') }
    store.refreshLight = async () => { called.push('light') }

    let captured = null
    let closedCount = 0
    const mockStreamEvents = (opts) => {
      captured = opts
      opts.onStatus?.('connecting')
      return {
        close() {
          closedCount += 1
          opts.onStatus?.('closed')
        },
      }
    }

    assert.equal(store.eventsStatus, 'idle')
    store.startEventStream({ streamEvents: mockStreamEvents, debounceMs: 20 })
    assert.equal(store.eventsStatus, 'connecting')

    captured.onStatus('open')
    assert.equal(store.eventsStatus, 'open')

    // Burst of two events within debounce window should coalesce into one targeted flush
    captured.onEvent({ event: 'group.selection', data: '{}', json: {} })
    captured.onEvent({ event: 'node.probe', data: '{}', json: {} })
    assert.ok(store.lastEventAt instanceof Date)
    assert.equal(called.length, 0)

    await new Promise((r) => setTimeout(r, 45))
    assert.deepEqual(called.sort(), ['groups', 'nodes:skipGeo', 'outbounds'])

    // Test config/provider/runtime/fallback routing
    called.length = 0
    captured.onEvent({ event: 'message', json: { topic: 'config.reload' } })
    await new Promise((r) => setTimeout(r, 45))
    assert.deepEqual(called.sort(), ['config', 'groups', 'rules'])

    called.length = 0
    captured.onEvent({ event: 'provider.synced', json: {} })
    await new Promise((r) => setTimeout(r, 45))
    assert.deepEqual(called.sort(), ['nodes:skipGeo', 'providers'])

    called.length = 0
    captured.onEvent({ event: 'runtime.settings', json: {} })
    await new Promise((r) => setTimeout(r, 45))
    assert.deepEqual(called.sort(), ['light', 'runtimeSettings'])

    called.length = 0
    captured.onEvent({ event: 'message', data: 'unknown', json: null })
    await new Promise((r) => setTimeout(r, 45))
    assert.deepEqual(called, ['light'])

    // Pending debounced event must be cancelled when stopEventStream() is called
    called.length = 0
    captured.onEvent({ event: 'group.selection', json: {} })
    store.stopEventStream()
    assert.equal(closedCount, 1)
    assert.equal(store.eventsStatus, 'idle')
    await new Promise((r) => setTimeout(r, 45))
    assert.equal(called.length, 0)
  } finally {
    env.restore()
  }
})

test('group policy helpers preserve unknown backend policies, extract policy shapes, and inspect manual/auto selection', () => {
  assert.deepEqual(
    GROUP_POLICY_OPTIONS.map((o) => o.value),
    ['selector', 'urltest', 'score', 'fallback', 'loadbalance']
  )

  const std = getGroupPolicyOptions('selector')
  assert.ok(std.some((o) => o.value === 'selector'))
  assert.ok(std.some((o) => o.value === 'urltest'))
  assert.ok(std.some((o) => o.value === 'score'))
  assert.ok(std.some((o) => o.value === 'fallback'))
  assert.ok(std.some((o) => o.value === 'loadbalance'))

  const custom = getGroupPolicyOptions('custom_weighted_v2')
  assert.equal(custom.length, std.length + 1)
  assert.equal(custom[custom.length - 1].value, 'custom_weighted_v2')

  assert.equal(extractGroupPolicy({ policy: 'selector' }), 'selector')
  assert.equal(extractGroupPolicy({ config: { policy: 'urltest' } }), 'urltest')
  assert.equal(extractGroupPolicy({ strategy: 'loadbalance' }), 'loadbalance')
  assert.equal(extractGroupPolicy({ policy: { kind: 'fallback' } }), 'fallback')
  assert.equal(extractGroupPolicy({ config: { policy: { type: 'score' } } }), 'score')
  assert.equal(extractGroupPolicy({ strategy: { name: 'selector' } }), 'selector')
  assert.equal(extractGroupPolicy({ policy: { value: 'loadbalance' } }), 'loadbalance')
  assert.equal(extractGroupPolicy({ policy: '  ', config: { policy: 'selector' } }), 'selector')
  assert.equal(extractGroupPolicy({}), '')
  assert.equal(extractGroupPolicy(null), '')

  const nodes = [
    { id: 'node:hk', name: 'HK-01' },
    { id: 'node:jp', name: 'JP-01' },
  ]
  const selectorInfo = inspectGroupSelection(
    {
      id: 'group:Proxy',
      policy: 'selector',
      selection: {
        tcp_member_id: 'node:hk',
        udp_member_id: 'node:hk',
      },
    },
    nodes
  )
  assert.equal(selectorInfo.isSelector, true)
  assert.equal(selectorInfo.isManual, true)
  assert.equal(selectorInfo.isAuto, false)

  const manualInfo = inspectGroupSelection(
    {
      id: 'group:Proxy',
      policy: 'urltest',
      selection: {
        tcp_member_id: 'node:hk',
        udp_member_id: 'node:jp',
        mode: 'manual',
      },
    },
    nodes
  )
  assert.equal(manualInfo.tcpName, 'HK-01')
  assert.equal(manualInfo.udpName, 'JP-01')
  assert.equal(manualInfo.isSelector, false)
  assert.equal(manualInfo.isManual, true)

  const autoInfo = inspectGroupSelection(
    {
      id: 'group:Proxy',
      policy: 'urltest',
      selection: {
        tcp_member_id: 'node:hk',
        udp_member_id: 'node:hk',
        mode: 'auto',
      },
    },
    nodes
  )
  assert.equal(autoInfo.isManual, false)
  assert.equal(autoInfo.isAuto, true)
})

test('store.patchGroupConfig and store.clearGroupSelection wire exact API calls and refresh state', async () => {
  const env = installMockEnv((url, init) => {
    if (url.endsWith('/api/v1/groups/group%3AProxy/config') && init.method === 'PATCH') {
      return { status: 202, body: { operation_id: 'op-policy-1', status: 'running' } }
    }
    if (url.endsWith('/api/v1/operations/op-policy-1')) {
      return { status: 200, body: { id: 'op-policy-1', status: 'succeeded' } }
    }
    if (url.endsWith('/api/v1/groups')) {
      return {
        status: 200,
        body: [
          {
            id: 'group:Proxy',
            name: 'Proxy',
            policy: 'min_avg10',
            etag: 'rev-9',
            selection: { tcp_member_id: 'node:auto', udp_member_id: 'node:auto', mode: 'auto' },
          },
        ],
      }
    }
    if (url.endsWith('/api/v1/runtime/outbounds')) {
      return { status: 200, body: { outbounds: [{ name: 'Proxy' }] } }
    }
    return { status: 200, body: { ok: true } }
  })

  try {
    const store = useDataStore()
    store.groups = [{ id: 'group:Proxy', name: 'Proxy', policy: 'min_moving_avg', etag: 'rev-8' }]
    store.optimisticNodeId = 'node:locked'

    await store.patchGroupConfig('group:Proxy', { policy: 'min_avg10' }, 'rev-8')
    const patchCall = env.calls.find((c) => c.init.method === 'PATCH')
    assert.ok(patchCall)
    assert.equal(patchCall.url, 'http://127.0.0.1:9527/api/v1/groups/group%3AProxy/config')
    assert.equal(patchCall.init.headers['Content-Type'], 'application/json-patch+json')
    assert.equal(patchCall.init.headers['If-Match'], '"rev-8"')
    assert.ok(patchCall.init.headers['Idempotency-Key'])
    assert.deepEqual(JSON.parse(patchCall.init.body), [
      { op: 'replace', path: '/policy', value: 'min_avg10' },
    ])
    assert.equal(store.groups[0].policy, 'min_avg10')

    await store.clearGroupSelection('group:Proxy', 'both')
    const delCall = env.calls.find((c) => c.init.method === 'DELETE')
    assert.ok(delCall)
    assert.equal(delCall.url, 'http://127.0.0.1:9527/api/v1/groups/group:Proxy/selection?network=both')
    assert.equal(store.optimisticNodeId, null)
  } finally {
    env.restore()
  }
})

test('multi-protocol probe helpers build exact options and format protocol-specific results', async () => {
  assert.deepEqual(
    PROBE_PROTOCOLS.map((p) => p.value),
    ['http', 'tcp_connect']
  )
  assert.deepEqual(buildProbeOptions(), { kind: 'tcp_connect', transport: ['tcp'] })
  assert.deepEqual(buildProbeOptions('tcp_connect'), { kind: 'tcp_connect', transport: ['tcp'] })
  assert.deepEqual(buildProbeOptions('http'), { kind: 'http', transport: ['tcp'], warmth: 'warm' })
  assert.deepEqual(buildProbeOptions('dns'), { kind: 'dns', transport: ['udp'] })
  assert.deepEqual(buildProbeOptions('invalid_kind'), { kind: 'tcp_connect', transport: ['tcp'] })
  assert.equal(probeProtocolLabel('http'), 'HTTP')
  assert.equal(probeProtocolLabel('tcp_connect'), 'TCP')
  assert.equal(probeProtocolLabel('dns'), 'DNS')

  const httpRes = probeResults(
    {
      status: 'succeeded',
      result: {
        results: [
          { member_id: 'm1', resolved_leaf_node_id: 'n1', state: 'healthy', latency_ms: 42.4 },
          { member_id: 'n2', state: 'unavailable', error: 'deadline', latency_ms: null },
        ],
      },
    },
    ['n1', 'n2'],
    { kind: 'http' }
  )
  assert.equal(httpRes.n1.ms, 42)
  assert.equal(httpRes.n1.protocol, 'HTTP')
  assert.equal(httpRes.n1.source, '手动 HTTP 测速')
  assert.equal(httpRes.n2.ms, null)
  assert.equal(httpRes.n2.cls, 'bad')
  assert.equal(httpRes.n2.label, '超时')

  const env = installMockEnv()
  try {
    await api.probeGroup('group:Proxy', buildProbeOptions('http'))
    await api.probeNode('node:hk', buildProbeOptions('tcp_connect'))

    assert.equal(env.calls.length, 2)
    assert.deepEqual(JSON.parse(env.calls[0].init.body), {
      kind: 'http',
      target: { type: 'group', group_id: 'group:Proxy' },
      transport: ['tcp'],
      ip_version: 'ipv4',
      warmth: 'warm',
    })
    assert.deepEqual(JSON.parse(env.calls[1].init.body), {
      kind: 'tcp_connect',
      target: { type: 'node', node_id: 'node:hk' },
      transport: ['tcp'],
      ip_version: 'ipv4',
      warmth: 'cold',
    })
  } finally {
    env.restore()
  }
})

test('store.flushConnections forwards both src and mac (or mac-only when IPv4 is unknown) to DELETE /api/v1/connections', async () => {
  const env = installMockEnv((url, init) => {
    if (url.includes('/api/v1/connections') && init.method === 'DELETE') {
      return { status: 200, body: { closed: 3, ok: true } }
    }
    return { status: 200, body: { tcp: [], udp: [] } }
  })
  try {
    const store = useDataStore()
    const both = await store.flushConnections({ src: '192.168.0.28', mac: '4E:FE:51:3E:16:95' })
    assert.equal(both.closed, 3)
    const delBoth = env.calls.find((c) => c.init.method === 'DELETE')
    assert.ok(delBoth)
    assert.ok(delBoth.url.includes('src=192.168.0.28'), delBoth.url)
    assert.ok(delBoth.url.includes('mac=4e%3Afe%3A51%3E%3A16%3A95') || delBoth.url.toLowerCase().includes('mac=4e%3afe%3a51%3a3e%3a16%3a95'), delBoth.url)

    env.calls.length = 0
    const macOnly = await store.flushConnections({ mac: '4e:fe:51:3e:16:95' })
    assert.equal(macOnly.closed, 3)
    const delMac = env.calls.find((c) => c.init.method === 'DELETE')
    assert.ok(delMac, 'mac-only flush must still call DELETE /api/v1/connections')
    assert.ok(delMac.url.toLowerCase().includes('mac=4e%3afe%3a51%3a3e%3a16%3a95'), delMac.url)
  } finally {
    env.restore()
  }
})
