import test from 'node:test'
import assert from 'node:assert/strict'
import * as api from '../src/api/honk.js'

function installMockEnv(handler) {
  const store = new Map()
  store.set('honk.origin', 'http://127.0.0.1:9527')
  store.set('honk.token', 'test-bearer-token')

  const prevLocalStorage = globalThis.localStorage
  const prevFetch = globalThis.fetch
  const calls = []

  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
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

  return {
    calls,
    restore() {
      if (prevLocalStorage === undefined) delete globalThis.localStorage
      else globalThis.localStorage = prevLocalStorage
      globalThis.fetch = prevFetch
    },
  }
}

test('parseSseChunk parses multi-chunk frames, id, event, multi-line data, and :keepalive heartbeats', () => {
  // Multi-chunk split mid-field + CRLF split across chunks
  let r1 = api.parseSseChunk('id: 101\r\nevent: engine_log\r\nda', '')
  assert.equal(r1.events.length, 0)
  assert.equal(r1.comments.length, 0)
  assert.ok(r1.rest.includes('id: 101'))

  let r2 = api.parseSseChunk('ta: {"level":"info","msg":"hi"}\r\ndata: line-2\r', r1.rest)
  assert.equal(r2.events.length, 0)

  let r3 = api.parseSseChunk('\n\r\n:keepalive\n\n', r2.rest)
  assert.equal(r3.events.length, 1)
  assert.deepEqual(r3.events[0], {
    id: '101',
    event: 'engine_log',
    data: '{"level":"info","msg":"hi"}\nline-2',
  })
  assert.deepEqual(r3.comments, ['keepalive'])
  assert.equal(r3.rest, '')

  // Standalone single-newline heartbeat comment followed by a default-event frame
  const r4 = api.parseSseChunk(': keepalive\nid: 102\nretry: 3000\ndata: pong\n\n', '')
  assert.deepEqual(r4.comments, ['keepalive'])
  assert.equal(r4.events.length, 1)
  assert.deepEqual(r4.events[0], {
    id: '102',
    event: 'message',
    retry: 3000,
    data: 'pong',
  })
  assert.equal(r4.rest, '')
})

test('closeConnections encodes query string without JSON body and closeConnection encodes path param', async () => {
  const env = installMockEnv()
  try {
    await api.closeConnections({ outbound: 'Proxy/HK', network: 'tcp', empty: '', ignored: undefined })
    await api.closeConnections()
    await api.closeConnection('conn:abc/123?x=1')

    assert.equal(env.calls.length, 3)

    const [c1, c2, c3] = env.calls
    assert.equal(c1.url, 'http://127.0.0.1:9527/api/v1/connections?outbound=Proxy%2FHK&network=tcp')
    assert.equal(c1.init.method, 'DELETE')
    assert.equal(c1.init.body, undefined)
    assert.equal(c1.init.cache, 'no-store')
    assert.equal(c1.init.headers['Content-Type'], undefined)

    assert.equal(c2.url, 'http://127.0.0.1:9527/api/v1/connections')
    assert.equal(c2.init.method, 'DELETE')
    assert.equal(c2.init.body, undefined)

    assert.equal(c3.url, 'http://127.0.0.1:9527/api/v1/connections/conn%3Aabc%2F123%3Fx%3D1')
    assert.equal(c3.init.method, 'DELETE')
    assert.equal(c3.init.cache, 'no-store')
  } finally {
    env.restore()
  }
})

test('operation-start writes attach Idempotency-Key and cache: no-store', async () => {
  const env = installMockEnv()
  try {
    const ops = [
      () => api.writeConfigSource('src-1', 'global {}', 'rev-1'),
      () => api.createConfigSource('config.d/99-extra.dae', '# extra'),
      () => api.patchGroupConfig('group:Proxy', { policy: 'min_moving_avg' }, 'rev-2'),
      () => api.probe({ kind: 'tcp_connect', target: { type: 'node', node_id: 'n1' }, transport: ['tcp'] }),
      () => api.refreshProvider('prov-1'),
      () => api.updateGeodata(),
      () => api.reloadConfig(),
      () => api.suspendEngine(),
      () => api.resumeEngine(),
      () => api.activateConfigRevision('rev/42'),
    ]

    for (const fn of ops) {
      await fn()
    }

    assert.equal(env.calls.length, ops.length)
    const keys = new Set()
    for (const call of env.calls) {
      assert.equal(call.init.cache, 'no-store')
      assert.equal(call.init.headers.Authorization, 'Bearer test-bearer-token')
      const key = call.init.headers['Idempotency-Key']
      assert.equal(typeof key, 'string')
      assert.ok(key.length >= 8)
      keys.add(key)
    }
    assert.equal(keys.size, ops.length, 'each operation start should generate a unique Idempotency-Key')

    // Verify specific paths & headers
    assert.equal(env.calls[2].url, 'http://127.0.0.1:9527/api/v1/groups/group%3AProxy/config')
    assert.equal(env.calls[2].init.method, 'PATCH')
    assert.equal(env.calls[2].init.headers['If-Match'], '"rev-2"')
    assert.equal(env.calls[2].init.headers['Content-Type'], 'application/json-patch+json')
    assert.deepEqual(JSON.parse(env.calls[2].init.body), [
      { op: 'replace', path: '/policy', value: 'min_moving_avg' },
    ])
    assert.equal(env.calls[7].url, 'http://127.0.0.1:9527/api/v1/operations/suspend')
    assert.equal(env.calls[8].url, 'http://127.0.0.1:9527/api/v1/operations/resume')
    assert.equal(env.calls[9].url, 'http://127.0.0.1:9527/api/v1/x-honk/config/revisions/rev%2F42/activate')
  } finally {
    env.restore()
  }
})

test('patchGroupConfig sends application/json-patch+json with RFC 6902 conversion and array passthrough', async () => {
  const env = installMockEnv()
  try {
    await api.patchGroupConfig('group:Proxy', { policy: 'balance', '/check_interval': '30s' }, 'rev-10')
    await api.patchGroupConfig(
      'group:Proxy',
      [{ op: 'replace', path: '/policy', value: 'select' }],
      '*'
    )
    await api.patchRuntimeSettings({ log: { level: 'info' } })

    assert.equal(env.calls.length, 3)

    assert.equal(env.calls[0].init.headers['Content-Type'], 'application/json-patch+json')
    assert.equal(env.calls[0].init.headers['If-Match'], '"rev-10"')
    assert.deepEqual(JSON.parse(env.calls[0].init.body), [
      { op: 'replace', path: '/policy', value: 'balance' },
      { op: 'replace', path: '/check_interval', value: '30s' },
    ])

    assert.equal(env.calls[1].init.headers['Content-Type'], 'application/json-patch+json')
    assert.equal(env.calls[1].init.headers['If-Match'], '*')
    assert.deepEqual(JSON.parse(env.calls[1].init.body), [
      { op: 'replace', path: '/policy', value: 'select' },
    ])

    // Other JSON write endpoints still default to application/json
    assert.equal(env.calls[2].init.headers['Content-Type'], 'application/json')
  } finally {
    env.restore()
  }
})

test('202 responses parse Retry-After header and attach retryAfter seconds', async () => {
  const env = installMockEnv((url) => {
    if (url.endsWith('/operations/reload')) {
      return {
        status: 202,
        headers: { 'Content-Type': 'application/json', 'Retry-After': '2' },
        body: { operation_id: 'op-202', status: 'queued' },
      }
    }
    return { status: 200, body: { status: 'succeeded' } }
  })
  try {
    const res = await api.reloadConfig()
    assert.equal(res.operation_id, 'op-202')
    assert.equal(res.retryAfter, 2)
  } finally {
    env.restore()
  }
})

test('dnsQuery supports both object and positional argument forms', async () => {
  const env = installMockEnv()
  try {
    await api.dnsQuery({
      domain: 'example.com',
      type: 'HTTPS',
      cache_mode: 'bypass',
      upstream: 'ali',
    })
    await api.dnsQuery('openai.com', 'AAAA', { cache_mode: 'normal' })
    await api.dnsQuery('cloudflare.com', ['A', 'AAAA'], { cache_mode: 'bypass' })

    assert.equal(env.calls.length, 3)
    for (const c of env.calls) {
      assert.equal(c.url, 'http://127.0.0.1:9527/api/v1/dns/query')
      assert.equal(c.init.method, 'POST')
      assert.equal(c.init.cache, 'no-store')
    }

    assert.deepEqual(JSON.parse(env.calls[0].init.body), {
      domain: 'example.com',
      type: 'HTTPS',
      cache_mode: 'bypass',
      upstream: 'ali',
    })
    assert.deepEqual(JSON.parse(env.calls[1].init.body), {
      domain: 'openai.com',
      type: 'AAAA',
      cache_mode: 'normal',
    })
    assert.deepEqual(JSON.parse(env.calls[2].init.body), {
      domain: 'cloudflare.com',
      types: ['A', 'AAAA'],
      cache_mode: 'bypass',
    })
  } finally {
    env.restore()
  }
})

test('multi-protocol probes preserve defaults and support overriding kind and transport', async () => {
  const env = installMockEnv()
  try {
    await api.probeNode('node-1')
    await api.probeNode('node-2', { kind: 'http', transport: ['tcp', 'udp'], ipVersion: 'ipv6', warmth: 'warm' })
    await api.probeGroup('grp-1', { kind: 'dns', transport: 'udp' })

    assert.deepEqual(JSON.parse(env.calls[0].init.body), {
      kind: 'tcp_connect',
      target: { type: 'node', node_id: 'node-1' },
      transport: ['tcp'],
      ip_version: 'ipv4',
      warmth: 'cold',
    })
    assert.deepEqual(JSON.parse(env.calls[1].init.body), {
      kind: 'http',
      target: { type: 'node', node_id: 'node-2' },
      transport: ['tcp', 'udp'],
      ip_version: 'ipv6',
      warmth: 'warm',
    })
    assert.deepEqual(JSON.parse(env.calls[2].init.body), {
      kind: 'dns',
      target: { type: 'group', group_id: 'grp-1' },
      transport: ['udp'],
      ip_version: 'ipv4',
      warmth: 'cold',
    })
  } finally {
    env.restore()
  }
})

test('new Native API and x-honk endpoints target exact paths and methods', async () => {
  const env = installMockEnv()
  try {
    await api.groupDetail('group:Proxy')
    await api.flowDetail('flow/99')
    await api.deleteDnsCacheEntry('entry:1/a')
    await api.deleteDnsCacheByName({ domain: 'example.com', type: 'A' })
    await api.patchRuntimeSettings({ log: { level: 'debug' } })
    await api.exportConfig()
    await api.configRevisions()
    await api.runtimeMode()
    await api.setRuntimeMode({ mode: 'rule' })

    assert.equal(env.calls[0].url, 'http://127.0.0.1:9527/api/v1/groups/group%3AProxy')
    assert.equal(env.calls[0].init.method, 'GET')

    assert.equal(env.calls[1].url, 'http://127.0.0.1:9527/api/v1/flows/flow%2F99')
    assert.equal(env.calls[1].init.method, 'GET')

    assert.equal(env.calls[2].url, 'http://127.0.0.1:9527/api/v1/dns/cache/entry%3A1%2Fa')
    assert.equal(env.calls[2].init.method, 'DELETE')

    assert.equal(env.calls[3].url, 'http://127.0.0.1:9527/api/v1/dns/cache?domain=example.com&type=A')
    assert.equal(env.calls[3].init.method, 'DELETE')

    assert.equal(env.calls[4].url, 'http://127.0.0.1:9527/api/v1/runtime/settings')
    assert.equal(env.calls[4].init.method, 'PATCH')
    assert.deepEqual(JSON.parse(env.calls[4].init.body), { log: { level: 'debug' } })

    assert.equal(env.calls[5].url, 'http://127.0.0.1:9527/api/v1/x-honk/config/export')
    assert.equal(env.calls[6].url, 'http://127.0.0.1:9527/api/v1/x-honk/config/revisions')
    assert.equal(env.calls[7].url, 'http://127.0.0.1:9527/api/v1/x-honk/runtime/mode')
    assert.equal(env.calls[8].url, 'http://127.0.0.1:9527/api/v1/x-honk/runtime/mode')
    assert.equal(env.calls[8].init.method, 'PUT')
    assert.deepEqual(JSON.parse(env.calls[8].init.body), { mode: 'rule' })
  } finally {
    env.restore()
  }
})

test('waitOperation respects Retry-After from 202 response clamped to >= 700ms', async () => {
  const delays = []
  const origSetTimeout = globalThis.setTimeout
  globalThis.setTimeout = (fn, ms, ...args) => {
    delays.push(ms)
    return origSetTimeout(fn, 0, ...args)
  }

  let pollCount = 0
  const env = installMockEnv(() => {
    pollCount += 1
    if (pollCount === 1) {
      return {
        status: 202,
        headers: { 'Content-Type': 'application/json', 'Retry-After': '0' },
        body: { id: 'op-ra', status: 'running' },
      }
    }
    if (pollCount === 2) {
      return {
        status: 202,
        headers: { 'Content-Type': 'application/json', 'Retry-After': '2' },
        body: { id: 'op-ra', status: 'running' },
      }
    }
    return { status: 200, body: { id: 'op-ra', status: 'succeeded' } }
  })

  try {
    const op = await api.waitOperation('op-ra')
    assert.equal(op.status, 'succeeded')
    assert.deepEqual(delays, [700, 2000])
  } finally {
    globalThis.setTimeout = origSetTimeout
    env.restore()
  }
})

test('openSseStream sends Bearer auth, no-store cache, resumes with Last-Event-ID, and aborts cleanly', async () => {
  const store = new Map([
    ['honk.origin', 'http://127.0.0.1:9527'],
    ['honk.token', 'sse-token-123'],
  ])
  const prevLocalStorage = globalThis.localStorage
  const prevFetch = globalThis.fetch
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  }

  const encoder = new TextEncoder()
  const fetchCalls = []
  const received = []
  const statuses = []
  const ctrl = new AbortController()

  globalThis.fetch = async (url, init = {}) => {
    fetchCalls.push({ url, init })
    const callIdx = fetchCalls.length
    const chunks =
      callIdx === 1
        ? [encoder.encode('id: evt-1\nevent: log\ndata: {"level":"info","msg":"first"}\n\n')]
        : [encoder.encode('id: evt-2\nevent: log\ndata: {"level":"warn","msg":"second"}\n\n')]

    let i = 0
    return {
      ok: true,
      status: 200,
      body: {
        getReader() {
          return {
            async read() {
              if (i < chunks.length) {
                return { value: chunks[i++], done: false }
              }
              if (callIdx >= 2) {
                ctrl.abort()
              }
              return { value: undefined, done: true }
            },
            async cancel() {},
          }
        },
      },
    }
  }

  try {
    await new Promise((resolve) => {
      api.streamLogs({
        query: { level: 'info' },
        signal: ctrl.signal,
        reconnectDelayMs: 5,
        onEvent(ev) {
          received.push(ev)
        },
        onStatus(status) {
          statuses.push(status)
          if (status === 'closed') resolve()
        },
      })
    })

    assert.equal(fetchCalls.length, 2)
    assert.equal(fetchCalls[0].url, 'http://127.0.0.1:9527/api/v1/logs?level=info')
    assert.equal(fetchCalls[0].init.cache, 'no-store')
    assert.equal(fetchCalls[0].init.headers.Accept, 'text/event-stream')
    assert.equal(fetchCalls[0].init.headers.Authorization, 'Bearer sse-token-123')
    assert.equal(fetchCalls[0].init.headers['Last-Event-ID'], undefined)

    assert.equal(fetchCalls[1].init.headers['Last-Event-ID'], 'evt-1')
    assert.equal(received.length, 2)
    assert.equal(received[0].id, 'evt-1')
    assert.equal(received[0].json.msg, 'first')
    assert.equal(received[1].id, 'evt-2')
    assert.equal(received[1].json.msg, 'second')
    assert.ok(statuses.includes('open'))
    assert.ok(statuses.includes('closed'))
  } finally {
    if (prevLocalStorage === undefined) delete globalThis.localStorage
    else globalThis.localStorage = prevLocalStorage
    globalThis.fetch = prevFetch
  }
})

test('synchronous config writes never poll a source ID', async () => {
  const env = installMockEnv(() => ({ body: { status: 'succeeded' } }))
  try {
    const applied = { source_id: 'config.d/10-nodes.dae', state: 'applied' }
    assert.equal(await api.waitForConfigWrite(applied), applied)
    assert.equal(env.calls.length, 0)
    await api.waitForConfigWrite({ operation_id: 'test-op' })
    assert.match(env.calls[0].url, /\/api\/v1\/operations\/test-op$/)
  } finally {
    env.restore()
  }
})

test('401 on authenticated request clears token and triggers unauthorizedHandler, but login 401 does not', async () => {
  const env = installMockEnv(() => ({
    status: 401,
    body: { error: { code: 'unauthorized', message: 'invalid or missing bearer token' } },
  }))
  let calls = 0
  try {
    api.setUnauthorizedHandler(() => {
      calls += 1
    })

    await assert.rejects(() => api.login('admin', 'wrongpass123'), (err) => err.status === 401)
    assert.equal(calls, 0)
    assert.equal(api.getToken(), 'test-bearer-token')

    await assert.rejects(() => api.nodes(), (err) => err.status === 401)
    assert.equal(calls, 1)
    assert.equal(api.getToken(), '')
  } finally {
    api.setUnauthorizedHandler(null)
    env.restore()
  }
})
