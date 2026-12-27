import test from 'node:test'
import assert from 'node:assert/strict'
import * as sys from '../src/api/sys.js'
import * as trace from '../src/api/trace.js'
import * as updater from '../src/api/updater.js'

function installMockEnv(handler) {
  const store = new Map()
  store.set('honk.origin', 'http://127.0.0.1:9528')
  store.set('honk.token', 'sys-test-token')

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
    if (custom?.throwError) throw custom.throwError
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
      blob: async () => new Blob([body], { type: headers.get('content-type') || 'application/octet-stream' }),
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

test('getSysHealth returns parsed payload on 200 and null on 404/HTML/network error', async () => {
  const envOk = installMockEnv(() => ({
    status: 200,
    body: { status: 'ok', version: '0.1.0', uptime_sec: 42, upstream_ok: true },
  }))
  try {
    const h = await sys.getSysHealth()
    assert.equal(h.status, 'ok')
    assert.equal(h.version, '0.1.0')
    assert.equal(envOk.calls[0].url, 'http://127.0.0.1:9528/sys/health')
  } finally {
    envOk.restore()
  }

  const env404 = installMockEnv(() => ({ status: 404, body: { error: { code: 'not_found' } } }))
  try {
    assert.equal(await sys.getSysHealth(), null)
  } finally {
    env404.restore()
  }

  const envHtml = installMockEnv(() => ({
    status: 200,
    headers: { 'content-type': 'text/html' },
    body: '<!doctype html><html><body>SPA fallback</body></html>',
  }))
  try {
    assert.equal(await sys.getSysHealth(), null)
  } finally {
    envHtml.restore()
  }

  const envNet = installMockEnv(() => ({ throwError: new TypeError('fetch failed') }))
  try {
    assert.equal(await sys.getSysHealth(), null)
  } finally {
    envNet.restore()
  }
})

test('authenticated /sys endpoints send Bearer token and expected payloads', async () => {
  const env = installMockEnv((url, init) => {
    if (url.endsWith('/sys/doctor')) return { body: { ok: true, checks: [] } }
    if (url.endsWith('/sys/kernel')) return { body: { arch: 'amd64', btf_available: true, psabi_level: 'v3' } }
    if (url.endsWith('/sys/tune')) return { body: { active_profile: 'balanced', sysctl: {} } }
    if (url.endsWith('/sys/tune/apply')) return { body: { applied: true, profile: 'aggressive' } }
    if (url.endsWith('/sys/tune/rollback')) return { body: { action: 'restored', message: 'ok' } }
    if (url.endsWith('/sys/service/reload')) return { body: { ok: true, action: 'reload' } }
    if (url.endsWith('/sys/subscription/fetch')) {
      return {
        body: {
          status_code: 200,
          bytes: 1234,
          headers: { subscription_userinfo: 'upload=10; download=20; total=100; expire=1800000000' },
        },
      }
    }
    return { status: 404 }
  })

  try {
    await sys.getSysDoctor()
    await sys.getSysKernel()
    await sys.getSysTune()
    await sys.applySysTune({ profile: 'aggressive', bandwidth_mbps: 1000, rtt_ms: 120, cc: 'bbr', qdisc: 'fq', dry_run: false })
    await sys.rollbackSysTune()
    await sys.runSysService('reload')
    const sub = await sys.fetchSysSubscription({
      url: 'https://sub.example.com/path/token',
      ua: 'mihomo/1.19.9',
      hwid: 'honk-gw-12345678',
      timeout_sec: 15,
    })

    for (const c of env.calls) {
      assert.equal(c.init.headers.Authorization, 'Bearer sys-test-token')
    }

    const tuneApplyCall = env.calls.find((c) => c.url.endsWith('/sys/tune/apply'))
    assert.equal(tuneApplyCall.init.method, 'POST')
    assert.deepEqual(JSON.parse(tuneApplyCall.init.body), {
      profile: 'aggressive',
      bandwidth_mbps: 1000,
      rtt_ms: 120,
      cc: 'bbr',
      qdisc: 'fq',
      dry_run: false,
    })

    const subCall = env.calls.find((c) => c.url.endsWith('/sys/subscription/fetch'))
    assert.equal(subCall.init.method, 'POST')
    assert.deepEqual(JSON.parse(subCall.init.body), {
      url: 'https://sub.example.com/path/token',
      ua: 'mihomo/1.19.9',
      hwid: 'honk-gw-12345678',
      timeout_sec: 15,
    })
    assert.equal(sub.status_code, 200)
    assert.equal(sub.bytes, 1234)
  } finally {
    env.restore()
  }
})

test('runSysService rejects invalid actions', async () => {
  await assert.rejects(() => sys.runSysService('reboot'), { code: 'invalid_action' })
})

test('extractFilenameFromDisposition and downloadSysBackup extract filename cleanly', async () => {
  assert.equal(
    sys.extractFilenameFromDisposition('attachment; filename="honk-backup-20261121-140000.tar.gz"'),
    'honk-backup-20261121-140000.tar.gz'
  )
  assert.equal(
    sys.extractFilenameFromDisposition("attachment; filename*=UTF-8''honk-backup-utf8.tar.gz"),
    'honk-backup-utf8.tar.gz'
  )
  assert.equal(sys.extractFilenameFromDisposition(''), 'honk-backup.tar.gz')

  const env = installMockEnv(() => ({
    status: 200,
    headers: {
      'content-type': 'application/gzip',
      'content-disposition': 'attachment; filename="honk-backup-20261121-140000.tar.gz"',
    },
    body: 'fake-gzip-bytes',
  }))
  try {
    const res = await sys.downloadSysBackup()
    assert.equal(res.filename, 'honk-backup-20261121-140000.tar.gz')
    assert.equal(res.size, 'fake-gzip-bytes'.length)
    assert.equal(env.calls[0].init.headers.Authorization, 'Bearer sys-test-token')
  } finally {
    env.restore()
  }
})

test('getSystemLogs calls /sys/logs with Bearer auth and returns normalized shape', async () => {
  const env = installMockEnv((url) => {
    if (url.includes('source=honkd')) {
      return {
        body: {
          source: 'honkd',
          lines: ['line 1', 'line 2'],
          count: 2,
          log_file: '/var/log/honkd/honkd.log',
        },
      }
    }
    return {
      body: {
        source: 'honk-core',
        lines: ['core log 1'],
        count: 1,
        log_file: '',
      },
    }
  })

  try {
    const res1 = await sys.getSystemLogs('honkd', 200)
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/logs?source=honkd&lines=200')
    assert.equal(env.calls[0].init.headers.Authorization, 'Bearer sys-test-token')
    assert.deepEqual(res1, {
      source: 'honkd',
      lines: ['line 1', 'line 2'],
      count: 2,
      log_file: '/var/log/honkd/honkd.log',
    })

    const res2 = await sys.getSystemLogs('honk-core', 500)
    assert.equal(env.calls[1].url, 'http://127.0.0.1:9528/sys/logs?source=honk-core&lines=500')
    assert.deepEqual(res2, {
      source: 'honk-core',
      lines: ['core log 1'],
      count: 1,
      log_file: '',
    })
  } finally {
    env.restore()
  }
})

test('traceRequest uses same-origin /sys/trace/* paths without port 9530', async () => {
  assert.equal(trace.resolveTracePath('/trace'), '/sys/trace/run')
  assert.equal(trace.resolveTracePath('/devices'), '/sys/trace/devices')
  assert.equal(trace.resolveTracePath('/geo'), '/sys/trace/geo')
  assert.equal(trace.resolveTracePath('/target'), '/sys/trace/target')
  assert.equal(trace.resolveTracePath('/healthz'), '/sys/trace/healthz')
  assert.equal(trace.resolveTracePath('/sys/trace/run'), '/sys/trace/run')

  const env = installMockEnv((url) => ({
    status: 200,
    body: { ok: true, requested: String(url) },
  }))
  // Add json() method to mock response for trace.js/updater.js
  const origFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    const res = await origFetch(url, init)
    res.json = async () => JSON.parse(await res.text())
    return res
  }

  try {
    await trace.traceRequest('/trace', { target: '1.1.1.1', mode: 'icmp' })
    await trace.traceRequest('/devices', {})
    await trace.traceRequest('/geo', { refresh: '1' })
    await trace.traceRequest('/target', { node_id: 'n1' })
    await trace.traceRequest('/healthz', {})
    await trace.traceRequest('/sys/trace/run', { target: '8.8.8.8' })

    const urls = env.calls.map((c) => String(c.url))
    assert.equal(urls[0], 'http://127.0.0.1:9528/sys/trace/run?target=1.1.1.1&mode=icmp')
    assert.equal(urls[1], 'http://127.0.0.1:9528/sys/trace/devices')
    assert.equal(urls[2], 'http://127.0.0.1:9528/sys/trace/geo?refresh=1')
    assert.equal(urls[3], 'http://127.0.0.1:9528/sys/trace/target?node_id=n1')
    assert.equal(urls[4], 'http://127.0.0.1:9528/sys/trace/healthz')
    assert.equal(urls[5], 'http://127.0.0.1:9528/sys/trace/run?target=8.8.8.8')
    for (const c of env.calls) {
      assert.equal(c.init.headers.Authorization, 'Bearer sys-test-token')
      assert.ok(!String(c.url).includes(':9530'))
    }
  } finally {
    env.restore()
  }
})

test('updater uses same-origin /sys/updater/* paths without port 9531 and updated error message', async () => {
  const env = installMockEnv((url) => {
    const s = String(url)
    if (s.endsWith('/sys/updater/ui-meta')) return { body: { console_title: 'honk 控制台' } }
    if (s.endsWith('/sys/updater/check')) return { body: { core_checked: true, current: 'v0.1.0', latest: 'v0.1.0', has_update: false } }
    if (s.endsWith('/sys/updater/upgrade')) return { throwError: new TypeError('fetch failed') }
    return { status: 404 }
  })
  const origFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    const res = await origFetch(url, init)
    res.json = async () => JSON.parse(await res.text())
    return res
  }

  try {
    assert.equal(String(updater.buildUpdaterUrl('/check')), 'http://127.0.0.1:9528/sys/updater/check')
    assert.equal(String(updater.buildUpdaterUrl('/ui-meta')), 'http://127.0.0.1:9528/sys/updater/ui-meta')
    assert.equal(String(updater.buildUpdaterUrl('/upgrade')), 'http://127.0.0.1:9528/sys/updater/upgrade')

    await updater.fetchUiMeta()
    await updater.checkCoreUpdate('v0.1.0')
    await assert.rejects(() => updater.upgradeCore(), (err) => {
      assert.equal(err.code, 'updater_unreachable')
      assert.equal(err.message, '无法连接控制面升级服务')
      return true
    })

    for (const c of env.calls) {
      assert.ok(!String(c.url).includes(':9531'))
      assert.ok(String(c.url).startsWith('http://127.0.0.1:9528/sys/updater/'))
    }
  } finally {
    env.restore()
  }
})

test('updater checkCoreUpdate preserves managed_by_bundle without falling back to GitHub releases', async () => {
  const env = installMockEnv((url) => {
    const s = String(url)
    if (s.endsWith('/sys/updater/check')) {
      return {
        body: {
          status: 'up_to_date',
          core_checked: true,
          managed_by_bundle: true,
          current: 'v0.1.0-beta.6',
          latest: '',
          has_update: false,
          message: '当前双核自治内核由网关完整发行包统一托管',
        },
      }
    }
    return { status: 500 }
  })
  const origFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    const res = await origFetch(url, init)
    res.json = async () => JSON.parse(await res.text())
    return res
  }

  try {
    const chk = await updater.checkCoreUpdate('v0.1.0-beta.6')
    assert.equal(chk.managed_by_bundle, true)
    assert.equal(chk.has_update, false)
    assert.equal(env.calls.length, 1)
    assert.ok(String(env.calls[0].url).endsWith('/sys/updater/check'))
  } finally {
    env.restore()
  }
})

test('upgradeSysKernel posts to /sys/kernel/upgrade with auth and expected payload', async () => {
  const env = installMockEnv((url) => {
    if (String(url).endsWith('/sys/kernel/upgrade')) {
      return {
        body: {
          dry_run: true,
          executed: false,
          plan: {
            flavor: 'xanmod',
            branch: 'main',
            level: 'v3',
            package: 'linux-xanmod-x64v3',
            commands: ['apt-get update', 'apt-get install -y linux-xanmod-x64v3'],
          },
          message: 'dry-run ok',
        },
      }
    }
    return { status: 404 }
  })

  try {
    const res = await sys.upgradeSysKernel({
      flavor: 'xanmod',
      branch: 'main',
      level: 'auto',
      reboot: false,
      dry_run: true,
    })
    assert.equal(res.dry_run, true)
    assert.equal(res.plan.package, 'linux-xanmod-x64v3')
    assert.equal(env.calls.length, 1)
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/kernel/upgrade')
    assert.equal(env.calls[0].init.method, 'POST')
    assert.equal(env.calls[0].init.headers.Authorization, 'Bearer sys-test-token')
    assert.deepEqual(JSON.parse(env.calls[0].init.body), {
      flavor: 'xanmod',
      branch: 'main',
      level: 'auto',
      dry_run: true,
      reboot: false,
    })
  } finally {
    env.restore()
  }
})

test('upgradeSysKernel async, getSysKernelUpgradeStatus, and probeSysTune work as expected', async () => {
  const env = installMockEnv((url) => {
    const s = String(url)
    if (s.endsWith('/sys/kernel/upgrade')) {
      return {
        status: 202,
        body: {
          accepted: true,
          job: {
            id: 'ku-1',
            running: true,
            status: 'running',
            package: 'linux-xanmod-x64v3',
            percent: 5,
            total_steps: 4,
          },
        },
      }
    }
    if (s.endsWith('/sys/kernel/upgrade/status')) {
      return {
        status: 200,
        body: {
          id: 'ku-1',
          running: true,
          status: 'running',
          package: 'linux-xanmod-x64v3',
          step_index: 2,
          total_steps: 4,
          step_label: '更新 APT 软件包索引',
          percent: 50,
          logs: ['==> [2/4] 更新 APT 软件包索引'],
        },
      }
    }
    if (s.endsWith('/sys/tune/probe')) {
      return {
        status: 200,
        body: {
          interface: 'eth0',
          link_speed_mbps: 1000,
          measured_mbps: 485,
          measured_rtt_ms: 38,
          bandwidth_mbps: 500,
          rtt_ms: 38,
          bdp_bytes: 2375000,
          max_buffer_bytes: 8388608,
          source: 'speedtest',
          note: '实测下载 485 Mbps · 延迟 38 ms · 网卡 eth0 1000 Mbps',
        },
      }
    }
    return { status: 404 }
  })

  try {
    const accepted = await sys.upgradeSysKernel({
      flavor: 'xanmod',
      branch: 'main',
      level: 'auto',
      reboot: false,
      dry_run: false,
      yes: true,
      async: true,
    })
    assert.equal(accepted.accepted, true)
    assert.equal(accepted.job.running, true)
    assert.deepEqual(JSON.parse(env.calls[0].init.body), {
      flavor: 'xanmod',
      branch: 'main',
      level: 'auto',
      dry_run: false,
      yes: true,
      reboot: false,
      async: true,
    })

    const st = await sys.getSysKernelUpgradeStatus()
    assert.equal(st.running, true)
    assert.equal(st.percent, 50)
    assert.equal(env.calls[1].url, 'http://127.0.0.1:9528/sys/kernel/upgrade/status')
    assert.equal(env.calls[1].init.method, 'GET')
    assert.equal(env.calls[1].init.headers.Authorization, 'Bearer sys-test-token')

    const probe = await sys.probeSysTune()
    assert.equal(probe.bandwidth_mbps, 500)
    assert.equal(probe.rtt_ms, 38)
    assert.equal(probe.source, 'speedtest')
    assert.equal(env.calls[2].url, 'http://127.0.0.1:9528/sys/tune/probe')
    assert.equal(env.calls[2].init.method, 'POST')
    assert.equal(env.calls[2].init.headers.Authorization, 'Bearer sys-test-token')
  } finally {
    env.restore()
  }
})

test('mosdns DNS engine APIs call expected endpoints, methods, auth, and bodies', async () => {
  const env = installMockEnv((url) => {
    const s = String(url)
    if (s.endsWith('/sys/dns-engine')) {
      return {
        status: 200,
        body: {
          enabled: false,
          installed: true,
          version: 'v5.3.4',
          service_active: false,
          honk_linked: false,
          config: { cn_port: 5353, remote_port: 5354 },
          cache_files: [],
          available_packs: [],
        },
      }
    }
    if (s.endsWith('/sys/dns-engine/enable')) {
      return { status: 200, body: { enabled: true, service_active: true, honk_linked: true } }
    }
    if (s.endsWith('/sys/dns-engine/disable')) {
      return { status: 200, body: { enabled: false, service_active: false, honk_linked: false } }
    }
    if (s.endsWith('/sys/dns-engine/config')) {
      return { status: 200, body: { enabled: true, service_active: true, config: { cache_size_cn: 32768 } } }
    }
    if (s.endsWith('/sys/dns-engine/flush')) {
      return { status: 200, body: { ok: true, flushed: ['cache_cn', 'cache_remote'] } }
    }
    if (s.endsWith('/sys/dns-engine/warmup')) {
      return { status: 200, body: { total: 32, succeeded: 32, failed: 0, duration_ms: 410 } }
    }
    return { status: 404 }
  })

  try {
    const status = await sys.getSysDnsEngine()
    assert.equal(status.version, 'v5.3.4')
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/dns-engine')
    assert.equal(env.calls[0].init.method, 'GET')
    assert.equal(env.calls[0].init.headers.Authorization, 'Bearer sys-test-token')

    const enabled = await sys.enableSysDnsEngine()
    assert.equal(enabled.enabled, true)
    assert.equal(env.calls[1].url, 'http://127.0.0.1:9528/sys/dns-engine/enable')
    assert.equal(env.calls[1].init.method, 'POST')
    assert.deepEqual(JSON.parse(env.calls[1].init.body), {})

    const updated = await sys.updateSysDnsEngineConfig({
      cn_upstreams: ['223.5.5.5'],
      remote_upstreams: ['https://1.1.1.1/dns-query'],
      cache_size_cn: 32768,
    })
    assert.equal(updated.config.cache_size_cn, 32768)
    assert.equal(env.calls[2].url, 'http://127.0.0.1:9528/sys/dns-engine/config')
    assert.equal(env.calls[2].init.method, 'POST')
    assert.deepEqual(JSON.parse(env.calls[2].init.body), {
      cn_upstreams: ['223.5.5.5'],
      remote_upstreams: ['https://1.1.1.1/dns-query'],
      cache_size_cn: 32768,
    })

    const flushed = await sys.flushSysDnsEngineCache()
    assert.equal(flushed.ok, true)
    assert.deepEqual(flushed.flushed, ['cache_cn', 'cache_remote'])
    assert.equal(env.calls[3].url, 'http://127.0.0.1:9528/sys/dns-engine/flush')
    assert.equal(env.calls[3].init.method, 'POST')

    const warmup = await sys.warmupSysDnsEngine({ packs: ['youtube'], custom_domains: ['example.com'] })
    assert.equal(warmup.succeeded, 32)
    assert.equal(warmup.duration_ms, 410)
    assert.equal(env.calls[4].url, 'http://127.0.0.1:9528/sys/dns-engine/warmup')
    assert.equal(env.calls[4].init.method, 'POST')
    assert.deepEqual(JSON.parse(env.calls[4].init.body), {
      packs: ['youtube'],
      custom_domains: ['example.com'],
    })

    const disabled = await sys.disableSysDnsEngine()
    assert.equal(disabled.enabled, false)
    assert.equal(env.calls[5].url, 'http://127.0.0.1:9528/sys/dns-engine/disable')
    assert.equal(env.calls[5].init.method, 'POST')
  } finally {
    env.restore()
  }
})

test('updateSysDnsEngineCnIp and applySysTuneExtras call expected endpoints and payloads', async () => {
  const env = installMockEnv((url) => {
    const s = String(url)
    if (s.endsWith('/sys/dns-engine/update-cn-ip')) {
      return { status: 200, body: { updated: true, entry_count: 6586, restarted: true } }
    }
    if (s.endsWith('/sys/tune/extras')) {
      return { status: 200, body: { applied: true, message: 'updated' } }
    }
    return { status: 404 }
  })

  try {
    const cnRes = await sys.updateSysDnsEngineCnIp()
    assert.equal(cnRes.updated, true)
    assert.equal(cnRes.entry_count, 6586)
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/dns-engine/update-cn-ip')
    assert.equal(env.calls[0].init.method, 'POST')
    assert.equal(env.calls[0].init.headers.Authorization, 'Bearer sys-test-token')

    const extrasRes = await sys.applySysTuneExtras({ route_tune: true, quic_reject: false })
    assert.equal(extrasRes.applied, true)
    assert.equal(env.calls[1].url, 'http://127.0.0.1:9528/sys/tune/extras')
    assert.equal(env.calls[1].init.method, 'POST')
    assert.deepEqual(JSON.parse(env.calls[1].init.body), {
      route_tune: true,
      quic_reject: false,
    })
  } finally {
    env.restore()
  }
})

test('sys network APIs call expected endpoints, methods, auth, and bodies', async () => {
  const env = installMockEnv((url) => {
    const s = String(url)
    if (s.endsWith('/sys/network')) {
      return {
        status: 200,
        body: {
          backend: 'ifupdown',
          supported: true,
          interface: 'ens192',
          method: 'static',
          address: '192.168.8.41/24',
          gateway: '192.168.8.2',
          pending: null,
        },
      }
    }
    if (s.endsWith('/sys/network/apply')) {
      return {
        status: 200,
        body: { ok: true, dry_run: true, interface: 'ens192', before: 'a', after: 'b' },
      }
    }
    if (s.endsWith('/sys/network/confirm')) {
      return { status: 200, body: { ok: true } }
    }
    if (s.endsWith('/sys/network/rollback')) {
      return { status: 200, body: { ok: true } }
    }
    return { status: 404 }
  })

  try {
    const info = await sys.getSysNetwork()
    assert.equal(info.backend, 'ifupdown')
    assert.equal(info.supported, true)
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/network')
    assert.equal(env.calls[0].init.method, 'GET')
    assert.equal(env.calls[0].init.headers.Authorization, 'Bearer sys-test-token')

    const dry = await sys.applySysNetwork({
      interface: 'ens192',
      address: '192.168.8.50/24',
      gateway: '192.168.8.2',
      dryRun: true,
    })
    assert.equal(dry.dry_run, true)
    assert.equal(env.calls[1].url, 'http://127.0.0.1:9528/sys/network/apply')
    assert.equal(env.calls[1].init.method, 'POST')
    assert.equal(env.calls[1].init.headers.Authorization, 'Bearer sys-test-token')
    assert.deepEqual(JSON.parse(env.calls[1].init.body), {
      interface: 'ens192',
      address: '192.168.8.50/24',
      gateway: '192.168.8.2',
      dry_run: true,
    })

    // Confirm with Bearer auth (no nonce)
    const confirmedAuth = await sys.confirmSysNetwork()
    assert.equal(confirmedAuth.ok, true)
    assert.equal(env.calls[2].url, 'http://127.0.0.1:9528/sys/network/confirm')
    assert.equal(env.calls[2].init.method, 'POST')
    assert.equal(env.calls[2].init.headers.Authorization, 'Bearer sys-test-token')
    assert.deepEqual(JSON.parse(env.calls[2].init.body), {})

    // Confirm with one-time nonce (must NOT require/send Authorization header)
    const confirmedNonce = await sys.confirmSysNetwork({ nonce: 'deadbeef01' })
    assert.equal(confirmedNonce.ok, true)
    assert.equal(env.calls[3].url, 'http://127.0.0.1:9528/sys/network/confirm')
    assert.equal(env.calls[3].init.method, 'POST')
    assert.equal(env.calls[3].init.headers.Authorization, undefined)
    assert.deepEqual(JSON.parse(env.calls[3].init.body), { nonce: 'deadbeef01' })

    const rolled = await sys.rollbackSysNetwork()
    assert.equal(rolled.ok, true)
    assert.equal(env.calls[4].url, 'http://127.0.0.1:9528/sys/network/rollback')
    assert.equal(env.calls[4].init.method, 'POST')
    assert.equal(env.calls[4].init.headers.Authorization, 'Bearer sys-test-token')
  } finally {
    env.restore()
  }
})

test('dual-core OxiDNS audit, rules, and learned clear API wrappers send expected paths and payloads', async () => {
  const env = installMockEnv((url) => {
    if (url.includes('/sys/dns-engine/audit')) {
      return { body: { available: true, summary: { total_queries: 12, adblock_count: 3 }, records: [] } }
    }
    if (url.endsWith('/sys/dns-engine/rules')) {
      return { body: { adguard_custom: '||ads.test^\n', adguard_custom_count: 1, custom_allow: '', custom_allow_count: 0, learned_cn: ['domain:a.cn'], learned_cn_count: 1 } }
    }
    if (url.endsWith('/sys/dns-engine/learned/clear')) {
      return { body: { learned_cn: [], learned_cn_count: 0, reloaded: ['learned_cn'] } }
    }
    return { status: 404 }
  })

  try {
    const audit = await sys.getSysDnsEngineAudit({ limit: 50, q: 'ads', status: 'adblock', client_ip: '192.168.0.28', hours: 6 })
    assert.equal(audit.available, true)
    assert.equal(audit.summary.adblock_count, 3)
    assert.equal(
      env.calls[0].url,
      'http://127.0.0.1:9528/sys/dns-engine/audit?limit=50&q=ads&status=adblock&client_ip=192.168.0.28&hours=6'
    )
    assert.equal(env.calls[0].init.headers.Authorization, 'Bearer sys-test-token')

    const rules = await sys.getSysDnsEngineRules()
    assert.equal(rules.adguard_custom_count, 1)
    assert.equal(env.calls[1].url, 'http://127.0.0.1:9528/sys/dns-engine/rules')
    assert.equal(env.calls[1].init.method, 'GET')

    await sys.saveSysDnsEngineRules({ adguard_custom: '||ads.test^\n', custom_allow: 'domain:ok.test\n' })
    assert.equal(env.calls[2].url, 'http://127.0.0.1:9528/sys/dns-engine/rules')
    assert.equal(env.calls[2].init.method, 'POST')
    assert.deepEqual(JSON.parse(env.calls[2].init.body), {
      adguard_custom: '||ads.test^\n',
      custom_allow: 'domain:ok.test\n',
    })

    const cleared = await sys.clearSysDnsEngineLearned()
    assert.equal(cleared.learned_cn_count, 0)
    assert.equal(env.calls[3].url, 'http://127.0.0.1:9528/sys/dns-engine/learned/clear')
    assert.equal(env.calls[3].init.method, 'POST')
  } finally {
    env.restore()
  }
})

test('component health, pure toggle, repair, and dual-core node sync API wrappers call expected paths', async () => {
  const env = installMockEnv((url) => {
    const s = String(url)
    if (s.endsWith('/sys/components')) {
      return { status: 200, body: { overall: 'ok', healthy_count: 7, total_count: 7, components: [], toggles: {} } }
    }
    if (s.endsWith('/sys/components/toggle')) {
      return { status: 200, body: { ok: true, feature: 'adblock', enabled: false } }
    }
    if (s.endsWith('/sys/components/repair')) {
      return { status: 200, body: { ok: true, message: 'repaired' } }
    }
    if (s.endsWith('/sys/dualcore/sync-nodes')) {
      return { status: 200, body: { ok: true, node_count: 3 } }
    }
    return { status: 404 }
  })

  try {
    const comp = await sys.getSysComponents()
    assert.equal(comp.overall, 'ok')
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/components')
    assert.equal(env.calls[0].init.method, 'GET')

    const tog = await sys.toggleSysComponent('adblock', false)
    assert.equal(tog.ok, true)
    assert.equal(env.calls[1].url, 'http://127.0.0.1:9528/sys/components/toggle')
    assert.deepEqual(JSON.parse(env.calls[1].init.body), { feature: 'adblock', enabled: false })

    const rep = await sys.repairSysComponent('restart_oxidns')
    assert.equal(rep.ok, true)
    assert.deepEqual(JSON.parse(env.calls[2].init.body), { id: 'restart_oxidns' })

    const synced = await sys.syncSysDualCoreNodes()
    assert.equal(synced.node_count, 3)
    assert.equal(env.calls[3].url, 'http://127.0.0.1:9528/sys/dualcore/sync-nodes')
    assert.equal(env.calls[3].init.method, 'POST')
  } finally {
    env.restore()
  }
})

test('netbird status, install, up, down, and config API wrappers call expected paths', async () => {
  const env = installMockEnv((url) => {
    const s = String(url)
    if (s.endsWith('/sys/netbird')) {
      return { status: 200, body: { installed: false, bundle_has_netbird: true, peers: [] } }
    }
    if (s.endsWith('/sys/netbird/install')) {
      return { status: 200, body: { ok: true, method: 'bundle', status: { installed: true, service_active: true } } }
    }
    if (s.endsWith('/sys/netbird/up')) {
      return { status: 200, body: { installed: true, connected: true, wt0_ip: '100.88.0.2' } }
    }
    if (s.endsWith('/sys/netbird/config')) {
      return { status: 200, body: { installed: true, wt0_in_lan: true } }
    }
    if (s.endsWith('/sys/netbird/down')) {
      return { status: 200, body: { installed: true, connected: false } }
    }
    return { status: 404 }
  })

  try {
    const st = await sys.getSysNetbird()
    assert.equal(st.bundle_has_netbird, true)
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/netbird')
    assert.equal(env.calls[0].init.method, 'GET')

    const inst = await sys.installSysNetbird()
    assert.equal(inst.ok, true)
    assert.equal(inst.method, 'bundle')
    assert.equal(env.calls[1].url, 'http://127.0.0.1:9528/sys/netbird/install')
    assert.equal(env.calls[1].init.method, 'POST')

    const up = await sys.connectSysNetbird({ management_url: 'https://nb.example.com', disable_dns: true })
    assert.equal(up.connected, true)
    assert.equal(env.calls[2].url, 'http://127.0.0.1:9528/sys/netbird/up')
    assert.deepEqual(JSON.parse(env.calls[2].init.body), { management_url: 'https://nb.example.com', disable_dns: true })

    const cfg = await sys.updateSysNetbirdConfig({ proxy_wt0: true })
    assert.equal(cfg.wt0_in_lan, true)
    assert.equal(env.calls[3].url, 'http://127.0.0.1:9528/sys/netbird/config')

    const down = await sys.disconnectSysNetbird()
    assert.equal(down.connected, false)
    assert.equal(env.calls[4].url, 'http://127.0.0.1:9528/sys/netbird/down')
    assert.equal(env.calls[4].init.method, 'POST')
  } finally {
    env.restore()
  }
})

test('explainSysRoute posts normalized payload to /sys/explain with Bearer auth and surfaces 404 for trace fallback', async () => {
  const mockExplainBody = {
    input: {
      target: 'https://www.netflix.com/watch',
      domain: 'www.netflix.com',
      network: 'tcp',
      port: 443,
      src_ip: '192.168.0.69',
      mac: 'aa:bb:cc:dd:ee:ff',
      resolve_live: true,
    },
    dns: {
      engine: 'oxidns',
      dual_core: true,
      classification: 'foreign_clean_or_default',
      pipeline_stage: 'remote_clean_group',
      upstream_group: 'remote_dns (DoH via honk-core)',
      adblock_hit: false,
      resolved_ips: ['52.26.14.20'],
      cn_ip_match: false,
      latency_ms: 18,
    },
    projection: {
      reachable: true,
      found: true,
      domain: 'www.netflix.com',
      ips: ['52.26.14.20'],
      owners: ['external_dns'],
      applied_in_ebpf: true,
      remaining_ttl_secs: 285,
      has_domain_bitmap: true,
    },
    routing: {
      reachable: true,
      selected_outbound: 'G_SG',
      matched_rule: {
        index: 4,
        expression: "mac('aa:bb:cc:dd:ee:ff') && domain(geosite:netflix)",
        outbound: 'G_SG',
        must: true,
        source: { file: '30-routing.dae', line: 12 },
      },
      group: {
        name: 'G_SG',
        policy: 'min_moving_avg',
        selected_node: 'SG-IEPL-01',
        selected_protocol: 'hysteria2',
        alive: true,
      },
    },
  }

  const env = installMockEnv((url) => {
    if (String(url).endsWith('/sys/explain')) {
      return { status: 200, body: mockExplainBody }
    }
    return { status: 404, body: { error: { code: 'not_found', message: 'not found' } } }
  })

  try {
    const res = await sys.explainSysRoute({
      target: '  https://www.netflix.com/watch  ',
      network: 'TCP',
      port: '443',
      src_ip: ' 192.168.0.69 ',
      mac: ' AA:BB:CC:DD:EE:FF ',
      pname: '',
      resolve_live: 1,
    })

    assert.equal(env.calls.length, 1)
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/explain')
    assert.equal(env.calls[0].init.method, 'POST')
    assert.equal(env.calls[0].init.headers.Authorization, 'Bearer sys-test-token')
    assert.deepEqual(JSON.parse(env.calls[0].init.body), {
      target: 'https://www.netflix.com/watch',
      network: 'tcp',
      port: 443,
      src_ip: '192.168.0.69',
      mac: 'AA:BB:CC:DD:EE:FF',
      resolve_live: true,
    })
    assert.equal(res.dns.engine, 'oxidns')
    assert.equal(res.projection.applied_in_ebpf, true)
    assert.equal(res.routing.matched_rule.source.file, '30-routing.dae')
    assert.equal(res.routing.group.selected_node, 'SG-IEPL-01')
  } finally {
    env.restore()
  }

  const env404 = installMockEnv(() => ({
    status: 404,
    body: { error: { code: 'not_found', message: 'endpoint missing' } },
  }))
  try {
    await assert.rejects(
      () => sys.explainSysRoute({ target: 'example.com' }),
      (err) => err.status === 404 && err.code === 'not_found'
    )
  } finally {
    env404.restore()
  }
})

test('M3 protection, DNS override/degradation, and egress hygiene API wrappers target exact paths and methods', async () => {
  const env = installMockEnv((url, init) => {
    const u = String(url)
    if (u.endsWith('/sys/protection') && init.method === 'GET') {
      return {
        status: 200,
        body: {
          policy: { policy_generation: 1, heartbeat_timeout_ms: 5000, allow_lan_management: true, devices: [] },
          snapshot: { fail_closed_count: 0, fail_closed_drops: 0, tcx_link_pinned: true },
        },
      }
    }
    if (u.endsWith('/sys/protection') && init.method === 'PUT') {
      return { status: 200, body: { ok: true, snapshot: { fail_closed_count: 1, tcx_link_pinned: true } } }
    }
    if (u.endsWith('/sys/protection/disarm') && init.method === 'POST') {
      return { status: 200, body: { ok: true, snapshot: { fail_closed_count: 0 } } }
    }
    if (u.endsWith('/sys/dns/overrides') && init.method === 'GET') {
      return { status: 200, body: { overrides: [{ domain: 'api.example.com', ips: ['1.1.1.1'], ttl_secs: 60 }] } }
    }
    if (u.endsWith('/sys/dns/overrides') && init.method === 'POST') {
      return { status: 200, body: { ok: true, override: { domain: 'api.example.com' } } }
    }
    if (u.includes('/sys/dns/overrides/api.example.com') && init.method === 'DELETE') {
      return { status: 200, body: { ok: true, removed: true } }
    }
    if (u.endsWith('/sys/dns/degradations') && init.method === 'GET') {
      return { status: 200, body: { degradations: [{ domain: 'nas.lan', kind: 'local_domain_leak_blocked', blocked: true }] } }
    }
    if (u.endsWith('/sys/diagnostics/egress') && init.method === 'GET') {
      return { status: 200, body: { report: { dual_stack: 'consistent', auto_ban_allowed: false } } }
    }
    if (u.endsWith('/sys/diagnostics/egress/evaluate') && init.method === 'POST') {
      return { status: 200, body: { dual_stack: 'ipv6_leak', conflict_degraded: true, auto_ban_allowed: false } }
    }
    return { status: 404, body: {} }
  })

  try {
    const prot = await sys.getSysProtection()
    assert.equal(prot.snapshot.tcx_link_pinned, true)

    await sys.saveSysProtection({
      policy_generation: 2,
      heartbeat_timeout_ms: 2500,
      allow_lan_management: true,
      devices: [{ device_key: 'mac:02:00:00:00:00:10', mac: '02:00:00:00:00:10', fail_mode: 'fail_closed', strict_dns: true, reason: 'workstation' }],
    })
    assert.equal(env.calls[1].init.method, 'PUT')
    assert.equal(JSON.parse(env.calls[1].init.body).devices[0].fail_mode, 'fail_closed')

    await sys.disarmSysProtection()
    assert.equal(env.calls[2].url, 'http://127.0.0.1:9528/sys/protection/disarm')
    assert.equal(env.calls[2].init.method, 'POST')

    const ovList = await sys.getSysDnsOverrides()
    assert.equal(ovList.overrides.length, 1)

    await sys.upsertSysDnsOverride({ domain: ' api.example.com ', ips: '1.1.1.1, 8.8.8.8', ttl_secs: 45, reason: 'pin' })
    assert.deepEqual(JSON.parse(env.calls[4].init.body), {
      domain: 'api.example.com',
      ips: ['1.1.1.1', '8.8.8.8'],
      ttl_secs: 45,
      reason: 'pin',
    })

    const del = await sys.deleteSysDnsOverride('api.example.com')
    assert.equal(del.removed, true)
    assert.equal(env.calls[5].init.method, 'DELETE')

    const deg = await sys.getSysDnsDegradations()
    assert.equal(deg.degradations[0].kind, 'local_domain_leak_blocked')

    const latest = await sys.getSysEgressDiagnostics()
    assert.equal(latest.report.auto_ban_allowed, false)

    const evalRes = await sys.evaluateSysEgressDiagnostics({ expected_proxy_country: 'HK' })
    assert.equal(evalRes.auto_ban_allowed, false)
    assert.equal(evalRes.dual_stack, 'ipv6_leak')
  } finally {
    env.restore()
  }
})

test('qdisc, topology, and protection qos_tier API wrappers send Bearer auth and expected payloads', async () => {
  const env = installMockEnv((url, init) => {
    const u = String(url)
    if (u.endsWith('/sys/qdisc') && init.method === 'GET') {
      return {
        status: 200,
        body: {
          mode: 'cake',
          iface: 'eth0',
          upload_kbit: 50000,
          download_kbit: 200000,
          ingress_ifb_active: true,
          fallback_error: null,
          stats: null,
        },
      }
    }
    if (u.endsWith('/sys/qdisc') && init.method === 'POST') {
      return {
        status: 200,
        body: {
          mode: 'core7_qdisc',
          iface: 'eth1',
          upload_kbit: 80000,
          download_kbit: 300000,
          ingress_ifb_active: true,
          fallback_error: null,
          stats: {
            hi_enqueued: 120,
            med_enqueued: 45,
            lo_enqueued: 30,
            hi_dropped: 0,
            med_dropped: 1,
            lo_dropped: 2,
            rate_ns_per_byte: 100,
          },
        },
      }
    }
    if (u.endsWith('/sys/topology') && init.method === 'GET') {
      return {
        status: 200,
        body: {
          topology: {
            mode: 'single_arm',
            ingress_if: '',
            ingress_ip: '',
            egress_if: '',
            egress_ip: '',
            upstream_router_ip: '',
            lan_subnets: [],
            egress_snat_direct: true,
            probe_bind: null,
            icmp_gate_on_unhealthy: false,
          },
          pending: null,
        },
      }
    }
    if (u.endsWith('/sys/topology') && init.method === 'POST') {
      return {
        status: 200,
        body: {
          pending: true,
          id: 'topo-1',
          nonce: 'n-1',
          token: 't-1',
          deadline_epoch: 1800000120,
          topology: {
            mode: 'transit_pbr',
            ingress_if: 'eth0',
            ingress_ip: '10.254.0.2',
            egress_if: 'eth1',
            egress_ip: '192.168.100.2',
            upstream_router_ip: '10.254.0.1',
            lan_subnets: ['192.168.0.0/24', '10.20.0.0/16'],
            egress_snat_direct: false,
            probe_bind: '10.254.0.2:9529',
            icmp_gate_on_unhealthy: true,
          },
        },
      }
    }
    if (u.endsWith('/sys/topology/confirm') && init.method === 'POST') {
      return { status: 200, body: { confirmed: true } }
    }
    if (u.endsWith('/sys/protection') && init.method === 'PUT') {
      return { status: 200, body: { ok: true, policy: JSON.parse(init.body) } }
    }
    return { status: 404, body: {} }
  })

  try {
    const qStatus = await sys.getSysQdisc()
    assert.equal(qStatus.mode, 'cake')
    assert.equal(qStatus.stats, null)
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/qdisc')
    assert.equal(env.calls[0].init.method, 'GET')

    const qApplied = await sys.applySysQdisc({
      mode: 'core7_qdisc',
      iface: ' eth1 ',
      upload_kbit: 80000,
      download_kbit: 300000,
    })
    assert.equal(qApplied.mode, 'core7_qdisc')
    assert.equal(qApplied.stats.hi_enqueued, 120)
    assert.equal(env.calls[1].url, 'http://127.0.0.1:9528/sys/qdisc')
    assert.equal(env.calls[1].init.method, 'POST')
    assert.deepEqual(JSON.parse(env.calls[1].init.body), {
      mode: 'core7_qdisc',
      iface: 'eth1',
      upload_kbit: 80000,
      download_kbit: 300000,
    })

    const topoGet = await sys.getSysTopology()
    assert.equal(topoGet.topology.mode, 'single_arm')
    assert.equal(topoGet.pending, null)
    assert.equal(env.calls[2].url, 'http://127.0.0.1:9528/sys/topology')
    assert.equal(env.calls[2].init.method, 'GET')

    const topoApplied = await sys.applySysTopology({
      mode: 'transit_pbr',
      ingress_if: ' eth0 ',
      ingress_ip: ' 10.254.0.2 ',
      egress_if: ' eth1 ',
      egress_ip: ' 192.168.100.2 ',
      upstream_router_ip: ' 10.254.0.1 ',
      lan_subnets: '192.168.0.0/24, 10.20.0.0/16',
      egress_snat_direct: false,
      probe_bind: ' 10.254.0.2:9529 ',
      icmp_gate_on_unhealthy: true,
    })
    assert.equal(topoApplied.pending, true)
    assert.equal(topoApplied.id, 'topo-1')
    assert.equal(env.calls[3].url, 'http://127.0.0.1:9528/sys/topology')
    assert.equal(env.calls[3].init.method, 'POST')
    assert.deepEqual(JSON.parse(env.calls[3].init.body), {
      topology: {
        mode: 'transit_pbr',
        ingress_if: 'eth0',
        ingress_ip: '10.254.0.2',
        egress_if: 'eth1',
        egress_ip: '192.168.100.2',
        upstream_router_ip: '10.254.0.1',
        lan_subnets: ['192.168.0.0/24', '10.20.0.0/16'],
        egress_snat_direct: false,
        probe_bind: '10.254.0.2:9529',
        icmp_gate_on_unhealthy: true,
      },
    })

    const topoConf = await sys.confirmSysTopology({ id: ' topo-1 ', nonce: ' n-1 ', token: ' t-1 ' })
    assert.equal(topoConf.confirmed, true)
    assert.equal(env.calls[4].url, 'http://127.0.0.1:9528/sys/topology/confirm')
    assert.equal(env.calls[4].init.method, 'POST')
    assert.deepEqual(JSON.parse(env.calls[4].init.body), {
      id: 'topo-1',
      nonce: 'n-1',
      token: 't-1',
    })

    await sys.saveSysProtection({
      policy_generation: 5,
      heartbeat_timeout_ms: 4000,
      allow_lan_management: true,
      devices: [
        { device_key: 'def', cidr: '192.168.0.10/32', fail_mode: 'fail_open' },
        { device_key: 'hi', cidr: '192.168.0.11/32', fail_mode: 'fail_closed', qos_tier: 1 },
        { device_key: 'over', cidr: '192.168.0.12/32', fail_mode: 'fail_open', qos_tier: 9 },
        { device_key: 'neg', cidr: '192.168.0.13/32', fail_mode: 'fail_open', qos_tier: -2 },
      ],
    })
    const savedDevs = JSON.parse(env.calls[5].init.body).devices
    assert.equal(savedDevs[0].qos_tier, 0)
    assert.equal(savedDevs[1].qos_tier, 1)
    assert.equal(savedDevs[2].qos_tier, 3)
    assert.equal(savedDevs[3].qos_tier, 0)

    for (const c of env.calls) {
      assert.equal(c.init.headers.Authorization, 'Bearer sys-test-token')
    }
  } finally {
    env.restore()
  }
})

test('getGeodataTags fetches /sys/geodata/tags with Bearer auth', async () => {
  const env = installMockEnv((url) => {
    if (String(url).endsWith('/sys/geodata/tags')) {
      return {
        status: 200,
        body: {
          total: 2,
          tags: [
            { tag: 'category-ai-!cn', count: 228 },
            { tag: 'netflix', count: 162 },
          ],
        },
      }
    }
    return { status: 404 }
  })

  try {
    const res = await sys.getGeodataTags()
    assert.equal(res.total, 2)
    assert.equal(res.tags.length, 2)
    assert.equal(res.tags[0].tag, 'category-ai-!cn')
    assert.equal(env.calls.length, 1)
    assert.equal(env.calls[0].url, 'http://127.0.0.1:9528/sys/geodata/tags')
    assert.equal(env.calls[0].init.method, 'GET')
    assert.equal(env.calls[0].init.headers.Authorization, 'Bearer sys-test-token')
  } finally {
    env.restore()
  }
})




