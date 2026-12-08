import test from 'node:test'
import assert from 'node:assert/strict'
import { createPinia, setActivePinia } from 'pinia'
import {
  parseIPv4,
  parseCidr,
  validateNetworkInput,
  buildNewUiUrl,
  extractNetworkConfirmNonce,
  stripNetworkConfirmFromUrl,
  buildConfigDiffLines,
} from '../src/networkConfig.js'
import { isRealProxyNode, useDataStore } from '../src/store.js'

test('parseIPv4 and parseCidr parse valid inputs and reject invalid ones', () => {
  assert.deepEqual(parseIPv4('192.168.8.41'), { ip: '192.168.8.41', int: 0xc0a80829 })
  assert.equal(parseIPv4('192.168.08.41'), null)
  assert.equal(parseIPv4('256.1.1.1'), null)
  assert.equal(parseIPv4('192.168.8.41/24'), null)
  assert.equal(parseIPv4(''), null)

  const cidr = parseCidr('192.168.8.41/24')
  assert.equal(cidr.ip, '192.168.8.41')
  assert.equal(cidr.prefix, 24)
  assert.equal(cidr.network, '192.168.8.0')
  assert.equal(cidr.broadcast, '192.168.8.255')

  assert.equal(parseCidr('192.168.8.41'), null)
  assert.equal(parseCidr('192.168.8.41/33'), null)
  assert.equal(parseCidr('192.168.8.41/08'), null)
  assert.equal(parseCidr('bad/24'), null)
})

test('validateNetworkInput enforces IPv4 CIDR /8-/30, special ranges, and same-subnet gateway rules', () => {
  const ok = validateNetworkInput('192.168.8.41/24', '192.168.8.2')
  assert.equal(ok.valid, true)
  assert.equal(ok.error, '')

  // Prefix boundaries: /8 and /30 allowed, /7 and /31 rejected
  assert.equal(validateNetworkInput('10.0.0.2/8', '10.0.0.1').valid, true)
  assert.equal(validateNetworkInput('192.168.8.2/30', '192.168.8.1').valid, true)
  assert.equal(validateNetworkInput('10.0.0.2/7', '10.0.0.1').valid, false)
  assert.equal(validateNetworkInput('192.168.8.1/31', '192.168.8.2').valid, false)

  // Local IP special / network / broadcast exclusions
  assert.equal(validateNetworkInput('192.168.8.0/24', '192.168.8.2').valid, false)
  assert.equal(validateNetworkInput('192.168.8.255/24', '192.168.8.2').valid, false)
  assert.equal(validateNetworkInput('127.0.0.2/8', '127.0.0.1').valid, false)
  assert.equal(validateNetworkInput('169.254.1.2/16', '169.254.1.1').valid, false)
  assert.equal(validateNetworkInput('224.0.0.2/24', '224.0.0.1').valid, false)
  assert.equal(validateNetworkInput('0.0.0.1/24', '0.0.0.2').valid, false)

  // Gateway validation
  assert.equal(validateNetworkInput('192.168.8.41/24', '192.168.8.2/24').valid, false)
  assert.equal(validateNetworkInput('192.168.8.41/24', '192.168.9.1').valid, false)
  assert.equal(validateNetworkInput('192.168.8.41/24', '192.168.8.41').valid, false)
  assert.equal(validateNetworkInput('192.168.8.41/24', '192.168.8.0').valid, false)
  assert.equal(validateNetworkInput('192.168.8.41/24', '192.168.8.255').valid, false)
})

test('buildNewUiUrl, extractNetworkConfirmNonce, and stripNetworkConfirmFromUrl handle URLs cleanly', () => {
  assert.equal(
    buildNewUiUrl('http://192.168.8.41:9528/ui/#/settings', '192.168.8.50/24'),
    'http://192.168.8.50:9528/ui/#/settings'
  )
  assert.equal(
    buildNewUiUrl('http://192.168.8.41:9528/ui/', '192.168.8.50/24', { nonce: 'deadbeef' }),
    'http://192.168.8.50:9528/ui/?network_confirm=deadbeef'
  )
  assert.equal(buildNewUiUrl('http://192.168.8.41:9528/ui/', 'invalid'), '')

  assert.equal(extractNetworkConfirmNonce('?network_confirm=abc123&foo=1'), 'abc123')
  assert.equal(extractNetworkConfirmNonce('network_confirm=%20tok%20'), 'tok')
  assert.equal(extractNetworkConfirmNonce('?foo=bar'), '')
  assert.equal(extractNetworkConfirmNonce(''), '')

  assert.equal(
    stripNetworkConfirmFromUrl('http://192.168.8.50:9528/ui/?network_confirm=abc&debug=1#/login'),
    'http://192.168.8.50:9528/ui/?debug=1#/login'
  )
  assert.equal(
    stripNetworkConfirmFromUrl('http://192.168.8.50:9528/ui/?network_confirm=abc#/login'),
    'http://192.168.8.50:9528/ui/#/login'
  )
})

test('buildConfigDiffLines computes line additions and deletions', () => {
  const diff = buildConfigDiffLines(
    'auto ens192\niface ens192 inet static\n    address 192.168.8.41/24\n    gateway 192.168.8.2\n',
    'auto ens192\niface ens192 inet static\n    address 192.168.8.50/24\n    gateway 192.168.8.2\n'
  )
  assert.ok(diff.some((d) => d.type === 'del' && d.text.includes('192.168.8.41/24')))
  assert.ok(diff.some((d) => d.type === 'add' && d.text.includes('192.168.8.50/24')))
  assert.ok(diff.some((d) => d.type === 'ctx' && d.text.includes('gateway 192.168.8.2')))
})

test('isRealProxyNode excludes built-in pseudo nodes and placeholder nodes', () => {
  assert.equal(isRealProxyNode({ id: 'direct', name: 'direct', protocol: 'direct' }), false)
  assert.equal(isRealProxyNode({ id: 'block', name: 'block', protocol: 'block' }), false)
  assert.equal(isRealProxyNode({ id: 'node:direct', name: 'direct' }), false)
  assert.equal(isRealProxyNode({ id: 'node:reject', name: 'reject', protocol: 'reject' }), false)
  assert.equal(isRealProxyNode({ id: 'n-p', name: '剩余流量: 流量已用完', protocol: 'vless' }), false)
  assert.equal(isRealProxyNode({ id: 'node:hk', name: 'hk-01', protocol: 'vless' }), true)
})

test('store.confirmNetworkWithNonce confirms without token and strips query param via replaceState', async () => {
  setActivePinia(createPinia())
  const store = useDataStore()
  const calls = []
  let replacedUrl = null
  const mockHref = 'http://192.168.8.50:9528/ui/?network_confirm=nonce123#/login'

  await store.confirmNetworkWithNonce('nonce123', {
    confirmFn: async (arg) => {
      calls.push(arg)
      return { ok: true }
    },
    historyObj: {
      replaceState: (_state, _title, url) => {
        replacedUrl = url
      },
    },
    getHref: () => mockHref,
  })

  assert.deepEqual(calls, [{ nonce: 'nonce123' }])
  assert.equal(store.networkConfirmToast.kind, 'ok')
  assert.equal(replacedUrl, 'http://192.168.8.50:9528/ui/#/login')

  // 409 no_pending maps to warn toast and still strips URL
  replacedUrl = null
  await store.confirmNetworkWithNonce('nonce123', {
    confirmFn: async () => {
      const err = new Error('no pending')
      err.status = 409
      err.code = 'no_pending'
      throw err
    },
    historyObj: {
      replaceState: (_state, _title, url) => {
        replacedUrl = url
      },
    },
    getHref: () => mockHref,
  })
  assert.equal(store.networkConfirmToast.kind, 'warn')
  assert.equal(replacedUrl, 'http://192.168.8.50:9528/ui/#/login')
})
