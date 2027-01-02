import test from 'node:test'
import assert from 'node:assert/strict'
import {
  normalizeManagementEndpoint,
  readManagementDraft,
  saveManagementDraft,
  normalizeMistgateSubscriptionUrl,
  ensureGatewayHwid,
  parseSubscriptionUserinfo,
  isMistgatePlaceholderNode,
  readMistgateConfig,
  saveMistgateConfig,
} from '../src/management-draft.js'

test('management draft stores only a normalized non-sensitive origin', () => {
  const entries = new Map()
  const storage = { getItem: (key) => entries.get(key), setItem: (key, value) => entries.set(key, value) }
  assert.equal(readManagementDraft(storage), '')
  assert.equal(saveManagementDraft(storage, ' https://Manager.example.com:443/ '), 'https://manager.example.com')
  assert.equal(readManagementDraft(storage), 'https://manager.example.com')
  assert.deepEqual([...entries.keys()], ['honk.management-draft'])
  for (const value of ['https://user:secret@example.com', 'https://example.com/?token=secret', 'https://example.com/#secret', 'https://example.com/secret', 'ftp://example.com', 'invalid']) {
    assert.throws(() => saveManagementDraft(storage, value))
    assert.equal(readManagementDraft(storage), 'https://manager.example.com')
  }
  assert.equal(normalizeManagementEndpoint('http://localhost:8080'), 'http://localhost:8080')
})
test('unavailable or unsafe stored drafts do not imply a connection', () => {
  assert.equal(readManagementDraft({ getItem() { throw Error('denied') } }), '')
  assert.equal(readManagementDraft({ getItem() { return 'https://user:secret@example.com' } }), '')
  assert.throws(() => saveManagementDraft({ setItem() { throw Error('quota') } }, 'https://example.com'))
})

test('Mistgate subscription URLs preserve secret prefix and token path while rejecting credentials', () => {
  const entries = new Map()
  const storage = { getItem: (k) => entries.get(k), setItem: (k, v) => entries.set(k, v) }
  const subUrl = 'https://sub.example.com/sec-prefix/tok_123456'
  assert.equal(normalizeMistgateSubscriptionUrl(subUrl), subUrl)
  const saved = saveMistgateConfig(storage, {
    subscriptionUrl: subUrl,
    hwid: 'honk-gw-1a2b3c4d',
    format: 'mihomo',
    preserveLocalVmess: true,
    blockPlaceholderNodes: true,
  })
  assert.equal(saved.subscriptionUrl, subUrl)
  assert.equal(saved.hwid, 'honk-gw-1a2b3c4d')
  assert.equal(saved.preserveLocalVmess, true)
  assert.equal(readMistgateConfig(storage).subscriptionUrl, subUrl)
  assert.equal(ensureGatewayHwid(storage), 'honk-gw-1a2b3c4d')

  for (const invalid of ['https://sub.example.com/', 'ftp://sub.example.com/a/b', 'https://u:p@sub.example.com/a/b']) {
    assert.throws(() => normalizeMistgateSubscriptionUrl(invalid))
  }
})

test('Mistgate userinfo and placeholder node detection work accurately', () => {
  const info = parseSubscriptionUserinfo('upload=1073741824; download=4294967296; total=10737418240; expire=1798761600')
  assert.equal(info.used, 5368709120)
  assert.equal(info.percent, 50)
  assert.equal(info.expireText, '2027-01-01')

  // Decimal and scientific notation values should be parsed instead of silently dropped.
  const sci = parseSubscriptionUserinfo('upload=1e6; download=2.5e6; total=1e7; expire=1798761600.5')
  assert.equal(sci.upload, 1000000)
  assert.equal(sci.download, 2500000)
  assert.equal(sci.total, 10000000)
  assert.equal(sci.used, 3500000)
  assert.equal(sci.expireText, '2027-01-01')

  assert.equal(isMistgatePlaceholderNode('⚠️ 流量已用完 · 请续费'), true)
  assert.equal(isMistgatePlaceholderNode('Subscription ended'), true)
  assert.equal(isMistgatePlaceholderNode('🇭🇰 香港 · IPv6 · 经 RU'), false)
})
