import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { parseSemver, compareSemver, checkCoreUpdate } from '../src/api/updater.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

test('updater.js contains no hardcoded github.com/daeuniverse/honk fallback', () => {
  const src = fs.readFileSync(path.join(__dirname, '../src/api/updater.js'), 'utf8')
  assert.equal(src.includes('daeuniverse/honk'), false)
  assert.equal(src.includes('api.github.com'), false)
})

test('parseSemver and compareSemver handle release tags and prereleases', () => {
  assert.deepEqual(parseSemver('v0.2.0-alpha.2'), {
    major: 0,
    minor: 2,
    patch: 0,
    pre: 'alpha.2',
  })
  assert.ok(compareSemver('v0.2.0', 'v0.1.9') > 0)
  assert.ok(compareSemver('0.1.0-alpha.2', '0.1.0-alpha.10') < 0)
  assert.ok(compareSemver('0.1.0', '0.1.0-alpha.2') > 0)
})

test('checkCoreUpdate parses Flit release manifest check response without GitHub fallback', async () => {
  const prevFetch = globalThis.fetch
  const prevLocalStorage = globalThis.localStorage
  const store = new Map([
    ['honk.origin', 'http://127.0.0.1:9528'],
    ['honk.token', 'test-token'],
  ])
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  }
  const calledUrls = []
  globalThis.fetch = async (url) => {
    calledUrls.push(String(url))
    return {
      ok: true,
      json: async () => ({
        managed_by_bundle: true,
        current: '0.1.0-alpha.2',
        latest: '0.2.0',
        manifest_url: 'http://192.168.0.111/flit/release.json',
        arch: 'amd64',
        deb_sha256: 'a'.repeat(64),
        can_rollback: true,
      }),
    }
  }
  try {
    const info = await checkCoreUpdate('0.1.0-alpha.2')
    assert.equal(info.has_update, true)
    assert.equal(info.latest, '0.2.0')
    assert.equal(info.can_rollback, true)
    assert.equal(calledUrls.length, 1)
    assert.match(calledUrls[0], /\/sys\/updater\/check$/)
  } finally {
    globalThis.fetch = prevFetch
    globalThis.localStorage = prevLocalStorage
  }
})
