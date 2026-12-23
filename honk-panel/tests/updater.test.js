import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  parseSemver,
  compareSemver,
  checkCoreUpdate,
  parseSseChunk,
  streamUpgradeJob,
  mapUpgradeStage,
} from '../src/api/updater.js'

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

test('parseSseChunk handles CRLF, split chunks, comments, and multiline data', () => {
  const frames = []
  let buf = ': keepalive\r\n\r\nid: 7\r\nevent: job_event\r\ndata: {"id":7,"message":"ok"}\r\n\r\nid: 8\nevent: job\ndata: {"id":"j1"'
  buf = parseSseChunk(buf, (f) => frames.push(f))
  assert.equal(frames.length, 1)
  assert.deepEqual(frames[0], {
    id: 7,
    event: 'job_event',
    data: '{"id":7,"message":"ok"}',
  })
  assert.equal(buf, 'id: 8\nevent: job\ndata: {"id":"j1"')
  buf = parseSseChunk(buf + ',"state":"running"}\n\n', (f) => frames.push(f))
  assert.equal(frames.length, 2)
  assert.equal(frames[1].event, 'job')
  assert.equal(JSON.parse(frames[1].data).state, 'running')
  assert.equal(buf, '')
})

test('streamUpgradeJob sends Bearer auth + Last-Event-ID and dispatches job & job_event', async () => {
  const prevFetch = globalThis.fetch
  const prevLocalStorage = globalThis.localStorage
  const store = new Map([
    ['honk.origin', 'http://127.0.0.1:9528'],
    ['honk.token', 'sse-token'],
  ])
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  }
  const seen = { url: '', headers: null, jobs: [], events: [] }
  const enc = new TextEncoder()
  const chunks = [
    enc.encode('event: job\ndata: {"id":"job-1","state":"running","progress":15}\n\n'),
    enc.encode('id: 3\nevent: job_event\ndata: {"id":3,"progress":30,"message":"downloading firmware package"}\n\n'),
  ]
  let idx = 0
  globalThis.fetch = async (url, init) => {
    seen.url = String(url)
    seen.headers = init.headers
    return {
      ok: true,
      status: 200,
      body: {
        getReader: () => ({
          read: async () => (idx < chunks.length ? { value: chunks[idx++], done: false } : { value: undefined, done: true }),
          cancel: async () => {},
        }),
      },
    }
  }
  try {
    await streamUpgradeJob({
      jobId: 'job-1',
      sinceEventId: 2,
      onJob: (j) => seen.jobs.push(j),
      onEvent: (e, id) => seen.events.push({ e, id }),
    })
    assert.match(seen.url, /\/sys\/jobs\/stream\?job_id=job-1&since_event_id=2$/)
    assert.equal(seen.headers.Authorization, 'Bearer sse-token')
    assert.equal(seen.headers['Last-Event-ID'], '2')
    assert.equal(seen.jobs.length, 1)
    assert.equal(seen.jobs[0].progress, 15)
    assert.equal(seen.events.length, 1)
    assert.equal(seen.events[0].id, 3)
  } finally {
    globalThis.fetch = prevFetch
    globalThis.localStorage = prevLocalStorage
  }
})

test('mapUpgradeStage maps all firmware upgrade phases into Chinese Style C states', () => {
  assert.equal(mapUpgradeStage({ state: 'running', progress: 15, message: 'fetching release manifest' }).pct, 15)
  assert.match(mapUpgradeStage({ state: 'running', progress: 30, message: 'downloading firmware package', targetVersion: '0.2.0~alpha.1-2' }).title, /下载/)
  assert.match(mapUpgradeStage({ state: 'running', progress: 85, message: 'flit-upgrade-worker launched' }).title, /安装并重启/)
  const rec = mapUpgradeStage({ recovering: true, recoverAttempt: 3, recoverElapsedSec: 6 })
  assert.equal(rec.status, 'recovering')
  assert.equal(rec.pctLabel, '恢复中')
  assert.match(rec.detail, /第 3 次/)
  const done = mapUpgradeStage({ state: 'succeeded', progress: 100, installedVersion: '0.2.0~alpha.1-2' })
  assert.equal(done.status, 'done')
  assert.equal(done.pct, 100)
  assert.match(done.title, /0\.2\.0~alpha\.1-2/)
  const err = mapUpgradeStage({ state: 'failed', error: 'health check timed out' })
  assert.equal(err.status, 'error')
  assert.equal(err.pctLabel, '已回滚')
  assert.match(err.detail, /health check timed out/)
})

test('Settings.vue imports watch from vue and omits qdisc/topology maintenance UI', () => {
  const src = fs.readFileSync(path.join(__dirname, '../src/views/Settings.vue'), 'utf8')
  const vueImportLine = src.split(/\r?\n/).find((l) => /from\s+['"]vue['"]/.test(l)) || ''
  assert.match(vueImportLine, /\bwatch\b/)
  assert.equal(src.includes('出口队列调度'), false)
  assert.equal(src.includes('转发拓扑模式'), false)
  assert.equal(src.includes('st-qdisc-grid'), false)
  assert.equal(src.includes('st-topo-grid'), false)
})
