// Real-server read-only acceptance. Supply an existing session via HONK_TOKEN
// to cover authenticated data; no login or mutation requests are sent here.
import puppeteer from 'puppeteer-core'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const preview = process.env.HONK_PREVIEW || 'http://127.0.0.1:5210'
const browser = await puppeteer.launch({ executablePath: 'C:/Program Files/Google/Chrome/Application/chrome.exe', headless: true })
const page = await browser.newPage()
const responses = new Map(), errors = [], blockedWrites = []
page.on('pageerror', (e) => errors.push(e.message))
await page.setRequestInterception(true)
page.on('request', (req) => {
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method())) {
    blockedWrites.push({ method: req.method(), path: new URL(req.url()).pathname })
    return req.abort()
  }
  return req.continue()
})
page.on('response', (res) => {
  const path = new URL(res.url()).pathname
  if (path.startsWith('/api')) responses.set(path, res.status())
})
try {
  await page.setViewport({ width: 1440, height: 1000 })
  await page.goto(preview + '/#/login')
  await page.evaluate(async (token) => {
    if (token) localStorage.setItem('honk.token', token)
    // Open the view to exercise actual expired-session responses when no token
    // is supplied. This only bypasses the client route gate, never API auth.
    const { useAuthStore } = await import('/src/store.js')
    useAuthStore().authed = true
    await document.querySelector('#app').__vue_app__.config.globalProperties.$router.push('/settings')
  }, process.env.HONK_TOKEN || '')
  await page.waitForFunction(() => document.querySelector('.read-time'))
  const paths = ['/api/v1/runtime', '/api/v1/version', '/api/v1/capabilities', '/api/v1/config', '/api/v1/geodata']
  const statuses = paths.map((path) => ({ path, status: responses.get(path) }))
  if (process.env.HONK_TOKEN) {
    assert.ok(statuses.every((r) => r.status === 200), 'Authenticated settings APIs must all return 200')
    assert.equal(await page.$('.settings-page > [role=alert]'), null)
  } else {
    assert.ok(statuses.every((r) => r.status === 401), 'Expected real unauthenticated server responses')
    assert.match(await page.$eval('.settings-page > [role=alert]', (e) => e.textContent), /登录已失效/)
    assert.equal(await page.$$eval('.runtime-settings button', (bs) => bs.every((b) => b.disabled)), true)
  }
  for (const width of [1440, 1024, 390]) {
    await page.setViewport({ width, height: 900 })
    for (const section of ['runtime', 'connection', 'maintenance']) {
      await page.click(`[aria-controls="settings-${section}"]`)
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth || document.querySelector('main').scrollWidth > document.querySelector('main').clientWidth), false, `${width}/${section} overflows`)
    }
  }
  await page.setViewport({ width: 1440, height: 1000 })
  await page.click('[aria-controls="settings-runtime"]')
  if (process.env.HONK_SCREENSHOT) await page.screenshot({ path: join(tmpdir(), 'honk-settings-live.png'), fullPage: true })
  assert.deepEqual(blockedWrites, [], 'The acceptance flow must not attempt writes')
  assert.deepEqual(errors, [])
  console.log(JSON.stringify({ result: process.env.HONK_TOKEN ? 'Authenticated read-only acceptance passed' : 'Expired-session acceptance passed; authenticated data acceptance BLOCKED: no existing token', statuses, attemptedWrites: blockedWrites.length, widths: [1440, 1024, 390], pageErrors: errors.length }, null, 2))
} finally { await browser.close() }
