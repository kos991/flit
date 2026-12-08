import assert from 'node:assert/strict'
import puppeteer from 'puppeteer-core'

// Browser integration with explicit fixtures; not a deployed NextTrace E2E.
const browser = await puppeteer.launch({ executablePath: 'C:/Program Files/Google/Chrome/Application/chrome.exe', headless: true })
try {
  const page = await browser.newPage()
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  await page.setRequestInterception(true)
  page.on('request', async request => {
    if (!new URL(request.url()).pathname.startsWith('/api')) return request.continue()
    await request.respond({ status: 200, contentType: 'application/json', body: '{}' })
  })
  await page.goto((process.env.HONK_PREVIEW || 'http://127.0.0.1:5199') + '/#/login')
  await page.evaluate(async () => {
    const originalFetch = window.fetch
    window.traceFixture = { requests: 0, aborted: 0 }
    window.fetch = (url, options) => {
      if (new URL(url, location.href).port !== '9530') return originalFetch(url, options)
      if (new URL(url).pathname === '/target') return Promise.resolve(new Response(JSON.stringify({ target: '203.0.113.9' })))
      window.traceFixture.requests++
      return new Promise((resolve, reject) => {
        window.traceFixture.finish = () => resolve(new Response(JSON.stringify({
          hops: [{ hop: 1, ip: '203.0.113.1', rtt_ms: 12.34 }], stop: { reason: 'unknown' },
        })))
        options.signal.addEventListener('abort', () => {
          window.traceFixture.aborted++
          reject(new DOMException('Aborted', 'AbortError'))
        }, { once: true })
      })
    }
    const { useDataStore, useAuthStore } = await import('/src/store.js')
    useAuthStore().authed = true
    useDataStore().nodes = [{ id: 'trace-fixture', name: 'not-a-host', protocol: 'vmess' }]
    await document.querySelector('#app').__vue_app__.config.globalProperties.$router.push('/nodes/trace-fixture')
  })
  await page.waitForFunction(() => document.querySelector('[aria-label="诊断目标"]')?.value === '203.0.113.9')
  await page.evaluate(() => {
    const form = document.querySelector('.trace-form')
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
  })
  assert.equal(await page.evaluate(() => window.traceFixture.requests), 1)
  assert.equal(await page.$eval('.trace-form button', button => button.disabled), true)
  await page.evaluate(() => window.traceFixture.finish())
  await page.waitForSelector('.trace-table')
  assert.match(await page.$eval('.trace-card', card => card.textContent), /12\.34/)
  assert.match(await page.$eval('.trace-card', card => card.textContent), /停止原因未确认/)
  await page.click('.trace-form button')
  await page.evaluate(() => document.querySelector('#app').__vue_app__.config.globalProperties.$router.push('/nodes'))
  await page.waitForFunction(() => window.traceFixture.aborted === 1)
  assert.deepEqual(errors, [])
  console.log('PASS: configuration target; duplicate submit guard; RTT milliseconds; unknown stop; unmount abort. Fixture integration only.')
} finally {
  await browser.close()
}
