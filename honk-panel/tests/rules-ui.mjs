import puppeteer from 'puppeteer-core'
import assert from 'node:assert/strict'
import { granularServices } from '../src/serviceRouting.js'

// Isolated browser and intercepted API: this test cannot write to a gateway.
const browser = await puppeteer.launch({ executablePath: 'C:/Program Files/Google/Chrome/Application/chrome.exe', headless: true })
const page = await browser.newPage()
page.setDefaultTimeout(8000)
const errors = []
page.on('pageerror', (e) => errors.push(e.message))
let writes = 0
await page.setRequestInterception(true)
page.on('request', async (req) => {
  const url = new URL(req.url())
  if (url.origin !== 'http://127.0.0.1:5199') return req.abort()
  if (!url.pathname.startsWith('/api')) return req.continue()
  let body = {}
  if (url.pathname === '/api') body = { auth: { setup_required: false } }
  if (url.pathname.endsWith('/config')) body = { sources: [{ id: 'fixture', path: '30-routing.dae', content: "routing {\nmac('aa:bb:cc:dd:ee:ff') && domain(geosite:netflix, geosite:youtube) -> Proxy\nmac('aa:bb:cc:dd:ee:ff') -> direct\nfallback: Proxy\n}" }] }
  if (url.pathname.endsWith('/rules')) body = { rules: [{ index: 0, expression: "mac('aa:bb:cc:dd:ee:ff') && domain(geosite:netflix, geosite:youtube)", outbound: 'Proxy' }] }
  if (url.pathname.endsWith('/groups')) body = []
  if (url.pathname.includes('/operations/')) body = { status: 'failed', error: { message: 'fixture save failed' } }
  if (req.method() !== 'GET') { writes++; body = { operation_id: 'fixture-save' } }
  await req.respond({ status: 200, contentType: 'application/json', body: JSON.stringify(body) })
})
try {
  await page.setViewport({ width: 1440, height: 1000 })
  await page.goto('http://127.0.0.1:5199/#/login')
  await page.evaluate(async () => {
    const { useDataStore, useAuthStore } = await import('/src/store.js')
    const data = useDataStore()
    useAuthStore().authed = true
    data.nodes = []
    data.rules = [{ index: 0, expression: "mac('aa:bb:cc:dd:ee:ff') && domain(geosite:netflix, geosite:youtube)", outbound: 'Proxy' }]
    data.config = { sources: [{ id: 'fixture', path: '30-routing.dae', content: "routing {\nmac('aa:bb:cc:dd:ee:ff') && domain(geosite:netflix, geosite:youtube) -> Proxy\nmac('aa:bb:cc:dd:ee:ff') -> direct\nfallback: Proxy\n}" }] }
    await document.querySelector('#app').__vue_app__.config.globalProperties.$router.push('/rules')
  })
  await page.waitForSelector('.detail-toggle')
  assert.equal(await page.$$eval('.scenario-row', (els) => els.length), 7)
  assert.equal(await page.$$eval('.scenario-row.active', (els) => els.length), 0)
  assert.equal(await page.$eval('.sr-svc-note', (el) => el.textContent.trim()), '域名 + MTProto IP 双栈')
  assert.equal(await page.$eval('.detail-toggle', (el) => getComputedStyle(el).whiteSpace), 'nowrap')
  await page.click('.detail-toggle')
  assert.equal(granularServices.length, 112)
  assert.equal(await page.$$eval('.ds-item', (els) => els.length), 112)
  const editNames = await page.$$eval('.ds-item b', (els) => els.map((e) => e.textContent))
  await page.evaluate(() => [...document.querySelectorAll('button')].find((e) => e.textContent.includes('添加设备专属策略')).click())
  await page.waitForSelector('.modal-box')
  const addNames = await page.$$eval('.rc-field .rc-tag', (els) => els.map((e) => e.textContent))
  assert.deepEqual(addNames, editNames)

  // Verify every rendered brand icon image decoded properly
  await page.waitForFunction(() => [...document.querySelectorAll('img.svc-brand-icon')].every((img) => img.complete))
  const iconCheck = await page.$$eval('img.svc-brand-icon', (imgs) =>
    imgs.map((img) => ({ alt: img.alt, w: img.naturalWidth, h: img.naturalHeight }))
  )
  assert.ok(iconCheck.length >= 28 * 2, `expected >=56 icon instances, got ${iconCheck.length}`)
  for (const ic of iconCheck) {
    assert.ok(ic.w > 0 && ic.h > 0, `icon ${ic.alt} failed to decode: ${JSON.stringify(ic)}`)
  }

  await page.click('.modal-box .x-close')
  for (const width of [1440, 768, 390]) {
    await page.setViewport({ width, height: 1000 })
    const layout = await page.evaluate(() => ({
      width: innerWidth,
      scroll: document.documentElement.scrollWidth,
      button: document.querySelector('.detail-toggle').getBoundingClientRect().width,
      wrap: getComputedStyle(document.querySelector('.detail-toggle')).whiteSpace,
    }))
    assert.ok(layout.scroll <= layout.width, JSON.stringify(layout))
    assert.ok(layout.button >= 88)
    assert.equal(layout.wrap, 'nowrap')
    console.log('responsive layout passed:', width)
  }
  await page.setViewport({ width: 1440, height: 1000 })
  await page.select('.ds-item select', 'Proxy')
  await page.waitForFunction(() => document.querySelector('.top-toast')?.textContent.includes('fixture save failed'))
  assert.equal(await page.$eval('.top-toast', (e) => e.classList.contains('ok')), false)
  assert.equal(writes, 1)
  assert.deepEqual(errors, [])
  console.log('shared add/edit 28-service catalog, brand icons, exact global matching, failure UI and responsive checks passed; mocked writes:', writes)
} catch (error) {
  console.error('Page errors:', errors, 'URL:', page.url())
  console.error((await page.$eval('body', (e) => e.innerText)).slice(0, 1600))
  throw error
} finally {
  await browser.close()
}
