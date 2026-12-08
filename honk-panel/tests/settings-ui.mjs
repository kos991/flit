import puppeteer from 'puppeteer-core'
import assert from 'node:assert/strict'

const preview = process.env.HONK_PREVIEW || 'http://127.0.0.1:5207'
const browser = await puppeteer.launch({ executablePath: 'C:/Program Files/Google/Chrome/Application/chrome.exe', headless: true })
const page = await browser.newPage()
const errors = []
page.on('pageerror', (e) => errors.push(e.message))
let revision = 'v1', operationStatus = 'succeeded', writes = 0, validations = 0, valid = true, writable = true, reloads = 0, failConfig = false
let globalContent = 'global {\n log_level: info # preserve\n tproxy_port: 12345\n dial_mode: ip\n allow_insecure: false\n auto_config_kernel_parameter: true\n}\nnode {\n hidden: "vmess://PRIVATE-CREDENTIAL"\n}\n'
const otherContent = 'routing {\n fallback: Proxy\n}\n'
let accept = true
page.on('dialog', (dialog) => accept ? dialog.accept() : dialog.dismiss())
await page.setRequestInterception(true)
page.on('request', async (req) => {
  const url = new URL(req.url())
  if (url.origin !== preview) return req.abort()
  if (!url.pathname.startsWith('/api')) return req.continue()
  let body = {}, status = 200
  const p = url.pathname
  if (p === '/api/v1/config') { body = { revision, sources: [{ id: 'global', path: 'global.dae', content: globalContent }, { id: 'routing', path: 'routing.dae', content: otherContent }] }; if (failConfig) status = failConfig }
  if (p === '/api/v1/capabilities') body = { resources: { config: { writable } } }
  if (p === '/api/v1/runtime') body = { lifecycle: { uptime_seconds: 7200 } }
  if (p === '/api/v1/version') body = { engine: { version: 'fixture' }, api: { major: 1 } }
  if (p === '/api/v1/geodata') body = { assets: [] }
  if (p === '/api/v1/config/validate') {
    validations++
    const payload = JSON.parse(req.postData())
    assert.equal(payload.mode, 'full')
    assert.equal(payload.sources[1].content, otherContent)
    assert.ok(payload.sources[0].content.includes('PRIVATE-CREDENTIAL'))
    body = { valid, diagnostics: valid ? [] : [{ severity: 'error', message: 'PRIVATE-CREDENTIAL' }] }
  }
  if (p === '/api/v1/config/sources/global') {
    assert.equal(req.headers()['if-match'], '"' + revision + '"')
    writes++
    globalContent = JSON.parse(req.postData()).content
    revision = 'v' + (writes + 1)
    body = { operation_id: 'op' }
  }
  if (p === '/api/v1/operations/reload') { reloads++; body = { operation_id: 'op' } }
  if (p === '/api/v1/operations/op') body = { status: operationStatus, error: { message: 'PRIVATE-CREDENTIAL' } }
  if (p === '/api/v1/groups') body = []
  await req.respond({ status, contentType: 'application/json', body: JSON.stringify(body) })
})
async function click(text) {
  await page.evaluate((text) => {
    const button = [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === text && b.getClientRects().length)
    if (!button || button.disabled) throw Error('Unavailable button: ' + text)
    button.click()
  }, text)
}
async function section(id) {
  const selector = `#settings-${id}`
  assert.equal(await page.$eval(selector, (e) => getComputedStyle(e).display !== 'none' && e.getClientRects().length > 0), true, `${id} must be visible without switching tabs`)
  await page.$eval(selector, (e) => e.scrollIntoView({ block: 'start' }))
}
async function message(text) { await page.waitForFunction((text) => document.querySelector('.settings-page > [role=status]')?.textContent.includes(text), {}, text) }
async function load() { await click('重新读取'); await page.waitForFunction(() => [...document.querySelectorAll('button')].some((b) => b.textContent.trim() === '重新读取' && !b.disabled)) }
async function input(selector, value) { await page.$eval(selector, (e, value) => { e.value = value; e.dispatchEvent(new Event('input', { bubbles: true })) }, value) }
try {
  await page.setViewport({ width: 1440, height: 1000 })
  await page.goto(preview + '/#/login')
  await page.evaluate(async () => {
    const { useAuthStore } = await import('/src/store.js')
    useAuthStore().authed = true
    await document.querySelector('#app').__vue_app__.config.globalProperties.$router.push('/settings')
  })
  await page.waitForSelector('#setting-log_level')
  assert.equal(await page.$eval('.runtime-settings', (e) => e.getClientRects().length > 0), true)
  assert.equal(await page.$eval('.settings-page', (e) => /流量配额|节点授权|未接入管理端/.test(e.innerText)), false)
  assert.equal(await page.$eval('.settings-page', (e) => e.innerHTML.includes('PRIVATE-CREDENTIAL')), false)
  assert.equal(await page.$$eval('.settings-nav, [aria-controls^="settings-"]', (elements) => elements.length), 0)
  for (const width of [1536, 1024, 390]) {
    await page.setViewport({ width, height: 844 })
    for (const id of ['runtime', 'connection', 'maintenance']) {
      await section(id)
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth || document.querySelector('main').scrollWidth > document.querySelector('main').clientWidth), false, `overflow: ${width}/${id}`)
    }
    if (process.env.HONK_SCREENSHOT_DIR && width !== 1024) {
      const height = await page.$eval('.settings-page', (e) => Math.ceil(e.scrollHeight))
      await page.setViewport({ width, height: height + 100 })
      await page.$eval('main', (e) => { e.scrollTop = 0 })
      const settings = await page.$('.settings-page')
      await settings.screenshot({ path: `${process.env.HONK_SCREENSHOT_DIR}/settings-single-page-${width}.png` })
      await page.setViewport({ width, height: 844 })
    }
  }
  await section('runtime')
  await input('#setting-tproxy_port', '70000')
  assert.equal(await page.$eval('#setting-tproxy_port', (e) => e.getAttribute('aria-invalid')), 'true')
  assert.equal(await page.$$eval('button', (bs) => bs.find((b) => b.textContent.includes('校验并保存')).disabled), true)
  await click('还原本组')
  await page.click('[aria-label="跳过 TLS 证书验证"]')
  await section('maintenance')
  assert.equal(await page.$$eval('button', (bs) => bs.find((b) => b.textContent === '重载配置…').disabled), true)
  await section('runtime')
  assert.equal(await page.$eval('[aria-label="跳过 TLS 证书验证"]', (e) => e.checked), true)
  await click('还原本组')
  await page.select('#setting-log_level', 'debug')
  accept = false
  await click('校验并保存本组')
  assert.equal(writes, 0)
  accept = true
  valid = false
  await click('校验并保存本组')
  await message('校验未通过')
  assert.equal(writes, 0)
  valid = true
  revision = 'external-change'
  await click('校验并保存本组')
  await message('版本已变化')
  assert.equal(validations, 1)
  assert.equal(await page.$eval('#setting-log_level', (e) => e.value), 'debug')
  await load()
  await page.select('#setting-log_level', 'debug')
  await click('校验并保存本组')
  await message('服务已确认操作成功')
  assert.equal(writes, 1)
  assert.ok(globalContent.includes('debug # preserve'))
  operationStatus = 'failed'
  await page.select('#setting-log_level', 'warn')
  await click('校验并保存本组')
  await message('未确认成功')
  assert.equal(await page.$eval('.settings-page', (e) => e.innerHTML.includes('PRIVATE-CREDENTIAL')), false)
  assert.equal(await page.$$eval('button', (bs) => bs.find((b) => b.textContent.includes('校验并保存')).disabled), true)
  await load()
  operationStatus = 'succeeded'
  await section('maintenance')
  accept = false
  await click('重载配置…')
  assert.equal(reloads, 0)
  accept = true
  await click('重载配置…')
  await message('重载成功')
  assert.equal(reloads, 1)
  await section('connection')
  await page.click('[aria-label="紧凑布局"]')
  await click('保存界面偏好')
  assert.equal(await page.evaluate(() => document.documentElement.classList.contains('compact')), true)
  await page.click('.management-card summary')
  await input('#management-endpoint', 'https://manager.example.com')
  await click('保存草稿')
  await page.waitForFunction(() => document.querySelector('.draft-message')?.textContent.includes('草稿已保存'))
  assert.equal(await page.evaluate(() => localStorage.getItem('honk.management-draft')), 'https://manager.example.com')
  writable = false
  await load()
  await section('runtime')
  assert.equal(await page.$eval('#setting-log_level', (e) => e.disabled), true)
  failConfig = 503
  await load()
  assert.match(await page.$eval('.runtime-settings', (e) => e.innerText), /运行配置读取失败/)
  failConfig = 401
  await load()
  assert.match(await page.$eval('.settings-page > [role=alert]', (e) => e.innerText), /登录已失效/)
  await click('重新登录 →')
  await page.waitForFunction(() => location.hash === '#/login')
  await page.evaluate(async () => {
    const { useAuthStore } = await import('/src/store.js')
    useAuthStore().authed = true
    await document.querySelector('#app').__vue_app__.config.globalProperties.$router.push('/settings')
  })
  await page.waitForFunction(() => document.querySelector('.read-time'))
  failConfig = false
  await load()
  assert.equal(await page.$eval('#setting-log_level', (e) => e.value), 'warn')
  await section('connection')
  await input('#service-origin', 'https://user:secret@example.invalid/')
  await click('切换服务并重新登录')
  await message('不能包含凭据')
  await page.evaluate(() => { localStorage.setItem('honk.token', 'OLD-SESSION'); localStorage.setItem('honk.tokenExpires', '2099-01-01') })
  await input('#service-origin', 'http://127.0.0.1:9')
  await click('切换服务并重新登录')
  await page.waitForFunction(() => location.hash === '#/login')
  assert.equal(await page.evaluate(() => localStorage.getItem('honk.token')), null)
  assert.equal(await page.evaluate(() => localStorage.getItem('honk.tokenExpires')), null)
  assert.deepEqual(errors, [])
  console.log('PASS settings UI: continuous single page without tabs; all groups visible; 3 responsive widths; inline validation; draft persistence; maintenance guard; cancel; full validation; conflict; save success/failure; read-only; failed load/retry; local preferences; session isolation. All API requests mocked.')
} finally { await browser.close() }
