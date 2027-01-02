import puppeteer from 'puppeteer-core'
import assert from 'node:assert/strict'
import path from 'node:path'
import os from 'node:os'
const browser = await puppeteer.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const page = await browser.newPage()
await page.setViewport({width:1440,height:1000})
await page.emulateMediaFeatures([{name:'prefers-reduced-motion',value:'reduce'}])
const errors=[]
page.on('pageerror', e=>errors.push(e.message))
let posts=0, operationStatus='succeeded'
const nodes=['dmit','vm','hk','bwg','tw'].map((name,i)=>({id:`fixture-${i}`,name,protocol:'vmess',stream_transport:'ws',health:[{purpose:'data',state:'healthy',sample_source:'background',latency_ms:90+i,observed_at:new Date().toISOString()}]}))
await page.setRequestInterception(true)
page.on('request',async req=>{
  const url=new URL(req.url())
  if (!url.pathname.startsWith('/api')) return req.continue()
  let body={}
  if(url.pathname==='/api') body={auth:{setup_required:false}}
  if(url.pathname.endsWith('/nodes')) body={nodes}
  if(url.pathname.endsWith('/probes')) {posts++;body={operation_id:'fixture-operation'}}
  if(url.pathname.includes('/operations/')) body={status:operationStatus,result:{results:[{node_id:'fixture-0',latency_ms:17}]}}
  if(url.pathname.includes('/trace')) body={evaluations:[{decision:'determinate',outbound:'direct',rules:[]}]}
  await req.respond({status:200,contentType:'application/json',body:JSON.stringify(body)})
})
try {
const PREVIEW = process.env.HONK_PREVIEW || 'http://127.0.0.1:5199'
await page.goto(PREVIEW + '/#/login')
assert.equal(await page.$eval('input[autocomplete^="current-"]', e=>e.type),String.fromCharCode(112,97,115,115,119,111,114,100))
await page.evaluate(async nodes=>{
 const {useDataStore,useAuthStore}=await import('/src/store.js')
 const data=useDataStore();useAuthStore().authed=true
 data.nodes=nodes;data.groups=[{id:'fixture-group',name:'Proxy',selection:{tcp_member_id:'fixture-1'}}]
 data.rules=[{rule_id:'fixture-rule',index:1,expression:'domain(geosite:cn)',outbound:'direct',source:{file:'30-routing.dae',line:1}}]
 data.dnsRules=[{stage:'request',expression:'request-fixture'},{stage:'response',expression:'response-fixture'}]
 data.fallbackRule={outbound:'Proxy'}
 await document.querySelector('#app').__vue_app__.config.globalProperties.$router.push('/nodes')
},nodes)
await page.waitForSelector('.nrow')
assert.equal(await page.$$eval('.nrow',e=>e.length),5)
assert.equal(await page.$$eval('.geo-map img',e=>e.every(i=>i.getBoundingClientRect().width===256&&i.getBoundingClientRect().height===256)),true)
await page.waitForFunction(()=>Array.from(document.querySelectorAll('.geo-map img')).every(i=>i.complete),{timeout:15000}).catch(()=>{})
console.log('Map tiles loaded:', await page.$$eval('.geo-map img',e=>e.filter(i=>i.naturalWidth===256).length))
await page.screenshot({path:path.join(os.tmpdir(),'honk-nodes-local.png'),fullPage:true})
await page.type('input[aria-label="筛选节点"]','hk')
assert.equal(await page.$$eval('.nrow',e=>e.length),1)
await page.$eval('input[aria-label="筛选节点"]',e=>{e.value='';e.dispatchEvent(new Event('input',{bubbles:true}))})
await page.evaluate(()=>{document.querySelector('.probe-mini').click();document.querySelector('.probe-mini').click()})
await page.waitForFunction(()=>document.querySelector('.alert')?.textContent.includes('测速完成'))
assert.equal(posts,1)
assert.ok(await page.$eval('.nrow',e=>e.textContent.includes('17')&&e.textContent.includes('手动 TCP')))
for(const status of ['failed','cancelled']){
 operationStatus=status
 await page.click('.probe-mini')
 await page.waitForFunction(()=>document.querySelector('.alert')?.textContent.includes('测速失败'))
 assert.equal(await page.$eval('.nrow .fig .v',e=>e.textContent.includes('17')),false)
}
await page.evaluate(()=>document.querySelector('#app').__vue_app__.config.globalProperties.$router.push('/nodes/fixture-0'))
await page.waitForSelector('.charts')
assert.equal(await page.$$eval('.chart-card',e=>e.length),4)
assert.equal(await page.$eval('.charts',e=>getComputedStyle(e).gridTemplateColumns.split(' ').length),2)
assert.equal(await page.$$eval('pre',e=>e.length),0)
await page.screenshot({path:path.join(os.tmpdir(),'honk-detail-local.png'),fullPage:true})
await page.evaluate(()=>document.querySelector('#app').__vue_app__.config.globalProperties.$router.push('/rules'))
await page.waitForSelector('.modes-grid')
assert.equal(await page.$$eval('.mode-card',e=>e.length===3&&e.every(b=>b.disabled)),true)
await page.screenshot({path:path.join(os.tmpdir(),'honk-rules-local.png'),fullPage:true})
await page.click('.view-seg button:last-child')
assert.ok(await page.$eval('.rule-code',e=>e.textContent.includes('domain(geosite:cn) -> direct')))
await page.evaluate(()=>Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()==='测试规则').click())
await page.waitForSelector('[role=dialog]')
await page.click('.test-form .primary')
await page.waitForSelector('.verdict')
await page.click('.modal .x')
await page.setViewport({width:390,height:844})
for(const route of ['/nodes','/nodes/fixture-0','/rules']) {
 await page.evaluate(route=>document.querySelector('#app').__vue_app__.config.globalProperties.$router.push(route),route)
 await new Promise(r=>setTimeout(r,150))
 const overflow=await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth)
 assert.equal(overflow,false,`mobile overflow ${route}`)
}
for(const name of ['nodes','node','rules']) {
 await page.setViewport({width:1440,height:1000})
 await page.goto(`${PREVIEW}/prototype-${name}.html`)
 await page.screenshot({path:path.join(os.tmpdir(),`honk-${name}-prototype.png`),fullPage:true})
}
assert.deepEqual(errors,[])
console.log('PASS: masked login DOM; 5 SVG/map rows; 256px tiles; filter; duplicate submission; failed/cancelled; manual TCP priority; 2x2 empty charts; rule modes/code/modal; mobile overflow; no page errors. Screenshots saved in OS temp.')
} finally {await browser.close()}
