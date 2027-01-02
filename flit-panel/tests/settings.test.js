import test from 'node:test'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { compileScript, compileTemplate, parse as parseSfc } from '@vue/compiler-sfc'
import { normalizeConsoleTitle, DEFAULT_CONSOLE_TITLE } from '../src/theme.js'
import assert from 'node:assert/strict'
import {
  AUTONOMOUS_FOUNDATION_SUMMARY,
  buildAutonomousFeatureRows,
  buildSettingsChange,
  confirmOperation,
  formatAutopilotBadge,
  normalizeOrigin,
  readSettings,
  saveSettings,
} from '../src/settings.js'

const config = () => ({ revision: 'revision-1', sources: [
  { id: 'global-id', path: 'config.d/global.dae', content: '# comment\r\nglobal {\r\n  log_level: info # keep\r\n  tproxy_port: 12345\r\n  unknown: untouched\r\n}\r\nnode {\r\n  secret: "vmess://PRIVATE-CREDENTIAL"\r\n}\r\n' },
  { id: 'rules-id', path: 'config.d/routing.dae', content: 'routing {\n fallback: Proxy\n}\n' },
] })

test('only existing unambiguous global scalars are editable', () => {
  assert.deepEqual(readSettings(config()).map((f) => f.key), ['log_level', 'tproxy_port'])
  const c = config()
  c.sources[0].content += '\nglobal {\n log_level: debug\n}\n'
  assert.deepEqual(readSettings(c).map((f) => f.key), ['tproxy_port'])
  c.sources[0].content = '# global {\n# log_level: info\n# }\nnode {\n global {\n log_level: info\n }\n}'
  assert.equal(readSettings(c).length, 0)
  c.sources[0].content = 'global {\n log_level: UNKNOWN\n tproxy_port: 0\n}'
  assert.equal(readSettings(c).length, 0)
})
test('edits preserve comments, CRLF, unknown fields, credentials and every other source', () => {
  const c = config(), before = structuredClone(c)
  const change = buildSettingsChange(c, { log_level: 'debug', tproxy_port: '23456' })
  assert.equal(change.content, c.sources[0].content.replace('info # keep', 'debug # keep').replace('12345', '23456'))
  assert.equal(change.sources[1].content, c.sources[1].content)
  assert.deepEqual(c, before)
  for (const value of ['0', '65536', '1.5', '22\nnode { }']) assert.throws(() => buildSettingsChange(c, { tproxy_port: value }))
  assert.throws(() => buildSettingsChange({ ...c, revision: '*' }, { log_level: 'debug' }))
})
function mock({ revision = 'revision-1', valid = true, diagnostics = [], status = 'succeeded', response = { operation_id: 'op-id' } } = {}) {
  const calls = []
  const api = {
    config: async () => { calls.push('read'); return { ...config(), revision } },
    validateConfig: async (sources, mode) => { calls.push('validate'); assert.equal(mode, 'full'); assert.equal(sources.length, 2); return { valid, diagnostics } },
    writeConfigSource: async (id, content, rev) => { calls.push('write'); assert.equal(id, 'global-id'); assert.equal(rev, 'revision-1'); assert.ok(content.includes('log_level: debug')); return response },
    waitOperation: async (id) => { calls.push('wait'); assert.equal(id, 'op-id'); return { status, error: { message: 'vmess://PRIVATE-CREDENTIAL' } } },
  }
  return { api, calls }
}
test('save reads current revision, validates all sources, writes, waits and refreshes', async () => {
  const { api, calls } = mock()
  await saveSettings(api, config(), { log_level: 'debug' })
  assert.deepEqual(calls, ['read', 'validate', 'write', 'wait', 'read'])
})
test('conflicts and invalid or missing validation results never write', async () => {
  for (const opts of [{ revision: 'changed' }, { valid: false }, { valid: null }, { diagnostics: [{ severity: 'error' }] }]) {
    const { api, calls } = mock(opts)
    await assert.rejects(saveSettings(api, config(), { log_level: 'debug' }))
    assert.equal(calls.includes('write'), false)
  }
})
test('failed, cancelled, missing operations and polling failures never report success or leak diagnostics', async () => {
  for (const opts of [{ status: 'failed' }, { status: 'cancelled' }, { status: 'running' }, { response: {} }]) {
    const { api } = mock(opts)
    await assert.rejects(saveSettings(api, config(), { log_level: 'debug' }), (e) => !e.message.includes('PRIVATE-CREDENTIAL'))
  }
  await assert.rejects(confirmOperation({ waitOperation: async () => { throw Error('secret') } }, { id: 'op-id' }), (e) => !e.message.includes('secret'))
})
test('connection origin rejects credentials, paths, queries and unsafe protocols', () => {
  assert.equal(normalizeOrigin(' http://localhost:9527/ '), 'http://localhost:9527')
  for (const value of ['https://user:secret@host', 'https://host/api', 'https://host?token=secret', 'https://host/#secret', 'javascript:alert(1)', 'host:9527']) assert.throws(() => normalizeOrigin(value))
})

test('normalizeConsoleTitle trims custom names and falls back to honk 控制台 when blank', () => {
  assert.equal(normalizeConsoleTitle('  飞哥的网关  '), '飞哥的网关')
  assert.equal(normalizeConsoleTitle('   '), DEFAULT_CONSOLE_TITLE)
  assert.equal(normalizeConsoleTitle(''), DEFAULT_CONSOLE_TITLE)
})

test('live global performance and resolver fields parse, preserve quotes/formatting, and validate cleanly', () => {
  const liveCfg = {
    revision: 'rev-live',
    sources: [
      {
        id: 'main-id',
        path: 'config.dae',
        content: [
          'global {',
          '    log_level: info',
          "    bootstrap_resolver: '223.5.5.5:53' # primary",
          "    fallback_resolver: '119.29.29.29:53'",
          '    preconnect_node_count: 16',
          '    udp_warm_node_count: 4',
          '    mux_warm_carriers: 4',
          '    max_concurrent_dials: 256',
          '    sniffing_timeout: 50ms',
          '}',
          '',
        ].join('\n'),
      },
    ],
  }

  const parsed = readSettings(liveCfg)
  const map = Object.fromEntries(parsed.map((f) => [f.key, f.value]))
  assert.deepEqual(map, {
    log_level: 'info',
    bootstrap_resolver: '223.5.5.5:53',
    fallback_resolver: '119.29.29.29:53',
    preconnect_node_count: '16',
    udp_warm_node_count: '4',
    mux_warm_carriers: '4',
    max_concurrent_dials: '256',
    sniffing_timeout: '50ms',
  })

  // Unchanged fields throw '没有可保存的修改'
  assert.throws(() => buildSettingsChange(liveCfg, { ...map }))

  // Editing preserves quotes, comments, and formatting
  const ch = buildSettingsChange(liveCfg, {
    ...map,
    bootstrap_resolver: '114.114.114.114:53',
    preconnect_node_count: '24',
    mux_warm_carriers: '6',
    sniffing_timeout: '80ms',
  })
  assert.ok(ch.content.includes("    bootstrap_resolver: '114.114.114.114:53' # primary"))
  assert.ok(ch.content.includes("    fallback_resolver: '119.29.29.29:53'"))
  assert.ok(ch.content.includes('    preconnect_node_count: 24'))
  assert.ok(ch.content.includes('    mux_warm_carriers: 6'))
  assert.ok(ch.content.includes('    sniffing_timeout: 80ms'))

  // Invalid values rejected
  assert.throws(() => buildSettingsChange(liveCfg, { ...map, bootstrap_resolver: 'not-a-resolver' }))
  assert.throws(() => buildSettingsChange(liveCfg, { ...map, sniffing_timeout: '50px' }))
  assert.throws(() => buildSettingsChange(liveCfg, { ...map, max_concurrent_dials: '0' }))
  assert.throws(() => buildSettingsChange(liveCfg, { ...map, mux_warm_carriers: '0' }))
  assert.throws(() => buildSettingsChange(liveCfg, { ...map, mux_warm_carriers: '32' }))
})

test('buildAutonomousFeatureRows converges to strictly 3 preference switches and never disables adblock or ip_selector', () => {
  const rows = buildAutonomousFeatureRows({
    proxyRunning: true,
    toggles: {
      oxidns_enabled: false,
      adblock_enabled: true,
      ip_selector_enabled: false,
      cn_ip_guard: true,
      quic_reject_enabled: true,
    },
  })

  assert.equal(rows.length, 3)
  assert.deepEqual(
    rows.map((r) => r.key),
    ['proxy_engine', 'adblock', 'ip_selector']
  )
  assert.deepEqual(
    rows.map((r) => r.title),
    ['代理总开关', '全局去广告拦截', '国内 CDN 边缘优选']
  )
  assert.equal(rows[0].desc, '开启后按规则全自动分流、主备容灾与断流自愈；关闭后所有流量直连')
  assert.equal(rows[1].desc, '前置屏蔽常见广告与追踪域名，支持下方自定义黑白名单')
  assert.equal(rows[2].desc, '自动探测最快国内 CDN 节点 IP 并缓存优选结果')

  // None of the 3 switches may be disabled when oxidns_enabled is false, since OxiDNS is auto-enforced.
  assert.deepEqual(
    rows.map((r) => r.disabled),
    [false, false, false]
  )
  assert.deepEqual(
    rows.map((r) => r.checked),
    [true, true, false]
  )

  const suspendedRows = buildAutonomousFeatureRows({
    proxyRunning: false,
    toggles: { adblock_enabled: false, ip_selector_enabled: true },
  })
  assert.deepEqual(
    suspendedRows.map((r) => r.checked),
    [false, false, true]
  )
})

test('formatAutopilotBadge renders 15s autonomous patrol status and heal counter', () => {
  const idle = formatAutopilotBadge(null)
  assert.equal(idle.cls, 'ok')
  assert.equal(idle.text, '全自动自治守护 · 15s 巡检自愈')

  const healed = formatAutopilotBadge({
    enabled: true,
    interval_sec: 15,
    healed_count: 3,
    last_patrol_at: '2026-12-06T06:00:00Z',
    last_heal_summary: '自愈恢复 QUIC 智能避让规则',
  })
  assert.equal(healed.text, '全自动自治守护 · 15s 巡检自愈 · 已自愈 3 次')
  assert.ok(healed.title.includes('最近自愈：自愈恢复 QUIC 智能避让规则'))
})

test('Settings.vue and App.vue preserve 4 top-level pages, remove manual sync button, and include autonomous foundation strip + ops controls', () => {
  const __dirname = path.dirname(fileURLToPath(import.meta.url))
  const settingsSfc = fs.readFileSync(path.join(__dirname, '../src/views/Settings.vue'), 'utf8')
  const appSfc = fs.readFileSync(path.join(__dirname, '../src/App.vue'), 'utf8')

  // Manual dual-core sync button removed, replaced with autonomous patrol status pill
  assert.equal(settingsSfc.includes('同步双核保护'), false)
  assert.equal(settingsSfc.includes('doDualCoreSync'), false)
  assert.ok(settingsSfc.includes('st-autopilot-pill'))
  assert.ok(settingsSfc.includes('刷新状态'))

  const rulesSfc = fs.readFileSync(path.join(__dirname, '../src/views/Rules.vue'), 'utf8')
  const settingsTpl = settingsSfc.slice(settingsSfc.indexOf('<template>'))

  // Autonomous foundation strip export remains, while Settings.vue & Rules.vue remove redundant banners/pills
  assert.ok(AUTONOMOUS_FOUNDATION_SUMMARY.includes('OxiDNS 双核接管'))
  assert.equal(settingsSfc.includes('st-foundation-strip'), false)
  assert.equal(settingsSfc.includes('core7 · Linux'), false)
  assert.equal(settingsTpl.includes('shortKernel.value'), false)
  assert.equal(rulesSfc.includes('rl-dualcore-banner'), false)
  assert.equal(rulesSfc.includes('>双核保护<'), false)
  assert.equal(rulesSfc.includes('底层规则'), false)
  assert.equal(rulesSfc.includes('配置源只读预览'), false)
  assert.equal(rulesSfc.includes('showAddRuleModal'), false)
  assert.equal(rulesSfc.includes('saveCodeDraft'), false)
  assert.equal(rulesSfc.includes('全局兜底分流场景'), false)
  assert.equal(rulesSfc.includes('rl-app-strip'), false)
  assert.equal(rulesSfc.includes('rl-occ-bar'), false)
  assert.ok(rulesSfc.includes('rl-unifi-apps'))
  assert.ok(rulesSfc.includes('rl-app-stack'))
  assert.ok(rulesSfc.includes('rl-wave-svg'))
  assert.ok(rulesSfc.includes('rl-eq'))
  assert.ok(rulesSfc.includes('setInterval'))
  // Guard against TDZ: clientTrafficByIp and lanDevices must be declared before watch([clientTrafficByIp, lanDevices, ...])
  const rulesLf = rulesSfc.replace(/\r\n/g, '\n')
  const declIdx = rulesLf.indexOf('const clientTrafficByIp =')
  const lanIdx = rulesLf.indexOf('const lanDevices =')
  const watchIdx = rulesLf.indexOf('watch(\n  [clientTrafficByIp, lanDevices, liveTrafficByKey]')
  assert.ok(declIdx > 0 && lanIdx > 0 && watchIdx > declIdx && watchIdx > lanIdx, 'clientTrafficByIp and lanDevices must be declared before watch')
  assert.equal(rulesLf.split('watch(\n  [clientTrafficByIp, lanDevices, liveTrafficByKey]').length - 1, 1, 'wave watch must appear exactly once')
  assert.ok(rulesLf.includes('sampleCurrentWaves()'), 'idle 1.5s traffic poll must sample waves unconditionally')
  assert.ok(rulesLf.includes('if (!conflictingIpSet.value.has(ip))') || rulesLf.includes('!isConflict && ip'), 'traffic merge and wave watch must guard conflicting IPs')
  assert.ok(rulesSfc.includes('shouldShowIpMeta('))
  const drawerSfc = fs.readFileSync(path.join(__dirname, '../src/components/DeviceServiceDrawer.vue'), 'utf8')
  assert.ok(drawerSfc.includes('shouldShowIpMeta('))
  const iconSfc = fs.readFileSync(path.join(__dirname, '../src/components/ServiceIcon.vue'), 'utf8')
  assert.ok(iconSfc.includes('"apple":'))
  assert.ok(iconSfc.includes('"wechat":'))
  assert.ok(iconSfc.includes('"taobao":'))
  assert.equal(drawerSfc.includes('dsd-occ-bar'), false)
  assert.ok(drawerSfc.includes('const showCatalog = ref(false)'))
  assert.ok(drawerSfc.split('<Teleport to="body">').length - 1 >= 2, 'drawer and picker must both teleport to body')
  assert.ok(iconSfc.includes('qq: svgUri('), 'QQ must have a standalone icon')
  assert.equal(iconSfc.includes("qq: 'wechat'"), false)
  assert.ok(drawerSfc.includes('dsd-live-dock'))
  assert.ok(drawerSfc.includes('dsd-spectrum-svg'))
  assert.ok(drawerSfc.includes('dsd-cat-tabs'))
  assert.ok(drawerSfc.includes('dsd-svc-grid'))
  assert.ok(drawerSfc.includes('dsd-picker-pop'))
  assert.equal(drawerSfc.includes('仅DNS'), false)
  assert.ok(settingsSfc.includes('组件运行状态'))
  assert.ok(settingsSfc.includes('高级与系统维护'))
  assert.ok(settingsSfc.includes('立即更新规则库'))
  assert.ok(settingsSfc.includes('NetbirdDrawer'))
  assert.equal(settingsSfc.includes('M3SecurityPanel'), false)
  assert.ok(settingsSfc.includes('OxiDnsAuditPanel'))
  assert.ok(settingsSfc.includes('系统维护'))
  assert.ok(settingsSfc.includes('DNS 查询'))
  assert.ok(settingsSfc.includes('运行日志'))
  assert.equal(settingsSfc.includes('st-danger-zone'), false)
  assert.equal(settingsSfc.includes('st-log-pill'), false)
  assert.ok(settingsSfc.includes('安全修改 IP'))

  const auditSfc = fs.readFileSync(path.join(__dirname, '../src/components/OxiDnsAuditPanel.vue'), 'utf8')
  assert.equal(auditSfc.includes('oa-rank-grid'), false)
  assert.equal(auditSfc.includes('oa-status-chips'), false)

  const m3Sfc = fs.readFileSync(path.join(__dirname, '../src/components/M3SecurityPanel.vue'), 'utf8')
  assert.ok(m3Sfc.includes('getSysProtection'))
  assert.ok(m3Sfc.includes('disarmSysProtection'))
  assert.ok(m3Sfc.includes('upsertSysDnsOverride'))
  assert.ok(m3Sfc.includes('getSysDnsDegradations'))
  assert.equal(m3Sfc.includes('evaluateSysEgressDiagnostics'), false)

  // Strictly 4 top-level nav pages in App.vue
  const navMatch = appSfc.match(/const nav = \[([\s\S]*?)\]/)
  assert.ok(navMatch, 'expected nav array in App.vue')
  const labels = [...navMatch[1].matchAll(/label:\s*'([^']+)'/g)].map((m) => m[1])
  assert.deepEqual(labels, ['概览', '节点', '规则', '设置'])
})

test('all Vue SFC templates have zero unbound _ctx identifier references', () => {
  const __dirname = path.dirname(fileURLToPath(import.meta.url))
  const srcRoot = path.join(__dirname, '../src')
  const builtins = new Set([
    '$emit', '$slots', '$attrs', '$event', '$props', '$el', '$refs',
    '$data', '$options', '$parent', '$root', '$watch', '$forceUpdate', '$nextTick',
  ])
  const walk = (dir) => {
    const out = []
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) out.push(...walk(full))
      else if (entry.name.endsWith('.vue')) out.push(full)
    }
    return out
  }
  for (const file of walk(srcRoot)) {
    const source = fs.readFileSync(file, 'utf8')
    const { descriptor } = parseSfc(source, { filename: file })
    if (!descriptor.template) continue
    const compiledScript = descriptor.scriptSetup ? compileScript(descriptor, { id: file }) : { bindings: {} }
    const compiledTpl = compileTemplate({
      source: descriptor.template.content,
      id: file,
      filename: file,
      compilerOptions: { bindingMetadata: compiledScript.bindings },
    })
    const unbound = [...new Set([...compiledTpl.code.matchAll(/_ctx\.([A-Za-z_$][A-Za-z0-9_$]*)/g)].map((m) => m[1]))]
      .filter((name) => !builtins.has(name))
    assert.deepEqual(unbound, [], `unbound template identifiers in ${path.relative(srcRoot, file)}`)
  }
})
