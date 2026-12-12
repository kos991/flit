import test from 'node:test'
import assert from 'node:assert/strict'
import {
  serviceGroups,
  granularServices,
  createServiceForm,
  parseDeviceRule,
  matchesScenario,
  splitDeviceRules,
  updateDeviceService,
  updateDeviceServiceBatch,
  isAutoDeviceIpLabel,
  resolveDeviceDisplayName,
  dedupeOutboundOptions,
  isTopProtectionRule,
  isPreservedProtectionRule,
  enforceProtectionRuleOrder,
  BUILTIN_OUTBOUNDS,
  isRejectOutbound,
  formatRejectOutboundLabel,
  parseOutboundSpec,
  formatDaeOutboundTarget,
  parseRoutingDae,
  generateRoutingDae,
  waitForSave,
} from '../src/serviceRouting.js'

const mac = 'aa:bb:cc:dd:ee:ff'
const rule = (tags, outbound = 'G_HK', must = true) => ({
  expr: `mac('${mac}')${tags ? ` && domain(${tags.split(',').map((t) => 'geosite:' + t).join(', ')})` : ''}`,
  outbound,
  must,
})
const ipRule = (geoips, outbound = 'G_HK', must = true) => ({
  expr: `mac('${mac}') && dip(${geoips.split(',').map((g) => 'geoip:' + g).join(', ')})`,
  outbound,
  must,
})
const scenario = { exprs: ['domain(geosite:netflix)'] }

test('catalog exports 28 verified granularServices across 4 serviceGroups without twitch or onedrive', () => {
  assert.deepEqual(serviceGroups.map((g) => g.key), ['media', 'ai', 'social', 'dev'])
  assert.equal(granularServices.length, 28)
  assert.equal(granularServices.filter((s) => s.group === 'media').length, 10)
  assert.equal(granularServices.filter((s) => s.group === 'ai').length, 6)
  assert.equal(granularServices.filter((s) => s.group === 'social').length, 8)
  assert.equal(granularServices.filter((s) => s.group === 'dev').length, 4)
  for (const excluded of ['twitch', 'onedrive']) {
    assert.equal(granularServices.some((s) => s.key === excluded || s.geosite === excluded), false)
  }
})

test('global scenarios require the complete MAC-free expression', () => {
  assert.equal(matchesScenario(' domain( geosite:netflix ) ', scenario), true)
  for (const e of [
    rule('netflix').expr,
    'domain(geosite:netflix) && dport(443)',
    '!domain(geosite:netflix)',
    'domain(geosite:netflix-extra)',
    'domain(geosite:netflix, geosite:hbo)',
  ]) {
    assert.equal(matchesScenario(e, scenario), false)
  }
})

test('parseDeviceRule supports base, geosite domain, and geoip dip while rejecting unsupported compounds', () => {
  assert.deepEqual(parseDeviceRule(`mac('${mac.toUpperCase()}')`), { mac, tags: [], geoips: [] })
  assert.deepEqual(parseDeviceRule(`mac('${mac}') && domain(geosite:a, geosite:b)`), {
    mac,
    tags: ['a', 'b'],
    geoips: [],
  })
  assert.deepEqual(parseDeviceRule(`mac('${mac}') && dip(geoip:telegram, geoip:twitter)`), {
    mac,
    tags: [],
    geoips: ['telegram', 'twitter'],
  })
  for (const invalid of [
    `mac('${mac}') && domain(geosite:telegram) && dip(geoip:telegram)`,
    `mac('${mac}') && domain(google.com)`,
    `mac('${mac}') && dip(1.1.1.1)`,
    `mac('${mac}') && dport(443)`,
    `!mac('${mac}')`,
    `mac('${mac}') && !domain(geosite:telegram)`,
    "mac('aa:bb:cc:dd:ee:ff', '11:22:33:44:55:66')",
  ]) {
    assert.equal(parseDeviceRule(invalid), null)
  }
})

test('combined rules split losslessly for both geosite and geoip without mutating input', () => {
  const old = [
    rule('netflix,youtube,disney,unknown', 'G_HK', false),
    ipRule('telegram,twitter', 'G_SG', true),
    rule('openai,anthropic', 'G_TW'),
    rule(''),
  ]
  const copy = structuredClone(old)
  const next = splitDeviceRules(old, mac.toUpperCase())
  assert.equal(next.length, 9)
  assert.deepEqual(
    next.slice(0, 4).map((r) => [parseDeviceRule(r.expr).tags[0], r.outbound, r.must]),
    ['netflix', 'youtube', 'disney', 'unknown'].map((t) => [t, 'G_HK', false])
  )
  assert.deepEqual(
    next.slice(4, 6).map((r) => [parseDeviceRule(r.expr).geoips[0], r.outbound, r.must]),
    ['telegram', 'twitter'].map((g) => [g, 'G_SG', true])
  )
  assert.deepEqual(next.slice(6, 8).map((r) => r.outbound), ['G_TW', 'G_TW'])
  assert.deepEqual(old, copy)
})

test('changing or cancelling one service preserves all other services and devices', () => {
  const other = { ...rule('netflix'), expr: "mac('11:22:33:44:55:66') && domain(geosite:netflix)" }
  const old = [rule('netflix,youtube,disney'), rule('netflix-extra'), other, rule('')]
  const next = updateDeviceService(old, mac, 'netflix', 'G_TW')
  assert.equal(next.find((r) => parseDeviceRule(r.expr)?.tags[0] === 'youtube').outbound, 'G_HK')
  assert.ok(next.some((r) => r.expr === other.expr && r.outbound === other.outbound))
  const removed = updateDeviceService(next, mac, 'netflix', 'none')
  assert.equal(
    removed.filter((r) => parseDeviceRule(r.expr)?.mac === mac && parseDeviceRule(r.expr)?.tags.includes('netflix')).length,
    0
  )
  assert.ok(removed.some((r) => parseDeviceRule(r.expr)?.tags.includes('netflix-extra')))
  assert.equal(removed.length, next.length - 1)
})

test('dual geosite + geoip services (telegram and x) add, update, remove and keep base last', () => {
  let rules = [rule('', 'direct')]
  rules = updateDeviceService(rules, mac, 'telegram', 'G_SG')
  rules = updateDeviceService(rules, mac, 'x', 'G_JP')

  assert.deepEqual(
    rules.map((r) => [r.expr, r.outbound, r.must]),
    [
      [`mac('${mac}') && domain(geosite:x)`, 'G_JP', true],
      [`mac('${mac}') && dip(geoip:twitter)`, 'G_JP', true],
      [`mac('${mac}') && domain(geosite:telegram)`, 'G_SG', true],
      [`mac('${mac}') && dip(geoip:telegram)`, 'G_SG', true],
      [`mac('${mac}')`, 'direct', true],
    ]
  )

  // Update telegram outbound while preserving x and base ordering
  rules = updateDeviceService(rules, mac, 'telegram', 'G_US')
  assert.deepEqual(
    rules.map((r) => [r.expr, r.outbound]),
    [
      [`mac('${mac}') && domain(geosite:x)`, 'G_JP'],
      [`mac('${mac}') && dip(geoip:twitter)`, 'G_JP'],
      [`mac('${mac}') && domain(geosite:telegram)`, 'G_US'],
      [`mac('${mac}') && dip(geoip:telegram)`, 'G_US'],
      [`mac('${mac}')`, 'direct'],
    ]
  )

  // Remove telegram with 'none' removes both geosite:telegram and geoip:telegram
  rules = updateDeviceService(rules, mac, 'telegram', 'none')
  assert.deepEqual(
    rules.map((r) => r.expr),
    [
      `mac('${mac}') && domain(geosite:x)`,
      `mac('${mac}') && dip(geoip:twitter)`,
      `mac('${mac}')`,
    ]
  )
})

test('base is after every device service, including migration and new base', () => {
  for (const old of [
    [rule(''), rule('netflix,youtube')],
    [rule(''), ipRule('telegram,twitter')],
    [rule('netflix'), ipRule('telegram')],
  ]) {
    const next = updateDeviceService(old, mac, 'base', 'direct')
    const last = parseDeviceRule(next.at(-1).expr)
    assert.equal(last.tags.length, 0)
    assert.equal(last.geoips.length, 0)
    assert.equal(next.at(-1).outbound, 'direct')
  }
  const next = updateDeviceService([rule(''), rule('netflix')], mac, 'hbo', 'G_US')
  assert.equal(parseDeviceRule(next.at(-1).expr).tags.length, 0)
})

test('compound predicates and multi-MAC expressions remain untouched', () => {
  const extra = { expr: rule('netflix').expr + ' && dport(443)', outbound: 'G_US', must: false }
  assert.equal(parseDeviceRule(extra.expr), null)
  assert.equal(parseDeviceRule("mac('aa:bb:cc:dd:ee:ff', '11:22:33:44:55:66')"), null)
  assert.ok(updateDeviceService([extra], mac, 'netflix', 'none').some((r) => r.expr === extra.expr && r.outbound === extra.outbound))
})

test('add/edit forms share every verified service', () => {
  const form = createServiceForm()
  assert.equal(Object.keys(form).length, granularServices.length + 1)
  for (const s of granularServices) assert.equal(form[s.key], 'none')
  assert.deepEqual(
    granularServices.filter((s) => ['bahamut', 'hbo', 'viu', 'tvb', 'now'].includes(s.key)).map((s) => s.geosite),
    ['bahamut', 'hbo', 'viu', 'tvb', 'now']
  )
})

test('mock async save must succeed before success is reported', async () => {
  let success = false
  for (const status of ['failed', 'cancelled', 'running', undefined]) {
    await assert.rejects(async () => {
      await waitForSave({ operation_id: 'mock' }, async () => ({ status }))
      success = true
    })
  }
  assert.equal(success, false)
  const applied = { state: 'applied', source_id: 'config.d/30-routing.dae' }
  assert.equal(await waitForSave(applied, () => assert.fail('unexpected operation poll')), applied)
  await assert.rejects(waitForSave({ id: 'config.d/30-routing.dae' }, async () => ({ status: 'succeeded' })))
  await assert.rejects(waitForSave({ operation_id: 'mock' }, async () => { throw new Error('timeout') }), /timeout/)
  assert.equal(
    (await waitForSave({ operation_id: 'mock' }, async (id) => {
      assert.equal(id, 'mock')
      return { status: 'succeeded' }
    })).status,
    'succeeded'
  )
})

test('parseDeviceRule and updateDeviceService support IP (sip) devices alongside MAC devices', () => {
  const ip = '192.168.1.42'
  assert.deepEqual(parseDeviceRule(`sip('${ip}')`), { ip, tags: [], geoips: [] })
  assert.deepEqual(parseDeviceRule(`sip(${ip}) && domain(geosite:netflix)`), {
    ip,
    tags: ['netflix'],
    geoips: [],
  })
  assert.deepEqual(parseDeviceRule(`sip('${ip}') && dip(geoip:telegram)`), {
    ip,
    tags: [],
    geoips: ['telegram'],
  })
  assert.equal(parseDeviceRule(`sip('999.1.1.1')`), null)
  assert.equal(matchesScenario(`sip('${ip}') && domain(geosite:netflix)`, scenario), false)

  let rules = [rule('', 'direct')]
  rules = updateDeviceService(rules, ip, 'base', 'Proxy')
  rules = updateDeviceService(rules, `ip:${ip}`, 'netflix', 'G_TW')
  rules = updateDeviceService(rules, ip, 'telegram', 'G_SG')

  assert.deepEqual(
    rules.map((r) => [r.expr, r.outbound]),
    [
      [`mac('${mac}')`, 'direct'],
      [`sip('${ip}') && domain(geosite:telegram)`, 'G_SG'],
      [`sip('${ip}') && dip(geoip:telegram)`, 'G_SG'],
      [`sip('${ip}') && domain(geosite:netflix)`, 'G_TW'],
      [`sip('${ip}')`, 'Proxy'],
    ]
  )

  rules = updateDeviceService(rules, ip, 'telegram', 'none')
  assert.deepEqual(
    rules.map((r) => r.expr),
    [
      `mac('${mac}')`,
      `sip('${ip}') && domain(geosite:netflix)`,
      `sip('${ip}')`,
    ]
  )
})

test('resolveDeviceDisplayName heals legacy auto IP labels while preserving custom aliases', () => {
  assert.equal(isAutoDeviceIpLabel('设备 (192.168.0.67)'), true)
  assert.equal(isAutoDeviceIpLabel('客厅 Apple TV'), false)

  // Stale auto-generated IP label from before DHCP change heals to current live IP
  assert.deepEqual(
    resolveDeviceDisplayName({
      storedName: '设备 (192.168.0.67)',
      ip: '192.168.0.69',
      mac,
    }),
    { name: '192.168.0.69', isCustom: false }
  )

  // Real user alias survives DHCP changes
  assert.deepEqual(
    resolveDeviceDisplayName({
      storedName: '客厅 Apple TV',
      ip: '192.168.0.69',
      mac,
    }),
    { name: '客厅 Apple TV', isCustom: true }
  )

  // Offline MAC-only fallback
  assert.deepEqual(
    resolveDeviceDisplayName({ storedName: '', ip: '', mac }),
    { name: mac, isCustom: false }
  )
})

test('updateDeviceServiceBatch assigns and clears a full group atomically while keeping base last', () => {
  let rules = [rule('', 'direct')]
  rules = updateDeviceServiceBatch(rules, mac, ['openai', 'claude', 'gemini'], 'G_US')
  assert.equal(rules.length, 4)
  assert.equal(rules.at(-1).expr, `mac('${mac}')`)
  assert.equal(rules.at(-1).outbound, 'direct')
  assert.equal(rules.filter((r) => r.outbound === 'G_US').length, 3)

  rules = updateDeviceServiceBatch(rules, mac, ['openai', 'claude', 'gemini'], 'none')
  assert.deepEqual(rules, [rule('', 'direct')])
})

test('dedupeOutboundOptions eliminates duplicate proxy/direct entries', () => {
  const deduped = dedupeOutboundOptions([
    { value: 'none', label: '跟随全局分流' },
    { value: 'Proxy', label: '代理池' },
    { value: 'direct', label: '全部直连' },
    { value: 'Proxy', label: '代理池重复' },
    { value: 'direct', label: '直连重复' },
    { value: 'G_dmit', label: 'dmit' },
  ])
  assert.deepEqual(
    deduped.map((o) => o.value),
    ['none', 'Proxy', 'direct', 'G_dmit']
  )
})

test('dual-core protection rules (including private & UDP 443) stay pinned above device rules', () => {
  const liveDualCoreRules = [
    { expr: 'pname(oxidns)', outbound: 'direct', must: true },
    { expr: 'pname(nexttrace)', outbound: 'direct', must: true },
    { expr: 'dip(192.168.0.142)', outbound: 'direct', must: true },
    { expr: 'sip(192.168.0.0/24) && !sip(192.168.0.142) && dport(53)', outbound: 'direct', must: true },
    { expr: 'dip(geoip:private)', outbound: 'direct', must: true },
    { expr: 'domain(suffix:wwa.im, suffix:jinfei.org)', outbound: 'direct', must: true },
    { expr: 'l4proto(udp) && dport(443)', outbound: 'direct', must: true },
    { expr: 'domain(geosite:cn)', outbound: 'direct', must: false },
    { expr: 'dip(geoip:cn)', outbound: 'direct', must: false },
  ]

  for (const idx of [0, 1, 2, 3, 4, 6]) {
    assert.equal(isTopProtectionRule(liveDualCoreRules[idx]), true)
    assert.equal(isPreservedProtectionRule(liveDualCoreRules[idx]), true)
  }
  assert.equal(isTopProtectionRule(liveDualCoreRules[5]), false)
  assert.equal(isPreservedProtectionRule(liveDualCoreRules[5]), true)
  assert.equal(isPreservedProtectionRule(liveDualCoreRules[7]), false)

  const next = updateDeviceService(liveDualCoreRules, mac, 'base', 'Proxy')
  const devIdx = next.findIndex((r) => r.expr === `mac('${mac}')`)
  // All 6 top protection rules (oxidns, nexttrace, gw dip, LAN :53, geoip:private, udp/443) must be strictly above device rules!
  assert.equal(devIdx, 6)
  assert.equal(next[5].expr, 'l4proto(udp) && dport(443)')

  // Self-heals out-of-order rules where a device rule ended up above LAN :53 or UDP 443
  const disordered = [
    { expr: 'pname(oxidns)', outbound: 'direct', must: true },
    { expr: `mac('${mac}') && domain(geosite:xai)`, outbound: 'G_cao', must: true },
    { expr: 'sip(192.168.0.0/24) && !sip(192.168.0.142) && dport(53)', outbound: 'direct', must: true },
    { expr: 'l4proto(udp) && dport(443)', outbound: 'direct', must: true },
  ]
  const healed = enforceProtectionRuleOrder(disordered)
  assert.deepEqual(
    healed.map((r) => r.expr),
    [
      'pname(oxidns)',
      'sip(192.168.0.0/24) && !sip(192.168.0.142) && dport(53)',
      'l4proto(udp) && dport(443)',
      `mac('${mac}') && domain(geosite:xai)`,
    ]
  )
})

test('parseOutboundSpec, parseRoutingDae, and generateRoutingDae round-trip reject/reject(rst)/reject(icmp) cleanly', () => {
  for (const b of ['direct', 'block', 'reject', 'reject(rst)', 'reject(icmp)']) {
    assert.equal(BUILTIN_OUTBOUNDS.has(b), true)
  }
  assert.equal(isRejectOutbound('reject'), true)
  assert.equal(isRejectOutbound('REJECT(RST)'), true)
  assert.equal(isRejectOutbound('reject(icmp)'), true)
  assert.equal(isRejectOutbound('block'), false)
  assert.equal(isRejectOutbound('Proxy'), false)

  assert.equal(formatRejectOutboundLabel('reject'), '快速拒绝')
  assert.equal(formatRejectOutboundLabel('reject(rst)'), 'RST 拒绝')
  assert.equal(formatRejectOutboundLabel('reject(icmp)'), 'ICMP 拒绝')
  assert.equal(formatRejectOutboundLabel('block'), '')

  const cases = [
    ['reject', { outbound: 'reject', must: false }],
    ['reject(must)', { outbound: 'reject', must: true }],
    ['reject(rst)', { outbound: 'reject(rst)', must: false }],
    ['reject(rst, must)', { outbound: 'reject(rst)', must: true }],
    ['reject(must, rst)', { outbound: 'reject(rst)', must: true }],
    ['reject(rst)(must)', { outbound: 'reject(rst)', must: true }],
    ['reject(icmp)', { outbound: 'reject(icmp)', must: false }],
    ['reject(icmp, must)', { outbound: 'reject(icmp)', must: true }],
    ['reject(must, icmp)', { outbound: 'reject(icmp)', must: true }],
    ['reject(icmp)(must)', { outbound: 'reject(icmp)', must: true }],
    ['block(must)', { outbound: 'block', must: true }],
    ['G_HK(must)', { outbound: 'G_HK', must: true }],
  ]
  for (const [raw, expected] of cases) {
    assert.deepEqual(parseOutboundSpec(raw), expected, `failed for ${raw}`)
  }

  assert.equal(formatDaeOutboundTarget('reject', false), 'reject')
  assert.equal(formatDaeOutboundTarget('reject', true), 'reject(must)')
  assert.equal(formatDaeOutboundTarget('reject(rst)', false), 'reject(rst)')
  assert.equal(formatDaeOutboundTarget('reject(rst)', true), 'reject(rst)(must)')
  assert.equal(formatDaeOutboundTarget('reject(icmp)', false), 'reject(icmp)')
  assert.equal(formatDaeOutboundTarget('reject(icmp)', true), 'reject(icmp)(must)')

  const sampleDae = `# managed: dualcore routing
routing {
    pname(oxidns) -> direct(must)
    dport(853) -> reject(rst, must) # 阻断 DoT
    l4proto(udp) && dport(443) -> reject(icmp) # 阻断 QUIC 秒回退
    domain(geosite:category-ads-all) -> reject
    domain(geosite:malware) -> block(must)
    fallback: Proxy
}
`
  const parsed = parseRoutingDae(sampleDae)
  assert.equal(parsed.header, '# managed: dualcore routing')
  assert.equal(parsed.fallback, 'Proxy')
  assert.deepEqual(parsed.rules, [
    { expr: 'pname(oxidns)', outbound: 'direct', must: true },
    { expr: 'dport(853)', outbound: 'reject(rst)', must: true, comment: '# 阻断 DoT' },
    { expr: 'l4proto(udp) && dport(443)', outbound: 'reject(icmp)', must: false, comment: '# 阻断 QUIC 秒回退' },
    { expr: 'domain(geosite:category-ads-all)', outbound: 'reject', must: false },
    { expr: 'domain(geosite:malware)', outbound: 'block', must: true },
  ])

  const regenerated = generateRoutingDae(parsed.rules, parsed.fallback, parsed.header)
  assert.ok(regenerated.includes('dport(853) -> reject(rst)(must) # 阻断 DoT'))
  assert.ok(regenerated.includes('l4proto(udp) && dport(443) -> reject(icmp) # 阻断 QUIC 秒回退'))
  assert.ok(regenerated.includes('domain(geosite:category-ads-all) -> reject'))
  assert.ok(regenerated.includes('domain(geosite:malware) -> block(must)'))

  const reparsed = parseRoutingDae(regenerated)
  assert.deepEqual(reparsed, parsed)
})
