<script setup>
import { inject, computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import * as api from '../api/honk'
import * as sysApi from '../api/sys'
import {
  saveUiMeta,
  checkCoreUpdate,
  saveManifestUrl,
  uploadDebPackage,
  upgradeCore,
  exportFlitBackup,
  importFlitBackup,
  factoryReset,
} from '../api/updater'
import { upgradeState, isUpgrading, startUpgradeTracking } from '../upgradeTracker'
import {
  buildAutonomousFeatureRows,
  confirmOperation,
  formatAutopilotBadge,
} from '../settings'
import { useAuthStore, useDataStore } from '../store'
import { consoleTitle, setConsoleTitle } from '../theme'
import { validateNetworkInput, buildNewUiUrl, extractIpFromCidrOrIp } from '../networkConfig'
import OxiDnsAuditPanel from '../components/OxiDnsAuditPanel.vue'
import NetbirdDrawer from '../components/NetbirdDrawer.vue'

const router = useRouter()
const auth = useAuthStore()
const data = useDataStore()

const signOut = inject('signOut')

/* ===================== 顶部通知与加载态 ===================== */
const loading = ref(false)
const busyKey = ref('')
const msg = ref('')
const msgKind = ref('ok')
let msgTimer = null

function notify(text, kind = 'ok', durationMs = 3600) {
  if (msgTimer) clearTimeout(msgTimer)
  msg.value = text
  msgKind.value = kind
  if (kind === 'ok' && durationMs > 0) {
    msgTimer = setTimeout(() => {
      if (msg.value === text) msg.value = ''
    }, durationMs)
  }
}

/* ===================== 组件运行状态 + 纯功能开关 ===================== */
const compState = ref(null)
const runtimeInfo = ref(null)
const netbirdSummary = ref(null)
const netbirdOpen = ref(false)

const components = computed(() => compState.value?.components || [])
const toggles = computed(() => compState.value?.toggles || {})
const core7Info = computed(() => compState.value?.core7 || null)
const dnsMetrics = computed(() => compState.value?.metrics || null)
const dualCoreInfo = computed(() => compState.value?.dual_core || null)
const nftCounters = computed(() => compState.value?.nft_counters || null)
const kernelProfile = computed(() => compState.value?.kernel_profile || null)

const shortKernel = computed(() => {
  const rel = String(kernelProfile.value?.release || '').trim()
  if (!rel) return 'Linux'
  const idx = rel.indexOf('-')
  return idx > 0 ? rel.slice(0, idx) : rel
})

const logSources = computed(() => [
  { id: 'flitd', label: '全部日志' },
  { id: 'flit-core', label: '代理核心' },
  { id: 'oxidns', label: 'DNS' },
])

function isOxidnsBannerLine(line) {
  const idx = line.indexOf(']: ')
  const msg = idx >= 0 ? line.slice(idx + 3) : line
  const t = msg.trim()
  if (!t) return true
  if (/^\+=+\+$/.test(t)) return true
  if (/^\|[\s▒█▓░]*\|$/.test(t)) return true
  if (/^\|\s*(OxiDNS v[\d.]+|https:\/\/github\.com\/svenshi\/oxidns)\s*\|$/.test(t)) return true
  return false
}

const displayLogLines = computed(() => {
  const raw = logLines.value || []
  const filtered = raw.filter((l) => !isOxidnsBannerLine(String(l)))
  return filtered.length ? filtered : raw
})

function fmtCompact(n) {
  const v = Number(n || 0)
  if (!Number.isFinite(v) || v <= 0) return '0'
  if (v >= 1e8) return (v / 1e8).toFixed(1) + '亿'
  if (v >= 1e4) return (v / 1e4).toFixed(1) + '万'
  return Math.round(v).toLocaleString('en-US')
}

function fmtBytesCompact(b) {
  const v = Number(b || 0)
  if (!Number.isFinite(v) || v <= 0) return '0 B'
  if (v >= 1024 ** 3) return (v / 1024 ** 3).toFixed(1) + ' GB'
  if (v >= 1024 ** 2) return (v / 1024 ** 2).toFixed(1) + ' MB'
  if (v >= 1024) return (v / 1024).toFixed(1) + ' KB'
  return `${Math.round(v)} B`
}

const componentMap = computed(() => {
  const map = {}
  for (const c of components.value) {
    if (c?.id) map[c.id] = c
  }
  return map
})

const unhealthyComponents = computed(() =>
  components.value.filter((c) => c?.status === 'warn' || c?.status === 'bad')
)

function extractMB(text) {
  const m = /(\d+(?:\.\d+)?)\s*MB/i.exec(String(text || ''))
  return m ? `${m[1]} MB` : ''
}

const effectivenessCards = computed(() => {
  const m = dnsMetrics.value
  const dc = dualCoreInfo.value
  const c7 = core7Info.value
  const nft = nftCounters.value
  const cm = componentMap.value
  if (!m && !c7 && !dc && !components.value.length) return []

  const qTotal = Number(m?.query_total || m?.total_lookups || 0)
  const hitRate = Number(m?.hit_rate_pct || 0)
  const l1Hits = Number(c7?.dns_l1_hits || 0) + Number(c7?.netkit_dns_l1_replies || 0)
  const rawAvgLat = m?.avg_latency_ms
  const avgLatText =
    rawAvgLat === null || rawAvgLat === undefined || !Number.isFinite(Number(rawAvgLat))
      ? '待采样'
      : `${Number(rawAvgLat).toFixed(1)}ms`

  const cnFwd = Number(m?.forward_cn_queries || 0)
  const remoteFwd = Number(m?.forward_remote_queries || 0)
  const fwdTotal = cnFwd + remoteFwd
  const cnPct = fwdTotal > 0 ? Math.round((cnFwd / fwdTotal) * 1000) / 10 : 0
  const rescues = Number(m?.cn_guard_rescues || 0)
  const checks = Number(m?.cn_guard_checks || 0)
  const cnGuardOn = toggles.value?.cn_ip_guard === true

  const learned = Number(dc?.learned_cn_count || 0)
  const projActive = Number(dc?.projection_bridge?.active_ips ?? dc?.projection_bridge?.injected_ips ?? 0)
  const projReqs = Number(dc?.projection_bridge?.requests || 0)
  const projErrs = Number(dc?.projection_bridge?.errors || 0)

  const directCnt = Number(c7?.cgroup_direct_bypasses || 0)
  const proxyCnt = Number(c7?.cgroup_proxy_redirects || 0) + Number(c7?.lan_tproxy_marks || 0)
  const flowTotal = directCnt + proxyCnt
  const directPct = flowTotal > 0 ? Math.round((directCnt / flowTotal) * 1000) / 10 : 100
  const quicPkts =
    Number(c7?.quic_icmp_rejects || 0) + Number(c7?.nf_quic_drops || 0) ||
    Number(nft?.quic_reject_packets || 0)
  const qosHiPkts = Number(c7?.egress_qos_hi_pkts || 0)

  const coreMem = extractMB(cm['honk-core']?.summary)
  const dnsMem = extractMB(cm['honk-oxidns']?.summary)

  return [
    {
      id: 'core7-eff',
      status: cm['honk-core']?.status || (c7?.active ? 'ok' : 'off'),
      title: c7?.active ? `flit-core ${shortKernel.value} 数据面` : '代理数据面',
      badge: c7?.active ? (flowTotal > 0 ? `直通 ${directPct.toFixed(0)}%` : '就绪') : (cm['honk-core']?.summary || '运行中'),
      badgeCls: (cm['honk-core']?.status || 'ok') === 'ok' ? 'ok' : '',
      barPct: c7?.active ? Math.min(100, Math.max(0, directPct)) : 100,
      barTone: 'split',
      line1: c7?.active
        ? `直通 ${fmtCompact(directCnt)} · 代理 ${fmtCompact(proxyCnt)} · CN LPM ${fmtCompact(c7.cn_lpm_hits)}${coreMem ? ' · ' + coreMem : ''}`
        : (cm['honk-core']?.detail || '经典数据面运行中'),
      line2:
        quicPkts > 0 || qosHiPkts > 0
          ? `eBPF QUIC 阻断 ${fmtCompact(quicPkts)} · QoS 高优 ${fmtCompact(qosHiPkts)} · BBR+CAKE`
          : `零 iptables (cgroup/TCX/sk_lookup) · BBR+CAKE`,
    },
    {
      id: 'dns-hit',
      status: cm['honk-oxidns']?.status || 'ok',
      title: c7?.active ? 'OxiDNS + L1 缓存' : 'OxiDNS 缓存命中',
      badge: qTotal > 0 ? `命中 ${hitRate.toFixed(1)}%` : '待采样',
      badgeCls: hitRate >= 80 ? 'ok' : '',
      barPct: Math.min(100, Math.max(0, hitRate)),
      barTone: 'ok',
      line1: `总查 ${fmtCompact(qTotal)} · 缓存 ${fmtCompact(m?.main_entries || 0)} 条 · 均耗 ${avgLatText}${dnsMem ? ' · ' + dnsMem : ''}`,
      line2: `L1 内核直回 ${fmtCompact(l1Hits)} · :53 接管生效 · 静默预热 ${fmtCompact(m?.cache_lazy_refreshes || 0)}`,
    },
    {
      id: 'cn-guard',
      status: cm['rules-data']?.status || 'ok',
      title: 'CN-IP 防污染分流',
      badge: fwdTotal > 0 ? `国内 ${cnPct.toFixed(0)}%` : '守护中',
      badgeCls: 'ok',
      barPct: fwdTotal > 0 ? Math.min(100, Math.max(0, cnPct)) : 100,
      barTone: 'split',
      line1: `国内直析 ${fmtCompact(cnFwd)} 次 · 海外防污染 DoH ${fmtCompact(remoteFwd)} 次`,
      line2: `CN-IP 校验 ${fmtCompact(checks)} 次 · 兜底纠偏 ${fmtCompact(rescues)} 次 · ${cnGuardOn ? '未知域先走 DoH' : '已关闭防护'}`,
    },
    {
      id: 'self-learn',
      status: cm['ebpf-projection']?.status || 'ok',
      title: '自学习与零拷贝投影',
      badge: `${fmtCompact(learned)} 域名`,
      badgeCls: 'accent',
      barPct: Math.min(100, Math.max(12, Math.min(learned, 200) / 2)),
      barTone: 'accent',
      line1: `自学习直连 ${fmtCompact(learned)} 域 · bpf_arena 活跃 ${fmtCompact(projActive)} IP`,
      line2: `Arena 命中 ${fmtCompact(c7?.proj_hits || 0)} 次 · 推送 ${fmtCompact(projReqs)} 次 · ${projErrs} 错误`,
    },
  ]
})

const overallAlertBadge = computed(() => {
  const s = compState.value
  if (!s || s.overall === 'ok') return null
  if (s.overall === 'warn') return { cls: 'warn', text: `部分关注 ${s.healthy_count}/${s.active_count || s.total_count}` }
  return { cls: 'bad', text: `存在异常 ${s.healthy_count}/${s.active_count || s.total_count}` }
})

const lifecycleState = computed(() => runtimeInfo.value?.lifecycle?.state || data.lifecycleState || 'running')
const proxyRunning = computed(() => String(lifecycleState.value).toLowerCase() !== 'suspended')
const autopilotBadge = computed(() => formatAutopilotBadge(compState.value?.autopilot))

const featureRows = computed(() =>
  buildAutonomousFeatureRows({
    proxyRunning: proxyRunning.value,
    toggles: toggles.value,
  })
)

/* ---- 功能偏好内联详情：去广告规则/订阅/拦截记录 & CDN 边缘优选记录 ---- */
const prefPanel = ref('') // '' | 'adblock' | 'ip_selector'
const prefLoading = ref(false)
const adblockSubs = ref([])
const newSubName = ref('')
const newSubUrl = ref('')
const adblockBlockedRecords = ref([])
const adblockTopBlocked = ref([])
const ipSelectorRecords = ref([])
const ipSelectorTopDomains = ref([])

function featureMetaText(key) {
  const m = dnsMetrics.value
  const dc = dualCoreInfo.value
  const c7 = core7Info.value
  if (key === 'proxy_engine') {
    if (c7?.active) {
      return `主出口 ${c7.active_node || '-'} · 活跃 ${c7.active_conns || 0} 连接`
    }
    return ''
  }
  if (key === 'adblock') {
    const subCnt = Number(dc?.adblock_sub_enabled || 0)
    const subRules = Number(dc?.adblock_sub_rules || 0)
    const customCnt = Number(dc?.adguard_custom_count || 0)
    const hits = Number(m?.adblock_hits || 0)
    if (subCnt > 0) {
      return `OxiDNS 订阅 ${subCnt} 源 (${fmtCompact(subRules)} 条) + geosite:ads · 已拦 ${fmtCompact(hits)} 次`
    }
    return `geosite:ads · 自定义 ${customCnt} 条 · 已拦 ${fmtCompact(hits)} 次`
  }
  if (key === 'ip_selector') {
    const sel = Number(m?.ip_selector_selected || 0)
    const avg = Number(m?.ip_selector_avg_probe_ms || 0)
    const cached = Number(m?.ip_selector_cache_entries || 0)
    return `TCP:443 · 已优选 ${fmtCompact(sel)} 次 · 均耗 ${avg.toFixed(1)}ms · 缓存 ${cached} 项`
  }
  return ''
}

function fmtShortTime(tsMs) {
  const n = Number(tsMs || 0)
  if (!n) return '—'
  const d = new Date(n)
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  const ss = String(d.getSeconds()).padStart(2, '0')
  return `${hh}:${mm}:${ss}`
}

function fmtIsoDateShort(iso) {
  if (!iso) return '未拉取'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const mm = String(d.getMonth() + 1).padStart(2, '0')
  const dd = String(d.getDate()).padStart(2, '0')
  const hh = String(d.getHours()).padStart(2, '0')
  const mi = String(d.getMinutes()).padStart(2, '0')
  return `${mm}-${dd} ${hh}:${mi}`
}

async function loadPrefPanel(kind) {
  prefLoading.value = true
  try {
    if (kind === 'adblock') {
      const [rulesRes, auditRes] = await Promise.all([
        sysApi.getSysDnsEngineRules().catch(() => null),
        sysApi.getSysDnsEngineAudit({ status: 'blocked', limit: 25, hours: 24 }).catch(() => null),
      ])
      if (rulesRes) {
        adguardText.value = rulesRes.adguard_custom || ''
        allowText.value = rulesRes.custom_allow || ''
        adblockSubs.value = Array.isArray(rulesRes.subscriptions) ? rulesRes.subscriptions : []
      }
      adblockBlockedRecords.value = Array.isArray(auditRes?.records) ? auditRes.records : []
      adblockTopBlocked.value = Array.isArray(auditRes?.summary?.top_blocked) ? auditRes.summary.top_blocked : []
    } else if (kind === 'ip_selector') {
      const auditRes = await sysApi.getSysDnsEngineAudit({ status: 'ip_selector', limit: 35, hours: 24 }).catch(() => null)
      ipSelectorRecords.value = Array.isArray(auditRes?.records) ? auditRes.records : []
      ipSelectorTopDomains.value = Array.isArray(auditRes?.summary?.top_ip_selected) ? auditRes.summary.top_ip_selected : []
    }
  } finally {
    prefLoading.value = false
  }
}

async function saveSubList(nextList) {
  if (busyKey.value) return
  busyKey.value = 'adblock_subs'
  try {
    const payload = nextList.map((s) => ({
      id: s.id || '',
      name: s.name || '',
      url: s.url || '',
      enabled: Boolean(s.enabled),
    }))
    const res = await sysApi.saveSysDnsAdblockSubscriptions(payload)
    if (Array.isArray(res?.subscriptions)) adblockSubs.value = res.subscriptions
    notify(res?.message || 'OxiDNS 去广告订阅已更新')
    await loadStatus()
  } catch (e) {
    notify('保存 OxiDNS 规则订阅失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function toggleSubEnabled(sub) {
  const next = adblockSubs.value.map((s) => (s.id === sub.id ? { ...s, enabled: !s.enabled } : s))
  await saveSubList(next)
}

async function addAdblockSub() {
  const url = String(newSubUrl.value || '').trim()
  if (!/^https?:\/\//i.test(url)) {
    notify('请输入以 http:// 或 https:// 开头的 AdGuard 规则订阅地址', 'warn', 4000)
    return
  }
  const name = String(newSubName.value || '').trim() || url.replace(/^https?:\/\//i, '').split('/')[0]
  const id = name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 24) || `custom_${Date.now().toString(36)}`
  const next = [...adblockSubs.value, { id, name, url, enabled: true }]
  newSubName.value = ''
  newSubUrl.value = ''
  await saveSubList(next)
}

async function removeAdblockSub(sub) {
  if (!confirm(`确认移除规则订阅「${sub.name}」？`)) return
  const next = adblockSubs.value.filter((s) => s.id !== sub.id)
  await saveSubList(next)
}

async function refreshAdblockSubsNow() {
  if (busyKey.value) return
  busyKey.value = 'adblock_subs_refresh'
  try {
    const res = await sysApi.refreshSysDnsAdblockSubscriptions()
    if (Array.isArray(res?.subscriptions)) adblockSubs.value = res.subscriptions
    notify(res?.message || 'OxiDNS 已完成规则拉取与热重载')
    await loadStatus()
  } catch (e) {
    notify('拉取更新失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function togglePrefPanel(kind) {
  if (prefPanel.value === kind) {
    prefPanel.value = ''
    return
  }
  prefPanel.value = kind
  await loadPrefPanel(kind)
}

async function quickAllowDomain(domain) {
  const host = String(domain || '').trim().toLowerCase()
  if (!host || busyKey.value) return
  const line = `domain:${host}`
  const existing = String(allowText.value || '')
  const hasLine = existing.split(/\r?\n/).some((l) => l.trim().toLowerCase() === line)
  if (hasLine) {
    notify(`${host} 已在白名单中`)
    return
  }
  allowText.value = existing.trim() ? `${existing.trimEnd()}\n${line}\n` : `${line}\n`
  await saveCustomRules()
  await loadStatus()
  await loadPrefPanel('adblock')
}

async function loadStatus() {
  loading.value = true
  try {
    const [comp, rt, nb] = await Promise.all([
      sysApi.getSysComponents().catch(() => null),
      api.runtime().catch(() => null),
      sysApi.getSysNetbird().catch(() => null),
    ])
    if (comp) {
      compState.value = comp
    }
    if (rt) {
      runtimeInfo.value = rt
      data.runtime = rt
    }
    if (nb) {
      netbirdSummary.value = nb
      if (nb.connected && !netbirdOpen.value) {
        netbirdOpen.value = true
      }
    }
  } finally {
    loading.value = false
  }
}

function onNetbirdChanged(_action, res) {
  if (res) netbirdSummary.value = res
  loadStatus()
}

async function onToggleFeature(row, nextVal) {
  if (busyKey.value) return
  if (row.key === 'proxy_engine') {
    if (!nextVal && !confirm('确认暂停代理数据面？暂停期间所有设备流量将直接直连。')) return
    busyKey.value = 'toggle_proxy_engine'
    try {
      if (nextVal) {
        await data.resumeEngine()
        notify('代理数据面已恢复运行')
      } else {
        await data.suspendEngine()
        notify('代理数据面已暂停（流量直连）')
      }
      await loadStatus()
    } catch (e) {
      notify('切换代理状态失败：' + (e.message || '未知错误'), 'bad', 0)
    } finally {
      busyKey.value = ''
    }
    return
  }

  busyKey.value = 'toggle_' + row.key
  try {
    const res = await sysApi.toggleSysComponent(row.key, nextVal)
    if (res?.components) compState.value = res.components
    notify(res?.message || `已${nextVal ? '开启' : '关闭'}「${row.title}」`)
  } catch (e) {
    notify(`切换「${row.title}」失败：` + (e.message || '未知错误'), 'bad', 0)
    await loadStatus()
  } finally {
    busyKey.value = ''
  }
}

async function onRepairComponent(item) {
  if (!item?.repair_action || busyKey.value) return
  busyKey.value = 'repair_' + item.id
  try {
    const res = await sysApi.repairSysComponent(item.repair_action)
    if (res?.components) compState.value = res.components
    notify(res?.message || `已完成「${item.name}」恢复`)
  } catch (e) {
    notify(`修复「${item.name}」失败：` + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function doUpdateAllRules() {
  if (busyKey.value) return
  busyKey.value = 'update_rules'
  try {
    const [cnRes, geoOp] = await Promise.allSettled([
      sysApi.updateSysDnsEngineCnIp(),
      api.updateGeodata(),
    ])
    if (geoOp.status === 'fulfilled' && geoOp.value) {
      await confirmOperation(api, geoOp.value).catch(() => null)
    }
    const parts = []
    if (cnRes.status === 'fulfilled' && cnRes.value) {
      parts.push(`CN-IP ${cnRes.value.entry_count || ''} 段已更新`.trim())
    }
    if (geoOp.status === 'fulfilled') {
      parts.push('geosite / geoip 已同步')
    }
    notify(parts.length ? parts.join(' · ') : '规则库更新已执行')
    await loadStatus()
  } catch (e) {
    notify('规则库更新失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

/* ===================== 折叠运维区（默认收起，不干扰日常） ===================== */
const opsOpen = ref(false)
const opsTab = ref('maint') // 'maint' | 'audit' | 'logs'
const manifestEditOpen = ref(false)
const bakMode = ref('') // '' | 'export' | 'import' | 'reset'

// Firmware update & .flitbak encrypted backup state
const manifestUrlDraft = ref('')
const updateInfo = ref(null)
const bakPassphrase = ref('')
const bakIncludeAdmin = ref(false)
const bakImportPass = ref('')
const bakImportFile = ref(null)
const resetConfirmText = ref('')

const updateStatusLine = computed(() => {
  const info = updateInfo.value
  if (!info) return null
  if (info.error_message) {
    return { cls: 'bad', text: `检查失败：${info.error_message}` }
  }
  if (!info.manifest_url) {
    return { cls: 'warn', text: '未配置更新源，请先点击「更新源」设置' }
  }
  if (info.has_update) {
    return { cls: 'ok', text: `发现新版本 ${info.latest}，可点击「在线升级」` }
  }
  if (info.core_checked) {
    return { cls: 'muted', text: `已是最新版本（${info.current}）` }
  }
  return null
})

async function loadUpdateStatus({ silent = false } = {}) {
  if (!silent) {
    if (busyKey.value) return
    busyKey.value = 'update_check'
  }
  try {
    const info = await checkCoreUpdate()
    updateInfo.value = info
    if (typeof info?.manifest_url === 'string' && (!manifestEditOpen.value || !manifestUrlDraft.value)) {
      manifestUrlDraft.value = info.manifest_url
    }
    if (!silent) {
      if (!info?.manifest_url) {
        manifestEditOpen.value = true
        notify('未配置更新源地址，请先保存更新源', 'warn', 5000)
      } else if (info?.error_message) {
        notify('检查更新失败：' + info.error_message, 'bad', 0)
      } else if (info?.has_update) {
        notify(`发现新版本 ${info.latest}（当前 ${info.current || ''}）`)
      } else {
        notify(`当前已是最新版本（${info?.current || ''}）`)
      }
    }
  } catch (e) {
    if (!silent) {
      notify('检查更新失败：' + (e.message || '未知错误'), 'bad', 0)
    }
  } finally {
    if (!silent && busyKey.value === 'update_check') {
      busyKey.value = ''
    }
  }
}

async function onSaveManifestUrl() {
  if (busyKey.value) return
  busyKey.value = 'manifest_save'
  try {
    const res = await saveManifestUrl(manifestUrlDraft.value)
    manifestUrlDraft.value = res?.manifest_url || ''
    notify('更新源地址已保存')
    await loadUpdateStatus({ silent: true })
  } catch (e) {
    notify('保存更新源失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function onUpgradeFromManifest() {
  if (busyKey.value || isUpgrading.value) return
  busyKey.value = 'core_upgrade'
  try {
    const res = await upgradeCore()
    startUpgradeTracking({
      jobId: res?.job_id || '',
      source: 'online',
      beforeVersion: updateInfo.value?.current || '',
      targetVersion: res?.version || updateInfo.value?.latest || '',
    })
  } catch (e) {
    notify('在线升级失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function onUploadDeb(ev) {
  const file = ev.target?.files?.[0]
  if (ev.target) ev.target.value = ''
  if (!file || busyKey.value || isUpgrading.value) return
  busyKey.value = 'deb_upload'
  try {
    const res = await uploadDebPackage(file)
    startUpgradeTracking({
      jobId: res?.job_id || '',
      source: 'upload',
      beforeVersion: updateInfo.value?.current || '',
      targetVersion: res?.version || '',
    })
  } catch (e) {
    notify('离线升级失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

watch(
  () => upgradeState.status,
  (st) => {
    if (st === 'done') {
      loadUpdateStatus({ silent: true })
    }
  }
)

async function onExportFlitbak() {
  if (busyKey.value) return
  if (bakPassphrase.value.length < 6) {
    notify('备份口令至少 6 位', 'bad', 0)
    return
  }
  busyKey.value = 'bak_export'
  try {
    const res = await exportFlitBackup({
      passphrase: bakPassphrase.value,
      includeAdminDb: bakIncludeAdmin.value,
    })
    notify(`已导出加密备份：${res.filename}`)
  } catch (e) {
    notify('导出加密备份失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

function onPickBakFile(ev) {
  bakImportFile.value = ev.target?.files?.[0] || null
}

async function onImportFlitbak() {
  if (busyKey.value) return
  if (!bakImportFile.value || !bakImportPass.value) {
    notify('请选择 .flitbak 文件并输入解密口令', 'bad', 0)
    return
  }
  busyKey.value = 'bak_import'
  try {
    const res = await importFlitBackup({
      file: bakImportFile.value,
      passphrase: bakImportPass.value,
    })
    const o = res?.outcome || {}
    notify(`恢复完成：配置 ${o.vault_files_restored || 0} 项，面板状态 ${o.panel_files_restored || 0} 项`)
    bakImportPass.value = ''
  } catch (e) {
    notify('恢复加密备份失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function onFactoryReset() {
  if (busyKey.value) return
  if (resetConfirmText.value.trim() !== 'RESET') {
    notify('请先输入 RESET 确认恢复出厂设置', 'bad', 0)
    return
  }
  busyKey.value = 'factory_reset'
  try {
    await factoryReset('RESET')
    notify('已恢复出厂设置，请重新初始化网关')
    resetConfirmText.value = ''
    signOut?.()
  } catch (e) {
    notify('恢复出厂失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

const titleDraft = ref(consoleTitle.value)
async function saveTitle() {
  if (busyKey.value) return
  busyKey.value = 'title'
  try {
    const saved = await saveUiMeta(titleDraft.value.trim())
    setConsoleTitle(saved?.console_title || titleDraft.value.trim())
    notify('控制台名称已保存')
  } catch (e) {
    notify('保存名称失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function doQuickOp(action) {
  if (busyKey.value) return
  if (action === 'restart_honk' && !confirm('确认重启 flit-core？OxiDNS :53 不受影响，代理连接将短暂重连数秒。')) return
  busyKey.value = 'op_' + action
  try {
    if (action === 'reload') {
      const op = await api.reloadConfig()
      await confirmOperation(api, op)
      notify('网关配置已热重载')
    } else if (action === 'restart_honk') {
      await sysApi.runSysService('restart')
      notify('flit-core 已重启完成')
    } else if (action === 'flush_dns') {
      await sysApi.flushSysDnsEngineCache()
      notify('OxiDNS 持久化缓存已清理')
    }
    await loadStatus()
  } catch (e) {
    notify('运维操作失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

/* ---- 本机管理 IP（60s 安全确认防失联） ---- */
const netStatus = ref(null)
const netAddr = ref('')
const netGw = ref('')
const netPending = ref(null)
const netRemainSec = ref(0)
const netConfirmUrl = ref('')
const netConfirmNonce = ref('')
const netTouched = ref(false)
let netCountdown = null
let netRefreshTimer = null

const netValidation = computed(() => validateNetworkInput(netAddr.value, netGw.value))
const netSupported = computed(() => (netStatus.value ? Boolean(netStatus.value.supported) : true))
const netUnchanged = computed(() => {
  const st = netStatus.value
  if (!st || st.method !== 'static') return false
  return (
    netAddr.value.trim() === String(st.address || '').trim() &&
    netGw.value.trim() === String(st.gateway || '').trim()
  )
})
const netIpChangedInPending = computed(() => {
  const p = netPending.value
  if (!p) return false
  const prevIp = extractIpFromCidrOrIp(p.previous?.address || '')
  const nextIp = extractIpFromCidrOrIp(p.applied?.address || '')
  return Boolean(prevIp && nextIp && prevIp !== nextIp)
})
const canApplyNetwork = computed(() =>
  Boolean(!busyKey.value && netSupported.value && !netPending.value && netValidation.value.valid && !netUnchanged.value)
)

function clearNetTimer() {
  if (netCountdown) {
    clearInterval(netCountdown)
    netCountdown = null
  }
  if (netRefreshTimer) {
    clearTimeout(netRefreshTimer)
    netRefreshTimer = null
  }
}

function hydrateNetwork(st, { force = false } = {}) {
  if (!st || typeof st !== 'object') return
  if ('interface' in st || 'address' in st || 'supported' in st) {
    netStatus.value = st
  }
  const addrVal = String(st.address || st.runtime_address || '').trim()
  const gwVal = String(st.gateway || st.runtime_gateway || '').trim()
  if (addrVal && (force || !netTouched.value || !netAddr.value)) netAddr.value = addrVal
  if (gwVal && (force || !netTouched.value || !netGw.value)) netGw.value = gwVal

  const pending = st.pending || null
  netPending.value = pending
  if (pending) {
    const parsedDeadline = pending.deadline ? Date.parse(pending.deadline) : NaN
    const deadlineMs = Number.isFinite(parsedDeadline)
      ? parsedDeadline
      : Date.now() + Math.max(0, Number(pending.remaining_sec) || 120) * 1000
    clearNetTimer()
    const tick = () => {
      netRemainSec.value = Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000))
      if (netRemainSec.value <= 0) {
        clearNetTimer()
        netRefreshTimer = setTimeout(() => {
          loadNetwork({ force: true })
        }, 1200)
      }
    }
    tick()
    netCountdown = setInterval(tick, 1000)
  } else {
    clearNetTimer()
    netRemainSec.value = 0
    netConfirmUrl.value = ''
    netConfirmNonce.value = ''
  }
}

async function loadNetwork({ force = false } = {}) {
  try {
    const st = await sysApi.getSysNetwork()
    hydrateNetwork(st, { force })
    if (st?.pending) opsOpen.value = true
  } catch {
    // ignore
  }
}

async function applyNetwork() {
  if (!canApplyNetwork.value) return
  const addr = netAddr.value.trim()
  const gw = netGw.value.trim()
  if (!confirm(`确认将网关管理 IP 修改为 ${addr}（网关 ${gw}）？\n120 秒内未确认将自动回滚原地址。`)) return
  busyKey.value = 'net_apply'
  try {
    const res = await sysApi.applySysNetwork({
      interface: netStatus.value?.interface || '',
      address: addr,
      gateway: gw,
      dryRun: false,
    })
    hydrateNetwork(res)
    netConfirmNonce.value = res?.confirm_nonce || ''
    const appliedAddr = res?.pending?.applied?.address || addr
    const href = typeof window !== 'undefined' ? window.location.href : 'http://127.0.0.1:9528/ui/'
    netConfirmUrl.value =
      res?.confirm_url ||
      (appliedAddr ? buildNewUiUrl(href, appliedAddr, { nonce: res?.confirm_nonce || '' }) : '')
    if (!netIpChangedInPending.value) {
      notify('网关配置已临时生效，请点击下方「立即确认生效」保留（120 秒内未确认将自动回滚）')
    } else {
      notify('新管理 IP 已临时生效，请在 120 秒内访问新地址或点击确认保留')
    }
  } catch (e) {
    notify('应用管理 IP 失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function confirmNetwork() {
  if (busyKey.value) return
  busyKey.value = 'net_confirm'
  try {
    await sysApi.confirmSysNetwork(netConfirmNonce.value ? { nonce: netConfirmNonce.value } : {})
    netTouched.value = false
    netConfirmUrl.value = ''
    netConfirmNonce.value = ''
    netPending.value = null
    clearNetTimer()
    await loadNetwork({ force: true })
    notify('网关管理 IP / 网关已确认生效，自动回滚已取消')
  } catch (e) {
    notify('确认生效失败：' + (e.message || '未知错误'), 'bad', 0)
    await loadNetwork()
  } finally {
    busyKey.value = ''
  }
}

async function rollbackNetwork() {
  if (busyKey.value) return
  busyKey.value = 'net_rollback'
  try {
    await sysApi.rollbackSysNetwork()
    netTouched.value = false
    netConfirmUrl.value = ''
    netConfirmNonce.value = ''
    netPending.value = null
    clearNetTimer()
    await loadNetwork({ force: true })
    notify('已回滚至原管理 IP')
  } catch (e) {
    notify('回滚失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

/* ---- 按需查看：自定义拦截规则 / DNS 审计 / 运行日志 ---- */
const adguardText = ref('')
const allowText = ref('')
const logSource = ref('flitd')
const logLines = ref([])

async function selectOpsTab(tab) {
  opsTab.value = tab
  if (tab === 'logs' && !logLines.value.length) {
    await loadLogs()
  }
}

async function saveCustomRules() {
  if (busyKey.value) return
  busyKey.value = 'save_dns_rules'
  try {
    await sysApi.saveSysDnsEngineRules({
      adguard_custom: adguardText.value,
      custom_allow: allowText.value,
    })
    notify('自定义去广告 / 白名单规则已热重载生效')
  } catch (e) {
    notify('保存规则失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function loadLogs() {
  busyKey.value = 'logs'
  try {
    const res = await sysApi.getSystemLogs(logSource.value, 120)
    logLines.value = Array.isArray(res?.lines) ? res.lines : []
  } catch (e) {
    notify('读取日志失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

/* ---- 出口队列调度 (CAKE / core7_qdisc) ---- */
const qdiscStatus = ref(null)
const qdiscMode = ref('cake')
const qdiscIface = ref('')
const qdiscUpKbit = ref('')
const qdiscDownKbit = ref('')
const qdiscTouched = ref(false)

const qdiscStats = computed(() => qdiscStatus.value?.stats || null)

function hydrateQdisc(st, { force = false } = {}) {
  if (!st || typeof st !== 'object') return
  qdiscStatus.value = st
  if (force || !qdiscTouched.value) {
    qdiscMode.value = st.mode === 'core7_qdisc' ? 'core7_qdisc' : 'cake'
    qdiscIface.value = String(st.iface || '')
    qdiscUpKbit.value = st.upload_kbit != null ? String(st.upload_kbit) : ''
    qdiscDownKbit.value = st.download_kbit != null ? String(st.download_kbit) : ''
  }
}

async function loadQdisc({ force = false, silent = false } = {}) {
  try {
    const st = await sysApi.getSysQdisc()
    hydrateQdisc(st, { force })
  } catch (e) {
    if (!silent) {
      notify('读取队列状态失败：' + (e.message || '未知错误'), 'bad', 0)
    }
  }
}

async function applyQdisc() {
  if (busyKey.value) return
  if (
    qdiscMode.value === 'core7_qdisc' &&
    !confirm('core7_qdisc 为实验性内核队列模式，将在下发后执行 5 秒丢包探测，异常时自动回退至 CAKE。确认应用？')
  ) {
    return
  }
  busyKey.value = 'qdisc_apply'
  try {
    const res = await sysApi.applySysQdisc({
      mode: qdiscMode.value,
      iface: qdiscIface.value.trim(),
      upload_kbit: qdiscUpKbit.value === '' ? undefined : Number(qdiscUpKbit.value),
      download_kbit: qdiscDownKbit.value === '' ? undefined : Number(qdiscDownKbit.value),
    })
    qdiscTouched.value = false
    hydrateQdisc(res, { force: true })
    if (res?.fallback_error) {
      notify(`core7_qdisc 已自动回退至 CAKE：${res.fallback_error}`, 'warn', 6000)
    } else {
      notify(`队列调度已切换为 ${res?.mode === 'core7_qdisc' ? 'core7_qdisc' : 'CAKE'}`)
    }
  } catch (e) {
    notify('应用队列调度失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

/* ---- 转发拓扑模式 (single_arm / transit_pbr，120s 死人开关确认) ---- */
const TOPO_CREDS_KEY = 'flit.topology.pending'
const topoCurrent = ref(null)
const topoPending = ref(null)
const topoRemainSec = ref(0)
const topoTouched = ref(false)
const topoConfirmCreds = ref(null)
const topoForm = ref({
  mode: 'single_arm',
  ingress_if: '',
  ingress_ip: '',
  egress_if: '',
  egress_ip: '',
  upstream_router_ip: '',
  lan_subnets: '',
  egress_snat_direct: true,
  icmp_gate_on_unhealthy: false,
})
let topoCountdown = null
let topoRefreshTimer = null

const hasTopoConfirmCreds = computed(() => {
  const p = topoPending.value
  const c = topoConfirmCreds.value
  return Boolean(p && c && c.id === p.id && c.nonce && c.token)
})

function loadStoredTopoCreds() {
  try {
    if (typeof sessionStorage === 'undefined') return null
    const raw = sessionStorage.getItem(TOPO_CREDS_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (parsed && parsed.id && parsed.nonce && parsed.token) return parsed
  } catch {
    // ignore storage errors
  }
  return null
}

function saveStoredTopoCreds(creds) {
  topoConfirmCreds.value = creds
  try {
    if (typeof sessionStorage === 'undefined') return
    if (creds) sessionStorage.setItem(TOPO_CREDS_KEY, JSON.stringify(creds))
    else sessionStorage.removeItem(TOPO_CREDS_KEY)
  } catch {
    // ignore storage errors
  }
}

function clearTopoTimer() {
  if (topoCountdown) {
    clearInterval(topoCountdown)
    topoCountdown = null
  }
  if (topoRefreshTimer) {
    clearTimeout(topoRefreshTimer)
    topoRefreshTimer = null
  }
}

function hydrateTopology(res, { force = false } = {}) {
  if (!res || typeof res !== 'object') return
  const cfg = res.topology || null
  if (cfg) {
    topoCurrent.value = cfg
    if (force || !topoTouched.value) {
      topoForm.value = {
        mode: cfg.mode === 'transit_pbr' ? 'transit_pbr' : 'single_arm',
        ingress_if: String(cfg.ingress_if || ''),
        ingress_ip: String(cfg.ingress_ip || ''),
        egress_if: String(cfg.egress_if || ''),
        egress_ip: String(cfg.egress_ip || ''),
        upstream_router_ip: String(cfg.upstream_router_ip || ''),
        lan_subnets: Array.isArray(cfg.lan_subnets) ? cfg.lan_subnets.join(', ') : '',
        egress_snat_direct: cfg.egress_snat_direct !== false,
        icmp_gate_on_unhealthy: Boolean(cfg.icmp_gate_on_unhealthy),
      }
    }
  }
  const pending = res.pending || null
  topoPending.value = pending
  if (pending) {
    const stored = topoConfirmCreds.value || loadStoredTopoCreds()
    if (stored && stored.id === pending.id) {
      topoConfirmCreds.value = stored
    } else if (stored) {
      saveStoredTopoCreds(null)
    }
    const deadlineMs = Number(pending.deadline_epoch || 0) * 1000
    clearTopoTimer()
    const tick = () => {
      topoRemainSec.value = Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000))
      if (topoRemainSec.value <= 0) {
        clearTopoTimer()
        saveStoredTopoCreds(null)
        topoRefreshTimer = setTimeout(() => {
          loadTopology({ force: true })
        }, 1200)
      }
    }
    tick()
    if (topoRemainSec.value > 0) {
      topoCountdown = setInterval(tick, 1000)
    }
  } else {
    clearTopoTimer()
    topoRemainSec.value = 0
    saveStoredTopoCreds(null)
  }
}

async function loadTopology({ force = false } = {}) {
  try {
    const st = await sysApi.getSysTopology()
    hydrateTopology(st, { force })
    if (st?.pending) opsOpen.value = true
  } catch {
    // ignore when daemon control channel unavailable
  }
}

async function applyTopology() {
  if (busyKey.value || topoPending.value) return
  if (
    !confirm(
      `确认切换转发拓扑为 ${topoForm.value.mode === 'transit_pbr' ? 'transit_pbr（双口串接 PBR）' : 'single_arm（单臂）'}？\n120 秒内未确认将自动回滚原拓扑。`
    )
  ) {
    return
  }
  busyKey.value = 'topo_apply'
  try {
    const res = await sysApi.applySysTopology({
      mode: topoForm.value.mode,
      ingress_if: topoForm.value.ingress_if,
      ingress_ip: topoForm.value.ingress_ip,
      egress_if: topoForm.value.egress_if,
      egress_ip: topoForm.value.egress_ip,
      upstream_router_ip: topoForm.value.upstream_router_ip,
      lan_subnets: topoForm.value.mode === 'transit_pbr' ? topoForm.value.lan_subnets : [],
      egress_snat_direct: topoForm.value.egress_snat_direct,
      icmp_gate_on_unhealthy: topoForm.value.icmp_gate_on_unhealthy,
    })
    topoTouched.value = false
    if (res?.id && res?.nonce && res?.token) {
      saveStoredTopoCreds({
        id: res.id,
        nonce: res.nonce,
        token: res.token,
        deadline_epoch: res.deadline_epoch,
      })
    }
    hydrateTopology(
      {
        topology: res?.topology || topoCurrent.value,
        pending: res?.pending
          ? { id: res.id, deadline_epoch: res.deadline_epoch, target: res.topology }
          : null,
      },
      { force: true }
    )
    notify('拓扑配置已临时生效，请在 120 秒内确认保留（超时自动回滚）')
  } catch (e) {
    notify('应用拓扑配置失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busyKey.value = ''
  }
}

async function confirmTopology() {
  if (busyKey.value || !hasTopoConfirmCreds.value) return
  busyKey.value = 'topo_confirm'
  try {
    const c = topoConfirmCreds.value
    const res = await sysApi.confirmSysTopology({ id: c.id, nonce: c.nonce, token: c.token })
    if (res?.confirmed) {
      clearTopoTimer()
      saveStoredTopoCreds(null)
      topoPending.value = null
      topoRemainSec.value = 0
      topoTouched.value = false
      await loadTopology({ force: true })
      notify('转发拓扑已确认生效，自动回滚已取消')
    } else {
      notify('确认未生效，可能已超时或令牌不匹配', 'warn', 5000)
      await loadTopology({ force: true })
    }
  } catch (e) {
    notify('确认拓扑失败：' + (e.message || '未知错误'), 'bad', 0)
    await loadTopology()
  } finally {
    busyKey.value = ''
  }
}

function toggleOpsPanel() {
  opsOpen.value = !opsOpen.value
  if (opsOpen.value) {
    loadNetwork()
    loadQdisc({ silent: true })
    loadTopology()
    if (!updateInfo.value) {
      loadUpdateStatus({ silent: true })
    }
  }
}

onMounted(() => {
  loadStatus()
  loadNetwork()
  loadQdisc({ silent: true })
  loadTopology()
})

onBeforeUnmount(() => {
  clearNetTimer()
  clearTopoTimer()
  if (msgTimer) clearTimeout(msgTimer)
})
</script>

<template>
  <div class="st-shell">
    <!-- 顶部栏：极简无页签 -->
    <header class="st-header">
      <div class="st-head-left">
        <h1 class="st-title">系统设置</h1>
        <span v-if="overallAlertBadge" class="st-pill" :class="overallAlertBadge.cls">
          <i class="dot"></i>{{ overallAlertBadge.text }}
        </span>
      </div>

      <div class="st-head-right">
        <span class="st-pill st-autopilot-pill" :class="autopilotBadge.cls" :title="autopilotBadge.title">
          <i class="dot"></i>{{ autopilotBadge.text }}
        </span>
        <button type="button" class="st-btn" :disabled="loading" @click="loadStatus">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M20 11a8 8 0 1 0-2.3 5.7" />
            <path d="M20 5v6h-6" />
          </svg>
          <span>{{ loading ? '检测中…' : '刷新状态' }}</span>
        </button>
      </div>
    </header>

    <div v-if="msg" class="st-alert st-toast" :class="msgKind" role="status">{{ msg }}</div>

    <!-- 1. 核心组件与引擎实效（1 行 4 卡，零重复；底层组件仅异常时自动弹出修复条） -->
    <section class="st-card">
      <div class="st-card-head">
        <div>
          <h2 class="st-card-title">组件运行状态</h2>
        </div>
      </div>

      <div v-if="effectivenessCards.length" class="st-eff-grid">
        <div
          v-for="card in effectivenessCards"
          :key="card.id"
          class="st-eff-tile"
          :class="card.status"
        >
          <div class="st-eff-top">
            <span class="st-light" :class="card.status"></span>
            <span class="st-eff-title">{{ card.title }}</span>
            <span class="st-eff-val mono" :class="card.badgeCls">{{ card.badge }}</span>
          </div>
          <div class="st-eff-bar" :class="card.barTone">
            <span class="st-eff-fill" :style="{ width: card.barPct + '%' }"></span>
          </div>
          <div class="st-eff-line mono" :title="card.line1">{{ card.line1 }}</div>
          <div class="st-eff-line muted mono" :title="card.line2">{{ card.line2 }}</div>
        </div>
      </div>
      <div v-else class="st-empty">正在读取网关组件状态…</div>

      <!-- 底层子系统仅在出现异常（warn / bad）时显示修复条，正常状态保持零干扰 -->
      <div v-if="unhealthyComponents.length" class="st-issue-strip">
        <div
          v-for="item in unhealthyComponents"
          :key="item.id"
          class="st-issue-row"
          :class="item.status"
        >
          <span class="st-light" :class="item.status"></span>
          <span class="st-issue-name">{{ item.name }}</span>
          <span class="st-issue-msg mono">{{ item.summary }}{{ item.detail ? ' · ' + item.detail : '' }}</span>
          <button
            v-if="item.repair_action"
            type="button"
            class="st-repair-btn"
            :disabled="!!busyKey"
            @click="onRepairComponent(item)"
          >
            {{ busyKey === 'repair_' + item.id ? '修复中…' : '一键修复' }}
          </button>
        </div>
      </div>
    </section>

    <!-- 2. 偏好开关（收敛至 3 个用户偏好，其余双核与加速底座常驻全自动守护） -->
    <section class="st-card">
      <div class="st-card-head">
        <div>
          <h2 class="st-card-title">功能偏好</h2>
        </div>
      </div>

      <div class="st-toggle-grid">
        <div
          v-for="row in featureRows"
          :key="row.key"
          class="st-toggle-row"
          :class="{ disabled: row.disabled, active: prefPanel === row.key }"
        >
          <div class="st-toggle-meta">
            <div class="st-toggle-title-row">
              <span class="st-toggle-title">{{ row.title }}</span>
              <button
                v-if="row.key === 'adblock'"
                type="button"
                class="st-inline-btn"
                :class="{ active: prefPanel === 'adblock' }"
                @click="togglePrefPanel('adblock')"
              >
                {{ prefPanel === 'adblock' ? '收起规则' : '规则与记录' }}
              </button>
              <button
                v-else-if="row.key === 'ip_selector'"
                type="button"
                class="st-inline-btn"
                :class="{ active: prefPanel === 'ip_selector' }"
                @click="togglePrefPanel('ip_selector')"
              >
                {{ prefPanel === 'ip_selector' ? '收起优选' : '优选详情' }}
              </button>
            </div>
            <span class="st-toggle-desc">{{ row.desc }}</span>
            <span v-if="featureMetaText(row.key)" class="st-toggle-live mono">{{ featureMetaText(row.key) }}</span>
          </div>

          <button
            type="button"
            class="gw-switch"
            :class="{ on: row.checked }"
            role="switch"
            :aria-label="row.title"
            :aria-checked="row.checked"
            :disabled="row.disabled || !!busyKey"
            @click="onToggleFeature(row, !row.checked)"
          />
        </div>
      </div>

      <!-- 内联展开：去广告订阅 + 自定义规则 + 近期拦截记录 -->
      <div v-if="prefPanel === 'adblock'" class="st-pref-drawer">
        <div class="st-pref-head">
          <span class="st-field-lbl" style="font-weight: 600;">去广告规则与 24h 拦截记录</span>
          <div class="st-ops-acts">
            <button
              type="button"
              class="st-btn-sm primary"
              :disabled="!!busyKey || prefLoading"
              @click="refreshAdblockSubsNow"
            >
              {{ busyKey === 'adblock_subs_refresh' ? '拉取中…' : '立即拉取热更' }}
            </button>
            <button type="button" class="st-btn-sm" :disabled="prefLoading" @click="loadPrefPanel('adblock')">
              {{ prefLoading ? '加载中…' : '刷新' }}
            </button>
            <button type="button" class="st-btn-sm" @click="prefPanel = ''">收起</button>
          </div>
        </div>

        <!-- OxiDNS 原生远程 AdGuard 规则订阅表 -->
        <div class="st-pref-box" style="margin-bottom: 10px;">
          <div class="st-field-lbl" style="margin-bottom: 6px;">
            OxiDNS 远程 AdGuard 规则订阅（每 24h 自动拉取并 <code>reload_provider</code> 零中断热更新）
          </div>
          <div v-if="adblockSubs.length" class="st-sub-list">
            <div v-for="sub in adblockSubs" :key="sub.id" class="st-sub-row" :class="{ off: !sub.enabled }">
              <button
                type="button"
                class="gw-switch st-switch-sm"
                :class="{ on: sub.enabled }"
                role="switch"
                :aria-label="sub.name"
                :aria-checked="sub.enabled"
                :disabled="!!busyKey"
                @click="toggleSubEnabled(sub)"
              />
              <div class="st-sub-info">
                <div class="st-sub-name">{{ sub.name }}</div>
                <div class="st-sub-url mono" :title="sub.url">{{ sub.url }}</div>
              </div>
              <span class="st-net-chip mono">
                {{ sub.rule_count > 0 ? fmtCompact(sub.rule_count) + ' 条' : (sub.enabled ? '待拉取' : '未启用') }}
              </span>
              <span v-if="sub.size_bytes > 0" class="muted mono st-sub-meta">{{ fmtBytesCompact(sub.size_bytes) }}</span>
              <span class="muted mono st-sub-meta">{{ fmtIsoDateShort(sub.updated_at) }}</span>
              <button
                type="button"
                class="st-btn-sm danger"
                :disabled="!!busyKey"
                title="移除该订阅源"
                @click="removeAdblockSub(sub)"
              >
                移除
              </button>
            </div>
          </div>
          <div class="st-sub-add">
            <input v-model="newSubName" type="text" placeholder="规则名称（如 秋风广告规则）" :disabled="!!busyKey" />
            <input
              v-model="newSubUrl"
              type="url"
              class="mono"
              placeholder="AdGuard 规则订阅 URL（https://...）"
              :disabled="!!busyKey"
              @keyup.enter="addAdblockSub"
            />
            <button type="button" class="st-btn-sm primary" :disabled="!!busyKey" @click="addAdblockSub">
              {{ busyKey === 'adblock_subs' ? '同步中…' : '+ 添加订阅' }}
            </button>
          </div>
        </div>

        <div class="st-pref-cols">
          <div class="st-pref-box">
            <div class="st-rules-grid">
              <label class="st-field">
                <span class="st-field-lbl">自定义拦截 <code>adguard_custom.txt</code>（如 <code>||ads.example.com^</code>）</span>
                <textarea v-model="adguardText" class="mono" rows="5" spellcheck="false" />
              </label>
              <label class="st-field">
                <span class="st-field-lbl">白名单优先放行 <code>custom_allow.txt</code>（如 <code>domain:example.com</code>）</span>
                <textarea v-model="allowText" class="mono" rows="5" spellcheck="false" />
              </label>
            </div>
            <div class="st-diag-foot">
              <button
                type="button"
                class="st-btn-sm primary"
                :disabled="!!busyKey"
                @click="saveCustomRules().then(() => loadStatus())"
              >
                {{ busyKey === 'save_dns_rules' ? '热重载中…' : '保存并热重载' }}
              </button>
            </div>
          </div>

          <div class="st-pref-box">
            <div class="st-field-lbl" style="margin-bottom: 6px;">近期拦截广告（24h 实时审计）</div>
            <div v-if="adblockTopBlocked.length" class="st-pref-chips" style="margin-bottom: 8px;">
              <span v-for="t in adblockTopBlocked.slice(0, 6)" :key="t.name" class="st-net-chip mono">
                {{ t.name }} · {{ t.count }}
              </span>
            </div>
            <div v-if="adblockBlockedRecords.length" class="st-pref-list">
              <div v-for="rec in adblockBlockedRecords.slice(0, 12)" :key="rec.id" class="st-pref-item mono">
                <span class="st-pref-dom" :title="rec.domain">{{ rec.domain }}</span>
                <span class="muted">{{ rec.client_ip || 'local' }}</span>
                <span class="muted">{{ fmtShortTime(rec.ts_ms) }}</span>
                <button
                  type="button"
                  class="st-inline-btn"
                  :disabled="!!busyKey"
                  title="将该域名加入白名单放行"
                  @click="quickAllowDomain(rec.domain)"
                >
                  放行
                </button>
              </div>
            </div>
            <div v-else class="st-pref-empty">{{ prefLoading ? '正在读取拦截记录…' : '近 24 小时暂无广告拦截记录' }}</div>
          </div>
        </div>
      </div>

      <!-- 内联展开：国内 CDN 边缘优选记录 -->
      <div v-else-if="prefPanel === 'ip_selector'" class="st-pref-drawer">
        <div class="st-pref-head">
          <span class="st-field-lbl" style="font-weight: 600;">国内 CDN 边缘优选记录（24h）</span>
          <div class="st-ops-acts">
            <button type="button" class="st-btn-sm" :disabled="prefLoading" @click="loadPrefPanel('ip_selector')">
              {{ prefLoading ? '加载中…' : '刷新' }}
            </button>
            <button type="button" class="st-btn-sm" @click="prefPanel = ''">收起</button>
          </div>
        </div>

        <div v-if="ipSelectorTopDomains.length" class="st-pref-chips" style="margin-bottom: 8px;">
          <span v-for="t in ipSelectorTopDomains.slice(0, 8)" :key="t.name" class="st-net-chip mono">
            {{ t.name }} · {{ t.count }}次
          </span>
        </div>

        <div v-if="ipSelectorRecords.length" class="st-pref-list">
          <div v-for="rec in ipSelectorRecords.slice(0, 15)" :key="rec.id" class="st-pref-item mono">
            <span class="st-pref-dom" :title="rec.domain">{{ rec.domain }}</span>
            <span class="st-pref-ips" :title="(rec.answers || []).join(', ')">
              {{ (rec.answers && rec.answers.length) ? rec.answers.slice(0, 2).join(', ') : '—' }}
            </span>
            <span class="st-pref-ms">{{ rec.elapsed_ms }}ms</span>
            <span class="muted">{{ rec.client_ip || 'local' }}</span>
            <span class="muted">{{ fmtShortTime(rec.ts_ms) }}</span>
          </div>
        </div>
        <div v-else class="st-pref-empty">{{ prefLoading ? '正在读取 CDN 优选记录…' : '近 24 小时暂无国内 CDN 优选触发记录' }}</div>
      </div>
    </section>

    <!-- 3. NetBird 自建异地组网（含 wt0 Exit Node 联动与防回环） -->
    <section class="st-card ops-card">
      <button type="button" class="st-ops-trigger" :aria-expanded="netbirdOpen" @click="netbirdOpen = !netbirdOpen">
        <span>NetBird 自建组网</span>
        <span class="st-ops-hint">
          <template v-if="netbirdSummary?.connected">
            已接入 · {{ netbirdSummary.wt0_ip || 'wt0' }} · {{ netbirdSummary.peers_connected ?? 0 }}/{{ netbirdSummary.peers_total ?? 0 }} 节点在线
          </template>
          <template v-else-if="netbirdSummary?.installed">
            已安装 v{{ netbirdSummary.version || '—' }} · 待接入自建管理端
          </template>
          <template v-else>
            自建管理端接入 · 远程设备借道出海 (wt0) · 禁用 DNS 抢占 :53
          </template>
        </span>
        <span class="st-ops-arrow" :class="{ open: netbirdOpen }">▾</span>
      </button>

      <div v-if="netbirdOpen" class="st-ops-body">
        <NetbirdDrawer @changed="onNetbirdChanged" />
      </div>
    </section>

    <!-- 4. 折叠高级与系统维护（默认收起，3 个同风格极简标签页） -->
    <section class="st-card ops-card">
      <button type="button" class="st-ops-trigger" :aria-expanded="opsOpen" @click="toggleOpsPanel">
        <span>高级与系统维护</span>
        <span class="st-ops-hint">系统维护 · DNS 查询 · 运行日志</span>
        <span class="st-ops-arrow" :class="{ open: opsOpen }">▾</span>
      </button>

      <div v-if="opsOpen" class="st-ops-body">
        <div class="st-ops-tabs" role="tablist" aria-label="高级维护分类">
          <button
            type="button"
            role="tab"
            class="st-ops-tab"
            :class="{ active: opsTab === 'maint' }"
            :aria-selected="opsTab === 'maint'"
            @click="selectOpsTab('maint')"
          >
            系统维护
          </button>
          <button
            type="button"
            role="tab"
            class="st-ops-tab"
            :class="{ active: opsTab === 'audit' }"
            :aria-selected="opsTab === 'audit'"
            @click="selectOpsTab('audit')"
          >
            DNS 查询
          </button>
          <button
            type="button"
            role="tab"
            class="st-ops-tab"
            :class="{ active: opsTab === 'logs' }"
            :aria-selected="opsTab === 'logs'"
            @click="selectOpsTab('logs')"
          >
            运行日志
          </button>
        </div>

        <!-- Tab 1: 系统维护 -->
        <div v-show="opsTab === 'maint'" class="st-ops-pane" role="tabpanel">
          <div class="st-ops-row">
            <div class="st-ops-lbl">快捷维护</div>
            <div class="st-ops-acts">
              <button type="button" class="st-btn-sm" :disabled="!!busyKey" @click="doUpdateAllRules">
                {{ busyKey === 'update_rules' ? '更新中…' : '立即更新规则库' }}
              </button>
              <button type="button" class="st-btn-sm" :disabled="!!busyKey" @click="doQuickOp('reload')">热重载配置</button>
              <button type="button" class="st-btn-sm" :disabled="!!busyKey" @click="doQuickOp('restart_honk')">重启代理核心</button>
              <button type="button" class="st-btn-sm" :disabled="!!busyKey" @click="doQuickOp('flush_dns')">清理 DNS 缓存</button>
            </div>
          </div>

          <div class="st-ops-row">
            <div class="st-ops-lbl">控制台名称</div>
            <div class="st-ops-inline">
              <input v-model="titleDraft" maxlength="32" placeholder="FeiOrg 控制台" />
              <button type="button" class="st-btn-sm primary" :disabled="!!busyKey" @click="saveTitle">保存</button>
            </div>
          </div>

          <div class="st-ops-row">
            <div class="st-ops-lbl">
              网关管理 IP
              <span v-if="netStatus?.interface" class="mono muted">({{ netStatus.interface }})</span>
              <span v-if="netStatus?.method" class="st-net-chip mono">{{ netStatus.method }}</span>
            </div>
            <div class="st-net-grid">
              <input
                v-model="netAddr"
                class="mono"
                placeholder="本机 IP/掩码，如 192.0.2.10/24"
                :disabled="!!busyKey || !netSupported || !!netPending"
                @input="netTouched = true"
              />
              <input
                v-model="netGw"
                class="mono"
                placeholder="上级网关，如 192.0.2.1"
                :disabled="!!busyKey || !netSupported || !!netPending"
                @input="netTouched = true"
              />
              <button type="button" class="st-btn-sm primary" :disabled="!canApplyNetwork" @click="applyNetwork">
                {{ busyKey === 'net_apply' ? '应用中…' : '安全修改 IP' }}
              </button>
            </div>
            <div v-if="!netSupported && netStatus?.reason" class="st-warn-text">
              {{ netStatus.reason }}
            </div>
            <div v-else-if="(netAddr || netGw) && !netValidation.valid" class="st-warn-text">
              {{ netValidation.addressError || netValidation.gatewayError }}
            </div>
            <div v-if="netPending" class="st-alert warn" style="margin-top: 8px;">
              <div>
                变更：<span class="mono">{{ netPending.previous?.address }}</span>（网关 <span class="mono">{{ netPending.previous?.gateway }}</span>）→
                <span class="mono">{{ netPending.applied?.address }}</span>（网关 <span class="mono">{{ netPending.applied?.gateway }}</span>），
                剩余确认时间 <b>{{ netRemainSec }}s</b>（超时自动回滚）
              </div>
              <div class="st-ops-acts" style="margin-top: 6px;">
                <button
                  v-if="!netIpChangedInPending"
                  type="button"
                  class="st-btn-sm primary"
                  :disabled="!!busyKey"
                  @click="confirmNetwork"
                >
                  {{ busyKey === 'net_confirm' ? '确认中…' : '立即确认生效' }}
                </button>
                <template v-else>
                  <a v-if="netConfirmUrl" :href="netConfirmUrl" class="st-btn-sm primary">前往新地址确认</a>
                  <button
                    type="button"
                    class="st-btn-sm"
                    :disabled="!!busyKey"
                    @click="confirmNetwork"
                  >
                    {{ busyKey === 'net_confirm' ? '确认中…' : '当前页确认' }}
                  </button>
                </template>
                <button type="button" class="st-btn-sm danger" :disabled="!!busyKey" @click="rollbackNetwork">
                  {{ busyKey === 'net_rollback' ? '回滚中…' : '立即回滚' }}
                </button>
              </div>
            </div>
          </div>

          <div class="st-ops-row">
            <div class="st-ops-lbl">
              出口队列调度
              <span class="st-net-chip mono">{{ qdiscStatus?.mode === 'core7_qdisc' ? 'core7_qdisc' : 'CAKE' }}</span>
              <span v-if="qdiscStatus?.ingress_ifb_active" class="st-net-chip mono">IFB</span>
            </div>
            <div class="st-qdisc-grid">
              <select
                v-model="qdiscMode"
                class="st-select"
                aria-label="队列调度模式"
                :disabled="!!busyKey"
                @change="qdiscTouched = true"
              >
                <option value="cake">CAKE（默认）</option>
                <option value="core7_qdisc">core7_qdisc（5s 异常自动回退）</option>
              </select>
              <input
                v-model="qdiscIface"
                class="mono"
                placeholder="网卡（留空自动）"
                :disabled="!!busyKey"
                @input="qdiscTouched = true"
              />
              <input
                v-model="qdiscUpKbit"
                type="number"
                min="0"
                class="mono"
                placeholder="上行 kbit/s"
                :disabled="!!busyKey"
                @input="qdiscTouched = true"
              />
              <input
                v-model="qdiscDownKbit"
                type="number"
                min="0"
                class="mono"
                placeholder="下行 kbit/s"
                :disabled="!!busyKey"
                @input="qdiscTouched = true"
              />
              <button type="button" class="st-btn-sm primary" :disabled="!!busyKey" @click="applyQdisc">
                {{ busyKey === 'qdisc_apply' ? '探测中…' : '应用队列' }}
              </button>
              <button type="button" class="st-btn-sm" :disabled="!!busyKey" @click="loadQdisc({ force: true })">
                刷新
              </button>
            </div>
            <div v-if="qdiscStatus?.fallback_error" class="st-alert warn">
              已自动回退 CAKE：{{ qdiscStatus.fallback_error }}
            </div>
            <div class="st-ops-acts">
              <span class="st-net-chip mono">hi {{ qdiscStats ? `${qdiscStats.hi_enqueued} / drop ${qdiscStats.hi_dropped}` : '—' }}</span>
              <span class="st-net-chip mono">med {{ qdiscStats ? `${qdiscStats.med_enqueued} / drop ${qdiscStats.med_dropped}` : '—' }}</span>
              <span class="st-net-chip mono">lo {{ qdiscStats ? `${qdiscStats.lo_enqueued} / drop ${qdiscStats.lo_dropped}` : '—' }}</span>
              <span class="st-net-chip mono">rate {{ qdiscStats ? `${qdiscStats.rate_ns_per_byte} ns/B` : '—' }}</span>
            </div>
          </div>

          <div class="st-ops-row">
            <div class="st-ops-lbl">
              转发拓扑模式
              <span class="st-net-chip mono">{{ topoCurrent?.mode === 'transit_pbr' ? 'transit_pbr' : 'single_arm' }}</span>
            </div>
            <div class="st-ops-acts">
              <select
                v-model="topoForm.mode"
                class="st-select"
                aria-label="转发拓扑模式"
                :disabled="!!busyKey || !!topoPending"
                @change="topoTouched = true"
              >
                <option value="single_arm">single_arm（单臂默认）</option>
                <option value="transit_pbr">transit_pbr（双口串接 PBR）</option>
              </select>
              <label class="st-check-inline">
                <input
                  v-model="topoForm.egress_snat_direct"
                  type="checkbox"
                  :disabled="!!busyKey || !!topoPending"
                  @change="topoTouched = true"
                />
                <span>直连出口 SNAT</span>
              </label>
              <label class="st-check-inline">
                <input
                  v-model="topoForm.icmp_gate_on_unhealthy"
                  type="checkbox"
                  :disabled="!!busyKey || !!topoPending"
                  @change="topoTouched = true"
                />
                <span>异常时阻断 ICMP</span>
              </label>
              <button type="button" class="st-btn-sm primary" :disabled="!!busyKey || !!topoPending" @click="applyTopology">
                {{ busyKey === 'topo_apply' ? '切换中…' : '应用拓扑' }}
              </button>
            </div>
            <div v-if="topoForm.mode === 'transit_pbr'" class="st-topo-grid">
              <input
                v-model="topoForm.ingress_if"
                class="mono"
                placeholder="入口网卡 (如 eth0)"
                :disabled="!!busyKey || !!topoPending"
                @input="topoTouched = true"
              />
              <input
                v-model="topoForm.ingress_ip"
                class="mono"
                placeholder="入口 IP (如 10.254.0.2)"
                :disabled="!!busyKey || !!topoPending"
                @input="topoTouched = true"
              />
              <input
                v-model="topoForm.egress_if"
                class="mono"
                placeholder="出口网卡 (如 eth1)"
                :disabled="!!busyKey || !!topoPending"
                @input="topoTouched = true"
              />
              <input
                v-model="topoForm.egress_ip"
                class="mono"
                placeholder="出口 IP（可选）"
                :disabled="!!busyKey || !!topoPending"
                @input="topoTouched = true"
              />
              <input
                v-model="topoForm.upstream_router_ip"
                class="mono"
                placeholder="上游路由 IP (如 10.254.0.1)"
                :disabled="!!busyKey || !!topoPending"
                @input="topoTouched = true"
              />
              <input
                v-model="topoForm.lan_subnets"
                class="mono"
                placeholder="LAN 网段，逗号分隔 (如 192.168.0.0/24)"
                :disabled="!!busyKey || !!topoPending"
                @input="topoTouched = true"
              />
            </div>
            <div v-if="topoPending" class="st-alert warn">
              <div>
                待确认拓扑切换：目标 <span class="mono">{{ topoPending.target?.mode || '—' }}</span>，剩余确认时间 <b>{{ topoRemainSec }}s</b>（超时自动回滚）
              </div>
              <div v-if="hasTopoConfirmCreds" class="st-ops-acts" style="margin-top: 6px;">
                <button type="button" class="st-btn-sm primary" :disabled="!!busyKey" @click="confirmTopology">
                  {{ busyKey === 'topo_confirm' ? '确认中…' : '确认保留拓扑' }}
                </button>
              </div>
              <div v-else class="muted" style="margin-top: 4px;">
                当前会话无确认令牌，倒计时结束将自动回滚原拓扑。
              </div>
            </div>
          </div>

          <div class="st-ops-row">
            <div class="st-ops-lbl">
              固件升级
              <span v-if="updateInfo?.current" class="st-net-chip mono">
                v{{ updateInfo.current }}<template v-if="updateInfo.latest && updateInfo.latest !== updateInfo.current"> → {{ updateInfo.latest }}</template>
              </span>
            </div>
            <div class="st-ops-acts">
              <button type="button" class="st-btn-sm" :disabled="!!busyKey || isUpgrading" @click="loadUpdateStatus()">
                {{ busyKey === 'update_check' ? '检查中…' : '检查更新' }}
              </button>
              <button type="button" class="st-btn-sm primary" :disabled="!!busyKey || isUpgrading || !manifestUrlDraft.trim()" @click="onUpgradeFromManifest">
                {{ isUpgrading ? '升级中…' : '在线升级' }}
              </button>
              <label class="st-btn-sm" :style="busyKey || isUpgrading ? 'opacity:0.55;pointer-events:none;' : 'cursor: pointer;'">
                <span>上传 .deb</span>
                <input type="file" accept=".deb" style="display: none;" :disabled="!!busyKey || isUpgrading" @change="onUploadDeb" />
              </label>
              <button
                type="button"
                class="st-btn-sm"
                :class="{ active: manifestEditOpen }"
                @click="manifestEditOpen = !manifestEditOpen"
              >
                更新源
              </button>
            </div>
            <div v-if="updateStatusLine" class="st-update-note" :class="updateStatusLine.cls">
              {{ updateStatusLine.text }}
            </div>
            <div v-if="manifestEditOpen" class="st-ops-subbar">
              <input
                v-model="manifestUrlDraft"
                class="mono st-manifest-input"
                placeholder="https://resh.jinfei.org:9998/release.json"
              />
              <button type="button" class="st-btn-sm primary" :disabled="!!busyKey" @click="onSaveManifestUrl">保存源</button>
            </div>
          </div>

          <div class="st-ops-row">
            <div class="st-ops-lbl">备份与重置</div>
            <div class="st-ops-acts">
              <button
                type="button"
                class="st-btn-sm"
                :class="{ active: bakMode === 'export' }"
                @click="bakMode = bakMode === 'export' ? '' : 'export'"
              >
                导出备份
              </button>
              <button
                type="button"
                class="st-btn-sm"
                :class="{ active: bakMode === 'import' }"
                @click="bakMode = bakMode === 'import' ? '' : 'import'"
              >
                导入恢复
              </button>
              <button
                type="button"
                class="st-btn-sm danger"
                :class="{ active: bakMode === 'reset' }"
                @click="bakMode = bakMode === 'reset' ? '' : 'reset'"
              >
                恢复出厂
              </button>
            </div>
            <div v-if="bakMode === 'export'" class="st-ops-subbar">
              <input v-model="bakPassphrase" type="password" placeholder="加密口令（至少 6 位）" />
              <label class="st-check-inline">
                <input type="checkbox" v-model="bakIncludeAdmin" />
                <span>含管理员凭据</span>
              </label>
              <button type="button" class="st-btn-sm primary" :disabled="!!busyKey" @click="onExportFlitbak">确认导出</button>
            </div>
            <div v-else-if="bakMode === 'import'" class="st-ops-subbar">
              <label class="st-btn-sm" style="cursor: pointer;">
                <span>{{ bakImportFile ? bakImportFile.name : '选择 .flitbak 文件' }}</span>
                <input type="file" accept=".flitbak" style="display: none;" @change="onPickBakFile" />
              </label>
              <input v-model="bakImportPass" type="password" placeholder="解密口令" />
              <button type="button" class="st-btn-sm primary" :disabled="!!busyKey" @click="onImportFlitbak">确认恢复</button>
            </div>
            <div v-else-if="bakMode === 'reset'" class="st-ops-subbar">
              <input v-model="resetConfirmText" class="mono" placeholder="输入 RESET 确认清空全部配置" />
              <button type="button" class="st-btn-sm danger" :disabled="!!busyKey || resetConfirmText.trim() !== 'RESET'" @click="onFactoryReset">确认恢复出厂</button>
            </div>
          </div>
        </div>

        <!-- Tab 2: DNS 查询 -->
        <div v-if="opsTab === 'audit'" class="st-ops-pane" role="tabpanel">
          <OxiDnsAuditPanel />
        </div>

        <!-- Tab 3: 运行日志 -->
        <div v-if="opsTab === 'logs'" class="st-ops-pane" role="tabpanel">
          <div class="st-log-box">
            <div class="st-log-bar">
              <select v-model="logSource" class="st-select" aria-label="日志来源" @change="loadLogs">
                <option v-for="src in logSources" :key="src.id" :value="src.id">{{ src.label }}</option>
              </select>
              <button type="button" class="st-btn-sm" :disabled="busyKey === 'logs'" @click="loadLogs">
                {{ busyKey === 'logs' ? '读取中…' : '刷新' }}
              </button>
            </div>
            <pre class="st-log-pre mono">{{ displayLogLines.length ? displayLogLines.join('\n') : '暂无日志记录' }}</pre>
          </div>
        </div>
      </div>
    </section>

    <!-- 移动端账户与退出登录（桌面端由左侧侧边栏提供） -->
    <section class="st-card st-mobile-account-card" aria-label="账户与会话">
      <div class="st-mobile-account-row">
        <div class="st-mobile-account-meta">
          <span class="st-mobile-account-title">当前账户</span>
          <span class="st-mobile-account-user mono">{{ auth.username || 'admin' }}</span>
        </div>
        <button type="button" class="st-btn-sm danger st-mobile-logout-btn" @click="signOut">
          退出登录
        </button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.st-shell {
  width: 100%;
  max-width: 1440px;
  margin: 0 auto;
  padding: 20px 26px 48px;
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.st-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  min-height: 36px;
  gap: 14px;
  flex-wrap: wrap;
}

.st-head-left,
.st-head-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.st-title {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  color: var(--ink);
  letter-spacing: -0.02em;
  line-height: 1.2;
}

.st-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: var(--fs-xs);
  border: 1px solid var(--line-soft);
  background: var(--subtle-fill);
  color: var(--ink-2);
}
.st-pill .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
.st-pill.ok { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 35%, var(--line-soft)); background: color-mix(in srgb, var(--ok) 10%, transparent); }
.st-pill.warn { color: var(--warn); border-color: color-mix(in srgb, var(--warn) 35%, var(--line-soft)); background: color-mix(in srgb, var(--warn) 10%, transparent); }
.st-pill.bad { color: var(--bad); border-color: color-mix(in srgb, var(--bad) 35%, var(--line-soft)); background: color-mix(in srgb, var(--bad) 10%, transparent); }

.st-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: 33px;
  padding: 5px 13px;
  border-radius: 9px;
  background: var(--card-bg);
  border: 1px solid var(--line);
  color: var(--ink-2);
  font-size: var(--fs-sm);
  font-weight: 500;
  white-space: nowrap;
  text-decoration: none;
  box-shadow: var(--card-shadow);
}
.st-btn:hover:not(:disabled) {
  color: var(--ink);
  border-color: color-mix(in srgb, var(--accent) 46%, var(--line));
  background: var(--btn-hover);
}
.st-btn-sm {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  min-height: 28px;
  padding: 4px 10px;
  border-radius: 8px;
  background: var(--card-bg);
  border: 1px solid var(--line);
  color: var(--ink-2);
  font-size: var(--fs-xs);
  white-space: nowrap;
  text-decoration: none;
}
.st-btn-sm.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
  font-weight: 600;
}
.st-btn-sm.primary:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 88%, #fff);
  color: #fff;
}
.st-btn-sm.danger:hover:not(:disabled) {
  border-color: var(--bad);
  color: var(--bad);
  background: color-mix(in srgb, var(--bad) 12%, transparent);
}
.st-btn-sm.active {
  background: var(--accent-wash);
  border-color: var(--accent);
  color: var(--ink);
}

.st-alert {
  padding: 9px 14px;
  border-radius: 9px;
  font-size: var(--fs-sm);
  border: 1px solid var(--line);
  background: var(--subtle-fill);
}
.st-alert.ok { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 40%, var(--line)); background: color-mix(in srgb, var(--ok) 8%, transparent); }
.st-alert.warn { color: var(--warn); border-color: color-mix(in srgb, var(--warn) 40%, var(--line)); background: color-mix(in srgb, var(--warn) 8%, transparent); }
.st-alert.bad { color: var(--bad); border-color: color-mix(in srgb, var(--bad) 40%, var(--line)); background: color-mix(in srgb, var(--bad) 8%, transparent); }

.st-card {
  border-radius: 12px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  box-shadow: var(--card-shadow);
  overflow: hidden;
}

.st-card-head {
  padding: 13px 16px;
  border-bottom: 1px solid var(--line-soft);
}
.st-card-title { margin: 0; font-size: var(--fs-md); font-weight: 650; color: var(--ink); }
.st-card-sub { margin: 3px 0 0; font-size: var(--fs-xs); color: var(--ink-3); }

/* 1. 组件运行状态灯（固定 4×2 均匀栅格，宽屏不留畸形空位） */
.st-comp-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  padding: 14px 16px;
}

@media (max-width: 1080px) {
  .st-comp-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 600px) {
  .st-comp-grid {
    grid-template-columns: 1fr;
  }
}

.st-comp-tile {
  padding: 11px 13px;
  border-radius: 10px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.st-comp-tile.ok { border-color: color-mix(in srgb, var(--ok) 28%, var(--line-soft)); }
.st-comp-tile.warn { border-color: color-mix(in srgb, var(--warn) 45%, var(--line-soft)); background: color-mix(in srgb, var(--warn) 6%, var(--sunk)); }
.st-comp-tile.bad { border-color: color-mix(in srgb, var(--bad) 50%, var(--line-soft)); background: color-mix(in srgb, var(--bad) 7%, var(--sunk)); }
.st-comp-tile.off { opacity: 0.72; }

.st-comp-top {
  display: flex;
  align-items: center;
  gap: 7px;
}
.st-light {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex: 0 0 auto;
  background: var(--ink-3);
}
.st-light.ok { background: var(--ok); box-shadow: 0 0 0 3px color-mix(in srgb, var(--ok) 18%, transparent); }
.st-light.warn { background: var(--warn); box-shadow: 0 0 0 3px color-mix(in srgb, var(--warn) 20%, transparent); }
.st-light.bad { background: var(--bad); box-shadow: 0 0 0 3px color-mix(in srgb, var(--bad) 22%, transparent); }

.st-comp-name { font-size: var(--fs-sm); font-weight: 600; color: var(--ink); flex: 1; }
.st-comp-val { font-size: var(--fs-xs); font-weight: 600; color: var(--ink-2); }
.st-comp-detail { font-size: 11px; color: var(--ink-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

.st-repair-btn {
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  border: 1px solid color-mix(in srgb, var(--warn) 50%, var(--line));
  color: var(--ink);
  background: var(--card-bg);
}

/* 1. 核心实效 4 卡（1 行 4 列，零重复） */
.st-eff-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  padding: 14px 16px;
}

@media (max-width: 1080px) {
  .st-eff-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 600px) {
  .st-eff-grid {
    grid-template-columns: 1fr;
  }
}

.st-eff-tile {
  padding: 11px 13px;
  border-radius: 10px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}
.st-eff-tile.ok { border-color: color-mix(in srgb, var(--ok) 26%, var(--line-soft)); }
.st-eff-tile.warn { border-color: color-mix(in srgb, var(--warn) 45%, var(--line-soft)); background: color-mix(in srgb, var(--warn) 6%, var(--sunk)); }
.st-eff-tile.bad { border-color: color-mix(in srgb, var(--bad) 50%, var(--line-soft)); background: color-mix(in srgb, var(--bad) 7%, var(--sunk)); }

.st-eff-top {
  display: flex;
  align-items: center;
  gap: 7px;
}

.st-eff-title {
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--ink);
  flex: 1;
  min-width: 0;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.st-eff-val {
  font-size: var(--fs-xs);
  font-weight: 700;
  color: var(--ink);
  white-space: nowrap;
}
.st-eff-val.ok { color: var(--ok); }
.st-eff-val.accent { color: var(--accent); }

.st-eff-bar {
  height: 4px;
  border-radius: 999px;
  background: var(--line-soft);
  overflow: hidden;
}
.st-eff-bar.split {
  background: color-mix(in srgb, var(--accent) 45%, var(--line-soft));
}
.st-eff-fill {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: var(--ok);
  transition: width 0.25s ease;
}
.st-eff-bar.accent .st-eff-fill {
  background: var(--accent);
}

.st-eff-line {
  font-size: 11px;
  color: var(--ink-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.st-issue-strip {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 16px 12px;
  border-top: 1px solid var(--line-soft);
  background: color-mix(in srgb, var(--warn) 6%, var(--card-bg));
}
.st-issue-row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: var(--fs-xs);
}
.st-issue-name { font-weight: 600; color: var(--ink); white-space: nowrap; }
.st-issue-msg {
  flex: 1;
  min-width: 0;
  color: var(--ink-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

/* 2. 纯功能偏好开关（3 列等宽，移动端自适应单列） */
.st-toggle-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.st-toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 13px 16px;
  border-right: 1px solid var(--line-soft);
}
.st-toggle-row:nth-child(3n) { border-right: none; }
.st-toggle-row.disabled { opacity: 0.5; }
.st-toggle-row.active { background: color-mix(in srgb, var(--accent) 5%, transparent); }

.st-toggle-live {
  margin-top: 2px;
  font-size: 11px;
  color: var(--ink-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.st-pref-drawer {
  border-top: 1px solid var(--line-soft);
  padding: 12px 16px;
  background: color-mix(in srgb, var(--sunk) 65%, var(--card-bg));
}
.st-pref-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}
.st-pref-chips {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.st-pref-cols {
  display: grid;
  grid-template-columns: 1.25fr 1fr;
  gap: 12px;
}
@media (max-width: 1080px) {
  .st-pref-cols { grid-template-columns: 1fr; }
}
.st-pref-box {
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  min-width: 0;
}
.st-pref-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 220px;
  overflow: auto;
}
.st-pref-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 5px 8px;
  border-radius: 7px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  font-size: 11.5px;
}
.st-pref-dom {
  flex: 1;
  min-width: 0;
  color: var(--ink);
  font-weight: 500;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.st-pref-ips {
  color: var(--ok);
  max-width: 240px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.st-pref-ms {
  color: var(--accent);
  font-weight: 600;
  min-width: 36px;
  text-align: right;
}
.st-pref-empty {
  padding: 14px 8px;
  text-align: center;
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.st-sub-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-bottom: 10px;
}
.st-sub-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 7px 10px;
  border-radius: 8px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.st-sub-row.off { opacity: 0.68; }
.st-switch-sm { transform: scale(0.84); flex: 0 0 auto; }
.st-sub-info {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.st-sub-name { font-size: var(--fs-xs); font-weight: 600; color: var(--ink); }
.st-sub-url {
  font-size: 11px;
  color: var(--ink-3);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.st-sub-meta { font-size: 11px; white-space: nowrap; }
.st-sub-add {
  display: grid;
  grid-template-columns: 180px 1fr auto;
  gap: 8px;
  align-items: center;
}
@media (max-width: 820px) {
  .st-sub-add { grid-template-columns: 1fr; }
}

.st-autopilot-pill {
  min-height: 31px;
  padding: 4px 11px;
  font-weight: 500;
}

.st-toggle-meta {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}
.st-toggle-title-row { display: flex; align-items: center; gap: 8px; }
.st-toggle-title { font-size: var(--fs-sm); font-weight: 600; color: var(--ink); }
.st-toggle-desc { font-size: var(--fs-xs); color: var(--ink-3); }

.st-inline-btn {
  padding: 1px 7px;
  border-radius: 6px;
  font-size: 11px;
  color: var(--accent);
  border: 1px solid color-mix(in srgb, var(--accent) 35%, var(--line-soft));
  background: var(--accent-wash);
  cursor: pointer;
}
.st-inline-btn.active {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
}

/* 3. 折叠运维区 */
.st-ops-trigger {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 13px 16px;
  border: none;
  background: transparent;
  color: var(--ink);
  font-size: var(--fs-sm);
  font-weight: 600;
  text-align: left;
  cursor: pointer;
}
.st-ops-hint { flex: 1; font-size: var(--fs-xs); font-weight: 400; color: var(--ink-3); }
.st-ops-arrow { transition: transform 0.16s; color: var(--ink-3); }
.st-ops-arrow.open { transform: rotate(180deg); }

.st-ops-body {
  border-top: 1px solid var(--line-soft);
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.st-ops-tabs {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px;
  border-radius: 9px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
  align-self: flex-start;
  flex-wrap: wrap;
}
.st-ops-tab {
  padding: 5px 12px;
  border-radius: 6px;
  border: none;
  background: transparent;
  color: var(--ink-2);
  font-size: var(--fs-xs);
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
  transition: background 0.14s, color 0.14s;
}
.st-ops-tab:hover { color: var(--ink); }
.st-ops-tab.active {
  background: var(--card-bg);
  color: var(--ink);
  font-weight: 600;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.12);
}
.st-ops-pane {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.st-check-inline {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
  color: var(--ink-2);
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
}
.st-check-inline input[type="checkbox"] {
  width: auto;
  flex: 0 0 auto;
}
.st-ops-subbar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-top: 4px;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.st-ops-subbar input:not([type="checkbox"]) {
  max-width: 240px;
}
.st-ops-subbar .st-manifest-input {
  flex: 1;
  min-width: 0;
  max-width: none;
}
.st-update-note {
  font-size: 12px;
  line-height: 1.4;
}
.st-update-note.ok { color: var(--ok); }
.st-update-note.warn { color: var(--warn); }
.st-update-note.bad { color: var(--bad); }
.st-update-note.muted { color: var(--ink-3); }
.st-select {
  width: auto;
  flex: 0 0 auto;
  height: 28px;
  padding: 0 8px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--card-bg);
  color: var(--ink);
  font-size: var(--fs-xs);
}

.st-ops-row {
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.st-ops-lbl { display: flex; align-items: center; gap: 6px; font-size: var(--fs-xs); font-weight: 600; color: var(--ink-2); }
.st-net-chip {
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 10.5px;
  font-weight: 500;
  color: var(--ink-2);
  background: var(--sunk);
  border: 1px solid var(--line-soft);
}
.st-ops-acts,
.st-ops-inline { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.st-ops-inline input { max-width: 240px; }

.st-net-grid {
  display: grid;
  grid-template-columns: 1fr 1fr auto;
  gap: 8px;
  align-items: center;
}
.st-qdisc-grid {
  display: grid;
  grid-template-columns: minmax(170px, 1.3fr) minmax(110px, 0.9fr) repeat(2, minmax(100px, 0.8fr)) auto auto;
  gap: 8px;
  align-items: center;
}
.st-topo-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  align-items: center;
}
.st-warn-text { font-size: var(--fs-xs); color: var(--bad); }

.st-diag-panel {
  padding: 12px;
  border-radius: 10px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.st-rules-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
.st-field { display: flex; flex-direction: column; gap: 5px; }
.st-field-lbl { font-size: var(--fs-xs); color: var(--ink-2); }
.st-diag-foot { display: flex; justify-content: flex-end; margin-top: 10px; }

.st-log-box {
  border-radius: 10px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  overflow: hidden;
}
.st-log-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-bottom: 1px solid var(--line-soft);
}
.st-log-pre {
  margin: 0;
  padding: 10px 12px;
  max-height: 360px;
  overflow: auto;
  background: var(--card-bg);
  font-size: 11.5px;
  line-height: 1.5;
  color: var(--ink-2);
}

.st-empty { padding: 18px; text-align: center; font-size: var(--fs-sm); color: var(--ink-3); }
.muted { color: var(--ink-3); font-weight: 400; }

@media (max-width: 960px) {
  .st-toggle-grid { grid-template-columns: 1fr; }
  .st-toggle-row { border-right: none; border-bottom: 1px solid var(--line-soft); }
  .st-toggle-row:last-child { border-bottom: none; }
}

.st-mobile-account-card {
  display: none;
}

.st-mobile-account-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 14px 16px;
}

.st-mobile-account-meta {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.st-mobile-account-title {
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--ink);
}

.st-mobile-account-user {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.st-mobile-logout-btn {
  min-height: 42px;
  padding: 0 18px;
  font-size: var(--fs-sm);
  font-weight: 600;
}

@media (max-width: 820px) {
  .st-shell { padding: 14px 12px calc(80px + env(safe-area-inset-bottom)); }
  .st-rules-grid,
  .st-net-grid,
  .st-qdisc-grid,
  .st-topo-grid { grid-template-columns: 1fr; }
  .st-inline-btn { padding: 5px 11px; }
  .st-ops-hint { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; min-width: 0; }
  .st-toast {
    position: fixed;
    left: 12px;
    right: 12px;
    bottom: calc(70px + env(safe-area-inset-bottom));
    z-index: 60;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.28);
    backdrop-filter: blur(10px);
  }
  .st-toast.ok {
    background: color-mix(in srgb, var(--card-bg) 92%, var(--ok) 8%);
  }
  .st-toast.warn {
    background: color-mix(in srgb, var(--card-bg) 92%, var(--warn) 8%);
  }
  .st-toast.bad {
    background: color-mix(in srgb, var(--card-bg) 92%, var(--bad) 8%);
  }
  .st-btn-sm {
    min-height: 36px;
    padding: 6px 12px;
  }
  .st-ops-subbar input:not([type="checkbox"]) {
    width: 100%;
    max-width: none;
    min-width: 0;
  }
}
@media (max-width: 768px) {
  .st-mobile-account-card { display: block; }
  .st-mobile-logout-btn, .st-inline-btn { min-height: 44px; }
}
</style>
