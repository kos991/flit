import { getOrigin, getToken, ApiError } from './honk.js'

const SERVICE_ACTIONS = new Set(['status', 'reload', 'restart', 'start', 'stop'])

function buildUrl(path) {
  return getOrigin() + path
}

function buildAuthHeaders(extra = {}) {
  const headers = { ...extra }
  const token = getToken()
  if (token) headers.Authorization = 'Bearer ' + token
  return headers
}

async function sysRequest(path, { method = 'GET', body, auth = true, timeoutMs = 15_000, signal } = {}) {
  const headers = auth
    ? buildAuthHeaders({ Accept: 'application/json' })
    : { Accept: 'application/json' }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
  }

  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null
  let timedOut = false
  const onExternalAbort = () => controller?.abort()
  if (signal?.aborted) onExternalAbort()
  else signal?.addEventListener?.('abort', onExternalAbort, { once: true })
  const timer = controller && timeoutMs > 0
    ? setTimeout(() => {
        timedOut = true
        controller.abort()
      }, timeoutMs)
    : null

  let res
  try {
    res = await fetch(buildUrl(path), {
      method,
      headers,
      cache: 'no-store',
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller?.signal,
    })
  } catch (err) {
    if (err?.name === 'AbortError') {
      if (signal?.aborted && !timedOut) {
        throw err
      }
      throw new ApiError(0, 'timeout', `请求 ${path} 超时`)
    }
    throw new ApiError(0, 'network_error', `无法连接控制面 ${getOrigin()}：${err?.message || '网络错误'}`)
  } finally {
    if (timer) clearTimeout(timer)
    signal?.removeEventListener?.('abort', onExternalAbort)
  }

  const text = await res.text()
  let payload = null
  if (text) {
    try {
      payload = JSON.parse(text)
    } catch {
      payload = null
    }
  }

  if (!res.ok) {
    const errObj = payload && typeof payload.error === 'object' ? payload.error : null
    const errMsg =
      errObj?.message ||
      (typeof payload?.error === 'string' ? payload.error : '') ||
      payload?.message ||
      `HTTP ${res.status}`
    const errCode = errObj?.code || 'sys_error'
    throw new ApiError(res.status, errCode, errMsg, errObj?.details || payload)
  }

  return payload
}

export function extractFilenameFromDisposition(disposition, fallback = 'honk-backup.tar.gz') {
  if (!disposition || typeof disposition !== 'string') return fallback
  const utf8Match = /filename\*\s*=\s*UTF-8''([^;\s]+)/i.exec(disposition)
  if (utf8Match && utf8Match[1]) {
    try {
      const decoded = decodeURIComponent(utf8Match[1].trim())
      if (decoded) return decoded
    } catch {
      // fall through
    }
  }
  const quotedMatch = /filename\s*=\s*"([^"]+)"/i.exec(disposition)
  if (quotedMatch && quotedMatch[1]?.trim()) return quotedMatch[1].trim()
  const bareMatch = /filename\s*=\s*([^;\s]+)/i.exec(disposition)
  if (bareMatch && bareMatch[1]?.trim()) return bareMatch[1].trim()
  return fallback
}

/**
 * Probe /sys/health to detect whether honkd control plane is available.
 * Returns parsed JSON object or null on 404 / non-JSON / network error. Never throws.
 */
export async function getSysHealth(timeoutMs = 4_000) {
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null
  const timer = controller && timeoutMs > 0 ? setTimeout(() => controller.abort(), timeoutMs) : null
  try {
    const res = await fetch(buildUrl('/sys/health'), {
      method: 'GET',
      headers: { Accept: 'application/json' },
      cache: 'no-store',
      signal: controller?.signal,
    })
    if (!res.ok) return null
    const text = await res.text()
    if (!text) return null
    const data = JSON.parse(text)
    if (!data || typeof data !== 'object' || typeof data.status !== 'string') return null
    return data
  } catch {
    return null
  } finally {
    if (timer) clearTimeout(timer)
  }
}

export function getSysMetrics(signal) {
  return sysRequest('/sys/metrics', { timeoutMs: 5_000, signal })
}

export function getSysDoctor() {
  return sysRequest('/sys/doctor', { method: 'GET', auth: true, timeoutMs: 20_000 })
}

export function getSysKernel() {
  return sysRequest('/sys/kernel', { method: 'GET', auth: true })
}

export function getSysKernelUpgradeStatus() {
  return sysRequest('/sys/kernel/upgrade/status', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

export function upgradeSysKernel(payload = {}, { timeoutMs } = {}) {
  const body = {}
  if (payload.flavor !== undefined) body.flavor = payload.flavor
  if (payload.branch !== undefined) body.branch = payload.branch
  if (payload.level !== undefined) body.level = payload.level
  if (payload.dry_run !== undefined) body.dry_run = Boolean(payload.dry_run)
  if (payload.yes !== undefined) body.yes = Boolean(payload.yes)
  if (payload.reboot !== undefined) body.reboot = Boolean(payload.reboot)
  if (payload.async !== undefined) body.async = Boolean(payload.async)
  const resolvedTimeout = timeoutMs ?? (payload.dry_run || payload.async ? 20_000 : 600_000)
  return sysRequest('/sys/kernel/upgrade', {
    method: 'POST',
    body,
    auth: true,
    timeoutMs: resolvedTimeout,
  })
}

export function getSysTune() {
  return sysRequest('/sys/tune', { method: 'GET', auth: true })
}

export function probeSysTune() {
  return sysRequest('/sys/tune/probe', {
    method: 'POST',
    auth: true,
    timeoutMs: 20_000,
  })
}

export function applySysTune(opts = {}) {
  const payload = {}
  if (opts.profile !== undefined) payload.profile = opts.profile
  if (opts.bandwidth_mbps !== undefined) payload.bandwidth_mbps = opts.bandwidth_mbps
  if (opts.rtt_ms !== undefined) payload.rtt_ms = opts.rtt_ms
  if (opts.cc !== undefined) payload.cc = opts.cc
  if (opts.qdisc !== undefined) payload.qdisc = opts.qdisc
  if (opts.dry_run !== undefined) payload.dry_run = Boolean(opts.dry_run)
  return sysRequest('/sys/tune/apply', {
    method: 'POST',
    body: payload,
    auth: true,
    timeoutMs: 20_000,
  })
}

export function rollbackSysTune() {
  return sysRequest('/sys/tune/rollback', {
    method: 'POST',
    auth: true,
    timeoutMs: 20_000,
  })
}

export function applySysTuneExtras(body = {}) {
  const payload = {}
  if (body.cake !== undefined) payload.cake = Boolean(body.cake)
  if (body.route_tune !== undefined) payload.route_tune = Boolean(body.route_tune)
  if (body.pkt_qos !== undefined) payload.pkt_qos = Boolean(body.pkt_qos)
  if (body.quic_reject !== undefined) payload.quic_reject = Boolean(body.quic_reject)
  return sysRequest('/sys/tune/extras', {
    method: 'POST',
    body: payload,
    auth: true,
    timeoutMs: 25_000,
  })
}

export function runSysService(action) {
  const act = String(action || '').trim().toLowerCase()
  if (!SERVICE_ACTIONS.has(act)) {
    return Promise.reject(new ApiError(400, 'invalid_action', `不支持的服务操作：${action}`))
  }
  return sysRequest(`/sys/service/${act}`, {
    method: 'POST',
    auth: true,
    timeoutMs: 25_000,
  })
}

export function fetchSysSubscription({ url, ua, hwid, timeout_sec } = {}) {
  const timeoutMs = (Number(timeout_sec) > 0 ? Number(timeout_sec) : 15) * 1000 + 5_000
  const body = { url }
  if (ua) body.ua = ua
  if (hwid) body.hwid = hwid
  if (timeout_sec != null) body.timeout_sec = Number(timeout_sec)
  return sysRequest('/sys/subscription/fetch', {
    method: 'POST',
    body,
    auth: true,
    timeoutMs,
  })
}

export async function getSystemLogs(source = 'honkd', lines = 200, signal) {
  const src = String(source || 'honkd').trim() || 'honkd'
  const count = Number.isFinite(Number(lines)) ? Math.max(1, Math.trunc(Number(lines))) : 200
  const data = await sysRequest(
    `/sys/logs?source=${encodeURIComponent(src)}&lines=${count}`,
    { method: 'GET', auth: true, timeoutMs: 15_000, signal }
  )
  const list = Array.isArray(data?.lines) ? data.lines : []
  return {
    source: data?.source || src,
    lines: list,
    count: typeof data?.count === 'number' ? data.count : list.length,
    log_file: data?.log_file || '',
  }
}

export function getSysDnsEngine() {
  return sysRequest('/sys/dns-engine', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

export function enableSysDnsEngine(body = {}) {
  return sysRequest('/sys/dns-engine/enable', {
    method: 'POST',
    body,
    auth: true,
    timeoutMs: 30_000,
  })
}

export function disableSysDnsEngine() {
  return sysRequest('/sys/dns-engine/disable', {
    method: 'POST',
    auth: true,
    timeoutMs: 30_000,
  })
}

export function updateSysDnsEngineConfig(body) {
  return sysRequest('/sys/dns-engine/config', {
    method: 'POST',
    body,
    auth: true,
    timeoutMs: 25_000,
  })
}

export function flushSysDnsEngineCache() {
  return sysRequest('/sys/dns-engine/flush', {
    method: 'POST',
    auth: true,
    timeoutMs: 15_000,
  })
}

export function warmupSysDnsEngine(body = {}) {
  return sysRequest('/sys/dns-engine/warmup', {
    method: 'POST',
    body,
    auth: true,
    timeoutMs: 45_000,
  })
}

export function updateSysDnsEngineCnIp() {
  return sysRequest('/sys/dns-engine/update-cn-ip', {
    method: 'POST',
    auth: true,
    timeoutMs: 45_000,
  })
}

export function getSysDnsEngineAudit({ limit = 100, q = '', status = 'all', client_ip = '', hours = 24 } = {}, signal) {
  const params = new URLSearchParams()
  if (Number.isFinite(Number(limit)) && Number(limit) > 0) {
    params.set('limit', String(Math.min(500, Math.trunc(Number(limit)))))
  }
  if (q && String(q).trim()) params.set('q', String(q).trim())
  if (status && String(status).trim() && status !== 'all') params.set('status', String(status).trim())
  if (client_ip && String(client_ip).trim()) params.set('client_ip', String(client_ip).trim())
  if (Number.isFinite(Number(hours)) && Number(hours) > 0) {
    params.set('hours', String(Math.min(168, Math.trunc(Number(hours)))))
  }
  const qs = params.toString()
  return sysRequest(`/sys/dns-engine/audit${qs ? `?${qs}` : ''}`, {
    method: 'GET',
    auth: true,
    timeoutMs: 15_000,
    signal,
  })
}

export function getSysDnsEngineRules() {
  return sysRequest('/sys/dns-engine/rules', {
    method: 'GET',
    auth: true,
    timeoutMs: 10_000,
  })
}

export function saveSysDnsEngineRules({ adguard_custom, custom_allow } = {}) {
  const body = {}
  if (adguard_custom !== undefined) body.adguard_custom = String(adguard_custom)
  if (custom_allow !== undefined) body.custom_allow = String(custom_allow)
  return sysRequest('/sys/dns-engine/rules', {
    method: 'POST',
    body,
    auth: true,
    timeoutMs: 15_000,
  })
}

export function clearSysDnsEngineLearned() {
  return sysRequest('/sys/dns-engine/learned/clear', {
    method: 'POST',
    auth: true,
    timeoutMs: 15_000,
  })
}

export function saveSysDnsAdblockSubscriptions(subscriptions = []) {
  return sysRequest('/sys/dns-engine/adblock-subscriptions', {
    method: 'POST',
    body: { subscriptions },
    auth: true,
    timeoutMs: 120_000,
  })
}

export function refreshSysDnsAdblockSubscriptions() {
  return sysRequest('/sys/dns-engine/adblock-subscriptions/refresh', {
    method: 'POST',
    auth: true,
    timeoutMs: 120_000,
  })
}

export function getSysComponents() {
  return sysRequest('/sys/components', {
    method: 'GET',
    auth: true,
    timeoutMs: 12_000,
  })
}

export function toggleSysComponent(feature, enabled) {
  return sysRequest('/sys/components/toggle', {
    method: 'POST',
    body: { feature: String(feature || '').trim(), enabled: Boolean(enabled) },
    auth: true,
    timeoutMs: 40_000,
  })
}

export function repairSysComponent(id) {
  return sysRequest('/sys/components/repair', {
    method: 'POST',
    body: { id: String(id || '').trim() },
    auth: true,
    timeoutMs: 45_000,
  })
}

export function syncSysDualCoreNodes() {
  return sysRequest('/sys/dualcore/sync-nodes', {
    method: 'POST',
    auth: true,
    timeoutMs: 25_000,
  })
}

export function explainSysRoute(payload = {}, { signal } = {}) {
  const body = {}
  if (payload.target !== undefined) body.target = String(payload.target).trim()
  if (payload.network !== undefined && String(payload.network).trim() !== '') {
    body.network = String(payload.network).trim().toLowerCase()
  }
  if (payload.port !== undefined && payload.port !== null && payload.port !== '') {
    body.port = Number(payload.port)
  }
  if (payload.src_ip !== undefined && String(payload.src_ip).trim() !== '') {
    body.src_ip = String(payload.src_ip).trim()
  }
  if (payload.mac !== undefined && String(payload.mac).trim() !== '') {
    body.mac = String(payload.mac).trim()
  }
  if (payload.pname !== undefined && String(payload.pname).trim() !== '') {
    body.pname = String(payload.pname).trim()
  }
  if (payload.resolve_live !== undefined) {
    body.resolve_live = Boolean(payload.resolve_live)
  }
  return sysRequest('/sys/explain', {
    method: 'POST',
    body,
    auth: true,
    timeoutMs: 12_000,
    signal,
  })
}

export function getSysNetbird() {
  return sysRequest('/sys/netbird', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

export function installSysNetbird() {
  return sysRequest('/sys/netbird/install', {
    method: 'POST',
    auth: true,
    timeoutMs: 120_000,
  })
}

export function connectSysNetbird(body = {}) {
  return sysRequest('/sys/netbird/up', {
    method: 'POST',
    body,
    auth: true,
    timeoutMs: 30_000,
  })
}

export function disconnectSysNetbird() {
  return sysRequest('/sys/netbird/down', {
    method: 'POST',
    auth: true,
    timeoutMs: 20_000,
  })
}

export function updateSysNetbirdConfig(body = {}) {
  return sysRequest('/sys/netbird/config', {
    method: 'POST',
    body,
    auth: true,
    timeoutMs: 20_000,
  })
}

export function getSysNetwork() {
  return sysRequest('/sys/network', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

export function applySysNetwork({ interface: iface, address, gateway, dryRun, dry_run } = {}) {
  const payload = {}
  if (iface !== undefined && iface !== null && String(iface).trim() !== '') {
    payload.interface = String(iface).trim()
  }
  if (address !== undefined) payload.address = String(address).trim()
  if (gateway !== undefined) payload.gateway = String(gateway).trim()
  const resolvedDryRun = dryRun !== undefined ? dryRun : dry_run
  if (resolvedDryRun !== undefined) payload.dry_run = Boolean(resolvedDryRun)
  return sysRequest('/sys/network/apply', {
    method: 'POST',
    body: payload,
    auth: true,
    timeoutMs: 20_000,
  })
}

export function confirmSysNetwork({ nonce } = {}) {
  const cleanNonce = typeof nonce === 'string' ? nonce.trim() : ''
  const hasNonce = cleanNonce.length > 0
  return sysRequest('/sys/network/confirm', {
    method: 'POST',
    body: hasNonce ? { nonce: cleanNonce } : {},
    auth: !hasNonce,
    timeoutMs: 15_000,
  })
}

export function rollbackSysNetwork() {
  return sysRequest('/sys/network/rollback', {
    method: 'POST',
    auth: true,
    timeoutMs: 20_000,
  })
}

export async function downloadSysBackup() {
  let res
  try {
    res = await fetch(buildUrl('/sys/backup'), {
      method: 'GET',
      headers: buildAuthHeaders({ Accept: 'application/gzip, application/octet-stream, application/json' }),
      cache: 'no-store',
    })
  } catch (err) {
    throw new ApiError(0, 'network_error', `导出备份失败：${err?.message || '网络错误'}`)
  }

  if (!res.ok) {
    const text = await res.text().catch(() => '')
    let payload = null
    try {
      payload = text ? JSON.parse(text) : null
    } catch {
      payload = null
    }
    const errObj = payload && typeof payload.error === 'object' ? payload.error : null
    throw new ApiError(
      res.status,
      errObj?.code || 'backup_failed',
      errObj?.message || payload?.message || `导出备份失败 (HTTP ${res.status})`
    )
  }

  const disposition = res.headers?.get?.('Content-Disposition') || res.headers?.get?.('content-disposition') || ''
  const filename = extractFilenameFromDisposition(disposition, 'honk-backup.tar.gz')
  const blob = await res.blob()

  if (typeof globalThis !== 'undefined' && globalThis.document && globalThis.URL?.createObjectURL) {
    const objectUrl = globalThis.URL.createObjectURL(blob)
    try {
      const a = globalThis.document.createElement('a')
      a.href = objectUrl
      a.download = filename
      a.style.display = 'none'
      globalThis.document.body.appendChild(a)
      a.click()
      globalThis.document.body.removeChild(a)
    } finally {
      setTimeout(() => globalThis.URL.revokeObjectURL(objectUrl), 1000)
    }
  }

  return { filename, size: blob.size }
}

export function getSysProtection() {
  return sysRequest('/sys/protection', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

function normalizeQosTier(raw) {
  if (raw === undefined || raw === null || raw === '') return 0
  const n = Number(raw)
  if (!Number.isFinite(n)) return 0
  return Math.min(3, Math.max(0, Math.trunc(n)))
}

export function saveSysProtection(policy = {}) {
  const payload = {
    policy_generation: Number(policy.policy_generation || 0),
    heartbeat_timeout_ms: Number(policy.heartbeat_timeout_ms ?? 5000),
    allow_lan_management: policy.allow_lan_management !== false,
    devices: Array.isArray(policy.devices)
      ? policy.devices.map((d) => ({
          device_key: String(d?.device_key || '').trim(),
          cidr: d?.cidr ? String(d.cidr).trim() : null,
          mac: d?.mac ? String(d.mac).trim() : null,
          fail_mode: d?.fail_mode === 'fail_closed' ? 'fail_closed' : 'fail_open',
          strict_dns: Boolean(d?.strict_dns),
          reason: String(d?.reason || '').trim(),
          qos_tier: normalizeQosTier(d?.qos_tier),
        }))
      : [],
  }
  return sysRequest('/sys/protection', {
    method: 'PUT',
    body: payload,
    auth: true,
    timeoutMs: 15_000,
  })
}

export function disarmSysProtection() {
  return sysRequest('/sys/protection/disarm', {
    method: 'POST',
    body: {},
    auth: true,
    timeoutMs: 15_000,
  })
}

export function getSysDnsOverrides() {
  return sysRequest('/sys/dns/overrides', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

export function upsertSysDnsOverride({ domain, ips, ttl_secs = 60, reason = '' } = {}) {
  const cleanDomain = String(domain || '').trim()
  const ipList = Array.isArray(ips)
    ? ips.map((x) => String(x || '').trim()).filter(Boolean)
    : String(ips || '')
        .split(/[\s,]+/)
        .map((x) => x.trim())
        .filter(Boolean)
  return sysRequest('/sys/dns/overrides', {
    method: 'POST',
    body: {
      domain: cleanDomain,
      ips: ipList,
      ttl_secs: Math.max(1, Math.trunc(Number(ttl_secs) || 60)),
      reason: String(reason || '').trim(),
    },
    auth: true,
    timeoutMs: 15_000,
  })
}

export function deleteSysDnsOverride(domain) {
  const cleanDomain = String(domain || '').trim()
  if (!cleanDomain) {
    return Promise.reject(new ApiError(400, 'invalid_domain', '缺少目标域名'))
  }
  return sysRequest(`/sys/dns/overrides/${encodeURIComponent(cleanDomain)}`, {
    method: 'DELETE',
    auth: true,
    timeoutMs: 15_000,
  })
}

export function getSysDnsDegradations() {
  return sysRequest('/sys/dns/degradations', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

export function getSysEgressDiagnostics() {
  return sysRequest('/sys/diagnostics/egress', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

export function evaluateSysEgressDiagnostics(payload = {}) {
  return sysRequest('/sys/diagnostics/egress/evaluate', {
    method: 'POST',
    body: payload,
    auth: true,
    timeoutMs: 20_000,
  })
}

export function getSysQdisc() {
  return sysRequest('/sys/qdisc', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

export function applySysQdisc({ mode, iface, upload_kbit, download_kbit } = {}) {
  const payload = {
    mode: mode === undefined || mode === null || String(mode).trim() === '' ? 'cake' : String(mode).trim(),
  }
  if (iface !== undefined && iface !== null && String(iface).trim() !== '') {
    payload.iface = String(iface).trim()
  }
  if (upload_kbit !== undefined && upload_kbit !== null && String(upload_kbit).trim() !== '') {
    const up = Number(upload_kbit)
    if (Number.isFinite(up)) payload.upload_kbit = Math.max(0, Math.trunc(up))
  }
  if (download_kbit !== undefined && download_kbit !== null && String(download_kbit).trim() !== '') {
    const down = Number(download_kbit)
    if (Number.isFinite(down)) payload.download_kbit = Math.max(0, Math.trunc(down))
  }
  return sysRequest('/sys/qdisc', {
    method: 'POST',
    body: payload,
    auth: true,
    timeoutMs: 25_000,
  })
}

export function getSysTopology() {
  return sysRequest('/sys/topology', { method: 'GET', auth: true, timeoutMs: 10_000 })
}

export function applySysTopology(topology = {}) {
  const src =
    topology && typeof topology.topology === 'object' && topology.topology !== null
      ? topology.topology
      : topology || {}
  const lanSubnets = Array.isArray(src.lan_subnets)
    ? src.lan_subnets.map((s) => String(s || '').trim()).filter(Boolean)
    : String(src.lan_subnets || '')
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
  const cfg = {
    mode: String(src.mode || 'single_arm').trim() || 'single_arm',
    ingress_if: String(src.ingress_if || '').trim(),
    ingress_ip: String(src.ingress_ip || '').trim(),
    egress_if: String(src.egress_if || '').trim(),
    egress_ip: String(src.egress_ip || '').trim(),
    upstream_router_ip: String(src.upstream_router_ip || '').trim(),
    lan_subnets: lanSubnets,
    egress_snat_direct: src.egress_snat_direct !== false,
    icmp_gate_on_unhealthy: Boolean(src.icmp_gate_on_unhealthy),
  }
  if (src.probe_bind !== undefined) {
    const bind = src.probe_bind === null ? '' : String(src.probe_bind).trim()
    cfg.probe_bind = bind || null
  }
  return sysRequest('/sys/topology', {
    method: 'POST',
    body: { topology: cfg },
    auth: true,
    timeoutMs: 35_000,
  })
}

export function confirmSysTopology({ id, nonce, token } = {}) {
  return sysRequest('/sys/topology/confirm', {
    method: 'POST',
    body: {
      id: String(id || '').trim(),
      nonce: String(nonce || '').trim(),
      token: String(token || '').trim(),
    },
    auth: true,
    timeoutMs: 15_000,
  })
}

export function getGeodataTags() {
  return sysRequest('/sys/geodata/tags', { method: 'GET', auth: true, timeoutMs: 8_000 })
}
