/**
 * honk native API client.
 *
 * Notes that cost us time and are encoded here on purpose:
 *  - The password field in auth JSON is literally named `password`.
 *  - Passwords must be 8..128 characters or the API answers 400.
 *  - Tokens carry `expires_at`; refresh before it lapses.
 *  - Config writes need `If-Match` with the current revision.
 *  - `block` is a dataplane outbound; DNS request routing uses `reject`.
 */

const TOKEN_KEY = 'honk.token'
const TOKEN_EXP_KEY = 'honk.tokenExpires'
const ORIGIN_KEY = 'honk.origin'

let unauthorizedHandler = null

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = typeof fn === 'function' ? fn : null
}

function storage() {
  return typeof globalThis !== 'undefined' && globalThis.localStorage ? globalThis.localStorage : null
}

export function getOrigin() {
  const s = storage()
  const saved = s && !globalThis.document?.querySelector('meta[name="flit-same-origin"]')
    ? s.getItem(ORIGIN_KEY)
    : ''
  if (saved) return saved
  if (typeof globalThis !== 'undefined' && globalThis.window?.location?.origin) {
    return globalThis.window.location.origin
  }
  return ''
}

export function setOrigin(origin) {
  const s = storage()
  if (s) s.setItem(ORIGIN_KEY, String(origin || '').replace(/\/+$/, ''))
}

export function getToken() {
  const s = storage()
  return (s && s.getItem(TOKEN_KEY)) || ''
}

export function getTokenExpiry() {
  const s = storage()
  const raw = s ? s.getItem(TOKEN_EXP_KEY) : null
  return raw ? new Date(raw) : null
}

export function isTokenFresh(skewMs = 60_000) {
  const exp = getTokenExpiry()
  if (!exp) return false
  return exp.getTime() - Date.now() > skewMs
}

export function clearSession() {
  const s = storage()
  if (!s) return
  s.removeItem(TOKEN_KEY)
  s.removeItem(TOKEN_EXP_KEY)
}

function storeSession(token, expiresAt) {
  const s = storage()
  if (!s) return
  s.setItem(TOKEN_KEY, token)
  if (expiresAt) s.setItem(TOKEN_EXP_KEY, expiresAt)
  else s.removeItem(TOKEN_EXP_KEY)
}

export function newIdempotencyKey() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return `honk-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`
}

function parseRetryAfterSeconds(raw) {
  if (raw == null || raw === '') return null
  const s = String(raw).trim()
  if (!s) return null
  if (/^\d+(?:\.\d+)?$/.test(s)) {
    const n = Number(s)
    return Number.isFinite(n) && n >= 0 ? n : null
  }
  const ts = Date.parse(s)
  if (!Number.isNaN(ts)) {
    const delta = (ts - Date.now()) / 1000
    return delta > 0 ? Math.ceil(delta) : 0
  }
  return null
}

function getHeader(headers, name) {
  if (!headers) return null
  if (typeof headers.get === 'function') {
    return headers.get(name) ?? headers.get(name.toLowerCase())
  }
  const lower = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v
  }
  return null
}

function hasHeader(headersObj, name) {
  const lower = name.toLowerCase()
  return Object.keys(headersObj || {}).some((k) => k.toLowerCase() === lower)
}

function formatIfMatch(ifMatch = '*') {
  if (!ifMatch || ifMatch === '*') return '*'
  const s = String(ifMatch)
  return s.startsWith('"') || s.startsWith('W/"') ? s : `"${s}"`
}

function toQueryString(params) {
  if (!params || typeof params !== 'object') return ''
  const entries = Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '')
  return entries.length ? new URLSearchParams(entries).toString() : ''
}

export class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message || code || `HTTP ${status}`)
    this.status = status
    this.code = code
    this.details = details
  }
}

async function request(path, { method = 'GET', body, headers = {}, auth = true, idempotent = false } = {}) {
  const url = getOrigin() + path
  const h = { Accept: 'application/json', ...headers }
  if (body !== undefined && !hasHeader(h, 'Content-Type')) {
    h['Content-Type'] = 'application/json'
  }
  if (idempotent && !hasHeader(h, 'Idempotency-Key')) {
    h['Idempotency-Key'] = newIdempotencyKey()
  }
  if (auth) {
    const token = getToken()
    if (token) h.Authorization = 'Bearer ' + token
  }

  let res
  try {
    res = await fetch(url, {
      method,
      headers: h,
      cache: 'no-store',
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch (err) {
    throw new ApiError(0, 'network_error', `无法连接 ${getOrigin()}：${err.message}`)
  }

  const text = await res.text()
  let payload = null
  if (text) {
    try {
      payload = JSON.parse(text)
    } catch {
      payload = { raw: text }
    }
  }

  if (!res.ok) {
    const err = payload && payload.error ? payload.error : {}
    if (res.status === 401 && auth) {
      clearSession()
      if (unauthorizedHandler) {
        try {
          unauthorizedHandler()
        } catch {
          /* ignore listener errors */
        }
      }
    }
    throw new ApiError(res.status, err.code || 'http_error', err.message || `HTTP ${res.status}`, err.details)
  }

  if (res.status === 202 && payload && typeof payload === 'object' && !Array.isArray(payload)) {
    const retryAfter = parseRetryAfterSeconds(getHeader(res.headers, 'Retry-After'))
    if (retryAfter !== null) {
      payload.retryAfter = retryAfter
    }
  }

  return payload
}

/* ---------- auth ---------- */

export async function discovery() {
  return request('/api', { auth: false })
}

/** honk calls the password field `password`, that is not a typo. */
export async function login(username, password) {
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    throw new ApiError(400, 'invalid_request', '密码必须为 8–128 个字符')
  }
  const data = await request('/api/v1/auth/login', {
    method: 'POST',
    auth: false,
    body: { username, password: password },
  })
  storeSession(data.token, data.expires_at)
  return data
}

export async function setupAdmin(username, password) {
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    throw new ApiError(400, 'invalid_request', '密码必须为 8–128 个字符')
  }
  const data = await request('/api/v1/auth/setup', {
    method: 'POST',
    auth: false,
    body: { username, password: password },
  })
  storeSession(data.token, data.expires_at)
  return data
}

export async function logout() {
  try {
    await request('/api/v1/auth/logout', { method: 'POST' })
  } catch {
    /* session may already be gone */
  }
  clearSession()
}

/* ---------- read ---------- */

export const version = () => request('/api/v1/version')
export const capabilities = () => request('/api/v1/capabilities')
export const runtime = (detail = 'summary') => request(`/api/v1/runtime?detail=${detail}`)
export const runtimeOutbounds = () => request('/api/v1/runtime/outbounds')
export const runtimeMemory = () => request('/api/v1/runtime/memory')
export const trafficHistory = (windowSeconds = 600, maxPoints = 240) =>
  request(`/api/v1/runtime/traffic/history?window_seconds=${windowSeconds}&max_points=${maxPoints}`)
export const memoryHistory = (windowSeconds = 600, maxPoints = 240) =>
  request(`/api/v1/runtime/memory/history?window_seconds=${windowSeconds}&max_points=${maxPoints}`)

export const nodes = () => request('/api/v1/nodes')
export const groups = () => request('/api/v1/groups')
export const groupDetail = (groupId) =>
  request(`/api/v1/groups/${encodeURIComponent(groupId)}`)
export const providers = () => request('/api/v1/providers')
export const rules = () => request('/api/v1/rules')
export const dnsRules = () => request('/api/v1/dns/rules')
export const config = () => request('/api/v1/config')
export const connections = (params = {}) => {
  const q = new URLSearchParams({ detail: 'full', limit: '200', ...params })
  return request(`/api/v1/connections?${q}`)
}
export const dnsCache = () => request('/api/v1/dns/cache')
export const datapath = () => request('/api/v1/datapath')

/* ---------- write ---------- */

export const addNode = (name, link) =>
  request('/api/v1/nodes', { method: 'POST', body: { name, link } })

export const deleteNode = (id) => request(`/api/v1/nodes/${id}`, { method: 'DELETE' })

/**
 * 切换分组选中成员。honk 的字段名是 `network`，不是 `transport`——
 * 传 transport 会得到 400 Invalid or unsupported group patch。
 */
export const selectGroupMember = (groupId, memberId, network = 'both') =>
  request(`/api/v1/groups/${groupId}/selection`, {
    method: 'PUT',
    body: { member_id: memberId, network },
  })

export const clearGroupSelection = (groupId, network = 'both') =>
  request(`/api/v1/groups/${groupId}/selection?network=${network}`, { method: 'DELETE' })

export const patchGroupConfig = (groupId, patch, ifMatch = '*') => {
  const body = Array.isArray(patch)
    ? patch
    : patch && typeof patch === 'object'
      ? Object.entries(patch).map(([k, v]) => ({
          op: 'replace',
          path: k.startsWith('/') ? k : `/${k}`,
          value: v,
        }))
      : []
  return request(`/api/v1/groups/${encodeURIComponent(groupId)}/config`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json-patch+json',
      'If-Match': formatIfMatch(ifMatch),
    },
    body,
    idempotent: true,
  })
}

export const addProvider = (name, url, opts = {}) =>
  request('/api/v1/providers', {
    method: 'POST',
    body: { name, kind: 'subscription', url, ...opts },
  })

export const refreshProvider = (id) =>
  request(`/api/v1/providers/${id}/refresh`, { method: 'POST', idempotent: true })

export const deleteProvider = (id) => request(`/api/v1/providers/${id}`, { method: 'DELETE' })

/**
 * honk 的 probe 请求体是扁平的，字段名踩过坑：
 *   { kind, target: { type, group_id|node_id }, transport: ['tcp'], ip_version, warmth }
 * 少任何一个都回 400。
 */
export const probe = (body) =>
  request('/api/v1/probes', { method: 'POST', body, idempotent: true })

export const probeGroup = (
  groupId,
  { kind = 'tcp_connect', transport = ['tcp'], ipVersion = 'ipv4', warmth = 'cold', ...rest } = {}
) =>
  probe({
    kind,
    target: { type: 'group', group_id: groupId },
    transport: Array.isArray(transport) ? transport : [transport],
    ip_version: ipVersion,
    warmth,
    ...rest,
  })

/**
 * 轮询 operation 直到结束。测速是异步 job，提交后必须等它成功，
 * health 才会写回 /api/v1/nodes；固定 sleep 猜时间是错的。
 */
export async function waitForConfigWrite(response) {
  if (!response?.operation_id) return response
  const operation = await waitOperation(response.operation_id, { retryAfter: response.retryAfter })
  if (operation.status !== 'succeeded') {
    throw new ApiError(409, 'config_write_failed', operation.error?.message || '保存配置失败')
  }
  return operation
}

export async function waitOperation(opId, { timeoutMs = 35000, intervalMs = 700, retryAfter } = {}) {
  const id = typeof opId === 'object' && opId !== null ? opId.operation_id || opId.id : opId
  let nextRetryAfter = retryAfter ?? (typeof opId === 'object' && opId !== null ? opId.retryAfter : undefined)
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    let op = null
    try {
      op = await operation(id)
    } catch (e) {
      // 轮询期间的瞬时错误不当作失败，继续等
      if (e.status === 404) throw e
    }
    const status = op?.status
    if (status === 'succeeded' || status === 'failed' || status === 'cancelled') return op
    const ra = op?.retryAfter ?? op?.retry_after ?? nextRetryAfter
    nextRetryAfter = undefined
    const delayMs =
      ra != null && Number.isFinite(Number(ra))
        ? Math.max(700, Math.round(Number(ra) * 1000))
        : Math.max(150, intervalMs)
    const remaining = deadline - Date.now()
    if (remaining <= 0) break
    await new Promise((r) => setTimeout(r, Math.min(delayMs, remaining)))
  }
  throw new ApiError(408, 'timeout', '测速超时，请稍后重试')
}

export const probeNode = (
  nodeId,
  { kind = 'tcp_connect', transport = ['tcp'], ipVersion = 'ipv4', warmth = 'cold', ...rest } = {}
) =>
  probe({
    kind,
    target: { type: 'node', node_id: nodeId },
    transport: Array.isArray(transport) ? transport : [transport],
    ip_version: ipVersion,
    warmth,
    ...rest,
  })

export const closeConnections = (params = {}) => {
  const qs = toQueryString(params)
  return request(`/api/v1/connections${qs ? `?${qs}` : ''}`, { method: 'DELETE' })
}

export const closeConnection = (connectionId) =>
  request(`/api/v1/connections/${encodeURIComponent(connectionId)}`, { method: 'DELETE' })

/* ---------- config editing ---------- */

export const validateConfig = (contentOrSources, mode = 'syntax') => {
  const sources = Array.isArray(contentOrSources)
    ? contentOrSources
    : typeof contentOrSources === 'string'
      ? [{ path: 'config.d/30-routing.dae', content: contentOrSources }]
      : [contentOrSources]
  return request('/api/v1/config/validate', { method: 'POST', body: { mode, sources } })
}

/**
 * Whole-source replacement. If revision is provided, matches revision;
 * otherwise uses '*' to update and queue reload reliably.
 */
export const writeConfigSource = (sourceId, content, revision = '*') => {
  const ifMatch = formatIfMatch(revision)
  return request(`/api/v1/config/sources/${encodeURIComponent(sourceId)}`, {
    method: 'PUT',
    headers: { 'If-Match': ifMatch },
    body: { content },
    idempotent: true,
  })
}

export const createConfigSource = (path, content) =>
  request('/api/v1/config/sources', { method: 'POST', body: { path, content }, idempotent: true })

export const reloadConfig = () =>
  request('/api/v1/operations/reload', { method: 'POST', body: {}, idempotent: true })
export const suspendEngine = () =>
  request('/api/v1/operations/suspend', { method: 'POST', body: {}, idempotent: true })
export const resumeEngine = () =>
  request('/api/v1/operations/resume', { method: 'POST', body: {}, idempotent: true })
export const operation = (id) => request(`/api/v1/operations/${id}`)

/* ---------- DNS 缓存与日志 ---------- */

export const flushDnsCache = () => request('/api/v1/dns/cache/flush', { method: 'POST' })
export const deleteDnsCacheEntry = (entryId) =>
  request(`/api/v1/dns/cache/${encodeURIComponent(entryId)}`, { method: 'DELETE' })
export const deleteDnsCacheByName = (params = {}) => {
  const normalized = typeof params === 'string' ? { domain: params } : params
  const qs = toQueryString(normalized)
  return request(`/api/v1/dns/cache${qs ? `?${qs}` : ''}`, { method: 'DELETE' })
}
export const dnsLog = (limit = 100) => request(`/api/v1/dns/log?limit=${limit}`)
export const dnsQuery = (domainOrBody, types, opts = {}) => {
  let body
  if (domainOrBody && typeof domainOrBody === 'object') {
    body = domainOrBody
  } else {
    body = { domain: String(domainOrBody || '').trim() }
    if (Array.isArray(types)) {
      body.types = types
      if (types.length === 1) body.type = types[0]
    } else if (typeof types === 'string' && types) {
      body.type = types
    }
    if (opts && typeof opts === 'object') {
      Object.assign(body, opts)
    }
  }
  return request('/api/v1/dns/query', { method: 'POST', body })
}

/* ---------- 连接流 ---------- */

export const flows = (params = {}) => {
  const q = new URLSearchParams({ limit: '60', ...params })
  return request(`/api/v1/flows?${q}`)
}
export const flowDetail = (flowId) =>
  request(`/api/v1/flows/${encodeURIComponent(flowId)}`)

/* ---------- 运行时设置 ---------- */

export const runtimeSettings = () => request('/api/v1/runtime/settings')
export const patchRuntimeSettings = (body) =>
  request('/api/v1/runtime/settings', { method: 'PATCH', body })

/* ---------- 规则探测 ---------- */

/* honk 要求 input 对象；若传入 IP 则填入 dst_ip，若传入域名则启用 resolve: 'live' 并传入非 nexttrace 的默认 pname 以避免 indeterminate */
export const routingTrace = (target, port = 443, network = 'tcp') => {
  const raw = String(target || '').trim()
  const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw)
  const isIpv6 = raw.includes(':')
  const isIp = isIpv4 || isIpv6
  const input = {
    network,
    dst_port: Number(port) || 443,
    pname: 'browser',
    ...(isIp ? { dst_ip: raw } : { domain: raw }),
  }
  return request('/api/v1/routing/trace', {
    method: 'POST',
    body: { input },
  })
}

/* ---------- GeoIP / GeoSite 资产 ---------- */

export const geodataStatus = () => request('/api/v1/geodata')
/* honk rejects any body on geodata update */
export const updateGeodata = () =>
  request('/api/v1/geodata/update', { method: 'POST', idempotent: true })

/* ---------- x-honk 扩展接口 ---------- */

export const exportConfig = () => request('/api/v1/x-honk/config/export')
export const configRevisions = () => request('/api/v1/x-honk/config/revisions')
export const activateConfigRevision = (revision) =>
  request(`/api/v1/x-honk/config/revisions/${encodeURIComponent(revision)}/activate`, {
    method: 'POST',
    body: {},
    idempotent: true,
  })
export const runtimeMode = () => request('/api/v1/x-honk/runtime/mode')
export const setRuntimeMode = (body) =>
  request('/api/v1/x-honk/runtime/mode', { method: 'PUT', body })

/* ---------- Fetch-based SSE 流式订阅 ---------- */

/**
 * Pure SSE frame parser supporting multi-chunk streaming, CRLF/LF normalization,
 * `id:`, `event:`, multi-line `data:`, `retry:`, and `:keepalive` heartbeat comments.
 */
export function parseSseChunk(chunk, remainder = '') {
  let buf = String(remainder || '') + String(chunk || '')
  buf = buf.replace(/\r\n/g, '\n').replace(/\r(?!$)/g, '\n')

  const events = []
  const comments = []

  while (true) {
    while (buf.startsWith(':')) {
      const nl = buf.indexOf('\n')
      if (nl === -1) break
      const rawComment = buf.slice(1, nl)
      comments.push(rawComment.startsWith(' ') ? rawComment.slice(1) : rawComment)
      buf = buf.slice(nl + 1)
      if (buf.startsWith('\n')) buf = buf.slice(1)
    }

    while (buf.startsWith('\n')) {
      buf = buf.slice(1)
    }

    const sepIdx = buf.indexOf('\n\n')
    if (sepIdx === -1) break

    const rawFrame = buf.slice(0, sepIdx)
    buf = buf.slice(sepIdx + 2)

    let id
    let event = 'message'
    let retry
    const dataLines = []

    for (const line of rawFrame.split('\n')) {
      if (line === '') continue
      if (line.startsWith(':')) {
        const c = line.slice(1)
        comments.push(c.startsWith(' ') ? c.slice(1) : c)
        continue
      }
      const colon = line.indexOf(':')
      const field = colon === -1 ? line : line.slice(0, colon)
      let value = colon === -1 ? '' : line.slice(colon + 1)
      if (value.startsWith(' ')) value = value.slice(1)

      if (field === 'id') {
        if (!value.includes('\0')) id = value
      } else if (field === 'event') {
        event = value || 'message'
      } else if (field === 'data') {
        dataLines.push(value)
      } else if (field === 'retry') {
        if (/^\d+$/.test(value)) retry = Number(value)
      }
    }

    if (dataLines.length > 0) {
      const ev = { event, data: dataLines.join('\n') }
      if (id !== undefined) ev.id = id
      if (retry !== undefined) ev.retry = retry
      events.push(ev)
    }
  }

  return { events, comments, rest: buf }
}

function tryParseJson(raw) {
  if (typeof raw !== 'string' || !raw) return null
  try {
    return JSON.parse(raw)
  } catch {
    return null
  }
}

function abortableSleep(ms, signal) {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve()
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      resolve()
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

export function openSseStream(
  path,
  {
    query,
    onEvent,
    onStatus,
    signal,
    heartbeatTimeoutMs = 40_000,
    reconnectDelayMs = 1500,
    maxReconnectDelayMs = 15_000,
  } = {}
) {
  const master = new AbortController()
  let closed = false
  let activeConnCtrl = null
  let lastEventId = ''
  let serverRetryMs = null

  const close = () => {
    if (closed) return
    closed = true
    if (activeConnCtrl) activeConnCtrl.abort()
    master.abort()
    if (signal) signal.removeEventListener('abort', close)
    onStatus?.('closed')
  }

  if (signal) {
    if (signal.aborted) {
      close()
      return { close }
    }
    signal.addEventListener('abort', close, { once: true })
  }

  const qs = toQueryString(query)
  const fullPath = `${path}${qs ? `?${qs}` : ''}`

  ;(async () => {
    let attempt = 0
    while (!closed && !master.signal.aborted) {
      const connCtrl = new AbortController()
      activeConnCtrl = connCtrl
      let silenceTimer = null

      const armSilenceTimer = () => {
        if (silenceTimer) clearTimeout(silenceTimer)
        if (heartbeatTimeoutMs > 0) {
          silenceTimer = setTimeout(() => {
            connCtrl.abort()
          }, heartbeatTimeoutMs)
        }
      }

      try {
        onStatus?.(attempt === 0 ? 'connecting' : 'reconnecting', { attempt })
        const headers = { Accept: 'text/event-stream' }
        const token = getToken()
        if (token) headers.Authorization = 'Bearer ' + token
        if (lastEventId) headers['Last-Event-ID'] = lastEventId

        const res = await fetch(getOrigin() + fullPath, {
          method: 'GET',
          headers,
          cache: 'no-store',
          signal: connCtrl.signal,
        })

        if (res.status === 401) {
          clearSession()
          onStatus?.('error', new ApiError(401, 'unauthorized', '登录会话已失效'))
          close()
          return
        }

        if (!res.ok || !res.body) {
          throw new ApiError(res.status || 0, 'sse_error', `SSE 连接失败 (HTTP ${res.status})`)
        }

        attempt = 0
        onStatus?.('open')

        const reader = res.body.getReader()
        const decoder = new TextDecoder('utf-8')
        let rest = ''
        armSilenceTimer()

        try {
          while (!closed && !connCtrl.signal.aborted) {
            const { value, done } = await reader.read()
            if (done) break
            armSilenceTimer()
            const text = decoder.decode(value, { stream: true })
            const parsed = parseSseChunk(text, rest)
            rest = parsed.rest
            for (const ev of parsed.events) {
              if (ev.id !== undefined && ev.id !== '') lastEventId = ev.id
              if (ev.retry !== undefined) serverRetryMs = ev.retry
              onEvent?.({ ...ev, json: tryParseJson(ev.data) })
            }
          }
        } finally {
          if (silenceTimer) clearTimeout(silenceTimer)
          reader.cancel().catch(() => {})
        }
      } catch (err) {
        if (silenceTimer) clearTimeout(silenceTimer)
        if (closed || master.signal.aborted) break
        onStatus?.('error', err)
      } finally {
        if (activeConnCtrl === connCtrl) activeConnCtrl = null
      }

      if (closed || master.signal.aborted) break
      attempt += 1
      const baseDelay = serverRetryMs != null ? serverRetryMs : reconnectDelayMs
      const delay = Math.min(maxReconnectDelayMs, baseDelay * Math.pow(2, Math.min(attempt - 1, 4)))
      onStatus?.('reconnecting', { attempt, delayMs: delay })
      await abortableSleep(delay, master.signal)
    }
  })()

  return { close }
}

export const streamEvents = (opts = {}) => openSseStream('/api/v1/events', opts)
export const streamLogs = (opts = {}) => openSseStream('/api/v1/logs', opts)
export const getDeviceTraffic = () => request('/api/v1/devices/traffic')
