import { getOrigin, getToken, ApiError } from './honk.js'

const LEGACY_TRACE_PATHS = {
  '/trace': '/sys/trace/run',
  '/devices': '/sys/trace/devices',
  '/geo': '/sys/trace/geo',
  '/wan': '/sys/trace/wan',
  '/route': '/sys/trace/route',
  '/target': '/sys/trace/target',
  '/healthz': '/sys/trace/healthz',
}

export function resolveTracePath(path) {
  const raw = String(path || '').trim()
  if (raw.startsWith('/sys/trace/')) return raw
  const normalized = raw.startsWith('/') ? raw : `/${raw}`
  if (normalized.startsWith('/sys/trace/')) return normalized
  return LEGACY_TRACE_PATHS[normalized] || `/sys/trace${normalized}`
}

export async function traceRequest(path, params = {}, signal) {
  const url = new URL(getOrigin())
  url.pathname = resolveTracePath(path)
  url.search = new URLSearchParams(params).toString()
  const controller = new AbortController()
  const abort = () => controller.abort()
  if (signal?.aborted) abort()
  signal?.addEventListener('abort', abort, { once: true })
  // Includes two auth checks and the server's 75-second process deadline.
  const timer = setTimeout(abort, 100_000)
  try {
    const response = await fetch(url, {
      headers: { Authorization: `Bearer ${getToken()}`, Accept: 'application/json' },
      signal: controller.signal,
      redirect: 'error',
    })
    const payload = await response.json().catch(() => ({}))
    if (!response.ok) {
      const errCode = typeof payload?.error === 'string'
        ? payload.error
        : (payload?.error?.code || (response.status === 401 ? 'unauthorized' : 'trace_failed'))
      const messages = {
        unauthorized: '登录已失效，请重新登录',
        trace_busy: '诊断服务繁忙，请稍后重试',
        trace_timeout: '诊断超过 75 秒，请减少跳数后重试',
        invalid_target: '请输入合法的 IPv4 地址或主机名',
        origin_denied: '当前面板地址未获诊断服务允许',
      }
      throw new ApiError(response.status, errCode, messages[errCode] || '诊断服务请求失败')
    }
    return payload
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', abort)
  }
}

export async function getLanDevicesSnapshot(signal, { refresh = false } = {}) {
  try {
    const res = await traceRequest('/devices', refresh ? { refresh: '1' } : {}, signal)
    return {
      devices: Array.isArray(res?.devices) ? res.devices : [],
      timestampMs: Number(res?.timestamp_ms) || 0,
    }
  } catch (e) {
    console.warn('Failed to load LAN devices:', e)
    return { devices: [], timestampMs: 0 }
  }
}

export async function getLanDevices(signal, { refresh = false } = {}) {
  const snap = await getLanDevicesSnapshot(signal, { refresh })
  return snap.devices
}

export async function saveLanDeviceAlias({ key = '', mac = '', ip = '', alias = '', deviceType = '' } = {}) {
  const url = new URL(getOrigin())
  url.pathname = '/sys/trace/devices/alias'
  const response = await fetch(url, {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${getToken()}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({
      key,
      mac,
      ip,
      alias,
      device_type: deviceType,
    }),
    redirect: 'error',
  })
  const payload = await response.json().catch(() => ({}))
  if (!response.ok) {
    throw new ApiError(response.status, payload?.error || 'alias_save_failed', payload?.detail || '保存设备备注失败')
  }
  return payload
}

export async function getNodesGeo(refresh = false, signal) {
  try {
    const res = await traceRequest('/geo', refresh ? { refresh: '1' } : {}, signal)
    return res?.nodes || {}
  } catch (e) {
    console.warn('Failed to load nodes geo:', e)
    return {}
  }
}

export async function getGatewayWan(refresh = false, signal) {
  try {
    const res = await traceRequest('/wan', refresh ? { refresh: '1' } : {}, signal)
    return res?.gateway || null
  } catch (e) {
    console.warn('Failed to load gateway WAN IP:', e)
    return null
  }
}

export async function getNodeRoute(nodeId, refresh = false, signal) {
  if (!nodeId) return null
  const params = { node_id: nodeId }
  if (refresh) params.refresh = '1'
  return traceRequest('/route', params, signal)
}
