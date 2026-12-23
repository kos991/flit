import { getOrigin, getToken, ApiError } from './honk.js'

const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/

export function parseSemver(tag) {
  if (typeof tag !== 'string') return null
  const m = SEMVER_RE.exec(tag.trim())
  if (!m) return null
  const major = Number(m[1])
  const minor = Number(m[2])
  const patch = Number(m[3])
  const pre = m[4] || ''
  return { major, minor, patch, pre }
}

export function compareSemver(a, b) {
  const sa = parseSemver(a)
  const sb = parseSemver(b)
  if (!sa || !sb) return 0
  if (sa.major !== sb.major) return sa.major - sb.major
  if (sa.minor !== sb.minor) return sa.minor - sb.minor
  if (sa.patch !== sb.patch) return sa.patch - sb.patch
  if (!sa.pre && !sb.pre) return 0
  if (!sa.pre) return 1
  if (!sb.pre) return -1
  const pa = sa.pre.split('.')
  const pb = sb.pre.split('.')
  const len = Math.max(pa.length, pb.length)
  for (let i = 0; i < len; i++) {
    if (pa[i] === undefined) return -1
    if (pb[i] === undefined) return 1
    const na = /^\d+$/.test(pa[i]) ? Number(pa[i]) : null
    const nb = /^\d+$/.test(pb[i]) ? Number(pb[i]) : null
    if (na !== null && nb !== null) {
      if (na !== nb) return na - nb
    } else if (na !== null) {
      return -1
    } else if (nb !== null) {
      return 1
    } else if (pa[i] !== pb[i]) {
      return pa[i] < pb[i] ? -1 : 1
    }
  }
  return 0
}

export function buildUpdaterUrl(pathname) {
  const url = new URL(getOrigin())
  const raw = String(pathname || '').trim()
  const normalized = raw.startsWith('/sys/updater/')
    ? raw
    : `/sys/updater${raw.startsWith('/') ? raw : `/${raw}`}`
  url.pathname = normalized
  url.search = ''
  return url
}

function buildSysUrl(pathname) {
  const url = new URL(getOrigin())
  const raw = String(pathname || '').trim()
  url.pathname = raw.startsWith('/') ? raw : `/${raw}`
  url.search = ''
  return url
}

function extractUpdaterError(payload, fallbackCode, fallbackMessage) {
  const errObj = payload && typeof payload.error === 'object' ? payload.error : null
  const code = errObj?.code || (typeof payload?.error === 'string' ? payload.error : '') || fallbackCode
  const message = errObj?.message || payload?.message || fallbackMessage
  return { code, message }
}

export async function checkCoreUpdate(currentVersion) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 15_000)
  try {
    const res = await fetch(buildUpdaterUrl('/check'), {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${getToken()}`,
        Accept: 'application/json',
      },
      signal: controller.signal,
    })
    const payload = await res.json().catch(() => ({}))
    if (!res.ok) {
      const { code, message } = extractUpdaterError(payload, 'check_failed', '版本检查失败')
      throw new ApiError(res.status, code, message)
    }
    const cur = payload.current || currentVersion || ''
    const latest = payload.latest || null
    const hasUpdate =
      typeof payload.has_update === 'boolean'
        ? payload.has_update
        : Boolean(latest && cur && compareSemver(latest, cur) > 0)
    return {
      ...payload,
      current: cur,
      latest,
      has_update: hasUpdate,
      geodata: payload.geodata || { checked: false, has_update: false },
    }
  } catch (err) {
    if (err instanceof ApiError) throw err
    throw new ApiError(0, 'updater_unreachable', '无法连接网关更新服务')
  } finally {
    clearTimeout(timer)
  }
}

export async function saveManifestUrl(manifestUrl) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 10_000)
  try {
    const res = await fetch(buildUpdaterUrl('/manifest'), {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${getToken()}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ manifest_url: String(manifestUrl || '').trim() }),
      signal: controller.signal,
    })
    const payload = await res.json().catch(() => ({}))
    if (!res.ok) {
      const { code, message } = extractUpdaterError(payload, 'manifest_failed', '保存更新源地址失败')
      throw new ApiError(res.status, code, message)
    }
    return payload
  } finally {
    clearTimeout(timer)
  }
}

export async function uploadDebPackage(file) {
  const form = new FormData()
  form.append('package', file)
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 300_000)
  try {
    const res = await fetch(buildUpdaterUrl('/upload'), {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${getToken()}`,
        Accept: 'application/json',
      },
      body: form,
      signal: controller.signal,
    })
    const payload = await res.json().catch(() => ({}))
    if (!res.ok) {
      const { code, message } = extractUpdaterError(payload, 'upload_failed', '离线安装包上传失败')
      throw new ApiError(res.status, code, message)
    }
    return payload
  } catch (err) {
    if (err instanceof ApiError) throw err
    throw new ApiError(0, 'upload_unreachable', '上传安装包时连接中断')
  } finally {
    clearTimeout(timer)
  }
}

export async function fetchUiMeta() {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 5_000)
  try {
    const res = await fetch(buildUpdaterUrl('/ui-meta'), {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    })
    if (!res.ok) return null
    return await res.json().catch(() => null)
  } catch {
    return null
  } finally {
    clearTimeout(timer)
  }
}

export async function saveUiMeta(consoleTitle) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 8_000)
  try {
    const res = await fetch(buildUpdaterUrl('/ui-meta'), {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${getToken()}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ console_title: consoleTitle }),
      signal: controller.signal,
    })
    const payload = await res.json().catch(() => ({}))
    if (!res.ok) {
      const { code, message } = extractUpdaterError(payload, 'ui_meta_failed', '保存控制台名称失败')
      throw new ApiError(res.status, code, message)
    }
    return payload
  } finally {
    clearTimeout(timer)
  }
}

export async function upgradeCore() {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 180_000)
  try {
    const res = await fetch(buildUpdaterUrl('/upgrade'), {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${getToken()}`,
        Accept: 'application/json',
      },
      signal: controller.signal,
    })
    const payload = await res.json().catch(() => ({}))
    if (!res.ok) {
      const { code, message } = extractUpdaterError(payload, 'upgrade_failed', '内核升级服务请求失败')
      throw new ApiError(res.status, code, message)
    }
    return payload
  } catch (err) {
    if (err instanceof ApiError) throw err
    throw new ApiError(0, 'updater_unreachable', '无法连接控制面升级服务')
  } finally {
    clearTimeout(timer)
  }
}

export function parseSseChunk(buffer, onFrame) {
  const normalized = String(buffer || '').replace(/\r\n/g, '\n')
  const parts = normalized.split('\n\n')
  const remainder = parts.pop() ?? ''
  for (const block of parts) {
    if (!block.trim()) continue
    let id = null
    let event = 'message'
    const dataLines = []
    for (const line of block.split('\n')) {
      if (!line || line.startsWith(':')) continue
      const colon = line.indexOf(':')
      const field = colon === -1 ? line : line.slice(0, colon)
      let value = colon === -1 ? '' : line.slice(colon + 1)
      if (value.startsWith(' ')) value = value.slice(1)
      if (field === 'id') {
        const parsed = Number(value)
        id = Number.isFinite(parsed) ? parsed : value
      } else if (field === 'event') {
        event = value.trim() || 'message'
      } else if (field === 'data') {
        dataLines.push(value)
      }
    }
    if (dataLines.length && typeof onFrame === 'function') {
      onFrame({ id, event, data: dataLines.join('\n') })
    }
  }
  return remainder
}

export async function streamUpgradeJob({ jobId, sinceEventId = 0, onJob, onEvent, signal } = {}) {
  const url = buildSysUrl('/sys/jobs/stream')
  if (jobId) url.searchParams.set('job_id', String(jobId))
  const cursor = Number.isFinite(Number(sinceEventId)) ? Math.max(0, Math.trunc(Number(sinceEventId))) : 0
  if (cursor > 0) url.searchParams.set('since_event_id', String(cursor))
  const headers = {
    Authorization: `Bearer ${getToken()}`,
    Accept: 'text/event-stream',
  }
  if (cursor > 0) headers['Last-Event-ID'] = String(cursor)

  let res
  try {
    res = await fetch(url, {
      method: 'GET',
      headers,
      cache: 'no-store',
      signal,
    })
  } catch (err) {
    if (err?.name === 'AbortError') throw err
    throw new ApiError(0, 'stream_unreachable', '升级进度连接中断')
  }
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}))
    const { code, message } = extractUpdaterError(payload, 'stream_failed', `升级进度流异常 (HTTP ${res.status})`)
    throw new ApiError(res.status, code, message)
  }
  if (!res.body || typeof res.body.getReader !== 'function') {
    throw new ApiError(0, 'stream_unsupported', '当前浏览器不支持 SSE 进度流')
  }

  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      buffer = parseSseChunk(buffer, (frame) => {
        let parsed = null
        try {
          parsed = JSON.parse(frame.data)
        } catch {
          return
        }
        if (frame.event === 'job' && typeof onJob === 'function') {
          onJob(parsed, frame.id)
        } else if (frame.event === 'job_event' && typeof onEvent === 'function') {
          onEvent(parsed, frame.id)
        } else if (frame.event === 'error') {
          throw new ApiError(502, 'stream_error', parsed?.error || '进度流返回错误')
        }
      })
    }
    buffer += decoder.decode()
    if (buffer.trim()) {
      parseSseChunk(`${buffer}\n\n`, (frame) => {
        let parsed = null
        try {
          parsed = JSON.parse(frame.data)
        } catch {
          return
        }
        if (frame.event === 'job' && typeof onJob === 'function') onJob(parsed, frame.id)
        else if (frame.event === 'job_event' && typeof onEvent === 'function') onEvent(parsed, frame.id)
      })
    }
  } finally {
    try {
      await reader.cancel()
    } catch {
      // ignore cancel errors on closed stream
    }
  }
}

export function mapUpgradeStage({
  state = '',
  progress = 0,
  message = '',
  recovering = false,
  recoverAttempt = 0,
  recoverElapsedSec = 0,
  targetVersion = '',
  installedVersion = '',
  error = '',
} = {}) {
  const num = Number.isFinite(Number(progress)) ? Math.max(0, Math.min(100, Math.round(Number(progress)))) : 0
  const verLabel = (installedVersion || targetVersion || '').trim()
  const msg = String(message || '').toLowerCase()

  if (state === 'succeeded') {
    return {
      status: 'done',
      pct: 100,
      pctLabel: '100%',
      title: verLabel ? `已升级至 v${verLabel.replace(/^v/, '')}` : '固件升级已完成',
      detail: '控制面已恢复正常，点击刷新载入新界面',
    }
  }
  if (state === 'failed' || state === 'cancelled') {
    const errText = String(error || message || '').trim()
    return {
      status: 'error',
      pct: 100,
      pctLabel: state === 'cancelled' ? '已取消' : '已回滚',
      title: state === 'cancelled' ? '升级任务已取消' : '升级失败，已保留或回滚原版本',
      detail: errText || '请检查更新源或稍后重试',
    }
  }
  if (recovering) {
    return {
      status: 'recovering',
      pct: 90,
      pctLabel: '恢复中',
      title: '网关重启中，等待恢复上线',
      detail: `第 ${Math.max(1, recoverAttempt)} 次探测 /sys/health · 已等待 ${Math.max(0, Math.round(recoverElapsedSec))}s`,
    }
  }
  if (msg.includes('flit-upgrade-worker') || msg.includes('launching detached') || num >= 75) {
    return {
      status: 'running',
      pct: Math.max(num, 75),
      pctLabel: `${Math.max(num, 75)}%`,
      title: '正在安装并重启网关服务',
      detail: '30 秒健康门控守护中，异常自动回滚',
    }
  }
  if (msg.includes('downloading') || num >= 30) {
    return {
      status: 'running',
      pct: Math.max(num, 30),
      pctLabel: `${Math.max(num, 30)}%`,
      title: '正在下载并校验安装包',
      detail: targetVersion ? `目标版本 v${targetVersion.replace(/^v/, '')} · SHA256 校验` : 'SHA256 完整性校验',
    }
  }
  if (msg.includes('fetching') || num >= 15) {
    return {
      status: 'running',
      pct: Math.max(num, 15),
      pctLabel: `${Math.max(num, 15)}%`,
      title: '正在拉取更新清单',
      detail: '核对最新版本与架构包校验和',
    }
  }
  return {
    status: 'running',
    pct: Math.max(num, 10),
    pctLabel: `${Math.max(num, 10)}%`,
    title: '已提交后台升级任务',
    detail: targetVersion ? `准备升级至 v${targetVersion.replace(/^v/, '')}` : '正在初始化升级流水线',
  }
}

export async function exportFlitBackup({ passphrase, includeAdminDb = false }) {
  const res = await fetch(buildSysUrl('/sys/backup/export'), {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${getToken()}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ passphrase, include_admin_db: Boolean(includeAdminDb) }),
  })
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}))
    const { code, message } = extractUpdaterError(payload, 'backup_export_failed', '导出加密备份失败')
    throw new ApiError(res.status, code, message)
  }
  const blob = await res.blob()
  const filename = `flit-backup-${new Date().toISOString().slice(0, 10)}.flitbak`
  if (typeof document !== 'undefined') {
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return { filename, size: blob.size }
}

export async function importFlitBackup({ file, passphrase }) {
  const form = new FormData()
  form.append('backup', file)
  form.append('passphrase', passphrase)
  const res = await fetch(buildSysUrl('/sys/backup/import'), {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${getToken()}`,
      Accept: 'application/json',
    },
    body: form,
  })
  const payload = await res.json().catch(() => ({}))
  if (!res.ok) {
    const { code, message } = extractUpdaterError(payload, 'backup_import_failed', '恢复加密备份失败')
    throw new ApiError(res.status, code, message)
  }
  return payload
}

export async function factoryReset(confirmText) {
  const res = await fetch(buildSysUrl('/sys/factory-reset'), {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${getToken()}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({ confirm: confirmText }),
  })
  const payload = await res.json().catch(() => ({}))
  if (!res.ok) {
    const { code, message } = extractUpdaterError(payload, 'factory_reset_failed', '恢复出厂设置失败')
    throw new ApiError(res.status, code, message)
  }
  return payload
}
