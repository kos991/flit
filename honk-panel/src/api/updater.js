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
