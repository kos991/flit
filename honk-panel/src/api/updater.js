import { getOrigin, getToken, ApiError } from './honk.js'

const RELEASES_API = 'https://api.github.com/repos/daeuniverse/honk/releases?per_page=10'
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

function extractUpdaterError(payload, fallbackCode, fallbackMessage) {
  const errObj = payload && typeof payload.error === 'object' ? payload.error : null
  const code = errObj?.code || (typeof payload?.error === 'string' ? payload.error : '') || fallbackCode
  const message = errObj?.message || payload?.message || fallbackMessage
  return { code, message }
}

async function fallbackGithubCheck(currentVersion) {
  const res = await fetch(RELEASES_API, {
    headers: { Accept: 'application/vnd.github+json' },
  })
  if (!res.ok) throw new ApiError(res.status, 'github_error', '无法连接上游版本源')
  const list = await res.json()
  const valid = (Array.isArray(list) ? list : []).filter(
    (r) => !r.draft && parseSemver(r.tag_name || '')
  )
  if (!valid.length) throw new ApiError(502, 'no_release', '未读取到有效发行版本')
  valid.sort((a, b) => compareSemver(b.tag_name, a.tag_name))
  const best = valid[0]
  const cur = currentVersion || 'v0.0.0'
  return {
    core_checked: true,
    current: cur,
    latest: best.tag_name,
    has_update: compareSemver(best.tag_name, cur) > 0,
    published_at: best.published_at || null,
    html_url: best.html_url || 'https://github.com/daeuniverse/honk/releases',
    via_fallback: true,
  }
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
    if (payload.managed_by_bundle) {
      return payload
    }
    if (payload.core_checked === false || !payload.latest) {
      try {
        const fb = await fallbackGithubCheck(currentVersion || payload.current)
        return { ...fb, geodata: payload.geodata || { checked: false, has_update: false } }
      } catch {
        return payload
      }
    }
    return payload
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) throw err
    const fb = await fallbackGithubCheck(currentVersion)
    return { ...fb, geodata: { checked: false, has_update: false } }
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
