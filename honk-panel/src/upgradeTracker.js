import { computed, reactive } from 'vue'
import { getSysHealth } from './api/sys.js'
import { checkCoreUpdate, mapUpgradeStage, streamUpgradeJob } from './api/updater.js'

const STORAGE_KEY = 'flit.upgrade.active'
const ACTIVE_TTL_MS = 10 * 60 * 1000
const RECOVER_INTERVAL_MS = 2000
const RECOVER_MAX_MS = 120 * 1000

export const upgradeState = reactive({
  visible: false,
  status: 'idle', // 'idle' | 'running' | 'recovering' | 'done' | 'error'
  progress: 0,
  pctLabel: '0%',
  title: '',
  detail: '',
  jobId: '',
  source: '',
  beforeVersion: '',
  targetVersion: '',
  installedVersion: '',
  lastEventId: 0,
  recoverAttempt: 0,
  recoverElapsedSec: 0,
  error: '',
})

export const isUpgrading = computed(
  () => upgradeState.status === 'running' || upgradeState.status === 'recovering'
)

let runId = 0
let abortCtrl = null
let delayTimer = null

function readSaved() {
  try {
    const raw = globalThis.sessionStorage?.getItem(STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object') return null
    if (!parsed.startedAt || Date.now() - Number(parsed.startedAt) > ACTIVE_TTL_MS) {
      clearSaved()
      return null
    }
    return parsed
  } catch {
    return null
  }
}

function writeSaved(startedAt = Date.now()) {
  try {
    globalThis.sessionStorage?.setItem(
      STORAGE_KEY,
      JSON.stringify({
        jobId: upgradeState.jobId,
        source: upgradeState.source,
        beforeVersion: upgradeState.beforeVersion,
        targetVersion: upgradeState.targetVersion,
        lastEventId: upgradeState.lastEventId,
        startedAt,
      })
    )
  } catch {
    // ignore storage errors
  }
}

function clearSaved() {
  try {
    globalThis.sessionStorage?.removeItem(STORAGE_KEY)
  } catch {
    // ignore storage errors
  }
}

function cancelActive() {
  runId += 1
  if (abortCtrl) {
    abortCtrl.abort()
    abortCtrl = null
  }
  if (delayTimer) {
    clearTimeout(delayTimer)
    delayTimer = null
  }
}

function sleep(ms, id) {
  return new Promise((resolve) => {
    delayTimer = setTimeout(() => {
      delayTimer = null
      resolve(id === runId)
    }, ms)
  })
}

function applyMapped(mapped) {
  upgradeState.status = mapped.status
  upgradeState.progress = mapped.pct
  upgradeState.pctLabel = mapped.pctLabel
  upgradeState.title = mapped.title
  upgradeState.detail = mapped.detail
}

async function resolveDone(id, knownVersion = '') {
  if (id !== runId) return
  let installed = knownVersion || upgradeState.installedVersion || ''
  if (!installed) {
    try {
      const info = await checkCoreUpdate()
      if (id !== runId) return
      if (info?.current) installed = info.current
    } catch {
      // fall back to targetVersion
    }
  }
  upgradeState.installedVersion = installed || upgradeState.targetVersion
  clearSaved()
  applyMapped(
    mapUpgradeStage({
      state: 'succeeded',
      progress: 100,
      targetVersion: upgradeState.targetVersion,
      installedVersion: upgradeState.installedVersion,
    })
  )
}

function resolveError(id, errMsg, state = 'failed') {
  if (id !== runId) return
  upgradeState.error = String(errMsg || '升级失败')
  clearSaved()
  applyMapped(
    mapUpgradeStage({
      state,
      progress: 100,
      error: upgradeState.error,
      targetVersion: upgradeState.targetVersion,
    })
  )
}

async function runLoop(id, startedAt) {
  const recoverStart = { t: 0 }

  while (id === runId) {
    if (upgradeState.jobId) {
      let terminal = null
      abortCtrl = new AbortController()
      try {
        await streamUpgradeJob({
          jobId: upgradeState.jobId,
          sinceEventId: upgradeState.lastEventId,
          signal: abortCtrl.signal,
          onJob: (job) => {
            if (id !== runId || !job) return
            const tv = job.result?.target_version || job.payload?.target_version || ''
            if (tv) {
              upgradeState.targetVersion = tv
              writeSaved(startedAt)
            }
            const jState = String(job.state || '')
            if (jState === 'succeeded' || jState === 'failed' || jState === 'cancelled') {
              terminal = job
              abortCtrl?.abort()
              return
            }
            applyMapped(
              mapUpgradeStage({
                state: jState,
                progress: job.progress ?? upgradeState.progress,
                targetVersion: upgradeState.targetVersion,
              })
            )
          },
          onEvent: (ev, frameId) => {
            if (id !== runId || !ev) return
            const eid = Number(ev.id ?? frameId ?? 0)
            if (Number.isFinite(eid) && eid > upgradeState.lastEventId) {
              upgradeState.lastEventId = eid
              writeSaved(startedAt)
            }
            applyMapped(
              mapUpgradeStage({
                state: 'running',
                progress: ev.progress ?? upgradeState.progress,
                message: ev.message || '',
                targetVersion: upgradeState.targetVersion,
              })
            )
          },
        })
      } catch (err) {
        if (id !== runId) return
        if (!terminal && err?.name === 'AbortError') return
      } finally {
        abortCtrl = null
      }

      if (id !== runId) return
      if (terminal) {
        const jState = String(terminal.state || '')
        if (jState === 'succeeded') {
          await resolveDone(id, terminal.result?.installed_version || terminal.result?.target_version || '')
          return
        }
        const errText = String(terminal.error || '')
        if (errText.includes('interrupted_by_daemon_restart')) {
          try {
            const info = await checkCoreUpdate()
            if (id !== runId) return
            if (
              info?.current &&
              ((upgradeState.beforeVersion && info.current !== upgradeState.beforeVersion) ||
                (upgradeState.targetVersion && info.current === upgradeState.targetVersion))
            ) {
              await resolveDone(id, info.current)
              return
            }
          } catch {
            // fall through to error
          }
        }
        resolveError(id, errText || '升级未完成', jState === 'cancelled' ? 'cancelled' : 'failed')
        return
      }
    }

    // Stream closed/disconnected or no jobId -> poll /sys/health until gateway recovers
    if (!recoverStart.t) recoverStart.t = Date.now()
    let recovered = false
    while (id === runId && Date.now() - recoverStart.t < RECOVER_MAX_MS) {
      upgradeState.recoverAttempt += 1
      upgradeState.recoverElapsedSec = Math.round((Date.now() - recoverStart.t) / 1000)
      applyMapped(
        mapUpgradeStage({
          recovering: true,
          recoverAttempt: upgradeState.recoverAttempt,
          recoverElapsedSec: upgradeState.recoverElapsedSec,
          targetVersion: upgradeState.targetVersion,
        })
      )
      const h = await getSysHealth(3000)
      if (id !== runId) return
      if (h && h.status === 'ok') {
        recovered = true
        break
      }
      const ok = await sleep(RECOVER_INTERVAL_MS, id)
      if (!ok) return
    }

    if (!recovered) {
      resolveError(id, '等待网关恢复超时（120s），请检查设备状态')
      return
    }

    // Gateway is back online: check if installed version changed
    try {
      const info = await checkCoreUpdate()
      if (id !== runId) return
      if (
        info?.current &&
        upgradeState.beforeVersion &&
        info.current !== upgradeState.beforeVersion
      ) {
        await resolveDone(id, info.current)
        return
      }
    } catch {
      // retry via SSE or short version poll
    }

    if (upgradeState.jobId) {
      recoverStart.t = 0
      upgradeState.recoverAttempt = 0
      upgradeState.recoverElapsedSec = 0
      const ok = await sleep(800, id)
      if (!ok) return
      continue
    }

    // No jobId fallback: poll checkCoreUpdate up to 3 times then finish cleanly
    for (let i = 0; i < 3; i += 1) {
      const ok = await sleep(2000, id)
      if (!ok) return
      try {
        const info = await checkCoreUpdate()
        if (id !== runId) return
        if (
          info?.current &&
          (!upgradeState.beforeVersion || info.current !== upgradeState.beforeVersion)
        ) {
          await resolveDone(id, info.current)
          return
        }
      } catch {
        // continue
      }
    }
    resolveError(id, '网关已重启，请刷新页面确认当前版本')
    return
  }
}

export function startUpgradeTracking({
  jobId = '',
  source = 'online',
  beforeVersion = '',
  targetVersion = '',
  lastEventId = 0,
  startedAt = Date.now(),
} = {}) {
  cancelActive()
  const id = runId
  upgradeState.visible = true
  upgradeState.jobId = String(jobId || '').trim()
  upgradeState.source = String(source || 'online')
  upgradeState.beforeVersion = String(beforeVersion || '').trim()
  upgradeState.targetVersion = String(targetVersion || '').trim()
  upgradeState.installedVersion = ''
  upgradeState.lastEventId = Number.isFinite(Number(lastEventId)) ? Math.max(0, Math.trunc(Number(lastEventId))) : 0
  upgradeState.recoverAttempt = 0
  upgradeState.recoverElapsedSec = 0
  upgradeState.error = ''
  applyMapped(
    mapUpgradeStage({
      state: 'queued',
      progress: 10,
      targetVersion: upgradeState.targetVersion,
    })
  )
  writeSaved(startedAt)
  void runLoop(id, startedAt)
}

export function resumeUpgradeTracking() {
  if (isUpgrading.value) return
  const saved = readSaved()
  if (!saved) return
  startUpgradeTracking(saved)
}

export function dismissUpgradeBanner() {
  cancelActive()
  clearSaved()
  upgradeState.visible = false
  upgradeState.status = 'idle'
  upgradeState.progress = 0
  upgradeState.pctLabel = '0%'
  upgradeState.title = ''
  upgradeState.detail = ''
  upgradeState.error = ''
}

export function stopUpgradeTracking() {
  cancelActive()
}
