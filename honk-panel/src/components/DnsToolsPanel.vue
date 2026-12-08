<script setup>
import { computed, onMounted, ref } from 'vue'
import {
  dnsCache,
  flushDnsCache,
  deleteDnsCacheEntry,
  deleteDnsCacheByName,
  dnsQuery,
  dnsLog,
} from '../api/honk'

const emit = defineEmits(['changed'])

// 在线解析测试
const queryDomain = ref('')
const queryType = ref('A')
const queryCacheMode = ref('normal')
const querying = ref(false)
const queryResult = ref(null)
const queryError = ref('')

// 实时缓存
const cacheList = ref([])
const cacheTotal = ref(0)
const cacheLoading = ref(false)
const cacheFilter = ref('')
const flushing = ref(false)
const deletingKey = ref('')
const feedback = ref('')
const feedbackKind = ref('ok')

// 解析日志（按需展开）
const showLog = ref(false)
const logLoading = ref(false)
const logList = ref([])
const logError = ref('')

const shownCache = computed(() => {
  const q = cacheFilter.value.trim().toLowerCase()
  const list = q
    ? cacheList.value.filter((e) => (e.domain || '').toLowerCase().includes(q))
    : cacheList.value
  return list.slice(0, 80)
})

function extractAnswers(res) {
  if (!res || typeof res !== 'object') return []
  const raw = res.answers || res.records || res.ips || res.results || []
  if (!Array.isArray(raw)) return []
  return raw.map((a) => {
    if (typeof a === 'string') return a
    if (a && typeof a === 'object') {
      const val = a.value || a.data || a.address || a.ip || a.target || JSON.stringify(a)
      return [a.type, val, a.ttl != null ? `TTL ${a.ttl}s` : ''].filter(Boolean).join(' · ')
    }
    return String(a)
  })
}

function fmtTtl(entry) {
  if (!entry?.expires_at) return '—'
  const ms = new Date(entry.expires_at).getTime() - Date.now()
  if (ms <= 0) return '已过期'
  const s = Math.round(ms / 1000)
  return s > 60 ? `${Math.round(s / 60)} 分` : `${s} 秒`
}

function fmtTime(raw) {
  if (!raw) return '—'
  const d = new Date(raw)
  return Number.isNaN(d.getTime()) ? String(raw) : d.toLocaleTimeString('zh-CN', { hour12: false })
}

function statusTone(s) {
  if (!s) return ''
  return s === 'NOERROR' || s === 'OK' ? 'ok' : 'warn'
}

async function loadCache() {
  cacheLoading.value = true
  try {
    const res = await dnsCache()
    if (res) {
      cacheList.value = res.entries || []
      cacheTotal.value = res.total ?? cacheList.value.length
    }
  } catch (e) {
    feedback.value = '读取缓存失败：' + (e.message || '未知错误')
    feedbackKind.value = 'bad'
  } finally {
    cacheLoading.value = false
  }
}

async function runQuery() {
  const domain = queryDomain.value.trim()
  if (!domain || querying.value) return
  querying.value = true
  queryError.value = ''
  queryResult.value = null
  try {
    queryResult.value = await dnsQuery({
      domain,
      type: queryType.value,
      cache_mode: queryCacheMode.value,
    })
    loadCache()
  } catch (e) {
    queryError.value = e.message || '域名解析测试失败'
  } finally {
    querying.value = false
  }
}

async function doFlush() {
  if (!confirm('确定清空全部 DNS 缓存？后续解析将重新向上游查询。')) return
  flushing.value = true
  feedback.value = ''
  try {
    await flushDnsCache()
    feedback.value = 'DNS 缓存已清空'
    feedbackKind.value = 'ok'
    await loadCache()
    emit('changed')
  } catch (e) {
    feedback.value = '清空失败：' + (e.message || '未知错误')
    feedbackKind.value = 'bad'
  } finally {
    flushing.value = false
  }
}

async function doDeleteEntry(entry) {
  const entryId = entry?.entry_id || entry?.id
  const key = entryId || `${entry?.domain || ''}:${entry?.type || ''}`
  if (!key || deletingKey.value) return
  deletingKey.value = key
  feedback.value = ''
  try {
    if (entryId) {
      await deleteDnsCacheEntry(entryId)
    } else if (entry?.domain) {
      await deleteDnsCacheByName({
        domain: entry.domain,
        ...(entry.type ? { type: entry.type } : {}),
      })
    }
    cacheList.value = cacheList.value.filter(
      (e) => (e.entry_id || e.id || `${e.domain || ''}:${e.type || ''}`) !== key
    )
    cacheTotal.value = Math.max(0, cacheTotal.value - 1)
    feedback.value = `已删除 ${entry?.domain || '缓存条目'}`
    feedbackKind.value = 'ok'
  } catch (e) {
    feedback.value = '删除失败：' + (e.message || '未知错误')
    feedbackKind.value = 'bad'
  } finally {
    deletingKey.value = ''
  }
}

async function loadLog() {
  logLoading.value = true
  logError.value = ''
  try {
    const res = await dnsLog(80)
    logList.value = res?.entries || res?.logs || res?.items || (Array.isArray(res) ? res : [])
  } catch (e) {
    logError.value = e.message || '读取解析日志失败'
  } finally {
    logLoading.value = false
  }
}

async function toggleLog() {
  showLog.value = !showLog.value
  if (showLog.value && !logList.value.length) {
    await loadLog()
  }
}

onMounted(() => {
  loadCache()
})

defineExpose({ refresh: loadCache })
</script>

<template>
  <div class="dtp-stack">
    <!-- 1. 在线解析测试 -->
    <section class="dtp-card">
      <div class="dtp-card-head">
        <div class="dtp-title-row">
          <span class="dtp-ico" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="11" cy="11" r="7" />
              <path d="M21 21l-4.35-4.35" />
            </svg>
          </span>
          <span class="dtp-title">在线解析测试</span>
        </div>
      </div>
      <div class="dtp-card-body">
        <div class="dtp-query-form">
          <input
            v-model="queryDomain"
            type="text"
            class="dtp-input mono"
            placeholder="输入域名，例如 google.com"
            @keydown.enter.prevent="runQuery"
          />
          <div class="dtp-query-opts">
            <select v-model="queryType" class="dtp-select" aria-label="记录类型">
              <option value="A">A</option>
              <option value="AAAA">AAAA</option>
              <option value="HTTPS">HTTPS</option>
            </select>
            <select v-model="queryCacheMode" class="dtp-select" aria-label="缓存模式">
              <option value="normal">正常缓存</option>
              <option value="bypass">绕过缓存</option>
            </select>
            <button
              type="button"
              class="dtp-btn primary"
              :disabled="querying || !queryDomain.trim()"
              @click="runQuery"
            >
              {{ querying ? '解析中…' : '解析测试' }}
            </button>
          </div>
        </div>

        <div v-if="queryError" class="dtp-feedback bad">{{ queryError }}</div>

        <div v-else-if="queryResult" class="dtp-result">
          <div class="dtp-res-meta mono">
            <span class="dtp-badge" :class="statusTone(queryResult.status || queryResult.rcode)">
              {{ queryResult.status || queryResult.rcode || 'NOERROR' }}
            </span>
            <span v-if="queryResult.upstream">上游：{{ queryResult.upstream }}</span>
            <span v-if="queryResult.latency_ms != null || queryResult.duration_ms != null">
              {{ queryResult.latency_ms ?? queryResult.duration_ms }} ms
            </span>
            <span v-if="queryResult.cached != null">
              {{ queryResult.cached ? '命中缓存' : '实时查询' }}
            </span>
          </div>
          <div v-if="extractAnswers(queryResult).length" class="dtp-ans-list mono">
            <span v-for="(ans, idx) in extractAnswers(queryResult)" :key="idx" class="dtp-ans-chip">
              {{ ans }}
            </span>
          </div>
          <div v-else class="dtp-empty-inline">无返回解析记录</div>
        </div>
      </div>
    </section>

    <!-- 2. 实时 DNS 缓存 -->
    <section class="dtp-card">
      <div class="dtp-card-head">
        <div class="dtp-title-row">
          <span class="dtp-ico" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
              <ellipse cx="12" cy="5" rx="8" ry="3" />
              <path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5" />
              <path d="M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6" />
            </svg>
          </span>
          <span class="dtp-title">
            实时缓存
            <span class="dtp-count mono">{{ cacheTotal }}</span>
          </span>
        </div>
        <div class="dtp-head-acts">
          <button
            type="button"
            class="dtp-btn danger"
            :disabled="flushing || !cacheList.length"
            @click="doFlush"
          >
            {{ flushing ? '清空中…' : '清空缓存' }}
          </button>
          <button
            type="button"
            class="dtp-btn"
            :disabled="cacheLoading"
            @click="loadCache"
          >
            {{ cacheLoading ? '读取中…' : '刷新' }}
          </button>
        </div>
      </div>

      <div class="dtp-card-body">
        <div v-if="feedback" class="dtp-feedback" :class="feedbackKind">{{ feedback }}</div>

        <div v-if="cacheList.length" class="dtp-search-wrap">
          <input
            v-model="cacheFilter"
            type="text"
            class="dtp-input sm"
            placeholder="筛选缓存域名…"
            aria-label="筛选缓存域名"
          />
        </div>

        <div v-if="shownCache.length" class="dtp-list">
          <div
            v-for="(item, idx) in shownCache"
            :key="item.entry_id || item.id || `${item.domain}-${idx}`"
            class="dtp-row"
          >
            <div class="dtp-row-main">
              <span class="dtp-domain mono" :title="item.domain">{{ item.domain || '—' }}</span>
              <span class="dtp-sub mono">
                {{ item.type || 'A' }} · {{ item.status || 'NOERROR' }} · 剩余 {{ fmtTtl(item) }}
              </span>
            </div>
            <button
              type="button"
              class="dtp-del"
              title="删除此缓存条目"
              :disabled="deletingKey === (item.entry_id || item.id || `${item.domain || ''}:${item.type || ''}`)"
              @click="doDeleteEntry(item)"
            >
              ×
            </button>
          </div>
        </div>
        <div v-else class="dtp-empty">
          {{ cacheLoading ? '正在读取缓存…' : '暂无缓存记录' }}
        </div>
      </div>
    </section>

    <!-- 3. 最近解析日志（按需展开） -->
    <section class="dtp-card">
      <div class="dtp-card-head" :class="{ 'no-border': !showLog }">
        <div class="dtp-title-row">
          <span class="dtp-ico" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
              <path d="M4 6h16M4 12h16M4 18h10" />
            </svg>
          </span>
          <span class="dtp-title">最近解析日志</span>
        </div>
        <div class="dtp-head-acts">
          <button v-if="showLog" type="button" class="dtp-btn" :disabled="logLoading" @click="loadLog">
            {{ logLoading ? '读取中…' : '刷新' }}
          </button>
          <button type="button" class="dtp-btn" @click="toggleLog">
            {{ showLog ? '收起' : '展开日志' }}
          </button>
        </div>
      </div>

      <div v-if="showLog" class="dtp-card-body">
        <div v-if="logError" class="dtp-feedback bad">{{ logError }}</div>
        <div v-else-if="logList.length" class="dtp-list">
          <div v-for="(item, idx) in logList" :key="item.id || idx" class="dtp-row">
            <div class="dtp-row-main">
              <span class="dtp-domain mono">{{ item.domain || item.qname || '—' }}</span>
              <span class="dtp-sub mono">
                {{ fmtTime(item.timestamp || item.ts || item.time) }}
                · {{ item.type || item.qtype || 'A' }}
                <template v-if="item.upstream || item.action"> · {{ item.upstream || item.action }}</template>
                <template v-if="item.latency_ms != null || item.duration_ms != null">
                  · {{ item.latency_ms ?? item.duration_ms }}ms
                </template>
              </span>
            </div>
            <span class="dtp-badge mono" :class="statusTone(item.status || item.rcode)">
              {{ item.status || item.rcode || '—' }}
            </span>
          </div>
        </div>
        <div v-else class="dtp-empty">
          {{ logLoading ? '正在读取解析日志…' : '暂无解析日志' }}
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.mono {
  font-family: var(--mono);
  font-variant-numeric: tabular-nums;
}

.dtp-stack {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.dtp-card {
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
  border-radius: 14px;
  box-shadow: var(--card-shadow);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.dtp-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 13px 16px;
  border-bottom: 1px solid var(--line-soft);
}

.dtp-card-head.no-border {
  border-bottom: 0;
}

.dtp-title-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.dtp-ico {
  width: 26px;
  height: 26px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  background: var(--accent-wash);
  color: var(--accent);
  flex: 0 0 auto;
}

.dtp-title {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: var(--fs-md);
  font-weight: 650;
  color: var(--ink);
}

.dtp-count {
  padding: 0 7px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
}

.dtp-head-acts {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.dtp-card-body {
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.dtp-query-form {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.dtp-query-opts {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.dtp-input {
  width: 100%;
  box-sizing: border-box;
  padding: 7px 10px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--input-bg);
  color: var(--ink);
  font-size: var(--fs-sm);
}

.dtp-input.sm {
  padding: 5px 9px;
  font-size: var(--fs-xs);
}

.dtp-select {
  width: auto;
  flex: 0 0 auto;
  padding: 5px 10px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--input-bg);
  color: var(--ink);
  font-size: var(--fs-xs);
  cursor: pointer;
}

.dtp-select option {
  background: var(--panel-solid);
  color: var(--ink);
}

.dtp-btn {
  padding: 5px 10px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--btn-bg);
  color: var(--ink-2);
  font-size: var(--fs-xs);
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}

.dtp-btn:hover:not(:disabled) {
  color: var(--ink);
  background: var(--btn-hover);
  border-color: color-mix(in srgb, var(--accent) 45%, var(--line));
}

.dtp-btn.primary {
  margin-left: auto;
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
}

.dtp-btn.primary:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 88%, #000);
  color: #fff;
}

.dtp-btn.danger {
  color: var(--bad);
}

.dtp-btn.danger:hover:not(:disabled) {
  border-color: color-mix(in srgb, var(--bad) 45%, var(--line));
  background: color-mix(in srgb, var(--bad) 10%, var(--card-bg));
}

.dtp-feedback {
  font-size: var(--fs-xs);
  padding: 6px 9px;
  border-radius: 8px;
  background: color-mix(in srgb, var(--ok) 10%, transparent);
  color: var(--ok);
}

.dtp-feedback.bad {
  background: color-mix(in srgb, var(--bad) 10%, transparent);
  color: var(--bad);
}

.dtp-result {
  padding: 9px 10px;
  border-radius: 9px;
  background: color-mix(in srgb, var(--sunk) 55%, var(--card-bg));
  border: 1px solid var(--line-soft);
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.dtp-res-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: var(--fs-xs);
  color: var(--ink-2);
}

.dtp-badge {
  padding: 1px 7px;
  border-radius: 999px;
  font-size: var(--fs-2xs);
  font-weight: 700;
  background: var(--subtle-fill);
  color: var(--ink-2);
}

.dtp-badge.ok {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 13%, transparent);
}

.dtp-badge.warn {
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 14%, transparent);
}

.dtp-ans-list {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}

.dtp-ans-chip {
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
  font-size: var(--fs-xs);
  color: var(--ink);
}

.dtp-list {
  display: flex;
  flex-direction: column;
  gap: 5px;
  max-height: 300px;
  overflow-y: auto;
}

.dtp-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 9px;
  border-radius: 8px;
  background: color-mix(in srgb, var(--sunk) 40%, var(--card-bg));
  border: 1px solid var(--line-soft);
}

.dtp-row-main {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.dtp-domain {
  font-size: var(--fs-xs);
  font-weight: 600;
  color: var(--ink);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dtp-sub {
  font-size: var(--fs-2xs);
  color: var(--ink-3);
}

.dtp-del {
  flex: 0 0 auto;
  width: 24px;
  height: 24px;
  padding: 0;
  border-radius: 6px;
  border: 1px solid var(--line-soft);
  background: var(--card-bg);
  color: var(--ink-3);
  font-size: 14px;
  cursor: pointer;
}

.dtp-del:hover:not(:disabled) {
  color: var(--bad);
  border-color: color-mix(in srgb, var(--bad) 45%, var(--line));
}

.dtp-empty,
.dtp-empty-inline {
  font-size: var(--fs-xs);
  color: var(--ink-3);
  text-align: center;
  padding: 12px 6px;
}

.dtp-empty-inline {
  text-align: left;
  padding: 0;
}
</style>
