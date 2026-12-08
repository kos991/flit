<script setup>
import { computed, onMounted, ref } from 'vue'
import { useDataStore } from '../store'
import {
  dnsCache,
  dnsRules,
  flushDnsCache,
  deleteDnsCacheEntry,
  deleteDnsCacheByName,
  dnsQuery,
  dnsLog,
} from '../api/honk'
import MosdnsEngineCard from '../components/MosdnsEngineCard.vue'
import OxiDnsAuditPanel from '../components/OxiDnsAuditPanel.vue'

const data = useDataStore()
const cache = ref([])
const cacheLoading = ref(false)
const filter = ref('')
const requestRules = ref([])
const responseRules = ref([])
const total = ref(0)
const usage = ref(null)
const deletingEntryKey = ref('')
const engineCardRef = ref(null)
const auditPanelRef = ref(null)
const engineSnapshot = ref(null)
const showLegacyCoreDns = ref(false)

const isDualCore = computed(
  () =>
    Boolean(engineSnapshot.value?.dual_core) ||
    (String(engineSnapshot.value?.engine || '').toLowerCase() === 'oxidns' &&
      String(engineSnapshot.value?.config?.mode || '').toLowerCase() === 'frontend')
)

const headerStatText = computed(() => {
  if (isDualCore.value) {
    const entries = Number(engineSnapshot.value?.metrics?.main_entries || 0)
    const cap = Number(engineSnapshot.value?.config?.cache_size_main || 262144)
    return `OxiDNS 前置 :53 · ${entries.toLocaleString('en-US')}/${Math.round(cap / 1024)}K 缓存`
  }
  return `${total.value} 缓存 · ${ruleCount.value} 规则`
})

function onEngineStatusLoaded(st) {
  engineSnapshot.value = st
}

function onAuditRulesChanged() {
  engineCardRef.value?.refresh?.().catch(() => null)
}

// DNS 在线解析测试
const queryDomain = ref('')
const queryType = ref('A')
const queryCacheMode = ref('normal')
const querying = ref(false)
const queryResult = ref(null)
const queryError = ref('')

// DNS 解析日志
const showDnsLog = ref(false)
const dnsLogLoading = ref(false)
const dnsLogList = ref([])
const dnsLogError = ref('')

onMounted(loadAll)

async function loadAll() {
  cacheLoading.value = true
  try {
    const [r, c] = await Promise.all([
      dnsRules(),
      dnsCache().catch(() => null),
      engineCardRef.value?.refresh?.().catch(() => null),
      auditPanelRef.value?.refresh?.().catch(() => null),
    ])
    requestRules.value = r?.request || []
    responseRules.value = r?.response || []
    if (c) {
      cache.value = c.entries || []
      total.value = c.total ?? cache.value.length
      usage.value = c.usage || null
    }
    if (showDnsLog.value) {
      await loadDnsLog()
    }
  } catch (e) {
    data.error = e.message
  } finally {
    cacheLoading.value = false
  }
}

const flushing = ref(false)
const flushMsg = ref('')

async function doFlush() {
  if (!confirm('清空全部 DNS 缓存？后续请求会重新向上游解析。')) return
  flushing.value = true
  flushMsg.value = ''
  try {
    await flushDnsCache()
    flushMsg.value = '缓存已清空'
    await loadAll()
  } catch (e) {
    flushMsg.value = e.message
  } finally {
    flushing.value = false
  }
}

async function doDeleteCacheEntry(entry) {
  const entryId = entry?.entry_id || entry?.id
  const key = entryId || `${entry?.domain || ''}:${entry?.type || ''}`
  if (!key || deletingEntryKey.value) return
  deletingEntryKey.value = key
  flushMsg.value = ''
  try {
    if (entryId) {
      await deleteDnsCacheEntry(entryId)
    } else if (entry?.domain) {
      await deleteDnsCacheByName({ domain: entry.domain, ...(entry.type ? { type: entry.type } : {}) })
    }
    cache.value = cache.value.filter(
      (e) => (e.entry_id || e.id || `${e.domain || ''}:${e.type || ''}`) !== key
    )
    total.value = Math.max(0, total.value - 1)
    flushMsg.value = `已删除 ${entry?.domain || '缓存条目'}`
  } catch (e) {
    flushMsg.value = '删除失败：' + (e.message || '未知错误')
  } finally {
    deletingEntryKey.value = ''
  }
}

async function runDnsQuery() {
  const domain = queryDomain.value.trim()
  if (!domain || querying.value) return
  querying.value = true
  queryError.value = ''
  queryResult.value = null
  try {
    const res = await dnsQuery({
      domain,
      type: queryType.value,
      cache_mode: queryCacheMode.value,
    })
    queryResult.value = res
  } catch (e) {
    queryError.value = e.message || '解析测试失败'
  } finally {
    querying.value = false
  }
}

function extractAnswers(res) {
  if (!res || typeof res !== 'object') return []
  const raw = res.answers || res.records || res.ips || res.results || []
  if (!Array.isArray(raw)) return []
  return raw.map((a) => {
    if (typeof a === 'string') return a
    if (a && typeof a === 'object') {
      const val = a.value || a.data || a.address || a.ip || a.target || JSON.stringify(a)
      const parts = [a.type, val, a.ttl != null ? `TTL ${a.ttl}s` : ''].filter(Boolean)
      return parts.join(' · ')
    }
    return String(a)
  })
}

async function loadDnsLog() {
  dnsLogLoading.value = true
  dnsLogError.value = ''
  try {
    const res = await dnsLog(100)
    dnsLogList.value = res?.entries || res?.logs || res?.items || (Array.isArray(res) ? res : [])
  } catch (e) {
    dnsLogError.value = e.message || '读取 DNS 日志失败'
  } finally {
    dnsLogLoading.value = false
  }
}

async function toggleDnsLog() {
  showDnsLog.value = !showDnsLog.value
  if (showDnsLog.value && !dnsLogList.value.length) {
    await loadDnsLog()
  }
}

function fmtLogTime(raw) {
  if (!raw) return '—'
  const d = new Date(raw)
  return Number.isNaN(d.getTime()) ? String(raw) : d.toLocaleTimeString('zh-CN', { hour12: false })
}

const shownCache = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const list = q
    ? cache.value.filter((e) => (e.domain || '').toLowerCase().includes(q))
    : cache.value
  return list.slice(0, 80)
})

function ttl(e) {
  if (!e.expires_at) return '—'
  const ms = new Date(e.expires_at).getTime() - Date.now()
  if (ms <= 0) return '过期'
  const s = Math.round(ms / 1000)
  return s > 60 ? Math.round(s / 60) + ' 分' : s + ' 秒'
}

function statusClass(s) {
  if (!s) return ''
  return s === 'NOERROR' ? 'ok' : 'warn'
}

function formatDnsAction(r) {
  if (!r) return '—'
  if (typeof r === 'string') return `上游: ${r}`
  if (r.action === 'upstream' && r.upstream) return `上游: ${r.upstream}`
  if (r.upstream && (!r.action || r.action === 'upstream')) return `上游: ${r.upstream}`
  if (r.action === 'upstream' && r.expression?.includes('->')) {
    const target = r.expression.split('->').pop().trim()
    if (target) return `上游: ${target}`
  }
  return r.action || r.outbound || '—'
}

const ruleCount = computed(() => requestRules.value.length + responseRules.value.length)
</script>

<template>
  <div class="content">
    <div class="page-head">
      <div class="dns-title-row">
        <div class="page-title">DNS 调度与解析</div>
        <span class="dns-stat-pill mono">{{ headerStatText }}</span>
      </div>
      <div class="page-actions">
        <button v-if="!isDualCore" :disabled="flushing || !cache.length" @click="doFlush">
          {{ flushing ? '清空中…' : '清空缓存' }}
        </button>
        <button :disabled="cacheLoading" @click="loadAll">
          {{ cacheLoading ? '读取中…' : '刷新' }}
        </button>
      </div>
    </div>

    <div v-if="flushMsg" class="alert ok" style="margin-bottom: 14px">{{ flushMsg }}</div>

    <!-- OxiDNS / mosdns 引擎 & CN IP 防污染 -->
    <MosdnsEngineCard
      ref="engineCardRef"
      variant="card"
      @status-loaded="onEngineStatusLoaded"
      @changed="loadAll"
    />

    <!-- OxiDNS 前置查询审计、广告拦截统计与自定义规则 -->
    <OxiDnsAuditPanel
      v-if="isDualCore"
      ref="auditPanelRef"
      @rules-changed="onAuditRulesChanged"
    />

    <!-- DNS 在线解析测试 -->
    <section class="card dns-query-card">
      <div class="card-title" style="margin-bottom: 10px">DNS 在线解析测试</div>
      <div class="dns-query-bar">
        <input
          v-model="queryDomain"
          placeholder="输入测试域名，如 example.com"
          class="dq-domain"
          @keydown.enter.prevent="runDnsQuery"
        />
        <select v-model="queryType" class="dq-select" aria-label="记录类型">
          <option value="A">A</option>
          <option value="AAAA">AAAA</option>
          <option value="HTTPS">HTTPS</option>
        </select>
        <select v-model="queryCacheMode" class="dq-select" aria-label="缓存模式">
          <option value="normal">正常缓存 (normal)</option>
          <option value="bypass">绕过缓存 (bypass)</option>
        </select>
        <button class="primary dq-btn" :disabled="querying || !queryDomain.trim()" @click="runDnsQuery">
          {{ querying ? '解析中…' : '解析测试' }}
        </button>
      </div>

      <div v-if="queryError" class="alert" style="margin-top: 10px">{{ queryError }}</div>
      <div v-else-if="queryResult" class="dq-result">
        <div class="dq-meta">
          <span class="badge" :class="statusClass(queryResult.status || queryResult.rcode)">
            {{ queryResult.status || queryResult.rcode || 'OK' }}
          </span>
          <span v-if="queryResult.upstream" class="mono dim">上游: {{ queryResult.upstream }}</span>
          <span v-if="queryResult.latency_ms != null || queryResult.duration_ms != null" class="mono dim">
            {{ queryResult.latency_ms ?? queryResult.duration_ms }} ms
          </span>
          <span v-if="queryResult.cached != null" class="mono dim">
            {{ queryResult.cached ? '命中缓存' : '实时查询' }}
          </span>
        </div>
        <div v-if="extractAnswers(queryResult).length" class="dq-answers mono">
          <span v-for="(ans, idx) in extractAnswers(queryResult)" :key="idx" class="dq-ans-chip">
            {{ ans }}
          </span>
        </div>
        <div v-else class="mute small" style="margin-top: 6px">无返回记录</div>
      </div>
    </section>

    <div v-if="isDualCore" class="legacy-core-bar">
      <span class="mute small">
        双核模式下 LAN :53 解析、规则分流与 262K 缓存已由 OxiDNS 前置接管；honk-core 仅保留 16 条内部兜底缓存。
      </span>
      <button type="button" @click="showLegacyCoreDns = !showLegacyCoreDns">
        {{ showLegacyCoreDns ? '收起 honk-core 内部 DNS 状态' : '展开 honk-core 内部 DNS 状态' }}
      </button>
    </div>

    <template v-if="!isDualCore || showLegacyCoreDns">
    <section class="card rules-card">
      <div class="spread" style="margin-bottom: 12px">
        <div class="card-title" style="margin: 0">请求规则 · {{ requestRules.length }} 条</div>
        <span class="badge warn">顺序即优先级</span>
      </div>

      <div v-if="requestRules.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width: 44px">#</th>
              <th>表达式</th>
              <th style="width: 120px">动作</th>
              <th style="width: 150px">来源</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(r, i) in requestRules" :key="r.rule_id || i">
              <td class="mono">{{ r.index ?? i }}</td>
              <td class="mono expr">{{ r.expression || '—' }}</td>
              <td>
                <span class="act" :class="r.action === 'reject' ? 'rej' : 'acc'">
                  {{ formatDnsAction(r) }}
                </span>
              </td>
              <td class="mono src">
                {{ r.source ? r.source.file + ':' + r.source.line : '—' }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="mute small">暂无请求规则</p>

      <div v-if="responseRules.length" class="resp-block">
        <div class="card-title" style="margin: 0 0 10px">响应规则 · {{ responseRules.length }} 条</div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th style="width: 44px">#</th>
                <th>表达式</th>
                <th style="width: 120px">动作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(r, i) in responseRules" :key="r.rule_id || i">
                <td class="mono">{{ r.index ?? i }}</td>
                <td class="mono expr">{{ r.expression || '—' }}</td>
                <td>
                  <span class="act" :class="r.action === 'reject' ? 'rej' : 'acc'">
                    {{ formatDnsAction(r) }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="card" style="margin-bottom: 14px">
      <div class="spread cache-head">
        <div class="card-title" style="margin: 0">
          缓存条目 · {{ cache.length }}
          <span v-if="usage" class="mute small" style="font-weight: 400">
            · 上限 {{ usage.capacity ?? usage.max ?? '—' }}
          </span>
        </div>
        <input v-model="filter" placeholder="搜索域名…" class="search" />
      </div>

      <div v-if="shownCache.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>域名</th>
              <th style="width: 70px">类型</th>
              <th style="width: 110px">状态</th>
              <th style="width: 90px">剩余</th>
              <th style="width: 72px">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(e, i) in shownCache" :key="e.entry_id || e.id || i">
              <td class="mono domain">{{ e.domain || '—' }}</td>
              <td class="mono">{{ e.type || '—' }}</td>
              <td>
                <span class="badge" :class="statusClass(e.status)">{{ e.status || '—' }}</span>
              </td>
              <td class="mono">{{ ttl(e) }}</td>
              <td>
                <button
                  class="danger row-del-btn"
                  :disabled="deletingEntryKey === (e.entry_id || e.id || `${e.domain || ''}:${e.type || ''}`)"
                  @click="doDeleteCacheEntry(e)"
                >
                  {{ deletingEntryKey === (e.entry_id || e.id || `${e.domain || ''}:${e.type || ''}`) ? '…' : '删除' }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="mute small">
        {{ cacheLoading ? '正在读取缓存…' : '没有匹配的缓存条目' }}
      </p>
    </section>

    <!-- DNS 解析日志 -->
    <section class="card">
      <div class="spread cache-head">
        <div class="card-title" style="margin: 0">
          DNS 解析日志
          <span v-if="showDnsLog" class="mute small" style="font-weight: 400">
            · {{ dnsLogList.length }} 条
          </span>
        </div>
        <div class="page-actions">
          <button v-if="showDnsLog" :disabled="dnsLogLoading" @click="loadDnsLog">
            {{ dnsLogLoading ? '读取中…' : '刷新日志' }}
          </button>
          <button @click="toggleDnsLog">
            {{ showDnsLog ? '收起日志' : '展开解析日志' }}
          </button>
        </div>
      </div>

      <template v-if="showDnsLog">
        <div v-if="dnsLogError" class="alert" style="margin-bottom: 10px">{{ dnsLogError }}</div>
        <div v-if="dnsLogList.length" class="table-wrap">
          <table>
            <thead>
              <tr>
                <th style="width: 84px">时间</th>
                <th>域名</th>
                <th style="width: 64px">类型</th>
                <th style="width: 110px">上游</th>
                <th style="width: 96px">状态</th>
                <th style="width: 72px">耗时</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(item, idx) in dnsLogList" :key="item.id || idx">
                <td class="mono src">{{ fmtLogTime(item.timestamp || item.ts || item.time) }}</td>
                <td class="mono domain">{{ item.domain || item.qname || '—' }}</td>
                <td class="mono">{{ item.type || item.qtype || '—' }}</td>
                <td class="mono">{{ item.upstream || item.action || '—' }}</td>
                <td>
                  <span class="badge" :class="statusClass(item.status || item.rcode)">
                    {{ item.status || item.rcode || '—' }}
                  </span>
                </td>
                <td class="mono">{{ item.latency_ms != null ? item.latency_ms + 'ms' : (item.duration_ms != null ? item.duration_ms + 'ms' : '—') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="mute small">
          {{ dnsLogLoading ? '正在读取解析日志…' : '暂无 DNS 解析日志记录' }}
        </p>
      </template>
      <p v-else class="mute small">点击「展开解析日志」查看最近的域名解析请求与命中上游。</p>
    </section>
    </template>
  </div>
</template>

<style scoped>
.content {
  flex: 1;
  overflow: auto;
  padding: 16px 22px 40px;
  width: 100%;
  box-sizing: border-box;
}

.page-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
  min-height: 36px;
  flex-wrap: wrap;
}

.dns-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.dns-stat-pill {
  font-size: var(--fs-xs);
  color: var(--ink-2);
  padding: 2px 9px;
  border-radius: 999px;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
}

.page-title {
  font-size: var(--fs-xl);
  font-weight: 700;
  line-height: var(--lh-tight);
  color: var(--ink);
  letter-spacing: -0.01em;
}

.page-sub {
  font-size: var(--fs-sm);
  color: var(--ink-3);
  margin-top: 2px;
  line-height: var(--lh-base);
  font-family: var(--sans);
}

.page-actions {
  display: flex;
  gap: 8px;
}

.dns-query-card,
.rules-card {
  margin-bottom: 14px;
}

.legacy-core-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 10px 14px;
  margin-bottom: 14px;
  border-radius: 10px;
  border: 1px dashed var(--line);
  background: var(--sunk);
}

.dns-query-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.dq-domain {
  flex: 1 1 220px;
  min-width: 160px;
}

.dq-select {
  width: auto;
  flex: 0 0 auto;
}

.dq-btn {
  flex: 0 0 auto;
  white-space: nowrap;
}

.dq-result {
  margin-top: 10px;
  padding: 10px 12px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}

.dq-meta {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  font-size: var(--fs-sm);
}

.dq-answers {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 8px;
}

.dq-ans-chip {
  padding: 2px 8px;
  border-radius: 5px;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  color: var(--ink);
  font-size: var(--fs-xs);
}

.row-del-btn {
  padding: 3px 9px;
  font-size: var(--fs-xs);
  border-radius: 6px;
}

.resp-block {
  margin-top: 18px;
  padding-top: 16px;
  border-top: 1px solid var(--line-soft);
}

.expr {
  color: var(--ink-2);
  word-break: break-all;
}

.src {
  color: var(--ink-3);
  font-size: var(--fs-xs);
}

.small {
  font-size: var(--fs-sm);
  margin: 0;
}

.act {
  font-size: var(--fs-xs);
  font-family: var(--mono);
  padding: 1px 7px;
  border-radius: 4px;
}

.act.rej {
  color: #d1918f;
  background: rgba(158, 74, 74, 0.18);
}

.act.acc {
  color: #8fb89b;
  background: rgba(82, 150, 101, 0.16);
}

html[data-theme="light"] .act.rej {
  color: var(--bad);
  background: color-mix(in srgb, var(--bad) 10%, transparent);
}

html[data-theme="light"] .act.acc {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 10%, transparent);
}

.cache-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
  flex-wrap: wrap;
}

.search {
  max-width: 220px;
}

.domain {
  color: var(--ink-2);
  word-break: break-all;
}

.table-wrap {
  width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
}

@media (max-width: 768px) {
  .content {
    padding: 14px 14px calc(76px + env(safe-area-inset-bottom));
    overflow-x: clip;
  }

  .page-head {
    flex-direction: column;
    align-items: stretch;
    gap: 10px;
    margin-bottom: 14px;
  }

  .page-actions {
    width: 100%;
  }

  .page-actions button {
    flex: 1;
    min-height: 40px;
    white-space: nowrap;
  }

  .dns-query-bar {
    flex-direction: column;
    align-items: stretch;
  }

  .dq-domain,
  .dq-select,
  .dq-btn {
    width: 100%;
    min-height: 40px;
  }

  .cache-head {
    flex-direction: column;
    align-items: stretch;
    gap: 10px;
  }

  .search {
    max-width: none;
    width: 100%;
    min-height: 40px;
    font-size: var(--fs-lg);
  }

  .table-wrap table {
    min-width: 420px;
  }

  .table-wrap th,
  .table-wrap td {
    padding: 8px 9px;
  }
}
</style>
