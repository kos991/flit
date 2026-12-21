<script setup>
import { computed, onMounted, ref } from 'vue'
import {
  getSysDnsEngineAudit,
  getSysDnsEngineRules,
  saveSysDnsEngineRules,
  clearSysDnsEngineLearned,
} from '../api/sys'

const emit = defineEmits(['rules-changed'])

const auditLoading = ref(false)
const auditError = ref('')
const audit = ref(null)
const hours = ref(24)
const statusFilter = ref('all')
const queryFilter = ref('')
const clientFilter = ref('')

const rulesLoading = ref(false)
const rulesBusy = ref('')
const rulesFeedback = ref(null)
const learnedList = ref([])
const learnedOpen = ref(false)
const quickRuleBusy = ref('')

const summary = computed(() => audit.value?.summary || {})
const records = computed(() => (Array.isArray(audit.value?.records) ? audit.value.records : []))
const hasFilters = computed(() => Boolean(queryFilter.value.trim() || clientFilter.value || statusFilter.value !== 'all'))

function fmtTime(tsMs) {
  if (!tsMs) return '—'
  const d = new Date(Number(tsMs))
  if (Number.isNaN(d.getTime())) return '—'
  const pad = (v) => String(v).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

function actionLabel(rec) {
  if (!rec) return '—'
  switch (rec.action) {
    case 'adblock': return '广告拦截'
    case 'nodata': return 'AAAA过滤'
    case 'cache': return '缓存命中'
    case 'cn': return rec.ip_selected ? '国内优选' : '国内上游'
    case 'remote': return '海外 DoH'
    case 'error': return '异常'
    default: return rec.rcode || '其它'
  }
}

function actionClass(action) {
  switch (action) {
    case 'adblock': return 'act-adblock'
    case 'cache': return 'act-cache'
    case 'cn': return 'act-cn'
    case 'remote': return 'act-remote'
    case 'error': return 'act-error'
    default: return ''
  }
}

async function loadAudit() {
  auditLoading.value = true
  auditError.value = ''
  try {
    audit.value = await getSysDnsEngineAudit({
      limit: 100,
      q: queryFilter.value.trim(),
      status: statusFilter.value,
      client_ip: clientFilter.value,
      hours: hours.value,
    })
  } catch (e) {
    auditError.value = e?.message || '读取 DNS 查询记录失败'
  } finally {
    auditLoading.value = false
  }
}

async function loadRules() {
  rulesLoading.value = true
  try {
    const res = await getSysDnsEngineRules()
    learnedList.value = Array.isArray(res?.learned_cn) ? res.learned_cn : []
  } catch (e) {
    rulesFeedback.value = { type: 'err', text: '读取自学习域名失败：' + (e?.message || '未知错误') }
  } finally {
    rulesLoading.value = false
  }
}

async function doClearLearned() {
  if (rulesBusy.value) return
  if (!confirm('清空自动学习的国内域名列表？后续访问未知国内域名会重新学习。')) return
  rulesBusy.value = 'clear'
  rulesFeedback.value = null
  try {
    const res = await clearSysDnsEngineLearned()
    learnedList.value = Array.isArray(res?.learned_cn) ? res.learned_cn : []
    rulesFeedback.value = { type: 'ok', text: res?.message || '已清空自学习列表' }
    emit('rules-changed')
  } catch (e) {
    rulesFeedback.value = { type: 'err', text: '清空失败：' + (e?.message || '未知错误') }
  } finally {
    rulesBusy.value = ''
  }
}

async function quickRuleAction(domain, mode) {
  const clean = String(domain || '').trim().replace(/\.+$/, '')
  if (!clean || quickRuleBusy.value) return
  quickRuleBusy.value = `${mode}:${clean}`
  rulesFeedback.value = null
  try {
    const cur = await getSysDnsEngineRules()
    if (mode === 'allow') {
      const ruleLine = `domain:${clean}`
      const existing = String(cur?.custom_allow ?? '')
      const lines = existing.split(/\r?\n/).map((s) => s.trim())
      if (lines.includes(ruleLine) || lines.includes(`full:${clean}`)) {
        rulesFeedback.value = { type: 'ok', text: `${clean} 已在白名单中` }
        return
      }
      const next = (existing.trimEnd() ? existing.trimEnd() + '\n' : '') + ruleLine + '\n'
      await saveSysDnsEngineRules({ custom_allow: next })
      rulesFeedback.value = { type: 'ok', text: `已放行 ${clean}` }
    } else {
      const ruleLine = `||${clean}^`
      const existing = String(cur?.adguard_custom ?? '')
      const lines = existing.split(/\r?\n/).map((s) => s.trim())
      if (lines.includes(ruleLine)) {
        rulesFeedback.value = { type: 'ok', text: `${clean} 已在拦截规则中` }
        return
      }
      const next = (existing.trimEnd() ? existing.trimEnd() + '\n' : '') + ruleLine + '\n'
      await saveSysDnsEngineRules({ adguard_custom: next })
      rulesFeedback.value = { type: 'ok', text: `已拦截 ${clean}` }
    }
    emit('rules-changed')
  } catch (e) {
    rulesFeedback.value = { type: 'err', text: '操作失败：' + (e?.message || '未知错误') }
  } finally {
    quickRuleBusy.value = ''
  }
}

function filterByClient(ip) {
  if (!ip) return
  clientFilter.value = clientFilter.value === ip ? '' : ip
  loadAudit()
}

function resetFilters() {
  queryFilter.value = ''
  clientFilter.value = ''
  statusFilter.value = 'all'
  loadAudit()
}

async function refresh() {
  await Promise.all([loadAudit(), loadRules()])
}

onMounted(() => {
  refresh()
})

defineExpose({ refresh })
</script>

<template>
  <div class="oa-panel">
    <div class="oa-toolbar">
      <input
        v-model="queryFilter"
        class="oa-search"
        placeholder="搜索域名（如 taobao）或设备 IP…"
        @keydown.enter.prevent="loadAudit"
      />
      <select v-model="statusFilter" class="oa-select" aria-label="解析状态" @change="loadAudit">
        <option value="all">全部状态</option>
        <option value="adblock">广告拦截</option>
        <option value="cache">缓存命中</option>
        <option value="cn">国内上游</option>
        <option value="remote">海外 DoH</option>
        <option value="error">异常</option>
      </select>
      <select v-model.number="hours" class="oa-select" aria-label="时间范围" @change="loadAudit">
        <option :value="1">近 1 小时</option>
        <option :value="24">近 24 小时</option>
        <option :value="72">近 3 天</option>
      </select>
      <button type="button" class="oa-btn primary" :disabled="auditLoading" @click="loadAudit">
        {{ auditLoading ? '查询中…' : '查询' }}
      </button>
      <button v-if="hasFilters" type="button" class="oa-btn" @click="resetFilters">重置</button>
      <span class="oa-meta mono">
        共 {{ records.length }} 条<template v-if="Number(summary.adblock_count) > 0"> · 拦截 {{ summary.adblock_count }}</template>
      </span>
    </div>

    <div v-if="clientFilter" class="oa-filter-note">
      <span class="mono">筛选设备：{{ clientFilter }}</span>
      <button type="button" class="oa-btn xs" @click="filterByClient(clientFilter)">清除</button>
    </div>

    <div v-if="rulesFeedback" class="oa-msg" :class="rulesFeedback.type">{{ rulesFeedback.text }}</div>
    <div v-if="auditError" class="oa-msg err">{{ auditError }}</div>
    <div v-else-if="audit && !audit.available" class="oa-empty">
      {{ audit.message || 'OxiDNS 查询记录尚未就绪' }}
    </div>

    <div v-else-if="records.length" class="oa-table-wrap">
      <table class="oa-table">
        <thead>
          <tr>
            <th style="width: 72px">时间</th>
            <th style="width: 118px">设备</th>
            <th>查询域名</th>
            <th style="width: 96px">处理路径</th>
            <th style="width: 58px">耗时</th>
            <th>解析结果</th>
            <th style="width: 68px">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="rec in records" :key="rec.id">
            <td class="mono oa-dim">{{ fmtTime(rec.ts_ms) }}</td>
            <td class="mono oa-client" @click="filterByClient(rec.client_ip)">{{ rec.client_ip || '—' }}</td>
            <td class="mono oa-domain" :title="rec.domain">{{ rec.domain || '—' }}</td>
            <td>
              <span class="oa-badge" :class="actionClass(rec.action)">{{ actionLabel(rec) }}</span>
            </td>
            <td class="mono oa-dim">{{ rec.elapsed_ms }}ms</td>
            <td class="mono oa-answers">
              <template v-if="rec.answers?.length">
                <span>{{ rec.answers.slice(0, 2).join(', ') }}</span>
                <span v-if="rec.answers.length > 2" class="oa-dim"> +{{ rec.answers.length - 2 }}</span>
              </template>
              <span v-else class="oa-dim">{{ rec.error || rec.rcode || '—' }}</span>
            </td>
            <td>
              <button
                v-if="rec.action === 'adblock' && rec.domain"
                type="button"
                class="oa-btn xs ok"
                :disabled="!!quickRuleBusy"
                @click="quickRuleAction(rec.domain, 'allow')"
              >
                +放行
              </button>
              <button
                v-else-if="rec.domain && rec.action !== 'nodata'"
                type="button"
                class="oa-btn xs danger"
                :disabled="!!quickRuleBusy"
                @click="quickRuleAction(rec.domain, 'block')"
              >
                +拦截
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-else-if="audit" class="oa-empty">
      {{ auditLoading ? '正在查询 DNS 记录…' : (hasFilters ? '未找到匹配的 DNS 记录，可尝试切换时间范围或关键词' : '暂无局域网设备 DNS 查询记录') }}
    </div>

    <div class="oa-learned-row">
      <button type="button" class="oa-learned-toggle" @click="learnedOpen = !learnedOpen">
        <span>自学习国内域名</span>
        <span class="mono oa-dim">({{ learnedList.length }})</span>
        <span class="oa-dim">{{ learnedOpen ? '▴' : '▾' }}</span>
      </button>
      <button
        type="button"
        class="oa-btn xs danger"
        :disabled="!!rulesBusy || !learnedList.length"
        @click="doClearLearned"
      >
        {{ rulesBusy === 'clear' ? '清空中…' : '清空' }}
      </button>
    </div>
    <div v-if="learnedOpen" class="oa-learned-body">
      <div v-if="learnedList.length" class="oa-chips mono">
        <span v-for="item in learnedList" :key="item" class="oa-chip">{{ item }}</span>
      </div>
      <div v-else class="oa-dim">暂未学习到新的国内域名</div>
    </div>
  </div>
</template>

<style scoped>
.oa-panel {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.oa-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.oa-search {
  flex: 1;
  min-width: 190px;
  max-width: 320px;
  height: 30px;
  padding: 0 10px;
  border-radius: 7px;
  border: 1px solid var(--line);
  background: var(--sunk);
  color: var(--ink);
  font-size: var(--fs-xs);
}

.oa-select {
  width: auto;
  flex: 0 0 auto;
  height: 30px;
  padding: 0 8px;
  border-radius: 7px;
  border: 1px solid var(--line);
  background: var(--sunk);
  color: var(--ink);
  font-size: var(--fs-xs);
}

.oa-btn {
  height: 30px;
  padding: 0 11px;
  border-radius: 7px;
  border: 1px solid var(--line);
  background: var(--sunk);
  color: var(--ink-2);
  font-size: var(--fs-xs);
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
}
.oa-btn:hover:not(:disabled) {
  color: var(--ink);
  border-color: var(--ink-3);
}
.oa-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}
.oa-btn.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
}
.oa-btn.xs {
  height: 24px;
  padding: 0 8px;
  border-radius: 6px;
}
.oa-btn.ok {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 35%, var(--line));
}
.oa-btn.danger {
  color: var(--bad);
  border-color: color-mix(in srgb, var(--bad) 30%, var(--line));
}

.oa-meta {
  margin-left: auto;
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.oa-filter-note {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: var(--fs-xs);
  color: var(--ink-2);
}

.oa-msg {
  padding: 7px 10px;
  border-radius: 7px;
  font-size: var(--fs-xs);
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  color: var(--ink-2);
}
.oa-msg.ok {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 35%, var(--line-soft));
}
.oa-msg.err {
  color: var(--bad);
  border-color: color-mix(in srgb, var(--bad) 35%, var(--line-soft));
}

.oa-table-wrap {
  width: 100%;
  overflow-x: auto;
  border: 1px solid var(--line-soft);
  border-radius: 8px;
  background: var(--sunk);
}

.oa-table {
  width: 100%;
  border-collapse: collapse;
  font-size: var(--fs-xs);
}
.oa-table th {
  text-align: left;
  padding: 8px 10px;
  font-weight: 600;
  color: var(--ink-3);
  border-bottom: 1px solid var(--line-soft);
  white-space: nowrap;
}
.oa-table td {
  padding: 7px 10px;
  border-bottom: 1px solid var(--line-soft);
  color: var(--ink-2);
  vertical-align: middle;
}
.oa-table tbody tr:last-child td {
  border-bottom: none;
}

.oa-dim {
  color: var(--ink-3);
  font-size: var(--fs-xs);
}
.oa-client {
  color: var(--ink-2);
  cursor: pointer;
  white-space: nowrap;
}
.oa-client:hover {
  text-decoration: underline;
}
.oa-domain {
  color: var(--ink);
  word-break: break-all;
  max-width: 280px;
}
.oa-answers {
  color: var(--ink-2);
  word-break: break-all;
  max-width: 260px;
}

.oa-badge {
  display: inline-block;
  padding: 1px 7px;
  border-radius: 5px;
  font-size: 11px;
  white-space: nowrap;
  background: var(--subtle-fill);
  color: var(--ink-2);
}
.oa-badge.act-adblock {
  color: var(--bad);
  background: color-mix(in srgb, var(--bad) 14%, transparent);
}
.oa-badge.act-cache {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 14%, transparent);
}
.oa-badge.act-cn {
  color: #6ea8fe;
  background: rgba(110, 168, 254, 0.14);
}
.oa-badge.act-remote {
  color: var(--accent);
  background: var(--accent-wash);
}
.oa-badge.act-error {
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 14%, transparent);
}

.oa-empty {
  padding: 18px 12px;
  text-align: center;
  font-size: var(--fs-xs);
  color: var(--ink-3);
  border: 1px solid var(--line-soft);
  border-radius: 8px;
  background: var(--sunk);
}

.oa-learned-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 8px;
  border-top: 1px solid var(--line-soft);
}
.oa-learned-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  border: none;
  background: transparent;
  padding: 0;
  color: var(--ink-2);
  font-size: var(--fs-xs);
  font-weight: 600;
  cursor: pointer;
}
.oa-learned-body {
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.oa-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.oa-chip {
  padding: 1px 7px;
  border-radius: 5px;
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
  font-size: 11px;
  color: var(--ink-2);
}

@media (max-width: 768px) {
  .oa-search {
    max-width: none;
    width: 100%;
  }
  .oa-meta {
    margin-left: 0;
    width: 100%;
  }
}
</style>
