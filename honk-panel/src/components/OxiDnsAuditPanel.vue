<script setup>
import { computed, onMounted, ref } from 'vue'
import {
  getSysDnsEngineAudit,
  getSysDnsEngineRules,
  saveSysDnsEngineRules,
  clearSysDnsEngineLearned,
} from '../api/sys'

const emit = defineEmits(['rules-changed'])

// Audit state
const auditLoading = ref(false)
const auditError = ref('')
const audit = ref(null)
const hours = ref(24)
const limit = ref(100)
const statusFilter = ref('all')
const queryFilter = ref('')
const clientFilter = ref('')

// Learned CN domains state
const rulesLoading = ref(false)
const rulesBusy = ref('')
const rulesFeedback = ref(null)
const learnedList = ref([])
const learnedOpen = ref(false)
const quickRuleBusy = ref('')

const STATUS_TABS = [
  { id: 'all', label: '全部' },
  { id: 'adblock', label: '广告拦截' },
  { id: 'cache', label: '缓存命中' },
  { id: 'cn', label: '国内上游' },
  { id: 'remote', label: '海外 DoH' },
  { id: 'nodata', label: 'AAAA过滤' },
  { id: 'error', label: '异常' },
]

const summary = computed(() => audit.value?.summary || {})
const records = computed(() => (Array.isArray(audit.value?.records) ? audit.value.records : []))

function fmtBytes(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(1)} MB`
}

function fmtNum(n) {
  const v = Number(n || 0)
  return Number.isFinite(v) ? v.toLocaleString('en-US') : '0'
}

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
    case 'adblock':
      return '广告拦截'
    case 'nodata':
      return 'AAAA过滤'
    case 'cache':
      return '缓存命中'
    case 'cn':
      return rec.ip_selected ? '国内 · IP优选' : '国内上游'
    case 'remote':
      return '海外 DoH'
    case 'error':
      return '异常'
    default:
      return rec.rcode || '其它'
  }
}

function actionClass(action) {
  switch (action) {
    case 'adblock':
      return 'act-adblock'
    case 'cache':
      return 'act-cache'
    case 'cn':
      return 'act-cn'
    case 'remote':
      return 'act-remote'
    case 'nodata':
      return 'act-nodata'
    case 'error':
      return 'act-error'
    default:
      return ''
  }
}

async function loadAudit() {
  auditLoading.value = true
  auditError.value = ''
  try {
    audit.value = await getSysDnsEngineAudit({
      limit: limit.value,
      q: queryFilter.value,
      status: statusFilter.value,
      client_ip: clientFilter.value,
      hours: hours.value,
    })
  } catch (e) {
    auditError.value = e?.message || '读取 OxiDNS 审计日志失败'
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
  if (!confirm('清空自动学习的国内域名列表（learned_cn.txt）？后续访问未知国内域名会重新学习。')) return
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
      rulesFeedback.value = { type: 'ok', text: `已放行 ${clean} 并零中断热重载` }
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
      rulesFeedback.value = { type: 'ok', text: `已添加拦截规则 ${ruleLine} 并零中断热重载` }
    }
    emit('rules-changed')
  } catch (e) {
    rulesFeedback.value = { type: 'err', text: '操作失败：' + (e?.message || '未知错误') }
  } finally {
    quickRuleBusy.value = ''
  }
}

function filterByDomain(domain) {
  queryFilter.value = domain
  clientFilter.value = ''
  loadAudit()
}

function filterByClient(ip) {
  clientFilter.value = clientFilter.value === ip ? '' : ip
  loadAudit()
}

function selectStatus(id) {
  statusFilter.value = id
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
  <section class="card oxi-audit-card">
    <div class="oa-head">
      <div class="oa-summary-strip mono">
        <span v-if="audit" class="oa-pill">总查 {{ fmtNum(summary.total_queries) }}</span>
        <span v-if="audit" class="oa-pill">拦截 {{ fmtNum(summary.adblock_count) }} ({{ (summary.block_rate_pct ?? 0).toFixed(1) }}%)</span>
        <span v-if="audit" class="oa-pill">命中 {{ (summary.cache_rate_pct ?? 0).toFixed(1) }}%</span>
        <span v-if="audit" class="oa-pill">均耗 {{ (summary.avg_elapsed_ms ?? 0).toFixed(1) }}ms</span>
        <span v-if="audit?.db_size_bytes" class="oa-pill">query.db {{ fmtBytes(audit.db_size_bytes) }}</span>
      </div>

      <div class="oa-head-right">
        <select
          v-model.number="hours"
          class="oa-select"
          aria-label="统计窗口"
          @change="loadAudit"
        >
          <option :value="1">近 1 小时</option>
          <option :value="6">近 6 小时</option>
          <option :value="24">近 24 小时</option>
          <option :value="72">近 3 天</option>
        </select>
        <button :disabled="auditLoading || rulesLoading" @click="refresh">
          {{ auditLoading || rulesLoading ? '读取中…' : '刷新' }}
        </button>
      </div>
    </div>

    <div
      v-if="rulesFeedback"
      class="alert"
      :class="{ ok: rulesFeedback.type === 'ok' }"
      style="margin-bottom: 12px"
    >
      {{ rulesFeedback.text }}
    </div>

    <div v-if="auditError" class="alert" style="margin-bottom: 12px">{{ auditError }}</div>
    <div v-else-if="audit && !audit.available" class="mute small">
      {{ audit.message || 'OxiDNS 查询审计数据库尚未就绪' }}
    </div>

    <template v-else-if="audit">
      <!-- Top 榜单 -->
        <div class="oa-rank-grid">
          <div class="oa-rank-box">
            <div class="oa-rank-title">Top 请求域名</div>
            <ul v-if="summary.top_domains?.length" class="oa-rank-list">
              <li
                v-for="item in summary.top_domains.slice(0, 6)"
                :key="item.name"
                class="oa-rank-row"
                @click="filterByDomain(item.name)"
              >
                <span class="mono oa-rank-name" :title="item.name">{{ item.name }}</span>
                <span class="mono oa-rank-cnt">{{ fmtNum(item.count) }}</span>
              </li>
            </ul>
            <p v-else class="mute small">暂无记录</p>
          </div>

          <div class="oa-rank-box">
            <div class="oa-rank-title">Top 广告拦截域名</div>
            <ul v-if="summary.top_blocked?.length" class="oa-rank-list">
              <li
                v-for="item in summary.top_blocked.slice(0, 6)"
                :key="item.name"
                class="oa-rank-row"
                @click="filterByDomain(item.name)"
              >
                <span class="mono oa-rank-name is-blocked" :title="item.name">{{ item.name }}</span>
                <span class="mono oa-rank-cnt">{{ fmtNum(item.count) }}</span>
              </li>
            </ul>
            <p v-else class="mute small">本窗口暂无拦截记录</p>
          </div>

          <div class="oa-rank-box">
            <div class="oa-rank-title">活跃设备 IP</div>
            <ul v-if="summary.top_clients?.length" class="oa-rank-list">
              <li
                v-for="item in summary.top_clients.slice(0, 6)"
                :key="item.name"
                class="oa-rank-row"
                :class="{ selected: clientFilter === item.name }"
                @click="filterByClient(item.name)"
              >
                <span class="mono oa-rank-name">{{ item.name }}</span>
                <span class="mono oa-rank-cnt">{{ fmtNum(item.count) }}</span>
              </li>
            </ul>
            <p v-else class="mute small">暂无记录</p>
          </div>
        </div>

        <!-- 实时查询日志筛选条 -->
        <div class="oa-filter-bar">
          <div class="oa-status-chips">
            <button
              v-for="st in STATUS_TABS"
              :key="st.id"
              type="button"
              class="oa-chip"
              :class="{ active: statusFilter === st.id }"
              @click="selectStatus(st.id)"
            >
              {{ st.label }}
            </button>
          </div>

          <div class="oa-filter-inputs">
            <input
              v-model="queryFilter"
              placeholder="搜索域名或客户端 IP…"
              class="oa-search"
              @keydown.enter.prevent="loadAudit"
            />
            <select v-model.number="limit" class="oa-select" aria-label="显示条数" @change="loadAudit">
              <option :value="50">50 条</option>
              <option :value="100">100 条</option>
              <option :value="200">200 条</option>
            </select>
            <button type="button" :disabled="auditLoading" @click="loadAudit">查询</button>
            <button
              v-if="queryFilter || clientFilter || statusFilter !== 'all'"
              type="button"
              @click="resetFilters"
            >
              重置
            </button>
          </div>
        </div>

        <div v-if="clientFilter" class="oa-active-filter">
          <span class="oa-pill mono">已按设备过滤：{{ clientFilter }}</span>
          <button type="button" class="oa-mini-btn" @click="filterByClient(clientFilter)">清除</button>
        </div>

        <!-- 查询记录表格 -->
        <div v-if="records.length" class="table-wrap">
          <table>
            <thead>
              <tr>
                <th style="width: 74px">时间</th>
                <th style="width: 118px">客户端</th>
                <th>查询域名</th>
                <th style="width: 58px">类型</th>
                <th style="width: 112px">处理路径</th>
                <th style="width: 64px">耗时</th>
                <th>解析结果</th>
                <th style="width: 78px">快捷规则</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="rec in records" :key="rec.id">
                <td class="mono oa-dim">{{ fmtTime(rec.ts_ms) }}</td>
                <td class="mono oa-client" @click="filterByClient(rec.client_ip)">{{ rec.client_ip || '—' }}</td>
                <td class="mono oa-domain" :title="rec.domain">{{ rec.domain || '—' }}</td>
                <td class="mono">{{ rec.qtype || '—' }}</td>
                <td>
                  <span class="oa-act-badge" :class="actionClass(rec.action)">
                    {{ actionLabel(rec) }}
                  </span>
                </td>
                <td class="mono oa-dim">{{ rec.elapsed_ms }}ms</td>
                <td class="mono oa-answers">
                  <template v-if="rec.answers?.length">
                    <span v-for="(ans, i) in rec.answers.slice(0, 3)" :key="i" class="oa-ans-chip">{{ ans }}</span>
                    <span v-if="rec.answers.length > 3" class="oa-dim">+{{ rec.answers.length - 3 }}</span>
                  </template>
                  <span v-else class="oa-dim">{{ rec.error ? rec.error : (rec.rcode || '—') }}</span>
                </td>
                <td>
                  <button
                    v-if="rec.action === 'adblock' && rec.domain"
                    type="button"
                    class="oa-mini-btn ok"
                    :disabled="!!quickRuleBusy"
                    title="加入白名单并热重载"
                    @click="quickRuleAction(rec.domain, 'allow')"
                  >
                    +放行
                  </button>
                  <button
                    v-else-if="rec.domain && rec.action !== 'nodata'"
                    type="button"
                    class="oa-mini-btn danger"
                    :disabled="!!quickRuleBusy"
                    title="加入自定义广告拦截并热重载"
                    @click="quickRuleAction(rec.domain, 'block')"
                  >
                    +拦截
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="mute small">
          {{ auditLoading ? '正在查询审计日志…' : '当前筛选条件下暂无记录' }}
        </p>
    </template>

    <!-- 底部紧凑折叠条：自学习国内域名（learned_cn.txt） -->
    <div class="oa-learned-box" style="margin-top: 12px">
      <div class="oa-learned-head">
        <button type="button" class="oa-learned-toggle" @click="learnedOpen = !learnedOpen">
          <span class="oa-label">自学习国内域名 <span class="mono oa-dim">({{ learnedList.length }} 条)</span></span>
          <span class="oa-dim mono">{{ learnedOpen ? '▲' : '▼' }}</span>
        </button>
        <button
          type="button"
          class="danger oa-mini-btn"
          :disabled="!!rulesBusy || !learnedList.length"
          @click="doClearLearned"
        >
          {{ rulesBusy === 'clear' ? '清空中…' : '清空' }}
        </button>
      </div>
      <template v-if="learnedOpen">
        <div v-if="learnedList.length" class="oa-learned-chips mono" style="margin-top: 8px">
          <span v-for="item in learnedList" :key="item" class="oa-learned-chip">{{ item }}</span>
        </div>
        <p v-else class="mute small" style="margin-top: 6px">暂未学习到新的国内域名</p>
      </template>
    </div>
  </section>
</template>

<style scoped>
.oxi-audit-card {
  margin-bottom: 14px;
}

.oa-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}

.oa-summary-strip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.oa-learned-toggle {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  border: none;
  background: transparent;
  padding: 0;
  color: inherit;
  cursor: pointer;
}
.oa-tabs {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px;
  border-radius: 9px;
  background: var(--sunk);
  border: 1px solid var(--line-soft);
}

.oa-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 12px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--ink-2);
  font-size: var(--fs-sm);
  font-weight: 500;
}

.oa-tab.active {
  background: var(--card-bg);
  border-color: var(--line);
  color: var(--ink);
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.08);
}

.oa-tab-cnt {
  font-size: var(--fs-xs);
  padding: 1px 6px;
  border-radius: 999px;
  background: var(--subtle-fill);
  color: var(--ink-2);
}

.oa-head-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.oa-pill {
  display: inline-flex;
  align-items: center;
  font-size: var(--fs-xs);
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
}

.oa-select {
  width: auto;
  flex: 0 0 auto;
}

.oa-kpi-grid {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}

.oa-kpi {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 10px 12px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}

.oa-kpi.is-adblock {
  border-color: color-mix(in srgb, var(--bad) 28%, var(--line-soft));
  background: color-mix(in srgb, var(--bad) 5%, var(--sunk));
}

.oa-kpi.is-ok {
  border-color: color-mix(in srgb, var(--ok) 28%, var(--line-soft));
  background: color-mix(in srgb, var(--ok) 5%, var(--sunk));
}

.oa-kpi-label {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.oa-kpi-val {
  font-size: var(--fs-lg);
  font-weight: 700;
  color: var(--ink);
  line-height: 1.25;
}

.oa-kpi-sub {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}

.oa-rank-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}

.oa-rank-box {
  padding: 10px 12px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  min-width: 0;
}

.oa-rank-title {
  font-size: var(--fs-xs);
  font-weight: 600;
  color: var(--ink-2);
  margin-bottom: 6px;
}

.oa-rank-list {
  list-style: none;
  padding: 0;
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.oa-rank-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 3px 6px;
  border-radius: 5px;
  cursor: pointer;
  font-size: var(--fs-xs);
}

.oa-rank-row:hover,
.oa-rank-row.selected {
  background: var(--subtle-fill);
}

.oa-rank-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--ink-2);
}

.oa-rank-name.is-blocked {
  color: var(--bad);
}

.oa-rank-cnt {
  flex: 0 0 auto;
  color: var(--ink-3);
}

.oa-filter-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}

.oa-status-chips {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.oa-chip {
  padding: 3px 10px;
  border-radius: 999px;
  font-size: var(--fs-xs);
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  color: var(--ink-2);
}

.oa-chip.active {
  background: var(--accent-wash);
  border-color: var(--accent);
  color: var(--ink);
  font-weight: 600;
}

.oa-filter-inputs {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.oa-search {
  width: 210px;
}

.oa-active-filter {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}

.oa-dim {
  color: var(--ink-3);
  font-size: var(--fs-xs);
}

.oa-client {
  color: var(--ink-2);
  font-size: var(--fs-xs);
  cursor: pointer;
}

.oa-client:hover {
  text-decoration: underline;
}

.oa-domain {
  color: var(--ink);
  word-break: break-all;
  max-width: 280px;
}

.oa-act-badge {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 5px;
  font-size: var(--fs-xs);
  white-space: nowrap;
  background: var(--subtle-fill);
  color: var(--ink-2);
}

.oa-act-badge.act-adblock {
  color: var(--bad);
  background: color-mix(in srgb, var(--bad) 14%, transparent);
}

.oa-act-badge.act-cache {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 14%, transparent);
}

.oa-act-badge.act-cn {
  color: #6ea8fe;
  background: rgba(110, 168, 254, 0.14);
}

.oa-act-badge.act-remote {
  color: var(--accent);
  background: var(--accent-wash);
}

.oa-act-badge.act-nodata {
  color: var(--ink-3);
  background: var(--subtle-fill);
}

.oa-act-badge.act-error {
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 14%, transparent);
}

.oa-answers {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  align-items: center;
}

.oa-ans-chip {
  padding: 1px 6px;
  border-radius: 4px;
  background: var(--subtle-fill);
  border: 1px solid var(--line-soft);
  font-size: var(--fs-xs);
  color: var(--ink-2);
}

.oa-mini-btn {
  padding: 2px 8px;
  font-size: var(--fs-xs);
  border-radius: 5px;
  white-space: nowrap;
}

.oa-mini-btn.ok {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 40%, var(--line));
}

.oa-rules-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.oa-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.oa-field-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.oa-label {
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--ink);
}

.oa-hint {
  font-size: var(--fs-xs);
  color: var(--ink-3);
  line-height: 1.45;
}

.oa-rules-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--line-soft);
}

.oa-learned-box {
  margin-top: 14px;
  padding: 12px 14px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}

.oa-learned-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.oa-learned-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.oa-learned-chip {
  padding: 2px 8px;
  border-radius: 5px;
  background: var(--card-bg);
  border: 1px solid var(--line-soft);
  font-size: var(--fs-xs);
  color: var(--ink-2);
}

.table-wrap {
  width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
}

@media (max-width: 1080px) {
  .oa-kpi-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .oa-rank-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 768px) {
  .oa-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .oa-rules-grid {
    grid-template-columns: 1fr;
  }
  .oa-search {
    width: 100%;
  }
}
</style>
