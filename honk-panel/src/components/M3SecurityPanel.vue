<script setup>
import { computed, onMounted, ref } from 'vue'
import * as sysApi from '../api/sys'
import { getLanDevices } from '../api/trace'

const emit = defineEmits(['notify'])

const activeTab = ref('protection') // 'protection' | 'dns' | 'egress'
const loading = ref(false)
const busy = ref('')

// Protection state (Fail-Closed + bpffs pin)
const policy = ref({
  policy_generation: 0,
  heartbeat_timeout_ms: 5000,
  allow_lan_management: true,
  devices: [],
})
const protSnapshot = ref(null)
const lanDevices = ref([])
const newRule = ref({
  device_key: '',
  cidr: '',
  mac: '',
  fail_mode: 'fail_closed',
  strict_dns: true,
  reason: '',
})

// DNS overrides & degradations (Numa)
const overrides = ref([])
const degradations = ref([])
const newOverride = ref({
  domain: '',
  ipsText: '',
  ttl_secs: 60,
  reason: '',
})

// Egress hygiene diagnostics (Opusetta)
const egressReport = ref(null)
const evalOpen = ref(false)
const evalForm = ref({
  expected_proxy_asn: '',
  expected_proxy_country: '',
  ipv4_ip: '',
  ipv4_asn: '',
  ipv4_country: '',
  ipv6_ip: '',
  ipv6_asn: '',
  ipv6_country: '',
  sourcesJson: '',
})

const failClosedDevicesCount = computed(() => {
  if (protSnapshot.value && typeof protSnapshot.value.fail_closed_count === 'number') {
    return protSnapshot.value.fail_closed_count
  }
  return (policy.value.devices || []).filter((d) => d.fail_mode === 'fail_closed').length
})

const egressTileStatus = computed(() => {
  const s = egressReport.value?.dual_stack
  if (s === 'ipv6_leak' || s === 'split_exit') return 'bad'
  if (egressReport.value?.conflict_degraded || s === 'ipv4_only') return 'warn'
  if (s === 'consistent') return 'ok'
  return ''
})

function dualStackLabel(status) {
  switch (status) {
    case 'consistent':
      return '双栈一致'
    case 'ipv4_only':
      return '仅 IPv4'
    case 'ipv6_leak':
      return 'IPv6 泄漏'
    case 'split_exit':
      return '双栈分裂'
    default:
      return '待评估'
  }
}

function degKindLabel(kind) {
  switch (kind) {
    case 'local_domain_leak_blocked':
      return '本地域外泄拦截'
    case 'silent_downgrade_blocked':
      return '静默降级拦截'
    case 'dnssec_bogus_blocked':
      return 'DNSSEC Bogus 拦截'
    case 'upstream_failure':
      return '上游故障'
    default:
      return kind || '未知'
  }
}

function fmtUnix(ts) {
  const n = Number(ts || 0)
  if (!Number.isFinite(n) || n <= 0) return '—'
  const d = new Date(n * 1000)
  if (Number.isNaN(d.getTime())) return '—'
  const pad = (v) => String(v).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

function pickLanDevice(dev) {
  if (!dev) return
  const ip = String(dev.ip || '').trim()
  const mac = String(dev.mac || '').trim().toLowerCase()
  const label = String(dev.alias || dev.hostname || ip || mac).trim()
  newRule.value.device_key = label.replace(/\s+/g, '-')
  newRule.value.cidr = ip ? (ip.includes('/') ? ip : `${ip}/32`) : ''
  newRule.value.mac = mac
  if (!newRule.value.reason) newRule.value.reason = 'LAN 设备快速选取'
}

async function refreshAll() {
  loading.value = true
  try {
    const [protRes, ovRes, degRes, egRes, devRes] = await Promise.allSettled([
      sysApi.getSysProtection(),
      sysApi.getSysDnsOverrides(),
      sysApi.getSysDnsDegradations(),
      sysApi.getSysEgressDiagnostics(),
      getLanDevices(),
    ])
    if (protRes.status === 'fulfilled' && protRes.value) {
      if (protRes.value.policy) {
        policy.value = {
          policy_generation: Number(protRes.value.policy.policy_generation || 0),
          heartbeat_timeout_ms: Number(protRes.value.policy.heartbeat_timeout_ms ?? 5000),
          allow_lan_management: protRes.value.policy.allow_lan_management !== false,
          devices: Array.isArray(protRes.value.policy.devices)
            ? protRes.value.policy.devices.map((d) => ({ ...d }))
            : [],
        }
      }
      protSnapshot.value = protRes.value.snapshot || protRes.value.live || null
    }
    if (ovRes.status === 'fulfilled' && Array.isArray(ovRes.value?.overrides)) {
      overrides.value = ovRes.value.overrides
    }
    if (degRes.status === 'fulfilled' && Array.isArray(degRes.value?.degradations)) {
      degradations.value = degRes.value.degradations
    }
    if (egRes.status === 'fulfilled' && egRes.value) {
      egressReport.value = egRes.value.report || null
    }
    if (devRes.status === 'fulfilled' && Array.isArray(devRes.value)) {
      lanDevices.value = devRes.value.filter((d) => d && (d.ip || d.mac)).slice(0, 8)
    }
  } finally {
    loading.value = false
  }
}

function addRule() {
  const key = newRule.value.device_key.trim() || newRule.value.cidr.trim() || newRule.value.mac.trim()
  if (!key) {
    emit('notify', '请至少填写设备标识、CIDR 或 MAC', 'bad', 0)
    return
  }
  if (!newRule.value.cidr.trim() && !newRule.value.mac.trim()) {
    emit('notify', 'CIDR 与 MAC 至少需填写一项', 'bad', 0)
    return
  }
  policy.value.devices = [
    ...policy.value.devices,
    {
      device_key: key,
      cidr: newRule.value.cidr.trim() || null,
      mac: newRule.value.mac.trim() || null,
      fail_mode: newRule.value.fail_mode,
      strict_dns: Boolean(newRule.value.strict_dns),
      reason: newRule.value.reason.trim(),
    },
  ]
  newRule.value = {
    device_key: '',
    cidr: '',
    mac: '',
    fail_mode: 'fail_closed',
    strict_dns: true,
    reason: '',
  }
}

function removeRule(idx) {
  policy.value.devices = policy.value.devices.filter((_, i) => i !== idx)
}

async function savePolicy() {
  if (busy.value) return
  busy.value = 'save_protection'
  try {
    const nextPolicy = {
      ...policy.value,
      policy_generation: Number(policy.value.policy_generation || 0) + 1,
    }
    const res = await sysApi.saveSysProtection(nextPolicy)
    if (res?.policy) policy.value = res.policy
    if (res?.snapshot) protSnapshot.value = res.snapshot
    emit('notify', 'Fail-Closed 保护策略已保存并同步内核')
  } catch (e) {
    emit('notify', '下发保护策略失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function disarmAll() {
  if (busy.value) return
  busy.value = 'disarm_protection'
  try {
    const res = await sysApi.disarmSysProtection()
    if (res?.policy) policy.value = res.policy
    if (res?.snapshot) protSnapshot.value = res.snapshot
    emit(
      'notify',
      res?.core_reachable === false
        ? '已离线解除保护并清理内核 TCX 钉扎'
        : '已紧急解除所有 Fail-Closed 熔断策略'
    )
  } catch (e) {
    emit('notify', '解除熔断失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function addOverride() {
  if (busy.value) return
  const domain = newOverride.value.domain.trim()
  const ips = newOverride.value.ipsText
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (!domain || !ips.length) {
    emit('notify', '请填写域名和至少一个目标 IP', 'bad', 0)
    return
  }
  busy.value = 'add_override'
  try {
    await sysApi.upsertSysDnsOverride({
      domain,
      ips,
      ttl_secs: Number(newOverride.value.ttl_secs) || 60,
      reason: newOverride.value.reason.trim(),
    })
    newOverride.value = { domain: '', ipsText: '', ttl_secs: 60, reason: '' }
    const ov = await sysApi.getSysDnsOverrides()
    overrides.value = Array.isArray(ov?.overrides) ? ov.overrides : []
    emit('notify', `已下发临时 DNS 覆盖：${domain}`)
  } catch (e) {
    emit('notify', '下发 DNS 覆盖失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function removeOverride(domain) {
  if (busy.value) return
  busy.value = `del_${domain}`
  try {
    await sysApi.deleteSysDnsOverride(domain)
    overrides.value = overrides.value.filter((o) => o.domain !== domain)
    emit('notify', `已撤回 DNS 覆盖：${domain}`)
  } catch (e) {
    emit('notify', '撤回 DNS 覆盖失败：' + (e.message || '未知错误'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

async function runEgressEval() {
  if (busy.value) return
  busy.value = 'eval_egress'
  try {
    let sources = []
    if (evalForm.value.sourcesJson.trim()) {
      sources = JSON.parse(evalForm.value.sourcesJson)
    }
    const payload = {
      expected_proxy_asn: evalForm.value.expected_proxy_asn.trim() || null,
      expected_proxy_country: evalForm.value.expected_proxy_country.trim() || null,
      ipv4: evalForm.value.ipv4_ip.trim()
        ? {
            ip: evalForm.value.ipv4_ip.trim(),
            asn: evalForm.value.ipv4_asn.trim() || null,
            country: evalForm.value.ipv4_country.trim() || null,
          }
        : null,
      ipv6: evalForm.value.ipv6_ip.trim()
        ? {
            ip: evalForm.value.ipv6_ip.trim(),
            asn: evalForm.value.ipv6_asn.trim() || null,
            country: evalForm.value.ipv6_country.trim() || null,
          }
        : null,
      sources,
    }
    egressReport.value = await sysApi.evaluateSysEgressDiagnostics(payload)
    emit('notify', '多源出口卫生诊断已完成')
  } catch (e) {
    emit('notify', '出口诊断评估失败：' + (e.message || '输入或请求无效'), 'bad', 0)
  } finally {
    busy.value = ''
  }
}

onMounted(() => {
  refreshAll()
})
</script>

<template>
  <div class="m3-wrap">
    <div class="m3-bar">
      <div class="m3-tabs">
        <button
          type="button"
          class="m3-tab"
          :class="{ active: activeTab === 'protection' }"
          @click="activeTab = 'protection'"
        >
          熔断保护 ({{ failClosedDevicesCount }})
        </button>
        <button
          type="button"
          class="m3-tab"
          :class="{ active: activeTab === 'dns' }"
          @click="activeTab = 'dns'"
        >
          DNS 覆盖与审计 ({{ overrides.length }} / {{ degradations.length }})
        </button>
        <button
          type="button"
          class="m3-tab"
          :class="{ active: activeTab === 'egress' }"
          @click="activeTab = 'egress'"
        >
          出口卫生诊断
        </button>
      </div>
      <div class="m3-acts">
        <button type="button" class="m3-btn" :disabled="loading" @click="refreshAll">
          {{ loading ? '刷新中…' : '刷新' }}
        </button>
        <button type="button" class="m3-btn danger" :disabled="!!busy" @click="disarmAll">
          {{ busy === 'disarm_protection' ? '解除中…' : '紧急解除熔断' }}
        </button>
      </div>
    </div>

    <!-- Tab 1: Fail-Closed -->
    <div v-if="activeTab === 'protection'" class="m3-pane">
      <div class="m3-chips">
        <span class="m3-chip mono">
          Fail-Closed: <b>{{ failClosedDevicesCount }}</b>
        </span>
        <span class="m3-chip mono">
          拦截丢包: <b>{{ protSnapshot?.fail_closed_drops ?? 0 }}</b>
        </span>
        <span class="m3-chip mono">
          心跳: <b>{{ protSnapshot?.heartbeat_age_ms ?? 0 }}</b> / {{ policy.heartbeat_timeout_ms }} ms
        </span>
        <span class="m3-chip mono" :class="{ ok: protSnapshot?.tcx_link_pinned }">
          TCX bpffs: {{ protSnapshot?.tcx_link_pinned ? '已钉扎 (防 kill -9 泄漏)' : '未钉扎' }}
        </span>
        <span v-if="protSnapshot?.degraded_triggered" class="m3-chip bad mono">熔断已触发</span>
      </div>

      <div class="m3-config-row">
        <label class="m3-inline-fld">
          <span>心跳超时 (ms)</span>
          <input
            v-model.number="policy.heartbeat_timeout_ms"
            type="number"
            min="500"
            max="600000"
            class="m3-inp m3-num-inp mono"
          />
        </label>
        <label class="m3-check">
          <input v-model="policy.allow_lan_management" type="checkbox" />
          <span>熔断期间仍放行网关 / LAN 管理与 DHCP</span>
        </label>
        <div class="m3-acts">
          <button type="button" class="m3-btn primary" :disabled="!!busy" @click="savePolicy">
            {{ busy === 'save_protection' ? '下发中…' : '保存并下发内核' }}
          </button>
        </div>
      </div>

      <div v-if="lanDevices.length" class="m3-quick-bar">
        <span class="m3-quick-lbl">LAN 设备快选：</span>
        <button
          v-for="ld in lanDevices"
          :key="ld.mac || ld.ip"
          type="button"
          class="m3-chip-btn mono"
          @click="pickLanDevice(ld)"
        >
          {{ ld.alias || ld.hostname || ld.ip }} ({{ ld.ip || ld.mac }})
        </button>
      </div>

      <div v-if="policy.devices.length" class="m3-list">
        <div v-for="(dev, idx) in policy.devices" :key="`${dev.device_key}-${idx}`" class="m3-row">
          <div class="m3-row-main">
            <strong class="mono">{{ dev.device_key }}</strong>
            <span v-if="dev.cidr" class="m3-chip mono">{{ dev.cidr }}</span>
            <span v-if="dev.mac" class="m3-chip mono">{{ dev.mac }}</span>
            <span class="m3-chip mono" :class="dev.fail_mode === 'fail_closed' ? 'bad' : ''">
              {{ dev.fail_mode === 'fail_closed' ? 'Fail-Closed' : 'Fail-Open' }}
            </span>
            <span v-if="dev.strict_dns" class="m3-chip mono">严格 DNS</span>
            <span v-if="dev.reason" class="m3-muted">{{ dev.reason }}</span>
          </div>
          <div class="m3-row-acts">
            <select v-model="dev.fail_mode" class="m3-inp">
              <option value="fail_closed">Fail-Closed</option>
              <option value="fail_open">Fail-Open</option>
            </select>
            <button type="button" class="m3-btn danger" @click="removeRule(idx)">移除</button>
          </div>
        </div>
      </div>
      <div v-else class="m3-empty">当前无设备保护条目（默认全 Fail-Open 放行，可在下方添加指定设备规则）。</div>

      <div class="m3-add-grid">
        <input v-model="newRule.device_key" class="m3-inp" placeholder="设备标识 (如 workstation)" />
        <input v-model="newRule.cidr" class="m3-inp mono" placeholder="IP/CIDR (如 192.168.0.50/32)" />
        <input v-model="newRule.mac" class="m3-inp mono" placeholder="MAC (如 02:00:00:00:00:10)" />
        <select v-model="newRule.fail_mode" class="m3-inp">
          <option value="fail_closed">Fail-Closed</option>
          <option value="fail_open">Fail-Open</option>
        </select>
        <label class="m3-check">
          <input v-model="newRule.strict_dns" type="checkbox" />
          <span>严格 DNS</span>
        </label>
        <input v-model="newRule.reason" class="m3-inp" placeholder="备注原因" />
        <button type="button" class="m3-btn" @click="addRule">+ 添加规则</button>
      </div>
    </div>

    <!-- Tab 2: Numa DNS -->
    <div v-else-if="activeTab === 'dns'" class="m3-pane">
      <div class="m3-sub-title">单调时钟 TTL 临时覆盖（不随系统墙钟跳变，过期自动清除 L1）</div>
      <div class="m3-add-grid">
        <input v-model="newOverride.domain" class="m3-inp mono" placeholder="域名 (如 api.example.com)" />
        <input v-model="newOverride.ipsText" class="m3-inp mono" placeholder="目标 IP (逗号或空格分隔)" />
        <input v-model.number="newOverride.ttl_secs" type="number" min="1" class="m3-inp m3-num-inp mono" placeholder="TTL 秒" />
        <input v-model="newOverride.reason" class="m3-inp" placeholder="覆盖原因" />
        <button type="button" class="m3-btn primary" :disabled="!!busy" @click="addOverride">
          {{ busy === 'add_override' ? '下发中…' : '新增临时覆盖' }}
        </button>
      </div>

      <div v-if="overrides.length" class="m3-list">
        <div v-for="ov in overrides" :key="ov.domain" class="m3-row">
          <div class="m3-row-main">
            <strong class="mono">{{ ov.domain }}</strong>
            <span class="m3-chip mono">{{ (ov.ips || []).join(', ') }}</span>
            <span class="m3-chip mono">TTL {{ ov.ttl_secs }}s</span>
            <span class="m3-muted mono">到期 {{ fmtUnix(ov.expires_at_unix) }}</span>
            <span v-if="ov.reason" class="m3-muted">{{ ov.reason }}</span>
          </div>
          <button type="button" class="m3-btn danger" :disabled="!!busy" @click="removeOverride(ov.domain)">
            撤回
          </button>
        </div>
      </div>
      <div v-else class="m3-empty">当前无生效中的临时 DNS 覆盖。</div>

      <div class="m3-sub-title" style="margin-top: 4px;">
        Numa 降级与本地域隔离审计（最近 {{ degradations.length }} 条，严禁静默降级）
      </div>
      <div v-if="degradations.length" class="m3-list">
        <div v-for="(ev, idx) in degradations" :key="`${ev.ts_unix}-${ev.domain}-${idx}`" class="m3-row">
          <div class="m3-row-main">
            <span class="m3-muted mono">{{ fmtUnix(ev.ts_unix) }}</span>
            <span class="m3-chip bad mono">{{ degKindLabel(ev.kind) }}</span>
            <span class="m3-chip mono">{{ ev.scope_id }}</span>
            <strong class="mono">{{ ev.domain }}</strong>
            <span class="m3-chip mono">{{ ev.blocked ? '已拦截' : '仅记录' }}</span>
            <span class="m3-muted">{{ ev.detail }}</span>
          </div>
        </div>
      </div>
      <div v-else class="m3-empty">暂无 DNS 降级或本地域外泄拦截事件。</div>
    </div>

    <!-- Tab 3: Opusetta Egress -->
    <div v-else class="m3-pane">
      <div class="m3-chips">
        <span class="m3-chip mono" :class="egressTileStatus">
          双栈状态: <b>{{ dualStackLabel(egressReport?.dual_stack) }}</b>
        </span>
        <span class="m3-chip mono">
          DNS 泄漏:
          <b>
            {{
              egressReport?.dns_leak_detected === true
                ? '发现泄漏'
                : egressReport?.dns_leak_detected === false
                  ? '未泄漏 (已实测)'
                  : '未观测 (不报假绿)'
            }}
          </b>
        </span>
        <span class="m3-chip mono" :class="egressReport?.conflict_degraded ? 'warn' : ''">
          多源冲突降级: {{ egressReport?.conflict_degraded ? '是' : '否' }}
        </span>
        <span class="m3-chip mono">
          自动封禁: 已禁用 (auto_ban_allowed={{ String(egressReport?.auto_ban_allowed ?? false) }})
        </span>
      </div>

      <div v-if="egressReport" class="m3-egress-box">
        <div class="m3-chips">
          <span v-if="egressReport.ipv4_exit" class="m3-chip mono">IPv4 出口: {{ egressReport.ipv4_exit }}</span>
          <span v-if="egressReport.ipv6_exit" class="m3-chip mono">IPv6 出口: {{ egressReport.ipv6_exit }}</span>
          <span class="m3-muted mono">检查时间: {{ fmtUnix(egressReport.checked_at_unix) }}</span>
        </div>
        <ul v-if="egressReport.notes?.length" class="m3-notes mono">
          <li v-for="(n, idx) in egressReport.notes" :key="idx">{{ n }}</li>
        </ul>
      </div>
      <div v-else class="m3-empty">尚未执行出口卫生交叉评估（无缓存报告，不伪造健康结果）。</div>

      <div class="m3-acts">
        <button type="button" class="m3-btn" @click="evalOpen = !evalOpen">
          {{ evalOpen ? '收起手动评估输入' : '手动触发多源交叉评估' }}
        </button>
      </div>

      <div v-if="evalOpen" class="m3-eval-box">
        <div class="m3-add-grid">
          <input v-model="evalForm.expected_proxy_asn" class="m3-inp mono" placeholder="预期代理 ASN (如 AS13335)" />
          <input v-model="evalForm.expected_proxy_country" class="m3-inp mono" placeholder="预期国家 (如 HK)" />
          <input v-model="evalForm.ipv4_ip" class="m3-inp mono" placeholder="观测 IPv4 出口" />
          <input v-model="evalForm.ipv4_asn" class="m3-inp mono" placeholder="IPv4 ASN" />
          <input v-model="evalForm.ipv4_country" class="m3-inp mono" placeholder="IPv4 国家" />
          <input v-model="evalForm.ipv6_ip" class="m3-inp mono" placeholder="观测 IPv6 出口" />
          <input v-model="evalForm.ipv6_asn" class="m3-inp mono" placeholder="IPv6 ASN" />
          <input v-model="evalForm.ipv6_country" class="m3-inp mono" placeholder="IPv6 国家" />
        </div>
        <textarea
          v-model="evalForm.sourcesJson"
          class="m3-inp mono m3-json-area"
          rows="3"
          placeholder='可选多源证据 JSON 数组，例如 [{"source":"ipinfo","ip":"203.0.113.10","asn":"AS13335","country":"HK","risk_score":10}]'
        />
        <div class="m3-acts">
          <button type="button" class="m3-btn primary" :disabled="!!busy" @click="runEgressEval">
            {{ busy === 'eval_egress' ? '评估中…' : '提交交叉评估' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.m3-wrap {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.m3-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.m3-tabs {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.m3-tab,
.m3-btn,
.m3-chip-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  min-height: 29px;
  padding: 4px 11px;
  border-radius: 8px;
  background: var(--sunk);
  border: 1px solid var(--line);
  color: var(--ink-2);
  font-size: var(--fs-xs);
  font-weight: 500;
  white-space: nowrap;
  cursor: pointer;
}
.m3-tab:hover:not(:disabled),
.m3-btn:hover:not(:disabled),
.m3-chip-btn:hover:not(:disabled) {
  color: var(--ink);
  background: var(--btn-hover);
  border-color: color-mix(in srgb, var(--accent) 45%, var(--line));
}
.m3-tab.active {
  background: var(--accent-wash);
  border-color: var(--accent);
  color: var(--ink);
  font-weight: 600;
}
.m3-btn.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
  font-weight: 600;
}
.m3-btn.primary:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 88%, #fff);
  color: #fff;
}
.m3-btn.danger {
  border-color: color-mix(in srgb, var(--bad) 40%, var(--line));
  color: var(--bad);
}
.m3-btn.danger:hover:not(:disabled) {
  border-color: var(--bad);
  background: color-mix(in srgb, var(--bad) 14%, transparent);
}

.m3-pane {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.m3-config-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 9px 11px;
  border-radius: 9px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.m3-inline-fld {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--fs-xs);
  color: var(--ink-2);
}
.m3-num-inp {
  width: 92px;
}
.m3-check {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--fs-xs);
  color: var(--ink);
  cursor: pointer;
}
.m3-acts {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.m3-quick-bar {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.m3-quick-lbl {
  font-size: var(--fs-xs);
  color: var(--ink-3);
}
.m3-chip-btn {
  min-height: 24px;
  padding: 2px 8px;
  font-size: 11px;
}

.m3-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.m3-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
  font-size: var(--fs-xs);
}
.m3-row-main {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  min-width: 0;
  flex: 1;
}
.m3-row-acts {
  display: flex;
  align-items: center;
  gap: 6px;
}

.m3-add-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 7px;
  align-items: center;
}
.m3-inp {
  min-height: 30px;
  padding: 5px 9px;
  border-radius: 7px;
  border: 1px solid var(--line);
  background: var(--card-bg);
  color: var(--ink);
  font-size: var(--fs-xs);
  box-sizing: border-box;
}
.m3-inp:focus {
  outline: none;
  border-color: var(--accent);
}
.m3-json-area {
  width: 100%;
  resize: vertical;
}

.m3-sub-title {
  font-size: var(--fs-xs);
  font-weight: 600;
  color: var(--ink-2);
}
.m3-empty {
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px dashed var(--line-soft);
  color: var(--ink-3);
  font-size: var(--fs-xs);
}
.m3-chips {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.m3-chip {
  padding: 2px 7px;
  border-radius: 5px;
  font-size: 11px;
  font-weight: 500;
  color: var(--ink-2);
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.m3-chip.ok {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 38%, var(--line-soft));
}
.m3-chip.warn {
  color: var(--warn);
  border-color: color-mix(in srgb, var(--warn) 42%, var(--line-soft));
}
.m3-chip.bad {
  color: var(--bad);
  border-color: color-mix(in srgb, var(--bad) 45%, var(--line-soft));
}
.m3-muted {
  color: var(--ink-3);
}

.m3-egress-box,
.m3-eval-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid var(--line-soft);
  background: var(--sunk);
}
.m3-notes {
  margin: 0;
  padding-left: 16px;
  font-size: 11px;
  color: var(--ink-2);
  display: flex;
  flex-direction: column;
  gap: 3px;
}
</style>
