<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  Activity,
  CheckCircle2,
  Cpu,
  HardDrive,
  KeyRound,
  Layers,
  Plus,
  Search,
  Server,
  Sliders,
  Trash2,
  Wallet,
  XCircle,
} from '@lucide/vue'
import ModalDrawer from '../components/ModalDrawer.vue'
import { computeHistoryHints } from '../lib/billingHints'
import {
  ago,
  api,
  ApiError,
  browserTimeZone,
  bytes,
  dateTime,
  fromLocalInputToISO,
  roleLabel,
  speed,
  toLocalDateInput,
  toLocalInput,
  total,
  type BillingPlan,
  type HistoryHint,
  type HostResource,
  type NodeInfo,
  type NodeRole,
  type RangeHandoff,
} from '../lib/api'

const props = defineProps<{
  nodes: NodeInfo[]
  now: string
  standalone?: boolean
}>()

const emit = defineEmits<{
  changed: []
  expired: []
  createNode: []
  rotateNode: [node: NodeInfo]
  deleteNode: [node: NodeInfo]
  openConfig: [node: string]
  openTraffic: [handoff: RangeHandoff]
}>()

const search = ref('')
const hosts = ref<HostResource[]>([])
const loadErr = ref('')

let hostSeq = 0
async function loadHosts() {
  const id = ++hostSeq
  try {
    const res = await api<{ nodes: HostResource[] }>('systems?tz=' + encodeURIComponent(browserTimeZone()))
    if (id !== hostSeq) return
    hosts.value = res.nodes || []
    loadErr.value = ''
  } catch (e) {
    if (id !== hostSeq) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else loadErr.value = (e as Error).message
  }
}

watch(() => props.now, loadHosts, { immediate: true })

const hostMap = computed(() => new Map(hosts.value.map((h) => [h.id, h])))

const filteredNodes = computed(() => {
  const q = search.value.trim().toLowerCase()
  if (!q) return props.nodes
  return props.nodes.filter((n) => n.name.toLowerCase().includes(q) || n.id.toLowerCase().includes(q))
})

function memPct(h?: HostResource): number | null {
  if (!h?.sample || !h.sample.memory_total) return null
  return Math.max(0, Math.min(100, (1 - h.sample.memory_available / h.sample.memory_total) * 100))
}

function diskPct(h?: HostResource): number | null {
  if (!h?.sample || !h.sample.disk_total) return null
  return Math.max(0, Math.min(100, (1 - h.sample.disk_available / h.sample.disk_total) * 100))
}

function barTone(pct: number | null): string {
  if (pct == null) return ''
  if (pct >= 90) return 'danger'
  if (pct >= 70) return 'warn'
  return ''
}

function fmtShortDate(iso: string, tz?: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10)
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: tz || browserTimeZone(),
      month: 'numeric',
      day: 'numeric',
    }).formatToParts(d)
    const m = parts.find((p) => p.type === 'month')?.value
    const day = parts.find((p) => p.type === 'day')?.value
    if (m && day) return `${m}/${day}`
  } catch {
    /* fallback to local */
  }
  return `${d.getMonth() + 1}/${d.getDate()}`
}

function prevDeltaText(used: number, prevUsed: number): string {
  if (prevUsed <= 0) return '上期为 0'
  const diff = ((used - prevUsed) / prevUsed) * 100
  const sign = diff >= 0 ? '+' : ''
  return `较上一账期 ${sign}${diff.toFixed(1)}%`
}

function fmtUptime(sec: number): string {
  if (sec < 3600) return `${Math.floor(sec / 60)} 分钟`
  if (sec < 86400) return `${Math.floor(sec / 3600)} 小时`
  return `${Math.floor(sec / 86400)} 天`
}

const settingsNode = ref<NodeInfo>()
const roleChoice = ref<NodeRole>('unknown')
const hostInput = ref('')
const planEnabled = ref(false)
const confirmClear = ref(false)
const settingsBusy = ref(false)
const results = ref<string[]>([])
const failures = ref<string[]>([])
const original = ref<{ role: NodeRole; host: string; plan: BillingPlan | null }>()
const planMode = ref<'monthly' | 'fixed'>('monthly')
const planQuotaGB = ref(1000)
const planCost = ref(0)
const planCurrency = ref('USD')
const planTz = ref(browserTimeZone())
const planResetDay = ref(1)
const planCycleDays = ref(30)
const planAnchor = ref(toLocalDateInput(Date.now()))
const planBaselineGB = ref<number | string>('')
const planBaselineAt = ref('')
const planBaselineExactISO = ref('')

function openSettings(n: NodeInfo) {
  settingsNode.value = n
  results.value = []
  failures.value = []
  roleChoice.value = n.role || 'unknown'
  hostInput.value = n.public_host || ''
  confirmClear.value = false
  const existing = hostMap.value.get(n.id)?.plan
  planEnabled.value = !!existing
  planCycleDays.value = 30
  planAnchor.value = toLocalDateInput(Date.now())
  planResetDay.value = 1
  planBaselineGB.value = ''
  planBaselineAt.value = ''
  planBaselineExactISO.value = ''
  if (existing) {
    planQuotaGB.value = existing.quota / 1e9
    planCost.value = existing.cost || 0
    planCurrency.value = existing.currency || 'USD'
    planTz.value = existing.timezone || browserTimeZone()
    if (existing.cycle_days > 0) {
      planMode.value = 'fixed'
      planCycleDays.value = existing.cycle_days
      planAnchor.value = existing.anchor || toLocalDateInput(Date.now())
    } else {
      planMode.value = 'monthly'
      planResetDay.value = existing.reset_day || 1
    }
    if (existing.baseline_bytes && existing.baseline_bytes > 0) {
      planBaselineGB.value = Number((existing.baseline_bytes / 1e9).toFixed(6))
    }
    if (existing.baseline_at) {
      planBaselineAt.value = toLocalInput(existing.baseline_at)
      planBaselineExactISO.value = existing.baseline_at
    }
  } else {
    planMode.value = 'monthly'
    planQuotaGB.value = 1000
    planCost.value = 0
    planCurrency.value = 'USD'
    planTz.value = browserTimeZone()
  }
  original.value = { role: roleChoice.value, host: hostInput.value, plan: plan.value }
}

const baselineBytes = computed(() => {
  const raw = Number(planBaselineGB.value)
  if (!Number.isFinite(raw) || raw <= 0) return 0
  return Math.round(raw * 1e9)
})

const resolvedBaselineAt = computed(() => {
  if (!planBaselineAt.value.trim()) return ''
  if (planBaselineExactISO.value && toLocalInput(planBaselineExactISO.value) === planBaselineAt.value) {
    return planBaselineExactISO.value
  }
  return fromLocalInputToISO(planBaselineAt.value)
})

const baselineError = computed(() => {
  if (!planEnabled.value) return ''
  if (baselineBytes.value > 0 && !resolvedBaselineAt.value) {
    return '填写期初已用流量时需同时选择记录时间'
  }
  return ''
})

const drawerHints = computed<HistoryHint[]>(() => {
  if (!settingsNode.value || !planEnabled.value) return []
  const host = hostMap.value.get(settingsNode.value.id)
  return computeHistoryHints(
    host,
    {
      mode: planMode.value,
      resetDay: Number(planResetDay.value),
      cycleDays: Number(planCycleDays.value),
      anchor: planAnchor.value,
      timezone: planTz.value.trim() || browserTimeZone(),
    },
    Date.parse(props.now) || Date.now(),
  )
})

function applyHint(hint: HistoryHint) {
  planBaselineGB.value = Number((hint.bytes / 1e9).toFixed(6))
  planBaselineAt.value = toLocalInput(hint.at)
  planBaselineExactISO.value = hint.at
}

function clearBaseline() {
  planBaselineGB.value = ''
  planBaselineAt.value = ''
  planBaselineExactISO.value = ''
}

const plan = computed<BillingPlan | null>(() => {
  if (!planEnabled.value) return null
  const out: BillingPlan = {
    quota: Math.round(planQuotaGB.value * 1e9),
    cost: Number(planCost.value) || 0,
    currency: planCurrency.value.trim() || 'USD',
    direction: 'both',
    timezone: planTz.value.trim() || browserTimeZone(),
    reset_day: planMode.value === 'monthly' ? Number(planResetDay.value) : 1,
    cycle_days: planMode.value === 'fixed' ? Number(planCycleDays.value) : 0,
    anchor: planMode.value === 'fixed' ? planAnchor.value : '',
  }
  if (baselineBytes.value > 0 || resolvedBaselineAt.value) {
    out.baseline_bytes = baselineBytes.value
    if (resolvedBaselineAt.value) out.baseline_at = resolvedBaselineAt.value
  }
  return out
})

const clearing = computed(() => !!original.value?.plan && !planEnabled.value)
const updates = computed(() => {
  const base = original.value
  const tasks: { label: string; path: string; body: object | null; commit: () => void }[] = []
  if (!base) return tasks
  const role = roleChoice.value
  const host = hostInput.value.trim()
  const billing = plan.value
  if (!props.standalone && role !== base.role)
    tasks.push({ label: '节点角色', path: 'fleet', body: { role, confirm: true }, commit: () => { base.role = role } })
  if (host !== base.host)
    tasks.push({ label: '对外地址', path: 'fleet', body: { public_host: host, confirm: true }, commit: () => { base.host = host } })
  if (JSON.stringify(billing) !== JSON.stringify(base.plan))
    tasks.push({ label: '流量套餐', path: 'plan', body: billing, commit: () => { base.plan = billing } })
  return tasks
})

async function saveSettings() {
  const node = settingsNode.value
  if (!node || settingsBusy.value || baselineError.value || (clearing.value && !confirmClear.value)) return
  settingsBusy.value = true
  failures.value = []
  results.value = []
  try {
    for (const task of updates.value) {
      try {
        await api(`nodes/${node.id}/${task.path}`, task.body)
        task.commit()
        results.value.push(task.label + (task.body ? '已保存' : '已清除'))
        if (task.path === 'plan') await loadHosts()
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return emit('expired')
        failures.value.push(task.label + '：' + (e as Error).message)
      }
    }
    if (results.value.length) emit('changed')
    if (!failures.value.length) settingsNode.value = undefined
  } finally {
    settingsBusy.value = false
  }
}
</script>

<template>
  <!-- Top Action Toolbar -->
  <div v-if="!standalone" class="toolbar">
    <div class="search-box">
      <Search :size="14" />
      <input v-model="search" class="input" aria-label="搜索节点" placeholder="搜索节点名称或 ID…" />
    </div>
    <div class="spacer"></div>
    <button class="btn-primary" @click="emit('createNode')">
      <Plus :size="14" />添加节点
    </button>
  </div>

  <div v-if="loadErr" class="banner danger">{{ loadErr }}</div>

  <!-- Node Cards Grid -->
  <div v-if="!filteredNodes.length" class="card empty">
    <Server :size="26" />
    <h3>{{ nodes.length ? '没有匹配的节点' : '尚未添加节点' }}</h3>
    <p>{{ nodes.length ? '试试清空搜索条件。' : '点击「添加节点」生成一次性上报令牌并部署 agent。' }}</p>
  </div>

  <section v-else class="bento-2 node-list">
    <article v-for="n in filteredNodes" :key="n.id" class="card node-card">
      <!-- Card Header -->
      <div class="node-head">
        <div class="node-title-row">
          <div class="node-title">
            <h3>{{ n.name }}</h3>
            <span v-if="!standalone" class="tag" :class="n.role === 'entry' ? 'accent' : n.role === 'relay' ? 'warn' : ''">
              {{ roleLabel[n.role] || '未设定' }}
            </span>
            <span v-if="n.revoked" class="tag danger">已撤销</span>
          </div>
          <span v-if="!n.revoked" :class="['tag', n.online ? 'ok' : 'warn']">{{ n.online ? '在线' : '离线' }}</span>
        </div>
        <div class="row-meta num">
          {{ n.last_seen ? '上报 ' + ago(n.last_seen, now) : '未上报' }} · {{ n.active_connections }} 个连接 · 周期 {{ bytes(total(n)) }}
        </div>
      </div>

      <!-- Host Telemetry Meters -->
      <div v-if="hostMap.get(n.id)?.sample" class="host-block">
        <div class="meter-row">
          <div class="meter">
            <div class="meter-top">
              <span><Cpu :size="12" style="vertical-align: -1px" /> CPU</span>
              <strong class="num">{{ hostMap.get(n.id)?.diff?.cpu != null ? hostMap.get(n.id)!.diff!.cpu!.toFixed(1) + '%' : '—' }}</strong>
            </div>
            <div class="bar-track" style="height: 5px">
              <div
                class="bar-fill"
                :class="barTone(hostMap.get(n.id)?.diff?.cpu ?? null)"
                :style="{ width: Math.min(100, hostMap.get(n.id)?.diff?.cpu || 0) + '%' }"
              ></div>
            </div>
          </div>

          <div class="meter">
            <div class="meter-top">
              <span>内存</span>
              <strong class="num">{{ memPct(hostMap.get(n.id)) != null ? memPct(hostMap.get(n.id))!.toFixed(0) + '%' : '—' }}</strong>
            </div>
            <div class="bar-track" style="height: 5px">
              <div
                class="bar-fill"
                :class="barTone(memPct(hostMap.get(n.id)))"
                :style="{ width: (memPct(hostMap.get(n.id)) || 0) + '%' }"
              ></div>
            </div>
          </div>

          <div class="meter">
            <div class="meter-top">
              <span><HardDrive :size="12" style="vertical-align: -1px" /> 磁盘</span>
              <strong class="num">{{ diskPct(hostMap.get(n.id)) != null ? diskPct(hostMap.get(n.id))!.toFixed(0) + '%' : '—' }}</strong>
            </div>
            <div class="bar-track" style="height: 5px">
              <div
                class="bar-fill"
                :class="barTone(diskPct(hostMap.get(n.id)))"
                :style="{ width: (diskPct(hostMap.get(n.id)) || 0) + '%' }"
              ></div>
            </div>
          </div>
        </div>
      </div>

      <div v-if="hostMap.get(n.id)?.plan && hostMap.get(n.id)?.forecast" class="plan-brief num">
        <span>账期双向 {{ bytes(hostMap.get(n.id)!.forecast!.used) }} / {{ bytes(hostMap.get(n.id)!.plan!.quota) }}</span>
        <span class="tag" :class="barTone(hostMap.get(n.id)!.forecast!.percent)">{{ hostMap.get(n.id)!.forecast!.percent.toFixed(1) }}%</span>
        <span v-if="hostMap.get(n.id)!.forecast!.baseline_bytes" class="tag accent">含期初</span>
        <span v-if="hostMap.get(n.id)!.forecast!.partial" class="tag warn" title="本期采样不完整，预测仅供参考">采样不完整</span>
      </div>
      <div v-else-if="hostMap.get(n.id)?.sample" class="plan-brief num">
        <span>本月网卡双向 {{ bytes(hostMap.get(n.id)!.rx + hostMap.get(n.id)!.tx) }}</span>
        <span class="field-hint">↓ {{ bytes(hostMap.get(n.id)!.rx) }} · ↑ {{ bytes(hostMap.get(n.id)!.tx) }}</span>
      </div>
      <div v-if="hostMap.get(n.id)?.sample && (hostMap.get(n.id)?.stale || hostMap.get(n.id)?.sample?.probes?.some((p) => !p.ok))" class="pills">
        <span v-if="hostMap.get(n.id)?.stale" class="tag warn">主机采样过期</span>
        <span v-for="p in hostMap.get(n.id)?.sample?.probes?.filter((p) => !p.ok)" :key="p.tag" class="tag danger">
          {{ p.tag }} 探测失败
        </span>
      </div>

      <div class="node-foot">
        <div class="node-actions">
          <button class="btn btn-sm" @click="emit('openTraffic', { node: n.id })" title="查看该节点流量分析">
            <Activity :size="13" />流量
          </button>
          <button v-if="!n.revoked" class="btn btn-sm" @click="emit('openConfig', n.id)">Xray 配置</button>
          <button v-if="!n.revoked" class="btn btn-sm" :disabled="!hostMap.has(n.id)" @click="openSettings(n)">
            <Sliders :size="13" />节点设置
          </button>
          <button v-if="!standalone && n.revoked" class="btn-danger btn-sm" @click="emit('deleteNode', n)" title="删除节点">
            <Trash2 :size="13" />删除节点
          </button>
        </div>
        <details v-if="!n.revoked || total(n) || n.public_host || hostMap.get(n.id)?.sample || hostMap.get(n.id)?.forecast" class="disclosure">
          <summary>{{ n.revoked ? '详情' : '详情与管理' }}</summary>
          <div class="disclosure-body">
            <div v-if="n.public_host"><span class="tag mono">{{ n.public_host }}</span></div>
            <!-- Traffic Attribution Breakdown (when non-zero) -->
            <div v-if="!standalone && total(n) > 0" class="attr-strip num">
              <span><Layers :size="12" style="vertical-align: -2px" /> 归属拆分</span>
              <span>入口 {{ bytes(n.entry_bytes || 0) }}</span>
              <span>中转 {{ bytes(n.relay_bytes || 0) }}</span>
              <span>未归属 {{ bytes(Math.max(0, total(n) - (n.entry_bytes || 0) - (n.relay_bytes || 0))) }}</span>
            </div>
            <div v-if="hostMap.get(n.id)?.sample" class="host-meta num">
              <span>
                网卡 {{ hostMap.get(n.id)!.sample!.device }}：
                <template v-if="hostMap.get(n.id)?.diff && hostMap.get(n.id)!.diff!.seconds > 0">
                  ↓ {{ speed(hostMap.get(n.id)!.diff!.rx / hostMap.get(n.id)!.diff!.seconds) }}
                  ↑ {{ speed(hostMap.get(n.id)!.diff!.tx / hostMap.get(n.id)!.diff!.seconds) }}
                </template>
                <template v-else>等待下次采样</template>
              </span>
              <span>代理双向今日 {{ bytes(hostMap.get(n.id)!.today) }} · 本月 {{ bytes(hostMap.get(n.id)!.month) }}</span>
              <span>负载 {{ hostMap.get(n.id)!.sample!.load1.toFixed(2) }} · 运行 {{ fmtUptime(hostMap.get(n.id)!.sample!.uptime) }}</span>
            </div>
            <!-- VPS Billing & Forecast Block -->
            <div v-if="hostMap.get(n.id)?.plan && hostMap.get(n.id)?.forecast" class="plan-block">
              <div class="plan-top">
                <div class="row-title" style="font-size: 13px">
                  <Wallet :size="13" style="color: var(--accent)" />
                  <span>账期预测</span>
                  <span class="field-hint num">
                    {{ fmtShortDate(hostMap.get(n.id)!.forecast!.start, hostMap.get(n.id)!.plan?.timezone) }} – {{ fmtShortDate(hostMap.get(n.id)!.forecast!.end, hostMap.get(n.id)!.plan?.timezone) }}
                  </span>
                </div>
              </div>
              <div class="plan-stats num">
                <div>
                  <span>线性预计</span>
                  <strong>{{ bytes(hostMap.get(n.id)!.forecast!.predicted) }}</strong>
                </div>
                <div>
                  <span>日均预算</span>
                  <strong>{{ bytes(hostMap.get(n.id)!.forecast!.daily_budget) }}</strong>
                </div>
              </div>

              <div class="plan-notes num">
                <div v-if="hostMap.get(n.id)!.forecast!.baseline_bytes && hostMap.get(n.id)!.forecast!.baseline_at">
                  含期初基线 <strong>{{ bytes(hostMap.get(n.id)!.forecast!.baseline_bytes) }}</strong>（截至 {{ dateTime(hostMap.get(n.id)!.forecast!.baseline_at) }}）
                </div>
                <div v-if="hostMap.get(n.id)!.forecast!.seasonal_predicted != null">
                  工作日/周末差异化推算整期约 <strong>{{ bytes(hostMap.get(n.id)!.forecast!.seasonal_predicted) }}</strong>
                </div>

                <div v-if="hostMap.get(n.id)!.forecast!.previous" class="prev-row">
                  <span>
                    上一账期（{{ fmtShortDate(hostMap.get(n.id)!.forecast!.previous!.start, hostMap.get(n.id)!.plan?.timezone) }}–{{
                      fmtShortDate(hostMap.get(n.id)!.forecast!.previous!.end, hostMap.get(n.id)!.plan?.timezone)
                    }}）：已用 {{ bytes(hostMap.get(n.id)!.forecast!.previous!.used) }}
                  </span>
                  <span
                    v-if="hostMap.get(n.id)!.forecast!.previous!.coverage"
                    class="tag"
                    :class="hostMap.get(n.id)!.forecast!.used > hostMap.get(n.id)!.forecast!.previous!.used ? 'warn' : 'ok'"
                  >
                    {{ prevDeltaText(hostMap.get(n.id)!.forecast!.used, hostMap.get(n.id)!.forecast!.previous!.used) }}
                  </span>
                  <span v-else class="tag">记录不完整，未对比</span>
                </div>
              </div>
            </div>

            <!-- Outbound Health Probes -->
            <div v-if="standalone && hostMap.get(n.id)?.sample?.probes?.length" class="probes-row">
              <span
                v-for="p in hostMap.get(n.id)!.sample!.probes"
                :key="p.tag"
                class="tag num"
                :class="p.ok ? 'ok' : 'danger'"
              >
                <CheckCircle2 v-if="p.ok" :size="11" />
                <XCircle v-else :size="11" />
                {{ p.tag }} · {{ p.ok ? `${p.latency_ms}ms` : '失败' }}
              </span>
            </div>
            <div v-if="!standalone && !n.revoked" class="node-actions">
              <button class="btn-ghost btn-sm" @click="emit('rotateNode', n)" title="重置上报令牌">
                <KeyRound :size="13" />重置上报令牌
              </button>
              <button class="btn-ghost btn-sm" style="color: var(--danger)" @click="emit('deleteNode', n)" title="删除节点">
                <Trash2 :size="13" />删除节点
              </button>
            </div>
          </div>
        </details>
      </div>
    </article>
  </section>

  <ModalDrawer v-if="settingsNode" drawer :title="`节点设置 · ${settingsNode.name}`" @close="!settingsBusy && (settingsNode = undefined)">
    <div v-if="!standalone" class="field" :inert="settingsBusy">
      <span class="field-label">节点角色</span>
      <div class="role-options">
        <button
          v-for="opt in [
            { id: 'entry', title: '纯入口 (entry)', desc: '仅承载首跳客户端流量，计入「已确认入口业务」' },
            { id: 'relay', title: '纯中转 (relay)', desc: '仅承载中转转发流量，计入「中转」避免重复计费' },
            { id: 'unknown', title: '未设定 (unknown)', desc: '混跑入口与中转或暂未分类，归入「未归属」' },
          ] as const"
          :key="opt.id"
          class="role-opt"
          :class="{ active: roleChoice === opt.id }"
          @click="roleChoice = opt.id"
        >
          <strong>{{ opt.title }}</strong>
          <span>{{ opt.desc }}</span>
        </button>
      </div>

      <div class="banner warn">
        <span>角色从保存时刻起生效，绝不回溯改写历史已入账流量。</span>
      </div>
    </div>
    <div class="field">
      <label class="field-label" for="node-public-host">域名或公网 IP（留空将自动使用节点公网 IP）</label>
      <input
        id="node-public-host"
        :disabled="settingsBusy"
        v-model="hostInput"
        class="input mono"
        placeholder="例如 hk.example.com 或 203.0.113.10"
      />
      <span class="field-hint">默认自动填写节点公网 IP；手动修改为域名或中转入口后不会被自动覆盖。</span>
    </div>
    <label class="check-row">
      <input :disabled="settingsBusy" v-model="planEnabled" type="checkbox" @change="confirmClear = false" />启用 VPS 流量套餐（统一双向计费 RX + TX）
    </label>
    <label v-if="clearing" class="banner warn">
      <input :disabled="settingsBusy" v-model="confirmClear" type="checkbox" />确认清除现有套餐，停止账期预测
    </label>
    <div v-if="planEnabled" class="form-grid" :inert="settingsBusy">
      <div class="field">
        <label class="field-label" for="plan-quota">流量额度 (GB)</label>
        <input id="plan-quota" v-model.number="planQuotaGB" type="number" min="1" step="10" class="input" />
      </div>
      <div class="field">
        <span class="field-label">计费方式</span>
        <div class="input static-field">双向计费 (RX + TX)</div>
      </div>
      <div class="field">
        <label class="field-label">账期费用</label>
        <input v-model.number="planCost" type="number" min="0" step="0.5" class="input" />
      </div>
      <div class="field">
        <label class="field-label">货币</label>
        <input v-model="planCurrency" class="input" placeholder="USD / CNY" />
      </div>
      <div class="field span-2">
        <label class="field-label">账期时区 (IANA)</label>
        <input v-model="planTz" class="input mono" placeholder="UTC / Asia/Shanghai / America/New_York" />
      </div>
      <div class="field span-2">
        <label class="field-label">周期方式</label>
        <div class="segmented" style="width: fit-content">
          <button :class="{ active: planMode === 'monthly' }" @click="planMode = 'monthly'">按自然月重置日</button>
          <button :class="{ active: planMode === 'fixed' }" @click="planMode = 'fixed'">按固定天数周期</button>
        </div>
      </div>
      <div v-if="planMode === 'monthly'" class="field span-2">
        <label class="field-label" for="plan-reset-day">每月重置日 (1–31)</label>
        <input id="plan-reset-day" v-model.number="planResetDay" type="number" min="1" max="31" class="input" />
      </div>
      <template v-else>
        <div class="field">
          <label class="field-label">周期天数</label>
          <input v-model.number="planCycleDays" type="number" min="1" max="366" class="input" />
        </div>
        <div class="field">
          <label class="field-label">锚点日期</label>
          <input v-model="planAnchor" type="date" class="input" />
        </div>
      </template>

      <div class="field">
        <label class="field-label" for="plan-baseline-gb">期初已用流量 (GB，选填)</label>
        <input
          id="plan-baseline-gb"
          v-model="planBaselineGB"
          type="number"
          min="0"
          step="any"
          class="input num"
          placeholder="如 120.5"
        />
      </div>
      <div class="field">
        <label class="field-label" for="plan-baseline-at">期初读数时间</label>
        <input
          id="plan-baseline-at"
          v-model="planBaselineAt"
          type="datetime-local"
          class="input num"
          @input="planBaselineExactISO = ''"
        />
      </div>
      <div class="field span-2">
        <div class="baseline-head">
          <span class="field-hint">仅作用于所选读数所在的当前账期；之后仅累加该时刻起的网卡双向增量，避免重复计数。</span>
          <button v-if="planBaselineGB !== '' || planBaselineAt" type="button" class="btn-ghost btn-sm" @click="clearBaseline">清空期初</button>
        </div>
        <div v-if="baselineError" class="banner warn">{{ baselineError }}</div>
        <div v-if="drawerHints.length" class="hint-list">
          <div v-for="hint in drawerHints" :key="hint.source" class="hint-row num">
            <div class="hint-info">
              <div class="hint-title">
                <strong>{{ hint.source === 'vnstat' ? '本机 vnstat 历史' : '本次开机网卡累计' }}</strong>
                <span class="tag" :class="hint.in_window ? 'ok' : 'warn'">
                  {{ hint.source === 'vnstat'
                    ? (hint.from_month ? '当月汇总' : `覆盖 ${hint.covered_days || 0} 天`)
                    : (hint.in_window ? '本账期内开机' : '早于本账期·仅供参考') }}
                </span>
              </div>
              <div class="field-hint">
                双向 {{ bytes(hint.bytes) }} · 截至 {{ dateTime(hint.at) }}
                <template v-if="hint.boot_at"> · 开机 {{ dateTime(hint.boot_at) }}</template>
              </div>
            </div>
            <button type="button" class="btn btn-sm" @click="applyHint(hint)">填入</button>
          </div>
        </div>
      </div>
    </div>

    <div v-for="message in results" :key="message" class="banner ok">{{ message }}</div>
    <div v-for="message in failures" :key="message" class="banner danger" role="alert">{{ message }}</div>
    <template #footer>
      <button class="btn" :disabled="settingsBusy" @click="settingsNode = undefined">取消</button>
      <button class="btn-primary" :disabled="settingsBusy || !!baselineError || !updates.length || (clearing && !confirmClear)" @click="saveSettings">
        {{ settingsBusy ? '保存中…' : '保存节点设置' }}
      </button>
    </template>
  </ModalDrawer>
</template>

<style scoped>
.node-list { align-items: start; }
.node-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  overflow-wrap: anywhere;
}
.node-card .tag { white-space: normal; }
.node-title-row > .tag { flex: none; }
.node-foot > .node-actions { margin-bottom: 6px; }
.node-foot .disclosure-body { border-top: 1px solid var(--border); margin-top: 6px; }
.plan-brief { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 12px; color: var(--ink-2); }

.node-head {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.node-title-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.node-title {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
  min-width: 0;
}

.node-title h3 {
  margin: 0;
  font-size: 15.5px;
  font-weight: 700;
  letter-spacing: -0.015em;
}

.node-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.attr-strip {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  padding: 7px 10px;
  border-radius: 9px;
  background: var(--surface-2);
  font-size: 12px;
  color: var(--ink-2);
}

.host-block {
  display: flex;
  flex-direction: column;
  gap: 9px;
  padding-top: 10px;
  border-top: 1px solid var(--border);
}

.meter-row {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}

.meter {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.meter-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  color: var(--muted);
}

.meter-top strong {
  color: var(--ink);
  font-weight: 650;
}

.host-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  font-size: 12px;
  color: var(--muted);
}

.plan-block {
  display: flex;
  flex-direction: column;
  gap: 9px;
  padding: 12px;
  border-radius: 11px;
  background: var(--surface-2);
}

.plan-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.plan-stats {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.plan-stats > div {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.plan-stats span {
  font-size: 11px;
  color: var(--muted);
}

.plan-stats strong {
  font-size: 12.5px;
  font-weight: 650;
}

.plan-notes {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding-top: 8px;
  border-top: 1px solid var(--border);
  font-size: 12px;
  color: var(--ink-2);
}

.prev-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.probes-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.role-options {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.role-opt {
  text-align: left;
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid var(--border-strong);
  background: var(--surface);
  display: flex;
  flex-direction: column;
  gap: 3px;
  transition: all 0.14s ease;
}

.role-opt:hover {
  background: var(--surface-2);
}

.role-opt.active {
  border-color: var(--accent);
  background: var(--accent-soft);
}

.role-opt strong {
  font-size: 13.5px;
  color: var(--ink);
}

.role-opt span {
  font-size: 12px;
  color: var(--muted);
}

.static-field {
  display: flex;
  align-items: center;
  color: var(--ink-2);
  background: var(--surface-2);
}

.baseline-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}

.hint-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 6px;
}

.hint-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 11px;
  border-radius: 9px;
  border: 1px solid var(--border);
  background: var(--surface-2);
}

.hint-info {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.hint-title {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 12.5px;
}

.hint-row > .btn {
  flex: none;
}

</style>
