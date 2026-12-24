<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  Activity,
  CheckCircle2,
  Cpu,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Sliders,
  Trash2,
  Wallet,
  XCircle,
} from '@lucide/vue'
import ModalDrawer from '../components/ModalDrawer.vue'
import {
  ago,
  api,
  ApiError,
  browserTimeZone,
  bytes,
  outcomeLabel,
  roleLabel,
  speed,
  toLocalDateInput,
  total,
  type BillingPlan,
  type HostResource,
  type ManagedState,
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
  revokeNode: [node: NodeInfo]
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

// ==================== ROLE MODAL ====================
const roleTarget = ref<NodeInfo>()
const roleChoice = ref<NodeRole>('unknown')
const roleBusy = ref(false)
const roleErr = ref('')

function openRole(n: NodeInfo) {
  roleTarget.value = n
  roleChoice.value = n.role || 'unknown'
  roleErr.value = ''
}

async function saveRole() {
  if (!roleTarget.value) return
  roleBusy.value = true
  roleErr.value = ''
  try {
    await api(`nodes/${roleTarget.value.id}/fleet`, { role: roleChoice.value, confirm: true })
    roleTarget.value = undefined
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else roleErr.value = (e as Error).message
  } finally {
    roleBusy.value = false
  }
}

// ==================== PUBLIC HOST MODAL ====================
const hostTarget = ref<NodeInfo>()
const hostInput = ref('')
const hostBusy = ref(false)
const hostErr = ref('')

function openHost(n: NodeInfo) {
  hostTarget.value = n
  hostInput.value = n.public_host || ''
  hostErr.value = ''
}

async function saveHost() {
  if (!hostTarget.value) return
  hostBusy.value = true
  hostErr.value = ''
  try {
    await api(`nodes/${hostTarget.value.id}/fleet`, {
      public_host: hostInput.value.trim(),
      confirm: true,
    })
    hostTarget.value = undefined
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else hostErr.value = (e as Error).message
  } finally {
    hostBusy.value = false
  }
}

// ==================== BILLING PLAN DRAWER ====================
const planTarget = ref<NodeInfo>()
const planMode = ref<'monthly' | 'fixed'>('monthly')
const planQuotaGB = ref(1000)
const planCost = ref(0)
const planCurrency = ref('USD')
const planDir = ref<'both' | 'tx' | 'rx'>('both')
const planTz = ref(browserTimeZone())
const planResetDay = ref(1)
const planCycleDays = ref(30)
const planAnchor = ref(toLocalDateInput(Date.now()))
const planBusy = ref(false)
const planErr = ref('')

function openPlan(n: NodeInfo) {
  planTarget.value = n
  planErr.value = ''
  const existing = hostMap.value.get(n.id)?.plan
  if (existing) {
    planQuotaGB.value = Math.round((existing.quota / 1e9) * 100) / 100
    planCost.value = existing.cost || 0
    planCurrency.value = existing.currency || 'USD'
    planDir.value = existing.direction || 'both'
    planTz.value = existing.timezone || browserTimeZone()
    if (existing.cycle_days > 0) {
      planMode.value = 'fixed'
      planCycleDays.value = existing.cycle_days
      planAnchor.value = existing.anchor || toLocalDateInput(Date.now())
    } else {
      planMode.value = 'monthly'
      planResetDay.value = existing.reset_day || 1
    }
  } else {
    planMode.value = 'monthly'
    planQuotaGB.value = 1000
    planCost.value = 0
    planCurrency.value = 'USD'
    planDir.value = 'both'
    planTz.value = browserTimeZone()
    planResetDay.value = 1
    planCycleDays.value = 30
    planAnchor.value = toLocalDateInput(Date.now())
  }
}

async function savePlan(clear = false) {
  if (!planTarget.value) return
  planBusy.value = true
  planErr.value = ''
  try {
    let body: BillingPlan | null = null
    if (!clear) {
      body = {
        quota: Math.round(planQuotaGB.value * 1e9),
        cost: Number(planCost.value) || 0,
        currency: planCurrency.value.trim() || 'USD',
        direction: planDir.value,
        timezone: planTz.value.trim() || browserTimeZone(),
        reset_day: planMode.value === 'monthly' ? Number(planResetDay.value) || 1 : 0,
        cycle_days: planMode.value === 'fixed' ? Number(planCycleDays.value) || 30 : 0,
        anchor: planMode.value === 'fixed' ? planAnchor.value : '',
      }
    }
    const headers: Record<string, string> = {
      'X-Nexus-Request': 'console',
      'Content-Type': 'application/json',
    }
    const res = await fetch(`/api/v1/nodes/${planTarget.value.id}/plan`, {
      method: 'POST',
      headers,
      credentials: 'same-origin',
      body: JSON.stringify(body),
    })
    if (res.status === 401) {
      emit('expired')
      return
    }
    if (!res.ok && res.status !== 204) {
      const errData = await res.json().catch(() => ({ error: '保存失败' }))
      throw new Error(errData.error || '保存失败')
    }
    planTarget.value = undefined
    await loadHosts()
  } catch (e) {
    planErr.value = (e as Error).message
  } finally {
    planBusy.value = false
  }
}

// ==================== BATCH MANAGED CONTROL DRAWER ====================
interface FleetControlRow {
  node: NodeInfo
  managed?: ManagedState
  versions: { revision: number; created_at: string }[]
  selectedRev: number
  busy: boolean
  notice: string
  err: string
  pendingConfirm?: { action: 'apply' | 'start' | 'stop' | 'restart'; revision?: number; summary: string }
}

const fleetOpen = ref(false)
const fleetRows = ref<FleetControlRow[]>([])
const fleetLoading = ref(false)
let fleetPoll = 0

const activeNodes = computed(() => props.nodes.filter((n) => !n.revoked))

async function openFleetDrawer() {
  fleetOpen.value = true
  await loadFleetStatus(true)
}

async function loadFleetStatus(fetchVersions: boolean) {
  fleetLoading.value = true
  const existing = new Map(fleetRows.value.map((r) => [r.node.id, r]))
  const nextRows: FleetControlRow[] = activeNodes.value.map((node) => {
    const prev = existing.get(node.id)
    return {
      node,
      managed: prev?.managed,
      versions: prev?.versions || [],
      selectedRev: prev?.selectedRev || 0,
      busy: prev?.busy || false,
      notice: prev?.notice || '',
      err: prev?.err || '',
      pendingConfirm: prev?.pendingConfirm,
    }
  })
  fleetRows.value = nextRows

  await Promise.all(
    nextRows.map(async (row) => {
      try {
        const m = await api<ManagedState>(`nodes/${row.node.id}/manager`)
        row.managed = m
        if (fetchVersions) {
          try {
            const cfg = await api<{ versions: { revision: number; created_at: string }[] }>(`nodes/${row.node.id}/configs`)
            row.versions = cfg.versions || []
            if (row.selectedRev && !row.versions.some((v) => v.revision === row.selectedRev)) {
              row.selectedRev = 0
            }
          } catch {
            row.versions = []
          }
        }
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) emit('expired')
        else row.err = (e as Error).message
      }
    }),
  )
  fleetLoading.value = false
  syncFleetPoll()
}

function syncFleetPoll() {
  clearInterval(fleetPoll)
  if (!fleetOpen.value) return
  const hasPending = fleetRows.value.some((r) => r.managed?.pending)
  if (hasPending) {
    fleetPoll = window.setInterval(() => {
      if (fleetOpen.value && document.visibilityState === 'visible') loadFleetStatus(false)
    }, 2500)
  }
}

function askControl(row: FleetControlRow, action: 'apply' | 'start' | 'stop' | 'restart') {
  row.err = ''
  row.notice = ''
  if (action === 'apply' && !row.selectedRev) {
    row.err = '请先为该节点选择配置版本'
    return
  }
  const labels: Record<string, string> = {
    apply: `向「${row.node.name}」应用本节点配置 v${row.selectedRev}（会短暂中断连接，仅影响该节点）`,
    restart: `重启「${row.node.name}」的 Xray 核心（会短暂中断连接，仅影响该节点）`,
    stop: `停止「${row.node.name}」的 Xray 核心（将中断代理服务，仅影响该节点）`,
    start: `启动「${row.node.name}」的 Xray 核心（仅影响该节点）`,
  }
  row.pendingConfirm = {
    action,
    revision: action === 'apply' ? row.selectedRev : undefined,
    summary: labels[action],
  }
}

async function execControl(row: FleetControlRow) {
  const req = row.pendingConfirm
  if (!req) return
  row.busy = true
  row.err = ''
  row.notice = ''
  try {
    const res = await api<{ operation_id: number; outcome: string }>(`nodes/${row.node.id}/manager`, {
      action: req.action,
      revision: req.revision,
      confirm: true,
    })
    row.pendingConfirm = undefined
    row.notice = `已提交操作 #${res.operation_id}（${outcomeLabel[res.outcome] || res.outcome}）`
    await loadFleetStatus(false)
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else row.err = (e as Error).message
  } finally {
    row.busy = false
  }
}

function stateBadge(state?: string): { text: string; tone: string } {
  switch (state) {
    case 'running':
      return { text: '运行中', tone: 'ok' }
    case 'stopped':
      return { text: '已停止', tone: 'warn' }
    case 'recovering':
      return { text: '恢复中', tone: 'danger' }
    case 'offline':
      return { text: '托管离线', tone: 'danger' }
    default:
      return { text: '未接入', tone: '' }
  }
}

watch(fleetOpen, (v) => {
  if (!v) clearInterval(fleetPoll)
})
onBeforeUnmount(() => clearInterval(fleetPoll))
</script>

<template>
  <!-- Top Action Toolbar -->
  <div v-if="!standalone" class="toolbar">
    <div class="search-box">
      <Search :size="14" />
      <input v-model="search" class="input" aria-label="搜索节点" placeholder="搜索节点名称或 ID…" />
    </div>
    <div class="spacer"></div>
    <button class="btn" @click="openFleetDrawer">
      <Sliders :size="14" />批量托管控制
    </button>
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
        <span>账期 {{ bytes(hostMap.get(n.id)!.forecast!.used) }} / {{ bytes(hostMap.get(n.id)!.plan!.quota) }}</span>
        <span class="tag" :class="barTone(hostMap.get(n.id)!.forecast!.percent)">{{ hostMap.get(n.id)!.forecast!.percent.toFixed(1) }}%</span>
        <span v-if="hostMap.get(n.id)!.forecast!.partial" class="tag warn" title="本期采样不完整，预测仅供参考">采样不完整</span>
      </div>
      <div v-if="hostMap.get(n.id)?.sample && (hostMap.get(n.id)?.stale || hostMap.get(n.id)?.sample?.probes?.some((p) => !p.ok))" class="pills">
        <span v-if="hostMap.get(n.id)?.stale" class="tag warn">主机采样过期</span>
        <span v-for="p in hostMap.get(n.id)?.sample?.probes?.filter((p) => !p.ok)" :key="p.tag" class="tag danger">
          {{ p.tag }} 探测失败
        </span>
      </div>

      <div class="node-foot">
        <button class="btn btn-sm" @click="emit('openTraffic', { node: n.id })" title="查看该节点流量分析">
          <Activity :size="13" />流量
        </button>
        <details v-if="!n.revoked || total(n) || n.public_host || hostMap.get(n.id)?.sample || hostMap.get(n.id)?.forecast" class="disclosure">
          <summary>{{ n.revoked ? '详情' : '详情与管理' }}</summary>
          <div class="disclosure-body">
            <div v-if="n.public_host"><span class="tag mono">{{ n.public_host }}</span></div>
            <div v-if="!n.revoked" class="node-actions">
              <button v-if="!standalone" class="btn btn-sm" @click="openRole(n)" title="设置节点角色">
                角色
              </button>
              <button class="btn btn-sm" @click="openHost(n)" title="设置节点对外域名或 IP（供订阅默认使用）">
                <Globe :size="13" />对外地址
              </button>
              <button v-if="!standalone" class="btn btn-sm" @click="openPlan(n)" title="配置 VPS 流量套餐">
                <Wallet :size="13" />套餐
              </button>
            </div>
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
              <span>代理今日 {{ bytes(hostMap.get(n.id)!.today) }} · 本月 {{ bytes(hostMap.get(n.id)!.month) }}</span>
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
              <button class="btn-ghost btn-sm" style="color: var(--danger)" @click="emit('revokeNode', n)" title="撤销节点">
                <Trash2 :size="13" />撤销节点
              </button>
            </div>
          </div>
        </details>
      </div>
    </article>
  </section>

  <!-- ==================== ROLE MODAL ==================== -->
  <ModalDrawer
    v-if="roleTarget"
    :title="`设置节点角色 · ${roleTarget.name}`"
    subtitle="角色决定总览「已确认入口 / 中转 / 未归属」流量口径"
    @close="roleTarget = undefined"
  >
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
    <div v-if="roleErr" class="banner danger">{{ roleErr }}</div>

    <template #footer>
      <button class="btn" @click="roleTarget = undefined">取消</button>
      <button class="btn-primary" :disabled="roleBusy" @click="saveRole">
        {{ roleBusy ? '保存中…' : '确认保存角色' }}
      </button>
    </template>
  </ModalDrawer>

  <!-- ==================== PUBLIC HOST MODAL ==================== -->
  <ModalDrawer
    v-if="hostTarget"
    :title="`对外连接地址 · ${hostTarget.name}`"
    subtitle="供动态订阅与分享链接默认使用，不含端口和协议前缀"
    @close="hostTarget = undefined"
  >
    <div class="field">
      <label class="field-label" for="node-public-host">域名或公网 IP（留空将自动使用节点公网 IP）</label>
      <input
        id="node-public-host"
        v-model="hostInput"
        class="input mono"
        placeholder="例如 hk.example.com 或 203.0.113.10"
        @keydown.enter="saveHost"
      />
      <span class="field-hint">默认自动填写节点公网 IP；手动修改为域名或中转入口后不会被自动覆盖。</span>
    </div>
    <div v-if="hostErr" class="banner danger">{{ hostErr }}</div>

    <template #footer>
      <button class="btn" @click="hostTarget = undefined">取消</button>
      <button class="btn-primary" :disabled="hostBusy" @click="saveHost">
        {{ hostBusy ? '保存中…' : '保存对外地址' }}
      </button>
    </template>
  </ModalDrawer>

  <!-- ==================== BILLING PLAN DRAWER ==================== -->
  <ModalDrawer
    v-if="planTarget"
    drawer
    :title="`VPS 流量套餐 · ${planTarget.name}`"
    subtitle="用于计算账期进度、线性与工作日/周末预测及上期对比"
    @close="planTarget = undefined"
  >
    <div class="form-grid">
      <div class="field">
        <label class="field-label" for="plan-quota">流量额度 (GB)</label>
        <input id="plan-quota" v-model.number="planQuotaGB" type="number" min="1" step="10" class="input" />
      </div>
      <div class="field">
        <label class="field-label">计费方向</label>
        <select v-model="planDir" class="select" style="width: 100%">
          <option value="both">双向计费 (RX + TX)</option>
          <option value="tx">仅出站 (TX)</option>
          <option value="rx">仅入站 (RX)</option>
        </select>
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
    </div>

    <div v-if="planErr" class="banner danger">{{ planErr }}</div>

    <template #footer>
      <button class="btn-danger" :disabled="planBusy" @click="savePlan(true)">清除套餐</button>
      <div class="spacer"></div>
      <button class="btn" @click="planTarget = undefined">取消</button>
      <button class="btn-primary" :disabled="planBusy" @click="savePlan(false)">
        {{ planBusy ? '保存中…' : '保存套餐' }}
      </button>
    </template>
  </ModalDrawer>

  <!-- ==================== BATCH MANAGED CONTROL DRAWER ==================== -->
  <ModalDrawer
    v-if="fleetOpen"
    drawer
    title="批量托管控制"
    subtitle="每台节点独立选择自身版本并单独下发，不会跨节点广播配置"
    @close="fleetOpen = false"
  >
    <div class="toolbar">
      <span class="field-hint">共 {{ fleetRows.length }} 个有效节点</span>
      <div class="spacer"></div>
      <button class="btn btn-sm" :disabled="fleetLoading" @click="loadFleetStatus(true)">
        <RefreshCw :size="13" :class="{ spin: fleetLoading }" />刷新状态与版本
      </button>
    </div>

    <div v-if="!fleetRows.length" class="empty" style="padding: 24px 0">
      <h3>暂无可托管节点</h3>
    </div>

    <div v-else class="fleet-list">
      <div v-for="row in fleetRows" :key="row.node.id" class="fleet-card">
        <div class="fleet-top">
          <div>
            <strong>{{ row.node.name }}</strong>
            <div class="row-meta num">
              <template v-if="row.managed?.enrolled">
                已应用 {{ row.managed.applied ? `v${row.managed.applied}` : '未知' }}
                <template v-if="row.managed.version"> · {{ row.managed.version }}</template>
              </template>
              <template v-else>尚未配置托管令牌</template>
            </div>
          </div>
          <span class="tag" :class="stateBadge(row.managed?.state).tone">
            {{ stateBadge(row.managed?.state).text }}
          </span>
        </div>

        <div v-if="row.managed?.pending || row.managed?.result" class="row-meta">
          <span v-if="row.managed.pending" class="tag accent">执行中：{{ row.managed.pending }}</span>
          <span v-else-if="row.managed.result" class="tag">
            上次：{{ row.managed.action }} · {{ outcomeLabel[row.managed.result] || row.managed.result }}
          </span>
        </div>

        <div class="fleet-controls">
          <select
            v-model.number="row.selectedRev"
            class="select"
            style="flex: 1"
            :aria-label="`${row.node.name} 配置版本`"
            :disabled="!row.versions.length"
          >
            <option :value="0">选择该节点的版本</option>
            <option v-for="v in row.versions" :key="v.revision" :value="v.revision">
              v{{ v.revision }} ({{ new Date(v.created_at).toLocaleDateString('zh-CN') }})
            </option>
          </select>
          <button
            class="btn-primary btn-sm"
            :disabled="row.busy || !row.selectedRev || !row.managed?.enrolled || row.managed?.state === 'offline'"
            @click="askControl(row, 'apply')"
          >
            应用
          </button>
        </div>

        <div class="toolbar">
          <button
            class="btn btn-sm"
            :disabled="row.busy || !row.managed?.enrolled || row.managed?.state === 'offline'"
            @click="askControl(row, 'restart')"
          >
            重启
          </button>
          <button
            class="btn btn-sm"
            :disabled="row.busy || !row.managed?.enrolled || row.managed?.state === 'offline'"
            @click="askControl(row, 'start')"
          >
            启动
          </button>
          <button
            class="btn-danger btn-sm"
            :disabled="row.busy || !row.managed?.enrolled || row.managed?.state === 'offline'"
            @click="askControl(row, 'stop')"
          >
            停止
          </button>
        </div>

        <!-- Explicit per-node confirmation box -->
        <div v-if="row.pendingConfirm" class="banner warn" style="flex-direction: column; align-items: stretch">
          <div style="display: flex; align-items: center; gap: 6px; font-weight: 600">
            <ShieldAlert :size="15" />确认下发至单台节点
          </div>
          <div style="font-size: 12.5px">{{ row.pendingConfirm.summary }}</div>
          <div class="toolbar" style="justify-content: flex-end">
            <button class="btn btn-sm" @click="row.pendingConfirm = undefined">取消</button>
            <button class="btn-primary btn-sm" :disabled="row.busy" @click="execControl(row)">
              {{ row.busy ? '下发中…' : '确认执行' }}
            </button>
          </div>
        </div>

        <div v-if="row.notice" class="banner ok" style="padding: 7px 10px; font-size: 12px">{{ row.notice }}</div>
        <div v-if="row.err" class="banner danger" style="padding: 7px 10px; font-size: 12px">{{ row.err }}</div>
      </div>
    </div>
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
.node-foot { position: relative; min-height: 29px; }
.node-foot > .btn { position: absolute; right: 0; top: 0; }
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

.fleet-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.fleet-card {
  padding: 14px;
  border-radius: 12px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.fleet-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}

.fleet-controls {
  display: flex;
  align-items: center;
  gap: 8px;
}

</style>
