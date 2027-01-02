<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  Activity,
  ArrowDownWideNarrow,
  ChartNoAxesCombined,
  ChevronDown,
  Download,
  Globe,
  History,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  Shield,
  SlidersHorizontal,
  Trash2,
  UserRound,
  X,
} from '@lucide/vue'
import TrendChart from '../components/TrendChart.vue'
import ModalDrawer from '../components/ModalDrawer.vue'
import TrafficRanking from '../components/TrafficRanking.vue'
import { METRICS, drillTarget, metricText, rankingGroups, useTrafficRanking } from '../lib/traffic'
import {
  api,
  ApiError,
  browserTimeZone,
  browserTimeZoneLabel,
  bytes,
  countryName,
  dateTime,
  displayUser,
  duration,
  fromLocalInputToISO,
  geoBadgeText,
  geoText,
  localBucketKey,
  nextLocalDayStart,
  speed,
  toLocalInput,
  type AnalysisReport,
  type AnalysisRow,
  type GeoIPStatus,
  type LiveFlow,
  type LiveNode,
  type NodeInfo,
  type Point,
  type RangeHandoff,
  type SubjectLink,
} from '../lib/api'

const props = defineProps<{
  nodes: NodeInfo[]
  deletedNodes?: NodeInfo[]
  standalone?: boolean
  dark: boolean
  initialTab?: 'analysis' | 'live' | 'rules'
  handoff?: RangeHandoff
  tick: string
}>()

const allNodes = computed(() => [
  ...props.nodes,
  ...(props.deletedNodes || []).map((n) => ({ ...n, name: `${n.name}（已删除）` })),
])

const emit = defineEmits<{
  expired: []
  openPolicy: [link: SubjectLink]
}>()

const tab = ref<'analysis' | 'live' | 'rules'>(props.initialTab || 'analysis')

// ==================== TAB 1: MULTI-DIM ANALYSIS ====================
const QUICK_DIMS = [
  { id: 'category', label: '业务类型', short: '业务' },
  { id: 'service', label: '细分服务', short: '服务' },
  { id: 'source_ip', label: '来源 IP', short: '来源 IP' },
  { id: 'domain', label: '目标域名', short: '域名' },
  { id: 'identity', label: '用户身份', short: '用户' },
]
const MORE_DIMS = {
  用户与节点: { user_id: '用户标识', node: '节点', inbound: '入站', outbound: '出站', network: '传输协议' },
  来源归属: { country: '来源国家', region: '省市地区', isp: '运营商', asn: 'ASN' },
  访问目标: { target_ip: '目标 IP', target_country: '目标国家', target_region: '目标地区', target_isp: '目标运营商', target_asn: '目标 ASN' },
  时间: { minute: '分钟', hour: '小时', day: '自然日', month: '月份' },
}
const ALL_DIMS: Record<string, string> = Object.fromEntries([
  ...QUICK_DIMS.map(({ id, label }) => [id, label]),
  ...Object.values(MORE_DIMS).flatMap((dims) => Object.entries(dims)),
])
const nodeFilter = ref(props.handoff?.node || '')
const period = ref<'today' | '24h' | '7d' | '30d' | 'month' | 'custom'>(
  props.handoff?.start && props.handoff?.end ? 'custom' : props.handoff?.period || '24h',
)
const customStart = ref(props.handoff?.start || toLocalInput(Date.now() - 86400_000))
const customEnd = ref(props.handoff?.end || toLocalInput(Date.now()))
const tzLabel = browserTimeZoneLabel()
const group1 = ref(props.handoff?.group || 'category')
const group2 = ref('')
const moreGroup = computed(() => QUICK_DIMS.some(({ id }) => id === group1.value) ? '' : group1.value)
const sortBy = ref<keyof typeof METRICS>('total')
const showDetails = ref(props.handoff?.filters?.identity !== undefined)
const charts = ref(false)
const exportMenu = ref<HTMLDetailsElement>()
const limit = ref(20)
const hasOptions = computed(() => !!group2.value || limit.value !== 20)
const search = ref('')
const filters = ref<Record<string, string>>(props.handoff?.filters ? { ...props.handoff.filters } : {})
const filterCount = computed(() => Object.keys(filters.value).length)
const handoffNote = ref(props.handoff?.note || '')

const chartGrain = ref<'hour' | 'day'>('hour')
const chartReport = ref<AnalysisReport>()
const chartErr = ref('')

function applyHandoff(h?: RangeHandoff) {
  if (!h) return
  if (h.node !== undefined) nodeFilter.value = h.node
  if (h.group) selectGroup(h.group)
  if (h.period) period.value = h.period
  if (h.start && h.end) {
    period.value = 'custom'
    customStart.value = h.start
    customEnd.value = h.end
  }
  if (h.filters) {
    filters.value = { ...h.filters }
    showDetails.value = h.filters.identity !== undefined
  }
  handoffNote.value = h.note || ''
}

watch(() => props.handoff, applyHandoff)
watch(
  () => props.initialTab,
  (v) => {
    if (v) tab.value = v
  },
)

function selectGroup(group: string) {
  if (group2.value === group) group2.value = ''
  group1.value = group
}

const keyword = ref('')
watch(search, (text, _, onCleanup) => {
  const timer = window.setTimeout(() => { keyword.value = text.trim() }, 240)
  onCleanup(() => clearTimeout(timer))
})

// 排行、图表和导出共用筛选范围。切换分组、排序或条数不改变趋势。
const scope = computed(() => {
  const q = new URLSearchParams({ period: period.value, tz: browserTimeZone() })
  if (keyword.value) q.set('q', keyword.value)
  if (nodeFilter.value) q.set('f.node', nodeFilter.value)
  for (const [k, v] of Object.entries(filters.value)) q.set('f.' + k, v)
  if (period.value === 'custom') {
    const start = fromLocalInputToISO(customStart.value)
    const end = fromLocalInputToISO(customEnd.value)
    if (!start || !end || start >= end) return ''
    q.set('start', start)
    q.set('end', end)
  }
  return q.toString()
})

const ranking = computed(() => {
  if (tab.value !== 'analysis' || !scope.value) return ''
  const q = new URLSearchParams(scope.value)
  q.set('group', rankingGroups(group1.value, group2.value, showDetails.value).join(','))
  q.set('sort', sortBy.value)
  q.set('limit', String(limit.value))
  return q.toString()
})

const { report, analysisBusy, analysisErr } = useTrafficRanking(ranking, () => props.tick, () => emit('expired'))

function preferredGrain(): 'hour' | 'day' {
  if (period.value === 'custom') {
    const hrs = (Date.parse(fromLocalInputToISO(customEnd.value)) - Date.parse(fromLocalInputToISO(customStart.value))) / 3600_000
    return hrs <= 48 ? 'hour' : 'day'
  }
  return period.value === 'today' || period.value === '24h' ? 'hour' : 'day'
}

const trendScope = computed(() => tab.value === 'analysis' && charts.value ? scope.value : '')
watch([trendScope, () => props.tick], async ([query], [prev], onCleanup) => {
  if (query !== prev) {
    chartReport.value = undefined
    chartErr.value = ''
  }
  if (!query) return
  let current = true
  onCleanup(() => { current = false })
  const load = (grain: string) => api<AnalysisReport>(`analysis?${query}&group=${grain}&limit=1440`)
  try {
    const grain = preferredGrain()
    const result = await load(grain).catch((e) => {
      if (current && e instanceof ApiError && e.status === 422 && grain === 'hour') return load('day')
      throw e
    })
    if (!current) return
    chartGrain.value = result.group[0] === 'hour' ? 'hour' : 'day'
    chartReport.value = result
    chartErr.value = ''
  } catch (e) {
    if (!current) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else chartErr.value = (e as Error).message
  }
})

const trendPoints = computed<Point[]>(() => {
  const r = chartReport.value
  if (!r) return []
  const hourly = chartGrain.value === 'hour'
  const startMs = Date.parse(r.start)
  const endMs = Date.parse(r.end)
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) return []
  const byKey = new Map<string, AnalysisRow>()
  for (const row of r.rows) {
    if (row.keys[0]) byKey.set(row.keys[0], row)
  }
  const out: Point[] = []
  if (hourly) {
    const startD = new Date(startMs)
    startD.setMinutes(0, 0, 0)
    for (let t = startD.getTime(); t < endMs && out.length < 720; t += 3600_000) {
      const d = new Date(t)
      const key = localBucketKey(d, true)
      const hit = byKey.get(key)
      out.push({
        at: d.toISOString(),
        reported: !!hit,
        uplink_bytes: hit?.uplink_bytes || 0,
        downlink_bytes: hit?.downlink_bytes || 0,
      })
    }
  } else {
    const s = new Date(startMs)
    let cur = new Date(s.getFullYear(), s.getMonth(), s.getDate(), 0, 0, 0, 0)
    while (cur.getTime() < endMs && out.length < 720) {
      const key = localBucketKey(cur, false)
      const hit = byKey.get(key)
      out.push({
        at: cur.toISOString(),
        reported: !!hit,
        uplink_bytes: hit?.uplink_bytes || 0,
        downlink_bytes: hit?.downlink_bytes || 0,
      })
      cur = new Date(cur.getFullYear(), cur.getMonth(), cur.getDate() + 1, 0, 0, 0, 0)
    }
  }
  return out
})

function onPickTrend(at: string) {
  const begin = Date.parse(at)
  if (!Number.isFinite(begin)) return
  const endMs = chartGrain.value === 'hour' ? begin + 3600_000 : nextLocalDayStart(begin)
  const pt = trendPoints.value.find((p) => p.at === at)
  period.value = 'custom'
  customStart.value = toLocalInput(begin)
  customEnd.value = toLocalInput(endMs)
  handoffNote.value = pt && !pt.reported ? '所选时段无节点上报数据（缺失）。' : ''
}

function drillRow(row: AnalysisRow) {
  if (!report.value) return
  const next = drillTarget(report.value.group, row, filters.value)
  if (next.node !== undefined) nodeFilter.value = next.node
  filters.value = next.filters
  if (next.group) {
    group1.value = next.group
    group2.value = ''
  }
}

function clearFilter(key: string) {
  delete filters.value[key]
}

function exportCsv(masked: boolean) {
  if (exportMenu.value) exportMenu.value.open = false
  window.location.href = '/api/v1/analysis?' + ranking.value + '&format=' + (masked ? 'masked' : 'csv')
}

function closeExport(event: FocusEvent | KeyboardEvent) {
  const menu = exportMenu.value
  if (!menu || (event instanceof FocusEvent && menu.contains(event.relatedTarget as Node | null))) return
  menu.open = false
  if (event.type === 'keydown') menu.querySelector('summary')?.focus()
}

function chipLabel(key: string, val: string): string {
  const dim = ALL_DIMS[key] || key
  if ((key === 'source_ip' || key === 'target_ip') && val) {
    const badge = geoBadgeText(report.value?.geo?.[val])
    if (badge) return `${dim}: ${val} (${badge})`
  }
  if ((key === 'country' || key === 'target_country') && val) return `${dim}: ${countryName(val) || val}`
  if (key === 'node' && val) return `${dim}: ${allNodes.value.find((n) => n.id === val)?.name || val}`
  if (key === 'user_id') return `用户: ${displayUser(val, report.value?.user_labels?.[val])}`
  return `${dim}: ${val || '未知'}`
}

// ==================== TAB 2: LIVE CONNECTIONS ====================
type FlatFlow = LiveFlow & { nodeId: string; nodeName: string; epoch: string }
const liveNodes = ref<LiveNode[]>([])
const livePaused = ref(false)
const liveNodeFilter = ref(props.handoff?.node || '')
watch(
  [() => props.nodes, () => props.deletedNodes],
  ([active]) => {
    if (nodeFilter.value && !allNodes.value.some((n) => n.id === nodeFilter.value)) nodeFilter.value = ''
    if (liveNodeFilter.value && !active.some((n) => n.id === liveNodeFilter.value)) liveNodeFilter.value = ''
  },
)
const liveSearch = ref('')
const liveSort = ref<'rate' | 'bytes' | 'age'>('rate')
const liveErr = ref('')
const inspected = ref<FlatFlow>()
const confirmDrop = ref(false)
const dropMsg = ref('')
const dropBusy = ref(false)
let liveTimer = 0
let liveSeq = 0

async function loadLive() {
  if (tab.value !== 'live' || livePaused.value) return
  const id = ++liveSeq
  const q = liveNodeFilter.value ? '?node=' + encodeURIComponent(liveNodeFilter.value) : ''
  try {
    const res = await api<{ nodes: LiveNode[] }>('live' + q)
    if (id !== liveSeq) return
    liveNodes.value = res.nodes || []
    liveErr.value = ''
    if (inspected.value) {
      const still = flatFlows.value.find(
        (f) => f.nodeId === inspected.value!.nodeId && f.id === inspected.value!.id && f.epoch === inspected.value!.epoch,
      )
      if (still) inspected.value = still
    }
  } catch (e) {
    if (id !== liveSeq) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else liveErr.value = (e as Error).message
  }
}

const flatFlows = computed<FlatFlow[]>(() => {
  const out: FlatFlow[] = []
  const q = liveSearch.value.trim().toLowerCase()
  for (const n of liveNodes.value) {
    if (!n.fresh) continue
    for (const f of n.flows || []) {
      const item: FlatFlow = { ...f, nodeId: n.id, nodeName: n.name, epoch: n.epoch }
      if (q) {
        const hay = `${n.name} ${f.source_ip} ${f.domain} ${f.target_ip} ${f.user_id} ${f.user_label || ''} ${f.service} ${f.category} ${f.inbound} ${f.outbound} ${f.network} ${geoBadgeText(f.source_geo)} ${geoBadgeText(f.target_geo)}`.toLowerCase()
        if (!hay.includes(q)) continue
      }
      out.push(item)
    }
  }
  out.sort((a, b) => {
    if (liveSort.value === 'bytes') return b.downlink + b.uplink - (a.downlink + a.uplink)
    if (liveSort.value === 'age') return a.started_ms - b.started_ms
    return b.down_bps + b.up_bps - (a.down_bps + a.up_bps)
  })
  return out
})

const liveSummary = computed(() => {
  let up = 0
  let down = 0
  const ips = new Set<string>()
  for (const f of flatFlows.value) {
    up += f.up_bps || 0
    down += f.down_bps || 0
    if (f.source_ip) ips.add(f.source_ip)
  }
  return { up, down, ips: ips.size, count: flatFlows.value.length }
})

async function disconnectFlow(f: FlatFlow) {
  dropBusy.value = true
  dropMsg.value = ''
  try {
    const res = await api<{ operation_id: number }>(`nodes/${f.nodeId}/disconnect`, {
      epoch: f.epoch,
      id: f.id,
    })
    confirmDrop.value = false
    dropMsg.value = `已提交断开指令（操作 #${res.operation_id}），等待核心关闭终态确认。`
  } catch (e) {
    dropMsg.value = (e as Error).message
  } finally {
    dropBusy.value = false
  }
}

function endpoint(address: string, port: number) {
  if (!address) return '未知'
  if (!port) return address
  return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`
}

function startLivePolling() {
  loadLive()
  liveTimer = window.setInterval(() => {
    if (document.visibilityState === 'visible' && tab.value === 'live' && !livePaused.value) loadLive()
  }, 1000)
}

// ==================== TAB 3: RULES & RETENTION ====================
interface RuleItem {
  id: string
  match: string
  pattern: string
  priority: number
  category: string
  service: string
}
const rules = ref<RuleItem[]>([])
const rulesPanel = ref<HTMLDetailsElement>()
const ruleSearch = ref('')
const pageSize = 6
const rulePage = ref(0)
// 保持正在编辑的搜索结果可见，直到用户更改搜索条件。
const matchingRules = ref<RuleItem[]>([])
watch([ruleSearch, rules, () => rules.value.length], ([search]) => {
  const q = search.trim().toLowerCase()
  matchingRules.value = rules.value.filter((r) => !q || [r.pattern, r.category, r.service].some((s) => s.toLowerCase().includes(q)))
})
const rulePages = computed(() => Math.max(1, Math.ceil(matchingRules.value.length / pageSize)))
const visibleRules = computed(() => matchingRules.value.slice(rulePage.value * pageSize, (rulePage.value + 1) * pageSize))
watch(ruleSearch, () => { rulePage.value = 0 })
watch(rulePages, (pages) => { rulePage.value = Math.min(rulePage.value, pages - 1) })
const ruleVersion = ref('')
const rulesBusy = ref(false)
const rulesNotice = ref('')
const rulesErr = ref('')

const retention = ref({ minute_days: 7, hour_days: 90, receipt_days: 14, last_run: '' as string | null })
const retNotice = ref('')
const retErr = ref('')
const retBusy = ref(false)

const geoip = ref<GeoIPStatus>()
const geoAuto = ref(false)
const geoInterval = ref(168)
const geoUrl = ref('')
const geositeUrl = ref('')
const regionUrl = ref('')
const geoErr = ref('')
const geoNotice = ref('')
const geoSaving = ref(false)
const geoUpdating = ref(false)
const geoBackfilling = ref(false)
let backfillPending = false
let geoTimer = 0

const geoManagedAny = computed(() => {
  const g = geoip.value
  if (!g) return false
  return g.mode === 'managed' || g.geosite_mode === 'managed' || g.region_mode === 'managed'
})

const geoBadges = computed<{ text: string; cls: string }[]>(() => {
  const g = geoip.value
  if (!g) return []
  if (g.updating) return [{ text: '更新中…', cls: 'accent' }]
  if (!g.loaded && !g.geosite_loaded && !g.region_loaded) return [{ text: '未加载', cls: '' }]
  return [
    { text: g.loaded ? `GeoIP ${g.entries.toLocaleString()} 条` : 'GeoIP 未加载', cls: g.loaded ? 'ok' : '' },
    {
      text: g.region_loaded ? `ip2region ${(g.region_entries || 0).toLocaleString()} 段` : 'ip2region 未加载',
      cls: g.region_loaded ? 'ok' : '',
    },
    {
      text: g.geosite_loaded ? `GeoSite ${(g.geosite_entries || 0).toLocaleString()} 条` : 'GeoSite 未加载',
      cls: g.geosite_loaded ? 'ok' : '',
    },
  ]
})

function applyGeoStatus(geo: GeoIPStatus, resetForm = false) {
  geoip.value = geo
  if (resetForm) {
    geoAuto.value = geo.auto_update
    geoInterval.value = geo.interval_hours
    geoUrl.value = geo.source_url
    geositeUrl.value = geo.geosite_url
    regionUrl.value = geo.region_url || ''
  }
  if (geo.backfilling) backfillPending = true
  if (geo.updating || geo.backfilling) startGeoPolling()
  else stopGeoPolling()
}

function startGeoPolling() {
  if (geoTimer) return
  geoTimer = window.setInterval(pollGeoStatus, 1500)
}

function stopGeoPolling() {
  if (geoTimer) {
    clearInterval(geoTimer)
    geoTimer = 0
  }
}

async function pollGeoStatus() {
  try {
    const res = await api<GeoIPStatus>('geoip')
    applyGeoStatus(res)
    if (!res.updating && !res.backfilling) {
      if (backfillPending) {
        backfillPending = false
        showBackfillResult(res)
      } else if (res.last_error) {
        geoErr.value = '归属地库更新失败：' + res.last_error
      } else {
        geoNotice.value = '归属地库已更新为最新版本'
      }
    }
  } catch {
    /* 单次轮询失败不中断，等待下一周期 */
  }
}

function showBackfillResult(res: GeoIPStatus) {
  const r = res.last_backfill
  if (r?.error) {
    geoErr.value = '历史记录补全失败：' + r.error
  } else if (r && r.updated > 0) {
    geoNotice.value = `已补全 ${r.updated.toLocaleString()} 条历史记录（归属地 ${r.geo_filled.toLocaleString()} 条 · 业务分类 ${r.category_filled.toLocaleString()} 条）`
  } else {
    geoNotice.value = '当前没有需要补全的历史缺失记录'
  }
}

async function saveGeo() {
  geoSaving.value = true
  geoErr.value = ''
  geoNotice.value = ''
  try {
    const res = await api<GeoIPStatus>('geoip', {
      action: 'save',
      auto_update: geoAuto.value,
      interval_hours: geoInterval.value,
      source_url: geoUrl.value.trim(),
      geosite_url: geositeUrl.value.trim(),
      region_url: regionUrl.value.trim(),
    })
    applyGeoStatus(res, true)
    geoNotice.value = '归属地库自动更新设置已保存'
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else geoErr.value = (e as Error).message
  } finally {
    geoSaving.value = false
  }
}

async function updateGeoNow() {
  geoUpdating.value = true
  geoErr.value = ''
  geoNotice.value = ''
  try {
    const res = await api<GeoIPStatus>('geoip', { action: 'update' })
    applyGeoStatus(res)
    if (!res.updating) {
      if (res.last_error) geoErr.value = '归属地库更新失败：' + res.last_error
      else geoNotice.value = '归属地库已更新为最新版本'
    }
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else geoErr.value = (e as Error).message
  } finally {
    geoUpdating.value = false
  }
}

async function backfillHistory() {
  if (
    !window.confirm(
      '将使用当前已加载的 GeoIP、ip2region（省市/运营商）、GeoSite 与分类规则，仅补全历史记录中缺失的「国家/省市/运营商」和「未知」业务分类；已分类记录及所有流量字节总量保持不变。是否继续？',
    )
  )
    return
  geoBackfilling.value = true
  geoErr.value = ''
  geoNotice.value = ''
  try {
    const res = await api<GeoIPStatus>('geoip', { action: 'backfill', confirm: true })
    applyGeoStatus(res)
    if (!res.updating && !res.backfilling) {
      backfillPending = false
      showBackfillResult(res)
    }
  } catch (e) {
    backfillPending = false
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else geoErr.value = (e as Error).message
  } finally {
    geoBackfilling.value = false
  }
}

async function loadRulesAndRetention() {
  if (props.standalone) return
  const geoTask = api<GeoIPStatus>('geoip').catch(() => undefined)
  try {
    const [cls, ret, geo] = await Promise.all([
      api<{ version: string; rules: RuleItem[]; geosite: boolean; geo: boolean }>('classification'),
      api<{ minute_days: number; hour_days: number; receipt_days: number; last_run: string | null }>('retention'),
      geoTask,
    ])
    ruleSearch.value = ''
    rulePage.value = 0
    rules.value = cls.rules || []
    ruleVersion.value = cls.version
    retention.value = ret
    if (geo) applyGeoStatus(geo, true)
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else rulesErr.value = (e as Error).message
  }
}

function addRule() {
  ruleSearch.value = ''
  rulePage.value = 0
  if (rulesPanel.value) rulesPanel.value.open = true
  rules.value.unshift({
    id: 'custom-' + Math.random().toString(36).slice(2, 7),
    match: 'suffix',
    pattern: '',
    priority: 100,
    category: '自定义',
    service: '',
  })
}

async function saveRules() {
  rulesBusy.value = true
  rulesErr.value = ''
  rulesNotice.value = ''
  try {
    const res = await api<{ version: string }>('classification', {
      version: ruleVersion.value,
      rules: rules.value,
    })
    ruleVersion.value = res.version
    rulesNotice.value = '规则已生效（仅影响新入账流量，历史不改写）'
  } catch (e) {
    rulesErr.value = (e as Error).message
  } finally {
    rulesBusy.value = false
  }
}

async function saveRetention() {
  retBusy.value = true
  retErr.value = ''
  retNotice.value = ''
  try {
    const res = await api<typeof retention.value>('retention', {
      minute_days: retention.value.minute_days,
      hour_days: retention.value.hour_days,
      receipt_days: retention.value.receipt_days,
      confirm: true,
    })
    retention.value = res
    retNotice.value = '数据保留策略已更新并执行维护'
  } catch (e) {
    retErr.value = (e as Error).message
  } finally {
    retBusy.value = false
  }
}

watch(tab, (t) => {
  stopGeoPolling()
  clearInterval(liveTimer)
  if (t === 'live') startLivePolling()
  else if (t === 'rules') loadRulesAndRetention()
}, { immediate: true })
watch(liveNodeFilter, loadLive)

onBeforeUnmount(() => {
  clearInterval(liveTimer)
  stopGeoPolling()
})
</script>

<template>
  <!-- Sub-tab Bar -->
  <div class="toolbar traffic-nav">
    <div class="segmented" role="tablist">
      <button role="tab" :aria-selected="tab === 'analysis'" :class="{ active: tab === 'analysis' }" @click="tab = 'analysis'">
        多维分析
      </button>
      <button role="tab" :aria-selected="tab === 'live'" :class="{ active: tab === 'live' }" @click="tab = 'live'">
        实时连接
      </button>
      <button
        v-if="!standalone"
        role="tab"
        :aria-selected="tab === 'rules'"
        :class="{ active: tab === 'rules' }"
        @click="tab = 'rules'"
      >
        分类与保留
      </button>
    </div>

    <div class="spacer"></div>

    <details
      v-if="tab === 'analysis'"
      ref="exportMenu"
      class="export-menu"
      @focusout="closeExport"
      @keydown.esc="closeExport"
    >
      <summary class="btn btn-sm" aria-label="导出数据"><Download :size="15" /><span>导出</span></summary>
      <div class="export-actions" @mousedown.prevent>
        <button class="btn-ghost" :disabled="!report || search.trim() !== keyword" @click="exportCsv(false)">导出 CSV</button>
        <button class="btn-ghost" :disabled="!report || search.trim() !== keyword" @click="exportCsv(true)">脱敏导出</button>
      </div>
    </details>
    <template v-else-if="tab === 'live'">
      <button
        class="btn btn-sm live-pause"
        :aria-label="livePaused ? '恢复刷新' : '暂停刷新'"
        :aria-pressed="livePaused"
        @click="livePaused = !livePaused"
      >
        <Play v-if="livePaused" :size="14" /><Pause v-else :size="14" />
        <span>{{ livePaused ? '恢复刷新' : '暂停刷新' }}</span>
      </button>
    </template>
  </div>

  <!-- ==================== MULTI-DIM ANALYSIS ==================== -->
  <template v-if="tab === 'analysis'">
    <div class="analysis-controls">
      <div class="analysis-tools">
        <div class="analysis-range">
          <select class="select" aria-label="时间范围" v-model="period" @change="handoffNote = ''">
            <option value="today">今日</option>
            <option value="24h">近 24 小时</option>
            <option value="7d">近 7 天</option>
            <option value="30d">近 30 天</option>
            <option value="month">本月</option>
            <option value="custom">自定义时段</option>
          </select>
          <select v-if="!standalone" class="select" aria-label="选择节点" v-model="nodeFilter">
            <option value="">全部节点</option>
            <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
            <optgroup v-if="deletedNodes?.length" label="已删除节点（仅历史）">
              <option v-for="n in deletedNodes" :key="n.id" :value="n.id">{{ n.name }}（已删除）</option>
            </optgroup>
          </select>
        </div>
        <div class="search-box">
          <Search :size="14" />
          <input v-model="search" type="search" class="input" aria-label="搜索维度" placeholder="搜索 IP、域名、服务…" />
        </div>
        <button class="btn" :aria-expanded="showDetails" title="查看每位用户的流量，还可按 IP、域名等拆分" aria-controls="rank-options" @click="showDetails = !showDetails">
          <SlidersHorizontal :size="15" />明细
        </button>
        <button class="btn" :aria-expanded="charts" title="查看流量趋势" aria-controls="analysis-charts" @click="charts = !charts">
          <ChartNoAxesCombined :size="16" />趋势
        </button>
      </div>

      <div v-if="period === 'custom'" class="toolbar time-range">
        <label>从<input v-model="customStart" type="datetime-local" class="input" aria-label="开始时间" @input="handoffNote = ''" /></label>
        <label>至<input v-model="customEnd" type="datetime-local" class="input" aria-label="结束时间" @input="handoffNote = ''" /></label>
        <span class="field-hint">本地时间 ({{ tzLabel }})</span>
      </div>

      <div v-if="showDetails" id="rank-options" class="toolbar rank-options">
        <label>再按什么拆分
          <select class="select" aria-label="再按什么拆分" v-model="group2">
            <option value="">不再拆分</option>
            <option v-for="(label, id) in ALL_DIMS" :key="id" :value="id" :disabled="id === group1">{{ label }}</option>
          </select>
        </label>
        <label>排行条数
          <select class="select" aria-label="排行条数" v-model.number="limit">
            <option v-for="count in [10, 20, 50]" :key="count" :value="count">Top {{ count }}</option>
          </select>
        </label>
      </div>

      <div v-if="filterCount || (!showDetails && hasOptions)" class="chips">
        <button v-for="(val, key) in filters" :key="key" class="chip" :title="key === 'user_id' ? val : undefined" @click="clearFilter(key)">
          {{ chipLabel(key, val) }} <X :size="12" />
        </button>
        <button v-if="filterCount > 1" class="btn-ghost btn-sm" @click="filters = {}">清空下钻条件</button>
        <template v-if="!showDetails">
          <button v-if="group2" class="chip" @click="group2 = ''">按{{ ALL_DIMS[group2] }}拆分 <X :size="12" /></button>
          <button v-if="limit !== 20" class="chip" @click="limit = 20">Top {{ limit }} <X :size="12" /></button>
        </template>
      </div>
    </div>

    <div v-if="handoffNote" class="banner warn">
      <span>{{ handoffNote }}</span>
      <button class="btn-ghost btn-sm" @click="handoffNote = ''">知道了</button>
    </div>
    <div v-if="!scope" class="banner warn" role="alert">请选择完整的时段，结束时间应晚于开始时间。</div>
    <div v-else-if="analysisErr" class="banner danger" role="alert">{{ analysisErr }}</div>

    <section class="card analysis-card" aria-label="流量分析结果" :aria-busy="analysisBusy">
      <div class="analysis-summary num" role="group" aria-label="排序指标">
        <button
          v-for="(label, metric) in METRICS"
          :key="metric"
          :aria-pressed="sortBy === metric"
          :title="'按' + label + '查看'"
          @click="sortBy = metric"
        >
          <span>{{ label }} <ArrowDownWideNarrow v-if="sortBy === metric" :size="14" /></span>
          <strong>{{ report ? metricText(report, metric) : '—' }}</strong>
        </button>
      </div>
      <div v-if="report?.gaps" class="banner warn">数据存在 {{ report.gaps }} 处上报缺口</div>

      <div v-if="charts && scope" id="analysis-charts">
        <div>
          <h3 class="card-title">流量趋势</h3>
          <p class="card-sub">{{ tzLabel }} · 点击时段筛选 · 橙色为无上报</p>
          <TrendChart
            v-if="!chartErr && trendPoints.some((p) => p.reported)"
            :points="trendPoints"
            :hourly="chartGrain === 'hour'"
            :dark="dark"
            :height="174"
            clickable
            @pick="onPickTrend"
          />
          <div v-else class="empty">{{ chartErr || (chartReport ? '暂无趋势数据' : '正在加载趋势…') }}</div>
        </div>
      </div>

      <div class="dimensions" role="group" aria-label="分析维度">
        <button
          v-for="{ id, label, short } in QUICK_DIMS"
          :key="id"
          :aria-label="label"
          :aria-pressed="group1 === id"
          @click="selectGroup(id)"
        >
          <span class="full-label">{{ label }}</span>
          <span class="short-label">{{ short }}</span>
        </button>
        <label class="more-dims" :class="{ selected: moreGroup }">
          {{ moreGroup ? ALL_DIMS[moreGroup] : '更多' }} <ChevronDown :size="14" />
          <select
            aria-label="更多维度"
            :value="moreGroup"
            @change="selectGroup(($event.target as HTMLSelectElement).value)"
          >
            <option value="" disabled>更多维度</option>
            <optgroup v-for="(dims, section) in MORE_DIMS" :key="section" :label="section">
              <option v-for="(label, id) in dims" :key="id" :value="id">{{ label }}</option>
            </optgroup>
          </select>
        </label>
      </div>

      <div v-if="scope && !analysisErr && !report?.rows.length" class="empty">
        <h3>{{ analysisBusy ? '正在汇总…' : '暂无匹配流量记录' }}</h3>
      </div>

      <TrafficRanking v-if="report?.rows.length" :report="report" :nodes="allNodes" :show-details="showDetails" @drill="drillRow" @expired="emit('expired')" />
    </section>
  </template>

  <!-- ==================== LIVE CONNECTIONS ==================== -->
  <template v-else-if="tab === 'live'">
    <div class="bento-4">
      <div class="kpi">
        <div class="kpi-label"><span>实时下载</span></div>
        <div class="kpi-val" style="color: var(--down)">{{ speed(liveSummary.down) }}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label"><span>实时上传</span></div>
        <div class="kpi-val" style="color: var(--up)">{{ speed(liveSummary.up) }}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label"><span>活跃连接</span></div>
        <div class="kpi-val">{{ liveSummary.count }}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label"><span>在线来源 IP</span></div>
        <div class="kpi-val">{{ liveSummary.ips }}</div>
      </div>
    </div>

    <div class="card live-card">
      <div class="live-tools">
        <select v-if="!standalone" class="select" aria-label="连接节点" v-model="liveNodeFilter">
          <option value="">全部节点</option>
          <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
        </select>
        <div class="search-box">
          <Search :size="14" />
          <input v-model="liveSearch" type="search" class="input" aria-label="搜索连接" placeholder="搜索 IP、域名、用户、节点…" />
        </div>
        <select class="select" aria-label="连接排序" v-model="liveSort">
          <option value="rate">按实时速率</option>
          <option value="bytes">按累计流量</option>
          <option value="age">按持续时间</option>
        </select>
      </div>

      <div v-if="liveErr" class="banner danger">{{ liveErr }}</div>

      <div v-if="!flatFlows.length" class="empty">
        <Activity :size="24" />
        <h3>{{ liveSearch.trim() ? '没有匹配的连接' : '当前没有活跃连接' }}</h3>
      </div>

      <div v-else class="list">
        <button
          v-for="f in flatFlows"
          :key="`${f.nodeId}-${f.epoch}-${f.id}`"
          class="list-row clickable flow-row"
          @click="((inspected = f), (confirmDrop = false), (dropMsg = ''))"
        >
          <div class="row-main">
            <div class="row-title">
              <span class="mono">{{ f.domain || f.target_ip || '未知目标' }}</span>
              <span v-if="f.user_id || f.user_label" class="tag accent bd-user" :title="f.user_id">
                <UserRound :size="12" aria-hidden="true" /><span>{{ displayUser(f.user_id, f.user_label) }}</span>
              </span>
              <span v-if="f.service" class="tag">{{ f.service }}</span>
            </div>
            <div class="row-meta">
              {{ f.source_ip || '未知来源' }}{{ geoBadgeText(f.source_geo) ? ' (' + geoBadgeText(f.source_geo) + ')' : '' }} ·
              {{ f.nodeName }} · {{ f.network.toUpperCase() }} · {{ f.inbound || '—' }} → {{ f.outbound || '—' }}
            </div>
          </div>
          <div class="flow-rate num">
            <span>↓ {{ speed(f.down_bps) }}</span>
            <span>↑ {{ speed(f.up_bps) }}</span>
            <span class="row-meta">{{ bytes(f.downlink + f.uplink) }} · {{ duration(Date.now() - f.started_ms) }}</span>
          </div>
        </button>
      </div>
    </div>

    <!-- Connection Detail Drawer -->
    <ModalDrawer
      v-if="inspected"
      drawer
      :title="inspected.domain || inspected.target_ip || '连接详情'"
      :subtitle="`${inspected.nodeName} · 逻辑流 #${inspected.id}`"
      @close="inspected = undefined"
    >
      <div class="kv-grid flow-detail">
        <div class="kv">
          <span class="kv-k">用户</span>
          <span class="kv-v" :title="inspected.user_id">{{ displayUser(inspected.user_id, inspected.user_label) }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">业务</span>
          <span class="kv-v">{{ inspected.category || '未知' }}{{ inspected.service ? ' · ' + inspected.service : '' }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">来源</span>
          <span class="kv-v mono">{{ endpoint(inspected.source_ip, inspected.source_port) }}</span>
          <span class="row-meta">{{ geoText(inspected.source_geo) }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">目标</span>
          <span class="kv-v mono">{{ endpoint(inspected.target_ip || inspected.domain, inspected.target_port) }}</span>
          <span v-if="inspected.target_ip" class="row-meta">{{ geoText(inspected.target_geo) }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">入站 → 出站</span>
          <span class="kv-v">{{ inspected.inbound || '—' }} → {{ inspected.outbound || '—' }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">协议与承载</span>
          <span class="kv-v">{{ inspected.network.toUpperCase() }} · {{ inspected.carrier ? 'Mux 子流 #' + inspected.carrier : '独立承载' }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">下载 / 上传</span>
          <span class="kv-v num">{{ inspected.downlink.toLocaleString() }} B / {{ inspected.uplink.toLocaleString() }} B</span>
        </div>
        <div class="kv">
          <span class="kv-k">建立时间</span>
          <span class="kv-v">{{ dateTime(inspected.started_ms) }}</span>
        </div>
      </div>

      <div v-if="dropMsg" class="banner ok">{{ dropMsg }}</div>

      <div class="toolbar" style="margin-top: 8px">
        <button
          v-if="inspected.source_ip"
          class="btn btn-sm"
          @click="emit('openPolicy', { node: inspected.nodeId, kind: 'ip', subject: inspected.source_ip })"
        >
          <Shield :size="13" />来源 IP 策略
        </button>
        <button
          v-if="inspected.user_id"
          class="btn btn-sm"
          @click="emit('openPolicy', { node: inspected.nodeId, kind: 'user', subject: inspected.user_id })"
        >
          用户限制
        </button>
      </div>

      <div class="dialog-foot" style="margin-top: auto">
        <template v-if="inspected.can_disconnect && !standalone">
          <template v-if="!confirmDrop">
            <button class="btn-danger" @click="confirmDrop = true">断开此连接</button>
          </template>
          <template v-else>
            <button class="btn" @click="confirmDrop = false">取消</button>
            <button class="btn-danger" :disabled="dropBusy" @click="disconnectFlow(inspected)">确认断开此连接</button>
          </template>
        </template>
        <span v-else class="field-hint">该承载类型不支持单流主动断开</span>
      </div>
    </ModalDrawer>
  </template>

  <!-- ==================== RULES & RETENTION ==================== -->
  <template v-else-if="tab === 'rules' && !standalone">
    <!-- GeoIP & GeoSite offline databases -->
    <section class="card">
      <div class="card-head">
        <div class="geo-head">
          <h2 class="card-title">
            <Globe :size="16" />离线规则库
          </h2>
          <div class="pills" style="margin-top: 8px">
            <span v-for="b in geoBadges" :key="b.text" class="tag" :class="b.cls">{{ b.text }}</span>
          </div>
        </div>
        <div v-if="geoip" class="toolbar">
          <template v-if="geoManagedAny">
            <button
              class="btn-primary btn-sm"
              :disabled="geoUpdating || !!geoip.updating || geoBackfilling || !!geoip.backfilling"
              @click="updateGeoNow"
            >
              <RefreshCw :size="14" :class="{ spin: geoip.updating }" />{{ geoip.updating ? '更新中…' : '立即更新' }}
            </button>
          </template>
          <button
            class="btn btn-sm"
            :disabled="geoUpdating || geoip.updating || geoBackfilling || geoip.backfilling"
            @click="backfillHistory"
          >
            <History :size="14" :class="{ spin: geoBackfilling || geoip.backfilling }" />{{ geoBackfilling || geoip.backfilling ? '补全中…' : '补全历史' }}
          </button>
        </div>
      </div>

      <div v-if="geoErr || (!geoip?.updating && geoip?.last_error)" class="banner danger geo-break" style="margin-bottom: 12px">
        {{ geoErr || geoip?.last_error }}
      </div>
      <div v-if="geoNotice" class="banner ok" style="margin-bottom: 12px">{{ geoNotice }}</div>
      <div v-if="geoip?.env_disabled" class="banner warn" style="margin-bottom: 12px">
        环境变量已禁用后台自动更新（仍可点击立即更新）
      </div>
      <div v-if="geoip?.mode === 'local'" class="banner" style="margin-bottom: 12px">
        当前使用本地挂载归属库（NEXUS_LOCATIONS），在线自动更新已停用
      </div>

      <details v-if="geoManagedAny" class="disclosure">
        <summary>数据源与更新设置</summary>
        <div class="disclosure-body">
          <div class="toolbar">
            <label class="geo-check-row">
              <input v-model="geoAuto" type="checkbox" />自动更新
            </label>
            <select v-model.number="geoInterval" class="select" aria-label="更新周期">
              <option :value="24">每天</option>
              <option :value="72">每 3 天</option>
              <option :value="168">每周</option>
              <option :value="336">每两周</option>
              <option :value="720">每 30 天</option>
            </select>
            <span v-if="geoip?.last_checked_at" class="field-hint">上次检查 {{ dateTime(geoip.last_checked_at) }}</span>
          </div>
          <label v-if="geoip?.mode === 'managed'" class="field">
            <span class="field-label">GeoIP · {{ geoip.updated_at ? dateTime(geoip.updated_at) : '尚未更新' }}</span>
            <input v-model.trim="geoUrl" class="input mono" aria-label="GeoIP 数据源 URL" placeholder="默认数据源" />
          </label>
          <label v-if="geoip?.region_mode === 'managed'" class="field">
            <span class="field-label">ip2region · {{ geoip.region_updated_at ? dateTime(geoip.region_updated_at) : '尚未更新' }}</span>
            <input v-model.trim="regionUrl" class="input mono" aria-label="ip2region 省市运营商库 URL" placeholder="默认数据源" />
          </label>
          <label v-if="geoip?.geosite_mode === 'managed'" class="field">
            <span class="field-label">GeoSite · {{ geoip.geosite_updated_at ? dateTime(geoip.geosite_updated_at) : '尚未更新' }}</span>
            <input v-model.trim="geositeUrl" class="input mono" aria-label="GeoSite 数据源 URL" placeholder="默认数据源" />
          </label>
          <div class="toolbar">
            <span class="field-hint">填写 HTTPS 镜像地址，留空恢复默认。</span>
            <button class="btn btn-sm" :disabled="geoSaving" @click="saveGeo">保存设置</button>
          </div>
        </div>
      </details>
    </section>

    <section class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title"><SlidersHorizontal :size="16" />业务分类规则</h2>
          <p class="card-sub">
            按优先级匹配，仅影响新入账流量
          </p>
        </div>
        <div class="toolbar">
          <button class="btn btn-sm" @click="addRule"><Plus :size="14" />新增规则</button>
          <button class="btn-primary btn-sm" :disabled="rulesBusy" @click="saveRules">保存并加载</button>
        </div>
      </div>

      <div v-if="rulesErr" class="banner danger" style="margin-bottom: 12px">{{ rulesErr }}</div>
      <div v-if="rulesNotice" class="banner ok" style="margin-bottom: 12px">{{ rulesNotice }}</div>

      <details ref="rulesPanel" class="disclosure">
        <summary>管理规则（{{ rules.length }}）</summary>
        <div class="disclosure-body">
          <div class="toolbar">
            <div class="search-box">
              <Search :size="14" />
              <input v-model="ruleSearch" class="input" type="search" placeholder="搜索域名、分类或服务" aria-label="搜索规则" />
            </div>
            <template v-if="rulePages > 1">
              <button class="btn btn-sm" :disabled="!rulePage" @click="rulePage--">上一页</button>
              <span class="field-hint num">{{ rulePage + 1 }} / {{ rulePages }}</span>
              <button class="btn btn-sm" :disabled="rulePage + 1 >= rulePages" @click="rulePage++">下一页</button>
            </template>
          </div>
          <div v-if="!visibleRules.length" class="field-hint">暂无匹配规则</div>
          <div v-else class="list">
            <div v-for="r in visibleRules" :key="r.id" class="rule-row">
              <select class="select" v-model="r.match" aria-label="匹配类型">
                <option value="domain">完整域名</option>
                <option value="suffix">域名后缀</option>
                <option value="regex">正则</option>
                <option value="cidr">IP / CIDR</option>
                <option value="geosite">GeoSite</option>
              </select>
              <input v-model.trim="r.pattern" class="input mono" placeholder="如 openai.com" aria-label="匹配模式" />
              <input v-model.trim="r.category" class="input" placeholder="业务分类" aria-label="业务分类" />
              <input v-model.trim="r.service" class="input" placeholder="细分服务" aria-label="细分服务" />
              <input v-model.number="r.priority" type="number" class="input num" style="width: 78px" aria-label="优先级" />
              <button class="btn-icon" aria-label="删除规则" @click="rules.splice(rules.indexOf(r), 1)"><Trash2 :size="14" /></button>
            </div>
          </div>
        </div>
      </details>
    </section>

    <section class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">数据保留天数</h2>
          <p class="card-sub">
            自动将过期明细降采样汇总 · 上次维护 {{ retention.last_run ? dateTime(retention.last_run) : '尚未运行' }}
          </p>
        </div>
        <button class="btn-primary btn-sm" :disabled="retBusy" @click="saveRetention">保存保留策略</button>
      </div>

      <div v-if="retErr" class="banner danger" style="margin-bottom: 12px">{{ retErr }}</div>
      <div v-if="retNotice" class="banner ok" style="margin-bottom: 12px">{{ retNotice }}</div>

      <div class="ret-grid">
        <label class="field">
          <span class="field-label">分钟明细</span>
          <input v-model.number="retention.minute_days" type="number" min="1" max="365" class="input num" />
        </label>
        <label class="field">
          <span class="field-label">小时汇总</span>
          <input v-model.number="retention.hour_days" type="number" min="1" max="3650" class="input num" />
        </label>
        <label class="field">
          <span class="field-label">去重回执</span>
          <input v-model.number="retention.receipt_days" type="number" min="1" max="365" class="input num" />
        </label>
      </div>
    </section>
  </template>
</template>

<style scoped>
.live-card { container-type: inline-size; }
.live-tools {
  display: grid;
  grid-template-columns: minmax(115px, 220px) minmax(0, 1fr) auto;
  gap: 8px;
  margin-bottom: 10px;
}
.live-tools .search-box {
  grid-column: 2;
  max-width: none;
}
.live-tools .search-box:first-child { grid-column: 1 / 3; }
.flow-rate {
  font-size: 12px;
  font-weight: 600;
  text-align: right;
  flex: none;
  display: grid;
  gap: 2px;
}
.flow-rate > :first-child { color: var(--down); }
.flow-rate > :nth-child(2) { color: var(--up); }
.flow-rate .row-meta { font-weight: 400; }
.flow-detail { grid-template-columns: repeat(2, minmax(0, 1fr)); }
@container (max-width: 530px) {
  .live-tools { grid-template-columns: minmax(0, 1fr) auto; }
  .live-tools .search-box:not(:first-child) { grid-area: 2 / 1 / 3 / -1; }
  .live-tools .search-box:first-child { grid-column: 1; }
  .live-tools .select { padding-right: 8px; }
  .flow-row { flex-direction: column; align-items: stretch; gap: 6px; padding-inline: 0; }
  .flow-rate { display: flex; flex-wrap: wrap; gap: 4px 10px; }
  .flow-rate .row-meta { margin-left: auto; }
}
.rule-row {
  display: grid;
  grid-template-columns: 112px minmax(140px, 1.4fr) minmax(90px, 1fr) minmax(90px, 1fr) 78px 34px;
  gap: 8px;
  align-items: center;
  padding: 8px 0;
  border-bottom: 1px solid var(--border);
}
.ret-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}
.geo-head {
  min-width: 0;
}
.flow-row .row-title {
  flex-wrap: wrap;
  white-space: normal;
}
.flow-row .row-title > span:first-child {
  overflow-wrap: anywhere;
}

/* Analysis controls */
.export-menu {
  position: relative;
}
.export-menu summary {
  cursor: pointer;
  list-style: none;
}
.export-menu summary::-webkit-details-marker {
  display: none;
}
.export-actions {
  position: absolute;
  z-index: 5;
  top: calc(100% + 6px);
  right: 0;
  display: grid;
  padding: 4px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  box-shadow: var(--shadow-sm);
}
.analysis-controls {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
  min-width: 0;
  container-type: inline-size;
}
.analysis-tools,
.analysis-range {
  display: flex;
  min-width: 0;
  gap: 8px;
}
.analysis-range {
  flex: 0 1 338px;
}
.analysis-range .select {
  flex: 1;
  text-overflow: ellipsis;
}
.analysis-range .select:first-child:not(:only-child) {
  flex: 0 0 128px;
}
.analysis-tools .search-box {
  max-width: none;
}
.analysis-tools .btn[aria-expanded='true'] {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent);
}
.analysis-controls label {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  color: var(--muted);
  font-size: 12px;
  white-space: nowrap;
}
.rank-options,
.time-range {
  gap: 10px 22px;
}
.analysis-controls .chip {
  max-width: 100%;
  text-align: left;
  overflow-wrap: anywhere;
}
.chip svg {
  flex: none;
}
.analysis-card {
  container-type: inline-size;
}
.analysis-summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 6px;
  margin-bottom: 10px;
}
.analysis-summary button {
  text-align: left;
  padding: 9px 14px;
  border-radius: 9px;
  color: var(--muted);
  font-size: 12px;
}
.analysis-summary button:hover {
  background: var(--surface-2);
}
.analysis-summary span {
  display: flex;
  align-items: center;
  gap: 6px;
}
.analysis-summary strong {
  display: block;
  font-size: 21px;
  font-weight: 650;
  color: var(--ink);
  letter-spacing: -0.025em;
  overflow-wrap: anywhere;
}
.analysis-summary button[aria-pressed='true'] {
  background: var(--accent-soft);
  color: var(--accent-hover);
}
.analysis-summary button[aria-pressed='true'] strong {
  color: inherit;
}
#analysis-charts {
  display: grid;
  gap: 20px;
  border-top: 1px solid var(--border);
  padding: 16px 0;
}
#analysis-charts .card-title {
  font-size: 14px;
  margin-bottom: 5px;
}
.dimensions {
  display: flex;
  gap: 22px;
  border-bottom: 1px solid var(--border);
  font-size: 13px;
  color: var(--muted);
}
.dimensions button,
.more-dims {
  padding: 10px 0;
  border-bottom: 2px solid transparent;
  white-space: nowrap;
}
.more-dims {
  display: flex;
  align-items: center;
  gap: 3px;
  position: relative;
}
.more-dims select {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  opacity: 0;
  cursor: pointer;
}
.more-dims:focus-within {
  outline: 2px solid var(--accent-border);
}
.dimensions button:hover,
.more-dims:hover {
  color: var(--ink);
}
.dimensions [aria-pressed='true'],
.more-dims.selected {
  color: var(--accent);
  font-weight: 650;
  border-color: currentColor;
}
.short-label {
  display: none;
}

.bd-user svg {
  flex: none;
}
.bd-user span {
  max-width: 15em;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
@container (max-width: 660px) {
  .analysis-tools {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto auto;
  }
  .analysis-range {
    grid-column: 1 / -1;
  }
  .analysis-tools .btn {
    padding-inline: 9px;
  }
  .rank-options label,
  .rank-options select,
  .time-range label {
    flex: 1 1 100%;
  }
  .dimensions {
    justify-content: space-between;
    gap: 4px;
  }
  .analysis-summary button {
    padding: 6px 9px;
  }
  .analysis-summary strong {
    font-size: 17px;
  }
}
@container (max-width: 485px) {
  .full-label { display: none; }
  .short-label { display: inline; }
  .dimensions { font-size: 12.5px; }
}
@container (min-width: 324px) and (max-width: 485px) {
  .analysis-summary { gap: 2px; }
  .analysis-summary button { padding: 7px 4px; }
  .analysis-summary strong { font-size: min(4.2cqi, 17px); }
  .analysis-summary span { gap: 3px; }
}
@container (max-width: 323px) {
  .analysis-summary {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 4px 8px;
  }
}
.live-pause[aria-pressed='true'] { color: var(--warn); background: var(--warn-soft); }
@media (max-width: 360px) {
  .live-pause span { display: none; }
}
@media (max-width: 430px) {
  .traffic-nav .segmented button { padding-inline: 8px; }
  .traffic-nav .spacer,
  .export-menu summary span { display: none; }
  .traffic-nav { justify-content: space-between; }
}
.flow-row .tag {
  max-width: 100%;
  white-space: normal;
  overflow-wrap: anywhere;
}
.geo-break {
  word-break: break-word;
}
.geo-check-row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  min-width: 0;
}
.geo-check-row input[type='checkbox'] {
  width: 15px;
  height: 15px;
  flex: none;
  accent-color: var(--accent);
  margin: 0;
}
@media (max-width: 780px) {
  .rule-row {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .ret-grid { gap: 6px; }
}
</style>
