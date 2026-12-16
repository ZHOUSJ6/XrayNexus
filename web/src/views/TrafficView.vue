<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import {
  Activity,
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
  X,
} from '@lucide/vue'
import TrendChart from '../components/TrendChart.vue'
import ModalDrawer from '../components/ModalDrawer.vue'
import ShareDonut from '../components/ShareDonut.vue'
import type { DonutSlice } from '../components/ShareDonut.vue'
import {
  api,
  ApiError,
  browserTimeZone,
  browserTimeZoneLabel,
  bytes,
  countryName,
  dateTime,
  duration,
  fromLocalInputToISO,
  geoBadgeText,
  geoText,
  localBucketKey,
  nextLocalDayStart,
  speed,
  toLocalInput,
  total,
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
  standalone?: boolean
  dark: boolean
  initialTab?: 'analysis' | 'live' | 'rules'
  handoff?: RangeHandoff
  tick: string
}>()

const emit = defineEmits<{
  expired: []
  openPolicy: [link: SubjectLink]
}>()

const tab = ref<'analysis' | 'live' | 'rules'>(props.initialTab || 'analysis')

// ==================== TAB 1: MULTI-DIM ANALYSIS ====================
const QUICK_DIMS = [
  { id: 'category', label: '业务类型' },
  { id: 'service', label: '细分服务' },
  { id: 'domain', label: '目标域名' },
  { id: 'source_ip', label: '来源 IP' },
  { id: 'identity', label: '用户身份' },
  { id: 'user_id', label: '用户标识' },
  { id: 'inbound', label: '入站' },
  { id: 'outbound', label: '出站' },
  { id: 'country', label: '国家/地区' },
  { id: 'region', label: '省市地区' },
  { id: 'isp', label: '运营商' },
]

const ALL_DIMS: Record<string, string> = {
  category: '业务类型',
  service: '细分服务',
  domain: '目标域名',
  source_ip: '来源 IP',
  identity: '用户身份',
  user_id: '用户标识',
  target_ip: '目标 IP',
  target_country: '目标国家',
  inbound: '入站',
  outbound: '出站',
  network: '传输协议',
  country: '来源国家',
  region: '省市地区',
  isp: '运营商',
  asn: 'ASN',
  node: '节点',
  hour: '小时',
  day: '自然日',
  month: '月份',
}

const DRILL_NEXT: Record<string, string> = {
  category: 'service',
  service: 'domain',
  domain: 'source_ip',
  source_ip: 'domain',
  identity: 'source_ip',
  user_id: 'source_ip',
  inbound: 'source_ip',
  outbound: 'category',
  country: 'region',
  region: 'isp',
  isp: 'source_ip',
}

const nodeFilter = ref(props.handoff?.node || '')
const period = ref<'today' | '24h' | '7d' | '30d' | 'month' | 'custom'>(
  props.handoff?.start && props.handoff?.end ? 'custom' : '24h',
)
const customStart = ref(props.handoff?.start || toLocalInput(Date.now() - 86400_000))
const customEnd = ref(props.handoff?.end || toLocalInput(Date.now()))
const tzLabel = browserTimeZoneLabel()
const group1 = ref(props.handoff?.group || 'category')
const group2 = ref('')
const sortBy = ref<'total' | 'down' | 'up' | 'starts'>('total')
const limit = ref(20)
const search = ref('')
const filters = ref<Record<string, string>>(props.handoff?.filters ? { ...props.handoff.filters } : {})
const handoffNote = ref(props.handoff?.note || '')

const report = ref<AnalysisReport>()
const analysisBusy = ref(false)
const analysisErr = ref('')

const chartGrain = ref<'hour' | 'day'>('hour')
const chartReport = ref<AnalysisReport>()

function applyHandoff(h?: RangeHandoff) {
  if (!h) return
  if (h.node !== undefined) nodeFilter.value = h.node
  if (h.group) group1.value = h.group
  if (h.start && h.end) {
    period.value = 'custom'
    customStart.value = h.start
    customEnd.value = h.end
  }
  if (h.filters) filters.value = { ...h.filters }
  handoffNote.value = h.note || ''
}

watch(() => props.handoff, applyHandoff)
watch(
  () => props.initialTab,
  (v) => {
    if (v) tab.value = v
  },
)

function buildQuery(extra: Record<string, string>) {
  const q = new URLSearchParams({ period: period.value, ...extra })
  q.set('tz', browserTimeZone())
  if (search.value.trim()) q.set('q', search.value.trim())
  if (nodeFilter.value) q.set('f.node', nodeFilter.value)
  for (const [k, v] of Object.entries(filters.value)) q.set('f.' + k, v)
  if (period.value === 'custom') {
    const sIso = fromLocalInputToISO(customStart.value)
    const eIso = fromLocalInputToISO(customEnd.value)
    if (sIso) q.set('start', sIso)
    if (eIso) q.set('end', eIso)
  }
  return q
}

const activeGroups = computed(() =>
  group2.value && group2.value !== group1.value ? `${group1.value},${group2.value}` : group1.value,
)

let aSeq = 0
async function loadAnalysis() {
  if (tab.value !== 'analysis') return
  void loadServiceTop()
  const id = ++aSeq
  analysisBusy.value = true
  try {
    const q = buildQuery({ group: activeGroups.value, sort: sortBy.value, limit: String(limit.value) })
    const res = await api<AnalysisReport>('analysis?' + q)
    if (id !== aSeq) return
    report.value = res
    analysisErr.value = ''
  } catch (e) {
    if (id !== aSeq) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else analysisErr.value = (e as Error).message
  } finally {
    if (id === aSeq) analysisBusy.value = false
  }
}

// 「业务流量占比」双栏卡片的右栏：细分服务 Top 6（同节点/时间/筛选条件）
const svcTopReport = ref<AnalysisReport>()
let svcSeq = 0
async function loadServiceTop() {
  if (tab.value !== 'analysis') return
  if (group1.value !== 'category' || group2.value) return
  const id = ++svcSeq
  try {
    const q = buildQuery({ group: 'service', sort: 'total', limit: '6' })
    const res = await api<AnalysisReport>('analysis?' + q)
    if (id !== svcSeq) return
    svcTopReport.value = res
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    /* 其余失败静默，不影响主排行渲染 */
  }
}

let cSeq = 0
function preferredGrain(): 'hour' | 'day' {
  if (period.value === 'custom') {
    const hrs = (Date.parse(fromLocalInputToISO(customEnd.value)) - Date.parse(fromLocalInputToISO(customStart.value))) / 3600_000
    return hrs <= 48 ? 'hour' : 'day'
  }
  return period.value === 'today' || period.value === '24h' ? 'hour' : 'day'
}

async function loadTrend() {
  if (tab.value !== 'analysis') return
  const id = ++cSeq
  chartGrain.value = preferredGrain()
  try {
    const q = buildQuery({ group: chartGrain.value, limit: '1440' })
    const res = await api<AnalysisReport>('analysis?' + q)
    if (id !== cSeq) return
    chartReport.value = res
  } catch (e) {
    if (id !== cSeq) return
    if (e instanceof ApiError && e.status === 422 && chartGrain.value === 'hour') {
      chartGrain.value = 'day'
      try {
        const q = buildQuery({ group: 'day', limit: '1440' })
        const res = await api<AnalysisReport>('analysis?' + q)
        if (id === cSeq) chartReport.value = res
      } catch {
        /* ignore */
      }
    }
  }
}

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
  if (row.kind !== 'known' && row.kind !== 'unknown') return
  const cols = report.value?.group || [group1.value]
  const nextFilters = { ...filters.value }
  cols.forEach((col, i) => {
    if (row.keys[i] !== undefined) nextFilters[col] = row.keys[i]
  })
  filters.value = nextFilters
  const nextDim = DRILL_NEXT[cols[0]]
  if (nextDim && !nextFilters[nextDim]) {
    group1.value = nextDim
    group2.value = ''
  }
}

function clearFilter(key: string) {
  const copy = { ...filters.value }
  delete copy[key]
  filters.value = copy
}

function exportCsv(masked: boolean) {
  const q = buildQuery({
    group: activeGroups.value,
    sort: sortBy.value,
    limit: String(limit.value),
    format: masked ? 'masked' : 'csv',
  })
  window.location.href = '/api/v1/analysis?' + q
}

function formatDimValue(col: string, val: string): string {
  if (!val) return '未知'
  if (col === 'country' || col === 'target_country') {
    const cn = countryName(val)
    return cn && cn !== val.toUpperCase() ? `${cn} (${val})` : val
  }
  return val
}

function rowTitle(row: AnalysisRow): string {
  if (row.kind === 'other') return '其余已知项'
  if (row.kind === 'unknown_remainder') return '其余未知项'
  const cols = report.value?.group || [group1.value]
  return row.keys.map((k, i) => formatDimValue(cols[i] || '', k)).join(' · ')
}

function rowGeoBadges(row: AnalysisRow): string[] {
  const geoMap = report.value?.geo
  if (!geoMap) return []
  const out: string[] = []
  ;(report.value?.group || []).forEach((col, i) => {
    if (col !== 'source_ip' && col !== 'target_ip') return
    const badge = geoBadgeText(geoMap[row.keys[i]])
    if (badge && !out.includes(badge)) out.push(badge)
  })
  return out
}

function rowNoteBadges(row: AnalysisRow): string[] {
  const notes = report.value?.ip_notes
  if (!notes) return []
  const out: string[] = []
  ;(report.value?.group || []).forEach((col, i) => {
    if (col !== 'source_ip' && col !== 'target_ip') return
    const note = notes[row.keys[i]]
    if (note && !out.includes(note)) out.push(note)
  })
  return out
}

const pctText = (share: number): string => {
  if (!share || share <= 0) return '0%'
  if (share < 0.01) return '<1%'
  return Math.round(share * 100) + '%'
}

// ---- 占比分布环形图（仅非时间维度展示） ----
const TIME_DIMS = ['minute', 'hour', 'day', 'month']

const showSplit = computed(
  () => !!report.value && report.value.rows.length > 0 && !TIME_DIMS.includes(group1.value),
)
const showCategorySplit = computed(() => showSplit.value && group1.value === 'category' && !group2.value)

const dimSlices = computed<DonutSlice[]>(() => {
  const r = report.value
  if (!showSplit.value || !r) return []
  return r.rows.map((row, idx) => ({
    key: String(idx),
    label:
      row.kind === 'unknown'
        ? '未知'
        : row.kind === 'other'
          ? '其余已知项'
          : row.kind === 'unknown_remainder'
            ? '其余未知项'
            : rowTitle(row),
    value: sortBy.value === 'starts' ? row.starts : total(row),
    share: row.share,
    muted: row.kind !== 'known',
    clickable: row.kind === 'known' || row.kind === 'unknown',
  }))
})

const dimTotal = computed(() =>
  report.value ? (sortBy.value === 'starts' ? report.value.starts : total(report.value)) : 0,
)
const dimTotalLabel = computed(() => (sortBy.value === 'starts' ? '次连接' : undefined))

function onPickDim(item: DonutSlice) {
  const row = report.value?.rows[Number(item.key)]
  if (row) drillRow(row)
}

const svcTopRows = computed<AnalysisRow[]>(() => (svcTopReport.value?.rows || []).slice(0, 6))
const svcTopMax = computed(() => Math.max(0.01, ...svcTopRows.value.map((r) => r.share || 0)))

const svcTopLabel = (row: AnalysisRow): string =>
  row.kind === 'other' ? '其余已知项' : row.keys[0] || '未知'

function pickServiceTop(row: AnalysisRow) {
  if (!row.keys[0]) return
  filters.value = { ...filters.value, service: row.keys[0] }
}

function chipLabel(key: string, val: string): string {
  const dim = ALL_DIMS[key] || key
  if ((key === 'source_ip' || key === 'target_ip') && val) {
    const badge = geoBadgeText(report.value?.geo?.[val])
    if (badge) return `${dim}: ${val} (${badge})`
  }
  if (key === 'country' || key === 'target_country') return `${dim}: ${formatDimValue(key, val)}`
  return `${dim}: ${val || '未知'}`
}

let searchTimer = 0
watch([tab, nodeFilter, period, customStart, customEnd, group1, group2, sortBy, limit, filters], () => {
  if (tab.value === 'analysis') {
    loadAnalysis()
    loadTrend()
  }
})
watch(search, () => {
  clearTimeout(searchTimer)
  searchTimer = window.setTimeout(() => {
    if (tab.value === 'analysis') {
      loadAnalysis()
      loadTrend()
    }
  }, 240)
})
watch(
  () => props.tick,
  () => {
    if (tab.value === 'analysis') {
      loadAnalysis()
      loadTrend()
    }
  },
)

// ==================== TAB 2: LIVE CONNECTIONS ====================
type FlatFlow = LiveFlow & { nodeId: string; nodeName: string; epoch: string }
const liveNodes = ref<LiveNode[]>([])
const livePaused = ref(false)
const liveNodeFilter = ref('')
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
        const hay = `${n.name} ${f.source_ip} ${f.domain} ${f.target_ip} ${f.user_id} ${f.service} ${f.category} ${f.inbound} ${f.outbound} ${f.network} ${geoBadgeText(f.source_geo)} ${geoBadgeText(f.target_geo)}`.toLowerCase()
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

function startLivePolling() {
  clearInterval(liveTimer)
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
const ruleVersion = ref('')
const hasGeosite = ref(false)
const hasGeo = ref(false)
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
  hasGeo.value = geo.loaded || !!geo.region_loaded
  hasGeosite.value = geo.geosite_loaded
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
    rules.value = cls.rules || []
    ruleVersion.value = cls.version
    hasGeosite.value = cls.geosite
    hasGeo.value = cls.geo
    retention.value = ret
    if (geo) applyGeoStatus(geo, true)
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
  }
}

function addRule() {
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
  if (t === 'analysis') {
    loadAnalysis()
    loadTrend()
  } else if (t === 'live') {
    startLivePolling()
  } else if (t === 'rules') {
    loadRulesAndRetention()
  }
})
watch(liveNodeFilter, loadLive)

onMounted(() => {
  if (tab.value === 'analysis') {
    loadAnalysis()
    loadTrend()
  } else if (tab.value === 'live') {
    startLivePolling()
  } else {
    loadRulesAndRetention()
  }
})
onBeforeUnmount(() => {
  clearInterval(liveTimer)
  clearTimeout(searchTimer)
  stopGeoPolling()
})
</script>

<template>
  <!-- Sub-tab Bar -->
  <div class="toolbar">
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

    <template v-if="tab === 'analysis'">
      <button class="btn btn-sm" @click="exportCsv(false)"><Download :size="14" />导出 CSV</button>
      <button class="btn-ghost btn-sm" @click="exportCsv(true)">脱敏导出</button>
    </template>
    <template v-else-if="tab === 'live'">
      <button class="btn btn-sm" @click="livePaused = !livePaused">
        <Play v-if="livePaused" :size="14" /><Pause v-else :size="14" />
        {{ livePaused ? '恢复刷新' : '暂停刷新' }}
      </button>
    </template>
  </div>

  <!-- ==================== MULTI-DIM ANALYSIS ==================== -->
  <template v-if="tab === 'analysis'">
    <!-- Quick Dimension Pills -->
    <div class="pills" aria-label="快捷分析维度">
      <button
        v-for="d in QUICK_DIMS"
        :key="d.id"
        class="pill"
        :class="{ active: group1 === d.id }"
        @click="group1 = d.id"
      >
        {{ d.label }}
      </button>
    </div>

    <!-- Filter Controls -->
    <div class="card card-tight">
      <div class="toolbar">
        <select class="select" aria-label="选择节点" v-model="nodeFilter">
          <option value="">全部节点</option>
          <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
        </select>

        <select class="select" aria-label="时间范围" v-model="period">
          <option value="today">今日</option>
          <option value="24h">近 24 小时</option>
          <option value="7d">近 7 天</option>
          <option value="30d">近 30 天</option>
          <option value="month">本月</option>
          <option value="custom">自定义时段</option>
        </select>

        <select class="select" aria-label="交叉维度" v-model="group2">
          <option value="">不交叉</option>
          <option v-for="(lbl, id) in ALL_DIMS" :key="id" :value="id" :disabled="id === group1">× {{ lbl }}</option>
        </select>

        <select class="select" aria-label="排序指标" v-model="sortBy">
          <option value="total">按总流量</option>
          <option value="down">按下载</option>
          <option value="up">按上传</option>
          <option value="starts">按连接数</option>
        </select>

        <div class="search-box">
          <Search :size="14" />
          <input v-model="search" class="input" aria-label="搜索维度" placeholder="搜索 IP、域名、服务…" />
        </div>
      </div>

      <div v-if="period === 'custom'" class="toolbar" style="margin-top: 10px">
        <input v-model="customStart" type="datetime-local" class="input" style="width: auto" aria-label="开始时间" />
        <span class="field-hint">至</span>
        <input v-model="customEnd" type="datetime-local" class="input" style="width: auto" aria-label="结束时间" />
      </div>

      <div v-if="Object.keys(filters).length" class="chips" style="margin-top: 10px">
        <button v-for="(val, key) in filters" :key="key" class="chip" @click="clearFilter(key)">
          {{ chipLabel(key, val) }} <X :size="12" />
        </button>
      </div>
    </div>

    <div v-if="handoffNote" class="banner warn">
      <span>{{ handoffNote }}</span>
      <button class="btn-ghost btn-sm" @click="handoffNote = ''">知道了</button>
    </div>
    <div v-if="analysisErr" class="banner danger" role="alert">{{ analysisErr }}</div>

    <!-- Integrated Trend Chart -->
    <section class="card card-tight">
      <div class="card-head" style="margin-bottom: 8px">
        <div>
          <h2 class="card-title">趋势分布</h2>
          <p class="card-sub">
            本地时间 ({{ tzLabel }}) {{ chartGrain === 'hour' ? '按小时' : '按自然日' }} · 橙色刻度为无上报缺失时段 · 点击时段缩窄范围
          </p>
        </div>
      </div>
      <TrendChart
        v-if="trendPoints.some((p) => p.reported)"
        :points="trendPoints"
        :hourly="chartGrain === 'hour'"
        :dark="dark"
        :height="196"
        clickable
        @pick="onPickTrend"
      />
      <div v-else class="empty" style="padding: 24px 0">
        <h3>当前筛选范围内暂无趋势数据</h3>
      </div>
    </section>

    <!-- 占比分布（非时间维度） -->
    <section v-if="showCategorySplit" class="card">
      <div class="split-grid">
        <div class="split-col">
          <h3 class="split-title">业务流量占比</h3>
          <ShareDonut
            :items="dimSlices"
            :total-bytes="dimTotal"
            :total-label="dimTotalLabel"
            empty-text="当前范围暂无分类流量"
            @pick="onPickDim"
          />
        </div>
        <div class="split-divider"></div>
        <div class="split-col">
          <h3 class="split-title">细分服务排行</h3>
          <div v-if="!svcTopRows.length" class="split-none">当前范围暂无服务流量</div>
          <button
            v-for="row in svcTopRows"
            :key="row.keys[0]"
            class="svc-top-row"
            :disabled="row.kind !== 'known'"
            @click="pickServiceTop(row)"
          >
            <span class="svc-top-name" :title="svcTopLabel(row)">{{ svcTopLabel(row) }}</span>
            <span class="svc-top-bar"><i :style="{ width: Math.max(3, ((row.share || 0) / svcTopMax) * 100) + '%' }"></i></span>
            <span class="svc-top-right num">
              <span class="svc-top-pct">{{ pctText(row.share) }}</span>
              <span class="svc-top-bytes">{{ bytes(total(row)) }}</span>
            </span>
          </button>
          <span v-if="svcTopRows.length" class="field-hint" style="margin-top: 8px">点击服务可筛选后下钻</span>
        </div>
      </div>
    </section>
    <section v-else-if="showSplit && dimSlices.length" class="card card-tight">
      <div class="compact-donut">
        <h3 class="split-title">
          占比分布 · {{ sortBy === 'starts' ? '按连接数' : '按流量' }}
        </h3>
        <ShareDonut
          :items="dimSlices"
          :total-bytes="dimTotal"
          :total-label="dimTotalLabel"
          empty-text="暂无数据"
          @pick="onPickDim"
        />
      </div>
    </section>

    <!-- Breakdown List -->
    <section class="card">
      <div v-if="report" class="toolbar" style="margin-bottom: 14px">
        <div class="pills num">
          <span class="tag accent">总量 {{ bytes(total(report)) }}</span>
          <span class="tag">下载 {{ bytes(report.downlink_bytes) }}</span>
          <span class="tag">上传 {{ bytes(report.uplink_bytes) }}</span>
          <span class="tag">新建 {{ report.starts }}</span>
          <span v-if="report.gaps" class="tag warn">缺口 {{ report.gaps }}</span>
        </div>
        <div class="spacer"></div>
        <select class="select" aria-label="排行条数" v-model.number="limit">
          <option :value="10">Top 10</option>
          <option :value="20">Top 20</option>
          <option :value="50">Top 50</option>
        </select>
      </div>

      <div v-if="!report?.rows.length" class="empty">
        <h3>{{ analysisBusy ? '正在汇总…' : '暂无匹配流量记录' }}</h3>
      </div>

      <div v-else class="list breakdown-list">
        <button
          v-for="(row, idx) in report.rows"
          :key="idx"
          class="list-row clickable breakdown-row"
          :disabled="row.kind === 'other' || row.kind === 'unknown_remainder'"
          @click="drillRow(row)"
        >
          <div class="bd-top">
            <div class="bd-main">
              <div class="row-title">
                <span :class="{ mono: group1 === 'source_ip' || group1 === 'domain' || group1 === 'user_id' }">
                  {{ rowTitle(row) }}
                </span>
                <span v-for="badge in rowGeoBadges(row)" :key="badge" class="tag">{{ badge }}</span>
                <span v-for="note in rowNoteBadges(row)" :key="'note-' + note" class="tag">{{ note }}</span>
                <span v-if="row.kind === 'unknown'" class="tag">未知</span>
                <span v-if="row.partial" class="tag warn">不完整</span>
              </div>
              <div class="row-meta num">
                ↓ {{ bytes(row.downlink_bytes) }} · ↑ {{ bytes(row.uplink_bytes) }} · {{ row.starts }} 次连接
              </div>
            </div>
            <div class="bd-right num">
              <span class="bd-bytes">{{ bytes(total(row)) }}</span>
              <span class="bd-pct">{{ pctText(row.share) }}</span>
            </div>
          </div>
          <div class="bd-bar">
            <i :style="{ width: Math.max(2, row.share * 100) + '%' }"></i>
          </div>
        </button>
      </div>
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

    <div class="card">
      <div class="toolbar" style="margin-bottom: 12px">
        <select class="select" aria-label="连接节点" v-model="liveNodeFilter">
          <option value="">全部节点</option>
          <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
        </select>
        <div class="search-box">
          <Search :size="14" />
          <input v-model="liveSearch" class="input" aria-label="搜索连接" placeholder="搜索 IP、域名、用户、节点…" />
        </div>
        <div class="spacer"></div>
        <select class="select" aria-label="连接排序" v-model="liveSort">
          <option value="rate">按实时速率</option>
          <option value="bytes">按累计流量</option>
          <option value="age">按持续时间</option>
        </select>
      </div>

      <div v-if="liveErr" class="banner danger">{{ liveErr }}</div>

      <div v-if="!flatFlows.length" class="empty">
        <Activity :size="24" />
        <h3>当前没有活跃连接</h3>
        <p>节点每秒推送逻辑连接快照，新流量建立后将实时出现在这里。</p>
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
              <span v-if="geoBadgeText(f.target_geo)" class="tag">{{ geoBadgeText(f.target_geo) }}</span>
              <span class="tag">{{ f.network.toUpperCase() }}</span>
              <span v-if="f.service" class="tag accent">{{ f.service }}</span>
            </div>
            <div class="row-meta mono">
              {{ f.source_ip || '未知来源' }}{{ geoBadgeText(f.source_geo) ? ' (' + geoBadgeText(f.source_geo) + ')' : '' }} ·
              {{ f.nodeName }} · {{ f.inbound || '—' }} → {{ f.outbound || '—' }}
            </div>
          </div>
          <div class="row-right num" style="flex-direction: column; align-items: flex-end; gap: 2px">
            <span style="font-weight: 650; color: var(--down)">↓ {{ speed(f.down_bps) }}</span>
            <span class="row-meta">↑ {{ speed(f.up_bps) }} · {{ bytes(f.downlink + f.uplink) }} · {{ duration(Date.now() - f.started_ms) }}</span>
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
      <div class="kv-grid">
        <div class="kv">
          <span class="kv-k">来源 IP / 端口</span>
          <span class="kv-v mono">{{ inspected.source_ip || '未知' }}:{{ inspected.source_port }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">来源归属</span>
          <span class="kv-v">{{ geoText(inspected.source_geo) }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">目标地址</span>
          <span class="kv-v mono">{{ inspected.target_ip || '—' }}:{{ inspected.target_port }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">目标归属</span>
          <span class="kv-v">{{ geoText(inspected.target_geo) }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">入站 → 出站</span>
          <span class="kv-v mono">{{ inspected.inbound || '—' }} → {{ inspected.outbound || '—' }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">业务分类</span>
          <span class="kv-v">{{ inspected.category || '未知' }}{{ inspected.service ? ' · ' + inspected.service : '' }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">下载 / 上传（精确）</span>
          <span class="kv-v num">{{ inspected.downlink.toLocaleString() }} B / {{ inspected.uplink.toLocaleString() }} B</span>
        </div>
        <div class="kv">
          <span class="kv-k">承载关系</span>
          <span class="kv-v">{{ inspected.carrier ? 'Mux 子流 #' + inspected.carrier : '独立承载' }}</span>
        </div>
        <div class="kv" style="grid-column: 1 / -1">
          <span class="kv-k">用户标识</span>
          <span class="kv-v mono">{{ inspected.user_id || '未识别' }}</span>
        </div>
        <div class="kv">
          <span class="kv-k">建立时间</span>
          <span class="kv-v">{{ dateTime(inspected.started_ms) }}</span>
        </div>
      </div>

      <div v-if="dropMsg" class="banner ok">{{ dropMsg }}</div>

      <div class="toolbar" style="margin-top: 8px">
        <button
          v-if="!standalone && inspected.source_ip"
          class="btn btn-sm"
          @click="emit('openPolicy', { node: inspected.nodeId, kind: 'ip', subject: inspected.source_ip })"
        >
          <Shield :size="13" />来源 IP 策略
        </button>
        <button
          v-if="!standalone && inspected.user_id"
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
          <h2 class="card-title geo-title">
            <Globe :size="16" />GeoIP / ip2region / GeoSite 离线规则库
            <span v-for="b in geoBadges" :key="b.text" class="tag" :class="b.cls">{{ b.text }}</span>
          </h2>
          <p class="card-sub">
            默认来源 Loyalsoldier/geoip、lionsoul2014/ip2region（国内省市运营商 + 海外城市）与 v2ray-rules-dat · 可点「补全历史」回填缺失项
          </p>
        </div>
        <div v-if="geoip" class="toolbar">
          <template v-if="geoManagedAny">
            <button class="btn btn-sm" :disabled="geoSaving" @click="saveGeo">保存设置</button>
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

      <div class="geo-grid">
        <div class="geo-cell">
          <span class="field-label">GeoIP 网段数</span>
          <span class="geo-val num">{{ geoip?.loaded ? geoip.entries.toLocaleString() : '—' }}</span>
        </div>
        <div class="geo-cell">
          <span class="field-label">GeoIP SHA-256 前 12 位</span>
          <span class="geo-val mono">{{ geoip?.sha256 ? geoip.sha256.slice(0, 12) : '—' }}</span>
        </div>
        <div class="geo-cell">
          <span class="field-label">GeoIP 上次更新</span>
          <span class="geo-val">{{ geoip?.updated_at ? dateTime(geoip.updated_at) : '尚未更新' }}</span>
        </div>
        <div class="geo-cell">
          <span class="field-label">ip2region 分段数</span>
          <span class="geo-val num">{{ geoip?.region_loaded ? (geoip.region_entries || 0).toLocaleString() : '—' }}</span>
        </div>
        <div class="geo-cell">
          <span class="field-label">ip2region SHA-256 前 12 位</span>
          <span class="geo-val mono">{{ geoip?.region_sha256 ? geoip.region_sha256.slice(0, 12) : '—' }}</span>
        </div>
        <div class="geo-cell">
          <span class="field-label">ip2region 上次更新</span>
          <span class="geo-val">{{ geoip?.region_updated_at ? dateTime(geoip.region_updated_at) : '尚未更新' }}</span>
        </div>
        <div class="geo-cell">
          <span class="field-label">GeoSite 域名数</span>
          <span class="geo-val num">{{ geoip?.geosite_loaded ? (geoip.geosite_entries || 0).toLocaleString() : '—' }}</span>
        </div>
        <div class="geo-cell">
          <span class="field-label">GeoSite SHA-256 前 12 位</span>
          <span class="geo-val mono">{{ geoip?.geosite_sha256 ? geoip.geosite_sha256.slice(0, 12) : '—' }}</span>
        </div>
        <div class="geo-cell">
          <span class="field-label">GeoSite 上次更新</span>
          <span class="geo-val">{{ geoip?.geosite_updated_at ? dateTime(geoip.geosite_updated_at) : '尚未更新' }}</span>
        </div>
        <div class="geo-cell">
          <span class="field-label">上次检查</span>
          <span class="geo-val">{{ geoip?.last_checked_at ? dateTime(geoip.last_checked_at) : '尚未检查' }}</span>
        </div>
      </div>

      <div v-if="geoManagedAny" class="geo-form">
        <label class="field geo-check">
          <span class="field-label">后台自动更新</span>
          <span class="geo-check-row">
            <input v-model="geoAuto" type="checkbox" />
            <span>启用后台自动更新</span>
          </span>
        </label>
        <label class="field">
          <span class="field-label">更新周期</span>
          <select v-model.number="geoInterval" class="select" aria-label="更新周期">
            <option :value="24">24（每天）</option>
            <option :value="72">72（每 3 天）</option>
            <option :value="168">168（每周，推荐）</option>
            <option :value="336">336（每两周）</option>
            <option :value="720">720（每 30 天）</option>
          </select>
        </label>
        <label class="field geo-span">
          <span class="field-label">GeoIP 数据源 URL</span>
          <input
            v-model.trim="geoUrl"
            class="input mono"
            placeholder="https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip.dat"
            aria-label="GeoIP 数据源 URL"
          />
          <span class="field-hint">支持留空恢复默认，或填写 HTTPS 加速镜像；更新时自动校验 .sha256sum</span>
        </label>
        <label class="field geo-span">
          <span class="field-label">ip2region 省市运营商库 URL</span>
          <input
            v-model.trim="regionUrl"
            class="input mono"
            :disabled="geoip?.region_mode !== 'managed'"
            placeholder="https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb"
            aria-label="ip2region 省市运营商库 URL"
          />
          <span class="field-hint">
            {{ geoip?.region_mode === 'managed' ? 'lionsoul2014/ip2region v4 库（中国省市运营商 + 海外城市）· 支持留空恢复默认或填写 HTTPS .xdb 镜像' : 'ip2region 为本地挂载模式，在线更新已停用' }}
          </span>
        </label>
        <label class="field geo-span">
          <span class="field-label">GeoSite 数据源 URL</span>
          <input
            v-model.trim="geositeUrl"
            class="input mono"
            :disabled="geoip?.geosite_mode !== 'managed'"
            placeholder="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
            aria-label="GeoSite 数据源 URL"
          />
          <span class="field-hint">
            {{ geoip?.geosite_mode === 'managed' ? 'Loyalsoldier/v2ray-rules-dat 域名分类库 · 支持留空恢复默认或填写加速镜像' : 'GeoSite 为本地挂载模式，在线更新已停用' }}
          </span>
        </label>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title"><SlidersHorizontal :size="16" />业务分类规则</h2>
          <p class="card-sub">
            按优先级匹配 · 仅影响新入账流量 · GeoSite {{ hasGeosite ? '已加载' : '未挂载' }} · 归属库 {{ hasGeo ? '已加载' : '未挂载' }}
          </p>
        </div>
        <div class="toolbar">
          <button class="btn btn-sm" @click="addRule"><Plus :size="14" />新增规则</button>
          <button class="btn-primary btn-sm" :disabled="rulesBusy" @click="saveRules">保存并加载</button>
        </div>
      </div>

      <div v-if="rulesErr" class="banner danger" style="margin-bottom: 12px">{{ rulesErr }}</div>
      <div v-if="rulesNotice" class="banner ok" style="margin-bottom: 12px">{{ rulesNotice }}</div>

      <div class="list">
        <div v-for="(r, idx) in rules" :key="idx" class="rule-row">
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
          <button class="btn-icon" aria-label="删除规则" @click="rules.splice(idx, 1)"><Trash2 :size="14" /></button>
        </div>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">分层数据保留</h2>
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
          <span class="field-label">分钟明细（天）</span>
          <input v-model.number="retention.minute_days" type="number" min="1" max="365" class="input num" />
        </label>
        <label class="field">
          <span class="field-label">小时汇总（天）</span>
          <input v-model.number="retention.hour_days" type="number" min="1" max="3650" class="input num" />
        </label>
        <label class="field">
          <span class="field-label">批次去重回执（天）</span>
          <input v-model.number="retention.receipt_days" type="number" min="1" max="365" class="input num" />
        </label>
      </div>
    </section>
  </template>
</template>

<style scoped>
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
.breakdown-row .row-title,
.flow-row .row-title {
  flex-wrap: wrap;
  white-space: normal;
}
.breakdown-row .row-title > span:first-child,
.flow-row .row-title > span:first-child {
  overflow-wrap: anywhere;
}

/* ---- 占比分布卡片 ---- */
.split-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.1fr) auto minmax(0, 1fr);
  gap: 20px;
  align-items: start;
  min-width: 0;
}
.split-col {
  min-width: 0;
  display: flex;
  flex-direction: column;
}
.split-divider {
  width: 1px;
  align-self: stretch;
  background: var(--border);
}
.split-title {
  margin: 0 0 12px;
  font-size: 12px;
  font-weight: 600;
  color: var(--muted);
  letter-spacing: 0.01em;
}
.split-none {
  font-size: 12.5px;
  color: var(--muted);
  padding: 6px 0;
}
.svc-top-row {
  display: grid;
  grid-template-columns: minmax(58px, 30%) minmax(0, 1fr) auto;
  align-items: center;
  gap: 10px;
  width: 100%;
  min-width: 0;
  padding: 6px 4px;
  border-radius: 8px;
  text-align: left;
  transition: background 0.12s ease;
}
.svc-top-row:hover:not(:disabled) {
  background: var(--surface-2);
}
.svc-top-name {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 12.5px;
  font-weight: 550;
  color: var(--ink-2);
}
.svc-top-bar {
  display: block;
  height: 7px;
  border-radius: 999px;
  background: var(--bg-soft, rgba(148, 163, 184, 0.18));
  overflow: hidden;
  min-width: 0;
}
.svc-top-bar i {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--accent, #5b7ce6), #47a3c7);
  transition: width 0.3s ease;
}
.svc-top-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: none;
  font-variant-numeric: tabular-nums;
}
.svc-top-pct {
  font-size: 12px;
  font-weight: 600;
  color: var(--ink-2);
  white-space: nowrap;
  min-width: 34px;
  text-align: right;
}
.svc-top-bytes {
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
}
.compact-donut {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 4px;
  min-width: 0;
}
.compact-donut .split-title {
  margin-bottom: 4px;
}

/* ---- 排行卡片行：两段式（标题/数值 + 全宽细进度条） ---- */
.breakdown-list {
  gap: 8px;
}
.list-row.breakdown-row {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 8px;
  padding: 11px 12px 11px;
  border: 1px solid var(--border);
  border-radius: 12px;
  border-bottom: 1px solid var(--border);
  transition: background 0.12s ease, border-color 0.12s ease;
}
.list-row.breakdown-row:hover:not(:disabled) {
  background: var(--surface-2);
  border-color: var(--border-strong);
}
.bd-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  min-width: 0;
  width: 100%;
}
.bd-main {
  min-width: 0;
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.bd-right {
  display: flex;
  align-items: baseline;
  gap: 8px;
  flex: none;
  min-width: 0;
  text-align: right;
}
.bd-bytes {
  font-weight: 650;
  font-size: 13px;
  white-space: nowrap;
  color: var(--ink);
}
.bd-pct {
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
  min-width: 36px;
  text-align: right;
  font-variant-numeric: tabular-nums;
}
.bd-bar {
  width: 100%;
  height: 6px;
  border-radius: 999px;
  background: var(--bg-soft, rgba(148, 163, 184, 0.18));
  overflow: hidden;
}
.bd-bar i {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--accent, #5b7ce6), #47a3c7);
  transition: width 0.3s ease;
}
@media (max-width: 820px) {
  .split-grid {
    grid-template-columns: minmax(0, 1fr);
    gap: 14px;
  }
  .split-divider {
    width: 100%;
    height: 1px;
  }
}
.geo-title {
  flex-wrap: wrap;
  min-width: 0;
  row-gap: 4px;
}
.geo-title .tag,
.breakdown-row .tag,
.flow-row .tag {
  max-width: 100%;
  white-space: normal;
  overflow-wrap: anywhere;
}
.geo-head .card-sub {
  overflow-wrap: anywhere;
}
.geo-break {
  word-break: break-word;
}
.geo-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}
.geo-cell {
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
  max-width: 100%;
}
.geo-val {
  font-size: 13px;
  font-weight: 550;
  min-width: 0;
  max-width: 100%;
  overflow-wrap: anywhere;
}
.geo-form {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 12px;
  margin-top: 14px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
}
.geo-span {
  grid-column: 1 / -1;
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
  .geo-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
@media (max-width: 560px) {
  .geo-grid,
  .geo-form {
    grid-template-columns: minmax(0, 1fr);
  }
  .geo-span {
    grid-column: auto;
  }
}
@media (max-width: 780px) {
  .rule-row {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .ret-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
