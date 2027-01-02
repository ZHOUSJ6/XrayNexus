export interface Usage {
  uplink_bytes: number
  downlink_bytes: number
}

export type NodeRole = 'unknown' | 'entry' | 'relay'

export interface NodeInfo extends Usage {
  id: string
  name: string
  public_host?: string
  created_at: string
  last_seen: string | null
  active_connections: number
  online: boolean
  revoked: boolean
  deleted?: boolean
  role: NodeRole
  entry_bytes: number
  relay_bytes: number
}

export interface EnrolledNodeInfo {
  id: string
  name: string
  online: boolean
  enrolled_at: string
}

export interface EnrollmentItem {
  id: string
  label: string
  role: NodeRole
  max_uses: number
  used: number
  active: boolean
  expires_at: string
  created_at: string
  nodes: EnrolledNodeInfo[]
}

export interface EnrollmentList {
  repo: string
  ref: string
  items: EnrollmentItem[]
}

export interface EnrollmentCreated {
  id: string
  token: string
  label: string
  role: NodeRole
  max_uses: number
  used: number
  expires_at: string
  created_at: string
  repo: string
  ref: string
}

export interface Point extends Usage {
  at: string
  reported: boolean
}

export interface OperationItem {
  at: string
  node: string
  action: string
  revision?: number
  flow_id?: number
  outcome?: string
}

export interface Overview {
  now: string
  version: string
  mode?: string
  nodes: NodeInfo[]
  deleted_nodes?: NodeInfo[]
  operations: OperationItem[]
  series: Point[]
}

export interface GeoInfo {
  country: string
  region: string
  isp: string
  asn: string
}

export interface LiveFlow {
  id: number
  started_ms: number
  ended_ms?: number
  network: string
  source_ip: string
  source_port: number
  user_id: string
  user_label?: string
  inbound: string
  outbound: string
  domain: string
  target_ip: string
  target_port: number
  carrier?: number
  uplink: number
  downlink: number
  up_bps: number
  down_bps: number
  category: string
  service: string
  can_disconnect?: boolean
  cancelled?: boolean
  partial?: boolean
  source_geo: GeoInfo
  target_geo: GeoInfo
}

export interface LiveNode {
  id: string
  name: string
  observed_at: string
  epoch: string
  fresh: boolean
  flows: LiveFlow[]
}

export interface ProbeStatus {
  tag: string
  ok: boolean
  at_ms: number
  latency_ms: number
}

export interface BillingPlan {
  quota: number
  cost: number
  currency: string
  direction: 'both'
  timezone: string
  reset_day: number
  cycle_days: number
  anchor: string
  baseline_bytes?: number
  baseline_at?: string
}

export interface BillingForecast {
  start: string
  end: string
  used: number
  remaining: number
  overage: number
  percent: number
  threshold: number
  partial: boolean
  baseline_bytes?: number
  baseline_at?: string
  daily_average: number | null
  predicted: number | null
  daily_budget: number | null
  seasonal_predicted: number | null
  previous: null | {
    start: string
    end: string
    used: number
    coverage: boolean
  }
}

export interface HostHistoryDay {
  date: string
  rx: number
  tx: number
}

export interface HostExternalHistory {
  source: string
  updated_at_ms?: number
  month_bytes?: number
  days?: HostHistoryDay[]
}

export interface HistoryHint {
  source: 'vnstat' | 'boot' | string
  bytes: number
  at: string
  in_window: boolean
  covered_days?: number
  from_month?: boolean
  boot_at?: string
}

export interface HostResource {
  id: string
  name: string
  stale: boolean
  today: number
  month: number
  rx: number
  tx: number
  first_at: string | null
  sample: null | {
    device: string
    at_ms: number
    memory_total: number
    memory_available: number
    disk_total: number
    disk_available: number
    uptime: number
    load1: number
    rx: number
    tx: number
    probes?: ProbeStatus[]
    history?: HostExternalHistory
  }
  diff: null | {
    cpu: number | null
    rx: number
    tx: number
    seconds: number
    gap?: string
  }
  plan: BillingPlan | null
  forecast: BillingForecast | null
  history_hints?: HistoryHint[]
}

export interface AnalysisRow extends Usage {
  keys: string[]
  kind: 'known' | 'unknown' | 'other' | 'unknown_remainder'
  remaining?: number
  starts: number
  partial: boolean
  first_at: string
  last_at: string
  share: number
}

export interface AnalysisReport extends Usage {
  precision: string
  timezone: string
  group: string[]
  start: string
  end: string
  metric: 'total' | 'up' | 'down' | 'starts'
  limit: number
  filters: Record<string, string>
  search: string
  starts: number
  gaps: number
  rows: AnalysisRow[]
  geo?: Record<string, GeoInfo>
  ip_notes?: Record<string, string>
  user_labels?: Record<string, string>
}

export interface UserBindingInfo {
  node_id: string
  node_name: string
  inbound_tag: string
  protocol: string
  pseudonym: string
  synced_revision: number
}

export interface UnifiedUser {
  id: string
  name: string
  email: string
  note: string
  tags: string
  enabled: boolean
  quota: number
  expiry: number
  reset_days: number
  last_reset_at: string | null
  max_ips: number
  max_connections: number
  used: number
  uplink: number
  downlink: number
  flow: string
  has_uuid: boolean
  has_password: boolean
  created_at: string
  bindings: UserBindingInfo[]
  subscription_count: number
}

export interface NodeInboundOption {
  node_id: string
  node_name: string
  public_host: string
  applied: number | null
  latest: number
  inbounds: {
    index: number
    tag: string
    protocol: string
    port: number
    network: string
    security: string
  }[]
}

export interface SubTarget {
  client_ref?: string
  node_id: string
  node_name?: string
  inbound_tag: string
  client_email?: string
  client_index?: number
  host_override?: string
}

export interface SubOptions {
  default_target: 'auto' | 'base64' | 'links' | 'clash' | 'singbox' | 'xray'
  include: string
  exclude: string
  emoji: boolean
  udp: boolean
  fingerprint: string
  sort: 'default' | 'name'
  update_interval: number
  allow_portal: boolean
}

export interface DynamicSubItem {
  id: string
  name: string
  user_id: string
  user_name: string
  targets: SubTarget[]
  options: SubOptions
  expires_at: string | null
  active: boolean
  node_count: number
  created_at: string
}

export interface AvailableClientOption {
  client_ref: string
  node_id: string
  node_name: string
  public_host: string
  applied: number | null
  inbound_index: number
  inbound_tag: string
  protocol: string
  port: number
  network: string
  security: string
  client_index: number
  email: string
}

export interface SkipWarning {
  node?: string
  inbound?: string
  client?: string
  target?: string
  reason: string
}

export interface ManagedState {
  enrolled: boolean
  state: string
  version: string
  applied: number | null
  last_seen: string | null
  pending: string | null
  result: string | null
  action: string | null
}

export interface ConfigDoc {
  revision: number
  text: string
  document: Record<string, unknown>
  summary: { inbounds: number; outbounds: number; clients: number; rules: number }
}

export interface BackfillResult {
  scanned: number
  updated: number
  geo_filled: number
  category_filled: number
  error?: string
  finished_at?: string | null
}

export interface GeoIPStatus {
  mode: 'local' | 'managed'
  loaded: boolean
  format: string
  entries: number
  sha256: string
  auto_update: boolean
  interval_hours: number
  source_url: string
  updated_at: string | null
  last_checked_at: string | null
  last_error: string
  updating: boolean
  backfilling: boolean
  last_backfill?: BackfillResult | null
  env_disabled: boolean
  geosite_mode: 'local' | 'managed'
  geosite_loaded: boolean
  geosite_entries: number
  geosite_sha256: string
  geosite_url: string
  geosite_updated_at: string | null
  region_mode?: 'local' | 'managed'
  region_loaded?: boolean
  region_entries?: number
  region_sha256?: string
  region_url?: string
  region_updated_at?: string | null
}

export type Edit = { op: 'add' | 'set' | 'remove'; path: string[]; value?: unknown }
export type SubjectLink = { node: string; kind: 'user' | 'ip'; subject: string }
export type RangeHandoff = {
  node?: string
  period?: 'today' | '24h' | '7d' | '30d' | 'month'
  start?: string
  end?: string
  group?: string
  note?: string
  filters?: Record<string, string>
}

export const roleLabel: Record<string, string> = {
  entry: '入口',
  relay: '中转',
  unknown: '未设定',
}

export interface InboundExportMeta {
  port_hopping?: string
  hop_interval?: number
  sni?: string
  insecure?: boolean
  pin_sha256?: string
  spki_sha256?: string
  up_mbps?: number
  down_mbps?: number
}

export const actionLabel: Record<string, string> = {
  inbound_meta: '入站导出设置',
  disconnect: '断开连接',
  plan: '调整套餐',
  policy: '准入策略',
  reset_usage: '重置用量',
  create: '新建节点',
  enroll: '一键接入',
  rotate: '重置令牌',
  revoke: '撤销令牌',
  delete: '删除节点',
  control_key: '托管令牌',
  config: '保存配置',
  subscribe: '签发订阅',
  rotate_subscription: '重置订阅',
  revoke_subscription: '撤销订阅',
  apply: '应用配置',
  start: '启动核心',
  stop: '停止核心',
  restart: '重启核心',
  role: '节点角色',
  identity: '身份别名',
  host: '对外地址',
  user: '用户管理',
  user_sync: '同步用户',
  dynamic_subscribe: '签发动态订阅',
  rotate_dynamic_subscription: '轮换动态订阅',
  revoke_dynamic_subscription: '撤销动态订阅',
  sub_template: '订阅模板',
}

export const outcomeLabel: Record<string, string> = {
  pending: '等待节点',
  queued: '排队中',
  confirmed: '已确认',
  ended: '已结束',
  expired: '已超时',
  interrupted: '已中断',
  invalid: '校验失败',
  start_failed: '启动失败',
  rolled_back: '已回滚',
  rollback_failed: '回滚失败',
}

export const alertKindLabel: Record<string, string> = {
  cpu: 'CPU 偏高',
  memory: '内存偏高',
  disk: '磁盘偏高',
  connections: '单 IP 连接异常',
  ips: '单用户多 IP',
  ip_bytes: '单 IP 流量异常',
  user_bytes: '单用户流量异常',
  offline: '节点离线',
  core: '核心异常',
  gap: '采集缺口',
  outbound: '出站不可达',
  certificate: '证书即将到期',
  quota_70: '套餐用量 ≥ 70%',
  quota_90: '套餐用量 ≥ 90%',
  quota_100: '套餐已用尽',
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
}

export async function api<T>(path: string, body?: object | null, token?: string, version?: number): Promise<T> {
  const headers: Record<string, string> = { 'X-Nexus-Request': 'console' }
  if (version !== undefined) headers['If-Match'] = '"' + version + '"'
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (token) headers.Authorization = 'Bearer ' + token
  const res = await fetch('/api/v1/' + path, {
    method: body !== undefined ? 'POST' : 'GET',
    headers,
    credentials: token ? 'omit' : 'same-origin',
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(12000),
  }).catch(() => {
    throw new ApiError(0, '无法连接管理服务，请稍后重试')
  })
  if (res.status === 204) return undefined as T
  const data = await res.json().catch(() => {
    throw new ApiError(res.status, '管理服务响应异常')
  })
  if (!res.ok) throw new ApiError(res.status, data.error || '操作失败')
  return data
}

export async function generateCredential(protocol: string, method: string): Promise<string> {
  let kind = 'password'
  if (protocol === 'vless' || protocol === 'vmess') kind = 'uuid'
  else if (protocol === 'shadowsocks' && method.startsWith('2022-')) {
    kind = method.includes('256') ? 'ss2022_256' : 'ss2022_128'
  }
  const res = await api<{ uuid?: string; password?: string }>('keygen', { kind })
  return res.uuid || res.password || ''
}

/** 仅用于显示。搜索、筛选和策略操作始终使用原始标识。 */
export function displayUser(id: string, label?: string): string {
  const name = label?.trim()
  if (name && name !== id) return name
  if (!id) return '未识别'
  return id.length > 10 ? `${id.slice(0, 4)}…${id.slice(-4)}` : id
}

export function bytes(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let v = Math.abs(n)
  let i = 0
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000
    i++
  }
  const s = v.toLocaleString('zh-CN', { maximumFractionDigits: i ? 2 : 0 })
  return (n < 0 ? '-' : '') + s + ' ' + units[i]
}

export function speed(bps: number | null | undefined): string {
  if (bps == null || !Number.isFinite(bps)) return '—'
  return bytes(bps) + '/s'
}

export function total(u: Usage): number {
  return (u.uplink_bytes || 0) + (u.downlink_bytes || 0)
}

export function dateTime(s: string | number | null | undefined): string {
  if (!s) return '—'
  return new Date(s).toLocaleString('zh-CN', { hour12: false })
}

export function shortTime(s: string | number | null | undefined): string {
  if (!s) return '—'
  return new Date(s).toLocaleTimeString('zh-CN', { hour12: false })
}

export function ago(ts: string | null | undefined, nowStr?: string): string {
  if (!ts) return '未上报'
  const ref = nowStr ? Date.parse(nowStr) : Date.now()
  const sec = Math.max(0, Math.floor((ref - Date.parse(ts)) / 1000))
  if (sec < 5) return '刚刚'
  if (sec < 60) return `${sec} 秒前`
  if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前`
  if (sec < 86400) return `${Math.floor(sec / 3600)} 小时前`
  return `${Math.floor(sec / 86400)} 天前`
}

export function duration(ms: number): string {
  const sec = Math.max(0, Math.floor(ms / 1000))
  if (sec < 60) return `${sec}s`
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`
  return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`
}

let regionNames: Intl.DisplayNames | undefined
try {
  regionNames = new Intl.DisplayNames(['zh-CN'], { type: 'region' })
} catch {
  regionNames = undefined
}

const SHORT_REGION_NAMES: Record<string, string> = {
  PRIVATE: '内网',
  HK: '香港',
  MO: '澳门',
  TW: '台湾',
}

export function countryName(code: string): string {
  if (!code) return ''
  const upper = code.toUpperCase()
  if (SHORT_REGION_NAMES[upper]) return SHORT_REGION_NAMES[upper]
  if (/^[A-Z]{2}$/.test(upper)) {
    try {
      return regionNames?.of(upper) || upper
    } catch {
      return upper
    }
  }
  return code
}

export function geoBadgeText(g?: GeoInfo): string {
  if (!g) return ''
  const code = (g.country || '').toUpperCase()
  const parts: string[] = []
  // 中国大陆有具体省市时直接展示「省市 · 运营商」（如「上海 · 电信」「江苏 南京 · 电信」），不重复「中国 · 」前缀。
  const raw = code === 'CN' && g.region ? [g.region, g.isp] : [countryName(g.country), g.region, g.isp]
  for (const part of raw) {
    if (part && !parts.includes(part)) parts.push(part)
  }
  return parts.join(' · ')
}

export function geoText(g?: GeoInfo): string {
  return geoBadgeText(g) || '未知'
}

export function isSecretKey(key: string): boolean {
  return /pass|secret|private|token|key|uuid|seed|shortid/i.test(key) || key === 'id'
}

export function isUnsafeNumber(v: unknown): boolean {
  return typeof v === 'number' && (!Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v)))
}

// ==================== 浏览器本地时区辅助 ====================
const pad2 = (n: number) => String(n).padStart(2, '0')

export function browserTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
  } catch {
    return 'UTC'
  }
}

// Short human label such as "UTC+8", "UTC-5", "UTC+5:30", or "UTC".
export function browserTimeZoneLabel(): string {
  const off = -new Date().getTimezoneOffset()
  if (off === 0) return 'UTC'
  const sign = off > 0 ? '+' : '-'
  const abs = Math.abs(off)
  const h = Math.floor(abs / 60)
  const m = abs % 60
  return m ? `UTC${sign}${h}:${pad2(m)}` : `UTC${sign}${h}`
}

// Formats a timestamp for <input type="datetime-local"> (YYYY-MM-DDTHH:mm) in browser local time.
export function toLocalInput(v: number | string): string {
  const d = typeof v === 'number' ? new Date(v) : new Date(v)
  if (Number.isNaN(d.getTime())) return ''
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`
}

// Formats a timestamp for <input type="date"> (YYYY-MM-DD) in browser local time.
export function toLocalDateInput(v: number | string): string {
  const d = typeof v === 'number' ? new Date(v) : new Date(v)
  if (Number.isNaN(d.getTime())) return ''
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`
}

// Parses a <input type="datetime-local"> value (YYYY-MM-DDTHH:mm) in browser local time
// and returns RFC3339 UTC (YYYY-MM-DDTHH:mm:00Z) for backend analysis queries.
export function fromLocalInputToISO(localVal: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(localVal.trim())
  if (!m) return ''
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), 0, 0)
  if (Number.isNaN(d.getTime())) return ''
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z')
}

// Parses a <input type="date"> value (YYYY-MM-DD) as 23:59:59 browser local time -> unix seconds.
export function parseLocalDateEndUnix(dateVal: string): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateVal.trim())
  if (!m) return 0
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59, 0)
  return Number.isNaN(d.getTime()) ? 0 : Math.floor(d.getTime() / 1000)
}

// Returns the start ms of the next local calendar day (DST-safe).
export function nextLocalDayStart(ms: number): number {
  const d = new Date(ms)
  return new Date(d.getFullYear(), d.getMonth(), d.getDate() + 1, 0, 0, 0, 0).getTime()
}

// Bucket key matching backend `to_char(bucket AT TIME ZONE tz, ...)` for hour/day grouping.
export function localBucketKey(d: Date, hourly: boolean): string {
  const date = `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`
  return hourly ? `${date} ${pad2(d.getHours())}:00` : date
}

// X-axis label in browser local time: HH:MM (hourly) or MM/DD (daily).
export function formatAxisLabel(iso: string, hourly: boolean): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return hourly ? iso.slice(11, 16) : iso.slice(5, 10).replace('-', '/')
  return hourly ? `${pad2(d.getHours())}:${pad2(d.getMinutes())}` : `${pad2(d.getMonth() + 1)}/${pad2(d.getDate())}`
}

// Tooltip heading in browser local time: MM/DD HH:MM (hourly) or YYYY-MM-DD (daily).
export function formatTooltipTime(iso: string, hourly: boolean): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return hourly
    ? `${pad2(d.getMonth() + 1)}/${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`
    : `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`
}
