export interface Usage {
  uplink_bytes: number
  downlink_bytes: number
}

export type NodeRole = 'unknown' | 'entry' | 'relay'

export interface NodeInfo extends Usage {
  id: string
  name: string
  created_at: string
  last_seen: string | null
  active_connections: number
  online: boolean
  revoked: boolean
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
  direction: 'rx' | 'tx' | 'both'
  timezone: string
  reset_day: number
  cycle_days: number
  anchor: string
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
}

export interface AnalysisRow extends Usage {
  keys: string[]
  kind: 'known' | 'unknown' | 'other' | 'unknown_remainder'
  starts: number
  partial: boolean
  first_at: string
  last_at: string
  share: number
}

export interface AnalysisReport extends Usage {
  precision: string
  group: string[]
  start: string
  end: string
  metric: string
  limit: number
  filters: Record<string, string>
  search: string
  starts: number
  gaps: number
  rows: AnalysisRow[]
  geo?: Record<string, GeoInfo>
  ip_notes?: Record<string, string>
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
export type RangeHandoff = { node?: string; start?: string; end?: string; group?: string; note?: string; filters?: Record<string, string> }

export const roleLabel: Record<string, string> = {
  entry: '入口',
  relay: '中转',
  unknown: '未设定',
}

export const actionLabel: Record<string, string> = {
  disconnect: '断开连接',
  plan: '调整套餐',
  policy: '准入策略',
  reset_usage: '重置用量',
  create: '新建节点',
  enroll: '一键接入',
  rotate: '重置令牌',
  revoke: '撤销令牌',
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

export async function api<T>(path: string, body?: object, token?: string, version?: number): Promise<T> {
  const headers: Record<string, string> = { 'X-Nexus-Request': 'console' }
  if (version !== undefined) headers['If-Match'] = '"' + version + '"'
  if (body) headers['Content-Type'] = 'application/json'
  if (token) headers.Authorization = 'Bearer ' + token
  const res = await fetch('/api/v1/' + path, {
    method: body ? 'POST' : 'GET',
    headers,
    credentials: token ? 'omit' : 'same-origin',
    body: body ? JSON.stringify(body) : undefined,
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

/** 拆分字节数为 { value, unit }，与 bytes() 保持同一 1000 进制口径，供环形图中心两行排版。 */
export function bytesParts(n: number): { value: string; unit: string } {
  if (n == null || !Number.isFinite(n)) return { value: '—', unit: '' }
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let v = Math.abs(n)
  let i = 0
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000
    i++
  }
  const s = v.toLocaleString('zh-CN', { maximumFractionDigits: i ? 2 : 0 })
  return { value: (n < 0 ? '-' : '') + s, unit: units[i] }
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
