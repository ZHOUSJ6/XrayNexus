import { ref, watch, type Ref } from 'vue'
import { api, ApiError, bytes, total, type AnalysisReport, type AnalysisRow, type Usage } from './api'

export const METRICS = { total: '总流量', down: '下载', up: '上传', starts: '新建连接' }

const DRILL_NEXT: Record<string, string> = {
  category: 'service',
  service: 'domain',
  domain: 'source_ip',
  source_ip: 'domain',
  identity: 'source_ip',
  user_id: 'source_ip',
  inbound: 'source_ip',
  outbound: 'category',
  node: 'source_ip',
  target_ip: 'source_ip',
  target_country: 'target_region',
  target_region: 'target_isp',
  target_isp: 'target_ip',
  target_asn: 'target_ip',
  asn: 'source_ip',
  country: 'region',
  region: 'isp',
  isp: 'source_ip',
}

// 与后端 share 的分母保持一致，包括按上传、下载或新建连接排序的情况。
export function metricValue(row: Usage & { starts: number }, metric: string) {
  switch (metric) {
    case 'up': return row.uplink_bytes
    case 'down': return row.downlink_bytes
    case 'starts': return row.starts
    default: return total(row)
  }
}

export function metricText(row: Usage & { starts: number }, metric: string) {
  return metric === 'starts' ? row.starts.toLocaleString() : bytes(metricValue(row, metric))
}

// 同一 IP 或域名可能有多个用户。让服务端按用户分组，确保排行、占比和导出使用同一份用量。
export function rankingGroups(primary: string, secondary = '', details = false) {
  const groups = [primary, secondary].filter(Boolean)
  if ((details || groups.includes('source_ip') || groups.includes('domain')) && !groups.includes('user_id')) {
    groups.push('user_id')
  }
  return groups
}

export function remainderTitle(row: AnalysisRow) {
  return row.kind === 'unknown_remainder' ? `其余 ${row.remaining} 个未知项` : `其余 ${row.remaining} 项`
}

// Pin the original report window when a rolling period crosses a minute or midnight.
export function rankingPageQuery(report: AnalysisReport, offset: number, limit: number) {
  const q = new URLSearchParams({
    group: report.group.join(','), sort: report.metric, tz: report.timezone,
    period: 'custom', start: report.start, end: report.end,
    offset: String(offset), limit: String(limit),
  })
  if (report.search) q.set('q', report.search)
  for (const [key, value] of Object.entries(report.filters)) q.set('f.' + key, value)
  return q.toString()
}

export function drillTarget(columns: string[], row: AnalysisRow, previous: Record<string, string> = {}) {
  const filters = { ...previous }
  let node: string | undefined
  columns.forEach((column, i) => {
    if (column === 'node') node = row.keys[i]
    else if (row.keys[i] !== undefined) filters[column] = row.keys[i]
  })
  const group = columns.map((col) => DRILL_NEXT[col] || 'category').find((dim) => !(dim in filters))
  return { node, filters, group }
}

export function useTrafficRanking(queryString: Ref<string>, tick: () => string, expired: () => void) {
  const report = ref<AnalysisReport>()
  const analysisBusy = ref(false)
  const analysisErr = ref('')

  watch([queryString, tick], async ([query], [prev], onCleanup) => {
    if (query !== prev) {
      report.value = undefined
      analysisErr.value = ''
    }
    if (!query) {
      analysisBusy.value = false
      return
    }
    let current = true
    onCleanup(() => { current = false })
    analysisBusy.value = true
    try {
      const result = await api<AnalysisReport>('analysis?' + query)
      if (!current) return
      report.value = result
      analysisErr.value = ''
    } catch (e) {
      if (!current) return
      if (e instanceof ApiError && e.status === 401) expired()
      else analysisErr.value = (e as Error).message
    } finally {
      if (current) analysisBusy.value = false
    }
  }, { immediate: true })

  return { report, analysisBusy, analysisErr }
}
