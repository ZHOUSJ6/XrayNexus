import type { HistoryHint, HostResource } from './api'

export interface DraftCycle {
  mode: 'monthly' | 'fixed'
  resetDay: number
  cycleDays: number
  anchor: string
  timezone: string
}

function partsInZone(ms: number, tz: string): { year: number; month: number; day: number } | null {
  try {
    const parts = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }).formatToParts(new Date(ms))
    const year = Number(parts.find((p) => p.type === 'year')?.value)
    const month = Number(parts.find((p) => p.type === 'month')?.value)
    const day = Number(parts.find((p) => p.type === 'day')?.value)
    if (!Number.isFinite(year) || !Number.isFinite(month) || !Number.isFinite(day)) return null
    return { year, month, day }
  } catch {
    return null
  }
}

const pad2 = (n: number) => String(n).padStart(2, '0')
const fmtDate = (y: number, m: number, d: number) => `${String(y).padStart(4, '0')}-${pad2(m)}-${pad2(d)}`

function daysInMonth(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate()
}

function addCalendarDays(year: number, month: number, day: number, delta: number) {
  const dt = new Date(Date.UTC(year, month - 1, day + delta))
  return { year: dt.getUTCFullYear(), month: dt.getUTCMonth() + 1, day: dt.getUTCDate() }
}

function draftWindowDates(cycle: DraftCycle, nowMs: number): { startDate: string; endDate: string } | null {
  const cur = partsInZone(nowMs, cycle.timezone || 'UTC')
  if (!cur) return null
  if (cycle.mode === 'fixed') {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(cycle.anchor.trim())
    const days = Math.floor(cycle.cycleDays)
    if (!m || !Number.isFinite(days) || days < 1 || days > 366) return null
    const originDay = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])) / 86400_000
    const curDay = Date.UTC(cur.year, cur.month - 1, cur.day) / 86400_000
    const elapsed = Math.floor(curDay - originDay)
    const offset = ((elapsed % days) + days) % days
    const start = addCalendarDays(cur.year, cur.month, cur.day, -offset)
    const end = addCalendarDays(start.year, start.month, start.day, days)
    return { startDate: fmtDate(start.year, start.month, start.day), endDate: fmtDate(end.year, end.month, end.day) }
  }
  const reset = Math.floor(cycle.resetDay)
  if (!Number.isFinite(reset) || reset < 1 || reset > 31) return null
  const resetFor = (y: number, m: number) => {
    const dt = new Date(Date.UTC(y, m - 1, 1))
    const yr = dt.getUTCFullYear()
    const mo = dt.getUTCMonth() + 1
    return { year: yr, month: mo, day: Math.min(reset, daysInMonth(yr, mo)) }
  }
  let m = cur.month
  const thisReset = resetFor(cur.year, m)
  if (cur.day < thisReset.day) m--
  const start = resetFor(cur.year, m)
  const end = resetFor(cur.year, m + 1)
  return { startDate: fmtDate(start.year, start.month, start.day), endDate: fmtDate(end.year, end.month, end.day) }
}

/** Computes live bidirectional history hints (vnstat + kernel boot) for the edited cycle. */
export function computeHistoryHints(host: HostResource | undefined, cycle: DraftCycle, nowMs: number): HistoryHint[] {
  if (!host?.sample) return host?.history_hints || []
  const range = draftWindowDates(cycle, nowMs)
  if (!range) return host.history_hints || []

  const tz = cycle.timezone || 'UTC'
  const sample = host.sample
  const hints: HistoryHint[] = []
  const todayParts = partsInZone(nowMs, tz)
  const todayDate = todayParts ? fmtDate(todayParts.year, todayParts.month, todayParts.day) : range.endDate
  const curMonthStart = todayParts ? fmtDate(todayParts.year, todayParts.month, 1) : ''

  if (sample.history?.source === 'vnstat') {
    const updatedMs = sample.history.updated_at_ms || sample.at_ms
    const upParts = partsInZone(updatedMs, tz)
    const upDate = upParts ? fmtDate(upParts.year, upParts.month, upParts.day) : todayDate
    const endInclusive = [upDate, todayDate].sort()[0]
    let sum = 0
    let covered = 0
    for (const d of sample.history.days || []) {
      if (d.date >= range.startDate && d.date < range.endDate && d.date <= endInclusive) {
        sum += (d.rx || 0) + (d.tx || 0)
        covered++
      }
    }
    let fromMonth = false
    if (curMonthStart && range.startDate === curMonthStart && (sample.history.month_bytes || 0) > sum) {
      sum = sample.history.month_bytes || 0
      fromMonth = true
    }
    if (covered > 0 || fromMonth) {
      hints.push({
        source: 'vnstat',
        bytes: sum,
        at: new Date(updatedMs).toISOString().replace(/\.\d{3}Z$/, 'Z'),
        in_window: true,
        covered_days: covered,
        from_month: fromMonth,
      })
    }
  }

  const bootMs = sample.at_ms - (sample.uptime || 0) * 1000
  const bootParts = partsInZone(bootMs, tz)
  const bootDate = bootParts ? fmtDate(bootParts.year, bootParts.month, bootParts.day) : ''
  hints.push({
    source: 'boot',
    bytes: (sample.rx || 0) + (sample.tx || 0),
    at: new Date(sample.at_ms).toISOString().replace(/\.\d{3}Z$/, 'Z'),
    in_window: !!bootDate && bootDate >= range.startDate && bootDate < range.endDate,
    boot_at: new Date(bootMs).toISOString().replace(/\.\d{3}Z$/, 'Z'),
  })

  return hints
}
