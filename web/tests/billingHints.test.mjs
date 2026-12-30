import assert from 'node:assert/strict'
import test from 'node:test'
import { computeHistoryHints } from '../src/lib/billingHints.ts'

test('computes vnstat window sum for custom reset day and boot in-window flag', () => {
  const nowMs = Date.parse('2026-12-28T12:15:00Z')
  const host = {
    id: 'n1',
    name: 'tokyo',
    stale: false,
    today: 0,
    month: 0,
    rx: 1000,
    tx: 2000,
    first_at: null,
    plan: null,
    forecast: null,
    diff: null,
    sample: {
      device: 'eth0',
      at_ms: nowMs,
      memory_total: 100,
      memory_available: 50,
      disk_total: 100,
      disk_available: 50,
      uptime: 3600,
      load1: 0.1,
      rx: 5_000_000,
      tx: 7_000_000,
      history: {
        source: 'vnstat',
        updated_at_ms: Date.parse('2026-12-28T12:10:00Z'),
        month_bytes: 50_000_000,
        days: [
          { date: '2026-12-02', rx: 10_000_000, tx: 10_000_000 },
          { date: '2026-12-15', rx: 3_000_000, tx: 4_000_000 },
          { date: '2026-12-28', rx: 1_000_000, tx: 2_000_000 },
        ],
      },
    },
  }

  // Reset day 15 -> window 2026-12-15..2027-01-15 -> vnstat includes Dec 15 + Dec 28 = 10 MB.
  const midMonth = computeHistoryHints(
    host,
    { mode: 'monthly', resetDay: 15, cycleDays: 30, anchor: '', timezone: 'UTC' },
    nowMs,
  )
  assert.equal(midMonth.length, 2)
  assert.equal(midMonth[0].source, 'vnstat')
  assert.equal(midMonth[0].bytes, 10_000_000)
  assert.equal(midMonth[0].covered_days, 2)
  assert.equal(midMonth[0].from_month, false)
  assert.equal(midMonth[1].source, 'boot')
  assert.equal(midMonth[1].bytes, 12_000_000)
  assert.equal(midMonth[1].in_window, true)

  // Reset day 1 -> natural month uses month_bytes fallback (50 MB > 30 MB daily sum).
  const firstDay = computeHistoryHints(
    host,
    { mode: 'monthly', resetDay: 1, cycleDays: 30, anchor: '', timezone: 'UTC' },
    nowMs,
  )
  assert.equal(firstDay[0].bytes, 50_000_000)
  assert.equal(firstDay[0].from_month, true)

  // Long uptime before window start marks boot hint as outside window.
  host.sample.uptime = 40 * 86400
  const oldBoot = computeHistoryHints(
    host,
    { mode: 'monthly', resetDay: 15, cycleDays: 30, anchor: '', timezone: 'UTC' },
    nowMs,
  )
  assert.equal(oldBoot[1].in_window, false)
})
