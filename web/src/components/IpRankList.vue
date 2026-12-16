<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ChevronDown, Globe } from '@lucide/vue'
import { api, ApiError, browserTimeZone, bytes, geoBadgeText, total, type AnalysisReport, type AnalysisRow } from '../lib/api'

const props = withDefaults(
  defineProps<{
    node?: string
    period: 'today' | '24h' | '7d' | '30d' | 'month'
    showPeriodTabs?: boolean
    tick?: string
    limit?: number
  }>(),
  { limit: 8 },
)

const emit = defineEmits<{ drill: [ip: string]; expired: [] }>()

const activePeriod = ref(props.period)
const report = ref<AnalysisReport>()
const loading = ref(false)

watch(
  () => props.period,
  (p) => {
    activePeriod.value = p
  },
)

interface IpDetail {
  categories: AnalysisRow[]
  domains: AnalysisRow[]
}
const detailCache = new Map<string, IpDetail>()
const expandedIp = ref<string | null>(null)
const detailLoading = ref(false)

let seq = 0
async function load() {
  const id = ++seq
  loading.value = true
  try {
    const q = new URLSearchParams({ group: 'source_ip', period: activePeriod.value, limit: String(props.limit), tz: browserTimeZone() })
    if (props.node) q.set('f.node', props.node)
    const res = await api<AnalysisReport>('analysis?' + q.toString())
    if (id !== seq) return
    report.value = res
  } catch (e) {
    if (id !== seq) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
  } finally {
    if (id === seq) loading.value = false
  }
}

watch([activePeriod, () => props.node], () => {
  detailCache.clear()
  expandedIp.value = null
  load()
})
watch(() => props.tick, () => {
  detailCache.clear()
  load()
  if (expandedIp.value) void fetchDetail(expandedIp.value)
})
load()

const rows = computed(() => (report.value?.rows || []).filter((r) => total(r) > 0 || r.kind === 'unknown'))
const topRows = computed(() => rows.value.slice(0, 6))
const restRows = computed(() => rows.value.slice(6))
const restSummary = computed(() => {
  let sum = 0
  let share = 0
  for (const r of restRows.value) {
    sum += total(r)
    share += r.share || 0
  }
  return { sum, share }
})

const periodTabs = [
  ['today', '今日'],
  ['7d', '7天'],
  ['month', '本月'],
] as const

function subtitle(ip: string): string {
  const badge = geoBadgeText(report.value?.geo?.[ip])
  const note = report.value?.ip_notes?.[ip]
  if (badge || note) return [badge, note].filter(Boolean).join(' · ')
  return ''
}

const pctText = (share: number): string => {
  if (!share || share <= 0) return '0%'
  if (share < 0.01) return '<1%'
  return Math.round(share * 100) + '%'
}

async function fetchDetail(ip: string) {
  const cacheKey = `${ip}|${activePeriod.value}|${props.node || ''}`
  if (detailCache.has(cacheKey)) return
  detailLoading.value = true
  try {
    const base = new URLSearchParams({ period: activePeriod.value, limit: '5', tz: browserTimeZone() })
    if (props.node) base.set('f.node', props.node)
    base.set('f.source_ip', ip)
    const [cat, dom] = await Promise.all([
      api<AnalysisReport>('analysis?group=category&' + base.toString()),
      api<AnalysisReport>('analysis?group=domain&' + base.toString()),
    ])
    detailCache.set(cacheKey, { categories: cat.rows || [], domains: dom.rows || [] })
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    /* 其余详情加载失败时静默，展开区仅显示摘要 */
  } finally {
    detailLoading.value = false
  }
}

async function toggleExpand(ip: string) {
  if (!ip) return
  if (expandedIp.value === ip) {
    expandedIp.value = null
    return
  }
  expandedIp.value = ip
  await fetchDetail(ip)
}

function detailFor(ip: string): IpDetail | undefined {
  return detailCache.get(`${ip}|${activePeriod.value}|${props.node || ''}`)
}

function rowLabel(row: AnalysisRow): string {
  return row.keys[0] || '未知'
}

function detailPct(row: AnalysisRow): string {
  const whole = row.share
  return pctText(whole)
}
</script>

<template>
  <section class="card iprank-card">
    <div class="card-head">
      <div>
        <h2 class="card-title"><Globe :size="16" />来源 IP 流量排行</h2>
        <p class="card-sub">点击任意 IP 原地展开业务分类与目标域名</p>
      </div>
      <div v-if="showPeriodTabs" class="segmented" role="group" aria-label="IP 排行周期">
        <button
          v-for="p in periodTabs"
          :key="p[0]"
          :class="{ active: activePeriod === p[0] }"
          @click="activePeriod = p[0]"
        >
          {{ p[1] }}
        </button>
      </div>
    </div>

    <div v-if="!topRows.length" class="empty" style="padding: 24px 0">
      <h3>{{ loading ? '正在汇总…' : '当前范围暂无来源 IP 流量' }}</h3>
    </div>

    <div v-else class="iprank-list">
      <div
        v-for="(row, idx) in topRows"
        :key="row.keys[0] || '__unknown_' + idx"
        class="iprank-item"
        :class="{ open: !!row.keys[0] && expandedIp === row.keys[0] }"
      >
        <button class="iprank-row clickable" :disabled="!row.keys[0]" @click="toggleExpand(row.keys[0])">
          <div class="iprank-main">
            <span class="iprank-ip mono">{{ row.keys[0] || '未知' }}</span>
            <span class="iprank-sub">{{ subtitle(row.keys[0]) || `↓ ${bytes(row.downlink_bytes)} · ↑ ${bytes(row.uplink_bytes)} · ${row.starts} 次连接` }}</span>
          </div>
          <div class="iprank-right">
            <span class="iprank-bytes num">{{ bytes(total(row)) }}</span>
            <span class="iprank-pct num">{{ pctText(row.share) }}</span>
            <ChevronDown v-if="row.keys[0]" :size="15" class="iprank-chev" :class="{ flip: expandedIp === row.keys[0] }" />
          </div>
          <div class="iprank-bar">
            <i :style="{ width: Math.max(2, row.share * 100) + '%' }"></i>
          </div>
        </button>

        <div v-if="row.keys[0] && expandedIp === row.keys[0]" class="iprank-detail">
          <div v-if="detailLoading && !detailFor(row.keys[0])" class="iprank-loading">正在加载该 IP 的明细…</div>
          <template v-else>
            <div class="detail-meta num">
              <span>↓ {{ bytes(row.downlink_bytes) }}</span>
              <span>↑ {{ bytes(row.uplink_bytes) }}</span>
              <span>{{ row.starts }} 次新建连接</span>
            </div>
            <div class="detail-cols">
              <div class="detail-col">
                <div class="detail-head">Top 业务分类</div>
                <div v-if="!detailFor(row.keys[0])?.categories.length" class="detail-none">暂无分类数据</div>
                <div v-for="c in detailFor(row.keys[0])?.categories" :key="c.keys[0]" class="detail-line">
                  <i class="detail-dot"></i>
                  <span class="detail-name">{{ rowLabel(c) }}</span>
                  <span class="detail-val num">{{ bytes(total(c)) }}</span>
                  <span class="detail-pct num">{{ detailPct(c) }}</span>
                </div>
              </div>
              <div class="detail-col">
                <div class="detail-head">Top 目标域名</div>
                <div v-if="!detailFor(row.keys[0])?.domains.length" class="detail-none">暂无域名数据</div>
                <div v-for="d in detailFor(row.keys[0])?.domains" :key="d.keys[0]" class="detail-line">
                  <i class="detail-dot dim"></i>
                  <span class="detail-name mono">{{ rowLabel(d) }}</span>
                  <span class="detail-val num">{{ bytes(total(d)) }}</span>
                </div>
              </div>
            </div>
            <button class="btn-ghost btn-sm drill-btn" @click="emit('drill', row.keys[0])">进入多维分析下钻 →</button>
          </template>
        </div>
      </div>

      <div v-if="restRows.length" class="iprank-rest">
        <span class="iprank-ip muted">其他 IP（{{ restRows.length }} 个）</span>
        <span class="iprank-right num">
          <span class="iprank-bytes">{{ bytes(restSummary.sum) }}</span>
          <span class="iprank-pct">{{ pctText(restSummary.share) }}</span>
        </span>
      </div>
    </div>
  </section>
</template>

<style scoped>
.iprank-card {
  display: flex;
  flex-direction: column;
  min-width: 0;
}
.iprank-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}
.iprank-item {
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--surface);
  transition: border-color 0.14s ease;
  min-width: 0;
}
.iprank-item.open {
  border-color: var(--accent-border);
  background: var(--accent-soft);
}
.iprank-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  grid-template-areas:
    'main right'
    'bar bar';
  align-items: center;
  gap: 4px 10px;
  width: 100%;
  min-width: 0;
  padding: 11px 12px 12px;
  text-align: left;
  border-radius: 12px;
  transition: background 0.12s ease;
}
.iprank-row:hover {
  background: var(--surface-2);
}
.iprank-item.open .iprank-row:hover {
  background: transparent;
}
.iprank-main {
  grid-area: main;
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}
.iprank-ip {
  font-weight: 650;
  font-size: 13.5px;
  color: var(--ink);
  overflow-wrap: anywhere;
  word-break: break-all;
}
.iprank-ip.muted {
  color: var(--muted);
  font-weight: 550;
}
.iprank-sub {
  font-size: 11.5px;
  color: var(--muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}
.iprank-right {
  grid-area: right;
  display: flex;
  align-items: center;
  gap: 8px;
  flex: none;
  min-width: 0;
}
.iprank-bytes {
  font-weight: 650;
  font-size: 13px;
  white-space: nowrap;
  color: var(--ink);
  font-variant-numeric: tabular-nums;
}
.iprank-pct {
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
  flex: none;
  min-width: 34px;
  text-align: right;
  font-variant-numeric: tabular-nums;
}
.iprank-chev {
  color: var(--muted);
  flex: none;
  transition: transform 0.18s ease;
}
.iprank-chev.flip {
  transform: rotate(180deg);
}
.iprank-bar {
  grid-area: bar;
  height: 6px;
  border-radius: 999px;
  background: var(--bg-soft, rgba(148, 163, 184, 0.18));
  overflow: hidden;
}
.iprank-bar i {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: var(--accent, #5b7ce6);
  transition: width 0.3s ease;
}
.iprank-detail {
  border-top: 1px solid var(--border);
  padding: 12px 14px 13px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}
.iprank-loading {
  font-size: 12.5px;
  color: var(--muted);
}
.detail-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 14px;
  font-size: 12px;
  color: var(--muted);
}
.detail-cols {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  min-width: 0;
}
.detail-col {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.detail-head {
  font-size: 11.5px;
  font-weight: 600;
  color: var(--ink-2);
}
.detail-none {
  font-size: 12px;
  color: var(--muted);
}
.detail-line {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
  font-size: 12.5px;
}
.detail-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: var(--accent, #5b7ce6);
  flex: none;
}
.detail-dot.dim {
  background: var(--muted);
}
.detail-name {
  min-width: 0;
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--ink-2);
}
.detail-val {
  flex: none;
  color: var(--muted);
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}
.detail-pct {
  flex: none;
  width: 34px;
  text-align: right;
  color: var(--muted);
  white-space: nowrap;
  font-size: 11.5px;
  font-variant-numeric: tabular-nums;
}
.drill-btn {
  align-self: flex-start;
}
.iprank-rest {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 12px;
  background: var(--surface-2);
  min-width: 0;
}
@media (max-width: 560px) {
  .detail-cols {
    grid-template-columns: minmax(0, 1fr);
  }
  .iprank-sub {
    white-space: normal;
    overflow-wrap: anywhere;
  }
}
</style>
