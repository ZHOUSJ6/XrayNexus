<script setup lang="ts">
import { computed } from 'vue'
import { ChevronRight, UserRound } from '@lucide/vue'
import { countryName, displayUser, geoBadgeText, type AnalysisReport, type AnalysisRow, type NodeInfo } from '../lib/api'
import { METRICS, metricText, metricValue, remainderTitle } from '../lib/traffic'

const props = defineProps<{
  report: AnalysisReport
  nodes: NodeInfo[]
  showDetails?: boolean
}>()
const emit = defineEmits<{ select: [row: AnalysisRow] }>()
const sortBy = computed(() => props.report.metric)
const hasValue = computed(() => metricValue(props.report, sortBy.value) > 0)

function userName(id: string): string {
  return displayUser(id, props.report.user_labels?.[id])
}

function formatDimValue(col: string, val: string): string {
  if (col === 'user_id') return userName(val)
  if (!val) return '未知'
  if (col === 'node') return props.nodes.find((n) => n.id === val)?.name || val
  if (col === 'country' || col === 'target_country') {
    const cn = countryName(val)
    return cn && cn !== val.toUpperCase() ? `${cn} (${val})` : val
  }
  return val
}

function rowUserId(row: AnalysisRow): string | undefined {
  const index = props.report.group.indexOf('user_id')
  return row.keys[index]
}

function rowTitle(row: AnalysisRow): string {
  if (row.remaining) return '查看' + remainderTitle(row)
  const cols = props.report.group
  // 用户作为附加分组时单独显示为标签，主分组为用户时直接用作行名。
  const parts = row.keys.map((key, i) => {
    if (i > 0 && cols[i] === 'user_id') return ''
    return formatDimValue(cols[i], key)
  })
  return parts.filter(Boolean).join(' · ')
}

function showUserBadge(row: AnalysisRow): boolean {
  const id = rowUserId(row)
  if (id === undefined || props.report.group[0] === 'user_id') return false
  const identity = props.report.group.indexOf('identity')
  return identity < 0 || row.keys[identity] !== userName(id)
}

function ipBadges(row: AnalysisRow) {
  const badges = new Set<string>()
  props.report.group.forEach((col, i) => {
    if ((col !== 'source_ip' && col !== 'target_ip') || !row.keys[i]) return
    const ip = row.keys[i]
    const geo = geoBadgeText(props.report.geo?.[ip])
    const note = props.report.ip_notes?.[ip]
    if (geo) badges.add(geo)
    if (note) badges.add(note)
  })
  return [...badges]
}

const pctText = (share: number): string => {
  if (!share || share <= 0) return '0%'
  if (share < 0.01) return '<1%'
  return Math.round(share * 100) + '%'
}
</script>

<template>
  <p v-if="!hasValue" class="card-sub">
    {{ sortBy === 'starts' ? '暂无新建连接' : '暂无流量' }}
  </p>
  <div class="breakdown-list num" :class="'by-' + sortBy">
    <button
      v-for="(row, idx) in report.rows"
      :key="idx"
      class="breakdown-row"
      :title="rowUserId(row)"
      :aria-haspopup="row.remaining ? 'dialog' : undefined"
      @click="emit('select', row)"
    >
      <span class="bd-label">
        <span class="row-title">
          <span :class="{ mono: !row.remaining && ['source_ip', 'target_ip', 'domain'].includes(report.group[0]) }">
            {{ rowTitle(row) }}
          </span>
          <span v-if="showUserBadge(row)" class="tag accent bd-user">
            <UserRound :size="12" aria-hidden="true" /><span>{{ userName(rowUserId(row) || '') }}</span>
          </span>
          <span v-for="badge in ipBadges(row)" :key="badge" class="tag">{{ badge }}</span>
          <span v-if="row.partial" class="tag warn">不完整</span>
        </span>
        <span v-if="showDetails" class="row-meta">
          <template v-for="(label, metric) in METRICS" :key="metric">
            <span v-if="metric !== sortBy">{{ label }} {{ metricText(row, metric) }}</span>
          </template>
        </span>
      </span>
      <span class="bd-bar"><i :style="{ width: (row.share * 100) + '%' }"></i></span>
      <span class="bd-value">{{ metricText(row, sortBy) }}{{ sortBy === 'starts' ? ' 次' : '' }}</span>
      <span class="bd-share">{{ hasValue ? pctText(row.share) : '—' }}</span>
      <ChevronRight :size="15" />
    </button>
  </div>
</template>

<style scoped>
.breakdown-list { container-type: inline-size; }
.row-title, .tag { flex-wrap: wrap; white-space: normal; overflow-wrap: anywhere; }
.row-title > span:first-child { min-width: 0; }
.breakdown-row {
  display: grid;
  grid-template-columns: minmax(0, 34%) 1fr 96px 46px 15px;
  align-items: center;
  gap: 16px;
  padding: 14px 4px;
  width: 100%;
  text-align: left;
  border-bottom: 1px solid var(--border);
}
.breakdown-row:last-child {
  border: 0;
}
.breakdown-row:hover {
  background: var(--surface-2);
}
.breakdown-row[aria-haspopup] .row-title {
  color: var(--accent);
}
.breakdown-row > svg {
  color: var(--muted);
}
.bd-label {
  min-width: 0;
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
.bd-label .row-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 2px 10px;
  margin-top: 4px;
}
.bd-value,
.bd-share {
  text-align: right;
  font-size: 13px;
  font-weight: 600;
  overflow-wrap: anywhere;
}
.bd-share {
  color: var(--muted);
  font-weight: 500;
}
.bd-bar {
  height: 6px;
  border-radius: 6px;
  background: var(--surface-2);
}
.bd-bar i {
  display: block;
  height: 100%;
  border-radius: inherit;
  background: var(--accent);
}
.by-up .bd-bar i {
  background: var(--up);
}
@container (max-width: 660px) {
  .breakdown-row {
    grid-template-columns: minmax(0, 1fr) auto 38px 15px;
    gap: 8px;
    padding-inline: 0;
  }
  .bd-label {
    display: contents;
  }
  .bd-label .row-meta {
    grid-column: 1 / -1;
    grid-row: 3;
    margin: 0;
  }
  .bd-bar {
    grid-column: 1 / -1;
    grid-row: 2;
    height: 4px;
  }
  .bd-value { max-width: 104px; }
  .bd-share { font-size: 12px; }
  .breakdown-row .row-title { font-size: 13px; }
}
</style>
