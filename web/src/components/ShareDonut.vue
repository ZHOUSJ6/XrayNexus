<script lang="ts">
export interface DonutSlice {
  key: string
  label: string
  value: number
  share: number // 0..1
  muted?: boolean // true 时固定使用中性灰（用于「未知」「其他」「其余已知项」）
  clickable?: boolean
}
</script>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { bytes, bytesParts } from '../lib/api'

const props = withDefaults(
  defineProps<{
    items: DonutSlice[]
    totalBytes: number
    totalLabel?: string
    maxSlices?: number
    emptyText?: string
  }>(),
  { maxSlices: 5, emptyText: '暂无数据' },
)

const emit = defineEmits<{ pick: [item: DonutSlice] }>()

const PALETTE = ['#5B7CE6', '#4EA885', '#D9A74A', '#8B72CE', '#CE7A7A', '#47A3C7']
const MUTED_COLOR = '#9BA3AE'

const R = 58
const CIRC = 2 * Math.PI * R

interface RenderSlice extends DonutSlice {
  color: string
}

// 取前 maxSlices 个非 muted 已知项（muted 项占用的名额计入上限），剩余折叠为一条灰色「其他」，总段数 ≤ maxSlices + 1。
const slices = computed<RenderSlice[]>(() => {
  const mutedItems = props.items.filter((i) => i.muted)
  const known = props.items.filter((i) => !i.muted)
  const keep = Math.max(1, props.maxSlices - mutedItems.length)
  const kept = new Set(known.slice(0, keep))
  const out: RenderSlice[] = []
  let colorIdx = 0
  for (const item of props.items) {
    if (item.muted) out.push({ ...item, color: MUTED_COLOR })
    else if (kept.has(item)) out.push({ ...item, color: PALETTE[colorIdx++ % PALETTE.length] })
  }
  const rest = known.slice(keep)
  if (rest.length) {
    const value = rest.reduce((sum, i) => sum + (i.value || 0), 0)
    const share = rest.reduce((sum, i) => sum + (i.share || 0), 0)
    out.push({
      key: '__rest__',
      label: '其他',
      value,
      share,
      muted: true,
      clickable: false,
      color: MUTED_COLOR,
    })
  }
  return out.filter((s) => s.value > 0 || s.share > 0)
})

const totalShare = computed(() => slices.value.reduce((sum, s) => sum + s.share, 0) || 1)

const hoverKey = ref('')
const hovered = computed(() => slices.value.find((s) => s.key === hoverKey.value))

interface Arc extends RenderSlice {
  start: number
  len: number
  dash: string
  offset: number
}

const arcs = computed<Arc[]>(() => {
  const gap = slices.value.length > 1 ? 1.6 : 0
  let start = 0
  return slices.value.map((s) => {
    const frac = s.share / totalShare.value
    const raw = frac * CIRC
    const len = raw > 0 ? Math.max(raw - gap, Math.min(raw, 1.2)) : 0
    const arc: Arc = {
      ...s,
      start,
      len,
      dash: `${len} ${CIRC - len}`,
      offset: -start,
    }
    start += raw
    return arc
  })
})

const hasData = computed(() => arcs.value.length > 0)

const centerValue = computed(() => {
  if (hovered.value) {
    return props.totalLabel
      ? hovered.value.value.toLocaleString('zh-CN')
      : bytes(hovered.value.value)
  }
  if (props.totalLabel) return props.totalBytes.toLocaleString('zh-CN')
  return bytesParts(props.totalBytes).value
})

const centerUnit = computed(() => {
  if (hovered.value) return hovered.value.label
  if (props.totalLabel) return props.totalLabel
  return bytesParts(props.totalBytes).unit
})

const pctText = (share: number): string => {
  if (!share || share <= 0) return '0%'
  if (share < 0.01) return '<1%'
  return Math.round(share * 100) + '%'
}

function onPick(item: DonutSlice) {
  if (!item.clickable) return
  emit('pick', item)
}

function segmentStyle(arc: Arc) {
  const active = hoverKey.value === arc.key
  return {
    stroke: arc.color,
    strokeWidth: active ? 26 : 22,
    strokeDasharray: arc.dash,
    strokeDashoffset: arc.offset,
    opacity: hoverKey.value && !active ? 0.45 : 1,
    cursor: arc.clickable ? 'pointer' : 'default',
    transition: 'stroke-width 0.15s ease, opacity 0.15s ease',
  }
}
</script>

<template>
  <div class="donut-wrap">
    <div v-if="hasData" class="donut-box">
      <svg viewBox="0 0 160 160" role="img" aria-label="占比环形图" @mouseleave="hoverKey = ''">
        <g transform="rotate(-90 80 80)">
          <circle cx="80" cy="80" :r="R" fill="none" stroke="var(--surface-2)" stroke-width="22" opacity="0.55" />
          <circle
            v-for="arc in arcs"
            :key="arc.key"
            cx="80"
            cy="80"
            :r="R"
            fill="none"
            :style="segmentStyle(arc)"
            @mouseenter="hoverKey = arc.key"
            @focus="hoverKey = arc.key"
            @click="onPick(arc)"
          />
        </g>
      </svg>
      <div class="donut-center" aria-hidden="true">
        <span class="donut-num num" :class="{ compact: !!hovered }">{{ centerValue }}</span>
        <span v-if="centerUnit" class="donut-unit">{{ centerUnit }}</span>
      </div>
    </div>
    <div v-else class="donut-empty">{{ emptyText }}</div>

    <div v-if="hasData" class="donut-legend">
      <button
        v-for="arc in arcs"
        :key="arc.key"
        class="legend-item"
        :disabled="!arc.clickable"
        :title="arc.label"
        @mouseenter="hoverKey = arc.key"
        @mouseleave="hoverKey = ''"
        @focus="hoverKey = arc.key"
        @blur="hoverKey = ''"
        @click="onPick(arc)"
      >
        <i class="legend-swatch" :style="{ background: arc.color }"></i>
        <span class="legend-name">{{ arc.label }}</span>
        <span class="legend-pct num">{{ pctText(arc.share) }}</span>
      </button>
    </div>
  </div>
</template>

<style scoped>
.donut-wrap {
  display: grid;
  grid-template-columns: 164px minmax(0, 1fr);
  gap: 20px;
  align-items: center;
  min-width: 0;
}
.donut-box {
  position: relative;
  width: 160px;
  height: 160px;
  margin: 0 auto;
  flex: none;
}
.donut-box svg {
  display: block;
  width: 100%;
  height: 100%;
}
.donut-box circle {
  transition: stroke-width 0.15s ease, opacity 0.15s ease;
}
.donut-center {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 2px;
  pointer-events: none;
  text-align: center;
  padding: 0 34px;
  min-width: 0;
}
.donut-num {
  font-size: 22px;
  font-weight: 750;
  letter-spacing: -0.02em;
  line-height: 1.1;
  color: var(--ink);
  font-variant-numeric: tabular-nums;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.donut-num.compact {
  font-size: 15px;
}
.donut-unit {
  font-size: 12px;
  color: var(--muted);
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.donut-empty {
  width: 160px;
  height: 160px;
  margin: 0 auto;
  border-radius: 50%;
  background: var(--surface-2);
  display: grid;
  place-items: center;
  font-size: 12.5px;
  color: var(--muted);
}
.donut-legend {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}
.legend-item {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  min-width: 0;
  padding: 5px 6px;
  border-radius: 8px;
  text-align: left;
  transition: background 0.12s ease;
}
.legend-item:hover:not(:disabled) {
  background: var(--surface-2);
}
.legend-swatch {
  width: 10px;
  height: 10px;
  border-radius: 3px;
  flex: none;
}
.legend-name {
  min-width: 0;
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 13px;
  color: var(--ink-2);
}
.legend-item:disabled .legend-name {
  color: var(--muted);
}
.legend-pct {
  white-space: nowrap;
  font-weight: 600;
  font-size: 12.5px;
  color: var(--ink-2);
  flex: none;
  font-variant-numeric: tabular-nums;
}
@media (max-width: 460px) {
  .donut-wrap {
    grid-template-columns: minmax(0, 1fr);
    gap: 14px;
    justify-items: center;
  }
  .donut-legend {
    width: 100%;
  }
}
</style>
