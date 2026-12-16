<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { init, use, type ECharts } from 'echarts/core'
import { LineChart, BarChart } from 'echarts/charts'
import { GridComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { bytes, formatAxisLabel, formatTooltipTime, type Point } from '../lib/api'

use([LineChart, BarChart, GridComponent, TooltipComponent, CanvasRenderer])

const props = withDefaults(
  defineProps<{
    points: Point[]
    hourly: boolean
    clickable?: boolean
    dark?: boolean
    height?: number
    variant?: 'area' | 'bar'
  }>(),
  { clickable: false, dark: false, height: 224, variant: 'area' },
)

const emit = defineEmits<{ pick: [at: string] }>()
const el = ref<HTMLDivElement>()
let chart: ECharts | undefined
let observer: ResizeObserver | undefined

function draw() {
  if (!chart) return
  const dark = props.dark
  const missing = new Set(props.points.map((p, i) => (p.reported ? -1 : i)).filter((i) => i >= 0))
  const labels = props.points.map((p) => formatAxisLabel(p.at, props.hourly))
  const axisColor = dark ? '#94a3b8' : '#64748b'
  const gridLine = dark ? 'rgba(148,163,184,0.12)' : 'rgba(15,23,42,0.07)'
  const downColor = dark ? '#3b82f6' : '#2563eb'
  const upColor = dark ? '#a78bfa' : '#7c3aed'
  const gapColor = dark ? '#fbbf24' : '#d97706'

  const hasAdjacent = props.points.some((p, i) => p.reported && props.points[i + 1]?.reported)
  const useBar = props.variant === 'bar' || !hasAdjacent
  const hasIsolated = props.points.some(
    (p, i) => p.reported && !props.points[i - 1]?.reported && !props.points[i + 1]?.reported,
  )

  const series = (
    [
      { key: 'downlink_bytes' as const, name: '下载', color: downColor, topAlpha: dark ? 0.32 : 0.22 },
      { key: 'uplink_bytes' as const, name: '上传', color: upColor, topAlpha: dark ? 0.24 : 0.14 },
    ] as const
  ).map((cfg) =>
    useBar
      ? {
          name: cfg.name,
          type: 'bar' as const,
          barMaxWidth: 16,
          barGap: '18%',
          cursor: props.clickable ? 'pointer' : 'default',
          itemStyle: { color: cfg.color, borderRadius: [4, 4, 0, 0] },
          data: props.points.map((p) => (p.reported ? p[cfg.key] : null)),
        }
      : {
          name: cfg.name,
          type: 'line' as const,
          smooth: 0.32,
          showSymbol: hasIsolated,
          symbol: 'circle',
          symbolSize: 6,
          connectNulls: false,
          cursor: props.clickable ? 'pointer' : 'default',
          lineStyle: { width: 2.2, color: cfg.color },
          itemStyle: { color: cfg.color },
          areaStyle: {
            color: {
              type: 'linear' as const,
              x: 0,
              y: 0,
              x2: 0,
              y2: 1,
              colorStops: [
                {
                  offset: 0,
                  color:
                    cfg.key === 'downlink_bytes'
                      ? `rgba(37, 99, 235, ${cfg.topAlpha})`
                      : `rgba(124, 58, 237, ${cfg.topAlpha})`,
                },
                {
                  offset: 1,
                  color:
                    cfg.key === 'downlink_bytes' ? 'rgba(37, 99, 235, 0.01)' : 'rgba(124, 58, 237, 0.01)',
                },
              ],
            },
          },
          data: props.points.map((p) => (p.reported ? p[cfg.key] : null)),
        },
  )

  chart.setOption(
    {
      animationDuration: 360,
      animationDurationUpdate: 220,
      grid: { top: 14, bottom: 26, left: 6, right: 12, containLabel: true },
      tooltip: {
        trigger: 'axis',
        confine: true,
        backgroundColor: dark ? 'rgba(15, 23, 42, 0.94)' : 'rgba(15, 23, 42, 0.92)',
        borderColor: 'rgba(148, 163, 184, 0.2)',
        borderWidth: 1,
        padding: [8, 12],
        textStyle: { color: '#f8fafc', fontSize: 12 },
        axisPointer: {
          type: useBar ? 'shadow' : 'line',
          lineStyle: { color: downColor, opacity: 0.45, width: 1 },
          shadowStyle: { color: 'rgba(37, 99, 235, 0.07)' },
        },
        formatter: (params: unknown) => {
          const list = Array.isArray(params) ? params : [params]
          const first = list[0] as { dataIndex?: number } | undefined
          const idx = first?.dataIndex ?? -1
          const pt = idx >= 0 ? props.points[idx] : undefined
          const title = pt ? formatTooltipTime(pt.at, props.hourly) : ''
          const rows = list.map((item: { marker?: string; seriesName?: string; value?: unknown }) => {
            const v = item.value
            const txt = typeof v !== 'number' || !Number.isFinite(v) ? '未上报（缺失）' : bytes(v)
            return `<div style="display:flex;align-items:center;justify-content:space-between;gap:14px;margin-top:3px"><span>${item.marker || ''}${item.seriesName || ''}</span><span style="font-weight:600;font-variant-numeric:tabular-nums">${txt}</span></div>`
          })
          return `<div style="font-weight:600;margin-bottom:4px;opacity:0.9">${title}</div>${rows.join('')}`
        },
      },
      xAxis: {
        type: 'category',
        boundaryGap: useBar,
        data: labels,
        axisTick: { show: false },
        axisLine: { show: true, lineStyle: { color: gridLine } },
        axisLabel: {
          color: axisColor,
          fontSize: 11,
          margin: 12,
          hideOverlap: true,
          formatter: (v: string, i: number) => (missing.has(i) ? '{gap|' + v + '}' : v),
          rich: { gap: { color: gapColor, fontSize: 11, fontWeight: 600 } },
        },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        splitNumber: 4,
        axisLabel: { color: axisColor, fontSize: 11, formatter: (v: number) => bytes(v) },
        splitLine: { lineStyle: { color: gridLine, type: 'dashed' } },
      },
      series,
    },
    { notMerge: true },
  )
}

onMounted(() => {
  chart = init(el.value!)
  chart.getZr().on('click', (e: { offsetX: number; offsetY: number }) => {
    if (!props.clickable || !chart || !props.points.length) return
    if (!chart.containPixel('grid', [e.offsetX, e.offsetY])) return
    const pos = chart.convertFromPixel({ seriesIndex: 0 }, [e.offsetX, e.offsetY])
    const x = Array.isArray(pos) ? pos[0] : pos
    if (typeof x !== 'number' || !Number.isFinite(x)) return
    const i = Math.round(x)
    if (i < 0 || i >= props.points.length) return
    emit('pick', props.points[i].at)
  })
  observer = new ResizeObserver(() => chart?.resize())
  observer.observe(el.value!)
  draw()
})

watch(() => [props.points, props.dark, props.variant, props.hourly], draw)

onBeforeUnmount(() => {
  observer?.disconnect()
  chart?.dispose()
})
</script>

<template>
  <div
    ref="el"
    class="trend-canvas"
    :class="{ pickable: clickable }"
    :style="{ height: height + 'px' }"
    role="img"
    aria-label="按本地时间分段统计的下载与上传流量趋势"
  ></div>
</template>

<style scoped>
.trend-canvas {
  width: 100%;
  min-width: 0;
}
.pickable {
  cursor: pointer;
}
</style>
