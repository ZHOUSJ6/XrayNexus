<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  Activity,
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  BarChart2,
  Cpu,
  Globe,
  Layers,
  Server,
  TrendingUp,
} from '@lucide/vue'
import TrendChart from '../components/TrendChart.vue'
import {
  api,
  ApiError,
  bytes,
  roleLabel,
  speed,
  total,
  type HostResource,
  type LiveNode,
  type Overview,
  type RangeHandoff,
} from '../lib/api'

const props = defineProps<{
  data: Overview
  period: '24h' | '7d' | '30d'
  selectedNode: string
  dark: boolean
}>()

const emit = defineEmits<{
  'update:period': [v: '24h' | '7d' | '30d']
  'update:selectedNode': [v: string]
  openTraffic: [handoff: RangeHandoff]
  openLive: []
  openNodes: []
  expired: []
}>()

const chartVariant = ref<'area' | 'bar'>('area')
const liveNodes = ref<LiveNode[]>([])
const hosts = ref<HostResource[]>([])

let loadSeq = 0
async function loadExtras() {
  const id = ++loadSeq
  const q = props.selectedNode ? '?node=' + encodeURIComponent(props.selectedNode) : ''
  try {
    const [live, sys] = await Promise.all([
      api<{ nodes: LiveNode[] }>('live' + q),
      api<{ nodes: HostResource[] }>('systems'),
    ])
    if (id !== loadSeq) return
    liveNodes.value = live.nodes || []
    hosts.value = sys.nodes || []
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
  }
}

watch(() => [props.data.now, props.selectedNode], loadExtras, { immediate: true })

const visibleNodes = computed(() =>
  props.selectedNode ? props.data.nodes.filter((n) => n.id === props.selectedNode) : props.data.nodes,
)

const sums = computed(() => {
  let up = 0
  let down = 0
  let entry = 0
  let relay = 0
  let active = 0
  let online = 0
  for (const n of visibleNodes.value) {
    up += n.uplink_bytes || 0
    down += n.downlink_bytes || 0
    entry += n.entry_bytes || 0
    relay += n.relay_bytes || 0
    active += n.active_connections || 0
    if (n.online) online++
  }
  const all = up + down
  const unknown = Math.max(0, all - entry - relay)
  return { up, down, all, entry, relay, unknown, active, online, total: visibleNodes.value.length }
})

const liveStats = computed(() => {
  let upBps = 0
  let downBps = 0
  const ips = new Set<string>()
  let stale = 0
  for (const n of liveNodes.value) {
    if (!n.fresh) {
      stale++
      continue
    }
    for (const f of n.flows || []) {
      upBps += f.up_bps || 0
      downBps += f.down_bps || 0
      if (f.source_ip) ips.add(f.source_ip)
    }
  }
  return { upBps, downBps, ips: ips.size, stale }
})

const hostMap = computed(() => new Map(hosts.value.map((h) => [h.id, h])))

const maxNodeBytes = computed(() => Math.max(1, ...visibleNodes.value.map((n) => total(n))))

const reportedBuckets = computed(() => props.data.series.filter((p) => p.reported).length)

function onPickBucket(at: string) {
  const begin = Date.parse(at)
  if (!Number.isFinite(begin)) return
  const width = props.period === '24h' ? 3600_000 : 86400_000
  const bucket = props.data.series.find((p) => p.at === at)
  emit('openTraffic', {
    node: props.selectedNode || undefined,
    start: at.slice(0, 16),
    end: new Date(begin + width).toISOString().slice(0, 16),
    note: bucket && !bucket.reported ? '所选时段无节点上报（缺失），空结果不代表流量为 0。' : undefined,
  })
}

const pct = (part: number, whole: number) => (whole > 0 ? ((part / whole) * 100).toFixed(1) + '%' : '0%')
</script>

<template>
  <!-- Top Filter Bar -->
  <div class="toolbar">
    <select
      class="select"
      aria-label="选择节点"
      :value="selectedNode"
      @change="emit('update:selectedNode', ($event.target as HTMLSelectElement).value)"
    >
      <option value="">全部节点 ({{ data.nodes.length }})</option>
      <option v-for="n in data.nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
    </select>

    <div class="spacer"></div>

    <div class="segmented" role="group" aria-label="统计周期">
      <button
        v-for="p in [
          ['24h', '24 小时'],
          ['7d', '7 天'],
          ['30d', '30 天'],
        ] as const"
        :key="p[0]"
        :class="{ active: period === p[0] }"
        @click="emit('update:period', p[0])"
      >
        {{ p[1] }}
      </button>
    </div>
  </div>

  <!-- 4-Card Bento KPI Strip -->
  <section class="bento-4">
    <div class="kpi kpi-accent">
      <div class="kpi-label">
        <span>周期流量</span>
        <TrendingUp :size="15" style="color: var(--accent)" />
      </div>
      <div class="kpi-val">{{ bytes(sums.all) }}</div>
      <div class="kpi-foot num">
        <span style="color: var(--down)"><ArrowDownLeft :size="12" style="vertical-align: -2px" /> {{ bytes(sums.down) }}</span>
        <span style="color: var(--up)"><ArrowUpRight :size="12" style="vertical-align: -2px" /> {{ bytes(sums.up) }}</span>
      </div>
    </div>

    <div class="kpi">
      <div class="kpi-label">
        <span>实时速率</span>
        <Activity :size="15" style="color: var(--ok)" />
      </div>
      <div class="kpi-val">{{ speed(liveStats.downBps) }}</div>
      <div class="kpi-foot num">
        <span>上传 {{ speed(liveStats.upBps) }}</span>
        <span v-if="liveStats.stale" style="color: var(--warn)">· {{ liveStats.stale }} 节点过期</span>
      </div>
    </div>

    <div class="kpi">
      <div class="kpi-label">
        <span>在线节点</span>
        <Server :size="15" />
      </div>
      <div class="kpi-val">{{ sums.online }} <span style="font-size: 15px; font-weight: 500; color: var(--muted)">/ {{ sums.total }}</span></div>
      <div class="kpi-foot">
        <span class="dot" :class="sums.online > 0 ? 'ok' : ''"></span>
        <span>{{ sums.online === sums.total && sums.total > 0 ? '全部在线' : sums.total ? '部分离线' : '待接入节点' }}</span>
      </div>
    </div>

    <button class="kpi" style="text-align: left; cursor: pointer" @click="emit('openLive')">
      <div class="kpi-label">
        <span>活跃连接</span>
        <ArrowRight :size="15" />
      </div>
      <div class="kpi-val">{{ sums.active }}</div>
      <div class="kpi-foot num">
        <span>在线 IP {{ liveStats.ips }}</span>
        <span style="color: var(--accent)">查看实时 →</span>
      </div>
    </button>
  </section>

  <!-- Hero Traffic Trend -->
  <section class="card">
    <div class="card-head">
      <div>
        <h2 class="card-title">流量趋势</h2>
        <p class="card-sub">
          UTC {{ period === '24h' ? '按小时' : '按自然日' }} · 已上报 {{ reportedBuckets }}/{{ data.series.length }} 时段 · 点击任意时段下钻分析
        </p>
      </div>
      <div class="toolbar">
        <span class="legend-dot"><i style="background: var(--down)"></i>下载</span>
        <span class="legend-dot"><i style="background: var(--up)"></i>上传</span>
        <div class="segmented">
          <button :class="{ active: chartVariant === 'area' }" @click="chartVariant = 'area'" aria-label="面积图">
            <TrendingUp :size="14" />
          </button>
          <button :class="{ active: chartVariant === 'bar' }" @click="chartVariant = 'bar'" aria-label="柱状图">
            <BarChart2 :size="14" />
          </button>
        </div>
      </div>
    </div>

    <TrendChart
      v-if="sums.all > 0"
      :points="data.series"
      :hourly="period === '24h'"
      :dark="dark"
      :variant="chartVariant"
      clickable
      @pick="onPickBucket"
    />
    <div v-else class="empty">
      <Activity :size="24" />
      <h3>{{ data.nodes.length ? '该时段暂无流量上报' : '还没有接入节点' }}</h3>
      <p>{{ data.nodes.length ? '代理产生流量后将每秒同步至此。' : '点击右上角「添加节点」生成上报令牌开始采集。' }}</p>
    </div>
  </section>

  <!-- Bottom Bento: Nodes & Attribution -->
  <section class="bento-main">
    <div class="card">
      <div class="card-head">
        <h2 class="card-title"><Server :size="16" />节点与套餐</h2>
        <button class="btn-ghost btn-sm" @click="emit('openNodes')">管理全部 <ArrowRight :size="13" /></button>
      </div>
      <div v-if="!visibleNodes.length" class="empty" style="padding: 24px 0">
        <h3>暂无节点</h3>
      </div>
      <div v-else class="list">
        <button
          v-for="n in visibleNodes"
          :key="n.id"
          class="list-row clickable"
          @click="emit('update:selectedNode', selectedNode === n.id ? '' : n.id)"
        >
          <div class="row-main">
            <div class="row-title">
              <span class="dot" :class="n.revoked ? 'danger' : n.online ? 'ok' : ''"></span>
              <span>{{ n.name }}</span>
              <span class="tag" :class="n.role === 'entry' ? 'accent' : ''">{{ roleLabel[n.role] || '未设定' }}</span>
            </div>
            <div class="row-meta num">
              <template v-if="hostMap.get(n.id)?.sample">
                <Cpu :size="11" style="vertical-align: -1px" />
                {{ hostMap.get(n.id)?.diff?.cpu != null ? hostMap.get(n.id)!.diff!.cpu!.toFixed(0) + '%' : '—' }}
                · 内存
                {{
                  (
                    (1 - hostMap.get(n.id)!.sample!.memory_available / hostMap.get(n.id)!.sample!.memory_total) *
                    100
                  ).toFixed(0)
                }}%
              </template>
              <template v-if="hostMap.get(n.id)?.forecast && hostMap.get(n.id)?.plan">
                · 套餐 {{ hostMap.get(n.id)!.forecast!.percent.toFixed(0) }}% ({{ bytes(hostMap.get(n.id)!.forecast!.used) }})
              </template>
              <template v-else-if="!hostMap.get(n.id)?.sample">活跃连接 {{ n.active_connections }}</template>
            </div>
            <div class="bar-track" style="margin-top: 6px; height: 5px">
              <div class="bar-fill" :style="{ width: Math.max(3, (total(n) / maxNodeBytes) * 100) + '%' }"></div>
            </div>
          </div>
          <div class="row-right num" style="font-weight: 650">{{ bytes(total(n)) }}</div>
        </button>
      </div>
    </div>

    <div class="card" style="display: flex; flex-direction: column; gap: 16px">
      <div>
        <div class="card-head" style="margin-bottom: 10px">
          <h2 class="card-title"><Layers :size="16" />流量归属</h2>
          <span class="field-hint">不回溯历史</span>
        </div>

        <div class="stacked-bar">
          <span v-if="sums.entry" :style="{ width: pct(sums.entry, sums.all), background: 'var(--accent)' }"></span>
          <span v-if="sums.relay" :style="{ width: pct(sums.relay, sums.all), background: 'var(--up)' }"></span>
          <span v-if="sums.unknown" :style="{ width: pct(sums.unknown, sums.all), background: 'var(--muted)' }"></span>
        </div>

        <div class="attr-grid num">
          <div class="attr-item">
            <span class="legend-dot"><i style="background: var(--accent)"></i>已确认入口</span>
            <strong>{{ bytes(sums.entry) }}</strong>
            <small>{{ pct(sums.entry, sums.all) }}</small>
          </div>
          <div class="attr-item">
            <span class="legend-dot"><i style="background: var(--up)"></i>中转</span>
            <strong>{{ bytes(sums.relay) }}</strong>
            <small>{{ pct(sums.relay, sums.all) }}</small>
          </div>
          <div class="attr-item">
            <span class="legend-dot"><i style="background: var(--muted)"></i>未归属</span>
            <strong>{{ bytes(sums.unknown) }}</strong>
            <small>{{ pct(sums.unknown, sums.all) }}</small>
          </div>
        </div>
      </div>

      <div style="border-top: 1px solid var(--border); padding-top: 14px">
        <div class="field-label" style="margin-bottom: 8px">快捷下钻</div>
        <div class="pills">
          <button class="pill" @click="emit('openTraffic', { node: selectedNode || undefined, group: 'category' })">
            <Layers :size="13" />按业务分类
          </button>
          <button class="pill" @click="emit('openTraffic', { node: selectedNode || undefined, group: 'source_ip' })">
            <Globe :size="13" />按来源 IP
          </button>
          <button class="pill" @click="emit('openTraffic', { node: selectedNode || undefined, group: 'domain' })">
            按目标域名
          </button>
          <button class="pill" @click="emit('openTraffic', { node: selectedNode || undefined, group: 'identity' })">
            按用户身份
          </button>
        </div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.legend-dot {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
  color: var(--muted);
}
.legend-dot i {
  width: 8px;
  height: 8px;
  border-radius: 999px;
  display: inline-block;
}
.attr-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  margin-top: 14px;
}
.attr-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 10px;
  border-radius: 10px;
  background: var(--surface-2);
}
.attr-item strong {
  font-size: 15px;
  font-weight: 700;
}
.attr-item small {
  font-size: 11.5px;
  color: var(--muted);
}
</style>
