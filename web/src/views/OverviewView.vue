<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  Activity,
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  Cpu,
  Server,
} from '@lucide/vue'
import TrendChart from '../components/TrendChart.vue'
import TrafficRanking from '../components/TrafficRanking.vue'
import { drillTarget, rankingGroups, useTrafficRanking } from '../lib/traffic'
import {
  api,
  ApiError,
  browserTimeZone,
  browserTimeZoneLabel,
  bytes,
  nextLocalDayStart,
  roleLabel,
  speed,
  toLocalInput,
  total,
  type AnalysisRow,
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
  expired: []
}>()

const allNodes = computed(() => [
  ...props.data.nodes,
  ...(props.data.deleted_nodes || []).map((n) => ({ ...n, name: `${n.name}（已删除）` })),
])

const rankGroup = ref('category')
const ranking = computed(() => {
  if (!props.data.nodes.length && !(props.data.deleted_nodes?.length)) return ''
  const group = rankingGroups(rankGroup.value).join(',')
  const q = new URLSearchParams({ group, period: props.period, limit: '5', tz: browserTimeZone() })
  if (props.selectedNode) q.set('f.node', props.selectedNode)
  return q.toString()
})
const { report, analysisBusy, analysisErr } = useTrafficRanking(ranking, () => props.data.now, () => emit('expired'))

function openRanking(row?: AnalysisRow) {
  const target = row && report.value ? drillTarget(report.value.group, row) : { group: rankGroup.value }
  emit('openTraffic', { ...target, node: props.selectedNode || undefined, period: props.period })
}

const liveNodes = ref<LiveNode[]>([])
const hosts = ref<HostResource[]>([])
const tzLabel = browserTimeZoneLabel()

let loadSeq = 0
async function loadExtras() {
  const id = ++loadSeq
  const q = props.selectedNode ? '?node=' + encodeURIComponent(props.selectedNode) : ''
  try {
    const [live, sys] = await Promise.all([
      api<{ nodes: LiveNode[] }>('live' + q),
      api<{ nodes: HostResource[] }>('systems?tz=' + encodeURIComponent(browserTimeZone())),
    ])
    if (id !== loadSeq) return
    liveNodes.value = live.nodes || []
    hosts.value = sys.nodes || []
  } catch (e) {
    if (id !== loadSeq) return
    liveNodes.value = []
    if (e instanceof ApiError && e.status === 401) emit('expired')
  }
}
watch([() => props.data.now, () => props.selectedNode], loadExtras, { immediate: true })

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
  const trafficSources = props.selectedNode
    ? visibleNodes.value
    : [...props.data.nodes, ...(props.data.deleted_nodes || [])]
  for (const n of trafficSources) {
    up += n.uplink_bytes || 0
    down += n.downlink_bytes || 0
    entry += n.entry_bytes || 0
    relay += n.relay_bytes || 0
  }
  for (const n of visibleNodes.value) {
    active += n.active_connections || 0
    if (n.online) online++
  }
  const all = up + down
  const unknown = Math.max(0, all - entry - relay)
  return { up, down, all, entry, relay, unknown, active, online, total: visibleNodes.value.length }
})

const liveStats = computed(() => {
  const fresh = liveNodes.value.filter((n) => n.fresh && (!props.selectedNode || n.id === props.selectedNode))
  if (!fresh.length) return
  let upBps = 0
  let downBps = 0
  const ips = new Set<string>()
  for (const n of fresh) {
    for (const f of n.flows || []) {
      upBps += f.up_bps || 0
      downBps += f.down_bps || 0
      if (f.source_ip) ips.add(f.source_ip)
    }
  }
  return { upBps, downBps, ips: ips.size }
})

const hostMap = computed(() => new Map(hosts.value.map((h) => [h.id, h])))

const reportedBuckets = computed(() => props.data.series.filter((p) => p.reported).length)

function onPickBucket(at: string) {
  const begin = Date.parse(at)
  if (!Number.isFinite(begin)) return
  const endMs = props.period === '24h' ? begin + 3600_000 : nextLocalDayStart(begin)
  const bucket = props.data.series.find((p) => p.at === at)
  emit('openTraffic', {
    node: props.selectedNode || undefined,
    start: toLocalInput(begin),
    end: toLocalInput(endMs),
    note: bucket && !bucket.reported ? '所选时段无节点上报（缺失），空结果不代表流量为 0。' : undefined,
  })
}

</script>

<template>
  <div class="toolbar overview-filter">
    <select
      v-if="data.mode !== 'standalone'"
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

  <!-- Summary -->
  <section class="bento-4">
    <div class="kpi kpi-accent">
      <div class="kpi-label">
        <span>周期流量</span>
        <span class="tag">双向</span>
      </div>
      <div class="kpi-val">{{ bytes(sums.all) }}</div>
      <div class="kpi-foot num">
        <span style="color: var(--down)"><ArrowDownLeft :size="12" style="vertical-align: -2px" /> {{ bytes(sums.down) }}</span>
        <span style="color: var(--up)"><ArrowUpRight :size="12" style="vertical-align: -2px" /> {{ bytes(sums.up) }}</span>
      </div>
    </div>

    <div class="kpi">
      <div class="kpi-label">
        <span>实时下载</span>
      </div>
      <div class="kpi-val">{{ speed(liveStats?.downBps) }}</div>
      <div class="kpi-foot num">
        <span>上传 {{ speed(liveStats?.upBps) }}</span>
      </div>
    </div>

    <div class="kpi">
      <div class="kpi-label">
        <span>在线节点</span>
      </div>
      <div class="kpi-val">{{ sums.online }} <span style="font-size: 15px; font-weight: 500; color: var(--muted)">/ {{ sums.total }}</span></div>
      <div v-if="sums.total > sums.online" class="kpi-foot">{{ sums.total - sums.online }} 个离线</div>
    </div>

    <button class="kpi" style="text-align: left; cursor: pointer" @click="emit('openLive')">
      <div class="kpi-label">
        <span>活跃连接</span>
        <ArrowRight :size="15" />
      </div>
      <div class="kpi-val">{{ sums.active }}</div>
      <div class="kpi-foot num">
        <span>在线 IP {{ liveStats?.ips ?? '—' }}</span>
      </div>
    </button>
  </section>

  <!-- Hero Traffic Trend -->
  <section class="card">
    <div class="card-head">
      <div>
        <h2 class="card-title">流量趋势</h2>
        <p class="card-sub">
          {{ tzLabel }} · {{ period === '24h' ? '每小时' : '每日' }} · 已上报 {{ reportedBuckets }}/{{ data.series.length }} 时段
        </p>
      </div>
      <div class="toolbar">
        <span class="legend-dot"><i style="background: var(--down)"></i>下载</span>
        <span class="legend-dot"><i style="background: var(--up)"></i>上传</span>
      </div>
    </div>

    <TrendChart
      v-if="sums.all > 0"
      :points="data.series"
      :hourly="period === '24h'"
      :dark="dark"
      :height="180"
      clickable
      @pick="onPickBucket"
    />
    <div v-else class="empty">
      <Activity :size="24" />
      <h3>{{ data.nodes.length ? '该时段暂无流量上报' : '还没有接入节点' }}</h3>
    </div>
  </section>

  <section v-if="data.nodes.length || sums.all > 0" class="bento-2 dashboard-lists">
    <div class="card">
      <div class="card-head">
        <div class="segmented" role="group" aria-label="流量排行">
          <button
            v-for="(label, group) in { category: '业务', service: '服务', source_ip: '来源 IP' }"
            :key="group"
            :class="{ active: rankGroup === group }"
            :aria-pressed="rankGroup === group"
            @click="rankGroup = group"
          >{{ label }}</button>
        </div>
        <button class="btn-ghost btn-sm" @click="openRanking()">全部 <ArrowRight :size="13" /></button>
      </div>
      <div v-if="analysisErr" class="banner danger" role="alert">{{ analysisErr }}</div>
      <div v-if="report?.gaps" class="banner warn">上报缺口 {{ report.gaps }} 处</div>
      <TrafficRanking v-if="report?.rows.length" :report="report" :nodes="allNodes" @drill="openRanking" @expired="emit('expired')" />
      <div v-else-if="!analysisErr" class="empty">{{ analysisBusy ? '正在汇总…' : '暂无流量记录' }}</div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2 class="card-title"><Server :size="16" />节点与套餐</h2>
      </div>
      <div v-if="!visibleNodes.length" class="empty" style="padding: 24px 0">
        <h3>暂无节点</h3>
      </div>
      <div v-else class="list">
        <button
          v-for="n in visibleNodes"
          :key="n.id"
          class="list-row clickable"
          @click="emit('openTraffic', { node: n.id, period, group: 'category' })"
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
              <template v-else-if="hostMap.get(n.id)?.sample">
                · 本月网卡 {{ bytes(hostMap.get(n.id)!.rx + hostMap.get(n.id)!.tx) }}
              </template>
              <template v-else-if="!hostMap.get(n.id)?.sample">活跃连接 {{ n.active_connections }}</template>
            </div>
          </div>
          <div class="row-right num" style="font-weight: 650">{{ bytes(total(n)) }}</div>
        </button>
      </div>
      <div v-if="data.mode !== 'standalone' && sums.all" class="attribution row-meta num">
        <span v-if="sums.entry">入口 {{ bytes(sums.entry) }}</span>
        <span v-if="sums.relay">中转 {{ bytes(sums.relay) }}</span>
        <span v-if="sums.unknown">未归属 {{ bytes(sums.unknown) }}</span>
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
.dashboard-lists {
  align-items: start;
}
.dashboard-lists .card-head { margin-bottom: 8px; }
.dashboard-lists .row-title {
  white-space: normal;
  overflow-wrap: anywhere;
  flex-wrap: wrap;
}
.attribution {
  display: flex;
  gap: 4px 16px;
  flex-wrap: wrap;
  padding: 10px 0 0;
  border-top: 1px solid var(--border);
}
@media (max-width: 540px) {
  .overview-filter { flex-wrap: nowrap; }
  .overview-filter .select { flex: 1; text-overflow: ellipsis; padding-inline: 7px; }
  .overview-filter .segmented { flex: none; }
  .overview-filter .spacer { display: none; }
  .segmented button { padding-inline: 8px; }
  .dashboard-lists .btn-sm { padding-inline: 3px; }
}
</style>
