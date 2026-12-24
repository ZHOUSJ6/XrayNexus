<script setup lang="ts">
import { computed, ref, shallowRef } from 'vue'
import type { AnalysisReport, AnalysisRow, NodeInfo } from '../lib/api'
import { METRICS, metricText, rankingPageQuery, remainderTitle, useTrafficRanking } from '../lib/traffic'
import ModalDrawer from './ModalDrawer.vue'
import TrafficRankRows from './TrafficRankRows.vue'

const props = defineProps<{
  report: AnalysisReport
  nodes: NodeInfo[]
  showDetails?: boolean
}>()
const emit = defineEmits<{ drill: [row: AnalysisRow]; expired: [] }>()

const pageSize = 20
const detail = shallowRef<{ report: AnalysisReport; row: AnalysisRow }>()
const page = ref(1)
const pages = computed(() => Math.ceil((detail.value?.row.remaining || 0) / pageSize))
const retry = ref(0)

function select(row: AnalysisRow) {
  if (row.remaining) {
    page.value = 1
    detail.value = { report: props.report, row }
  } else {
    detail.value = undefined
    emit('drill', row)
  }
}

const query = computed(() => {
  if (!detail.value) return ''
  const { report } = detail.value
  return rankingPageQuery(report, report.limit + (page.value - 1) * pageSize, pageSize)
})
const { report: result, analysisBusy, analysisErr } = useTrafficRanking(query, () => String(retry.value), () => emit('expired'))
const pageReport = computed(() => {
  if (!result.value || !detail.value) return
  const kind = detail.value.row.kind === 'other' ? 'known' : 'unknown'
  return { ...result.value, rows: result.value.rows.filter((row) => row.kind === kind) }
})
</script>

<template>
  <TrafficRankRows :report="report" :nodes="nodes" :show-details="showDetails" @select="select" />
  <Teleport to="body">
    <ModalDrawer
      v-if="detail"
      drawer
      :title="remainderTitle(detail.row)"
      :subtitle="METRICS[detail.report.metric] + ' ' + metricText(detail.row, detail.report.metric)"
      @close="detail = undefined"
    >
      <div v-if="analysisErr" class="banner danger" role="alert">
        <span>{{ analysisErr }}</span>
        <button class="btn btn-sm" @click="retry++">重试</button>
      </div>
      <div v-else-if="analysisBusy" class="empty" role="status">正在加载…</div>
      <div v-else-if="pageReport?.rows.length" :key="page" class="remainder-list">
        <TrafficRankRows :report="pageReport" :nodes="nodes" :show-details="showDetails" @select="select" />
      </div>
      <div v-else class="empty">排行已更新，本页暂无记录</div>
      <template v-if="pages > 1" #footer>
        <button class="btn btn-sm" :disabled="page === 1 || analysisBusy" @click="page--">上一页</button>
        <span class="num" aria-live="polite">{{ page }} / {{ pages }}</span>
        <button class="btn btn-sm" :disabled="page === pages || analysisBusy" @click="page++">下一页</button>
      </template>
    </ModalDrawer>
  </Teleport>
</template>

<style scoped>
.remainder-list {
  overflow-y: auto;
  overscroll-behavior: contain;
}
</style>
