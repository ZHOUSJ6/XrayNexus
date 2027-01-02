<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import {
  Activity,
  LayoutDashboard,
  LogOut,
  Moon,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Sliders,
  Sun,
} from '@lucide/vue'
import OverviewView from './OverviewView.vue'
import TrafficView from './TrafficView.vue'
import NodesView from './NodesView.vue'
import ConfigView from './ConfigView.vue'
import SystemView from './SystemView.vue'
import NodeTokenModal from '../components/NodeTokenModal.vue'
import {
  api,
  ApiError,
  browserTimeZone,
  shortTime,
  type NodeInfo,
  type Overview,
  type RangeHandoff,
  type SubjectLink,
} from '../lib/api'

const props = defineProps<{
  dark: boolean
}>()

const emit = defineEmits<{
  toggleTheme: []
  signedOut: []
}>()

type NavTab = 'overview' | 'traffic' | 'nodes' | 'config' | 'system'

const data = ref<Overview>()
const loadErr = ref('')
const refreshing = ref(false)

const activeTab = ref<NavTab>('overview')
const period = ref<'24h' | '7d' | '30d'>('24h')
const selectedNode = ref('')
const alertBadge = ref(0)

// Cross-view handoff state
const trafficInitTab = ref<'analysis' | 'live' | 'rules'>('analysis')
const trafficHandoff = ref<RangeHandoff>()
const configInitTab = ref<'core' | 'users' | 'access' | 'subs'>('core')
const configNode = ref<string>()
const configPolicyLink = ref<SubjectLink>()

// Node token modal state
const tokenModalMode = ref<'create' | 'rotate' | 'delete' | null>(null)
const tokenModalNode = ref<NodeInfo>()

const standalone = computed(() => data.value?.mode === 'standalone')

const navItems = computed(() => [
  { id: 'overview' as NavTab, label: '概览', icon: LayoutDashboard },
  { id: 'traffic' as NavTab, label: '流量', icon: Activity },
  { id: 'nodes' as NavTab, label: '节点', icon: Server },
  { id: 'config' as NavTab, label: '配置', icon: Sliders },
  { id: 'system' as NavTab, label: '系统', icon: ShieldCheck, badge: standalone.value ? 0 : alertBadge.value },
])

const pageTitle = computed(() => navItems.value.find((i) => i.id === activeTab.value)?.label || '概览')

let timer = 0
let overviewSeq = 0

async function loadOverview(showSpin = false) {
  const seq = ++overviewSeq
  if (showSpin) refreshing.value = true
  try {
    const q = new URLSearchParams({ period: period.value, tz: browserTimeZone() })
    if (selectedNode.value) q.set('node', selectedNode.value)
    const res = await api<Overview>('overview?' + q)
    if (seq !== overviewSeq) return
    if (selectedNode.value && !res.nodes.some((n) => n.id === selectedNode.value)) {
      selectedNode.value = ''
      return
    }
    data.value = res
    loadErr.value = ''
    if (res.mode !== 'standalone' && activeTab.value !== 'system') {
      api<{ incidents: { closed: string | null }[] }>('alerts')
        .then((a) => {
          alertBadge.value = (a.incidents || []).filter((i) => !i.closed).length
        })
        .catch(() => {})
    }
  } catch (e) {
    if (seq !== overviewSeq) return
    if (e instanceof ApiError && e.status === 401) {
      emit('signedOut')
    } else {
      loadErr.value = (e as Error).message
    }
  } finally {
    if (seq === overviewSeq) refreshing.value = false
  }
}

async function logout() {
  try {
    await api('logout', {})
  } catch {
    /* ignore */
  }
  emit('signedOut')
}

function selectTab(t: NavTab) {
  if (t !== 'traffic') {
    trafficHandoff.value = undefined
    trafficInitTab.value = 'analysis'
  }
  if (t !== 'config') {
    configNode.value = undefined
    configPolicyLink.value = undefined
    configInitTab.value = 'core'
  }
  activeTab.value = t
}

function openTraffic(handoff: RangeHandoff) {
  trafficInitTab.value = 'analysis'
  trafficHandoff.value = { ...handoff }
  selectTab('traffic')
}

function openLive() {
  trafficInitTab.value = 'live'
  trafficHandoff.value = { node: selectedNode.value || undefined }
  selectTab('traffic')
}

function openConfig(node: string) {
  configNode.value = node
  configPolicyLink.value = undefined
  configInitTab.value = 'core'
  selectTab('config')
}

function openPolicy(link: SubjectLink) {
  configInitTab.value = 'access'
  configPolicyLink.value = { ...link }
  selectTab('config')
}

function openNodeModal(mode: 'create' | 'rotate' | 'delete', node?: NodeInfo) {
  tokenModalMode.value = mode
  tokenModalNode.value = node
}

function onNodeModalDone() {
  if (tokenModalMode.value === 'delete' && tokenModalNode.value) {
    const deletedId = tokenModalNode.value.id
    if (configNode.value === deletedId) configNode.value = undefined
    if (selectedNode.value === deletedId) {
      selectedNode.value = ''
      return
    }
  }
  loadOverview(true)
}

watch([period, selectedNode], () => loadOverview())

onMounted(() => {
  document.title = 'Xray Nexus'
  loadOverview()
  timer = window.setInterval(() => {
    if (document.visibilityState === 'visible') loadOverview()
  }, 10000)
})

onBeforeUnmount(() => {
  clearInterval(timer)
  document.title = '登录'
})
</script>

<template>
  <div v-if="data" class="shell">
    <!-- Desktop Left Navigation Rail -->
    <aside class="rail" aria-label="主导航">
      <div class="brand">
        <div class="brand-mark">XN</div>
        <div class="brand-text">
          <div class="brand-name">Xray Nexus</div>
          <div class="brand-sub">{{ standalone ? '独立单机版' : data.version || '中央控制台' }}</div>
        </div>
      </div>

      <nav class="rail-nav">
        <button
          v-for="item in navItems"
          :key="item.id"
          class="nav-item"
          :class="{ active: activeTab === item.id }"
          @click="selectTab(item.id)"
        >
          <component :is="item.icon" :size="18" />
          <span>{{ item.label }}</span>
          <span v-if="item.badge" class="nav-badge num">{{ item.badge }}</span>
        </button>
      </nav>

      <div class="rail-foot">
        <div class="rail-actions">
          <button
            class="btn-ghost btn-sm"
            @click="emit('toggleTheme')"
            :aria-label="props.dark ? '切换浅色外观' : '切换深色外观'"
          >
            <Sun v-if="props.dark" :size="15" />
            <Moon v-else :size="15" />
            {{ props.dark ? '浅色' : '深色' }}
          </button>
          <button class="btn-ghost btn-sm" @click="logout" aria-label="退出登录">
            <LogOut :size="15" />退出
          </button>
        </div>
      </div>
    </aside>

    <!-- Main Column -->
    <div class="workspace">
      <header class="topbar">
        <div class="topbar-left">
          <div class="mobile-brand">
            <div class="brand-mark" style="width: 26px; height: 26px; font-size: 12px; border-radius: 8px">XN</div>
          </div>
          <h1 class="page-title">{{ pageTitle }}</h1>
          <span v-if="activeTab !== 'config'" class="pulse-meta num">
            <span class="dot ok" style="width: 6px; height: 6px; box-shadow: none"></span>
            更新于 {{ shortTime(data.now) }}
          </span>
        </div>

        <div class="topbar-right">
          <button
            v-if="!standalone && activeTab === 'overview' && !data.nodes.length"
            class="btn-primary btn-sm"
            @click="openNodeModal('create')"
          >
            <Plus :size="14" />添加节点
          </button>
          <button v-if="activeTab !== 'config'" class="btn-icon" @click="loadOverview(true)" aria-label="刷新数据" title="刷新数据">
            <RefreshCw :size="15" :class="{ spin: refreshing }" />
          </button>
          <button
            class="btn-icon mobile-only"
            @click="emit('toggleTheme')"
            :aria-label="props.dark ? '切换浅色' : '切换深色'"
          >
            <Sun v-if="props.dark" :size="15" /><Moon v-else :size="15" />
          </button>
          <button class="btn-icon mobile-only" @click="logout" aria-label="退出登录">
            <LogOut :size="15" />
          </button>
        </div>
      </header>

      <main class="content">
        <div v-if="loadErr" class="banner danger" role="alert">{{ loadErr }}</div>

        <OverviewView
          v-if="activeTab === 'overview'"
          :data="data"
          :period="period"
          :selected-node="selectedNode"
          :dark="props.dark"
          @update:period="period = $event"
          @update:selected-node="selectedNode = $event"
          @open-traffic="openTraffic"
          @open-live="openLive"
          @expired="emit('signedOut')"
        />

        <TrafficView
          v-else-if="activeTab === 'traffic'"
          :nodes="data.nodes"
          :deleted-nodes="data.deleted_nodes || []"
          :standalone="standalone"
          :dark="props.dark"
          :initial-tab="trafficInitTab"
          :handoff="trafficHandoff"
          :tick="data.now"
          @expired="emit('signedOut')"
          @open-policy="openPolicy"
        />

        <NodesView
          v-else-if="activeTab === 'nodes'"
          :nodes="data.nodes"
          :now="data.now"
          :standalone="standalone"
          @changed="loadOverview(true)"
          @expired="emit('signedOut')"
          @open-config="openConfig"
          @create-node="openNodeModal('create')"
          @rotate-node="openNodeModal('rotate', $event)"
          @delete-node="openNodeModal('delete', $event)"
          @open-traffic="openTraffic"
        />

        <ConfigView
          v-else-if="activeTab === 'config'"
          :nodes="data.nodes"
          :standalone="standalone"
          :initial-tab="configInitTab"
          :initial-node="configNode"
          :initial-policy="configPolicyLink"
          @changed="loadOverview(true)"
          @open-traffic="openTraffic"
          @expired="emit('signedOut')"
        />

        <SystemView
          v-else-if="activeTab === 'system'"
          :nodes="data.nodes"
          :deleted-nodes="data.deleted_nodes || []"
          :operations="data.operations"
          :standalone="standalone"
          :tick="data.now"
          @expired="emit('signedOut')"
          @alert-count="alertBadge = $event"
        />
      </main>
    </div>

    <!-- Mobile Fixed 5-Tab Bottom Bar -->
    <nav class="bottom-nav" aria-label="移动导航">
      <button
        v-for="item in navItems"
        :key="item.id"
        class="bottom-tab"
        :class="{ active: activeTab === item.id }"
        @click="selectTab(item.id)"
      >
        <component :is="item.icon" :size="19" />
        <span>{{ item.label }}</span>
        <i v-if="item.badge" class="bottom-dot"></i>
      </button>
    </nav>

    <!-- Node Create / Rotate / Delete Modal -->
    <NodeTokenModal
      v-if="tokenModalMode"
      :action="tokenModalMode"
      :node="tokenModalNode"
      @close="tokenModalMode = null"
      @done="onNodeModalDone"
      @expired="emit('signedOut')"
    />
  </div>
</template>

<style scoped>
.mobile-only {
  display: none;
}

@media (max-width: 860px) {
  .mobile-only {
    display: inline-grid;
  }
}
</style>
