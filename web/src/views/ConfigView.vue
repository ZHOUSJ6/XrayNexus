<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  Check,
  ChevronRight,
  Copy,
  FileCode2,
  GitCompare,
  KeyRound,
  Network,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Save,
  Search,
  ShieldAlert,
  Square,
  Upload,
  Users,
} from '@lucide/vue'
import ConfigCanvas from '../components/ConfigCanvas.vue'
import ConfigTreeNode from '../components/ConfigTreeNode.vue'
import ModalDrawer from '../components/ModalDrawer.vue'
import SubscriptionsPanel from '../components/SubscriptionsPanel.vue'
import UserLimits from '../components/UserLimits.vue'
import { userLimitDraft, userLimitPayload } from '../lib/userLimits'
import UsersPanel from '../components/UsersPanel.vue'
import {
  api,
  ApiError,
  bytes,
  displayUser,
  geoBadgeText,
  outcomeLabel,
  type ConfigDoc,
  type Edit,
  type GeoInfo,
  type InboundExportMeta,
  type ManagedState,
  type NodeInfo,
  type RangeHandoff,
  type SubjectLink,
  type UnifiedUser,
} from '../lib/api'
import { diffEntries, diffSummary } from '../lib/diff'

const props = defineProps<{
  nodes: NodeInfo[]
  standalone?: boolean
  initialTab?: 'core' | 'users' | 'access' | 'subs'
  initialNode?: string
  initialPolicy?: SubjectLink
}>()

const emit = defineEmits<{
  expired: []
  changed: []
  openTraffic: [handoff: RangeHandoff]
}>()

const tab = ref<'core' | 'users' | 'access' | 'subs'>(props.initialTab || 'core')
const presetSubUser = ref<UnifiedUser>()
watch(tab, (t) => {
  if (t !== 'subs') presetSubUser.value = undefined
})

function openSubForUser(u: UnifiedUser) {
  presetSubUser.value = { ...u }
  tab.value = 'subs'
}
const activeNodes = computed(() => props.nodes.filter((n) => !n.revoked))
const selectedNode = ref(props.initialNode || props.initialPolicy?.node || activeNodes.value[0]?.id || props.nodes[0]?.id || '')

watch(
  () => props.nodes,
  (list) => {
    if (!list.length) {
      selectedNode.value = ''
      return
    }
    if (!selectedNode.value || !list.some((n) => n.id === selectedNode.value)) {
      selectedNode.value = list.find((n) => !n.revoked)?.id || list[0].id
    }
  },
  { immediate: true },
)

watch(
  () => props.initialTab,
  (v) => {
    if (v) tab.value = v
  },
)

// ==================== TAB 1: XRAY CORE CONFIG ====================
watch(() => props.initialNode, node => {
  if (node) {
    selectedNode.value = node
    tab.value = 'core'
  }
})

const managed = ref<ManagedState>()
const versions = ref<{ revision: number; created_at: string }[]>([])
const chosenRev = ref<number>(0)
const lastRev = ref<number>(0)
const rawText = ref('')
const loadedText = ref('')
const doc = ref<ConfigDoc>()
const origin = ref<{ label: string; document: Record<string, unknown> }>()
const runningDoc = ref<{ revision: number; document: Record<string, unknown> }>()

const editorMode = ref<'canvas' | 'tree' | 'raw'>('canvas')
const coreBusy = ref(false)
const coreNotice = ref('')
const inboundMeta = ref<Record<string, InboundExportMeta>>({})

function onMetaSaved(tag: string, meta: InboundExportMeta) {
  inboundMeta.value[tag] = meta
  coreNotice.value = `已保存入站「${tag}」的订阅参数`
}

const coreErr = ref('')
const controlToken = ref('')
const tokenCopied = ref(false)

const pendingCoreAction = ref<{ action: 'apply' | 'start' | 'stop' | 'restart' | 'control_key'; title: string; detail: string; save?: boolean }>()
let mgrPoll = 0

const changes = computed(() => {
  if (!origin.value || !doc.value) return []
  return diffEntries(origin.value.document, doc.value.document)
})

const dirty = computed(() => !chosenRev.value || rawText.value !== loadedText.value || changes.value.length > 0)
const online = computed(() => managed.value?.enrolled && managed.value.state !== 'offline')
const hasRiskChanges = computed(() => changes.value.some((c) => c.risk))
const hasUnsafeChanges = computed(() => changes.value.some((c) => c.unsafe))

const applyDiffEntries = computed(() => {
  if (!doc.value) return []
  if (runningDoc.value && runningDoc.value.revision === managed.value?.applied)
    return diffEntries(runningDoc.value.document, doc.value.document)
  return chosenRev.value || changes.value.length ? changes.value : diffEntries({}, doc.value.document)
})

let nodeEpoch = 0
watch(selectedNode, () => {
  nodeEpoch++
  inboundMeta.value = {}
  clearInterval(mgrPoll)
  managed.value = undefined
  runningDoc.value = undefined
  doc.value = undefined
  origin.value = undefined
  pendingCoreAction.value = undefined
  versions.value = []
  chosenRev.value = lastRev.value = 0
  loadedText.value = rawText.value = coreNotice.value = coreErr.value = controlToken.value = ''
  coreBusy.value = false
}, { flush: 'sync' })

async function runCore(work: () => Promise<unknown>) {
  if (coreBusy.value || pendingCoreAction.value) return
  const epoch = nodeEpoch
  coreBusy.value = true
  coreErr.value = ''
  try {
    await work()
  } catch (e) {
    if (epoch !== nodeEpoch) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else coreErr.value = (e as Error).message
  } finally {
    if (epoch === nodeEpoch) coreBusy.value = false
  }
}

function setRevision(loaded: ConfigDoc) {
  doc.value = loaded
  loadedText.value = rawText.value = loaded.text
  chosenRev.value = loaded.revision
  origin.value = { label: `v${loaded.revision}`, document: loaded.document }
}

async function loadCoreNode() {
  const node = selectedNode.value
  const epoch = nodeEpoch
  if (!node) return
  await runCore(async () => {
    const [manager, configs, meta] = await Promise.allSettled([
      api<ManagedState>(`nodes/${node}/manager`),
      api<{ versions: typeof versions.value }>(`nodes/${node}/configs`),
      api<{ items: Record<string, InboundExportMeta> }>(`nodes/${node}/inbound-meta`),
    ])
    if (epoch !== nodeEpoch) return
    if (meta.status === 'fulfilled') inboundMeta.value = meta.value.items || {}
    if (manager.status === 'rejected') throw manager.reason
    const m = manager.value
    managed.value = m
    syncMgrPoll()
    // Lifecycle controls remain available even without a configuration vault.
    if (configs.status === 'rejected') throw configs.reason
    versions.value = configs.value.versions || []
    // Refreshing status must not silently rebase an edited draft's If-Match.
    if (!rawText.value && !doc.value) {
      lastRev.value = versions.value[0]?.revision || 0
      const rev = m.applied && versions.value.some(v => v.revision === m.applied) ? m.applied : lastRev.value
      if (rev) await loadRevision(rev)
    }
    if (meta.status === 'rejected') throw meta.reason
  })
}

function syncMgrPoll() {
  clearInterval(mgrPoll)
  if (tab.value !== 'core' || !managed.value?.pending) return
  const epoch = nodeEpoch
  mgrPoll = window.setInterval(async () => {
    if (document.visibilityState !== 'visible' || coreBusy.value || pendingCoreAction.value) return
    try {
      const state = await api<ManagedState>(`nodes/${selectedNode.value}/manager`)
      if (epoch !== nodeEpoch || coreBusy.value || pendingCoreAction.value) return
      managed.value = state
      if (!state.pending) clearInterval(mgrPoll)
    } catch {
      /* retry next tick */
    }
  }, 2500)
}

async function loadRevision(rev: number) {
  const epoch = nodeEpoch
  const loaded = await api<ConfigDoc>(`nodes/${selectedNode.value}/configs?revision=${rev}`)
  if (epoch !== nodeEpoch) return
  setRevision(loaded)
  lastRev.value = versions.value[0]?.revision || 0
  coreNotice.value = `已载入配置版本 v${loaded.revision}`
}

async function selectRevision(event: Event) {
  const select = event.target as HTMLSelectElement
  const revision = Number(select.value)
  await runCore(() => loadRevision(revision))
  select.value = String(chosenRev.value)
}

async function previewDoc(edit?: Edit, save = false): Promise<ConfigDoc> {
  const epoch = nodeEpoch
  const next = await api<ConfigDoc>(
    `nodes/${selectedNode.value}/configs`,
    { text: rawText.value, edit, save },
    undefined,
    save ? lastRev.value : undefined,
  )
  if (epoch !== nodeEpoch) throw new Error('目标节点已切换')
  doc.value = next
  rawText.value = next.text
  if (!edit && !save && !origin.value) {
    origin.value = { label: '校验的原文', document: next.document }
  }
  return next
}

async function validateRaw() {
  if (!selectedNode.value || !rawText.value.trim()) {
    coreErr.value = '请先粘贴或导入 Xray JSON 配置'
    return
  }
  await runCore(async () => {
    await previewDoc()
    coreNotice.value = '配置结构校验通过'
  })
}

async function applyStructuredEdit(edit: Edit) {
  if (!selectedNode.value) return
  await runCore(async () => {
    await previewDoc(edit)
    coreNotice.value = '已更新配置草稿（尚未保存版本）'
  })
}

async function applyEditBatch(edits: Edit[], notice: string) {
  if (!selectedNode.value || !edits.length) return
  const epoch = nodeEpoch
  const prevText = rawText.value
  const prevDoc = doc.value
  await runCore(async () => {
    try {
      for (const e of edits) {
        await previewDoc(e)
      }
      coreNotice.value = notice || '已更新配置草稿（尚未保存版本）'
    } catch (err) {
      if (epoch !== nodeEpoch) return
      rawText.value = prevText
      doc.value = prevDoc
      throw err
    }
  })
}

async function initBlankConfig() {
  if (!selectedNode.value || coreBusy.value || pendingCoreAction.value) return
  const starter = JSON.stringify(
    {
      log: { loglevel: 'warning' },
      inbounds: [],
      outbounds: [
        { tag: 'direct', protocol: 'freedom', settings: {} },
        { tag: 'block', protocol: 'blackhole', settings: {} },
      ],
      routing: {
        domainStrategy: 'AsIs',
        rules: [],
      },
    },
    null,
    2,
  )
  rawText.value = starter
  origin.value = undefined
  await runCore(async () => {
    const parsed = await previewDoc()
    origin.value = { label: '空白编排画布', document: parsed.document }
    coreNotice.value = '已创建空白编排画布，请新建入站并拖动连线组合配置'
  })
}

async function saveRevision() {
  const saved = await previewDoc(undefined, true)
  setRevision(saved)
  lastRev.value = saved.revision
  versions.value.unshift({ revision: saved.revision, created_at: new Date().toISOString() })
  coreNotice.value = `已加密保存为新版本 v${saved.revision}`
  emit('changed')
  return saved.revision
}

async function prepareSave(apply: boolean) {
  const epoch = nodeEpoch
  await runCore(async () => {
    if (dirty.value) {
      if (!rawText.value.trim()) throw new Error('请先粘贴或导入 Xray JSON 配置')
      // Structured edits can temporarily contain unresolved references.
      await previewDoc()
      if (hasUnsafeChanges.value) throw new Error('变更包含超出安全数值范围的整数，请检查 JSON 原文')
    }
    if (!apply) return saveRevision()
    const applied = managed.value?.applied
    if (applied && runningDoc.value?.revision !== applied) {
      const running = await api<ConfigDoc>(`nodes/${selectedNode.value}/configs?revision=${applied}`)
      if (epoch !== nodeEpoch) return
      runningDoc.value = { revision: applied, document: running.document }
    }
    if (tab.value === 'core') askCoreAction('apply')
  })
}

const fileInput = ref<HTMLInputElement>()
async function onImportFile(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  const epoch = nodeEpoch
  await runCore(async () => {
    const text = await file.text()
    if (epoch !== nodeEpoch) return
    rawText.value = text
    const parsed = await previewDoc()
    if (!chosenRev.value) origin.value = { label: `导入文件 (${file.name})`, document: parsed.document }
    coreNotice.value = `已导入并校验 ${file.name}`
  })
}

function askCoreAction(action: 'apply' | 'start' | 'stop' | 'restart' | 'control_key') {
  coreErr.value = ''
  const nodeName = props.nodes.find((n) => n.id === selectedNode.value)?.name || selectedNode.value
  if (action === 'apply') {
    pendingCoreAction.value = {
      action,
      save: dirty.value,
      title: dirty.value ? `保存并应用至「${nodeName}」` : `向「${nodeName}」应用配置 v${chosenRev.value}`,
      detail: '应用会校验并热重启 Xray 核心，可能短暂中断现有连接。若启动失败将自动回滚至原配置。',
    }
  } else if (action === 'control_key') {
    pendingCoreAction.value = {
      action,
      title: `为「${nodeName}」生成托管令牌`,
      detail: '新生成的 nc_ 令牌将替换旧托管令牌，仅展示一次，需部署至节点 supervisor 凭据文件。',
    }
  } else {
    const names = { start: '启动核心', stop: '停止核心', restart: '重启核心' }
    pendingCoreAction.value = {
      action,
      title: `在「${nodeName}」执行${names[action]}`,
      detail: action === 'stop' ? '停止核心将中断该节点的代理流量转发。' : '仅影响当前选中的单个节点。',
    }
  }
}

async function execCoreAction() {
  const req = pendingCoreAction.value
  if (!req || !selectedNode.value) return
  const epoch = nodeEpoch
  const node = selectedNode.value
  pendingCoreAction.value = undefined
  await runCore(async () => {
    const revision = req.save ? await saveRevision() : chosenRev.value
    if (epoch !== nodeEpoch) return
    const res = await api<{ operation_id?: number; outcome?: string; token?: string }>(
      `nodes/${node}/manager`,
      { action: req.action, revision: req.action === 'apply' ? revision : undefined, confirm: true },
    ).catch(e => {
      if (req.save && !(e instanceof ApiError && e.status === 401))
        throw new Error(`v${revision} 已保存，应用下发失败：${(e as Error).message}`)
      throw e
    })
    if (epoch !== nodeEpoch) return
    if (res.token) {
      controlToken.value = res.token
      tokenCopied.value = false
      coreNotice.value = '已生成新的托管令牌，请立即复制保存'
    } else {
      coreNotice.value = (req.save ? `v${revision} 已保存，` : '') + `已下发操作 #${res.operation_id}（${outcomeLabel[res.outcome || ''] || res.outcome}）`
    }
    emit('changed')
  })
  if (epoch === nodeEpoch && !coreErr.value) await loadCoreNode()
}

async function copyText(text: string, flag?: { value: boolean }) {
  try {
    await navigator.clipboard.writeText(text)
    if (flag) {
      flag.value = true
      setTimeout(() => (flag.value = false), 1800)
    }
  } catch {
    /* ignore */
  }
}

// ==================== TAB 2: ACCESS POLICIES & IDENTITY ALIAS ====================
interface AccessItem {
  kind: 'user' | 'ip'
  subject: string
  mode: 'normal' | 'block' | 'allow'
  note: string
  tags: string
  quota: number
  expiry: number
  reset_days?: number
  last_reset_at?: string | null
  max_ips: number
  max_connections: number
  alias: string
  client_label?: string
  inbound_tag?: string
  protocol?: string
  geo?: GeoInfo
  used: number
  uplink?: number
  downlink?: number
  first_at: string | null
  last_at: string | null
}

const accessKind = ref<'user' | 'ip'>(props.initialPolicy?.kind || 'user')
const policyNodeId = ref('')
const policyNode = computed({
  get: () => policyNodeId.value || selectedNode.value,
  set: (node: string) => { policyNodeId.value = node },
})
const userTab = computed(() => tab.value === 'users' || (tab.value === 'access' && accessKind.value === 'user'))
const policyLink = ref<SubjectLink>()
function openNative(node?: string, subject?: string) {
  accessKind.value = 'user'
  accessSearch.value = ''
  if (node) policyNode.value = node
  policyLink.value = node && subject ? { node, kind: 'user', subject } : undefined
  tab.value = 'access'
}

function openIPPolicies() {
  accessKind.value = 'ip'
  accessSearch.value = ''
  tab.value = 'access'
}

const accessSearch = ref('')
const accessItems = ref<AccessItem[]>([])
const accessAllowlist = ref(false)
const accessBusy = ref(false)
const accessErr = ref('')
const accessNotice = ref('')

const editingSubject = ref<AccessItem>()
const editAlias = ref('')
const editOriginAlias = ref('')
const editMode = ref<'normal' | 'block' | 'allow'>('normal')
const editNote = ref('')
const editTags = ref('')
const limits = ref(userLimitDraft())
const editResetUsage = ref(false)
const editConfirmAllow = ref(false)
const editIsNewIP = ref(false)
const editSubjectInput = ref('')
const policyBusy = ref(false)
const policyErr = ref('')

function policyName(item: AccessItem) {
  return item.kind === 'ip' ? item.note || item.subject : displayUser(item.subject, item.alias || item.client_label)
}

const policySubtitle = computed(() => {
  const s = editingSubject.value
  if (!s) return ''
  if (s.kind === 'user') {
    const node = props.nodes.find((n) => n.id === policyNode.value)
    return ['节点限制', node?.name, s.inbound_tag, s.client_label !== policyName(s) && s.client_label].filter(Boolean).join(' · ')
  }
  const badge = geoBadgeText(s.geo)
  return [s.note ? s.subject : '来源 IP 准入策略', badge].filter(Boolean).join(' · ')
})

let accessSeq = 0
async function loadAccess(link?: SubjectLink) {
  const seq = ++accessSeq
  if (!policyNode.value || tab.value !== 'access') return
  accessBusy.value = true
  accessErr.value = ''
  try {
    const q = new URLSearchParams({ kind: accessKind.value })
    const search = link?.subject || accessSearch.value.trim()
    if (search) q.set('q', search)
    const res = await api<{ items: AccessItem[]; allowlist: boolean }>(`nodes/${policyNode.value}/access?` + q)
    if (seq !== accessSeq) return
    accessAllowlist.value = !!res.allowlist
    if (link) {
      const hit = res.items?.find((item) => item.subject === link.subject)
      if (hit) openPolicyEditor(hit)
      else if (link.kind === 'ip') openNewIPRule(link.subject)
      else accessErr.value = '未找到该用户的策略记录'
    } else {
      accessItems.value = res.items || []
    }
  } catch (e) {
    if (seq !== accessSeq) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else accessErr.value = (e as Error).message
  } finally {
    if (seq === accessSeq) accessBusy.value = false
  }
}

function openPolicyEditor(item: AccessItem, isNew = false) {
  editingSubject.value = item
  editIsNewIP.value = isNew
  editSubjectInput.value = item.subject
  editAlias.value = item.alias || ''
  editOriginAlias.value = item.alias || ''
  editMode.value = item.mode || 'normal'
  editNote.value = item.note || ''
  editTags.value = item.tags || ''
  limits.value = userLimitDraft(item)
  editResetUsage.value = false
  editConfirmAllow.value = item.mode === 'allow'
  policyErr.value = ''
}

function openNewIPRule(subject = '') {
  openPolicyEditor(
    {
      kind: 'ip',
      subject,
      mode: subject ? 'normal' : 'block',
      note: '',
      tags: '',
      quota: 0,
      expiry: 0,
      max_ips: 0,
      max_connections: 0,
      alias: '',
      used: 0,
      first_at: null,
      last_at: null,
    },
    true,
  )
}

async function savePolicy() {
  const item = editingSubject.value
  if (!item || !policyNode.value) return
  policyBusy.value = true
  policyErr.value = ''
  const messages: string[] = []
  try {
    const subj = editIsNewIP.value ? editSubjectInput.value.trim() : item.subject
    if (!subj) throw new Error('请填写目标 IP')
    if (editMode.value === 'allow' && !editConfirmAllow.value) {
      throw new Error('请勾选确认启用 IP 白名单模式')
    }

    const aliasChanged = item.kind === 'user' && editAlias.value.trim() !== editOriginAlias.value.trim()
    const nextLimits = userLimitPayload(limits.value)

    const policyChanged =
      editIsNewIP.value ||
      editMode.value !== item.mode ||
      editNote.value !== item.note ||
      editTags.value !== item.tags ||
      nextLimits.quota !== item.quota ||
      nextLimits.reset_days !== (item.reset_days || 0) ||
      nextLimits.expiry !== item.expiry ||
      nextLimits.max_ips !== item.max_ips ||
      nextLimits.max_connections !== item.max_connections ||
      editResetUsage.value

    if (aliasChanged) {
      await api(`nodes/${policyNode.value}/fleet`, {
        user: subj,
        alias: editAlias.value.trim(),
        confirm: true,
      })
      messages.push(editAlias.value.trim() ? '身份别名已更新' : '身份别名已解除')
    }

    if (policyChanged || !aliasChanged) {
      await api(`nodes/${policyNode.value}/access`, {
        kind: item.kind,
        subject: subj,
        mode: editMode.value,
        note: editNote.value.trim(),
        tags: editTags.value.trim(),
        ...nextLimits,
        reset: editResetUsage.value,
        confirm_allow: editMode.value === 'allow' ? editConfirmAllow.value : false,
      })
      messages.push('准入策略已保存并下发')
    }

    editingSubject.value = undefined
    accessNotice.value = messages.join(' · ')
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else policyErr.value = (e as Error).message
  } finally {
    policyBusy.value = false
  }
}

// 从连接打开策略时精准查找，关闭抽屉后回到完整列表。搜索框只显示手动输入。
watch(
  () => props.initialPolicy,
  (link) => {
    if (!link) return
    tab.value = 'access'
    policyLink.value = link
    policyNode.value = link.node
    accessKind.value = link.kind
    accessSearch.value = ''
  },
  { immediate: true },
)

watch([tab, selectedNode], () => {
  if (tab.value === 'core') loadCoreNode()
  else {
    clearInterval(mgrPoll)
    pendingCoreAction.value = undefined
    controlToken.value = ''
  }
}, { immediate: true })

watch([tab, policyNode, accessKind, accessSearch, policyLink], ([t, , , , link], prev) => {
  accessItems.value = []
  accessNotice.value = ''
  if (t === 'access') loadAccess(link !== prev[4] ? link : undefined)
  else accessSeq++
}, { immediate: true })

watch(editingSubject, (item) => {
  if (!item) loadAccess()
})

onBeforeUnmount(() => { nodeEpoch++; clearInterval(mgrPoll) })
</script>

<template>
  <!-- Top Sub-tab & Node Selector -->
  <div class="toolbar config-nav">
    <div class="segmented" role="tablist">
      <button role="tab" :aria-selected="tab === 'core'" :class="{ active: tab === 'core' }" @click="tab = 'core'">
        Xray 配置
      </button>
      <button role="tab" :aria-selected="userTab" :class="{ active: userTab }" @click="!userTab && (tab = 'users')">
        用户管理
      </button>
      <button role="tab" :aria-selected="tab === 'access' && !userTab" :class="{ active: tab === 'access' && !userTab }" @click="openIPPolicies">
        IP 策略
      </button>
      <button role="tab" :aria-selected="tab === 'subs'" :class="{ active: tab === 'subs' }" @click="tab = 'subs'">
        订阅分发
      </button>
    </div>

    <div v-if="nodes.length && userTab" class="segmented" role="group" aria-label="用户视图">
      <button :class="{ active: tab === 'users' }" @click="tab = 'users'">统一用户</button>
      <button :class="{ active: tab === 'access' }" @click="openNative()">节点原生策略</button>
    </div>
    <select v-if="nodes.length && !standalone && tab === 'access'" v-model="policyNode" class="select" aria-label="策略节点">
      <option v-for="n in activeNodes" :key="n.id" :value="n.id">{{ n.name }}</option>
    </select>
    <select v-else-if="nodes.length && !standalone && tab === 'core'" v-model="selectedNode" :disabled="coreBusy || !!pendingCoreAction" class="select" aria-label="目标节点">
      <option v-for="n in activeNodes.length ? activeNodes : nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
    </select>
  </div>

  <div v-if="!nodes.length" class="card empty">
    <FileCode2 :size="26" />
    <h3>尚未添加节点</h3>
    <p>请先在「节点」页添加节点后再管理配置或策略。</p>
  </div>

  <!-- ==================== TAB 1: XRAY CORE CONFIG ==================== -->
  <template v-else-if="tab === 'core'">
    <!-- Core Lifecycle Bar -->
    <section class="card card-tight">
      <div class="toolbar">
        <div class="core-status">
          <span
            class="dot"
            :class="managed?.state === 'running' ? 'ok' : managed?.state === 'stopped' ? 'warn' : 'danger'"
          ></span>
          <strong>
            {{
              managed?.state === 'running'
                ? '核心运行中'
                : managed?.state === 'stopped'
                  ? '核心已停止'
                  : managed?.state === 'recovering'
                    ? '核心恢复中'
                    : managed?.enrolled
                      ? '托管离线'
                      : '未接入托管'
            }}
          </strong>
          <span v-if="managed?.version" class="tag mono">{{ managed.version }}</span>
          <span v-if="managed?.applied" class="tag accent">运行 v{{ managed.applied }}</span>
          <span v-if="managed?.pending" class="tag warn">排队：{{ managed.pending }}</span>
          <span v-else-if="managed?.result" class="tag">
            上次：{{ outcomeLabel[managed.result] || managed.result }}
          </span>
        </div>

        <div class="spacer"></div>

        <template v-if="managed?.enrolled">
          <button
            class="btn btn-sm"
            :disabled="coreBusy || !managed?.enrolled || managed?.state === 'offline'"
            @click="askCoreAction('restart')"
          >
            <RotateCw :size="13" />重启
          </button>
          <button
            class="btn btn-sm"
            :disabled="coreBusy || !managed?.enrolled || managed?.state === 'offline'"
            @click="askCoreAction('start')"
          >
            <Play :size="13" />启动
          </button>
          <button
            class="btn-danger btn-sm"
            :disabled="coreBusy || !managed?.enrolled || managed?.state === 'offline'"
            @click="askCoreAction('stop')"
          >
            <Square :size="12" />停止
          </button>
        </template>
        <button v-if="!standalone" class="btn-ghost btn-sm" :disabled="coreBusy" @click="askCoreAction('control_key')">
          <KeyRound :size="13" />托管令牌
        </button>
        <button class="btn-icon" :disabled="coreBusy" @click="loadCoreNode" aria-label="刷新托管状态">
          <RefreshCw :size="14" />
        </button>
      </div>

      <div v-if="controlToken" class="banner ok" style="margin-top: 10px; flex-wrap: wrap">
        <div style="min-width: 0; flex: 1">
          <div style="font-weight: 600">一次性托管令牌（仅展示本次）：</div>
          <code class="mono" style="word-break: break-all">{{ controlToken }}</code>
        </div>
        <button class="btn btn-sm" @click="copyText(controlToken, { get value() { return tokenCopied }, set value(v) { tokenCopied = v } })">
          <Check v-if="tokenCopied" :size="13" /><Copy v-else :size="13" />{{ tokenCopied ? '已复制' : '复制' }}
        </button>
      </div>
    </section>

    <div v-if="coreNotice" class="banner ok">
      <span>{{ coreNotice }}</span>
      <button class="btn-ghost btn-sm" @click="coreNotice = ''">关闭</button>
    </div>
    <div v-if="coreErr" class="banner danger" role="alert">{{ coreErr }}</div>

    <!-- Redacted Diff Preview (Never renders secret values) -->
    <details v-if="changes.length" class="fold" open>
      <summary>
        <span style="display: inline-flex; align-items: center; gap: 8px">
          <GitCompare :size="15" style="color: var(--accent)" />
          脱敏变更清单 · {{ diffSummary(changes) }}
          <span class="field-hint">对比 {{ origin?.label }}</span>
        </span>
        <span v-if="hasRiskChanges" class="tag warn">可能影响现有连接</span>
      </summary>
      <div class="fold-body">
        <div v-if="hasUnsafeChanges" class="banner danger">
          <span>检测到超出 JS 安全整数范围的数值变更，请通过 JSON 原文编辑后再保存。</span>
        </div>
        <div class="diff-list">
          <div v-for="(c, i) in changes" :key="i" class="diff-item">
            <span class="tag" :class="c.kind === 'add' ? 'ok' : c.kind === 'remove' ? 'danger' : 'accent'">
              {{ c.kind === 'add' ? '新增' : c.kind === 'remove' ? '删除' : '修改' }}
            </span>
            <span class="diff-path">{{ c.label }}</span>
            <span v-if="c.risk" class="tag warn">中断风险</span>
          </div>
        </div>
      </div>
    </details>

    <!-- Main Config Editor Card -->
    <section class="card" style="display: flex; flex-direction: column; gap: 16px">
      <div class="toolbar editor-tools">
        <div class="segmented editor-modes" role="tablist" aria-label="配置编辑视图">
          <button :class="{ active: editorMode === 'canvas' }" @click="editorMode = 'canvas'">
            <Network :size="13" style="vertical-align: -2px; margin-right: 4px" />可视化连线
          </button>
          <button :class="{ active: editorMode === 'tree' }" @click="editorMode = 'tree'">结构编辑</button>
          <button :class="{ active: editorMode === 'raw' }" @click="editorMode = 'raw'">JSON 原文</button>
        </div>

        <div class="spacer"></div>

        <select v-if="versions.length" :value="chosenRev" :disabled="coreBusy" class="select" aria-label="配置版本" @change="selectRevision">
          <option v-for="v in versions" :key="v.revision" :value="v.revision">
            v{{ v.revision }} · {{ new Date(v.created_at).toLocaleDateString('zh-CN') }}
          </option>
        </select>

        <input ref="fileInput" type="file" accept=".json,.jsonc,application/json,text/plain" style="display: none" @change="onImportFile" />
        <button class="btn btn-sm" :disabled="coreBusy" @click="fileInput?.click()"><Upload :size="13" />导入</button>
        <button class="btn btn-sm" :disabled="coreBusy" @click="validateRaw">校验</button>
        <button v-if="dirty" class="btn btn-sm" :disabled="coreBusy" @click="prepareSave(false)">
          <Save :size="13" />仅保存
        </button>
        <button v-if="online" class="btn-primary btn-sm"
          :disabled="coreBusy || !!managed?.pending || (!dirty && chosenRev === managed?.applied)" @click="prepareSave(true)">
          {{ dirty ? '保存并应用' : `应用 v${chosenRev}` }}
        </button>
      </div>

      <!-- Editor View 0: Visual Drag-and-Drop Wiring Canvas -->
      <div v-if="editorMode === 'canvas'">
        <ConfigCanvas
          :key="selectedNode"
          :node-id="selectedNode"
          :inbound-meta="inboundMeta"
          @meta-saved="onMetaSaved"
          @expired="emit('expired')"
          :document="doc?.document"
          :busy="coreBusy"
          @apply-edits="applyEditBatch"
          @init-blank="initBlankConfig"
        />
      </div>

      <!-- Editor View 1: Tree -->
      <div v-else-if="editorMode === 'tree'">
        <div v-if="doc" class="tree-box">
          <ConfigTreeNode
            label="config"
            :value="doc.document"
            :path="[]"
            :disabled="coreBusy"
            @edit="applyStructuredEdit"
          />
        </div>
        <div v-else class="empty">
          <FileCode2 :size="24" />
          <h3>尚未载入配置</h3>
          <p>请点击「导入」上传已有 Xray JSON，或切到「JSON 原文」粘贴后点击「校验」。</p>
        </div>
      </div>

      <!-- Raw JSON -->
      <div v-else class="field">
        <textarea
          v-model="rawText"
          :disabled="coreBusy || !!pendingCoreAction"
          class="textarea"
          style="min-height: 360px"
          aria-label="Xray 配置原文"
          placeholder='粘贴 Xray JSON / JSONC 配置，点击上方「校验」后即可切到结构视图或保存…'
          spellcheck="false"
        ></textarea>
      </div>
    </section>

    <!-- Core Action Confirmation Modal -->
    <ModalDrawer
      v-if="pendingCoreAction"
      :title="pendingCoreAction.title"
      @close="pendingCoreAction = undefined"
    >
      <div class="banner warn">
        <span style="display: flex; align-items: flex-start; gap: 8px">
          <ShieldAlert :size="16" style="flex-shrink: 0; margin-top: 2px" />
          {{ pendingCoreAction.detail }}
        </span>
      </div>
      <div v-if="pendingCoreAction.action === 'apply' && applyDiffEntries.length" class="field">
        <div class="field-label">{{ managed?.applied ? `对比运行中 v${managed.applied}` : '草稿' }} 的脱敏变更：{{ diffSummary(applyDiffEntries) }}</div>
        <div class="diff-list">
          <div v-for="(c, i) in applyDiffEntries.slice(0, 10)" :key="i" class="diff-item">
            <span class="tag" :class="c.kind === 'add' ? 'ok' : c.kind === 'remove' ? 'danger' : 'accent'">
              {{ c.kind === 'add' ? '新增' : c.kind === 'remove' ? '删除' : '修改' }}
            </span>
            <span class="diff-path">{{ c.label }}</span>
          </div>
        </div>
      </div>
      <p v-else-if="pendingCoreAction.action === 'apply'" class="field-hint">
        {{ managed?.applied ? '与运行配置无结构差异' : '暂无运行版本可供对比' }}
      </p>
      <template #footer>
        <button class="btn" @click="pendingCoreAction = undefined">取消</button>
        <button class="btn-primary" :disabled="coreBusy" @click="execCoreAction">
          {{ coreBusy ? '执行中…' : '确认执行' }}
        </button>
      </template>
    </ModalDrawer>
  </template>

  <!-- ==================== TAB 2: UNIFIED USERS ==================== -->
  <template v-else-if="tab === 'users'">
    <UsersPanel
      :nodes="nodes"
      :standalone="standalone"
      @expired="emit('expired')"
      @changed="emit('changed')"
      @open-binding="openNative"
      @open-sub-for-user="openSubForUser"
      @open-traffic="emit('openTraffic', $event)"
    />
  </template>

  <!-- ==================== TAB 3: ACCESS POLICIES ==================== -->
  <template v-else-if="tab === 'access'">
    <section class="card">
      <div class="toolbar" style="margin-bottom: 14px">
        <div class="search-box">
          <Search :size="14" />
          <input v-model="accessSearch" type="search" class="input" aria-label="搜索策略" :placeholder="accessKind === 'ip' ? '搜索 IP、备注或标签' : '搜索用户、邮箱或标签'" />
        </div>

        <div class="spacer"></div>

        <button v-if="accessKind === 'ip'" class="btn-primary btn-sm" @click="openNewIPRule()">
          <Plus :size="13" />添加 IP 规则
        </button>
      </div>

      <div v-if="accessKind === 'ip' && accessAllowlist" class="banner warn" style="margin-bottom: 10px">
        已开启白名单，未列入的来源 IP 将被拒绝。
      </div>

      <div v-if="accessNotice" class="banner ok" style="margin-bottom: 10px">{{ accessNotice }}</div>
      <div v-if="accessErr" class="banner danger" style="margin-bottom: 10px">{{ accessErr }}</div>

      <div v-if="!accessItems.length" class="empty">
        <Users :size="24" />
        <h3>{{ accessBusy ? '加载中…' : '暂无记录' }}</h3>
        <p>{{ accessKind === 'user' ? '节点应用含客户端的配置或产生用户流量上报后将自动出现在此处。' : '点击右上角「添加 IP 规则」或等待连接上报。' }}</p>
      </div>

      <div v-else class="list">
        <button
          v-for="item in accessItems"
          :key="item.subject"
          class="list-row clickable subject-row"
          :title="item.subject"
          @click="openPolicyEditor(item)"
        >
          <div class="row-main">
            <div class="row-title">
              <span>{{ policyName(item) }}</span>
              <span v-if="item.inbound_tag" class="tag mono">{{ item.inbound_tag }}</span>
              <span v-if="item.mode === 'block'" class="tag danger">已禁用</span>
              <span v-else-if="item.mode === 'allow'" class="tag ok">白名单</span>
              <span v-if="item.reset_days" class="tag accent">每 {{ item.reset_days }} 天重置</span>
              <span v-if="item.tags" class="tag">{{ item.tags }}</span>
              <span v-if="item.kind === 'ip' && geoBadgeText(item.geo)" class="tag">{{ geoBadgeText(item.geo) }}</span>
            </div>
            <div v-if="item.kind === 'user' || item.note" class="row-meta num">
              <template v-if="item.kind === 'user'">
                <template v-if="item.note">{{ item.note }} · </template>
                已用 {{ bytes(item.used) }}
                <template v-if="item.quota"> / 限额 {{ bytes(item.quota) }}</template>
                <template v-if="item.max_ips"> · IP≤{{ item.max_ips }}</template>
                <template v-if="item.max_connections"> · 连接≤{{ item.max_connections }}</template>
              </template>
              <span v-else class="mono">{{ item.subject }}</span>
            </div>
          </div>
          <ChevronRight :size="15" aria-label="编辑" />
        </button>
      </div>
    </section>

    <!-- Policy Edit Slide-over Drawer -->
    <ModalDrawer
      v-if="editingSubject"
      drawer
      :title="editIsNewIP ? '新增 IP 规则' : policyName(editingSubject)"
      :subtitle="policySubtitle"
      @close="editingSubject = undefined"
    >
      <details v-if="editingSubject.kind === 'user'" class="disclosure">
        <summary>核对用户标识</summary>
        <span class="kv-v mono">{{ editingSubject.subject }}</span>
      </details>
      <div class="form-grid">
        <div v-if="editIsNewIP" class="field span-2">
          <label class="field-label">来源 IP 地址</label>
          <input v-model="editSubjectInput" class="input mono" placeholder="如 203.0.113.10 或 2001:db8::1" />
        </div>

        <div v-if="editingSubject.kind === 'user'" class="field span-2">
          <label class="field-label" for="pol-alias">身份别名（跨节点聚合用）</label>
          <input id="pol-alias" v-model="editAlias" class="input" placeholder="例如 alice（留空解除关联）" />
        </div>

        <div class="field">
          <label class="field-label" for="pol-note">备注</label>
          <input id="pol-note" v-model="editNote" class="input" placeholder="便于辨识的说明" />
        </div>
        <div class="field">
          <label class="field-label" for="pol-tags">标签</label>
          <input id="pol-tags" v-model="editTags" class="input" placeholder="如 vip, team-a" />
        </div>

        <div class="field span-2">
          <label class="field-label">准入模式</label>
          <select v-model="editMode" class="select" style="width: 100%">
            <option value="normal">正常（按限额放行）</option>
            <option value="block">拉黑 / 禁用</option>
            <option v-if="editingSubject.kind === 'ip'" value="allow">白名单放行</option>
          </select>
        </div>

        <label v-if="editMode === 'allow'" class="banner warn span-2" style="cursor: pointer; justify-content: flex-start">
          <input v-model="editConfirmAllow" type="checkbox" />
          <span>确认启用 IP 白名单模式（开启后未列入白名单的来源 IP 将全部被拒）</span>
        </label>

        <template v-if="editingSubject.kind === 'user'">
          <UserLimits v-model="limits" />
          <label class="span-2" style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer">
            <input v-model="editResetUsage" type="checkbox" />
            <span>立即重置已用流量基线（当前已用 {{ bytes(editingSubject.used) }}）</span>
          </label>
        </template>
      </div>

      <div v-if="policyErr" class="banner danger">{{ policyErr }}</div>

      <template #footer>
        <button class="btn" @click="editingSubject = undefined">取消</button>
        <button class="btn-primary" :disabled="policyBusy" @click="savePolicy">
          {{ policyBusy ? '保存中…' : '保存更改' }}
        </button>
      </template>
    </ModalDrawer>
  </template>

  <!-- ==================== TAB 4: SUBSCRIPTIONS ==================== -->
  <template v-else-if="tab === 'subs'">
    <SubscriptionsPanel
      :nodes="nodes"
      :selected-node="selectedNode"
      :standalone="standalone"
      :preset-user="presetSubUser"
      @expired="emit('expired')"
      @changed="emit('changed')"
    />
  </template>
</template>

<style scoped>
.config-nav {
  justify-content: space-between;
}
.config-nav .select {
  text-overflow: ellipsis;
}
@media (max-width: 540px) {
  .config-nav > * { width: 100%; }
  .config-nav .segmented button,
  .editor-modes button {
    flex: 1;
    padding-inline: 4px;
    font-size: 12px;
  }
  .editor-modes { width: 100%; }
  .editor-modes svg,
  .editor-tools .spacer { display: none; }
  .editor-tools .select { flex: 1 0 128px; padding-right: 8px; }
  .editor-tools .btn-sm { padding-inline: 7px; }
}
.subject-row .tag {
  max-width: 100%;
  overflow-wrap: anywhere;
  white-space: normal;
}

.core-status {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.subject-row .row-title {
  flex-wrap: wrap;
  white-space: normal;
}

.subject-row .row-title > span:first-child {
  overflow-wrap: anywhere;
}

.tree-box {
  padding: 10px;
  border-radius: 10px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  overflow-x: auto;
}

.diff-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.diff-item {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
}

.diff-path {
  color: var(--ink);
  font-weight: 500;
}

.pick-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 180px;
  overflow-y: auto;
  padding: 8px;
  border-radius: 8px;
  background: var(--surface-2);
}

.pick-item {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12.5px;
  cursor: pointer;
}

.token-box {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--surface-2);
  border: 1px solid var(--border);
}

.token-box code {
  font-size: 12px;
  word-break: break-all;
}
</style>
