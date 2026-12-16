<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  Check,
  Copy,
  FileCode2,
  GitCompare,
  KeyRound,
  Link2,
  Network,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Save,
  Search,
  Shield,
  ShieldAlert,
  Square,
  Upload,
  Users,
  Wand2,
} from '@lucide/vue'
import ConfigCanvas from '../components/ConfigCanvas.vue'
import ConfigTreeNode from '../components/ConfigTreeNode.vue'
import ConfigWizard from '../components/ConfigWizard.vue'
import ModalDrawer from '../components/ModalDrawer.vue'
import {
  api,
  ApiError,
  bytes,
  dateTime,
  geoBadgeText,
  outcomeLabel,
  parseLocalDateEndUnix,
  toLocalDateInput,
  type ConfigDoc,
  type Edit,
  type GeoInfo,
  type ManagedState,
  type NodeInfo,
  type SubjectLink,
} from '../lib/api'
import { diffEntries, diffSummary } from '../lib/diff'

const props = defineProps<{
  nodes: NodeInfo[]
  standalone?: boolean
  initialTab?: 'core' | 'access' | 'subs'
  initialPolicy?: SubjectLink
}>()

const emit = defineEmits<{
  expired: []
  changed: []
}>()

const tab = ref<'core' | 'access' | 'subs'>(props.initialTab || 'core')
const activeNodes = computed(() => props.nodes.filter((n) => !n.revoked))
const selectedNode = ref(props.initialPolicy?.node || activeNodes.value[0]?.id || props.nodes[0]?.id || '')

watch(
  () => props.nodes,
  (list) => {
    if (!selectedNode.value && list.length) {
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
const managed = ref<ManagedState>()
const versions = ref<{ revision: number; created_at: string }[]>([])
const chosenRev = ref<number>(0)
const lastRev = ref<number>(0)
const rawText = ref('')
const doc = ref<ConfigDoc>()
const origin = ref<{ label: string; document: Record<string, unknown> }>()
const runningDoc = ref<{ revision: number; document: Record<string, unknown> }>()

const editorMode = ref<'canvas' | 'tree' | 'wizard' | 'raw'>('canvas')
const coreBusy = ref(false)
const coreNotice = ref('')
const coreErr = ref('')
const controlToken = ref('')
const tokenCopied = ref(false)

const pendingCoreAction = ref<{ action: 'apply' | 'start' | 'stop' | 'restart' | 'control_key'; title: string; detail: string }>()
let mgrPoll = 0

const changes = computed(() => {
  if (!origin.value || !doc.value) return []
  return diffEntries(origin.value.document, doc.value.document)
})

const hasRiskChanges = computed(() => changes.value.some((c) => c.risk))
const hasUnsafeChanges = computed(() => changes.value.some((c) => c.unsafe))

const applyDiffEntries = computed(() => {
  if (!runningDoc.value || !doc.value) return []
  return diffEntries(runningDoc.value.document, doc.value.document)
})

async function runCore(work: () => Promise<unknown>) {
  coreBusy.value = true
  coreErr.value = ''
  try {
    await work()
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else coreErr.value = (e as Error).message
  } finally {
    coreBusy.value = false
  }
}

async function loadCoreNode() {
  if (!selectedNode.value) return
  coreErr.value = ''
  try {
    const [m, cfg] = await Promise.all([
      api<ManagedState>(`nodes/${selectedNode.value}/manager`),
      api<{ versions: { revision: number; created_at: string }[] }>(`nodes/${selectedNode.value}/configs`).catch(() => ({
        versions: [],
      })),
    ])
    managed.value = m
    versions.value = cfg.versions || []
    lastRev.value = versions.value[0]?.revision || 0
    if (versions.value.length && (!chosenRev.value || !versions.value.some((v) => v.revision === chosenRev.value))) {
      chosenRev.value = m.applied && versions.value.some((v) => v.revision === m.applied) ? m.applied : versions.value[0].revision
      await loadRevision(chosenRev.value)
    } else if (!versions.value.length) {
      chosenRev.value = 0
      doc.value = undefined
      rawText.value = ''
      origin.value = undefined
    }
    if (m.applied && runningDoc.value?.revision !== m.applied) {
      api<ConfigDoc>(`nodes/${selectedNode.value}/configs?revision=${m.applied}`)
        .then((d) => {
          runningDoc.value = { revision: d.revision, document: d.document }
        })
        .catch(() => {})
    }
    syncMgrPoll()
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else coreErr.value = (e as Error).message
  }
}

function syncMgrPoll() {
  clearInterval(mgrPoll)
  if (tab.value === 'core' && managed.value?.pending) {
    mgrPoll = window.setInterval(async () => {
      if (!selectedNode.value || tab.value !== 'core' || document.visibilityState !== 'visible') return
      try {
        managed.value = await api<ManagedState>(`nodes/${selectedNode.value}/manager`)
        if (!managed.value.pending) clearInterval(mgrPoll)
      } catch {
        /* ignore */
      }
    }, 2500)
  }
}

async function loadRevision(rev: number) {
  if (!selectedNode.value || !rev) return
  await runCore(async () => {
    const loaded = await api<ConfigDoc>(`nodes/${selectedNode.value}/configs?revision=${rev}`)
    doc.value = loaded
    rawText.value = loaded.text
    chosenRev.value = loaded.revision
    origin.value = { label: `v${loaded.revision}`, document: loaded.document }
    coreNotice.value = `已载入配置版本 v${loaded.revision}`
  })
}

async function previewDoc(edit?: Edit, save = false): Promise<ConfigDoc> {
  const next = await api<ConfigDoc>(
    `nodes/${selectedNode.value}/configs`,
    { text: rawText.value, edit, save },
    undefined,
    save ? lastRev.value : undefined,
  )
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
  const prevText = rawText.value
  const prevDoc = doc.value
  await runCore(async () => {
    try {
      for (const e of edits) {
        await previewDoc(e)
      }
      coreNotice.value = notice || '已更新配置草稿（尚未保存版本）'
    } catch (err) {
      rawText.value = prevText
      doc.value = prevDoc
      throw err
    }
  })
}

async function initBlankConfig() {
  if (!selectedNode.value) return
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

async function saveNewVersion() {
  if (!selectedNode.value) return
  if (hasUnsafeChanges.value) {
    coreErr.value = '变更包含超出安全数值范围的整数，请改用 JSON 原文编辑后再保存'
    return
  }
  await runCore(async () => {
    const saved = await previewDoc(undefined, true)
    lastRev.value = saved.revision
    chosenRev.value = saved.revision
    origin.value = { label: `v${saved.revision}`, document: saved.document }
    coreNotice.value = `已加密保存为新版本 v${saved.revision}`
    const cfg = await api<{ versions: { revision: number; created_at: string }[] }>(`nodes/${selectedNode.value}/configs`)
    versions.value = cfg.versions || []
    emit('changed')
  })
}

const fileInput = ref<HTMLInputElement>()
async function onImportFile(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  rawText.value = await file.text()
  origin.value = undefined
  await runCore(async () => {
    const parsed = await previewDoc()
    origin.value = { label: `导入文件 (${file.name})`, document: parsed.document }
    coreNotice.value = `已导入并校验 ${file.name}`
  })
}

function askCoreAction(action: 'apply' | 'start' | 'stop' | 'restart' | 'control_key') {
  coreErr.value = ''
  const nodeName = props.nodes.find((n) => n.id === selectedNode.value)?.name || selectedNode.value
  if (action === 'apply') {
    if (!chosenRev.value) return (coreErr.value = '请先保存或选择一个配置版本')
    if (changes.value.length > 0) return (coreErr.value = '当前草稿有未保存修改，请先「保存为新版本」再应用')
    pendingCoreAction.value = {
      action,
      title: `向「${nodeName}」应用配置 v${chosenRev.value}`,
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
  await runCore(async () => {
    const res = await api<{ operation_id?: number; outcome?: string; token?: string }>(
      `nodes/${selectedNode.value}/manager`,
      {
        action: req.action,
        revision: req.action === 'apply' ? chosenRev.value : undefined,
        confirm: true,
      },
    )
    pendingCoreAction.value = undefined
    if (res.token) {
      controlToken.value = res.token
      tokenCopied.value = false
      coreNotice.value = '已生成新的托管令牌，请立即复制保存'
    } else {
      coreNotice.value = `已下发操作 #${res.operation_id}（${outcomeLabel[res.outcome || ''] || res.outcome}）`
    }
    await loadCoreNode()
    emit('changed')
  })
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
  max_ips: number
  max_connections: number
  alias: string
  geo?: GeoInfo
  used: number
  first_at: string | null
  last_at: string | null
}

const accessKind = ref<'user' | 'ip'>(props.initialPolicy?.kind || 'user')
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
const editQuotaGB = ref(0)
const editMaxIPs = ref(0)
const editMaxConns = ref(0)
const editExpiryDate = ref('')
const editResetUsage = ref(false)
const editConfirmAllow = ref(false)
const editIsNewIP = ref(false)
const editSubjectInput = ref('')
const policyBusy = ref(false)
const policyErr = ref('')

const policySubtitle = computed(() => {
  const s = editingSubject.value
  if (!s) return ''
  if (s.kind === 'user') return '用户标识：' + s.subject
  const badge = geoBadgeText(s.geo)
  return badge ? `来源 IP 准入策略 · ${badge}` : '来源 IP 准入策略'
})

async function loadAccess() {
  if (props.standalone || !selectedNode.value || tab.value !== 'access') return
  accessBusy.value = true
  accessErr.value = ''
  try {
    const q = new URLSearchParams({ kind: accessKind.value })
    if (accessSearch.value.trim()) q.set('q', accessSearch.value.trim())
    const res = await api<{ items: AccessItem[]; allowlist: boolean }>(`nodes/${selectedNode.value}/access?` + q)
    accessItems.value = res.items || []
    accessAllowlist.value = !!res.allowlist
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else accessErr.value = (e as Error).message
  } finally {
    accessBusy.value = false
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
  editQuotaGB.value = item.quota ? Math.round((item.quota / 1e9) * 100) / 100 : 0
  editMaxIPs.value = item.max_ips || 0
  editMaxConns.value = item.max_connections || 0
  editExpiryDate.value = item.expiry ? toLocalDateInput(item.expiry * 1000) : ''
  editResetUsage.value = false
  editConfirmAllow.value = item.mode === 'allow'
  policyErr.value = ''
}

function openNewIPRule() {
  openPolicyEditor(
    {
      kind: 'ip',
      subject: '',
      mode: 'block',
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
  if (!item || !selectedNode.value) return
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
    const nextQuota = item.kind === 'user' ? Math.max(0, Math.round(editQuotaGB.value * 1e9)) : 0
    const nextExpiry =
      item.kind === 'user' && editExpiryDate.value ? parseLocalDateEndUnix(editExpiryDate.value) : 0
    const nextMaxIPs = item.kind === 'user' ? Math.max(0, Math.floor(editMaxIPs.value)) : 0
    const nextMaxConns = item.kind === 'user' ? Math.max(0, Math.floor(editMaxConns.value)) : 0

    const policyChanged =
      editIsNewIP.value ||
      editMode.value !== item.mode ||
      editNote.value !== item.note ||
      editTags.value !== item.tags ||
      nextQuota !== item.quota ||
      nextExpiry !== item.expiry ||
      nextMaxIPs !== item.max_ips ||
      nextMaxConns !== item.max_connections ||
      editResetUsage.value

    if (aliasChanged) {
      await api(`nodes/${selectedNode.value}/fleet`, {
        user: subj,
        alias: editAlias.value.trim(),
        confirm: true,
      })
      messages.push(editAlias.value.trim() ? '身份别名已更新' : '身份别名已解除')
    }

    if (policyChanged || !aliasChanged) {
      await api(`nodes/${selectedNode.value}/access`, {
        kind: item.kind,
        subject: subj,
        mode: editMode.value,
        note: editNote.value.trim(),
        tags: editTags.value.trim(),
        quota: nextQuota,
        expiry: nextExpiry,
        max_ips: nextMaxIPs,
        max_connections: nextMaxConns,
        reset: editResetUsage.value,
        confirm_allow: editMode.value === 'allow' ? editConfirmAllow.value : false,
      })
      messages.push('准入策略已保存并下发')
    }

    editingSubject.value = undefined
    accessNotice.value = messages.join(' · ')
    await loadAccess()
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else policyErr.value = (e as Error).message
  } finally {
    policyBusy.value = false
  }
}

watch(
  () => props.initialPolicy,
  async (link) => {
    if (!link || props.standalone) return
    tab.value = 'access'
    selectedNode.value = link.node
    accessKind.value = link.kind
    accessSearch.value = link.subject
    await loadAccess()
    const hit = accessItems.value.find((i) => i.subject === link.subject)
    if (hit) openPolicyEditor(hit)
    else if (link.kind === 'ip') {
      openPolicyEditor(
        {
          kind: 'ip',
          subject: link.subject,
          mode: 'normal',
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
  },
  { immediate: true },
)

// ==================== TAB 3: SUBSCRIPTIONS ====================
interface SubItem {
  id: string
  name: string
  revision: number
  expires_at: string
  active: boolean
}

const subs = ref<SubItem[]>([])
const subRev = ref<number>(0)
const subDoc = ref<ConfigDoc>()
const subHost = ref('')
const subName = ref('')
const subDays = ref(30)
const selectedPicks = ref<string[]>([])
const exportedLinks = ref<string[]>([])
const issuedSubUrl = ref('')
const subBusy = ref(false)
const subErr = ref('')
const subNotice = ref('')

const exportableClients = computed(() => {
  const arr = Array.isArray(subDoc.value?.document?.inbounds) ? (subDoc.value!.document.inbounds as Record<string, unknown>[]) : []
  const list: { key: string; inbound: number; client: number; label: string }[] = []
  arr.forEach((ib, i) => {
    const proto = String(ib.protocol || '').toLowerCase()
    if (!['vless', 'trojan', 'shadowsocks'].includes(proto)) return
    const tag = String(ib.tag || `${proto}-${ib.port || i + 1}`)
    const settings = (ib.settings || {}) as Record<string, unknown>
    const clients = Array.isArray(settings.clients) ? (settings.clients as Record<string, unknown>[]) : []
    if (clients.length) {
      clients.forEach((c, ci) => {
        const who = String(c.email || `用户 #${ci + 1}`)
        list.push({ key: `${i}:${ci}`, inbound: i, client: ci, label: `${tag} (${proto}) · ${who}` })
      })
    } else if (proto === 'shadowsocks') {
      list.push({ key: `${i}:0`, inbound: i, client: 0, label: `${tag} (shadowsocks)` })
    }
  })
  return list
})

async function loadSubs() {
  if (props.standalone || !selectedNode.value || tab.value !== 'subs') return
  subErr.value = ''
  try {
    const [sRes, cRes] = await Promise.all([
      api<{ subscriptions: SubItem[] }>(`nodes/${selectedNode.value}/subscriptions`),
      api<{ versions: { revision: number; created_at: string }[] }>(`nodes/${selectedNode.value}/configs`).catch(() => ({
        versions: [],
      })),
    ])
    subs.value = sRes.subscriptions || []
    versions.value = cRes.versions || []
    if (!subRev.value && versions.value.length) {
      subRev.value = managed.value?.applied || versions.value[0].revision
    }
    if (subRev.value) await loadSubDoc(subRev.value)
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else subErr.value = (e as Error).message
  }
}

async function loadSubDoc(rev: number) {
  if (!selectedNode.value || !rev) return
  try {
    subDoc.value = await api<ConfigDoc>(`nodes/${selectedNode.value}/configs?revision=${rev}`)
    selectedPicks.value = exportableClients.value.map((c) => c.key)
  } catch {
    subDoc.value = undefined
  }
}

function buildSelections() {
  return selectedPicks.value.map((k) => {
    const [inbound, client] = k.split(':').map(Number)
    return { inbound, client }
  })
}

async function generateLinks() {
  subErr.value = ''
  subNotice.value = ''
  exportedLinks.value = []
  if (!subHost.value.trim()) return (subErr.value = '请填写对外连接主机名或 IP（不含端口）')
  const selections = buildSelections()
  if (!selections.length) return (subErr.value = '请至少勾选一个可导出入站用户')
  subBusy.value = true
  try {
    const res = await api<{ links: string[] }>(`nodes/${selectedNode.value}/subscriptions`, {
      action: 'links',
      revision: subRev.value,
      host: subHost.value.trim(),
      selections,
    })
    exportedLinks.value = res.links || []
    subNotice.value = `已导出 ${exportedLinks.value.length} 条客户端链接`
  } catch (e) {
    subErr.value = (e as Error).message
  } finally {
    subBusy.value = false
  }
}

async function issueSubscription() {
  subErr.value = ''
  subNotice.value = ''
  issuedSubUrl.value = ''
  if (!subName.value.trim()) return (subErr.value = '请填写订阅名称')
  if (!subHost.value.trim()) return (subErr.value = '请填写对外连接主机名或 IP')
  const selections = buildSelections()
  if (!selections.length) return (subErr.value = '请至少勾选一个可导出入站用户')
  subBusy.value = true
  try {
    const res = await api<{ id: string; token: string }>(`nodes/${selectedNode.value}/subscriptions`, {
      action: 'subscribe',
      name: subName.value.trim(),
      revision: subRev.value,
      host: subHost.value.trim(),
      days: subDays.value,
      selections,
    })
    issuedSubUrl.value = `${window.location.origin}/sub/${res.token}`
    subName.value = ''
    subNotice.value = '订阅已签发，一次性链接请立即复制保存'
    await loadSubs()
  } catch (e) {
    subErr.value = (e as Error).message
  } finally {
    subBusy.value = false
  }
}

async function mutateSub(id: string, action: 'rotate_subscription' | 'revoke_subscription') {
  subBusy.value = true
  subErr.value = ''
  try {
    const res = await api<{ token?: string }>(`nodes/${selectedNode.value}/subscriptions`, { action, id })
    if (res.token) {
      issuedSubUrl.value = `${window.location.origin}/sub/${res.token}`
      subNotice.value = '订阅链接已轮换，请复制新链接'
    } else {
      subNotice.value = '订阅已撤销'
    }
    await loadSubs()
  } catch (e) {
    subErr.value = (e as Error).message
  } finally {
    subBusy.value = false
  }
}

watch([tab, selectedNode], () => {
  if (tab.value === 'core') loadCoreNode()
  else if (tab.value === 'access') loadAccess()
  else if (tab.value === 'subs') loadSubs()
}, { immediate: true })

watch([accessKind, accessSearch], () => {
  if (tab.value === 'access') loadAccess()
})

watch(subRev, (r) => {
  if (tab.value === 'subs' && r) loadSubDoc(r)
})

onBeforeUnmount(() => clearInterval(mgrPoll))
</script>

<template>
  <!-- Top Sub-tab & Node Selector -->
  <div class="toolbar">
    <div class="segmented" role="tablist">
      <button role="tab" :aria-selected="tab === 'core'" :class="{ active: tab === 'core' }" @click="tab = 'core'">
        Xray 配置
      </button>
      <button
        v-if="!standalone"
        role="tab"
        :aria-selected="tab === 'access'"
        :class="{ active: tab === 'access' }"
        @click="tab = 'access'"
      >
        用户与 IP 策略
      </button>
      <button
        v-if="!standalone"
        role="tab"
        :aria-selected="tab === 'subs'"
        :class="{ active: tab === 'subs' }"
        @click="tab = 'subs'"
      >
        订阅分发
      </button>
    </div>

    <div class="spacer"></div>

    <select v-if="nodes.length" v-model="selectedNode" class="select" aria-label="目标节点">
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

        <button
          class="btn-primary btn-sm"
          :disabled="coreBusy || !chosenRev || !managed?.enrolled || managed?.state === 'offline'"
          @click="askCoreAction('apply')"
        >
          应用 v{{ chosenRev || '—' }}
        </button>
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
        <button v-if="!standalone" class="btn-ghost btn-sm" :disabled="coreBusy" @click="askCoreAction('control_key')">
          <KeyRound :size="13" />托管令牌
        </button>
        <button class="btn-icon" @click="loadCoreNode" aria-label="刷新托管状态">
          <RefreshCw :size="14" />
        </button>
      </div>

      <div v-if="standalone" class="field-hint" style="margin-top: 8px">
        单机模式下由本机 systemd 凭据托管核心，无需单独生成托管令牌。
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
        <div class="field-hint">为防密钥泄露，仅展示经白名单脱敏的结构路径，绝不显示具体配置值。</div>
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
      <div class="toolbar">
        <div class="segmented" role="tablist" aria-label="配置编辑视图">
          <button :class="{ active: editorMode === 'canvas' }" @click="editorMode = 'canvas'">
            <Network :size="13" style="vertical-align: -2px; margin-right: 4px" />可视化连线
          </button>
          <button :class="{ active: editorMode === 'tree' }" @click="editorMode = 'tree'">结构编辑</button>
          <button :class="{ active: editorMode === 'wizard' }" @click="editorMode = 'wizard'">
            <Wand2 :size="13" style="vertical-align: -2px; margin-right: 4px" />快捷向导
          </button>
          <button :class="{ active: editorMode === 'raw' }" @click="editorMode = 'raw'">JSON 原文</button>
        </div>

        <div class="spacer"></div>

        <select v-if="versions.length" v-model.number="chosenRev" class="select" aria-label="配置版本" @change="loadRevision(chosenRev)">
          <option v-for="v in versions" :key="v.revision" :value="v.revision">
            v{{ v.revision }} · {{ new Date(v.created_at).toLocaleDateString('zh-CN') }}
          </option>
        </select>

        <input ref="fileInput" type="file" accept=".json,.jsonc,application/json,text/plain" style="display: none" @change="onImportFile" />
        <button class="btn btn-sm" @click="fileInput?.click()"><Upload :size="13" />导入</button>
        <button class="btn btn-sm" :disabled="coreBusy" @click="validateRaw">校验</button>
        <button class="btn-primary btn-sm" :disabled="coreBusy || hasUnsafeChanges" @click="saveNewVersion">
          <Save :size="13" />保存新版本
        </button>
      </div>

      <!-- Summary Pills -->
      <div v-if="doc" class="pills num">
        <span class="tag accent">入站 {{ doc.summary.inbounds }}</span>
        <span class="tag">出站 {{ doc.summary.outbounds }}</span>
        <span class="tag">用户 {{ doc.summary.clients }}</span>
        <span class="tag">路由规则 {{ doc.summary.rules }}</span>
      </div>

      <!-- Editor View 0: Visual Drag-and-Drop Wiring Canvas -->
      <div v-if="editorMode === 'canvas'">
        <ConfigCanvas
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
          <button class="btn btn-sm" @click="editorMode = 'raw'">切换到 JSON 原文</button>
        </div>
      </div>

      <!-- Editor View 2: Quick Insert Wizard -->
      <div v-else-if="editorMode === 'wizard'">
        <ConfigWizard v-if="doc" :document="doc.document" :busy="coreBusy" @apply-edit="applyStructuredEdit" />
        <div v-else class="empty">
          <Wand2 :size="24" />
          <h3>请先载入或粘贴一份基础配置</h3>
          <p>向导将精准追加条目并保留你原有的高级字段与注释。</p>
        </div>
      </div>

      <!-- Editor View 3: Raw JSON -->
      <div v-else class="field">
        <textarea
          v-model="rawText"
          class="textarea"
          style="min-height: 360px"
          aria-label="Xray 配置原文"
          placeholder='粘贴 Xray JSON / JSONC 配置，点击上方「校验」后即可切到结构视图或保存…'
          spellcheck="false"
        ></textarea>
        <span class="field-hint">支持带注释 JSONC；结构化修改仅更新目标节点，不会重排或丢失你手写的高级字段。</span>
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
        <div class="field-label">对比运行中 v{{ runningDoc?.revision }} 的脱敏变更：{{ diffSummary(applyDiffEntries) }}</div>
        <div class="diff-list">
          <div v-for="(c, i) in applyDiffEntries.slice(0, 10)" :key="i" class="diff-item">
            <span class="tag" :class="c.kind === 'add' ? 'ok' : c.kind === 'remove' ? 'danger' : 'accent'">
              {{ c.kind === 'add' ? '新增' : c.kind === 'remove' ? '删除' : '修改' }}
            </span>
            <span class="diff-path">{{ c.label }}</span>
          </div>
        </div>
      </div>
      <template #footer>
        <button class="btn" @click="pendingCoreAction = undefined">取消</button>
        <button class="btn-primary" :disabled="coreBusy" @click="execCoreAction">
          {{ coreBusy ? '执行中…' : '确认执行' }}
        </button>
      </template>
    </ModalDrawer>
  </template>

  <!-- ==================== TAB 2: ACCESS POLICIES ==================== -->
  <template v-else-if="tab === 'access' && !standalone">
    <section class="card">
      <div class="toolbar" style="margin-bottom: 14px">
        <div class="segmented">
          <button :class="{ active: accessKind === 'user' }" @click="accessKind = 'user'">
            <Users :size="13" style="vertical-align: -2px; margin-right: 4px" />用户策略
          </button>
          <button :class="{ active: accessKind === 'ip' }" @click="accessKind = 'ip'">
            <Shield :size="13" style="vertical-align: -2px; margin-right: 4px" />来源 IP 策略
          </button>
        </div>

        <div class="search-box">
          <Search :size="14" />
          <input v-model="accessSearch" class="input" placeholder="搜索标识、别名、备注、标签…" />
        </div>

        <div class="spacer"></div>

        <button v-if="accessKind === 'ip'" class="btn-primary btn-sm" @click="openNewIPRule">
          <Plus :size="13" />添加 IP 规则
        </button>
      </div>

      <div class="field-hint" style="margin-bottom: 12px">
        <template v-if="accessKind === 'user'">
          身份别名用于跨节点归并「按用户身份」分析维度（仅对后续查询生效，不回溯历史）；准入与限额仍按单节点生效。
        </template>
        <template v-else>
          {{ accessAllowlist ? '当前节点已开启 IP 白名单模式，未列入白名单的来源 IP 将被拒绝。' : '默认放行，可针对特定 IP 设置拉黑或开启白名单。' }}
        </template>
      </div>

      <div v-if="accessNotice" class="banner ok" style="margin-bottom: 10px">{{ accessNotice }}</div>
      <div v-if="accessErr" class="banner danger" style="margin-bottom: 10px">{{ accessErr }}</div>

      <div v-if="!accessItems.length" class="empty">
        <Users :size="24" />
        <h3>{{ accessBusy ? '加载中…' : '暂无记录' }}</h3>
        <p>{{ accessKind === 'user' ? '该节点产生用户流量上报后会自动出现在此处。' : '点击右上角「添加 IP 规则」或等待连接上报。' }}</p>
      </div>

      <div v-else class="list">
        <button
          v-for="item in accessItems"
          :key="item.subject"
          class="list-row clickable subject-row"
          @click="openPolicyEditor(item)"
        >
          <div class="row-main">
            <div class="row-title">
              <span>{{ item.alias || item.note || item.subject }}</span>
              <span v-if="item.alias" class="tag accent">身份：{{ item.alias }}</span>
              <span v-if="item.mode === 'block'" class="tag danger">已禁用</span>
              <span v-else-if="item.mode === 'allow'" class="tag ok">白名单</span>
              <span v-if="item.tags" class="tag">{{ item.tags }}</span>
              <span v-if="item.kind === 'ip' && geoBadgeText(item.geo)" class="tag">{{ geoBadgeText(item.geo) }}</span>
            </div>
            <div class="row-meta mono">
              {{ item.subject }}
              <template v-if="item.kind === 'user'">
                · 已用 {{ bytes(item.used) }}
                <template v-if="item.quota"> / 限额 {{ bytes(item.quota) }}</template>
                <template v-if="item.max_ips"> · IP≤{{ item.max_ips }}</template>
                <template v-if="item.max_connections"> · 连接≤{{ item.max_connections }}</template>
              </template>
            </div>
          </div>
          <div class="row-right field-hint">编辑 →</div>
        </button>
      </div>
    </section>

    <!-- Policy Edit Slide-over Drawer -->
    <ModalDrawer
      v-if="editingSubject"
      drawer
      :title="editIsNewIP ? '新增 IP 规则' : editingSubject.alias || editingSubject.note || editingSubject.subject"
      :subtitle="policySubtitle"
      @close="editingSubject = undefined"
    >
      <div class="form-grid">
        <div v-if="editIsNewIP" class="field span-2">
          <label class="field-label">来源 IP 地址</label>
          <input v-model="editSubjectInput" class="input mono" placeholder="如 203.0.113.10 或 2001:db8::1" />
        </div>

        <div v-if="editingSubject.kind === 'user'" class="field span-2">
          <label class="field-label" for="pol-alias">身份别名（跨节点聚合用）</label>
          <input id="pol-alias" v-model="editAlias" class="input" placeholder="例如 alice（留空解除关联）" />
          <span class="field-hint">用于分析页「用户身份」维度跨节点聚合，不回溯历史原始数据。</span>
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
          <div class="field">
            <label class="field-label">流量额度 (GB，0 为不限)</label>
            <input v-model.number="editQuotaGB" type="number" min="0" step="1" class="input num" />
          </div>
          <div class="field">
            <label class="field-label">到期日（本地时间，留空不限）</label>
            <input v-model="editExpiryDate" type="date" class="input" />
          </div>
          <div class="field">
            <label class="field-label" for="pol-max-ips">同时在线 IP 上限 (0 不限)</label>
            <input id="pol-max-ips" v-model.number="editMaxIPs" type="number" min="0" class="input num" />
          </div>
          <div class="field">
            <label class="field-label" for="pol-max-conns">并发连接上限 (0 不限)</label>
            <input id="pol-max-conns" v-model.number="editMaxConns" type="number" min="0" class="input num" />
          </div>
          <label class="span-2" style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer">
            <input v-model="editResetUsage" type="checkbox" />
            <span>重置已用流量基线（当前已用 {{ bytes(editingSubject.used) }}）</span>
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

  <!-- ==================== TAB 3: SUBSCRIPTIONS ==================== -->
  <template v-else-if="tab === 'subs' && !standalone">
    <div class="bento-2">
      <!-- Export & Issue Card -->
      <section class="card" style="display: flex; flex-direction: column; gap: 14px">
        <div class="card-head" style="margin-bottom: 0">
          <div>
            <h2 class="card-title"><Link2 :size="16" />生成分享链接 / 签发订阅</h2>
            <p class="card-sub">仅导出客户端连接参数，绝不暴露服务端私钥与路由规则</p>
          </div>
        </div>

        <div class="form-grid">
          <div class="field">
            <label class="field-label">配置版本</label>
            <select v-model.number="subRev" class="select" style="width: 100%">
              <option v-for="v in versions" :key="v.revision" :value="v.revision">v{{ v.revision }}</option>
            </select>
          </div>
          <div class="field">
            <label class="field-label" for="sub-host">对外主机名或 IP</label>
            <input id="sub-host" v-model="subHost" class="input mono" placeholder="edge.example.com" />
          </div>
        </div>

        <div class="field">
          <span class="field-label">选择可导出的入站用户</span>
          <div v-if="!exportableClients.length" class="field-hint">该版本中暂无支持导出的 VLESS / Trojan / Shadowsocks 客户端。</div>
          <div v-else class="pick-list">
            <label v-for="c in exportableClients" :key="c.key" class="pick-item">
              <input v-model="selectedPicks" type="checkbox" :value="c.key" />
              <span class="mono">{{ c.label }}</span>
            </label>
          </div>
        </div>

        <div class="form-grid" style="border-top: 1px solid var(--border); padding-top: 12px">
          <div class="field">
            <label class="field-label">订阅名称（签发订阅时必填）</label>
            <input v-model="subName" class="input" placeholder="例如 个人主力订阅" />
          </div>
          <div class="field">
            <label class="field-label">有效天数 (1–365)</label>
            <input v-model.number="subDays" type="number" min="1" max="365" class="input num" />
          </div>
        </div>

        <div class="toolbar">
          <button class="btn" :disabled="subBusy" @click="generateLinks">导出分享链接</button>
          <button class="btn-primary" :disabled="subBusy" @click="issueSubscription">签发长期订阅</button>
        </div>

        <div v-if="subNotice" class="banner ok">{{ subNotice }}</div>
        <div v-if="subErr" class="banner danger">{{ subErr }}</div>

        <div v-if="issuedSubUrl" class="token-box">
          <span class="field-label">订阅地址（仅显示一次）：</span>
          <code class="mono">{{ issuedSubUrl }}</code>
          <button class="btn btn-sm" @click="copyText(issuedSubUrl)"><Copy :size="12" />复制订阅地址</button>
        </div>

        <div v-if="exportedLinks.length" class="field">
          <div class="toolbar">
            <span class="field-label">客户端分享链接</span>
            <div class="spacer"></div>
            <button class="btn-ghost btn-sm" @click="exportedLinks = []">隐藏凭据</button>
          </div>
          <div v-for="(u, i) in exportedLinks" :key="i" class="token-box">
            <code class="mono">{{ u }}</code>
            <button class="btn btn-sm" @click="copyText(u)"><Copy :size="12" />复制</button>
          </div>
        </div>
      </section>

      <!-- Active Subscriptions List -->
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">已签发订阅</h2>
            <p class="card-sub">仅当目标配置版本正在节点运行时订阅生效</p>
          </div>
          <button class="btn-icon" @click="loadSubs" aria-label="刷新订阅"><RefreshCw :size="14" /></button>
        </div>

        <div v-if="!subs.length" class="empty">
          <h3>暂无有效订阅</h3>
        </div>
        <div v-else class="list">
          <div v-for="s in subs" :key="s.id" class="list-row">
            <div class="row-main">
              <div class="row-title">
                <span>{{ s.name }}</span>
                <span class="tag" :class="s.active ? 'ok' : 'warn'">{{ s.active ? '生效中' : '未激活' }}</span>
                <span class="tag">v{{ s.revision }}</span>
              </div>
              <div class="row-meta num">到期 {{ dateTime(s.expires_at) }}</div>
            </div>
            <div class="row-right">
              <button class="btn btn-sm" :disabled="subBusy" @click="mutateSub(s.id, 'rotate_subscription')">轮换</button>
              <button class="btn-danger btn-sm" :disabled="subBusy" @click="mutateSub(s.id, 'revoke_subscription')">撤销</button>
            </div>
          </div>
        </div>
      </section>
    </div>
  </template>
</template>

<style scoped>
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
