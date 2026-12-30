<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  AlertTriangle,
  Check,
  Copy,
  ExternalLink,
  Eye,
  FileCode2,
  Link2,
  Pencil,
  Plus,
  QrCode as QrIcon,
  RefreshCw,
  RotateCw,
} from '@lucide/vue'
import ModalDrawer from './ModalDrawer.vue'
import QrCode from './QrCode.vue'
import {
  api,
  ApiError,
  dateTime,
  type AvailableClientOption,
  type ConfigDoc,
  type DynamicSubItem,
  type ManagedState,
  type NodeInfo,
  type SkipWarning,
  type SubOptions,
  type SubTarget,
  type UnifiedUser,
} from '../lib/api'

const props = defineProps<{
  nodes: NodeInfo[]
  selectedNode: string
  standalone?: boolean
  presetUser?: UnifiedUser
}>()

const emit = defineEmits<{
  expired: []
  changed: []
}>()

const subs = ref<DynamicSubItem[]>([])
const availableClients = ref<AvailableClientOption[]>([])
const users = ref<UnifiedUser[]>([])

const loading = ref(false)
const err = ref('')
const notice = ref('')

// Issued one-time subscription URL & QR Modal
const issuedSub = ref<{ name: string; url: string; allowPortal: boolean }>()
const qrTarget = ref<'auto' | 'clash' | 'singbox' | 'xray' | 'links' | 'portal'>('auto')
const copiedKey = ref('')

const activeQrUrl = computed(() => {
  if (!issuedSub.value) return ''
  const base = issuedSub.value.url
  if (qrTarget.value === 'auto' || qrTarget.value === 'portal') return base
  return `${base}?target=${qrTarget.value}`
})

function toBase64Utf8(str: string): string {
  const bytes = new TextEncoder().encode(str)
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin)
}

function clientSchemeUrl(kind: 'clash' | 'singbox' | 'shadowrocket', rawUrl: string, name: string): string {
  if (kind === 'clash') {
    return `clash://install-config?url=${encodeURIComponent(rawUrl + '?target=clash')}&name=${encodeURIComponent(name)}`
  }
  if (kind === 'singbox') {
    return `sing-box://import-remote-profile?url=${encodeURIComponent(rawUrl + '?target=singbox')}#${encodeURIComponent(name)}`
  }
  return `shadowrocket://add/sub://${toBase64Utf8(rawUrl)}?remark=${encodeURIComponent(name)}`
}

async function copyText(text: string, key = 'default') {
  try {
    await navigator.clipboard.writeText(text)
    copiedKey.value = key
    setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
    }, 1800)
  } catch {
    /* ignore */
  }
}

async function loadAll() {
  loading.value = true
  err.value = ''
  try {
    const [sRes, uRes] = await Promise.all([
      api<{ subscriptions: DynamicSubItem[]; available_clients: AvailableClientOption[] }>('subscriptions'),
      api<{ users: UnifiedUser[] }>('users').catch(() => ({ users: [] })),
    ])
    subs.value = sRes.subscriptions || []
    availableClients.value = sRes.available_clients || []
    users.value = uRes.users || []
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else err.value = (e as Error).message
  } finally {
    loading.value = false
  }
}

const groupedClients = computed(() => {
  const map = new Map<string, { node_id: string; node_name: string; public_host: string; items: AvailableClientOption[] }>()
  for (const c of availableClients.value) {
    let g = map.get(c.node_id)
    if (!g) {
      g = { node_id: c.node_id, node_name: c.node_name, public_host: c.public_host, items: [] }
      map.set(c.node_id, g)
    }
    g.items.push(c)
  }
  return [...map.values()]
})

const targetFormatLabel: Record<string, string> = {
  auto: '自动识别 (UA)',
  base64: 'Base64 通用',
  clash: 'Clash / Mihomo',
  singbox: 'sing-box',
  xray: 'Xray JSON',
  links: '纯文本 URI',
}

// ==================== CREATE / EDIT DYNAMIC SUBSCRIPTION DRAWER ====================
const drawerOpen = ref(false)
const editId = ref('')
const fName = ref('')
const fSourceMode = ref<'user' | 'custom'>('user')
const fUserId = ref('')
const fPickedKeys = ref<string[]>([])
const boundTargets = ref<SubTarget[]>([])
const fHostOverrides = ref<Record<string, string>>({})
const fDays = ref(0)
const fDefaultTarget = ref<SubOptions['default_target']>('auto')
const fInclude = ref('')
const fExclude = ref('')
const filterUser = ref<UnifiedUser>()
const boundUser = ref<UnifiedUser>()
const visibleSubs = computed(() => filterUser.value ? subs.value.filter(s => s.user_id === filterUser.value?.id) : subs.value)
const existingOptions = ref<SubOptions>()
const resetDays = ref(false)
const previewErr = ref('')
const saveBusy = ref(false)
const saveErr = ref('')

// Preview state inside drawer
const previewFormat = computed(() => fDefaultTarget.value === 'auto' ? 'clash' : fDefaultTarget.value)
const previewBusy = ref(false)
const previewData = ref<{ target: string; count: number; names: string[]; warnings: SkipWarning[] }>()

function clientKey(c: { client_ref?: string }) {
  return c.client_ref || ''
}

function openCreate(forUser?: UnifiedUser) {
  editId.value = ''
  boundTargets.value = []
  boundUser.value = forUser
  fName.value = forUser?.name || ''
  fSourceMode.value = forUser || users.value.length ? 'user' : 'custom'
  fUserId.value = forUser?.id || users.value[0]?.id || ''
  fPickedKeys.value = availableClients.value.map((c) => clientKey(c))
  fHostOverrides.value = {}
  fDays.value = 0
  fDefaultTarget.value = 'auto'
  fInclude.value = ''
  fExclude.value = ''
  existingOptions.value = undefined
  resetDays.value = false
  saveErr.value = ''
  previewData.value = undefined
  drawerOpen.value = true
}

function openEdit(s: DynamicSubItem) {
  editId.value = s.id
  boundTargets.value = s.user_id ? s.targets || [] : []
  fName.value = s.name
  fSourceMode.value = s.user_id ? 'user' : 'custom'
  fUserId.value = s.user_id || ''
  fPickedKeys.value = (s.targets || []).map(clientKey).filter(key => key && availableClients.value.some(c => c.client_ref === key))
  const hosts: Record<string, string> = {}
  for (const t of s.targets || []) {
    if (t.host_override) hosts[t.node_id] = t.host_override
  }
  fHostOverrides.value = hosts
  fDefaultTarget.value = s.options?.default_target || 'auto'
  fInclude.value = s.options?.include || ''
  fExclude.value = s.options?.exclude || ''
  boundUser.value = filterUser.value
  existingOptions.value = s.options
  resetDays.value = false
  fDays.value = 30
  saveErr.value = !s.user_id && fPickedKeys.value.length !== s.targets.length
    ? '部分客户端身份已失效。请重新勾选并保存，旧订阅地址可继续使用。' : ''
  previewData.value = undefined
  drawerOpen.value = true
}

watch(
  [() => props.nodes.length, () => props.presetUser],
  async ([, user], [, previous]) => {
    await loadAll()
    if (user && user !== previous && user === props.presetUser) {
      filterUser.value = user
      if (!user.subscription_count) openCreate(user)
    }
  },
  { immediate: true },
)

function buildPayload(action: 'create' | 'update' | 'preview') {
  const targets: SubTarget[] = []
  if (fSourceMode.value === 'custom') {
    for (const c of availableClients.value) {
      const k = clientKey(c)
      if (!fPickedKeys.value.includes(k)) continue
      targets.push({
        node_id: c.node_id,
        inbound_tag: c.inbound_tag,
        client_ref: c.client_ref,
        client_email: c.email || undefined,
        client_index: c.client_index,
        host_override: (fHostOverrides.value[c.node_id] || '').trim() || undefined,
      })
    }
  }
  const options: SubOptions = {
    fingerprint: 'chrome', sort: 'default', update_interval: 24, emoji: true, udp: true, allow_portal: false,
    ...existingOptions.value,
    default_target: fDefaultTarget.value,
    include: fInclude.value.trim(),
    exclude: fExclude.value.trim(),
  }
  return {
    action,
    id: editId.value || undefined,
    name: fName.value.trim() || '预览',
    user_id: fSourceMode.value === 'user' ? fUserId.value : '',
    targets: fSourceMode.value === 'user' ? boundTargets.value : targets,
    options,
    days: action === 'preview' || (editId.value && !resetDays.value) ? 0 : fDays.value,
    target: action === 'preview' ? previewFormat.value : undefined,
  }
}

let previewSeq = 0
watch(() => drawerOpen.value ? buildPayload('preview') : undefined, (payload, _, onCleanup) => {
  const seq = ++previewSeq
  previewData.value = undefined
  previewErr.value = ''
  previewBusy.value = false
  if (!payload || (!payload.user_id && !payload.targets.length)) return
  previewBusy.value = true
  const timer = window.setTimeout(() => runPreview(payload, seq), 300)
  onCleanup(() => {
    clearTimeout(timer)
    previewSeq++
  })
})

async function runPreview(payload: ReturnType<typeof buildPayload>, seq: number) {
  try {
    const res = await api<{ target: string; count: number; names: string[]; warnings?: SkipWarning[] }>(
      'subscriptions',
      payload,
    )
    if (seq !== previewSeq) return
    previewData.value = {
      target: res.target,
      count: res.count,
      names: res.names || [],
      warnings: res.warnings || [],
    }
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else if (seq === previewSeq) previewErr.value = (e as Error).message
  } finally {
    if (seq === previewSeq) previewBusy.value = false
  }
}

async function saveSub() {
  saveErr.value = ''
  if (!fName.value.trim()) return (saveErr.value = '请填写订阅名称')
  if (fSourceMode.value === 'user' && !fUserId.value) return (saveErr.value = '请选择绑定的统一用户')
  if (fSourceMode.value === 'custom' && !fPickedKeys.value.length) return (saveErr.value = '请至少勾选一个节点客户端')
  if ((!editId.value || resetDays.value) && (!Number.isInteger(fDays.value) || fDays.value < (editId.value ? 1 : 0) || fDays.value > 3650))
    return (saveErr.value = editId.value ? '有效天数须为 1–3650 的整数' : '有效天数须为 0–3650 的整数')
  saveBusy.value = true
  try {
    const isEdit = !!editId.value
    const res = await api<{ id: string; token?: string }>('subscriptions', buildPayload(isEdit ? 'update' : 'create'))
    drawerOpen.value = false
    if (res.token) {
      issuedSub.value = {
        name: fName.value.trim(),
        url: `${window.location.origin}/sub/${res.token}`,
        allowPortal: false,
      }
      qrTarget.value = 'auto'
      notice.value = ''
    } else {
      notice.value = `已更新订阅「${fName.value.trim()}」（原订阅链接保持不变）`
    }
    await loadAll()
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else saveErr.value = (e as Error).message
  } finally {
    saveBusy.value = false
  }
}

const pendingSub = ref<{ item: DynamicSubItem; action: 'rotate' | 'revoke' }>()
function confirmSub() {
  const req = pendingSub.value
  if (!req || subActionBusy.value) return
  pendingSub.value = undefined
  if (req.action === 'rotate') rotateSub(req.item)
  else revokeSub(req.item)
}

const subActionBusy = ref('')
async function rotateSub(s: DynamicSubItem) {
  subActionBusy.value = s.id
  err.value = ''
  try {
    const res = await api<{ token: string }>('subscriptions', { action: 'rotate', id: s.id })
    issuedSub.value = {
      name: s.name,
      url: `${window.location.origin}/sub/${res.token}`,
      allowPortal: s.options?.allow_portal ?? false,
    }
    qrTarget.value = 'auto'
    notice.value = `已轮换「${s.name}」的订阅链接，旧地址已立即失效`
    await loadAll()
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else err.value = (e as Error).message
  } finally {
    subActionBusy.value = ''
  }
}

async function revokeSub(s: DynamicSubItem) {
  subActionBusy.value = s.id
  err.value = ''
  try {
    await api('subscriptions', { action: 'revoke', id: s.id })
    notice.value = `已撤销订阅「${s.name}」`
    await loadAll()
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else err.value = (e as Error).message
  } finally {
    subActionBusy.value = ''
  }
}

// ==================== INSTANT SINGLE-NODE SHARE LINKS (WITH LOCAL QR) ====================
const versions = ref<{ revision: number; created_at: string }[]>([])
const shareOpen = ref(false)
const shareNode = ref(props.selectedNode)
const subRev = ref(0)
const subDoc = ref<ConfigDoc>()
const subHost = ref('')
const selectedPicks = ref<string[]>([])
const exportedLinks = ref<string[]>([])
const linkBusy = ref(false)
const linkErr = ref('')
const linkNotice = ref('')
const linkQrModal = ref<{ title: string; value: string }>()

const exportableClients = computed(() => {
  const arr = Array.isArray(subDoc.value?.document?.inbounds)
    ? (subDoc.value!.document.inbounds as Record<string, unknown>[])
    : []
  const list: { key: string; inbound: number; client: number; label: string }[] = []
  arr.forEach((ib, i) => {
    const proto = String(ib.protocol || '').toLowerCase()
    if (!['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria'].includes(proto)) return
    const tag = String(ib.tag || `${proto}-${ib.port || i + 1}`)
    const settings = (ib.settings || {}) as Record<string, unknown>
    let clients = Array.isArray(settings.clients) ? (settings.clients as Record<string, unknown>[]) : []
    if (proto === 'hysteria' && !clients.length && Array.isArray(settings.users)) clients = settings.users
    if (clients.length) {
      clients.forEach((c, ci) => {
        const who = String(c.email || `用户 #${ci + 1}`)
        list.push({ key: `${i}:${ci}`, inbound: i, client: ci, label: `${tag} (${proto}) · ${who}` })
      })
    } else if (proto === 'hysteria') {
      const stream = ib.streamSettings as { hysteriaSettings?: { auth?: string } } | undefined
      if (stream?.hysteriaSettings?.auth?.trim()) {
        list.push({ key: `${i}:0`, inbound: i, client: 0, label: `${tag} (Hysteria2)` })
      }
    } else if (proto === 'shadowsocks') {
      list.push({ key: `${i}:0`, inbound: i, client: 0, label: `${tag} (shadowsocks)` })
    }
  })
  return list
})

// 单节点分享才需要读取完整的配置。关闭或切换节点时，清空已导出的链接。
watch([shareOpen, shareNode], async ([open, node], _, onCleanup) => {
  versions.value = []
  subRev.value = 0
  subHost.value = props.nodes.find((n) => n.id === node)?.public_host || ''
  linkErr.value = ''
  if (!open || !node) return
  let active = true
  onCleanup(() => { active = false })
  try {
    const [manager, cfg] = await Promise.all([
      api<ManagedState>(`nodes/${node}/manager`).catch(() => undefined),
      api<{ versions: { revision: number; created_at: string }[] }>(`nodes/${node}/configs`),
    ])
    if (!active) return
    versions.value = cfg.versions || []
    subRev.value = manager?.applied && versions.value.some((v) => v.revision === manager.applied)
      ? manager.applied
      : versions.value[0]?.revision || 0
  } catch (e) {
    if (!active) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else linkErr.value = (e as Error).message
  }
})

let shareSeq = 0
watch([shareOpen, shareNode, subRev], async ([open, node, rev]) => {
  const seq = ++shareSeq
  subDoc.value = undefined
  selectedPicks.value = []
  exportedLinks.value = []
  linkNotice.value = ''
  if (!open || !node || !rev) return
  linkErr.value = ''
  try {
    const doc = await api<ConfigDoc>(`nodes/${node}/configs?revision=${rev}`)
    if (seq !== shareSeq) return
    subDoc.value = doc
    selectedPicks.value = exportableClients.value.map((c) => c.key)
  } catch (e) {
    if (seq !== shareSeq) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else linkErr.value = (e as Error).message
  }
})

async function generateLinks() {
  linkErr.value = ''
  linkNotice.value = ''
  exportedLinks.value = []
  if (!subHost.value.trim()) return (linkErr.value = '请填写对外连接主机名或 IP（不含端口）')
  const selections = selectedPicks.value.map((k) => {
    const [inbound, client] = k.split(':').map(Number)
    return { inbound, client }
  })
  if (!selections.length) return (linkErr.value = '请至少勾选一个可导出入站用户')
  linkBusy.value = true
  const seq = shareSeq
  try {
    const res = await api<{ links: string[] }>(`nodes/${shareNode.value}/subscriptions`, {
      action: 'links',
      revision: subRev.value,
      host: subHost.value.trim(),
      selections,
    })
    if (seq !== shareSeq) return
    exportedLinks.value = res.links || []
    linkNotice.value = `已导出 ${exportedLinks.value.length} 条客户端链接（可复制或本地扫码）`
  } catch (e) {
    if (seq === shareSeq) linkErr.value = (e as Error).message
  } finally {
    linkBusy.value = false
  }
}
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 16px">
    <!-- ==================== SECTION 1: DYNAMIC CROSS-NODE SUBSCRIPTIONS ==================== -->
    <section class="card" style="display: flex; flex-direction: column; gap: 14px">
      <div class="card-head" style="margin-bottom: 0">
        <h2 class="card-title"><Link2 :size="16" />动态订阅</h2>
        <div class="toolbar">
          <button class="btn-icon" @click="loadAll" aria-label="刷新订阅列表"><RefreshCw :size="14" :class="{ spin: loading }" /></button>
          <template v-if="filterUser">
            <span class="tag accent">用户：{{ filterUser.name }}</span>
            <button class="btn btn-sm" @click="filterUser = undefined">清除筛选</button>
          </template>
          <button class="btn-primary btn-sm" :disabled="loading" @click="openCreate(filterUser)">
            <Plus :size="14" />{{ filterUser ? `为 ${filterUser.name} 新建订阅` : '新建动态订阅' }}
          </button>
        </div>
      </div>

      <div v-if="notice" class="banner ok">
        <span>{{ notice }}</span>
        <button class="btn-ghost btn-sm" @click="notice = ''">关闭</button>
      </div>
      <div v-if="err" class="banner danger" role="alert">{{ err }}</div>

      <div v-if="!visibleSubs.length" class="empty">
        <Link2 :size="24" />
        <h3>{{ loading ? '加载中…' : '暂无动态订阅' }}</h3>
      </div>

      <div v-else class="list">
        <div v-for="s in visibleSubs" :key="s.id" class="list-row sub-row">
          <div class="row-main">
            <div class="row-title" style="flex-wrap: wrap">
              <span>{{ s.name }}</span>
              <span class="tag" :class="s.active ? 'ok' : 'warn'">{{ s.active ? '生效中' : '已失效' }}</span>
              <span v-if="s.user_name" class="tag accent">{{ s.user_name }}</span>
              <span v-else class="tag">{{ s.node_count }} 节点目标</span>
            </div>
            <div class="row-meta num">
              {{ targetFormatLabel[s.options?.default_target || 'auto'] || '自动' }} · 每 {{ s.options?.update_interval || 24 }} 小时更新 ·
              {{ s.expires_at ? dateTime(s.expires_at) + ' 到期' : s.user_name ? '到期随用户' : '长期有效' }}
            </div>
          </div>
          <div class="row-right" style="flex-wrap: wrap">
            <button class="btn btn-sm" :disabled="subActionBusy === s.id" @click="openEdit(s)"><Pencil :size="12" />编辑</button>
            <button class="btn btn-sm" :disabled="subActionBusy === s.id" @click="pendingSub = { item: s, action: 'rotate' }"><RotateCw :size="12" />重置地址</button>
            <button class="btn-danger btn-sm" :disabled="subActionBusy === s.id" @click="pendingSub = { item: s, action: 'revoke' }">撤销</button>
          </div>
        </div>
      </div>
    </section>

    <details class="fold" @toggle="shareOpen = ($event.target as HTMLDetailsElement).open">
      <summary><span><FileCode2 :size="14" /> 单节点即时分享链接</span></summary>
      <div v-if="shareOpen" class="fold-body">
        <label v-if="!standalone" class="field">
          <span class="field-label">分享节点</span>
          <select v-model="shareNode" class="select" aria-label="分享节点">
            <option v-for="n in nodes.filter((n) => !n.revoked)" :key="n.id" :value="n.id">{{ n.name }}</option>
          </select>
        </label>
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
          <div v-if="!exportableClients.length" class="field-hint">
            该版本中暂无支持导出的 VLESS / VMess / Trojan / Shadowsocks / Hysteria2 客户端。
          </div>
          <div v-else class="pick-list">
            <label v-for="c in exportableClients" :key="c.key" class="pick-item">
              <input v-model="selectedPicks" type="checkbox" :value="c.key" />
              <span class="mono">{{ c.label }}</span>
            </label>
          </div>
        </div>

        <div class="toolbar">
          <button class="btn" :disabled="linkBusy" @click="generateLinks">导出分享链接</button>
        </div>

        <div v-if="linkNotice" class="banner ok">{{ linkNotice }}</div>
        <div v-if="linkErr" class="banner danger">{{ linkErr }}</div>

        <div v-if="exportedLinks.length" class="field">
          <div class="toolbar">
            <span class="field-label">客户端分享链接</span>
            <div class="spacer"></div>
            <button class="btn-ghost btn-sm" @click="exportedLinks = []">隐藏凭据</button>
          </div>
          <div v-for="(u, i) in exportedLinks" :key="i" class="token-box">
            <code class="mono">{{ u }}</code>
            <div class="toolbar">
              <button class="btn btn-sm" @click="copyText(u, 'link-' + i)">
                <Check v-if="copiedKey === 'link-' + i" :size="12" /><Copy v-else :size="12" />{{
                  copiedKey === 'link-' + i ? '已复制' : '复制'
                }}
              </button>
              <button class="btn btn-sm" @click="linkQrModal = { title: `分享链接 #${i + 1}`, value: u }">
                <QrIcon :size="12" />二维码
              </button>
            </div>
          </div>
        </div>
      </div>
    </details>
  </div>

  <ModalDrawer v-if="pendingSub" :title="pendingSub.action === 'rotate' ? '重置订阅地址' : '撤销订阅'" @close="pendingSub = undefined">
    <div class="banner warn">
      「{{ pendingSub.item.name }}」{{ pendingSub.action === 'rotate'
        ? '重置后所有客户端的旧订阅地址将立即失效，请重新导入新地址。'
        : '撤销后所有客户端将无法再更新此订阅，操作不可恢复。' }}
    </div>
    <template #footer>
      <button class="btn" @click="pendingSub = undefined">取消</button>
      <button class="btn-danger" @click="confirmSub">{{ pendingSub.action === 'rotate' ? '确认重置地址' : '确认撤销' }}</button>
    </template>
  </ModalDrawer>

  <!-- ==================== ISSUED SUBSCRIPTION QR & ONE-CLICK IMPORT MODAL ==================== -->
  <ModalDrawer
    v-if="issuedSub"
    :title="`订阅已就绪 · ${issuedSub.name}`"
    subtitle="订阅地址包含一次性凭据，关闭后不再回显，如需再次获取请使用「重置地址」"
    @close="issuedSub = undefined"
  >
    <div class="qr-dialog-body">
      <div class="segmented" style="align-self: center">
        <button :class="{ active: qrTarget === 'auto' }" @click="qrTarget = 'auto'">自动/通用</button>
        <button :class="{ active: qrTarget === 'clash' }" @click="qrTarget = 'clash'">Clash</button>
        <button :class="{ active: qrTarget === 'singbox' }" @click="qrTarget = 'singbox'">sing-box</button>
        <button :class="{ active: qrTarget === 'xray' }" @click="qrTarget = 'xray'">Xray</button>
        <button :class="{ active: qrTarget === 'links' }" @click="qrTarget = 'links'">纯文本</button>
      </div>

      <p v-if="qrTarget === 'xray'" class="field-hint">
        多节点默认自动测速。{{ issuedSub.allowPortal ? '如需手动选择，请在自助页下载对应节点的 Xray 配置。' : '在地址后追加 &node=节点名称 可固定节点，名称需使用 URL 编码。' }}
      </p>
      <p v-else-if="qrTarget === 'clash'" class="field-hint">使用 Mihomo 内核，在 PROXY 中选择节点。已有旧版地理数据库时，首次导入后请手动更新 GeoSite 和 GeoIP。</p>
      <p v-else-if="qrTarget === 'links'" class="field-hint">纯文本只含节点链接，不携带分流规则。</p>
      <p v-else class="field-hint">在 Clash 的 PROXY 或 sing-box 的 proxy 中切换自动测速和手动选择。</p>
      <div style="display: flex; justify-content: center">
        <QrCode :value="activeQrUrl" :size="204" :label="`${issuedSub.name} 订阅二维码`" />
      </div>

      <div class="token-box">
        <span class="field-label">当前格式订阅地址：</span>
        <code class="mono">{{ activeQrUrl }}</code>
        <div class="toolbar">
          <button class="btn-primary btn-sm" @click="copyText(activeQrUrl, 'issued')">
            <Check v-if="copiedKey === 'issued'" :size="12" /><Copy v-else :size="12" />{{
              copiedKey === 'issued' ? '已复制' : '复制链接'
            }}
          </button>
          <a class="btn btn-sm" :href="clientSchemeUrl('clash', issuedSub.url, issuedSub.name)">
            <ExternalLink :size="12" />一键导入 Clash
          </a>
          <a class="btn btn-sm" :href="clientSchemeUrl('singbox', issuedSub.url, issuedSub.name)">
            <ExternalLink :size="12" />导入 sing-box
          </a>
          <a class="btn btn-sm" :href="clientSchemeUrl('shadowrocket', issuedSub.url, issuedSub.name)">
            <ExternalLink :size="12" />导入小火箭
          </a>
          <a
            v-if="issuedSub.allowPortal"
            class="btn btn-sm"
            :href="issuedSub.url"
            target="_blank"
            rel="noopener noreferrer"
          >
            <Eye :size="12" />打开自助页
          </a>
        </div>
      </div>

      <div v-if="issuedSub.allowPortal" class="field-hint">
        提示：在浏览器中直接打开基础订阅地址将展示无后台标识的轻量个人状态页（含流量进度与各格式扫码）。
      </div>
    </div>

    <template #footer>
      <button class="btn-primary" @click="issuedSub = undefined">我已妥善保存</button>
    </template>
  </ModalDrawer>

  <!-- ==================== SINGLE LINK QR MODAL ==================== -->
  <ModalDrawer v-if="linkQrModal" :title="linkQrModal.title" subtitle="纯本地 SVG 二维码，不向任何外部服务发送凭据" @close="linkQrModal = undefined">
    <div style="display: flex; flex-direction: column; align-items: center; gap: 12px">
      <QrCode :value="linkQrModal.value" :size="220" :label="linkQrModal.title" />
      <button class="btn btn-sm" @click="copyText(linkQrModal.value, 'qr-single')">
        <Check v-if="copiedKey === 'qr-single'" :size="12" /><Copy v-else :size="12" />{{
          copiedKey === 'qr-single' ? '已复制' : '复制链接'
        }}
      </button>
    </div>
  </ModalDrawer>

  <!-- ==================== CREATE / EDIT DYNAMIC SUBSCRIPTION DRAWER ==================== -->
  <ModalDrawer
    v-if="drawerOpen"
    drawer
    :title="editId ? `编辑动态订阅 · ${fName}` : '新建动态聚合订阅'"
    subtitle="统一分流，未匹配的目标走代理。节点支持自动测速和手动选择。"
    @close="drawerOpen = false"
  >
    <div class="form-grid">
      <div class="field span-2">
        <label class="field-label" for="ds-name">订阅名称 *</label>
        <input id="ds-name" v-model="fName" class="input" placeholder="例如 个人全节点主力订阅" />
      </div>

      <div v-if="boundUser" class="span-2"><span class="tag accent">绑定用户：{{ boundUser.name }}</span></div>
      <div v-else class="field span-2">
        <span class="field-label">节点来源方式</span>
        <div class="segmented" style="width: fit-content">
          <button :class="{ active: fSourceMode === 'user' }" @click="fSourceMode = 'user'">绑定统一用户（自动跟随）</button>
          <button :class="{ active: fSourceMode === 'custom' }" @click="fSourceMode = 'custom'">自由跨节点勾选</button>
        </div>
      </div>

      <div v-if="!boundUser && fSourceMode === 'user'" class="field span-2">
        <label class="field-label" for="ds-user">选择统一用户</label>
        <select id="ds-user" v-model="fUserId" class="select" style="width: 100%">
          <option value="">请选择统一用户…</option>
          <option v-for="u in users" :key="u.id" :value="u.id">
            {{ u.name }} ({{ u.bindings.length }} 个绑定入站)
          </option>
        </select>
      </div>

      <div v-else-if="fSourceMode === 'custom'" class="field span-2">
        <span class="field-label">勾选跨节点入站客户端</span>
        <div v-if="!groupedClients.length" class="field-hint">当前没有已应用且可导出的节点配置。</div>
        <div v-else class="target-groups">
          <div v-for="g in groupedClients" :key="g.node_id" class="target-group">
            <div class="target-group-head">
              <strong>{{ g.node_name }}</strong>
              <span v-if="g.public_host" class="tag mono">{{ g.public_host }}</span>
              <span v-else class="tag warn">未设对外地址</span>
            </div>
            <input
              v-if="!g.public_host"
              v-model="fHostOverrides[g.node_id]"
              class="input mono"
              style="height: 28px; font-size: 12px"
              :placeholder="`覆盖 ${g.node_name} 对外域名/IP（建议先在节点页配置）`"
            />
            <label v-for="c in g.items" :key="clientKey(c)" class="pick-item">
              <input v-model="fPickedKeys" type="checkbox" :value="clientKey(c)" />
              <span class="mono">{{ c.inbound_tag }} ({{ c.protocol }}:{{ c.port }}) · {{ c.email || `#${c.client_index + 1}` }}</span>
            </label>
          </div>
        </div>
      </div>

      <div class="field">
        <label class="field-label" for="ds-target">默认输出格式</label>
        <select id="ds-target" v-model="fDefaultTarget" class="select" style="width: 100%">
          <option value="auto">按客户端 UA 自动识别（推荐）</option>
          <option value="base64">Base64 通用订阅</option>
          <option value="clash">Clash / Mihomo YAML</option>
          <option value="singbox">sing-box JSON</option>
          <option value="xray">Xray JSON</option>
          <option value="links">纯文本 URI</option>
        </select>
      </div>

      <div class="field">
        <select v-if="editId" v-model="resetDays" class="select" aria-label="到期方式">
          <option :value="false">保持原到期日</option>
          <option :value="true">重新设置有效天数</option>
        </select>
        <template v-if="!editId || resetDays">
          <label class="field-label" for="ds-days">{{ editId ? '有效天数（1–3650）' : '有效天数（0 = 永久/跟随用户）' }}</label>
          <input id="ds-days" v-model.number="fDays" type="number" :min="editId ? 1 : 0" max="3650" class="input num" />
        </template>
      </div>

      <div class="field">
        <label class="field-label" for="ds-inc">仅包含关键字/正则（可选）</label>
        <input id="ds-inc" v-model="fInclude" class="input mono" placeholder="如 HK|JP|香港" />
      </div>
      <div class="field">
        <label class="field-label" for="ds-exc">排除关键字/正则（可选）</label>
        <input id="ds-exc" v-model="fExclude" class="input mono" placeholder="如 relay|测试" />
      </div>

      <!-- Live Preview Box -->
      <div class="span-2 preview-box">
        <div class="toolbar">
          <span class="field-label">格式兼容性预览</span>
          <div class="spacer"></div>
          <span class="field-hint">{{ previewBusy ? '预览中…' : targetFormatLabel[previewFormat] }}</span>
        </div>
        <div v-if="previewErr" class="banner warn">{{ previewErr }}</div>
        <div v-if="previewData" style="display: flex; flex-direction: column; gap: 6px; margin-top: 8px">
          <div class="field-hint">
            目标 <strong>{{ previewData.target }}</strong> 将下发 <strong>{{ previewData.count }}</strong> 个节点：
          </div>
          <div v-if="previewData.names.length" class="pills">
            <span v-for="n in previewData.names" :key="n" class="tag">{{ n }}</span>
          </div>
          <div v-if="previewData.warnings.length" class="banner warn" style="flex-direction: column; align-items: flex-start; gap: 4px">
            <strong style="display: inline-flex; align-items: center; gap: 5px; font-size: 12.5px">
              <AlertTriangle :size="14" />已安全跳过 {{ previewData.warnings.length }} 项不兼容配置（拒绝静默降级）：
            </strong>
            <div v-for="(w, idx) in previewData.warnings" :key="idx" style="font-size: 12px">
              {{ w.node ? w.node + ' · ' : '' }}{{ w.inbound || '' }}{{ w.client ? ' (' + w.client + ')' : '' }}：{{ w.reason }}
            </div>
          </div>
        </div>
      </div>
    </div>

    <div v-if="saveErr" class="banner danger">{{ saveErr }}</div>

    <template #footer>
      <button class="btn" @click="drawerOpen = false">取消</button>
      <button class="btn-primary" :disabled="saveBusy" @click="saveSub">
        {{ saveBusy ? '保存中…' : editId ? '保存修改' : '签发动态订阅' }}
      </button>
    </template>
  </ModalDrawer>
</template>

<style scoped>
.sub-row {
  flex-wrap: wrap;
  gap: 10px;
  padding-inline: 0;
}
.sub-row .row-main {
  flex-basis: 260px;
}
.sub-row .row-title,
.sub-row .tag,
.pick-item {
  white-space: normal;
  overflow-wrap: anywhere;
}
.sub-row .row-right {
  max-width: 100%;
  gap: 6px;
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
  gap: 8px;
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  width: 100%;
  min-width: 0;
}

.token-box code {
  font-size: 12px;
  word-break: break-all;
}

.qr-dialog-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}

.target-groups {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 220px;
  overflow-y: auto;
  padding: 8px;
  border-radius: 10px;
  background: var(--surface-2);
  border: 1px solid var(--border);
}

.target-group {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.target-group-head {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 12.5px;
}

.check-row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  cursor: pointer;
}

.preview-box {
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--surface-2);
  border: 1px solid var(--border);
}
</style>
