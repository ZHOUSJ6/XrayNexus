<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  ChevronRight,
  CheckCircle2,
  Link2,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  Trash2,
  Users,
} from '@lucide/vue'
import UserLimits from './UserLimits.vue'
import { userLimitDraft, userLimitPayload } from '../lib/userLimits'
import ModalDrawer from './ModalDrawer.vue'
import {
  api,
  ApiError,
  bytes,
  dateTime,
  type NodeInboundOption,
  type NodeInfo,
  type RangeHandoff,
  type UnifiedUser,
} from '../lib/api'

const props = defineProps<{
  nodes: NodeInfo[]
  standalone?: boolean
}>()

const emit = defineEmits<{
  expired: []
  changed: []
  openBinding: [node: string, subject: string]
  openSubForUser: [user: UnifiedUser]
  openTraffic: [handoff: RangeHandoff]
}>()

const users = ref<UnifiedUser[]>([])
const nodeInbounds = ref<NodeInboundOption[]>([])
const loading = ref(false)
const err = ref('')
const notice = ref('')
const search = ref('')
const statusFilter = ref<'all' | 'enabled' | 'disabled' | 'limited'>('all')

const nowSec = computed(() => Math.floor(Date.now() / 1000))

function isExpired(u: UnifiedUser): boolean {
  return u.expiry > 0 && u.expiry <= nowSec.value
}

function isExhausted(u: UnifiedUser): boolean {
  return u.quota > 0 && u.used >= u.quota
}

function usagePct(u: UnifiedUser): number {
  if (!u.quota || u.quota <= 0) return 0
  return Math.min(100, (u.used / u.quota) * 100)
}

const appliedByNode = computed(() => new Map(nodeInbounds.value.map((n) => [n.node_id, n.applied || 0])))

function needsSync(u: UnifiedUser): boolean {
  if (!u.bindings?.length) return false
  return u.bindings.some((b) => !b.pseudonym || !b.synced_revision || (appliedByNode.value.get(b.node_id) ?? 0) < b.synced_revision)
}

const filteredUsers = computed(() => {
  const q = search.value.trim().toLowerCase()
  return users.value.filter((u) => {
    if (statusFilter.value === 'enabled' && !u.enabled) return false
    if (statusFilter.value === 'disabled' && u.enabled) return false
    if (statusFilter.value === 'limited' && !isExpired(u) && !isExhausted(u)) return false
    if (!q) return true
    const hay = `${u.name} ${u.email} ${u.note} ${u.tags} ${(u.bindings || []).map((b) => `${b.node_name} ${b.inbound_tag}`).join(' ')}`.toLowerCase()
    return hay.includes(q)
  })
})

async function loadUsers() {
  loading.value = true
  err.value = ''
  try {
    const res = await api<{ users: UnifiedUser[]; node_inbounds: NodeInboundOption[] }>('users')
    users.value = res.users || []
    nodeInbounds.value = res.node_inbounds || []
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else err.value = (e as Error).message
  } finally {
    loading.value = false
  }
}

watch(
  () => props.nodes.length,
  () => loadUsers(),
  { immediate: true },
)

// ==================== CREATE / EDIT DRAWER ====================
const drawerOpen = ref(false)
const editId = ref('')
const origName = ref('')
const origEmail = ref('')
const origTags = ref('')
const origEnabled = ref(true)
const origFlow = ref('')
const origTargetsKey = ref('')
const fName = ref('')
const fNote = ref('')
const fUuid = ref('')
const fPassword = ref('')
const fFlow = ref('xtls-rprx-vision')
const limits = ref(userLimitDraft())
const fTargets = ref<string[]>([])
const saveBusy = ref(false)
const saveErr = ref('')
const keygenBusy = ref(false)

function targetsKey(list: string[]): string {
  return [...list].sort().join('\n')
}

async function openCreate() {
  if (!nodeInbounds.value.length) await loadUsers()
  editId.value = ''
  origName.value = ''
  origEmail.value = ''
  origTags.value = ''
  origEnabled.value = true
  origFlow.value = ''
  origTargetsKey.value = ''
  fName.value = ''
  fNote.value = ''
  fUuid.value = ''
  fPassword.value = ''
  fFlow.value = 'xtls-rprx-vision'
  limits.value = userLimitDraft()
  fTargets.value = nodeInbounds.value.flatMap((n) => n.inbounds.map((ib) => `${n.node_id}::${ib.tag}`))
  saveErr.value = ''
  drawerOpen.value = true
}

function openEdit(u: UnifiedUser) {
  editId.value = u.id
  origName.value = u.name
  origEmail.value = u.email
  origTags.value = u.tags
  origEnabled.value = u.enabled
  origFlow.value = u.flow || ''
  fName.value = u.name
  fNote.value = u.note
  fUuid.value = ''
  fPassword.value = ''
  fFlow.value = u.flow || ''
  limits.value = userLimitDraft(u)
  fTargets.value = (u.bindings || []).map((b) => `${b.node_id}::${b.inbound_tag}`)
  origTargetsKey.value = targetsKey(fTargets.value)
  saveErr.value = ''
  drawerOpen.value = true
}

async function genField(kind: 'uuid' | 'password') {
  keygenBusy.value = true
  saveErr.value = ''
  try {
    const res = await api<Record<string, string>>('keygen', { kind })
    if (kind === 'uuid') fUuid.value = res.uuid || ''
    else fPassword.value = res.password || ''
  } catch (e) {
    saveErr.value = (e as Error).message
  } finally {
    keygenBusy.value = false
  }
}

function parseTargets() {
  return fTargets.value
    .map((k) => {
      const idx = k.indexOf('::')
      if (idx < 0) return null
      return { node_id: k.slice(0, idx), inbound_tag: k.slice(idx + 2) }
    })
    .filter((x): x is { node_id: string; inbound_tag: string } => !!x)
}

function formatSyncSummary(results?: { node_name: string; revision?: number; applied?: boolean; error?: string }[]): string {
  if (!results?.length) return ''
  return results
    .map((r) => (r.error ? `${r.node_name}: ${r.error}` : `${r.node_name}: v${r.revision}${r.applied ? '（已提交应用）' : '（已保存）'}`))
    .join(' · ')
}

async function saveUser() {
  saveErr.value = ''
  const name = fName.value.trim()
  if (!name) return (saveErr.value = '请填写用户名称')
  const uuid = fUuid.value.trim()
  const password = fPassword.value.trim()
  const flow = fFlow.value.trim()
  const syncAndApply =
    !editId.value ||
    targetsKey(fTargets.value) !== origTargetsKey.value ||
    uuid !== '' ||
    password !== '' ||
    flow !== origFlow.value ||
    (!origEmail.value && name !== origName.value)
  saveBusy.value = true
  try {
    const res = await api<{ id: string; sync_results?: { node_name: string; revision?: number; applied?: boolean; error?: string }[] }>(
      'users',
      {
        action: editId.value ? 'update' : 'create',
        id: editId.value || undefined,
        name,
        email: editId.value ? origEmail.value : '',
        note: fNote.value.trim(),
        tags: editId.value ? origTags.value : '',
        enabled: editId.value ? origEnabled.value : true,
        uuid,
        password,
        flow,
        ...userLimitPayload(limits.value),
        targets: parseTargets(),
        sync_config: syncAndApply,
        apply: syncAndApply,
      },
    )
    drawerOpen.value = false
    const syncMsg = formatSyncSummary(res.sync_results)
    notice.value = (editId.value ? `已更新用户「${name}」` : `已创建用户「${name}」`) + (syncMsg ? ' · ' + syncMsg : '')
    await loadUsers()
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else saveErr.value = (e as Error).message
  } finally {
    saveBusy.value = false
  }
}

// ==================== QUICK ACTIONS ====================
const actionBusy = ref<string>('')
const deleteTarget = ref<UnifiedUser>()

async function toggleUser(u: UnifiedUser) {
  actionBusy.value = u.id
  err.value = ''
  try {
    await api('users', { action: 'toggle', id: u.id, enabled: !u.enabled })
    notice.value = !u.enabled ? `已启用用户「${u.name}」` : `已禁用用户「${u.name}」（拦截新连接）`
    await loadUsers()
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else err.value = (e as Error).message
  } finally {
    actionBusy.value = ''
  }
}

async function resetUserUsage(u: UnifiedUser) {
  actionBusy.value = u.id
  err.value = ''
  try {
    await api('users', { action: 'reset_usage', id: u.id })
    notice.value = `已重置「${u.name}」的流量配额基线（历史分析数据保留）`
    await loadUsers()
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else err.value = (e as Error).message
  } finally {
    actionBusy.value = ''
  }
}

async function syncUserNow(u: UnifiedUser) {
  actionBusy.value = u.id
  err.value = ''
  try {
    const res = await api<{ sync_results?: { node_name: string; revision?: number; applied?: boolean; error?: string }[] }>(
      'users',
      { action: 'sync', id: u.id, apply: true },
    )
    const syncMsg = formatSyncSummary(res.sync_results)
    notice.value = `已同步「${u.name}」至绑定节点` + (syncMsg ? ' · ' + syncMsg : '')
    await loadUsers()
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else err.value = (e as Error).message
  } finally {
    actionBusy.value = ''
  }
}

async function confirmDelete() {
  const u = deleteTarget.value
  if (!u) return
  actionBusy.value = u.id
  err.value = ''
  try {
    const res = await api<{ sync_results?: { node_name: string; revision?: number; applied?: boolean; error?: string }[] }>(
      'users',
      {
        action: 'delete',
        id: u.id,
        sync_config: true,
        apply: true,
      },
    )
    deleteTarget.value = undefined
    const syncMsg = formatSyncSummary(res.sync_results)
    notice.value = `已删除用户「${u.name}」` + (syncMsg ? ' · ' + syncMsg : '')
    await loadUsers()
    emit('changed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else err.value = (e as Error).message
  } finally {
    actionBusy.value = ''
  }
}
</script>

<template>
  <section class="card" style="display: flex; flex-direction: column; gap: 14px">
    <div class="toolbar users-tools">
      <div class="search-box">
        <Search :size="14" />
        <input v-model="search" class="input" aria-label="搜索用户" placeholder="搜索用户名、备注、节点…" />
      </div>

      <select v-model="statusFilter" class="select" aria-label="用户状态">
        <option value="all">全部 ({{ users.length }})</option>
        <option value="enabled">启用</option>
        <option value="disabled">已禁用</option>
        <option value="limited">超额或到期</option>
      </select>

      <div class="spacer"></div>

      <button class="btn-icon" @click="loadUsers" aria-label="刷新用户列表" title="刷新用户列表">
        <RefreshCw :size="14" :class="{ spin: loading }" />
      </button>
      <button class="btn-primary btn-sm" @click="openCreate"><Plus :size="14" />新建用户</button>
    </div>

    <div v-if="notice" class="banner ok">
      <span>{{ notice }}</span>
      <button class="btn-ghost btn-sm" @click="notice = ''">关闭</button>
    </div>
    <div v-if="err" class="banner danger" role="alert">{{ err }}</div>

    <div v-if="!filteredUsers.length" class="empty">
      <Users :size="26" />
      <h3>{{ loading ? '加载中…' : users.length ? '没有匹配的用户' : '尚未创建统一用户' }}</h3>
    </div>

    <div v-else class="user-grid">
      <article v-for="u in filteredUsers" :key="u.id" class="user-card">
        <div class="user-head">
          <div class="user-title-wrap">
            <strong class="user-name">{{ u.name }}</strong>
            <span v-if="u.email && u.email !== u.name" class="field-hint mono">{{ u.email }}</span>
            <span v-if="!u.enabled" class="tag danger">已禁用</span>
            <span v-else-if="isExpired(u)" class="tag warn">已到期</span>
            <span v-else-if="isExhausted(u)" class="tag warn">流量已用尽</span>
            <span v-if="u.reset_days" class="tag accent">每 {{ u.reset_days }} 天重置</span>
            <span v-if="u.tags" class="tag">{{ u.tags }}</span>
          </div>
          <div class="toolbar">
            <button class="btn btn-sm" :disabled="actionBusy === u.id" @click="emit('openSubForUser', u)" :title="u.subscription_count ? '管理该用户的订阅' : '为该用户创建订阅'">
              <Link2 :size="13" />订阅{{ u.subscription_count ? ` (${u.subscription_count})` : '' }}
            </button>
            <button class="btn btn-sm" :disabled="actionBusy === u.id" @click="openEdit(u)" title="编辑用户">
              <Pencil :size="13" />编辑
            </button>
          </div>
        </div>

        <button
          class="user-meter"
          :aria-label="u.name + '的流量明细'"
          @click="emit('openTraffic', { group: 'domain', filters: { identity: u.name } })"
        >
          <span class="meter-row-head num">
            <span>
              已用 <strong>{{ bytes(u.used) }}</strong>
              <template v-if="u.quota"> / {{ bytes(u.quota) }} ({{ usagePct(u).toFixed(1) }}%)</template>
              <template v-else>（不限额）</template>
            </span>
            <span class="meter-link">明细 <ChevronRight :size="14" /></span>
          </span>
          <span v-if="u.quota" class="bar-track">
            <span
              class="bar-fill"
              :class="usagePct(u) >= 95 ? 'danger' : usagePct(u) >= 75 ? 'warn' : ''"
              :style="{ width: usagePct(u) + '%' }"
            ></span>
          </span>
        </button>
        <div v-if="u.expiry || u.max_ips || u.max_connections || u.note" class="user-meta num">
          <span v-if="u.expiry">{{ dateTime(u.expiry * 1000).split(' ')[0] }} 到期</span>
          <span v-if="u.max_ips">最多 {{ u.max_ips }} 个 IP</span>
          <span v-if="u.max_connections">最多 {{ u.max_connections }} 个连接</span>
          <span v-if="u.note">{{ u.note }}</span>
        </div>

        <details class="disclosure">
          <summary>{{ u.bindings?.length ? u.bindings.length + ' 个入站' : '未绑定入站' }} · 更多操作</summary>
          <div class="disclosure-body">
            <!-- Bound Inbounds -->
            <div v-if="u.bindings?.length" class="pills">
              <button v-for="b in u.bindings" :key="`${b.node_id}-${b.inbound_tag}`" class="tag mono"
                :disabled="!b.pseudonym" :title="b.pseudonym ? '编辑节点原生策略' : '等待节点上报'"
                @click="b.pseudonym && emit('openBinding', b.node_id, b.pseudonym)">
                <CheckCircle2 v-if="b.pseudonym" :size="11" style="color: var(--ok)" />
                {{ b.node_name }} · {{ b.inbound_tag }}<template v-if="b.protocol"> ({{ b.protocol }})</template>
              </button>
            </div>

            <!-- Quick Footer Actions -->
            <div class="toolbar user-foot">
              <button class="btn-ghost btn-sm" :disabled="actionBusy === u.id" @click="toggleUser(u)">
                <Power :size="13" />{{ u.enabled ? '禁用' : '启用' }}
              </button>
              <button class="btn-ghost btn-sm" :disabled="actionBusy === u.id" @click="resetUserUsage(u)">
                <RotateCcw :size="13" />重置用量
              </button>
              <button
                v-if="needsSync(u)"
                class="btn-ghost btn-sm"
                :disabled="actionBusy === u.id"
                @click="syncUserNow(u)"
              >
                <RefreshCw :size="13" />同步并应用
              </button>
              <div class="spacer"></div>
              <button class="btn-ghost btn-sm" style="color: var(--danger)" :disabled="actionBusy === u.id" @click="deleteTarget = u">
                <Trash2 :size="13" />删除
              </button>
            </div>
          </div>
        </details>
      </article>
    </div>
  </section>

  <!-- ==================== CREATE / EDIT DRAWER ==================== -->
  <ModalDrawer
    v-if="drawerOpen"
    drawer
    :title="editId ? `编辑用户 · ${fName}` : '新建统一用户'"
    :subtitle="standalone ? '统一用户' : '统一用户 · 限额跨节点合计'"
    @close="drawerOpen = false"
  >
    <div class="form-grid">
      <div class="field">
        <label class="field-label" for="u-name">用户名称 *</label>
        <input id="u-name" v-model="fName" class="input" placeholder="例如 alice" />
      </div>
      <div class="field">
        <label class="field-label" for="u-note">备注</label>
        <input id="u-note" v-model="fNote" class="input" placeholder="便于辨识的说明" />
      </div>

      <div class="field span-2">
        <div class="toolbar" style="justify-content: space-between">
          <label class="field-label" for="u-uuid">VLESS / VMess UUID</label>
          <button type="button" class="btn-ghost btn-sm" :disabled="keygenBusy" @click="genField('uuid')">
            <Sparkles :size="12" />随机生成 UUID
          </button>
        </div>
        <input
          id="u-uuid"
          v-model="fUuid"
          type="password"
          autocomplete="off"
          class="input mono"
          :placeholder="editId ? '留空保持原有 UUID 不变' : '留空将由服务端安全随机生成'"
        />
      </div>

      <div class="field span-2">
        <div class="toolbar" style="justify-content: space-between">
          <label class="field-label" for="u-pass">Trojan / Shadowsocks / Hysteria2 密码</label>
          <button type="button" class="btn-ghost btn-sm" :disabled="keygenBusy" @click="genField('password')">
            <Sparkles :size="12" />随机生成强密码
          </button>
        </div>
        <input
          id="u-pass"
          v-model="fPassword"
          type="password"
          autocomplete="off"
          class="input mono"
          :placeholder="editId ? '留空保持原有密码不变' : '留空将由服务端安全随机生成'"
        />
      </div>

      <div class="field span-2">
        <label class="field-label" for="u-flow">VLESS Flow（可选）</label>
        <input id="u-flow" v-model="fFlow" class="input mono" placeholder="xtls-rprx-vision" />
      </div>

      <UserLimits v-model="limits" />

      <!-- Target Node Inbounds -->
      <div class="field span-2">
        <span class="field-label">绑定节点与入站（支持跨节点多选）</span>
        <div v-if="!nodeInbounds.some((n) => n.inbounds.length)" class="field-hint">
          当前节点尚未保存包含 VLESS / VMess / Trojan / Shadowsocks / Hysteria2 的入站配置；你仍可先创建用户，稍后再绑定。
        </div>
        <div v-else class="target-groups">
          <div v-for="n in nodeInbounds" :key="n.node_id" class="target-group">
            <div class="target-group-head">
              <strong>{{ n.node_name }}</strong>
              <span v-if="n.public_host" class="field-hint mono">{{ n.public_host }}</span>
              <span v-if="n.applied" class="tag">运行 v{{ n.applied }}</span>
            </div>
            <div v-if="!n.inbounds.length" class="field-hint">暂无支持用户列表的入站</div>
            <label v-for="ib in n.inbounds" :key="`${n.node_id}::${ib.tag}`" class="pick-row">
              <input v-model="fTargets" type="checkbox" :value="`${n.node_id}::${ib.tag}`" />
              <span class="mono">{{ ib.tag }}</span>
              <span class="tag">{{ ib.protocol }}</span>
              <span class="field-hint mono">:{{ ib.port }} · {{ ib.network }}/{{ ib.security }}</span>
            </label>
          </div>
        </div>
        <span class="field-hint">新增用户或修改凭据、绑定入站时将自动同步并应用到在线节点；离线节点会在保存新版本后待上线补推。</span>
      </div>
    </div>

    <div v-if="saveErr" class="banner danger">{{ saveErr }}</div>

    <template #footer>
      <button class="btn" @click="drawerOpen = false">取消</button>
      <button class="btn-primary" :disabled="saveBusy" @click="saveUser">
        {{ saveBusy ? '保存中…' : editId ? '保存更改' : '创建用户' }}
      </button>
    </template>
  </ModalDrawer>

  <!-- ==================== DELETE CONFIRM MODAL ==================== -->
  <ModalDrawer
    v-if="deleteTarget"
    :title="`删除用户 · ${deleteTarget.name}`"
    subtitle="历史流量分析数据会保留"
    @close="deleteTarget = undefined"
  >
    <p class="field-hint" style="margin: 0; font-size: 13px; color: var(--fg)">
      将删除该用户账号、吊销关联订阅，并自动从已绑定节点的 Xray 配置中移除后应用到在线节点。
    </p>
    <template #footer>
      <button class="btn" @click="deleteTarget = undefined">取消</button>
      <button class="btn-danger" :disabled="actionBusy === deleteTarget.id" @click="confirmDelete">确认删除</button>
    </template>
  </ModalDrawer>
</template>

<style scoped>
.user-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 0;
  border-top: 1px solid var(--border);
  overflow-wrap: anywhere;
}
.user-card:last-child { padding-bottom: 0; }
.user-card .tag { white-space: normal; }
.user-card summary { font-size: 12px; color: var(--muted); }
.users-tools .select { padding-right: 12px; }
@media (max-width: 540px) {
  .users-tools .search-box { flex: 1 1 calc(100% - 48px); }
  .users-tools .btn-icon { order: 1; }
  .users-tools .select, .users-tools .btn-primary { order: 2; }
  .users-tools .spacer { display: none; }
  .users-tools .select { flex: 1; }
  .user-head .toolbar { gap: 5px; }
  .user-head .btn-sm { padding-inline: 7px; }
}

.user-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.user-title-wrap {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
  min-width: 0;
}

.user-name {
  font-size: 14.5px;
  font-weight: 650;
}

.user-meter {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.user-meter .bar-fill { display: block; }
.meter-link {
  display: inline-flex;
  align-items: center;
  font-size: 12px;
  color: var(--muted);
}
.user-meter:hover .meter-link { color: var(--accent); }

.meter-row-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 13px;
}

.user-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 14px;
  font-size: 12px;
  color: var(--muted);
}

.user-foot {
  padding-top: 8px;
  border-top: 1px solid var(--border);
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

.pick-row {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
  font-size: 12.5px;
  padding: 3px 4px;
  cursor: pointer;
}
</style>
