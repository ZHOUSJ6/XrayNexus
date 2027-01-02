<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { Check, Copy } from '@lucide/vue'
import ModalDrawer from './ModalDrawer.vue'
import {
  api,
  dateTime,
  roleLabel,
  type EnrollmentCreated,
  type EnrollmentList,
  type NodeInfo,
  type NodeRole,
} from '../lib/api'

const props = defineProps<{
  action: 'create' | 'rotate' | 'delete'
  node?: NodeInfo
}>()

const emit = defineEmits<{ close: []; done: []; expired: [] }>()

const name = ref('')
const token = ref('')
const busy = ref(false)
const copied = ref(false)
const issuedNode = ref('')
const reported = ref(false)
const error = ref('')

const titleMap = {
  create: '添加节点',
  rotate: '重置上报令牌',
  delete: '删除节点',
}

async function submit() {
  busy.value = true
  error.value = ''
  try {
    if (props.action === 'create') {
      const res = await api<{ id: string; token: string }>('nodes', { name: name.value.trim() })
      issuedNode.value = res.id
      token.value = res.token
      emit('done')
    } else if (props.node) {
      const res = await api<{ token: string }>(`nodes/${props.node.id}/${props.action}`, {})
      emit('done')
      if (props.action === 'rotate') {
        issuedNode.value = props.node.id
        token.value = res.token
      } else emit('close')
    }
  } catch (e) {
    if ((e as { status?: number }).status === 401) emit('expired')
    else error.value = (e as Error).message
  } finally {
    busy.value = false
  }
}

async function copyToken() {
  try {
    await navigator.clipboard.writeText(token.value)
    copied.value = true
    setTimeout(() => (copied.value = false), 1800)
  } catch {
    error.value = '浏览器拒绝自动复制，请手动选择复制'
  }
}

watch(issuedNode, (id, _, onCleanup) => {
  const baseline = props.node?.last_seen
  let active = true
  let timer = 0
  async function poll() {
    try {
      const { nodes } = await api<{ nodes: NodeInfo[] }>('overview')
      if (!active) return
      const current = nodes.find(n => n.id === id)
      if (current?.online && (!baseline || (current.last_seen && Date.parse(current.last_seen) > Date.parse(baseline)))) {
        reported.value = true
        emit('done')
        return
      }
    } catch (e) {
      if (active && (e as { status?: number }).status === 401) return emit('expired')
    }
    if (active) timer = window.setTimeout(poll, 3000)
  }
  timer = window.setTimeout(poll, 3000)
  onCleanup(() => {
    active = false
    clearTimeout(timer)
  })
})

/* ---------- 一键脚本接入 ---------- */

const DEFAULT_REPO = 'zhousj6/XrayNexus'
const DEFAULT_REF = 'main'
const REPO_STORE_KEY = 'nexus_install_repo'
const REF_STORE_KEY = 'nexus_install_ref'

type CreateMode = 'enroll' | 'manual'
const createMode = ref<CreateMode>('enroll')

const enrollLabel = ref('')
const enrollRole = ref<NodeRole>('unknown')
const enrollTtl = ref(60)
const enrollMaxUses = ref(1)
const central = ref(window.location.origin)
const installRepo = ref(readStore(REPO_STORE_KEY) || DEFAULT_REPO)
const installRef = ref(readStore(REF_STORE_KEY) || DEFAULT_REF)
const created = ref<EnrollmentCreated | null>(null)
const enrollBusy = ref(false)
const enrollError = ref('')
const enrollList = ref<EnrollmentList | null>(null)
const cmdCopied = ref(false)
const keyCopied = ref(false)
const revokingId = ref('')

function readStore(key: string): string | null {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}

function writeStore(key: string, value: string) {
  try {
    localStorage.setItem(key, value)
  } catch {
    /* 隐私模式下存储可能被拒绝，忽略 */
  }
}

/* 与 scripts/install.sh 的校验保持一致：https 任意主机（含 [::1]），明文 http
   仅限数字回环地址；字符集保证单引号包裹与 node.env 写出均安全。 */
const CENTRAL_HTTPS_HOST = /^([A-Za-z0-9._~-]+|\[::1\])(:[0-9]{1,5})?$/
const CENTRAL_LOOPBACK_HTTP = /^http:\/\/(127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?$/

function centralOk(raw: string): boolean {
  if (!raw.length || /['\\\s]/.test(raw)) return false
  try {
    const url = new URL(raw)
    if (!url.hostname || url.port === '0') return false
  } catch {
    return false
  }
  if (raw.startsWith('https://')) {
    const hostPort = raw.slice('https://'.length).replace(/\/+$/, '')
    return CENTRAL_HTTPS_HOST.test(hostPort)
  }
  if (raw.startsWith('http://')) return CENTRAL_LOOPBACK_HTTP.test(raw.replace(/\/+$/, ''))
  return false
}

const centralValid = computed(() => centralOk(central.value))
const repoValid = computed(() => /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(installRepo.value))
const refValid = computed(
  () =>
    installRef.value.length > 0 &&
    !installRef.value.startsWith('/') &&
    !installRef.value.endsWith('/') &&
    !installRef.value.includes('..') &&
    /^[A-Za-z0-9._/-]+$/.test(installRef.value),
)

const keySafe = (t: string) => /^ne_[A-Za-z0-9_-]{43}$/.test(t)

/* 密钥通过 stdin 进入 sudo 之后的脚本，绝不作为 sudo 的命令行参数或环境变量
   出现；printf 是 shell 内建命令，密钥不会出现在子进程列表里。 */
const installCommand = computed(() => {
  const c = created.value
  if (!c) return ''
  if (!centralValid.value || !repoValid.value || !refValid.value || !keySafe(c.token)) return ''
  const centralClean = central.value.replace(/\/+$/, '')
  const scriptUrl = `https://raw.githubusercontent.com/${installRepo.value}/${installRef.value}/scripts/install.sh`
  return [
    '(set -eu',
    'install_sh="$(mktemp)"',
    `trap 'rm -f "$install_sh"' EXIT`,
    `curl -q -fsSL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 60 '${scriptUrl}' -o "$install_sh"`,
    `printf '%s\\n' '${c.token}' | sudo sh "$install_sh" --central '${centralClean}' --repo '${installRepo.value}' --key-stdin)`,
  ].join('\n')
})

let pollTimer: ReturnType<typeof setInterval> | null = null
const knownNodeIds = new Set<string>()
const knownOnlineIds = new Set<string>()

function stopWatching() {
  if (pollTimer) {
    clearInterval(pollTimer)
    pollTimer = null
  }
}

function startWatching() {
  stopWatching()
  knownNodeIds.clear()
  knownOnlineIds.clear()
  pollTimer = setInterval(() => loadEnrollments(), 2500)
}

async function loadEnrollments(initial = false) {
  try {
    const res = await api<EnrollmentList>('enrollments')
    enrollList.value = res
    if (initial) {
      if (!readStore(REPO_STORE_KEY) && res.repo) installRepo.value = res.repo
      if (!readStore(REF_STORE_KEY) && res.ref) installRef.value = res.ref
    }
    detectDiscovered(res)
  } catch (e) {
    if ((e as { status?: number }).status === 401) emit('expired')
  }
}

function detectDiscovered(list: EnrollmentList) {
  const c = created.value
  if (!c) return
  const item = list.items.find((i) => i.id === c.id)
  if (!item) return
  let changed = false
  for (const n of item.nodes) {
    if (!knownNodeIds.has(n.id)) {
      knownNodeIds.add(n.id)
      changed = true
    }
    if (n.online && !knownOnlineIds.has(n.id)) {
      knownOnlineIds.add(n.id)
      changed = true
    }
  }
  if (changed) emit('done')
}

async function createEnrollment() {
  if (!centralValid.value || !repoValid.value || !refValid.value) {
    enrollError.value = '服务地址必须是 https:// 或数字回环 http://127.0.0.1[:端口] / http://[::1][:端口]，仓库为 owner/repo，分支/标签不得包含空格或引号'
    return
  }
  enrollBusy.value = true
  enrollError.value = ''
  try {
    const res = await api<EnrollmentCreated>('enrollments', {
      action: 'create',
      label: enrollLabel.value.trim(),
      role: enrollRole.value,
      ttl_minutes: enrollTtl.value,
      max_uses: enrollMaxUses.value,
    })
    created.value = res
    writeStore(REPO_STORE_KEY, installRepo.value)
    writeStore(REF_STORE_KEY, installRef.value)
    startWatching()
    void loadEnrollments()
  } catch (e) {
    if ((e as { status?: number }).status === 401) emit('expired')
    else enrollError.value = (e as Error).message
  } finally {
    enrollBusy.value = false
  }
}

function regenerate() {
  stopWatching()
  created.value = null
  enrollError.value = ''
  loadEnrollments()
}

async function copyInstallCommand() {
  if (!installCommand.value) return
  try {
    await navigator.clipboard.writeText(installCommand.value)
    cmdCopied.value = true
    setTimeout(() => (cmdCopied.value = false), 2000)
  } catch {
    enrollError.value = '浏览器拒绝自动复制，请手动选中命令文本复制'
  }
}

async function copyEnrollKey() {
  if (!created.value) return
  try {
    await navigator.clipboard.writeText(created.value.token)
    keyCopied.value = true
    setTimeout(() => (keyCopied.value = false), 2000)
  } catch {
    enrollError.value = '浏览器拒绝自动复制，请手动选中密钥文本复制'
  }
}

const createdEntry = computed(() => {
  const c = created.value
  if (!c) return null
  return enrollList.value?.items.find((i) => i.id === c.id) ?? null
})

const discovered = computed(() => !!createdEntry.value && createdEntry.value.nodes.length > 0)

const usedUses = computed(() => createdEntry.value?.used ?? created.value?.used ?? 0)
const maxUses = computed(() => createdEntry.value?.max_uses ?? created.value?.max_uses ?? 0)
const remainingUses = computed(() => Math.max(0, maxUses.value - usedUses.value))

const activeEnrollments = computed(() => {
  const now = Date.now()
  return (enrollList.value?.items ?? []).filter(
    (i) => i.active && i.used < i.max_uses && Date.parse(i.expires_at) > now,
  )
})

async function revokeEnrollment(id: string) {
  revokingId.value = id
  try {
    await api('enrollments', { action: 'revoke', id })
    if (created.value?.id === id) {
      stopWatching()
      created.value = null
    }
    await loadEnrollments()
  } catch (e) {
    if ((e as { status?: number }).status === 401) emit('expired')
    else enrollError.value = (e as Error).message
  } finally {
    revokingId.value = ''
  }
}

onMounted(() => {
  if (props.action === 'create') loadEnrollments(true)
})

onBeforeUnmount(stopWatching)
</script>

<template>
  <ModalDrawer :title="titleMap[action]" :subtitle="node?.name" @close="emit('close')">
    <!-- 令牌结果：rotate / create-手动模式 -->
    <template v-if="token && (action !== 'create' || createMode === 'manual')">
      <div class="banner warn">此令牌仅展示一次，请妥善保存到节点的私密凭据文件；复制后请及时清空剪贴板。</div>
      <div class="token-box mono">{{ token }}</div>
      <div role="status" :class="['banner', { ok: reported }]">{{ reported ? '节点已上报上线' : '等待真实节点上报…' }}</div>
      <div v-if="error" class="banner danger">{{ error }}</div>
      <div class="dialog-foot">
        <button class="btn" @click="copyToken">
          <Check v-if="copied" :size="14" /><Copy v-else :size="14" />
          {{ copied ? '已复制' : '复制令牌' }}
        </button>
        <button class="btn-primary" @click="emit('close')">完成</button>
      </div>
    </template>

    <!-- create：一键脚本接入 / 手动创建 -->
    <template v-else-if="action === 'create'">
      <div v-if="!created" class="segmented create-switch">
        <button type="button" :class="{ active: createMode === 'enroll' }" @click="createMode = 'enroll'">
          一键脚本接入
        </button>
        <button type="button" :class="{ active: createMode === 'manual' }" @click="createMode = 'manual'">
          手动创建节点
        </button>
      </div>

      <!-- 一键脚本接入 -->
      <template v-if="createMode === 'enroll'">
        <template v-if="created">
          <div v-if="enrollError" class="banner danger">{{ enrollError }}</div>
          <div class="banner warn">
            此接入密钥仅完整展示一次。在目标 Linux 节点执行下方命令后，节点将自动完成安装、凭证写入并上报上线。
          </div>
          <div v-if="discovered && createdEntry" class="banner ok">
            <span class="discovered-text">
              <span>已自动发现新节点：</span>
              <span v-for="(n, idx) in createdEntry.nodes" :key="n.id" class="discovered-node">
                <strong>{{ n.name }}</strong>
                <span :class="n.online ? 'tag ok' : 'tag'">{{ n.online ? '在线' : '已登记，等待上报' }}</span>
                <span v-if="idx < createdEntry.nodes.length - 1" class="row-meta">、</span>
              </span>
            </span>
          </div>
          <div v-else class="waiting-banner">
            <span class="dot ok pulsing"></span>
            <span>等待节点执行脚本接入，完成后管理端将自动发现并上线…</span>
          </div>
          <div class="cmd-box mono">{{ installCommand }}</div>
          <div class="banner warn" style="margin-top: 8px">
            命令含接入密钥，可能留在剪贴板和终端历史中。请使用短期单次密钥，确认脚本来源后执行。不要转发命令，怀疑泄漏时立即撤销密钥并检查已接入节点。
          </div>
          <div class="cmd-actions">
            <button class="btn-primary" @click="copyInstallCommand">
              <Check v-if="cmdCopied" :size="14" /><Copy v-else :size="14" />
              {{ cmdCopied ? '已复制命令' : '一键复制安装命令' }}
            </button>
            <button class="btn" @click="copyEnrollKey">
              <Check v-if="keyCopied" :size="14" /><Copy v-else :size="14" />
              {{ keyCopied ? '已复制密钥' : '复制接入密钥' }}
            </button>
            <button class="btn" @click="regenerate">重新生成</button>
          </div>
          <div class="row-meta meta-line">
            <span>到期：<strong>{{ dateTime(created.expires_at) }}</strong></span>
            <span
              >剩余可用次数：<strong>{{ remainingUses }}</strong>（{{ usedUses }} / {{ maxUses }}）</span
            >
          </div>
        </template>

        <form v-else style="display: flex; flex-direction: column; gap: 14px" @submit.prevent="createEnrollment">
          <label class="field">
            <span class="field-label">节点名称备注（可选）</span>
            <input v-model.trim="enrollLabel" class="input" maxlength="36" placeholder="留空自动使用服务器主机名" />
          </label>
          <div class="form-grid">
            <label class="field">
              <span class="field-label">初始角色</span>
              <select v-model="enrollRole" class="select" style="width: 100%">
                <option value="unknown">未设定</option>
                <option value="entry">纯入口</option>
                <option value="relay">纯中转</option>
              </select>
            </label>
            <label class="field">
              <span class="field-label">有效时长</span>
              <select v-model.number="enrollTtl" class="select" style="width: 100%">
                <option :value="30">30 分钟</option>
                <option :value="60">1 小时</option>
                <option :value="1440">24 小时</option>
                <option :value="10080">7 天</option>
              </select>
            </label>
            <label class="field">
              <span class="field-label">可用次数</span>
              <select v-model.number="enrollMaxUses" class="select" style="width: 100%">
                <option :value="1">仅 1 台（单次）</option>
                <option :value="5">最多 5 台</option>
                <option :value="20">最多 20 台</option>
              </select>
            </label>
            <label class="field">
              <span class="field-label">中央服务地址</span>
              <input v-model.trim="central" class="input" placeholder="https://central.example.com" />
              <span v-if="central && !centralValid" class="field-hint" style="color: var(--danger)">
                必须是 https:// 地址，或 http://127.0.0.1[:端口] / http://[::1][:端口] 回环地址，且不含空格或引号
              </span>
            </label>
          </div>
          <details class="adv-details">
            <summary>GitHub 脚本仓库设置</summary>
            <div class="form-grid">
              <label class="field">
                <span class="field-label">GitHub 仓库</span>
                <input
                  v-model.trim="installRepo"
                  class="input"
                  placeholder="owner/repo"
                  @change="writeStore(REPO_STORE_KEY, installRepo || DEFAULT_REPO)"
                />
              </label>
              <label class="field">
                <span class="field-label">分支 / 标签</span>
                <input
                  v-model.trim="installRef"
                  class="input"
                  placeholder="main"
                  @change="writeStore(REF_STORE_KEY, installRef || DEFAULT_REF)"
                />
              </label>
            </div>
          </details>
          <div v-if="enrollError" class="banner danger">{{ enrollError }}</div>
          <div class="dialog-foot">
            <button type="button" class="btn" @click="emit('close')">取消</button>
            <button class="btn-primary" :disabled="enrollBusy || !centralValid || !repoValid || !refValid">
              {{ enrollBusy ? '处理中…' : '生成接入密钥与一键命令' }}
            </button>
          </div>
        </form>

        <div v-if="activeEnrollments.length" class="pending-block">
          <span class="field-label">待使用的接入密钥</span>
          <div v-for="item in activeEnrollments" :key="item.id" class="pending-row">
            <div class="pending-main">
              <span class="pending-name">{{ item.label || '自动按主机名命名' }}</span>
              <span class="pending-meta">
                <span
                  class="tag"
                  :class="item.role === 'entry' ? 'accent' : item.role === 'relay' ? 'warn' : ''"
                >{{ roleLabel[item.role] || '未设定' }}</span>
                <span>已用 {{ item.used }} / {{ item.max_uses }}</span>
                <span>到期 {{ dateTime(item.expires_at) }}</span>
              </span>
            </div>
            <button
              class="btn btn-sm btn-danger"
              :disabled="revokingId === item.id"
              @click="revokeEnrollment(item.id)"
            >
              {{ revokingId === item.id ? '撤销中…' : '撤销' }}
            </button>
          </div>
        </div>
        <div v-if="created" class="dialog-foot">
          <button type="button" class="btn-primary" @click="emit('close')">完成</button>
        </div>
      </template>

      <!-- 手动创建：原流程 -->
      <form
        v-else
        style="display: flex; flex-direction: column; gap: 14px"
        @submit.prevent="submit"
      >
        <label class="field">
          <span class="field-label">节点名称</span>
          <input
            v-model.trim="name"
            class="input"
            maxlength="48"
            placeholder="如：东京入口 · JP-01"
            required
            autofocus
          />
        </label>
        <div v-if="error" class="banner danger">{{ error }}</div>
        <div class="dialog-foot">
          <button type="button" class="btn" @click="emit('close')">取消</button>
          <button class="btn-primary" :disabled="busy || !name">
            {{ busy ? '处理中…' : '创建并生成令牌' }}
          </button>
        </div>
      </form>
    </template>

    <form v-else style="display: flex; flex-direction: column; gap: 14px" @submit.prevent="submit">
      <p v-if="action === 'rotate'" class="row-meta" style="margin: 0; font-size: 13px">
        重置后旧上报令牌立即失效，需在节点更新凭据文件；已入账的历史流量完整保留。
      </p>
      <template v-else>
        <div class="banner warn">
          删除后该节点将从节点列表中移除，上报与托管令牌立即失效，节点订阅同步吊销；历史流量与审计记录完整保留，节点名称可重新使用。
        </div>
        <p class="row-meta" style="margin: 0; font-size: 13px">
          关联的跨节点动态订阅会自动移除此节点（若仅包含此节点则会吊销）；节点上正在运行的代理转发不会被强制中断。
        </p>
      </template>
      <div v-if="error" class="banner danger">{{ error }}</div>
      <div class="dialog-foot">
        <button type="button" class="btn" @click="emit('close')">取消</button>
        <button :class="action === 'delete' ? 'btn-danger' : 'btn-primary'" :disabled="busy">
          {{ busy ? '处理中…' : action === 'rotate' ? '确认重置' : '确认删除' }}
        </button>
      </div>
    </form>
  </ModalDrawer>
</template>

<style scoped>
.token-box {
  padding: 12px 14px;
  border-radius: 10px;
  background: var(--surface-2);
  border: 1px solid var(--border-strong);
  font-size: 13px;
  word-break: break-all;
  user-select: all;
}

.create-switch {
  display: flex;
  width: 100%;
}

.create-switch button {
  flex: 1;
}

.adv-details {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 12px;
  background: var(--surface-2);
  min-width: 0;
}

.adv-details summary {
  cursor: pointer;
  font-size: 13px;
  font-weight: 550;
  color: var(--ink-2);
  user-select: none;
}

.adv-details[open] summary {
  margin-bottom: 10px;
}

.adv-details .form-grid {
  margin-top: 2px;
}

.waiting-banner {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  border-radius: 10px;
  background: var(--ok-soft);
  color: var(--ok);
  font-size: 13px;
  line-height: 1.5;
  min-width: 0;
}

.pulsing {
  position: relative;
}

.pulsing::after {
  content: '';
  position: absolute;
  inset: 0;
  border-radius: 999px;
  background: var(--ok);
  animation: pulse-ring 1.6s ease-out infinite;
}

@keyframes pulse-ring {
  0% {
    transform: scale(1);
    opacity: 0.55;
  }
  70% {
    transform: scale(2.8);
    opacity: 0;
  }
  100% {
    transform: scale(2.8);
    opacity: 0;
  }
}

.discovered-text {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 6px;
  min-width: 0;
  word-break: break-all;
}

.discovered-node {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}

.cmd-box {
  padding: 12px 14px;
  border-radius: 10px;
  background: var(--surface-2);
  border: 1px solid var(--border-strong);
  font-size: 12.5px;
  line-height: 1.6;
  word-break: break-all;
  white-space: pre-wrap;
  user-select: all;
  min-width: 0;
}

.cmd-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.cmd-actions .btn-primary {
  flex: 1 1 180px;
  justify-content: center;
}

.cmd-actions .btn {
  flex: 1 1 auto;
  justify-content: center;
}

.meta-line {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 14px;
}

.pending-block {
  display: flex;
  flex-direction: column;
  gap: 8px;
  border-top: 1px solid var(--border);
  padding-top: 12px;
  min-width: 0;
}

.pending-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 11px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface-2);
  min-width: 0;
}

.pending-main {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.pending-name {
  font-size: 13px;
  font-weight: 600;
  word-break: break-all;
}

.pending-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 10px;
  font-size: 11.5px;
  color: var(--muted);
}

@media (max-width: 380px) {
  .pending-row .btn-danger {
    flex-shrink: 0;
  }
}
</style>
