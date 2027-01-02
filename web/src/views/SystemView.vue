<script setup lang="ts">
import QrCode from '../components/QrCode.vue'
import { computed, ref, watch } from 'vue'
import {
  Bell,
  Check,
  CheckCircle2,
  Copy,
  FileKey2,
  History,
  KeyRound,
  Lock,
  Plus,
  SlidersHorizontal,
  Trash2,
  XCircle,
} from '@lucide/vue'
import ModalDrawer from '../components/ModalDrawer.vue'
import {
  actionLabel,
  alertKindLabel,
  api,
  ApiError,
  dateTime,
  outcomeLabel,
  type NodeInfo,
  type OperationItem,
} from '../lib/api'

const props = defineProps<{
  nodes: NodeInfo[]
  deletedNodes?: NodeInfo[]
  operations: OperationItem[]
  standalone?: boolean
  tick: string
}>()

const emit = defineEmits<{
  expired: []
  alertCount: [n: number]
}>()

const tab = ref<'alerts' | 'security' | 'audit'>(props.standalone ? 'audit' : 'alerts')

const nodeNames = computed(() => {
  const m = new Map(props.nodes.map((n) => [n.id, n.name]))
  for (const n of props.deletedNodes || []) m.set(n.id, `${n.name}（已删除）`)
  return m
})

function objectLabel(obj: string): string {
  if (obj === 'central') return '中央管理端'
  return nodeNames.value.get(obj) || obj
}

// ==================== TAB 1: ALERTS & PROBES ====================
interface Thresholds {
  cpu: number
  memory: number
  disk: number
  connections: number
  ips: number
  ip_bytes: number
  user_bytes: number
  offline: number
}

interface Incident {
  object: string
  kind: string
  opened: string
  closed: string | null
  delivered: number
  failed: number
  pending: number
}

interface ProbeView {
  node: string
  tag: string
  ok: boolean
  at_ms: number
  latency_ms: number
}

const thresholds = ref<Thresholds>({
  cpu: 85,
  memory: 85,
  disk: 90,
  connections: 0,
  ips: 0,
  ip_bytes: 0,
  user_bytes: 0,
  offline: 60,
})
const incidents = ref<Incident[]>([])
const channels = ref<string[]>([])
const probes = ref<ProbeView[]>([])
const alertErr = ref('')
const alertNotice = ref('')
const thresholdDrawer = ref(false)
const thresholdBusy = ref(false)

const showHistory = ref(false)
const showAudit = ref(false)
const auditErr = ref('')
const failedProbes = computed(() => probes.value.filter((p) => !p.ok).length)
const openIncidents = computed(() => incidents.value.filter((i) => !i.closed))

async function loadAlerts() {
  if (props.standalone) return
  try {
    const res = await api<{
      thresholds: Thresholds
      incidents: Incident[]
      channels: string[]
      probes: ProbeView[]
    }>('alerts')
    if (!thresholdDrawer.value) thresholds.value = res.thresholds
    incidents.value = res.incidents || []
    channels.value = res.channels || []
    probes.value = res.probes || []
    alertErr.value = ''
    emit(
      'alertCount',
      incidents.value.filter((i) => !i.closed).length,
    )
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else alertErr.value = (e as Error).message
  }
}

async function saveThresholds() {
  thresholdBusy.value = true
  alertErr.value = ''
  try {
    const res = await api<{
      thresholds: Thresholds
      incidents: Incident[]
      channels: string[]
      probes: ProbeView[]
    }>('alerts', thresholds.value)
    thresholds.value = res.thresholds
    incidents.value = res.incidents || []
    channels.value = res.channels || []
    probes.value = res.probes || []
    thresholdDrawer.value = false
    alertNotice.value = '告警阈值已保存并重新评估'
    emit(
      'alertCount',
      incidents.value.filter((i) => !i.closed).length,
    )
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else alertErr.value = (e as Error).message
  } finally {
    thresholdBusy.value = false
  }
}

// ==================== TAB 2: SECURITY & TLS ====================
interface ApiToken {
  id: string
  name: string
  scope: 'summary' | 'traffic'
  expires_at: string
}

interface SecurityEvent {
  action: string
  at: string
}

interface CertInfo {
  mode: string
  domain: string
  expires_at?: string
  names?: string[]
  expiring?: boolean
}

const totpEnabled = ref(false)
const vaultReady = ref(false)
const apiTokens = ref<ApiToken[]>([])
const secEvents = ref<SecurityEvent[]>([])
const secErr = ref('')
const secNotice = ref('')

// TOTP flow
const totpModal = ref<'enable' | 'disable' | null>(null)
const secPassword = ref('')
const totpSecret = ref('')
const totpCode = ref('')
const recoveryCode = ref('')
const secBusy = ref(false)

// API Token flow
const tokenModal = ref(false)
const tokName = ref('')
const tokScope = ref<'summary' | 'traffic'>('summary')
const tokDays = ref(30)
const tokPass = ref('')
const issuedToken = ref('')
const copiedToken = ref(false)

const revokeTarget = ref<ApiToken>()
const revokePass = ref('')

// TLS Cert
const cert = ref<CertInfo>()
const certErr = ref('')
const certNotice = ref('')
const certChain = ref('')
const certKey = ref('')
const certBusy = ref(false)
const certModal = ref(false)

let securitySeq = 0
async function loadSecurity() {
  if (props.standalone) return
  const seq = ++securitySeq
  try {
    const [sec, crt] = await Promise.all([
      api<{ totp: boolean; vault: boolean; tokens: ApiToken[]; events: SecurityEvent[] }>('security'),
      tab.value === 'security' ? api<CertInfo>('certificate').catch(() => undefined) : undefined,
    ])
    if (seq !== securitySeq) return
    totpEnabled.value = sec.totp
    vaultReady.value = sec.vault
    apiTokens.value = sec.tokens || []
    secEvents.value = sec.events || []
    if (tab.value === 'security') cert.value = crt
    auditErr.value = ''
    secErr.value = ''
  } catch (e) {
    if (seq !== securitySeq) return
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else if (tab.value === 'audit') auditErr.value = '安全事件加载失败，当前记录可能不完整'
    else secErr.value = (e as Error).message
  }
}

let totpRequest = 0
async function beginTotp() {
  const request = ++totpRequest
  secBusy.value = true
  secErr.value = ''
  try {
    const res = await api<{ secret: string }>('security', { action: 'begin', password: secPassword.value })
    if (request === totpRequest) totpSecret.value = res.secret
  } catch (e) {
    secErr.value = (e as Error).message
  } finally {
    secBusy.value = false
  }
}

function closeTotp() {
  totpRequest++
  totpModal.value = null
  secPassword.value = ''
  totpSecret.value = ''
  totpCode.value = ''
  secErr.value = ''
}

async function confirmTotp() {
  secBusy.value = true
  secErr.value = ''
  try {
    if (totpModal.value === 'enable') {
      const res = await api<{ recovery: string }>('security', {
        action: 'enable_totp',
        password: secPassword.value,
        secret: totpSecret.value,
        code: totpCode.value.trim(),
      })
      recoveryCode.value = res.recovery
      secNotice.value = '两步验证已开启，请妥善保存一次性恢复码'
    } else {
      await api('security', {
        action: 'disable_totp',
        password: secPassword.value,
        code: totpCode.value.trim(),
      })
      secNotice.value = '两步验证已关闭，其他会话已全部退出'
    }
    closeTotp()
    await loadSecurity()
  } catch (e) {
    secErr.value = (e as Error).message
  } finally {
    secBusy.value = false
  }
}

async function createApiToken() {
  secBusy.value = true
  secErr.value = ''
  try {
    const res = await api<{ token: string }>('security', {
      action: 'new_key',
      name: tokName.value.trim(),
      scope: tokScope.value,
      days: tokDays.value,
      password: tokPass.value,
    })
    issuedToken.value = res.token
    copiedToken.value = false
    tokenModal.value = false
    tokName.value = ''
    tokPass.value = ''
    secNotice.value = '只读 API 令牌已签发，仅展示本次'
    await loadSecurity()
  } catch (e) {
    secErr.value = (e as Error).message
  } finally {
    secBusy.value = false
  }
}

async function confirmRevokeToken() {
  if (!revokeTarget.value) return
  secBusy.value = true
  secErr.value = ''
  try {
    await api('security', { action: 'revoke_key', id: revokeTarget.value.id, password: revokePass.value })
    revokeTarget.value = undefined
    revokePass.value = ''
    secNotice.value = 'API 令牌已撤销'
    await loadSecurity()
  } catch (e) {
    secErr.value = (e as Error).message
  } finally {
    secBusy.value = false
  }
}

async function uploadCert() {
  certBusy.value = true
  certErr.value = ''
  try {
    const res = await api<CertInfo>('certificate', { chain: certChain.value, key: certKey.value })
    cert.value = res
    certChain.value = ''
    certKey.value = ''
    certModal.value = false
    certNotice.value = 'TLS 证书已验证并加密保存'
  } catch (e) {
    certErr.value = (e as Error).message
  } finally {
    certBusy.value = false
  }
}

async function copyStr(s: string) {
  try {
    await navigator.clipboard.writeText(s)
    copiedToken.value = true
    setTimeout(() => (copiedToken.value = false), 1800)
  } catch {
    /* ignore */
  }
}

const secEventLabel: Record<string, string> = {
  enable_totp: '开启两步验证',
  disable_totp: '关闭两步验证',
  disable_totp_recovery: '恢复码会话紧急关闭两步验证',
  recovery_login: '恢复码登录',
  new_key: '签发 API 令牌',
  revoke_key: '撤销 API 令牌',
  enroll_key: '签发一键接入密钥',
  revoke_enroll: '撤销一键接入密钥',
  certificate: '替换 TLS 证书',
  alerts: '调整告警阈值',
  retention: '执行数据保留汇总',
  user_create: '创建统一用户',
  user_update: '更新统一用户',
  user_delete: '删除统一用户',
  user_toggle: '启停统一用户',
  user_sync: '同步统一用户',
  user_reset: '重置用户用量',
  sub_create: '签发动态订阅',
  sub_update: '更新动态订阅',
  sub_rotate: '轮换动态订阅',
  sub_revoke: '撤销动态订阅',
  sub_template_create: '创建订阅模板',
  sub_template_update: '更新订阅模板',
  sub_template_delete: '删除订阅模板',
}

// 安全事件和节点操作使用不同来源，时间相同的两条记录也不能互相覆盖。
const auditRows = computed(() => {
  const rows = props.operations.map((op) => ({ ...op, label: actionLabel[op.action] || op.action }))
  for (const ev of secEvents.value) {
    rows.push({ ...ev, node: '安全', label: secEventLabel[ev.action] || ev.action })
  }
  return rows.sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
})

watch(
  [tab, () => props.tick],
  () => {
    if (tab.value === 'alerts') loadAlerts()
    else if (!props.standalone) loadSecurity()
  },
  { immediate: true },
)
</script>

<template>
  <!-- Sub-tab Bar -->
  <div v-if="!standalone" class="toolbar">
    <div class="segmented" role="tablist">
      <button
        role="tab"
        :aria-selected="tab === 'alerts'"
        :class="{ active: tab === 'alerts' }"
        @click="tab = 'alerts'"
      >
        告警与探测
      </button>
      <button
        role="tab"
        :aria-selected="tab === 'security'"
        :class="{ active: tab === 'security' }"
        @click="tab = 'security'"
      >
        安全与证书
      </button>
      <button role="tab" :aria-selected="tab === 'audit'" :class="{ active: tab === 'audit' }" @click="tab = 'audit'">
        审计日志
      </button>
    </div>
  </div>

  <!-- ==================== TAB 1: ALERTS & PROBES ==================== -->
  <template v-if="tab === 'alerts' && !standalone">
    <div v-if="alertNotice" class="banner ok">
      <span>{{ alertNotice }}</span>
      <button class="btn-ghost btn-sm" @click="alertNotice = ''">关闭</button>
    </div>
    <div v-if="alertErr" class="banner danger">{{ alertErr }}</div>

    <!-- Incidents List -->
    <section class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">
            <Bell :size="16" />告警事件
            <span class="tag" :class="openIncidents.length ? 'danger' : 'ok'">{{ openIncidents.length }} 条未恢复</span>
          </h2>
          <p class="card-sub">{{ channels.length ? '通知渠道 · ' + channels.join(' · ') : '仅控制台通知' }}</p>
        </div>
        <div class="toolbar">
          <button class="btn btn-sm" @click="thresholdDrawer = true">
            <SlidersHorizontal :size="14" />调整阈值
          </button>
        </div>
      </div>

      <p v-if="!incidents.length && !alertErr" class="row-meta">暂无告警记录</p>
      <div v-else class="list">
        <div v-for="(inc, idx) in (showHistory ? incidents : openIncidents)" :key="idx" class="list-row incident">
          <div class="row-main">
            <div class="row-title">
              <span class="tag" :class="inc.closed ? 'ok' : 'danger'">{{ inc.closed ? '已恢复' : '告警中' }}</span>
              <span>{{ alertKindLabel[inc.kind] || inc.kind }}</span>
              <span class="tag">{{ objectLabel(inc.object) }}</span>
            </div>
            <div class="row-meta num">
              触发于 {{ dateTime(inc.opened) }}
              <template v-if="inc.closed"> · 恢复于 {{ dateTime(inc.closed) }}</template>
              <template v-if="inc.delivered || inc.failed || inc.pending">
                · 通知 已发 {{ inc.delivered }} / 失败 {{ inc.failed }} / 待发 {{ inc.pending }}
              </template>
            </div>
          </div>
        </div>
      </div>
      <button v-if="incidents.length > openIncidents.length" class="btn-ghost btn-sm" :aria-expanded="showHistory" @click="showHistory = !showHistory">
        {{ showHistory ? '收起已恢复事件' : '查看已恢复事件（' + (incidents.length - openIncidents.length) + '）' }}
      </button>
    </section>

    <!-- Outbound Health Probes -->
    <section class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title"><CheckCircle2 :size="16" />出站健康探测</h2>
          <p class="card-sub">{{ probes.length ? (probes.length - failedProbes) + ' 可达 · ' + failedProbes + ' 异常' : '未配置探测项' }}</p>
        </div>
      </div>
      <div class="list">
        <div v-for="(p, idx) in probes" :key="`${p.node}-${p.tag}-${idx}`" class="list-row">
          <div class="row-main">
            <div class="row-title">
              <span class="tag" :class="p.ok ? 'ok' : 'danger'">
                <CheckCircle2 v-if="p.ok" :size="11" /><XCircle v-else :size="11" />
                {{ p.ok ? '可达' : '失败' }}
              </span>
              <span class="mono">{{ p.tag }}</span>
              <span class="tag">{{ p.node }}</span>
            </div>
            <div class="row-meta num">最近探测 {{ dateTime(p.at_ms) }}</div>
          </div>
          <div class="row-right num" style="font-weight: 600">
            {{ p.ok ? `${p.latency_ms} ms` : '不可达' }}
          </div>
        </div>
      </div>
    </section>


    <!-- Thresholds Slide-over Drawer -->
    <ModalDrawer
      v-if="thresholdDrawer"
      drawer
      title="调整告警阈值"
      subtitle="0 表示关闭该项流量或连接数告警"
      @close="thresholdDrawer = false"
    >
      <div class="form-grid">
        <div class="field">
          <label class="field-label" for="th-cpu">CPU 阈值 (%)</label>
          <input id="th-cpu" v-model.number="thresholds.cpu" type="number" min="1" max="100" class="input num" />
        </div>
        <div class="field">
          <label class="field-label">内存阈值 (%)</label>
          <input v-model.number="thresholds.memory" type="number" min="1" max="100" class="input num" />
        </div>
        <div class="field">
          <label class="field-label">磁盘阈值 (%)</label>
          <input v-model.number="thresholds.disk" type="number" min="1" max="100" class="input num" />
        </div>
        <div class="field">
          <label class="field-label">离线判定 (秒，≥15)</label>
          <input v-model.number="thresholds.offline" type="number" min="15" max="86400" class="input num" />
        </div>
        <div class="field">
          <label class="field-label">单 IP 连接数上限</label>
          <input v-model.number="thresholds.connections" type="number" min="0" class="input num" />
        </div>
        <div class="field">
          <label class="field-label">单用户同时在线 IP 数</label>
          <input v-model.number="thresholds.ips" type="number" min="0" class="input num" />
        </div>
        <div class="field">
          <label class="field-label">单 IP 近 60 分钟流量 (字节)</label>
          <input v-model.number="thresholds.ip_bytes" type="number" min="0" class="input num" />
        </div>
        <div class="field">
          <label class="field-label">单用户近 60 分钟流量 (字节)</label>
          <input v-model.number="thresholds.user_bytes" type="number" min="0" class="input num" />
        </div>
      </div>

      <template #footer>
        <button class="btn" @click="thresholdDrawer = false">取消</button>
        <button class="btn-primary" :disabled="thresholdBusy" @click="saveThresholds">
          {{ thresholdBusy ? '保存中…' : '保存并评估' }}
        </button>
      </template>
    </ModalDrawer>
  </template>

  <!-- ==================== TAB 2: SECURITY & CERTIFICATES ==================== -->
  <template v-else-if="tab === 'security' && !standalone">
    <div v-if="secNotice" class="banner ok">
      <span>{{ secNotice }}</span>
      <button class="btn-ghost btn-sm" @click="secNotice = ''">关闭</button>
    </div>
    <div v-if="secErr" class="banner danger">{{ secErr }}</div>

    <div v-if="recoveryCode" class="banner warn" style="flex-wrap: wrap">
      <div>
        <strong>一次性恢复码（请立即离线保存，仅展示本次）：</strong>
        <code class="mono" style="margin-left: 8px">{{ recoveryCode }}</code>
      </div>
      <button class="btn btn-sm" @click="copyStr(recoveryCode)"><Copy :size="12" />复制</button>
    </div>

    <div v-if="issuedToken" class="banner ok" style="flex-wrap: wrap">
      <div style="min-width: 0; flex: 1">
        <strong>新签发的只读 API 令牌（仅展示本次）：</strong>
        <code class="mono" style="word-break: break-all; display: block; margin-top: 4px">{{ issuedToken }}</code>
      </div>
      <div class="toolbar">
        <button class="btn btn-sm" @click="copyStr(issuedToken)">
          <Check v-if="copiedToken" :size="12" /><Copy v-else :size="12" />{{ copiedToken ? '已复制' : '复制' }}
        </button>
        <button class="btn-ghost btn-sm" @click="issuedToken = ''">已保存并隐藏</button>
      </div>
    </div>

    <div class="bento-2">
      <!-- TOTP Card -->
      <section class="card" style="display: flex; flex-direction: column; gap: 12px">
        <div class="card-head" style="margin-bottom: 0">
          <h2 class="card-title"><Lock :size="16" />管理员两步验证 (TOTP)</h2>
          <span class="tag" :class="totpEnabled ? 'ok' : ''">{{ totpEnabled ? '已开启' : '未开启' }}</span>
        </div>
        <p class="row-meta">
          开启后登录控制台除密码外需输入 6 位动态验证码，并自动签发一枚一次性恢复码以防设备丢失。
        </p>
        <div v-if="!vaultReady" class="banner warn">未设置 NEXUS_CONFIG_KEY，暂无法加密保存两步验证密钥。</div>
        <div class="toolbar">
          <button
            v-if="!totpEnabled"
            class="btn-primary btn-sm"
            :disabled="!vaultReady"
            @click="((totpModal = 'enable'), (secPassword = ''), (totpSecret = ''), (totpCode = ''), (secErr = ''))"
          >
            开启两步验证
          </button>
          <button
            v-else
            class="btn-danger btn-sm"
            @click="((totpModal = 'disable'), (secPassword = ''), (totpCode = ''), (secErr = ''))"
          >
            关闭两步验证
          </button>
        </div>
      </section>

      <!-- TLS Certificate Card -->
      <section class="card" style="display: flex; flex-direction: column; gap: 12px">
        <div class="card-head" style="margin-bottom: 0">
          <h2 class="card-title"><FileKey2 :size="16" />面板 TLS 证书</h2>
          <span class="tag" :class="cert?.expiring ? 'danger' : cert?.expires_at ? 'ok' : ''">
            {{ cert ? (cert.mode === 'acme' ? 'ACME 自动' : cert.mode === 'manual' ? '手动导入' : 'HTTP 未启用') : '未配置密钥' }}
          </span>
        </div>
        <div v-if="cert && (cert.domain || cert.expires_at)" class="kv-grid">
          <div class="kv">
            <span class="kv-k">管理域名</span>
            <span class="kv-v mono">{{ cert.domain || '—' }}</span>
          </div>
          <div class="kv">
            <span class="kv-k">到期时间</span>
            <span class="kv-v num">{{ cert.expires_at ? dateTime(cert.expires_at) : '未加载证书' }}</span>
          </div>
        </div>
        <div v-if="certNotice" class="banner ok" style="padding: 7px 10px; font-size: 12px">{{ certNotice }}</div>
        <div v-if="certErr" class="banner danger" style="padding: 7px 10px; font-size: 12px">{{ certErr }}</div>
        <div class="toolbar">
          <button
            v-if="cert && cert.mode !== 'acme'"
            class="btn btn-sm"
            @click="((certModal = true), (certErr = ''))"
          >
            导入 PEM 证书
          </button>
        </div>
      </section>
    </div>

    <!-- Read-only API Tokens -->
    <section class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title"><KeyRound :size="16" />只读 API 令牌</h2>
        </div>
        <button
          class="btn-primary btn-sm"
          @click="((tokenModal = true), (tokName = ''), (tokScope = 'summary'), (tokDays = 30), (tokPass = ''), (secErr = ''))"
        >
          <Plus :size="14" />新建令牌
        </button>
      </div>

      <div v-if="!apiTokens.length" class="empty" style="padding: 24px 0">
        <h3>暂无 API 令牌</h3>
      </div>
      <div v-else class="list">
        <div v-for="t in apiTokens" :key="t.id" class="list-row">
          <div class="row-main">
            <div class="row-title">
              <span>{{ t.name }}</span>
              <span class="tag accent">{{ t.scope === 'traffic' ? '全量流量只读' : '仅概览与资源' }}</span>
            </div>
            <div class="row-meta num">到期 {{ dateTime(t.expires_at) }}</div>
          </div>
          <div class="row-right">
            <button class="btn-danger btn-sm" @click="((revokeTarget = t), (revokePass = ''), (secErr = ''))">
              <Trash2 :size="13" />撤销
            </button>
          </div>
        </div>
      </div>
    </section>

    <!-- TOTP Modal -->
    <ModalDrawer v-if="totpModal" :title="totpModal === 'enable' ? '开启两步验证' : '关闭两步验证'" @close="closeTotp">
      <div class="field">
        <label class="field-label">管理员密码</label>
        <input v-model="secPassword" type="password" class="input" autocomplete="current-password" />
      </div>

      <template v-if="totpModal === 'enable'">
        <div v-if="!totpSecret">
          <button class="btn-primary" :disabled="secBusy || !secPassword" @click="beginTotp">
            {{ secBusy ? '生成中…' : '验证密码并生成密钥' }}
          </button>
        </div>
        <template v-else>
          <div class="banner ok" style="flex-direction: column; align-items: center">
            <span>请用验证器 App 扫码</span>
            <QrCode :value="`otpauth://totp/Xray%20Nexus:admin?secret=${encodeURIComponent(totpSecret)}&issuer=Xray%20Nexus`" label="两步验证二维码" />
            <span class="field-label">或手动输入 Base32 密钥</span>
            <code class="mono" style="font-size: 14px; word-break: break-all">{{ totpSecret }}</code>
          </div>
          <div class="field">
            <label class="field-label">输入验证器生成的 6 位动态码</label>
            <input v-model="totpCode" class="input mono" maxlength="6" placeholder="000000" autocomplete="one-time-code" />
          </div>
        </template>
      </template>

      <template v-else>
        <div class="field">
          <label class="field-label">动态验证码或一次性恢复码</label>
          <input
            v-model="totpCode"
            class="input mono"
            maxlength="52"
            placeholder="6 位动态码，或启用时保存的恢复码"
            autocomplete="one-time-code"
          />
          <p class="row-meta">若本会话刚用恢复码登录且未超过 5 分钟，可留空仅凭密码关闭（仅此一次）。</p>
        </div>
      </template>

      <div v-if="secErr" class="banner danger">{{ secErr }}</div>

      <template #footer>
        <button class="btn" @click="closeTotp">取消</button>
        <button
          v-if="totpModal === 'disable' || totpSecret"
          :class="totpModal === 'disable' ? 'btn-danger' : 'btn-primary'"
          :disabled="secBusy || !secPassword || (totpModal === 'enable' && totpCode.trim().length !== 6)"
          @click="confirmTotp"
        >
          {{ secBusy ? '提交中…' : totpModal === 'disable' ? '确认关闭' : '验证并开启' }}
        </button>
      </template>
    </ModalDrawer>

    <!-- New API Token Modal -->
    <ModalDrawer v-if="tokenModal" title="新建只读 API 令牌" @close="tokenModal = false">
      <div class="form-grid">
        <div class="field span-2">
          <label class="field-label" for="tok-name">令牌名称</label>
          <input id="tok-name" v-model="tokName" class="input" placeholder="例如 Grafana 看板" />
        </div>
        <div class="field">
          <label class="field-label" for="tok-scope">只读权限范围</label>
          <select id="tok-scope" v-model="tokScope" class="select" style="width: 100%">
            <option value="summary">仅概览与资源 (summary)</option>
            <option value="traffic">含实时与分析 (traffic)</option>
          </select>
        </div>
        <div class="field">
          <label class="field-label" for="tok-days">有效天数 (1–365)</label>
          <input id="tok-days" v-model.number="tokDays" type="number" min="1" max="365" class="input num" />
        </div>
        <div class="field span-2">
          <label class="field-label" for="tok-pass">管理员密码确认</label>
          <input id="tok-pass" v-model="tokPass" type="password" class="input" autocomplete="current-password" />
        </div>
      </div>
      <div v-if="secErr" class="banner danger">{{ secErr }}</div>
      <template #footer>
        <button class="btn" @click="tokenModal = false">取消</button>
        <button class="btn-primary" :disabled="secBusy || !tokName.trim() || !tokPass" @click="createApiToken">
          {{ secBusy ? '生成中…' : '确认签发' }}
        </button>
      </template>
    </ModalDrawer>

    <!-- Revoke API Token Modal -->
    <ModalDrawer
      v-if="revokeTarget"
      :title="`撤销令牌 · ${revokeTarget.name}`"
      @close="revokeTarget = undefined"
    >
      <div class="field">
        <label class="field-label">请输入管理员密码确认撤销</label>
        <input v-model="revokePass" type="password" class="input" autocomplete="current-password" />
      </div>
      <div v-if="secErr" class="banner danger">{{ secErr }}</div>
      <template #footer>
        <button class="btn" @click="revokeTarget = undefined">取消</button>
        <button class="btn-danger" :disabled="secBusy || !revokePass" @click="confirmRevokeToken">确认撤销</button>
      </template>
    </ModalDrawer>

    <!-- Upload PEM Certificate Modal -->
    <ModalDrawer v-if="certModal" title="导入 PEM 证书链与私钥" @close="certModal = false">
      <div class="field">
        <label class="field-label">证书链 (PEM)</label>
        <textarea v-model="certChain" class="textarea" style="min-height: 110px" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
      </div>
      <div class="field">
        <label class="field-label">服务器私钥 (PEM)</label>
        <textarea v-model="certKey" class="textarea" style="min-height: 110px" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
      </div>
      <div v-if="certErr" class="banner danger">{{ certErr }}</div>
      <template #footer>
        <button class="btn" @click="certModal = false">取消</button>
        <button class="btn-primary" :disabled="certBusy || !certChain.trim() || !certKey.trim()" @click="uploadCert">
          {{ certBusy ? '验证中…' : '验证并保存' }}
        </button>
      </template>
    </ModalDrawer>
  </template>

  <!-- ==================== TAB 3: AUDIT LOG ==================== -->
  <template v-else>
    <section class="card" aria-label="审计日志">
      <h2 v-if="standalone" class="card-title"><History :size="16" />审计日志</h2>
      <div v-if="auditErr" class="banner warn">{{ auditErr }}</div>
      <div v-if="!auditRows.length" class="empty">
        <History :size="24" />
        <h3>暂无操作记录</h3>
      </div>

      <div v-else class="list">
        <div v-for="(op, idx) in (showAudit ? auditRows : auditRows.slice(0, 10))" :key="idx" class="list-row">
          <div class="row-main">
            <div class="row-title">
              <span>{{ op.label }}</span>
              <span class="tag">{{ op.node }}</span>
              <span v-if="op.revision" class="tag accent">v{{ op.revision }}</span>
              <span v-if="op.flow_id" class="tag mono">流 #{{ op.flow_id }}</span>
              <span
                v-if="op.outcome"
                class="tag"
                :class="
                  op.outcome === 'confirmed' || op.outcome === 'ended'
                    ? 'ok'
                    : op.outcome === 'queued' || op.outcome === 'pending'
                      ? 'accent'
                      : 'warn'
                "
              >
                {{ outcomeLabel[op.outcome] || op.outcome }}
              </span>
            </div>
            <div class="row-meta num">{{ dateTime(op.at) }}</div>
          </div>
        </div>
      </div>
      <button v-if="auditRows.length > 10" class="btn-ghost btn-sm" :aria-expanded="showAudit" @click="showAudit = !showAudit">
        {{ showAudit ? '收起' : '查看全部记录（' + auditRows.length + '）' }}
      </button>
    </section>
  </template>
</template>

<style scoped>
.row-title, .row-title .tag {
  flex-wrap: wrap;
  white-space: normal;
  overflow-wrap: anywhere;
}
</style>
