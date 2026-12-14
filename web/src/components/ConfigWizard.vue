<script setup lang="ts">
import { computed, ref } from 'vue'
import { AlertTriangle, Plus } from '@lucide/vue'
import type { Edit } from '../lib/api'

const props = defineProps<{
  document: Record<string, unknown>
  busy?: boolean
}>()

const emit = defineEmits<{
  applyEdit: [e: Edit]
}>()

type WizardTab = 'inbound' | 'client' | 'outbound' | 'rule' | 'dns'
const activeTab = ref<WizardTab>('inbound')
const err = ref('')

// ---- Available inbounds for client insertion ----
const clientInbounds = computed(() => {
  const arr = Array.isArray(props.document.inbounds) ? props.document.inbounds : []
  return arr
    .map((item, idx) => {
      const obj = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>
      const protocol = String(obj.protocol || '').toLowerCase()
      const settings = (obj.settings && typeof obj.settings === 'object' ? obj.settings : {}) as Record<string, unknown>
      return {
        index: idx,
        tag: String(obj.tag || `入站 #${idx + 1}`),
        protocol,
        hasClients: Array.isArray(settings.clients),
        supported: ['vless', 'vmess', 'trojan', 'shadowsocks'].includes(protocol),
      }
    })
    .filter((x) => x.supported)
})

const outboundTags = computed(() => {
  const arr = Array.isArray(props.document.outbounds) ? props.document.outbounds : []
  return arr
    .map((o) => (o && typeof o === 'object' && typeof (o as Record<string, unknown>).tag === 'string' ? String((o as Record<string, unknown>).tag) : ''))
    .filter(Boolean)
})

// ---- Tab 1: Add Inbound ----
const inTag = ref('')
const inProtocol = ref<'vless' | 'trojan' | 'shadowsocks' | 'socks' | 'http'>('vless')
const inListen = ref('127.0.0.1')
const inPort = ref(10443)
const inSecret = ref('')
const inEmail = ref('')
const inMethod = ref('2022-blake3-aes-128-gcm')

const nonLoopbackListen = computed(() => {
  const v = inListen.value.trim()
  return v !== '' && v !== '127.0.0.1' && v !== '::1' && v !== 'localhost'
})

function submitInbound() {
  err.value = ''
  const tag = inTag.value.trim()
  if (!tag) return (err.value = '请填写入站标签')
  if (!Number.isInteger(inPort.value) || inPort.value < 1 || inPort.value > 65535) {
    return (err.value = '端口需在 1–65535 之间')
  }
  let settings: Record<string, unknown> = {}
  if (inProtocol.value === 'vless') {
    const id = inSecret.value.trim()
    if (!id) return (err.value = '请手动填入 VLESS 用户 UUID（不自动预设默认凭据）')
    settings = {
      clients: [{ id, ...(inEmail.value.trim() ? { email: inEmail.value.trim() } : {}) }],
      decryption: 'none',
    }
  } else if (inProtocol.value === 'trojan') {
    const pw = inSecret.value.trim()
    if (!pw) return (err.value = '请手动填入 Trojan 密码')
    settings = {
      clients: [{ password: pw, ...(inEmail.value.trim() ? { email: inEmail.value.trim() } : {}) }],
    }
  } else if (inProtocol.value === 'shadowsocks') {
    const pw = inSecret.value.trim()
    if (!pw) return (err.value = '请手动填入 Shadowsocks 密钥')
    settings = { method: inMethod.value.trim() || '2022-blake3-aes-128-gcm', password: pw, network: 'tcp,udp' }
  } else if (inProtocol.value === 'socks') {
    settings = { auth: 'noauth', udp: true }
  }
  const entry = {
    tag,
    listen: inListen.value.trim() || '127.0.0.1',
    port: inPort.value,
    protocol: inProtocol.value,
    settings,
  }
  if (Array.isArray(props.document.inbounds)) {
    emit('applyEdit', { op: 'add', path: ['inbounds', '-'], value: entry })
  } else {
    emit('applyEdit', { op: 'set', path: ['inbounds'], value: [entry] })
  }
  inTag.value = ''
  inSecret.value = ''
  inEmail.value = ''
}

// ---- Tab 2: Add Client to Inbound ----
const targetInbound = ref(0)
const clSecret = ref('')
const clEmail = ref('')
const clFlow = ref('')

const chosenInbound = computed(() => clientInbounds.value.find((i) => i.index === targetInbound.value) || clientInbounds.value[0])

function submitClient() {
  err.value = ''
  const target = chosenInbound.value
  if (!target) return (err.value = '当前配置中没有支持用户列表的入站（vless/vmess/trojan/shadowsocks）')
  const cred = clSecret.value.trim()
  if (!cred) return (err.value = target.protocol === 'vless' || target.protocol === 'vmess' ? '请填写用户 UUID' : '请填写用户密码')
  const client: Record<string, unknown> =
    target.protocol === 'vless' || target.protocol === 'vmess' ? { id: cred } : { password: cred }
  if (clEmail.value.trim()) client.email = clEmail.value.trim()
  if (target.protocol === 'vless' && clFlow.value.trim()) client.flow = clFlow.value.trim()
  if (target.hasClients) {
    emit('applyEdit', { op: 'add', path: ['inbounds', String(target.index), 'settings', 'clients', '-'], value: client })
  } else {
    emit('applyEdit', { op: 'set', path: ['inbounds', String(target.index), 'settings', 'clients'], value: [client] })
  }
  clSecret.value = ''
  clEmail.value = ''
  clFlow.value = ''
}

// ---- Tab 3: Add Outbound ----
const outTag = ref('')
const outProtocol = ref<'freedom' | 'blackhole' | 'socks' | 'http'>('freedom')
const outAddr = ref('127.0.0.1')
const outPort = ref(1080)

function submitOutbound() {
  err.value = ''
  const tag = outTag.value.trim()
  if (!tag) return (err.value = '请填写出站标签')
  let settings: Record<string, unknown> = {}
  if (outProtocol.value === 'socks' || outProtocol.value === 'http') {
    if (!outAddr.value.trim() || outPort.value < 1 || outPort.value > 65535) {
      return (err.value = '请填写有效的上游地址与端口')
    }
    settings = { servers: [{ address: outAddr.value.trim(), port: outPort.value }] }
  }
  const entry = { tag, protocol: outProtocol.value, settings }
  if (Array.isArray(props.document.outbounds)) {
    emit('applyEdit', { op: 'add', path: ['outbounds', '-'], value: entry })
  } else {
    emit('applyEdit', { op: 'set', path: ['outbounds'], value: [entry] })
  }
  outTag.value = ''
}

// ---- Tab 4: Add Routing Rule ----
const ruleType = ref<'domain' | 'ip'>('domain')
const ruleMatches = ref('')
const ruleOutbound = ref('')

function submitRule() {
  err.value = ''
  const items = ruleMatches.value
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (!items.length) return (err.value = '请至少填写一条匹配条件（如 geosite:cn 或 domain:example.com）')
  const out = ruleOutbound.value.trim() || outboundTags.value[0] || ''
  if (!out) return (err.value = '请填写目标出站标签')
  const rule: Record<string, unknown> = {
    type: 'field',
    [ruleType.value]: items,
    outboundTag: out,
  }
  const routing = props.document.routing as Record<string, unknown> | undefined
  if (routing && typeof routing === 'object' && Array.isArray(routing.rules)) {
    emit('applyEdit', { op: 'add', path: ['routing', 'rules', '-'], value: rule })
  } else if (routing && typeof routing === 'object') {
    emit('applyEdit', { op: 'set', path: ['routing', 'rules'], value: [rule] })
  } else {
    emit('applyEdit', { op: 'set', path: ['routing'], value: { rules: [rule] } })
  }
  ruleMatches.value = ''
}

// ---- Tab 5: Add DNS Server ----
const dnsAddr = ref('')

function submitDns() {
  err.value = ''
  const addr = dnsAddr.value.trim()
  if (!addr) return (err.value = '请填写 DNS 服务器地址（如 1.1.1.1 或 https://dns.google/dns-query）')
  const dns = props.document.dns as Record<string, unknown> | undefined
  if (dns && typeof dns === 'object' && Array.isArray(dns.servers)) {
    emit('applyEdit', { op: 'add', path: ['dns', 'servers', '-'], value: addr })
  } else if (dns && typeof dns === 'object') {
    emit('applyEdit', { op: 'set', path: ['dns', 'servers'], value: [addr] })
  } else {
    emit('applyEdit', { op: 'set', path: ['dns'], value: { servers: [addr] } })
  }
  dnsAddr.value = ''
}
</script>

<template>
  <div class="wizard">
    <div class="pills" role="tablist" aria-label="快捷配置向导">
      <button
        v-for="t in [
          { id: 'inbound', label: '添加入站' },
          { id: 'client', label: '入站加用户' },
          { id: 'outbound', label: '添加出站' },
          { id: 'rule', label: '路由规则' },
          { id: 'dns', label: 'DNS 服务器' },
        ] as const"
        :key="t.id"
        role="tab"
        :aria-selected="activeTab === t.id"
        class="pill"
        :class="{ active: activeTab === t.id }"
        @click="((activeTab = t.id), (err = ''))"
      >
        {{ t.label }}
      </button>
    </div>

    <div v-if="err" class="banner danger">{{ err }}</div>

    <!-- 1. Add Inbound -->
    <div v-if="activeTab === 'inbound'" class="form-grid">
      <div class="field">
        <label class="field-label">入站标签 (tag)</label>
        <input v-model="inTag" class="input mono" placeholder="例如 vless-in" />
      </div>
      <div class="field">
        <label class="field-label">协议</label>
        <select v-model="inProtocol" class="select" style="width: 100%">
          <option value="vless">VLESS</option>
          <option value="trojan">Trojan</option>
          <option value="shadowsocks">Shadowsocks</option>
          <option value="socks">SOCKS5</option>
          <option value="http">HTTP</option>
        </select>
      </div>
      <div class="field">
        <label class="field-label">监听地址</label>
        <input v-model="inListen" class="input mono" placeholder="127.0.0.1" />
      </div>
      <div class="field">
        <label class="field-label">监听端口</label>
        <input v-model.number="inPort" type="number" min="1" max="65535" class="input num" />
      </div>

      <div v-if="nonLoopbackListen" class="banner warn span-2">
        <span style="display: inline-flex; align-items: center; gap: 6px">
          <AlertTriangle :size="15" />监听地址为非回环地址（{{ inListen }}），请确认已配置 TLS/REALITY 与防火墙策略。
        </span>
      </div>

      <template v-if="inProtocol === 'vless' || inProtocol === 'trojan' || inProtocol === 'shadowsocks'">
        <div class="field span-2">
          <label class="field-label">
            {{ inProtocol === 'vless' ? '用户 UUID' : inProtocol === 'trojan' ? '用户密码' : 'Shadowsocks 密钥' }}
          </label>
          <input
            v-model="inSecret"
            type="password"
            autocomplete="off"
            class="input mono"
            :placeholder="inProtocol === 'vless' ? '手动输入 UUID（留空将被拒绝）' : '手动输入强密码或密钥'"
          />
        </div>
        <div v-if="inProtocol === 'shadowsocks'" class="field span-2">
          <label class="field-label">加密方式</label>
          <input v-model="inMethod" class="input mono" />
        </div>
        <div v-else class="field span-2">
          <label class="field-label">用户邮箱标识（可选，用于流量统计归属）</label>
          <input v-model="inEmail" class="input" placeholder="alice@example.com" />
        </div>
      </template>

      <div class="span-2 toolbar" style="justify-content: flex-end">
        <button class="btn-primary" :disabled="busy" @click="submitInbound">
          <Plus :size="14" />追加到入站列表
        </button>
      </div>
    </div>

    <!-- 2. Add Client -->
    <div v-else-if="activeTab === 'client'" class="form-grid">
      <div v-if="!clientInbounds.length" class="banner warn span-2">
        <span>当前配置中未检测到支持用户列表的入站（VLESS / VMess / Trojan / Shadowsocks）。</span>
      </div>
      <template v-else>
        <div class="field span-2">
          <label class="field-label">目标入站</label>
          <select v-model.number="targetInbound" class="select" style="width: 100%">
            <option v-for="ib in clientInbounds" :key="ib.index" :value="ib.index">
              {{ ib.tag }} ({{ ib.protocol }})
            </option>
          </select>
        </div>
        <div class="field span-2">
          <label class="field-label">
            {{ chosenInbound?.protocol === 'vless' || chosenInbound?.protocol === 'vmess' ? '用户 UUID' : '用户密码' }}
          </label>
          <input
            v-model="clSecret"
            type="password"
            autocomplete="off"
            class="input mono"
            placeholder="手动填写凭据，不预设默认值"
          />
        </div>
        <div class="field">
          <label class="field-label">邮箱标识（可选）</label>
          <input v-model="clEmail" class="input" placeholder="user@example.com" />
        </div>
        <div v-if="chosenInbound?.protocol === 'vless'" class="field">
          <label class="field-label">流控 (flow，可选)</label>
          <input v-model="clFlow" class="input mono" placeholder="xtls-rprx-vision" />
        </div>
        <div class="span-2 toolbar" style="justify-content: flex-end">
          <button class="btn-primary" :disabled="busy" @click="submitClient">
            <Plus :size="14" />追加用户
          </button>
        </div>
      </template>
    </div>

    <!-- 3. Add Outbound -->
    <div v-else-if="activeTab === 'outbound'" class="form-grid">
      <div class="field">
        <label class="field-label">出站标签 (tag)</label>
        <input v-model="outTag" class="input mono" placeholder="例如 direct / block / relay-up" />
      </div>
      <div class="field">
        <label class="field-label">协议</label>
        <select v-model="outProtocol" class="select" style="width: 100%">
          <option value="freedom">freedom（直连）</option>
          <option value="blackhole">blackhole（拦截）</option>
          <option value="socks">socks（上游 SOCKS5）</option>
          <option value="http">http（上游 HTTP）</option>
        </select>
      </div>
      <template v-if="outProtocol === 'socks' || outProtocol === 'http'">
        <div class="field">
          <label class="field-label">上游地址</label>
          <input v-model="outAddr" class="input mono" />
        </div>
        <div class="field">
          <label class="field-label">上游端口</label>
          <input v-model.number="outPort" type="number" min="1" max="65535" class="input num" />
        </div>
      </template>
      <div class="span-2 toolbar" style="justify-content: flex-end">
        <button class="btn-primary" :disabled="busy" @click="submitOutbound">
          <Plus :size="14" />追加到出站列表
        </button>
      </div>
    </div>

    <!-- 4. Add Routing Rule -->
    <div v-else-if="activeTab === 'rule'" class="form-grid">
      <div class="field">
        <label class="field-label">条件类型</label>
        <select v-model="ruleType" class="select" style="width: 100%">
          <option value="domain">域名 (domain)</option>
          <option value="ip">IP / CIDR (ip)</option>
        </select>
      </div>
      <div class="field">
        <label class="field-label">目标出站标签</label>
        <input
          v-model="ruleOutbound"
          class="input mono"
          :placeholder="outboundTags[0] || 'direct / block'"
          list="nexus-outbounds"
        />
        <datalist id="nexus-outbounds">
          <option v-for="t in outboundTags" :key="t" :value="t" />
        </datalist>
      </div>
      <div class="field span-2">
        <label class="field-label">匹配项（逗号或换行分隔）</label>
        <textarea
          v-model="ruleMatches"
          class="textarea"
          style="min-height: 76px"
          :placeholder="ruleType === 'domain' ? 'geosite:cn, domain:example.com' : 'geoip:private, 10.0.0.0/8'"
        ></textarea>
      </div>
      <div class="span-2 toolbar" style="justify-content: flex-end">
        <button class="btn-primary" :disabled="busy" @click="submitRule">
          <Plus :size="14" />追加路由规则
        </button>
      </div>
    </div>

    <!-- 5. Add DNS Server -->
    <div v-else class="form-grid">
      <div class="field span-2">
        <label class="field-label">DNS 服务器地址</label>
        <input v-model="dnsAddr" class="input mono" placeholder="1.1.1.1 或 https://dns.google/dns-query" />
      </div>
      <div class="span-2 toolbar" style="justify-content: flex-end">
        <button class="btn-primary" :disabled="busy" @click="submitDns">
          <Plus :size="14" />追加 DNS 服务器
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.wizard {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
</style>
