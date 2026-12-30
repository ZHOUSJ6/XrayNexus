<script setup lang="ts">
import { computed, ref } from 'vue'
import { Sparkles } from '@lucide/vue'
import { generateCredential, type Edit } from '../lib/api'
import ModalDrawer from './ModalDrawer.vue'

const props = defineProps<{
  document: Record<string, unknown>
  inbounds: { index: number; tag: string; protocol: string; raw: Record<string, unknown> }[]
  busy?: boolean
}>()

const emit = defineEmits<{ applyEdit: [edit: Edit] }>()
const mode = ref<'client' | 'dns'>()
const err = ref('')
const generating = ref(false)
const dnsAddr = ref('')
const targetInbound = ref(0)
const clSecret = ref('')
const clEmail = ref('')
const clFlow = ref('')
const targets = computed(() => props.inbounds.filter((n) => ['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria'].includes(n.protocol)))
const chosenInbound = computed(() => targets.value.find((n) => n.index === targetInbound.value))
const usesUuid = computed(() => ['vless', 'vmess'].includes(chosenInbound.value?.protocol || ''))

function open(type: 'client' | 'dns') {
  err.value = dnsAddr.value = clSecret.value = clEmail.value = clFlow.value = ''
  targetInbound.value = targets.value[0]?.index ?? 0
  mode.value = type
}

async function generate() {
  const target = chosenInbound.value
  if (!target) return
  const settings = target.raw.settings as Record<string, unknown> | undefined
  generating.value = true
  err.value = ''
  try {
    const value = await generateCredential(target.protocol, String(settings?.method || ''))
    if (mode.value === 'client' && target === chosenInbound.value) clSecret.value = value
  } catch (e) {
    err.value = (e as Error).message
  } finally {
    generating.value = false
  }
}

function submitClient() {
  err.value = ''
  const target = chosenInbound.value
  if (!target) return (err.value = '当前配置中没有支持用户列表的入站（vless/vmess/trojan/shadowsocks/hysteria）')
  const cred = clSecret.value.trim()
  if (!cred) return (err.value = target.protocol === 'vless' || target.protocol === 'vmess' ? '请填写用户 UUID' : '请填写用户密码')
  const client: Record<string, unknown> =
    target.protocol === 'vless' || target.protocol === 'vmess' ? { id: cred } : target.protocol === 'hysteria' ? { auth: cred } : { password: cred }
  if (clEmail.value.trim()) client.email = clEmail.value.trim()
  if (target.protocol === 'vless' && clFlow.value.trim()) client.flow = clFlow.value.trim()
  const settings = target.raw.settings as Record<string, unknown> | undefined
  const field = target.protocol === 'hysteria' && !settings?.clients && Array.isArray(settings?.users) ? 'users' : 'clients'
  if (Array.isArray(settings?.[field])) {
    emit('applyEdit', { op: 'add', path: ['inbounds', String(target.index), 'settings', field, '-'], value: client })
  } else {
    emit('applyEdit', { op: 'set', path: ['inbounds', String(target.index), 'settings', 'clients'], value: [client] })
  }
  mode.value = undefined
}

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
  mode.value = undefined
}
</script>

<template>
  <button v-if="targets.length" class="btn btn-sm" aria-label="添加客户端" :disabled="busy || generating" @click="open('client')">客户端</button>
  <button class="btn btn-sm" aria-label="添加 DNS" :disabled="busy" @click="open('dns')">DNS</button>
  <ModalDrawer v-if="mode" :title="mode === 'client' ? '添加客户端' : '添加 DNS 服务器'" @close="mode = undefined">
    <template v-if="mode === 'client'">
      <label class="field">
        <span class="field-label">目标入站</span>
        <select v-model.number="targetInbound" class="select" @change="clSecret = clFlow = ''">
          <option v-for="ib in targets" :key="ib.index" :value="ib.index">
            {{ ib.tag || '入站 #' + (ib.index + 1) }} ({{ ib.protocol }})
          </option>
        </select>
      </label>
      <div class="field">
        <div class="toolbar">
          <label class="field-label" for="client-secret">{{ usesUuid ? '用户 UUID' : '用户密码' }}</label>
          <button class="btn-ghost btn-sm" :disabled="generating" @click="generate"><Sparkles :size="12" />随机生成</button>
        </div>
        <input id="client-secret" v-model="clSecret" type="password" autocomplete="off" class="input mono" />
      </div>
      <label class="field">
        <span class="field-label">用户邮箱（可选）</span>
        <input v-model="clEmail" class="input" placeholder="user@example.com" />
      </label>
      <label v-if="chosenInbound?.protocol === 'vless'" class="field">
        <span class="field-label">Flow（可选）</span>
        <input v-model="clFlow" class="input mono" placeholder="xtls-rprx-vision" />
      </label>
    </template>
    <label v-else class="field">
      <span class="field-label">DNS 服务器地址</span>
      <input v-model="dnsAddr" class="input mono" placeholder="1.1.1.1 或 https://dns.google/dns-query" />
    </label>
    <div v-if="err" class="banner danger">{{ err }}</div>
    <template #footer>
      <button class="btn" @click="mode = undefined">取消</button>
      <button class="btn-primary" :disabled="busy || generating" @click="mode === 'client' ? submitClient() : submitDns()">添加到草稿</button>
    </template>
  </ModalDrawer>
</template>
