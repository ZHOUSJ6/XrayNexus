<script setup lang="ts">
import { ref } from 'vue'
import { ArrowRight, KeyRound, Lock } from '@lucide/vue'
import { signIn } from '../lib/auth'

const emit = defineEmits<{ done: [] }>()
const password = ref('')
const code = ref('')
const showOtp = ref(false)
const busy = ref(false)
const error = ref('')

async function submit() {
  if (!password.value || busy.value) return
  busy.value = true
  error.value = ''
  try {
    await signIn(password.value, code.value.trim())
    password.value = ''
    code.value = ''
    emit('done')
  } catch (e) {
    const msg = (e as Error).message
    if (msg.includes('验证码') || msg.includes('二次')) showOtp.value = true
    error.value = msg
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <main class="login-wrap">
    <form class="login-card" @submit.prevent="submit">
      <div class="login-head">
        <div class="login-glyph" aria-hidden="true">
          <Lock :size="18" />
        </div>
        <h1>登录</h1>
      </div>

      <label class="field">
        <span class="field-label">密码</span>
        <input
          id="password"
          v-model="password"
          type="password"
          class="input"
          style="height: 40px"
          autocomplete="current-password"
          placeholder="请输入密码"
          required
          autofocus
        />
      </label>

      <label v-if="showOtp" class="field">
        <span class="field-label">验证码</span>
        <input
          id="otp"
          v-model="code"
          class="input mono"
          style="height: 40px"
          autocomplete="one-time-code"
          placeholder="6 位动态码或恢复码"
        />
      </label>

      <div v-if="error" class="banner danger" role="alert">{{ error }}</div>

      <button class="btn-primary" style="height: 40px; width: 100%" :disabled="busy || !password">
        {{ busy ? '验证中…' : '登录' }}
        <ArrowRight :size="16" />
      </button>

      <div class="login-foot">
        <button type="button" class="btn-ghost btn-sm" @click="showOtp = !showOtp">
          <KeyRound :size="14" />
          {{ showOtp ? '收起验证码' : '使用验证码' }}
        </button>
      </div>
    </form>
  </main>
</template>

<style scoped>
.login-wrap {
  min-height: 100vh;
  display: grid;
  place-items: center;
  padding: 20px;
  background: var(--bg);
}

.login-card {
  width: min(368px, 100%);
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-sm);
  padding: 28px 26px 20px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.login-head {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 2px;
}

.login-glyph {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--ink-2);
  display: grid;
  place-items: center;
  flex-shrink: 0;
}

.login-head h1 {
  margin: 0;
  font-size: 19px;
  font-weight: 700;
  letter-spacing: -0.02em;
}

.login-foot {
  display: flex;
  align-items: center;
  justify-content: flex-start;
  padding-top: 6px;
  border-top: 1px solid var(--border);
}
</style>
