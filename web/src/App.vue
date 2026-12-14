<script setup lang="ts">
import { defineAsyncComponent, onMounted, ref } from 'vue'
import LoginView from './views/LoginView.vue'
import { checkSession } from './lib/auth'

// Authenticated console bundle is dynamically loaded only after sign-in so
// unauthenticated visitors never receive application or protocol identifiers.
const Workspace = defineAsyncComponent(() => import('./views/Workspace.vue'))

const ready = ref(false)
const authed = ref(false)
const dark = ref(false)

function applyTheme(isDark: boolean) {
  dark.value = isDark
  document.documentElement.dataset.theme = isDark ? 'dark' : 'light'
  try {
    localStorage.setItem('ui-theme', isDark ? 'dark' : 'light')
  } catch {
    /* ignore */
  }
}

function onSignedIn() {
  authed.value = true
}

function onSignedOut() {
  authed.value = false
  document.title = '登录'
}

onMounted(async () => {
  try {
    if (localStorage.getItem('ui-theme') === 'dark') applyTheme(true)
  } catch {
    /* ignore */
  }
  authed.value = await checkSession()
  ready.value = true
})
</script>

<template>
  <Workspace
    v-if="authed"
    :dark="dark"
    @toggle-theme="applyTheme(!dark)"
    @signed-out="onSignedOut"
  />
  <LoginView v-else-if="ready" @done="onSignedIn" />
  <div v-else class="boot-blank"></div>
</template>

<style scoped>
.boot-blank {
  min-height: 100vh;
  background: var(--bg);
}
</style>
