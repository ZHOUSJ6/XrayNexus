<script setup lang="ts">
import { onBeforeUnmount, onMounted } from 'vue'
import { X } from '@lucide/vue'

withDefaults(
  defineProps<{
    title: string
    subtitle?: string
    drawer?: boolean
  }>(),
  { drawer: false },
)

const emit = defineEmits<{ close: [] }>()

function onKey(e: KeyboardEvent) {
  if (e.key === 'Escape') emit('close')
}

onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
</script>

<template>
  <div class="overlay" :class="{ drawer }" @click.self="emit('close')">
    <div class="dialog" role="dialog" aria-modal="true" :aria-label="title">
      <div class="dialog-head">
        <div style="min-width: 0">
          <h3 class="dialog-title">{{ title }}</h3>
          <p v-if="subtitle" class="card-sub">{{ subtitle }}</p>
        </div>
        <button class="btn-icon" aria-label="关闭" @click="emit('close')"><X :size="16" /></button>
      </div>
      <slot />
      <div v-if="$slots.footer" class="dialog-foot" style="margin-top: auto">
        <slot name="footer" />
      </div>
    </div>
  </div>
</template>
