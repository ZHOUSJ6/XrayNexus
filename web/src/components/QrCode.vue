<script setup lang="ts">
import { computed } from 'vue'
import { encodeQr } from '../lib/qr'

const props = withDefaults(
  defineProps<{
    value: string
    size?: number
    label?: string
  }>(),
  { size: 196, label: '二维码' },
)

const matrix = computed(() => encodeQr(props.value))
</script>

<template>
  <div class="qr-wrap" :style="{ width: size + 'px', height: size + 'px' }">
    <svg
      v-if="matrix"
      :viewBox="`0 0 ${matrix.size} ${matrix.size}`"
      :width="size"
      :height="size"
      role="img"
      :aria-label="label"
      shape-rendering="crispEdges"
      class="qr-svg"
    >
      <rect width="100%" height="100%" fill="#ffffff" />
      <path :d="matrix.path" fill="#0f172a" />
    </svg>
    <div v-else class="qr-empty">内容过长，请直接复制链接</div>
  </div>
</template>

<style scoped>
.qr-wrap {
  display: grid;
  place-items: center;
  border-radius: 12px;
  overflow: hidden;
  border: 1px solid var(--border-strong);
  background: #ffffff;
  flex-shrink: 0;
  max-width: 100%;
}

.qr-svg {
  display: block;
  width: 100%;
  height: 100%;
}

.qr-empty {
  padding: 12px;
  text-align: center;
  font-size: 12px;
  color: #64748b;
}
</style>
