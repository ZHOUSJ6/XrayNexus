<script setup lang="ts">
import type { UserLimitDraft } from '../lib/userLimits'

const limits = defineModel<UserLimitDraft>({ required: true })
</script>

<template>
  <label class="field">
    <span class="field-label">流量额度（GB）</span>
    <input v-model.number="limits.quotaGB" type="number" min="0" step="any" class="input num" />
  </label>
  <label class="field">
    <span class="field-label">到期日（本地时间）</span>
    <input v-model="limits.expiry" type="date" class="input" />
  </label>
  <label class="field">
    <span class="field-label">同时在线 IP 上限</span>
    <input v-model.number="limits.maxIPs" type="number" min="0" class="input num" />
  </label>
  <label class="field">
    <span class="field-label">并发连接上限</span>
    <input v-model.number="limits.maxConnections" type="number" min="0" class="input num" />
  </label>
  <label class="field">
    <span class="field-label">自动重置周期（天）</span>
    <input v-model.number="limits.resetDays" type="number" min="0" max="365" class="input num" />
  </label>
  <span class="field-hint" style="align-self: end">额度、上限为 0 或日期留空表示不限。周期为 0 时不自动重置。</span>
</template>
