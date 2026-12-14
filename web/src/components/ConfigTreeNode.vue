<script setup lang="ts">
import { computed, ref } from 'vue'
import { ChevronDown, ChevronRight, Lock, Pencil, Plus, Trash2, Check, X } from '@lucide/vue'
import { isSecretKey, isUnsafeNumber, type Edit } from '../lib/api'

defineOptions({ name: 'ConfigTreeNode' })

const props = defineProps<{
  label: string
  value: unknown
  path: string[]
  depth?: number
  disabled?: boolean
}>()

const emit = defineEmits<{
  edit: [e: Edit]
}>()

const depth = computed(() => props.depth ?? 0)
const isArray = computed(() => Array.isArray(props.value))
const isObject = computed(() => typeof props.value === 'object' && props.value !== null && !Array.isArray(props.value))
const isContainer = computed(() => isArray.value || isObject.value)
const secret = computed(() => isSecretKey(props.label))
const unsafe = computed(() => isUnsafeNumber(props.value))

const expanded = ref((props.depth ?? 0) < 2)
const editing = ref(false)
const draft = ref('')
const draftType = ref<'string' | 'number' | 'boolean' | 'null'>('string')
const adding = ref(false)
const newKey = ref('')
const newVal = ref('')
const localErr = ref('')

const entries = computed<[string, unknown][]>(() => {
  if (isArray.value) return (props.value as unknown[]).map((v, i) => [String(i), v])
  if (isObject.value) return Object.entries(props.value as Record<string, unknown>)
  return []
})

const summaryText = computed(() => {
  if (isArray.value) return `[${entries.value.length} 项]`
  if (isObject.value) {
    const obj = props.value as Record<string, unknown>
    const hint = typeof obj.tag === 'string' && obj.tag ? obj.tag : typeof obj.protocol === 'string' ? obj.protocol : ''
    return hint ? `{${hint} · ${entries.value.length}}` : `{${entries.value.length} 项}`
  }
  return ''
})

function startEdit() {
  if (unsafe.value || props.disabled) return
  localErr.value = ''
  if (typeof props.value === 'boolean') {
    draftType.value = 'boolean'
    draft.value = String(props.value)
  } else if (typeof props.value === 'number') {
    draftType.value = 'number'
    draft.value = String(props.value)
  } else if (props.value === null) {
    draftType.value = 'null'
    draft.value = ''
  } else {
    draftType.value = 'string'
    // Never populate secret value into DOM input
    draft.value = secret.value ? '' : String(props.value ?? '')
  }
  editing.value = true
}

function commitEdit() {
  localErr.value = ''
  let parsed: unknown
  if (draftType.value === 'string') {
    if (secret.value && !draft.value.trim()) {
      localErr.value = '请输入新的私密值，或点击取消保留原值'
      return
    }
    parsed = draft.value
  } else if (draftType.value === 'number') {
    const num = Number(draft.value)
    if (!draft.value.trim() || !Number.isFinite(num) || (Number.isInteger(num) && !Number.isSafeInteger(num))) {
      localErr.value = '请输入安全范围内的合法数字'
      return
    }
    parsed = num
  } else if (draftType.value === 'boolean') {
    parsed = draft.value === 'true'
  } else {
    parsed = null
  }
  editing.value = false
  emit('edit', { op: 'set', path: props.path, value: parsed })
}

function commitAdd() {
  localErr.value = ''
  let parsed: unknown
  try {
    parsed = JSON.parse(newVal.value)
  } catch {
    parsed = newVal.value
  }
  if (isUnsafeNumber(parsed)) {
    localErr.value = '超出安全数值范围'
    return
  }
  if (isArray.value) {
    adding.value = false
    newVal.value = ''
    emit('edit', { op: 'add', path: [...props.path, '-'], value: parsed })
  } else {
    const k = newKey.value.trim()
    if (!k) {
      localErr.value = '字段名不能为空'
      return
    }
    adding.value = false
    newKey.value = ''
    newVal.value = ''
    emit('edit', { op: 'set', path: [...props.path, k], value: parsed })
  }
}

function removeSelf() {
  if (props.disabled || !props.path.length) return
  emit('edit', { op: 'remove', path: props.path })
}
</script>

<template>
  <div class="tree-node" :class="{ nested: depth > 0 }">
    <div class="tree-row">
      <button v-if="isContainer" class="tree-toggle" @click="expanded = !expanded" :aria-label="expanded ? '收起' : '展开'">
        <ChevronDown v-if="expanded" :size="14" />
        <ChevronRight v-else :size="14" />
      </button>
      <span v-else class="tree-spacer"></span>

      <span class="tree-key mono">{{ label }}</span>

      <template v-if="isContainer">
        <span class="tree-meta">{{ summaryText }}</span>
        <div class="tree-actions">
          <button class="btn-ghost btn-sm" :disabled="disabled" @click="((adding = !adding), (expanded = true), (localErr = ''))" title="新增子项">
            <Plus :size="12" />
          </button>
          <button v-if="path.length" class="btn-ghost btn-sm" :disabled="disabled" @click="removeSelf" title="删除该节点">
            <Trash2 :size="12" style="color: var(--danger)" />
          </button>
        </div>
      </template>

      <template v-else-if="!editing">
        <span v-if="secret" class="tree-secret">
          <Lock :size="11" /> ••••••••
        </span>
        <span v-else-if="unsafe" class="tag warn">超出安全数值范围（请在原文修改）</span>
        <span
          v-else
          class="tree-val mono"
          :class="{
            'is-str': typeof value === 'string',
            'is-num': typeof value === 'number',
            'is-bool': typeof value === 'boolean',
            'is-null': value === null,
          }"
        >
          {{ typeof value === 'string' ? `"${value}"` : String(value) }}
        </span>

        <div class="tree-actions">
          <button v-if="!unsafe" class="btn-ghost btn-sm" :disabled="disabled" @click="startEdit" title="编辑值">
            <Pencil :size="12" />
          </button>
          <button v-if="path.length" class="btn-ghost btn-sm" :disabled="disabled" @click="removeSelf" title="删除字段">
            <Trash2 :size="12" style="color: var(--danger)" />
          </button>
        </div>
      </template>

      <template v-else>
        <div class="tree-inline-edit">
          <select v-model="draftType" class="select" style="height: 28px; font-size: 12px">
            <option value="string">文本</option>
            <option value="number">数字</option>
            <option value="boolean">布尔</option>
            <option value="null">空值</option>
          </select>
          <select v-if="draftType === 'boolean'" v-model="draft" class="select" style="height: 28px; font-size: 12px">
            <option value="true">true</option>
            <option value="false">false</option>
          </select>
          <input
            v-else-if="draftType !== 'null'"
            v-model="draft"
            class="input mono"
            style="height: 28px; font-size: 12px; width: 200px"
            :type="secret ? 'password' : 'text'"
            :placeholder="secret ? '输入新值（不显示原密钥）' : '输入新值'"
            @keyup.enter="commitEdit"
          />
          <button class="btn-primary btn-sm" style="height: 28px" @click="commitEdit"><Check :size="12" /></button>
          <button class="btn-ghost btn-sm" style="height: 28px" @click="editing = false"><X :size="12" /></button>
        </div>
      </template>
    </div>

    <div v-if="localErr" class="field-hint" style="color: var(--danger); padding-left: 24px">{{ localErr }}</div>

    <!-- Add Child Inline Form -->
    <div v-if="adding && isContainer" class="tree-add-form">
      <input
        v-if="isObject"
        v-model="newKey"
        class="input mono"
        style="height: 29px; max-width: 150px"
        placeholder="字段名"
      />
      <input
        v-model="newVal"
        class="input mono"
        style="height: 29px; flex: 1"
        placeholder='值（文本或 JSON，如 443 / true / {"tag":"new"}）'
        @keyup.enter="commitAdd"
      />
      <button class="btn-primary btn-sm" @click="commitAdd">添加</button>
      <button class="btn-ghost btn-sm" @click="adding = false">取消</button>
    </div>

    <!-- Children -->
    <div v-if="isContainer && expanded" class="tree-children">
      <ConfigTreeNode
        v-for="[k, v] in entries"
        :key="k"
        :label="isArray ? `#${Number(k) + 1}` : k"
        :value="v"
        :path="[...path, k]"
        :depth="depth + 1"
        :disabled="disabled"
        @edit="emit('edit', $event)"
      />
      <div v-if="!entries.length" class="tree-empty">空</div>
    </div>
  </div>
</template>

<style scoped>
.tree-node {
  display: flex;
  flex-direction: column;
}

.tree-node.nested {
  margin-left: 14px;
  padding-left: 10px;
  border-left: 1px solid var(--border);
}

.tree-row {
  display: flex;
  align-items: center;
  gap: 6px;
  min-height: 30px;
  padding: 2px 6px;
  border-radius: 7px;
  flex-wrap: wrap;
}

.tree-row:hover {
  background: var(--surface-2);
}

.tree-toggle,
.tree-spacer {
  width: 18px;
  height: 18px;
  display: inline-grid;
  place-items: center;
  color: var(--muted);
  flex-shrink: 0;
}

.tree-key {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--ink);
}

.tree-meta {
  font-size: 12px;
  color: var(--muted);
}

.tree-secret {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  color: var(--muted);
  padding: 1px 7px;
  border-radius: 6px;
  background: var(--surface-2);
}

.tree-val {
  font-size: 12.5px;
  overflow-wrap: anywhere;
}

.tree-val.is-str {
  color: var(--ok);
}

.tree-val.is-num {
  color: var(--accent);
}

.tree-val.is-bool {
  color: var(--up);
}

.tree-val.is-null {
  color: var(--muted);
}

.tree-actions {
  margin-left: auto;
  display: inline-flex;
  align-items: center;
  gap: 2px;
  opacity: 0.72;
}

.tree-row:hover .tree-actions {
  opacity: 1;
}

.tree-inline-edit,
.tree-add-form {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.tree-add-form {
  margin: 4px 0 6px 24px;
  padding: 8px;
  border-radius: 8px;
  background: var(--surface-2);
}

.tree-empty {
  font-size: 12px;
  color: var(--muted);
  padding: 2px 0 4px 24px;
}
</style>
