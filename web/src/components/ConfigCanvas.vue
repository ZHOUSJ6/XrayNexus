<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import {
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  GripVertical,
  Link2,
  Pencil,
  Shuffle,
  Sparkles,
  Star,
  Trash2,
  Unlink,
} from '@lucide/vue'
import ModalDrawer from './ModalDrawer.vue'
import ConfigInsert from './ConfigInsert.vue'
import { api, ApiError, generateCredential, isUnsafeNumber, type Edit, type InboundExportMeta } from '../lib/api'
import {
  buildOutboundEntry,
  parseOutboundLink,
  uniqueTag,
  type OutboundProtocol,
  type ParsedOutboundLink,
} from '../lib/outboundLink'

const props = defineProps<{
  document?: Record<string, unknown>
  busy?: boolean
  nodeId?: string
  inboundMeta?: Record<string, InboundExportMeta>
}>()

const emit = defineEmits<{
  applyEdits: [edits: Edit[], notice: string]
  initBlank: []
  metaSaved: [tag: string, meta: InboundExportMeta]
  expired: []
}>()

// ==================== PARSED VIEW MODELS ====================
interface InboundNode {
  index: number
  tag: string
  protocol: string
  listen: string
  port: string
  network: string
  security: string
  clients: number
  emails: string[]
  raw: Record<string, unknown>
}

interface OutboundNode {
  index: number
  tag: string
  protocol: string
  endpoint: string
  network: string
  security: string
  chainTarget: string
  chainKind: 'dialerProxy' | 'proxySettings' | ''
  raw: Record<string, unknown>
}

interface RuleItem {
  index: number
  inboundTags: string[]
  outboundTag: string
  balancerTag: string
  domains: string[]
  ips: string[]
  users: string[]
  network: string
  port: string
  protocols: string[]
  raw: Record<string, unknown>
}

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {}
}

function asStrArr(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim() !== '') : []
}

function hasUnsafeDeep(v: unknown): boolean {
  if (isUnsafeNumber(v)) return true
  if (Array.isArray(v)) return v.some(hasUnsafeDeep)
  if (v && typeof v === 'object') return Object.values(v).some(hasUnsafeDeep)
  return false
}

const inbounds = computed<InboundNode[]>(() => {
  const arr = Array.isArray(props.document?.inbounds) ? props.document!.inbounds : []
  return arr.map((item, index) => {
    const raw = asObj(item)
    const settings = asObj(raw.settings)
    const stream = asObj(raw.streamSettings)
    const protocol = String(raw.protocol || 'unknown').toLowerCase()
    let clients = Array.isArray(settings.clients) ? settings.clients : []
    if (protocol === 'hysteria' && !clients.length && Array.isArray(settings.users)) clients = settings.users
    const emails = clients
      .map((c) => asObj(c).email)
      .filter((e): e is string => typeof e === 'string' && e.trim() !== '')
    return {
      index,
      tag: typeof raw.tag === 'string' ? raw.tag.trim() : '',
      protocol,
      listen: typeof raw.listen === 'string' && raw.listen ? raw.listen : '0.0.0.0',
      port: raw.port != null ? String(raw.port) : '—',
      network: String(stream.network || stream.method || 'tcp').toLowerCase(),
      security: String(stream.security || 'none').toLowerCase(),
      clients: clients.length,
      emails,
      raw,
    }
  })
})

const outbounds = computed<OutboundNode[]>(() => {
  const arr = Array.isArray(props.document?.outbounds) ? props.document!.outbounds : []
  return arr.map((item, index) => {
    const raw = asObj(item)
    const settings = asObj(raw.settings)
    const stream = asObj(raw.streamSettings)
    const sockopt = asObj(stream.sockopt)
    const proxySettings = asObj(raw.proxySettings)

    // Extract safe host:port summary without ever touching passwords/keys/UUIDs
    let endpoint = ''
    const vnext = Array.isArray(settings.vnext) ? asObj(settings.vnext[0]) : null
    const servers = Array.isArray(settings.servers) ? asObj(settings.servers[0]) : null
    if (vnext && vnext.address) endpoint = `${vnext.address}:${vnext.port ?? ''}`
    else if (servers && servers.address) endpoint = `${servers.address}:${servers.port ?? ''}`
    else if (typeof settings.address === 'string' && settings.address) {
      endpoint = `${settings.address}:${settings.port ?? ''}`
    }

    let chainTarget = ''
    let chainKind: 'dialerProxy' | 'proxySettings' | '' = ''
    if (typeof sockopt.dialerProxy === 'string' && sockopt.dialerProxy.trim()) {
      chainTarget = sockopt.dialerProxy.trim()
      chainKind = 'dialerProxy'
    } else if (typeof proxySettings.tag === 'string' && proxySettings.tag.trim()) {
      chainTarget = proxySettings.tag.trim()
      chainKind = 'proxySettings'
    }

    return {
      index,
      tag: typeof raw.tag === 'string' ? raw.tag.trim() : '',
      protocol: String(raw.protocol || 'unknown').toLowerCase(),
      endpoint,
      network: String(stream.network || '').toLowerCase(),
      security: String(stream.security || '').toLowerCase(),
      chainTarget,
      chainKind,
      raw,
    }
  })
})

const rules = computed<RuleItem[]>(() => {
  const routing = asObj(props.document?.routing)
  const arr = Array.isArray(routing.rules) ? routing.rules : []
  return arr.map((item, index) => {
    const raw = asObj(item)
    return {
      index,
      inboundTags: asStrArr(raw.inboundTag),
      outboundTag: typeof raw.outboundTag === 'string' ? raw.outboundTag.trim() : '',
      balancerTag: typeof raw.balancerTag === 'string' ? raw.balancerTag.trim() : '',
      domains: asStrArr(raw.domain),
      ips: asStrArr(raw.ip),
      users: asStrArr(raw.user),
      network: typeof raw.network === 'string' ? raw.network : '',
      port: raw.port != null ? String(raw.port) : '',
      protocols: asStrArr(raw.protocol),
      raw,
    }
  })
})

const inboundTags = computed(() => new Set(inbounds.value.map((i) => i.tag).filter(Boolean)))
const outboundTags = computed(() => new Set(outbounds.value.map((o) => o.tag).filter(Boolean)))

function ruleSummary(r: RuleItem): string {
  const parts: string[] = []
  if (r.domains.length) parts.push(r.domains.length === 1 ? r.domains[0] : `域名 ${r.domains.length} 项`)
  if (r.ips.length) parts.push(r.ips.length === 1 ? r.ips[0] : `IP ${r.ips.length} 项`)
  if (r.users.length) parts.push(r.users.length === 1 ? r.users[0] : `用户 ${r.users.length} 人`)
  if (r.protocols.length) parts.push(r.protocols.join('/'))
  if (r.port) parts.push(`端口 ${r.port}`)
  if (r.network) parts.push(r.network.toUpperCase())
  return parts.length ? parts.join(' · ') : '全部流量'
}

function wireChipText(r: RuleItem): string {
  if (r.domains.length) return r.domains.length === 1 && r.domains[0].length <= 16 ? r.domains[0] : `域名·${r.domains.length}`
  if (r.ips.length) return r.ips.length === 1 && r.ips[0].length <= 14 ? r.ips[0] : `IP·${r.ips.length}`
  if (r.users.length) return `用户·${r.users.length}`
  if (r.network) return r.network.toUpperCase()
  return '全部'
}

// ==================== CYCLE DETECTION FOR OUTBOUND CHAINS ====================
function wouldCreateCycle(fromTag: string, toTag: string): boolean {
  if (!fromTag || !toTag || fromTag === toTag) return true
  const nextMap = new Map<string, string>()
  for (const o of outbounds.value) {
    if (o.tag && o.chainTarget) nextMap.set(o.tag, o.chainTarget)
  }
  nextMap.set(fromTag, toTag)
  const visited = new Set<string>([fromTag])
  let cur: string | undefined = toTag
  while (cur) {
    if (visited.has(cur)) return true
    visited.add(cur)
    cur = nextMap.get(cur)
  }
  return false
}

// ==================== SVG GEOMETRY & LIVE WIRE DRAGGING ====================
const stageEl = ref<HTMLDivElement>()
const inPortEls = new Map<string, HTMLElement>()
const outPortEls = new Map<string, HTMLElement>()
const outCardEls = new Map<string, HTMLElement>()
const chainPortEls = new Map<string, HTMLElement>()

function bindEl(map: Map<string, HTMLElement>, key: string, el: unknown) {
  if (!key) return
  if (el instanceof HTMLElement) map.set(key, el)
  else map.delete(key)
}

interface WirePath {
  id: string
  ruleIndex: number
  inTag: string
  outTag: string
  d: string
  midX: number
  midY: number
  pillW: number
  color: string
  label: string
  conditional: boolean
}

interface ChainArc {
  id: string
  fromIndex: number
  fromTag: string
  toTag: string
  kind: 'dialerProxy' | 'proxySettings'
  d: string
  midX: number
  midY: number
}

const stageBox = ref({ w: 0, h: 0 })
const wires = ref<WirePath[]>([])
const chainArcs = ref<ChainArc[]>([])
const hoveredRule = ref<number | null>(null)
const hoveredChain = ref<string | null>(null)
const canvasErr = ref('')

// Active drag OR click-connect state
const dragState = ref<{
  mode: 'route' | 'chain'
  fromTag: string
  fromIndex: number
  x1: number
  y1: number
  x2: number
  y2: number
  hoverOutTag: string
  isClickMode: boolean
} | null>(null)

function relCenter(el: HTMLElement, root: DOMRect) {
  const r = el.getBoundingClientRect()
  return { x: r.left - root.left + r.width / 2, y: r.top - root.top + r.height / 2 }
}

function recomputeWires() {
  const rootEl = stageEl.value
  if (!rootEl) return
  const root = rootEl.getBoundingClientRect()
  stageBox.value = { w: root.width, h: root.height }

  // Group route wires by (inTag, outTag) so multiple conditional rules fan cleanly
  const pairs = new Map<string, { rule: RuleItem; inTag: string; outTag: string }[]>()
  for (const r of rules.value) {
    if (!r.outboundTag || !r.inboundTags.length) continue
    for (const inTag of r.inboundTags) {
      if (!inPortEls.has(inTag) || !outPortEls.has(r.outboundTag)) continue
      const k = `${inTag}::${r.outboundTag}`
      const bucket = pairs.get(k) || []
      bucket.push({ rule: r, inTag, outTag: r.outboundTag })
      pairs.set(k, bucket)
    }
  }

  const nextWires: WirePath[] = []
  for (const bucket of pairs.values()) {
    const count = bucket.length
    bucket.forEach(({ rule, inTag, outTag }, idx) => {
      const aEl = inPortEls.get(inTag)
      const bEl = outPortEls.get(outTag)
      if (!aEl || !bEl) return
      const a = relCenter(aEl, root)
      const b = relCenter(bEl, root)
      const spread = count > 1 ? (idx - (count - 1) / 2) * 26 : 0
      const dx = Math.max(48, Math.abs(b.x - a.x) * 0.46)
      const c1x = a.x + dx
      const c1y = a.y + spread
      const c2x = b.x - dx
      const c2y = b.y + spread
      const d = `M ${a.x} ${a.y} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${b.x} ${b.y}`
      const bez = (t: number) => {
        const u = 1 - t
        return {
          x: u * u * u * a.x + 3 * u * u * t * c1x + 3 * u * t * t * c2x + t * t * t * b.x,
          y: u * u * u * a.y + 3 * u * u * t * c1y + 3 * u * t * t * c2y + t * t * t * b.y,
        }
      }
      const label = `#${rule.index + 1} ${wireChipText(rule)}`
      const asciiLen = [...label].reduce((acc, ch) => acc + (ch.charCodeAt(0) > 127 ? 1.6 : 1), 0)
      const pillW = Math.max(66, Math.min(138, Math.round(asciiLen * 6.8 + 18)))
      // Avoid pill overlap when two wires cross near the center by checking alternate t positions, then vertical nudge
      let pt = bez(0.5)
      const hitsAny = (x: number, y: number) =>
        nextWires.some((o) => Math.abs(o.midX - x) < (o.pillW + pillW) / 2 + 4 && Math.abs(o.midY - y) < 25)
      let placed = false
      for (const candT of [0.5, 0.28, 0.72, 0.18, 0.82]) {
        const p = bez(candT)
        if (!hitsAny(p.x, p.y)) {
          pt = p
          placed = true
          break
        }
      }
      if (!placed) {
        const base = bez(0.5)
        for (const dy of [-28, 28, -54, 54]) {
          if (!hitsAny(base.x, base.y + dy)) {
            pt = { x: base.x, y: base.y + dy }
            break
          }
        }
      }
      const outObj = outbounds.value.find((o) => o.tag === outTag)
      const conditional = !!(rule.domains.length || rule.ips.length || rule.users.length || rule.network || rule.port)
      const color =
        outObj?.protocol === 'blackhole' ? 'var(--danger)' : conditional ? 'var(--up)' : 'var(--accent)'
      nextWires.push({
        id: `${rule.index}-${inTag}-${outTag}`,
        ruleIndex: rule.index,
        inTag,
        outTag,
        d,
        midX: pt.x,
        midY: pt.y,
        pillW,
        color,
        label,
        conditional,
      })
    })
  }
  wires.value = nextWires

  // Outbound -> Outbound chain arcs along right gutter
  const nextArcs: ChainArc[] = []
  let arcSlot = 0
  for (const o of outbounds.value) {
    if (!o.tag || !o.chainTarget || !o.chainKind) continue
    const aEl = chainPortEls.get(o.tag)
    const bEl = chainPortEls.get(o.chainTarget)
    if (!aEl || !bEl) continue
    const a = relCenter(aEl, root)
    const b = relCenter(bEl, root)
    const offset = 28 + (arcSlot % 3) * 16
    arcSlot++
    const cx = Math.max(a.x, b.x) + offset
    const d = `M ${a.x} ${a.y} C ${cx} ${a.y}, ${cx} ${b.y}, ${b.x} ${b.y}`
    const midX = 0.25 * a.x + 0.75 * cx
    const midY = (a.y + b.y) / 2
    nextArcs.push({
      id: `chain-${o.tag}-${o.chainTarget}`,
      fromIndex: o.index,
      fromTag: o.tag,
      toTag: o.chainTarget,
      kind: o.chainKind,
      d,
      midX,
      midY,
    })
  }
  chainArcs.value = nextArcs
}

const dragWirePath = computed(() => {
  const s = dragState.value
  if (!s || s.isClickMode) return ''
  if (s.mode === 'chain') {
    const cx = Math.max(s.x1, s.x2) + 36
    return `M ${s.x1} ${s.y1} C ${cx} ${s.y1}, ${cx} ${s.y2}, ${s.x2} ${s.y2}`
  }
  const dx = Math.max(44, Math.abs(s.x2 - s.x1) * 0.45)
  return `M ${s.x1} ${s.y1} C ${s.x1 + dx} ${s.y1}, ${s.x2 - dx} ${s.y2}, ${s.x2} ${s.y2}`
})

function hitOutboundTag(clientX: number, clientY: number, excludeTag = ''): string {
  for (const [tag, el] of outCardEls.entries()) {
    if (tag === excludeTag) continue
    const r = el.getBoundingClientRect()
    if (clientX >= r.left - 8 && clientX <= r.right + 8 && clientY >= r.top - 4 && clientY <= r.bottom + 4) {
      return tag
    }
  }
  return ''
}

let dragMoved = false
let startClient = { x: 0, y: 0 }

function startPortDrag(mode: 'route' | 'chain', fromTag: string, fromIndex: number, ev: PointerEvent) {
  canvasErr.value = ''
  if (!fromTag) {
    canvasErr.value = '请先为该卡片设置唯一标签（tag）再连线'
    return
  }
  if (props.busy) return
  ev.preventDefault()
  const root = stageEl.value?.getBoundingClientRect()
  const anchorEl = mode === 'route' ? inPortEls.get(fromTag) : chainPortEls.get(fromTag)
  const origin = root && anchorEl ? relCenter(anchorEl, root) : { x: 0, y: 0 }
  startClient = { x: ev.clientX, y: ev.clientY }
  dragMoved = false
  dragState.value = {
    mode,
    fromTag,
    fromIndex,
    x1: origin.x,
    y1: origin.y,
    x2: origin.x,
    y2: origin.y,
    hoverOutTag: '',
    isClickMode: false,
  }
  window.addEventListener('pointermove', onPointerMove)
  window.addEventListener('pointerup', onPointerUp)
}

function onPointerMove(ev: PointerEvent) {
  const s = dragState.value
  const root = stageEl.value?.getBoundingClientRect()
  if (!s || !root) return
  if (Math.hypot(ev.clientX - startClient.x, ev.clientY - startClient.y) > 6) {
    dragMoved = true
  }
  s.x2 = ev.clientX - root.left
  s.y2 = ev.clientY - root.top
  s.hoverOutTag = hitOutboundTag(ev.clientX, ev.clientY, s.mode === 'chain' ? s.fromTag : '')
}

function onPointerUp(ev: PointerEvent) {
  window.removeEventListener('pointermove', onPointerMove)
  window.removeEventListener('pointerup', onPointerUp)
  const s = dragState.value
  if (!s) return
  if (!dragMoved) {
    // Treat short tap/click as accessible click-to-connect mode!
    s.isClickMode = true
    return
  }
  const targetTag = hitOutboundTag(ev.clientX, ev.clientY, s.mode === 'chain' ? s.fromTag : '')
  dragState.value = null
  if (targetTag) completeWire(s.mode, s.fromTag, s.fromIndex, targetTag)
}

function onOutboundCardClick(out: OutboundNode) {
  const s = dragState.value
  if (!s || !s.isClickMode) return
  if (!out.tag) {
    canvasErr.value = '目标出站尚未设置标签（tag），请先补全标签'
    return
  }
  if (s.mode === 'chain' && out.tag === s.fromTag) return
  const { mode, fromTag, fromIndex } = s
  dragState.value = null
  completeWire(mode, fromTag, fromIndex, out.tag)
}

function completeWire(mode: 'route' | 'chain', fromTag: string, fromIndex: number, targetOutTag: string) {
  canvasErr.value = ''
  if (mode === 'route') {
    openRuleModal({
      editIndex: null,
      inTags: [fromTag],
      outTag: targetOutTag,
      domains: [],
      ips: [],
      users: [],
      network: '',
      position: 'end',
    })
  } else {
    applyOutboundChain(fromIndex, fromTag, targetOutTag)
  }
}

function onKeyDown(e: KeyboardEvent) {
  if (e.key === 'Escape' && dragState.value) {
    dragState.value = null
  }
}

// ==================== OUTBOUND CHAINING & DEFAULT PROMOTION ====================
function applyOutboundChain(fromIndex: number, fromTag: string, toTag: string) {
  if (wouldCreateCycle(fromTag, toTag)) {
    canvasErr.value = `无法设置链式转发：「${fromTag} → ${toTag}」会形成循环引用`
    return
  }
  const out = outbounds.value[fromIndex]
  if (!out) return
  const stream = asObj(out.raw.streamSettings)
  const hasStream = out.raw.streamSettings && typeof out.raw.streamSettings === 'object'
  const hasSockopt = stream.sockopt && typeof stream.sockopt === 'object'
  let edit: Edit
  if (hasSockopt) {
    edit = { op: 'set', path: ['outbounds', String(fromIndex), 'streamSettings', 'sockopt', 'dialerProxy'], value: toTag }
  } else if (hasStream) {
    edit = { op: 'set', path: ['outbounds', String(fromIndex), 'streamSettings', 'sockopt'], value: { dialerProxy: toTag } }
  } else {
    edit = { op: 'set', path: ['outbounds', String(fromIndex), 'streamSettings'], value: { sockopt: { dialerProxy: toTag } } }
  }
  emit('applyEdits', [edit], `已设置链式转发：${fromTag} 经由 ${toTag}`)
}

function removeOutboundChain(out: OutboundNode) {
  canvasErr.value = ''
  if (out.chainKind === 'dialerProxy') {
    emit(
      'applyEdits',
      [{ op: 'remove', path: ['outbounds', String(out.index), 'streamSettings', 'sockopt', 'dialerProxy'] }],
      `已解除「${out.tag}」的链式转发`,
    )
  } else if (out.chainKind === 'proxySettings') {
    emit(
      'applyEdits',
      [{ op: 'remove', path: ['outbounds', String(out.index), 'proxySettings', 'tag'] }],
      `已解除「${out.tag}」的代理链设置`,
    )
  }
}

function promoteDefaultOutbound(out: OutboundNode) {
  canvasErr.value = ''
  if (out.index === 0) return
  if (hasUnsafeDeep(out.raw)) {
    canvasErr.value = '该出站包含超出安全范围的整数，请在 JSON 原文调整顺序'
    return
  }
  emit(
    'applyEdits',
    [
      { op: 'remove', path: ['outbounds', String(out.index)] },
      { op: 'add', path: ['outbounds', '0'], value: out.raw },
    ],
    `已将「${out.tag || '出站'}」设为默认出口（outbounds[0]）`,
  )
}

const metaTag = ref('')
const metaForm = ref<InboundExportMeta>({})
const metaSaving = ref(false)
const metaErr = ref('')

function openMetaModal(tag: string) {
  metaTag.value = tag
  metaForm.value = { ...props.inboundMeta?.[tag] }
  metaErr.value = ''
}

async function saveMeta() {
  metaSaving.value = true
  metaErr.value = ''
  const form = metaForm.value
  const payload = {
    ...form,
    hop_interval: form.hop_interval || 0,
    up_mbps: form.up_mbps || 0,
    down_mbps: form.down_mbps || 0,
  }
  try {
    const res = await api<{ inbound_tag: string; meta: InboundExportMeta }>(
      `nodes/${props.nodeId}/inbound-meta`,
      { inbound_tag: metaTag.value, meta: payload },
    )
    emit('metaSaved', res.inbound_tag, res.meta)
    metaTag.value = ''
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) emit('expired')
    else metaErr.value = (e as Error).message
  } finally {
    metaSaving.value = false
  }
}

// ==================== INLINE QUICK TAG ASSIGNMENT ====================
const tagModal = ref<{ kind: 'inbounds' | 'outbounds'; index: number; value: string }>()
function openTagModal(kind: 'inbounds' | 'outbounds', index: number, current: string) {
  canvasErr.value = ''
  tagModal.value = { kind, index, value: current }
}
function saveTagModal() {
  const t = tagModal.value
  if (!t) return
  const val = t.value.trim()
  if (!val) return (canvasErr.value = '标签不能为空')
  const exists = t.kind === 'inbounds' ? inboundTags.value.has(val) : outboundTags.value.has(val)
  if (exists) return (canvasErr.value = `标签「${val}」已存在，请换一个名称`)
  tagModal.value = undefined
  emit('applyEdits', [{ op: 'set', path: [t.kind, String(t.index), 'tag'], value: val }], `已设置标签「${val}」`)
}

// ==================== SAFE DELETE INBOUND / OUTBOUND ====================
function deleteInbound(ib: InboundNode) {
  canvasErr.value = ''
  if (ib.tag) {
    const usedBy = rules.value.filter((r) => r.inboundTags.includes(ib.tag)).length
    if (usedBy > 0) {
      canvasErr.value = `入站「${ib.tag}」正被 ${usedBy} 条路由规则引用，请先删除或修改对应连线`
      return
    }
  }
  emit('applyEdits', [{ op: 'remove', path: ['inbounds', String(ib.index)] }], `已删除入站「${ib.tag || `#${ib.index + 1}`}」`)
}

function deleteOutbound(ob: OutboundNode) {
  canvasErr.value = ''
  if (ob.tag) {
    const usedRules = rules.value.filter((r) => r.outboundTag === ob.tag).length
    const usedChains = outbounds.value.filter((o) => o.chainTarget === ob.tag).length
    if (usedRules + usedChains > 0) {
      canvasErr.value = `出站「${ob.tag}」正被 ${usedRules} 条规则与 ${usedChains} 条链式转发引用，请先解除引用`
      return
    }
  }
  emit('applyEdits', [{ op: 'remove', path: ['outbounds', String(ob.index)] }], `已删除出站「${ob.tag || `#${ob.index + 1}`}」`)
}

// ==================== RULE MODAL (CREATE / EDIT / DELETE) ====================
const DOMAIN_PRESETS = ['geosite:openai', 'geosite:google', 'geosite:youtube', 'geosite:cn', 'geosite:category-ads-all']
const IP_PRESETS = ['geoip:private', 'geoip:cn']

const ruleModal = ref<{
  editIndex: number | null
  inTags: string[]
  outTag: string
  domainsText: string
  ipsText: string
  usersText: string
  network: string
  position: 'top' | 'end'
  err: string
} | null>(null)

function openRuleModal(init: {
  editIndex: number | null
  inTags: string[]
  outTag: string
  domains: string[]
  ips: string[]
  users: string[]
  network: string
  position: 'top' | 'end'
}) {
  ruleModal.value = {
    editIndex: init.editIndex,
    inTags: [...init.inTags],
    outTag: init.outTag,
    domainsText: init.domains.join('\n'),
    ipsText: init.ips.join('\n'),
    usersText: init.users.join('\n'),
    network: init.network,
    position: init.position,
    err: '',
  }
}

function editExistingRule(r: RuleItem) {
  openRuleModal({
    editIndex: r.index,
    inTags: r.inboundTags,
    outTag: r.outboundTag || outbounds.value[0]?.tag || '',
    domains: r.domains,
    ips: r.ips,
    users: r.users,
    network: r.network,
    position: 'end',
  })
}

const availableClientEmails = computed(() => {
  const m = ruleModal.value
  if (!m) return []
  const picked = m.inTags.length ? inbounds.value.filter((i) => m.inTags.includes(i.tag)) : inbounds.value
  return [...new Set(picked.flatMap((i) => i.emails))]
})

function appendPreset(field: 'domainsText' | 'ipsText' | 'usersText', item: string) {
  if (!ruleModal.value) return
  const cur = ruleModal.value[field]
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (!cur.includes(item)) cur.push(item)
  ruleModal.value[field] = cur.join('\n')
}

function toggleRuleInbound(tag: string) {
  if (!ruleModal.value) return
  const idx = ruleModal.value.inTags.indexOf(tag)
  if (idx >= 0) ruleModal.value.inTags.splice(idx, 1)
  else ruleModal.value.inTags.push(tag)
}

function saveRuleModal() {
  const m = ruleModal.value
  if (!m) return
  m.err = ''
  if (!m.outTag) {
    m.err = '请选择目标出站'
    return
  }
  const parseList = (raw: string) =>
    raw
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
  const domains = parseList(m.domainsText)
  const ips = parseList(m.ipsText)
  const users = parseList(m.usersText)

  if (!m.inTags.length && !domains.length && !ips.length && !users.length && !m.network) {
    m.err = '请至少选择来源入站，或填写域名 / IP / 用户匹配条件'
    return
  }

  // Preserve extra advanced fields when editing an existing rule
  const base = m.editIndex != null ? { ...rules.value[m.editIndex]?.raw } : {}
  const nextRule: Record<string, unknown> = { ...base, type: 'field', outboundTag: m.outTag }
  delete nextRule.balancerTag
  if (m.inTags.length) nextRule.inboundTag = m.inTags
  else delete nextRule.inboundTag
  if (domains.length) nextRule.domain = domains
  else delete nextRule.domain
  if (ips.length) nextRule.ip = ips
  else delete nextRule.ip
  if (users.length) nextRule.user = users
  else delete nextRule.user
  if (m.network) nextRule.network = m.network
  else delete nextRule.network

  const routing = props.document?.routing
  let edit: Edit
  if (m.editIndex != null) {
    edit = { op: 'set', path: ['routing', 'rules', String(m.editIndex)], value: nextRule }
  } else if (routing && typeof routing === 'object' && Array.isArray((routing as Record<string, unknown>).rules)) {
    const pos = m.position === 'top' ? '0' : '-'
    edit = { op: 'add', path: ['routing', 'rules', pos], value: nextRule }
  } else if (routing && typeof routing === 'object') {
    edit = { op: 'set', path: ['routing', 'rules'], value: [nextRule] }
  } else {
    edit = { op: 'set', path: ['routing'], value: { domainStrategy: 'AsIs', rules: [nextRule] } }
  }

  const label = m.inTags.length ? `${m.inTags.join('+')} → ${m.outTag}` : `全局 → ${m.outTag}`
  ruleModal.value = null
  emit('applyEdits', [edit], m.editIndex != null ? `已更新路由规则（${label}）` : `已添加路由连线（${label}）`)
}

function deleteRule(index: number) {
  canvasErr.value = ''
  ruleModal.value = null
  emit('applyEdits', [{ op: 'remove', path: ['routing', 'rules', String(index)] }], `已删除第 ${index + 1} 条路由规则`)
}

// ==================== RULE DRAG REORDER ====================
const draggingRuleIdx = ref<number | null>(null)
const dragOverRuleIdx = ref<number | null>(null)

function moveRule(from: number, to: number) {
  canvasErr.value = ''
  if (from === to || from < 0 || to < 0 || from >= rules.value.length || to >= rules.value.length) return
  const target = rules.value[from]
  if (hasUnsafeDeep(target.raw)) {
    canvasErr.value = '该规则包含超出安全范围的整数，请在 JSON 原文调整优先级'
    return
  }
  emit(
    'applyEdits',
    [
      { op: 'remove', path: ['routing', 'rules', String(from)] },
      { op: 'add', path: ['routing', 'rules', String(to)], value: target.raw },
    ],
    `已将规则 #${from + 1} 移动至 #${to + 1}`,
  )
}

function onRuleDrop(toIndex: number) {
  const from = draggingRuleIdx.value
  draggingRuleIdx.value = null
  dragOverRuleIdx.value = null
  if (from != null && from !== toIndex) moveRule(from, toIndex)
}

// ==================== CREATE INBOUND MODAL ====================
const addInModal = ref(false)
const newInTag = ref('')
const newInProto = ref<'vless' | 'trojan' | 'shadowsocks' | 'hysteria' | 'socks' | 'http'>('vless')
const newInListen = ref('127.0.0.1')
const newInPort = ref(10443)
const newInNetwork = ref<InboundPreset['network']>('tcp')
const newInSecurity = ref<'none' | 'tls' | 'reality'>('none')
const newInSecret = ref('')
const newInEmail = ref('')
const newInMethod = ref('2022-blake3-aes-128-gcm')
const newInPath = ref('/')
const newInCertFile = ref('')
const newInKeyFile = ref('')
const newInSni = ref('')
const newInMasqUrl = ref('https://www.bing.com/')
const newInRealityTarget = ref('www.microsoft.com:443')
const newInRealitySni = ref('www.microsoft.com')
const newInRealityKey = ref('')
const newInRealitySid = ref('')
const newInRealityPub = ref('')
const realityGenBusy = ref(false)
const presetBusy = ref(false)
const activePreset = ref('')
const newInErr = ref('')
let presetSeq = 0

interface InboundPreset {
  id: string
  label: string
  desc: string
  tag: string
  proto: 'vless' | 'trojan' | 'shadowsocks' | 'hysteria'
  listen: string
  port: number
  network: 'tcp' | 'ws' | 'xhttp' | 'grpc' | 'hysteria'
  security: 'none' | 'tls' | 'reality'
  method?: string
  path?: string
  realityTarget?: string
  realitySni?: string
}

const INBOUND_PRESETS: InboundPreset[] = [
  {
    id: 'vless-reality-vision',
    label: 'VLESS + REALITY',
    desc: 'TCP Vision · 推荐',
    tag: 'vless-reality',
    proto: 'vless',
    listen: '0.0.0.0',
    port: 443,
    network: 'tcp',
    security: 'reality',
    realityTarget: 'www.microsoft.com:443',
    realitySni: 'www.microsoft.com',
  },
  {
    id: 'vless-xhttp-reality',
    label: 'VLESS + XHTTP',
    desc: 'XHTTP + REALITY',
    tag: 'vless-xhttp',
    proto: 'vless',
    listen: '0.0.0.0',
    port: 443,
    network: 'xhttp',
    security: 'reality',
    path: '/xhttp',
    realityTarget: 'www.microsoft.com:443',
    realitySni: 'www.microsoft.com',
  },
  {
    id: 'ss-2022',
    label: 'Shadowsocks 2022',
    desc: 'AES-128-GCM 落地/直连',
    tag: 'ss-2022',
    proto: 'shadowsocks',
    listen: '0.0.0.0',
    port: 8388,
    network: 'tcp',
    security: 'none',
    method: '2022-blake3-aes-128-gcm',
  },
  {
    id: 'vless-ws-proxy',
    label: 'VLESS + WS 反代',
    desc: '127.0.0.1 前置反代',
    tag: 'vless-ws',
    proto: 'vless',
    listen: '127.0.0.1',
    port: 10000,
    network: 'ws',
    security: 'none',
    path: '/ws',
  },
  {
    id: 'trojan-tls',
    label: 'Trojan + TLS',
    desc: '经典 TLS 入站',
    tag: 'trojan-tls',
    proto: 'trojan',
    listen: '0.0.0.0',
    port: 443,
    network: 'tcp',
    security: 'tls',
  },
  {
    id: 'hysteria2-tls',
    label: 'Hysteria2',
    desc: 'QUIC + 伪装反代',
    tag: 'hysteria2',
    proto: 'hysteria',
    listen: '0.0.0.0',
    port: 8443,
    network: 'hysteria',
    security: 'tls',
  },
]

function pickFreeInboundPort(preferred: number): number {
  const used = new Set(inbounds.value.map((i) => Number(i.port)).filter((p) => Number.isInteger(p) && p > 0))
  if (!used.has(preferred)) return preferred
  for (let p = preferred === 443 ? 8443 : preferred + 1; p <= 65535; p++) {
    if (!used.has(p)) return p
  }
  return preferred
}

async function applyInboundPreset(preset: InboundPreset) {
  const seq = ++presetSeq
  activePreset.value = preset.id
  newInTag.value = uniqueTag(preset.tag, inboundTags.value)
  newInProto.value = preset.proto
  newInListen.value = preset.listen
  newInPort.value = pickFreeInboundPort(preset.port)
  newInNetwork.value = preset.network
  newInSecurity.value = preset.security
  newInMethod.value = preset.method || '2022-blake3-aes-128-gcm'
  newInPath.value = preset.path || '/'
  newInCertFile.value = ''
  newInKeyFile.value = ''
  newInSni.value = ''
  newInMasqUrl.value = 'https://www.bing.com/'
  newInRealityTarget.value = preset.realityTarget || 'www.microsoft.com:443'
  newInRealitySni.value = preset.realitySni || 'www.microsoft.com'
  newInSecret.value = ''
  newInRealityKey.value = ''
  newInRealitySid.value = ''
  newInRealityPub.value = ''
  newInErr.value = ''

  presetBusy.value = true
  try {
    const tasks: Promise<void>[] = [
      generateCredential(preset.proto, newInMethod.value).then((v) => {
        if (seq === presetSeq && addInModal.value) newInSecret.value = v
      }),
    ]
    if (preset.security === 'reality') {
      tasks.push(
        api<{ private_key: string; public_key: string; short_id: string }>('keygen', { kind: 'reality' }).then((res) => {
          if (seq === presetSeq && addInModal.value) {
            newInRealityKey.value = res.private_key || ''
            newInRealityPub.value = res.public_key || ''
            newInRealitySid.value = res.short_id || ''
          }
        }),
      )
    }
    await Promise.all(tasks)
  } catch (e) {
    if (seq === presetSeq) newInErr.value = (e as Error).message
  } finally {
    if (seq === presetSeq) presetBusy.value = false
  }
}

function openAddInbound() {
  presetSeq++
  activePreset.value = ''
  presetBusy.value = false
  newInTag.value = ''
  newInProto.value = 'vless'
  newInListen.value = '127.0.0.1'
  newInPort.value = 10443 + inbounds.value.length
  newInNetwork.value = 'tcp'
  newInSecurity.value = 'none'
  newInSecret.value = ''
  newInEmail.value = ''
  newInSni.value = ''
  newInMasqUrl.value = 'https://www.bing.com/'
  newInMethod.value = '2022-blake3-aes-128-gcm'
  newInPath.value = '/'
  newInCertFile.value = ''
  newInKeyFile.value = ''
  newInRealityKey.value = ''
  newInRealitySid.value = ''
  newInRealityPub.value = ''
  newInErr.value = ''
  addInModal.value = true
}

async function genRealityPair() {
  realityGenBusy.value = true
  newInErr.value = ''
  try {
    const res = await api<{ private_key: string; public_key: string; short_id: string }>('keygen', { kind: 'reality' })
    newInRealityKey.value = res.private_key || ''
    newInRealityPub.value = res.public_key || ''
    if (!newInRealitySid.value.trim()) newInRealitySid.value = res.short_id || ''
  } catch (e) {
    newInErr.value = (e as Error).message
  } finally {
    realityGenBusy.value = false
  }
}

const credentialBusy = ref(false)
async function genRandomCredential() {
  const protocol = newInProto.value
  const method = newInMethod.value
  credentialBusy.value = true
  newInErr.value = ''
  try {
    const value = await generateCredential(protocol, method)
    if (addInModal.value && protocol === newInProto.value && method === newInMethod.value) newInSecret.value = value
  } catch (e) {
    newInErr.value = (e as Error).message
  } finally {
    credentialBusy.value = false
  }
}

const inNonLoopback = computed(() => {
  const v = newInListen.value.trim()
  return v !== '' && v !== '127.0.0.1' && v !== '::1' && v !== 'localhost'
})

function submitNewInbound() {
  newInErr.value = ''
  const tag = newInTag.value.trim()
  if (!tag) return (newInErr.value = '请填写入站标签（用于连线匹配）')
  if (inboundTags.value.has(tag)) return (newInErr.value = `入站标签「${tag}」已存在`)
  if (!Number.isInteger(newInPort.value) || newInPort.value < 1 || newInPort.value > 65535) {
    return (newInErr.value = '端口需在 1–65535 之间')
  }

  let settings: Record<string, unknown> = {}
  if (newInProto.value === 'vless') {
    if (!newInSecret.value.trim()) return (newInErr.value = '请填写或随机生成 VLESS UUID')
    const client: Record<string, unknown> = { id: newInSecret.value.trim() }
    if (newInEmail.value.trim()) client.email = newInEmail.value.trim()
    if (newInSecurity.value === 'reality' && newInNetwork.value === 'tcp') client.flow = 'xtls-rprx-vision'
    settings = { clients: [client], decryption: 'none' }
  } else if (newInProto.value === 'hysteria') {
    const auth = newInSecret.value.trim()
    const email = newInEmail.value.trim()
    if (!auth) return (newInErr.value = '请填写或随机生成 Hysteria2 密码')
    settings = { version: 2, clients: [{ auth, ...(email ? { email } : {}) }] }
  } else if (newInProto.value === 'trojan') {
    if (!newInSecret.value.trim()) return (newInErr.value = '请填写或随机生成 Trojan 密码')
    const client: Record<string, unknown> = { password: newInSecret.value.trim() }
    if (newInEmail.value.trim()) client.email = newInEmail.value.trim()
    settings = { clients: [client] }
  } else if (newInProto.value === 'shadowsocks') {
    if (!newInSecret.value.trim()) return (newInErr.value = '请填写或随机生成 Shadowsocks 密钥')
    settings = { method: newInMethod.value.trim(), password: newInSecret.value.trim(), network: 'tcp,udp' }
  } else if (newInProto.value === 'socks') {
    settings = { auth: 'noauth', udp: true }
  }

  const entry: Record<string, unknown> = {
    tag,
    listen: newInListen.value.trim() || '127.0.0.1',
    port: newInPort.value,
    protocol: newInProto.value,
    settings,
    sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] },
  }

  if (newInProto.value === 'hysteria') {
    const certFile = newInCertFile.value.trim()
    const keyFile = newInKeyFile.value.trim()
    const sni = newInSni.value.trim()
    const masqUrl = newInMasqUrl.value.trim()
    if (!!certFile !== !!keyFile) return (newInErr.value = 'TLS 证书路径和私钥路径需同时填写')
    entry.streamSettings = {
      network: 'hysteria',
      security: 'tls',
      tlsSettings: {
        alpn: ['h3'],
        ...(sni ? { serverName: sni } : {}),
        ...(certFile ? { certificates: [{ certificateFile: certFile, keyFile }] } : {}),
      },
      hysteriaSettings: {
        version: 2,
        ...(masqUrl ? { masquerade: { type: 'proxy', url: masqUrl, rewriteHost: true } } : {}),
      },
    }
  } else if (newInProto.value === 'vless' || newInProto.value === 'trojan') {
    const stream: Record<string, unknown> = { network: newInNetwork.value, security: newInSecurity.value }
    if (newInNetwork.value === 'ws') stream.wsSettings = { path: newInPath.value.trim() || '/' }
    else if (newInNetwork.value === 'xhttp') stream.xhttpSettings = { path: newInPath.value.trim() || '/' }
    else if (newInNetwork.value === 'grpc') stream.grpcSettings = { serviceName: newInPath.value.replace(/^\/+/, '') || 'grpc' }
    if (newInSecurity.value === 'tls') {
      const certFile = newInCertFile.value.trim()
      const keyFile = newInKeyFile.value.trim()
      if (certFile || keyFile) {
        if (!certFile || !keyFile) return (newInErr.value = 'TLS 证书路径和私钥路径需同时填写')
        stream.tlsSettings = { certificates: [{ certificateFile: certFile, keyFile }] }
      }
    } else if (newInSecurity.value === 'reality') {
      if (!newInRealityKey.value.trim()) return (newInErr.value = 'REALITY 需要填写或随机生成 X25519 私钥')
      const sid = newInRealitySid.value.trim()
      stream.realitySettings = {
        target: newInRealityTarget.value.trim() || 'www.microsoft.com:443',
        serverNames: [newInRealitySni.value.trim() || 'www.microsoft.com'],
        privateKey: newInRealityKey.value.trim(),
        shortIds: [sid || ''],
      }
    }
    entry.streamSettings = stream
  }

  const edit: Edit = Array.isArray(props.document?.inbounds)
    ? { op: 'add', path: ['inbounds', '-'], value: entry }
    : { op: 'set', path: ['inbounds'], value: [entry] }
  addInModal.value = false
  emit('applyEdits', [edit], `已新建入站「${tag}」，现在可拖动右侧圆点连向出站`)
}

// ==================== CREATE OUTBOUND MODAL ====================
const SS_METHODS = [
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  'xchacha20-ietf-poly1305',
  'none',
]

const addOutModal = ref(false)
const newOutLink = ref('')
const newOutLinkInfo = ref<string[]>([])
const newOutLinkWarns = ref<string[]>([])
const newOutExtras = ref<Partial<ParsedOutboundLink> | undefined>()
const newOutTag = ref('')
const newOutProto = ref<OutboundProtocol>('freedom')
const newOutAddr = ref('')
const newOutPort = ref(443)
const newOutSecret = ref('')
const newOutMethod = ref('2022-blake3-aes-128-gcm')
const newOutChain = ref('')
const newOutErr = ref('')

const ssMethodOptions = computed(() =>
  newOutMethod.value && !SS_METHODS.includes(newOutMethod.value)
    ? [newOutMethod.value, ...SS_METHODS]
    : SS_METHODS,
)

function openAddOutbound() {
  newOutLink.value = ''
  newOutLinkInfo.value = []
  newOutLinkWarns.value = []
  newOutExtras.value = undefined
  newOutTag.value = ''
  newOutProto.value = 'freedom'
  newOutAddr.value = ''
  newOutPort.value = 443
  newOutSecret.value = ''
  newOutMethod.value = '2022-blake3-aes-128-gcm'
  newOutChain.value = ''
  newOutErr.value = ''
  addOutModal.value = true
}

function clearImportedOutboundExtras() {
  newOutExtras.value = undefined
  newOutLinkInfo.value = []
  newOutLinkWarns.value = []
}

function onOutboundProtoChange() {
  if (newOutExtras.value && newOutExtras.value.protocol !== newOutProto.value) {
    clearImportedOutboundExtras()
  }
}

function importOutboundLink(raw?: string) {
  newOutErr.value = ''
  const text = (raw ?? newOutLink.value).trim()
  if (!text) return (newOutErr.value = '请粘贴 ss://、vless://、vmess://、trojan:// 等分享链接')
  try {
    const parsed = parseOutboundLink(text)
    newOutTag.value = uniqueTag(parsed.tag, outboundTags.value)
    newOutProto.value = parsed.protocol
    newOutAddr.value = parsed.address
    newOutPort.value = parsed.port
    newOutSecret.value = parsed.secret
    if (parsed.method) newOutMethod.value = parsed.method
    newOutExtras.value = parsed
    newOutLinkInfo.value = parsed.summary
    newOutLinkWarns.value = parsed.warnings
    newOutLink.value = ''
  } catch (e) {
    newOutErr.value = (e as Error).message
  }
}

function onOutboundLinkPaste(ev: ClipboardEvent) {
  const pasted = ev.clipboardData?.getData('text')?.trim()
  if (pasted && /^[a-z0-9]+:\/\//i.test(pasted)) {
    ev.preventDefault()
    importOutboundLink(pasted)
  }
}

function submitNewOutbound() {
  newOutErr.value = ''
  const tag = newOutTag.value.trim()
  if (!tag) return (newOutErr.value = '请填写出站标签')
  if (outboundTags.value.has(tag)) return (newOutErr.value = `出站标签「${tag}」已存在`)

  const proto = newOutProto.value
  const addr = newOutAddr.value.trim()
  const secret = newOutSecret.value.trim()
  const method = newOutMethod.value.trim()

  if (['vless', 'vmess', 'trojan', 'shadowsocks', 'socks', 'http'].includes(proto)) {
    if (!addr) return (newOutErr.value = '请填写目标服务器地址')
    if (!Number.isInteger(newOutPort.value) || newOutPort.value < 1 || newOutPort.value > 65535) {
      return (newOutErr.value = '端口需在 1–65535 之间')
    }
    if ((proto === 'vless' || proto === 'vmess') && !secret) {
      return (newOutErr.value = `请填写 ${proto.toUpperCase()} 用户 UUID`)
    }
    if (proto === 'trojan' && !secret) return (newOutErr.value = '请填写 Trojan 密码')
    if (proto === 'shadowsocks') {
      if (!method) return (newOutErr.value = '请选择 Shadowsocks 加密算法')
      if (!secret) return (newOutErr.value = '请填写 Shadowsocks 密钥')
    }
  }

  const extras = newOutExtras.value?.protocol === proto ? newOutExtras.value : undefined
  const entry = buildOutboundEntry({
    tag,
    protocol: proto,
    address: addr,
    port: newOutPort.value,
    secret,
    method,
    chainTag: newOutChain.value,
    extras,
  })

  const edit: Edit = Array.isArray(props.document?.outbounds)
    ? { op: 'add', path: ['outbounds', '-'], value: entry }
    : { op: 'set', path: ['outbounds'], value: [entry] }
  addOutModal.value = false
  emit('applyEdits', [edit], `已新建出站「${tag}」`)
}

// ==================== LIFECYCLE ====================
let ro: ResizeObserver | undefined

watch(
  () => props.document,
  async () => {
    await nextTick()
    recomputeWires()
  },
  { deep: true },
)

onMounted(async () => {
  window.addEventListener('keydown', onKeyDown)
  window.addEventListener('resize', recomputeWires)
  await nextTick()
  if (stageEl.value) {
    ro = new ResizeObserver(recomputeWires)
    ro.observe(stageEl.value)
  }
  recomputeWires()
})

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeyDown)
  window.removeEventListener('resize', recomputeWires)
  window.removeEventListener('pointermove', onPointerMove)
  window.removeEventListener('pointerup', onPointerUp)
  ro?.disconnect()
})
</script>

<template>
  <!-- Empty Node: Start From Scratch -->
  <div v-if="!document" class="empty">
    <h3>尚未载入配置</h3>
    <button class="btn-primary" :disabled="busy" @click="emit('initBlank')">
      <Sparkles :size="14" />新建空白配置
    </button>
  </div>

  <!-- Visual Wiring Composer -->
  <div v-else class="composer">
    <div class="toolbar insert-tools" role="group" aria-label="添加配置项">
      <span class="field-label">添加</span>
      <button class="btn btn-sm" :disabled="busy || credentialBusy" aria-label="新建入站" @click="openAddInbound">入站</button>
      <button class="btn btn-sm" :disabled="busy" aria-label="新建出站" @click="openAddOutbound">出站</button>
      <button
        class="btn btn-sm" aria-label="新增全局规则"
        :disabled="busy || !outbounds.length"
        @click="
          openRuleModal({
            editIndex: null,
            inTags: [],
            outTag: outbounds[0]?.tag || '',
            domains: [],
            ips: [],
            users: [],
            network: '',
            position: 'end',
          })
        "
      >
        路由
      </button>
      <ConfigInsert
        :document="document"
        :inbounds="inbounds"
        :busy="busy"
        @apply-edit="emit('applyEdits', [$event], '已更新配置草稿（尚未保存版本）')"
      />
    </div>
    <!-- Helper Status / Click-Connect Banner -->
    <div v-if="dragState?.isClickMode" class="banner ok">
      <span>
        <template v-if="dragState.mode === 'route'">
          正在为入站 <strong>{{ dragState.fromTag }}</strong> 选择目标出站 — 点击右侧任意出站卡片完成连线
        </template>
        <template v-else>
          正在为出站 <strong>{{ dragState.fromTag }}</strong> 选择链式前置出口 — 点击另一张出站卡片完成对接
        </template>
      </span>
      <button class="btn btn-sm" @click="dragState = null">取消 (Esc)</button>
    </div>

    <div v-if="canvasErr" class="banner danger">
      <span>{{ canvasErr }}</span>
      <button class="btn-ghost btn-sm" @click="canvasErr = ''">关闭</button>
    </div>

    <!-- 2-Column Visual Wiring Stage + SVG Overlay -->
    <div ref="stageEl" class="wiring-stage" :class="{ connecting: !!dragState }">
      <!-- Center SVG Wire Layer (Desktop / Tablet) -->
      <svg
        v-if="stageBox.w > 0"
        class="wire-svg"
        :viewBox="`0 0 ${stageBox.w} ${stageBox.h}`"
        aria-hidden="true"
      >
        <defs>
          <marker id="arrow-chain" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--ok)" />
          </marker>
        </defs>

        <!-- Saved Inbound -> Outbound Route Wires -->
        <g
          v-for="w in wires"
          :key="w.id"
          class="wire-group"
          :class="{ active: hoveredRule === w.ruleIndex }"
          @mouseenter="hoveredRule = w.ruleIndex"
          @mouseleave="hoveredRule = null"
          @click="editExistingRule(rules[w.ruleIndex])"
        >
          <!-- Wide invisible hit area -->
          <path :d="w.d" fill="none" stroke="transparent" stroke-width="14" />
          <path
            :d="w.d"
            fill="none"
            :stroke="w.color"
            :stroke-width="hoveredRule === w.ruleIndex ? 3.2 : 2.1"
            :stroke-dasharray="w.conditional ? '6 4' : undefined"
            stroke-linecap="round"
            :opacity="hoveredRule != null && hoveredRule !== w.ruleIndex ? 0.28 : 0.88"
          />
          <!-- Interactive Midpoint Label -->
          <g :transform="`translate(${w.midX}, ${w.midY})`" class="wire-pill">
            <rect :x="-w.pillW / 2" y="-11" :width="w.pillW" height="22" rx="11" class="wire-pill-bg" :stroke="w.color" />
            <text text-anchor="middle" dominant-baseline="central" class="wire-pill-text">{{ w.label }}</text>
          </g>
        </g>

        <!-- Outbound -> Outbound Chain Arcs -->
        <g
          v-for="arc in chainArcs"
          :key="arc.id"
          class="wire-group"
          @mouseenter="hoveredChain = arc.id"
          @mouseleave="hoveredChain = null"
        >
          <path
            :d="arc.d"
            fill="none"
            stroke="var(--ok)"
            :stroke-width="hoveredChain === arc.id ? 3 : 2"
            stroke-dasharray="4 3"
            marker-end="url(#arrow-chain)"
          />
        </g>

        <!-- Live Dragging Wire Preview -->
        <path
          v-if="dragWirePath"
          :d="dragWirePath"
          fill="none"
          :stroke="dragState?.mode === 'chain' ? 'var(--ok)' : 'var(--accent)'"
          stroke-width="2.6"
          stroke-dasharray="6 4"
          stroke-linecap="round"
        />
      </svg>

      <!-- LEFT COLUMN: INBOUNDS -->
      <div class="stage-col">
        <div class="col-head">
          <div class="col-title">
            <span>入站</span>
            <span class="tag accent num">{{ inbounds.length }}</span>
          </div>
        </div>

        <div v-if="!inbounds.length" class="col-empty">暂无入站</div>
        <div v-else class="node-stack">
          <div
            v-for="ib in inbounds"
            :key="`in-${ib.index}`"
            class="io-card"
            :class="{
              highlighted:
                (hoveredRule != null && rules[hoveredRule]?.inboundTags.includes(ib.tag)) ||
                (dragState?.mode === 'route' && dragState.fromTag === ib.tag),
            }"
          >
            <div class="io-top">
              <span class="proto-badge">{{ ib.protocol.toUpperCase() }}</span>
              <strong v-if="ib.tag" class="mono io-tag">{{ ib.tag }}</strong>
              <button v-else class="tag warn" @click="openTagModal('inbounds', ib.index, '')">未命名 · 补标签</button>
              <div class="spacer"></div>
              <button
                v-if="ib.protocol === 'hysteria' && ib.tag"
                class="btn-ghost btn-sm"
                :disabled="busy"
                title="设置端口跳跃与自签证书指纹"
                @click="openMetaModal(ib.tag)"
              >订阅参数</button>
              <button class="btn-ghost btn-sm" :disabled="busy" title="删除入站" @click="deleteInbound(ib)">
                <Trash2 :size="12" style="color: var(--danger)" />
              </button>
            </div>
            <div class="io-meta mono">
              {{ ib.listen }}:{{ ib.port }}
              <span v-if="ib.network !== 'tcp'"> · {{ ib.network.toUpperCase() }}</span>
              <span v-if="ib.security !== 'none'"> · {{ ib.security.toUpperCase() }}</span>
              <span v-if="ib.clients"> · {{ ib.clients }} 用户</span>
            </div>
            <div
              v-if="ib.protocol === 'hysteria' && ib.tag && (inboundMeta?.[ib.tag]?.port_hopping || inboundMeta?.[ib.tag]?.pin_sha256)"
              class="pills"
            >
              <span v-if="inboundMeta?.[ib.tag]?.port_hopping" class="tag accent mono">跳跃 {{ inboundMeta[ib.tag].port_hopping }}</span>
              <span v-if="inboundMeta?.[ib.tag]?.pin_sha256" class="tag">证书固定</span>
            </div>
            <!-- Mobile-friendly route badges -->
            <div v-if="ib.tag" class="io-links">
              <button
                v-for="r in rules.filter((x) => x.inboundTags.includes(ib.tag))"
                :key="r.index"
                class="tag"
                :class="r.domains.length || r.ips.length || r.users.length ? 'accent' : 'ok'"
                @click="editExistingRule(r)"
              >
                #{{ r.index + 1 }} → {{ r.outboundTag || r.balancerTag }}
              </button>
            </div>

            <!-- Right-edge Drag / Click Output Handle -->
            <button
              :ref="(el) => bindEl(inPortEls, ib.tag, el)"
              type="button"
              class="port-handle port-out"
              :class="{ active: dragState?.mode === 'route' && dragState.fromTag === ib.tag }"
              :title="ib.tag ? `拖动或点击连接「${ib.tag}」到出站` : '先设置标签再连线'"
              :aria-label="`连接入站 ${ib.tag || ib.index + 1}`"
              @pointerdown="startPortDrag('route', ib.tag, ib.index, $event)"
            >
              <span class="port-dot"></span>
            </button>
          </div>
        </div>
      </div>

      <!-- RIGHT COLUMN: OUTBOUNDS -->
      <div class="stage-col">
        <div class="col-head">
          <div class="col-title">
            <span>出站</span>
            <span class="tag num">{{ outbounds.length }}</span>
          </div>
        </div>

        <div v-if="!outbounds.length" class="col-empty">暂无出站</div>
        <div v-else class="node-stack">
          <div
            v-for="ob in outbounds"
            :key="`out-${ob.index}`"
            :ref="(el) => bindEl(outCardEls, ob.tag, el)"
            class="io-card io-right"
            :class="{
              highlighted: hoveredRule != null && rules[hoveredRule]?.outboundTag === ob.tag,
              'drop-ready': !!dragState && !(dragState.mode === 'chain' && dragState.fromTag === ob.tag) && !!ob.tag,
              'drop-hover': dragState?.hoverOutTag === ob.tag,
            }"
            @click="onOutboundCardClick(ob)"
          >
            <!-- Left-edge Drop Target Port -->
            <span
              :ref="(el) => bindEl(outPortEls, ob.tag, el)"
              class="port-handle port-in"
              aria-hidden="true"
            >
              <span class="port-dot"></span>
            </span>

            <div class="io-top">
              <span class="proto-badge" :class="ob.protocol === 'blackhole' ? 'danger' : ob.protocol === 'freedom' ? 'ok' : ''">
                {{ ob.protocol.toUpperCase() }}
              </span>
              <strong v-if="ob.tag" class="mono io-tag">{{ ob.tag }}</strong>
              <button v-else class="tag warn" @click.stop="openTagModal('outbounds', ob.index, '')">未命名 · 补标签</button>
              <span v-if="ob.index === 0" class="tag ok"><Star :size="10" />默认</span>
              <div class="spacer"></div>
              <button
                v-if="ob.index > 0 && !dragState?.isClickMode"
                class="btn-ghost btn-sm"
                :disabled="busy"
                title="设为默认出口（移动到 outbounds[0]）"
                @click.stop="promoteDefaultOutbound(ob)"
              >
                设为默认
              </button>
              <button
                v-if="!dragState?.isClickMode"
                class="btn-ghost btn-sm"
                :disabled="busy"
                title="删除出站"
                @click.stop="deleteOutbound(ob)"
              >
                <Trash2 :size="12" style="color: var(--danger)" />
              </button>
              <span
                v-if="dragState?.isClickMode && !(dragState.mode === 'chain' && dragState.fromTag === ob.tag) && ob.tag"
                class="tag accent"
              >
                {{ dragState.mode === 'chain' ? '设为前置 →' : '连线至此 →' }}
              </span>
            </div>

            <div class="io-meta mono">
              <template v-if="ob.endpoint">{{ ob.endpoint }}</template>
              <template v-else-if="ob.protocol === 'freedom'">本地直连出口</template>
              <template v-else-if="ob.protocol === 'blackhole'">丢弃 / 拦截流量</template>
              <template v-else>已配置参数</template>
              <span v-if="ob.security && ob.security !== 'none'"> · {{ ob.security.toUpperCase() }}</span>
            </div>

            <!-- Chain Badge / Controls -->
            <div class="io-links">
              <span v-if="ob.chainTarget" class="tag ok">
                <Link2 :size="11" />链式前置 → {{ ob.chainTarget }}
                <button
                  type="button"
                  style="margin-left: 3px; color: inherit; display: inline-grid; place-items: center"
                  title="解除链式转发"
                  @click.stop="removeOutboundChain(ob)"
                >
                  <Unlink :size="11" />
                </button>
              </span>
            </div>

            <!-- Right-edge Outbound->Outbound Chain Handle -->
            <button
              v-show="!dragState?.isClickMode"
              :ref="(el) => bindEl(chainPortEls, ob.tag, el)"
              type="button"
              class="port-handle port-chain"
              :class="{ active: dragState?.mode === 'chain' && dragState.fromTag === ob.tag }"
              :title="ob.tag ? `拖动或点击为「${ob.tag}」配置链式前置出站 (dialerProxy)` : '先设置标签'"
              :aria-label="`链式转发 ${ob.tag || ob.index + 1}`"
              @click.stop
              @pointerdown.stop="startPortDrag('chain', ob.tag, ob.index, $event)"
            >
              <Link2 :size="11" />
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- Legend Strip -->
    <div class="canvas-legend">
      <span><i style="background: var(--accent)"></i>全部流量连线</span>
      <span><i style="background: var(--up)"></i>条件分流（域名 / IP / 用户）</span>
      <span><i style="background: var(--ok)"></i>出站链式转发 (dialerProxy)</span>
    </div>

    <!-- PRIORITY ROUTING RULES LIST (Drag to Reorder) -->
    <div class="rules-panel">
      <div class="col-head" style="margin-bottom: 10px">
        <div class="col-title">
          <Shuffle :size="15" style="color: var(--accent)" />
          <span>路由匹配优先级</span>
        </div>
      </div>

      <div v-if="!rules.length" class="rules-empty">
        暂无显式路由规则 — 所有流量将直接走默认出口
        <strong class="mono">{{ outbounds[0]?.tag || '首个出站' }}</strong>
      </div>

      <div v-else class="rules-list">
        <div
          v-for="r in rules"
          :key="r.index"
          class="rule-card"
          :class="{
            highlighted: hoveredRule === r.index,
            'drag-over': dragOverRuleIdx === r.index && draggingRuleIdx !== r.index,
          }"
          draggable="true"
          @mouseenter="hoveredRule = r.index"
          @mouseleave="hoveredRule = null"
          @dragstart="draggingRuleIdx = r.index"
          @dragover.prevent="dragOverRuleIdx = r.index"
          @dragleave="dragOverRuleIdx = dragOverRuleIdx === r.index ? null : dragOverRuleIdx"
          @drop.prevent="onRuleDrop(r.index)"
          @dragend="((draggingRuleIdx = null), (dragOverRuleIdx = null))"
        >
          <span class="drag-grip" title="拖动调整优先级"><GripVertical :size="14" /></span>
          <span class="tag num">#{{ r.index + 1 }}</span>

          <div class="rule-flow">
            <span class="tag accent mono">{{ r.inboundTags.length ? r.inboundTags.join(', ') : '全部入站' }}</span>
            <span class="rule-cond">{{ ruleSummary(r) }}</span>
            <ArrowRight :size="13" style="color: var(--muted); flex-shrink: 0" />
            <span class="tag mono" :class="r.outboundTag === 'block' ? 'danger' : 'ok'">
              {{ r.outboundTag || (r.balancerTag ? `均衡:${r.balancerTag}` : '未指定') }}
            </span>
          </div>

          <div class="rule-ops">
            <button
              class="btn-ghost btn-sm"
              :disabled="busy || r.index === 0"
              title="上移优先级"
              aria-label="上移规则"
              @click="moveRule(r.index, r.index - 1)"
            >
              <ArrowUp :size="13" />
            </button>
            <button
              class="btn-ghost btn-sm"
              :disabled="busy || r.index === rules.length - 1"
              title="下移优先级"
              aria-label="下移规则"
              @click="moveRule(r.index, r.index + 1)"
            >
              <ArrowDown :size="13" />
            </button>
            <button class="btn-ghost btn-sm" :disabled="busy" title="编辑规则" @click="editExistingRule(r)">
              <Pencil :size="13" />
            </button>
            <button class="btn-ghost btn-sm" :disabled="busy" title="删除规则" @click="deleteRule(r.index)">
              <Trash2 :size="13" style="color: var(--danger)" />
            </button>
          </div>
        </div>
      </div>

      <div v-if="outbounds.length && rules.length" class="rules-fallback">
        兜底行为：未命中以上规则的流量，自动进入默认出口
        <strong class="mono">{{ outbounds[0].tag || `出站 #1 (${outbounds[0].protocol})` }}</strong>
      </div>
    </div>

    <!-- ==================== RULE WIRING MODAL ==================== -->
    <ModalDrawer
      v-if="ruleModal"
      :title="ruleModal.editIndex != null ? `编辑路由规则 #${ruleModal.editIndex + 1}` : '配置连线分流规则'"
      subtitle="留空域名/IP/用户条件时，将把所选入站的全部流量导向目标出站"
      @close="ruleModal = null"
    >
      <div class="form-grid">
        <div class="field span-2">
          <span class="field-label">来源入站（不选则匹配全部入站）</span>
          <div class="pills">
            <button
              v-for="ib in inbounds.filter((x) => x.tag)"
              :key="ib.tag"
              type="button"
              class="pill mono"
              :class="{ active: ruleModal.inTags.includes(ib.tag) }"
              @click="toggleRuleInbound(ib.tag)"
            >
              {{ ib.tag }}
            </button>
          </div>
        </div>

        <div class="field">
          <label class="field-label" for="wire-out">目标出站</label>
          <select id="wire-out" v-model="ruleModal.outTag" class="select" style="width: 100%">
            <option v-for="ob in outbounds.filter((x) => x.tag)" :key="ob.tag" :value="ob.tag">
              {{ ob.tag }} ({{ ob.protocol }})
            </option>
          </select>
        </div>

        <div class="field">
          <label class="field-label" for="wire-net">传输层（可选）</label>
          <select id="wire-net" v-model="ruleModal.network" class="select" style="width: 100%">
            <option value="">TCP + UDP（全部）</option>
            <option value="tcp">仅 TCP</option>
            <option value="udp">仅 UDP</option>
          </select>
        </div>

        <div class="field span-2">
          <label class="field-label" for="wire-domains">域名条件（可选，逗号或换行分隔）</label>
          <div class="pills" style="margin-bottom: 4px">
            <button
              v-for="p in DOMAIN_PRESETS"
              :key="p"
              type="button"
              class="pill mono"
              style="padding: 2px 8px; font-size: 11.5px"
              @click="appendPreset('domainsText', p)"
            >
              + {{ p }}
            </button>
          </div>
          <textarea
            id="wire-domains"
            v-model="ruleModal.domainsText"
            class="textarea"
            style="min-height: 64px"
            placeholder="留空匹配全部域名；例：geosite:openai, domain:example.com"
          ></textarea>
        </div>

        <div class="field span-2">
          <label class="field-label" for="wire-ips">IP / CIDR 条件（可选）</label>
          <div class="pills" style="margin-bottom: 4px">
            <button
              v-for="p in IP_PRESETS"
              :key="p"
              type="button"
              class="pill mono"
              style="padding: 2px 8px; font-size: 11.5px"
              @click="appendPreset('ipsText', p)"
            >
              + {{ p }}
            </button>
          </div>
          <input
            id="wire-ips"
            v-model="ruleModal.ipsText"
            class="input mono"
            placeholder="留空不限；例：geoip:private, 10.0.0.0/8"
          />
        </div>

        <div class="field span-2">
          <label class="field-label" for="wire-users">用户邮箱条件（可选）</label>
          <div v-if="availableClientEmails.length" class="pills" style="margin-bottom: 4px">
            <button
              v-for="em in availableClientEmails"
              :key="em"
              type="button"
              class="pill mono"
              style="padding: 2px 8px; font-size: 11.5px"
              @click="appendPreset('usersText', em)"
            >
              + {{ em }}
            </button>
          </div>
          <input
            id="wire-users"
            v-model="ruleModal.usersText"
            class="input mono"
            placeholder="留空不限；例：alice@example.com"
          />
        </div>

        <div v-if="ruleModal.editIndex == null" class="field span-2">
          <span class="field-label">插入优先级</span>
          <div class="segmented" style="width: fit-content">
            <button type="button" :class="{ active: ruleModal.position === 'top' }" @click="ruleModal.position = 'top'">
              顶部优先（#1）
            </button>
            <button type="button" :class="{ active: ruleModal.position === 'end' }" @click="ruleModal.position = 'end'">
              末尾追加
            </button>
          </div>
        </div>
      </div>

      <div v-if="ruleModal.err" class="banner danger">{{ ruleModal.err }}</div>

      <template #footer>
        <button
          v-if="ruleModal.editIndex != null"
          class="btn-danger"
          @click="deleteRule(ruleModal.editIndex)"
        >
          删除规则
        </button>
        <div class="spacer"></div>
        <button class="btn" @click="ruleModal = null">取消</button>
        <button class="btn-primary" :disabled="busy" @click="saveRuleModal">
          {{ ruleModal.editIndex != null ? '更新规则' : '生成连线规则' }}
        </button>
      </template>
    </ModalDrawer>

    <ModalDrawer
      v-if="metaTag"
      drawer
      :title="`订阅导出参数 · ${metaTag}`"
      subtitle="仅用于生成客户端订阅，不修改 Xray 配置原文，无需重启核心"
      @close="metaTag = ''"
    >
      <form id="inbound-meta" class="form-grid" @submit.prevent="saveMeta">
        <label class="field">
          <span class="field-label">端口跳跃范围</span>
          <input v-model="metaForm.port_hopping" class="input mono" placeholder="如 26000-32000，留空仅用主端口" />
        </label>
        <label class="field">
          <span class="field-label">跳跃间隔（秒）</span>
          <input v-model.number="metaForm.hop_interval" type="number" min="0" max="3600" class="input num" placeholder="0 表示使用客户端默认" />
        </label>
        <label class="field span-2">
          <span class="field-label">SNI 域名（可选覆盖）</span>
          <input v-model="metaForm.sni" class="input mono" placeholder="如 www.bing.com，留空取入站配置" />
        </label>
        <label class="field span-2">
          <span class="field-label">证书 SHA-256 指纹 (pinSHA256)</span>
          <input v-model="metaForm.pin_sha256" class="input mono" placeholder="64 位十六进制，支持带冒号；Clash / 小火箭证书固定用" />
        </label>
        <label class="check-row span-2">
          <input v-model="metaForm.insecure" type="checkbox" />
          允许自签证书（insecure / skip-cert-verify）
        </label>
        <span class="field-hint span-2">使用自签证书时需开启，建议同时填写上方证书指纹</span>
        <label class="field span-2">
          <span class="field-label">sing-box 公钥指纹（SPKI Base64，可选）</span>
          <input v-model="metaForm.spki_sha256" class="input mono" placeholder="32 字节标准 Base64，仅 sing-box 证书固定需要" />
        </label>
        <label class="field">
          <span class="field-label">客户端上行带宽提示 (Mbps)</span>
          <input v-model.number="metaForm.up_mbps" type="number" min="0" max="100000" class="input num" />
        </label>
        <label class="field">
          <span class="field-label">客户端下行带宽提示 (Mbps)</span>
          <input v-model.number="metaForm.down_mbps" type="number" min="0" max="100000" class="input num" />
        </label>
      </form>
      <div v-if="metaErr" class="banner danger">{{ metaErr }}</div>
      <template #footer>
        <button class="btn-ghost" :disabled="metaSaving" @click="metaForm = {}; metaErr = ''">清空参数</button>
        <div class="spacer"></div>
        <button class="btn" @click="metaTag = ''">取消</button>
        <button class="btn-primary" form="inbound-meta" :disabled="busy || metaSaving">保存参数</button>
      </template>
    </ModalDrawer>

    <!-- ==================== CREATE INBOUND MODAL ==================== -->
    <ModalDrawer
      v-if="addInModal"
      drawer
      title="新建入站"
      subtitle="可选用常用模板自动生成密钥，再按需调整端口与参数"
      @close="addInModal = false"
    >
      <div class="field" style="margin-bottom: 12px">
        <span class="field-label">常用配置模板（点击一键填入并生成随机密钥）</span>
        <div class="preset-grid">
          <button
            v-for="p in INBOUND_PRESETS"
            :key="p.id"
            type="button"
            class="preset-chip"
            :class="{ active: activePreset === p.id }"
            :disabled="presetBusy"
            @click="applyInboundPreset(p)"
          >
            <strong>{{ p.label }}</strong>
            <span>{{ p.desc }}</span>
          </button>
        </div>
      </div>

      <div class="form-grid">
        <div class="field">
          <label class="field-label" for="ci-tag">入站标签 (tag)</label>
          <input id="ci-tag" v-model="newInTag" class="input mono" placeholder="如 vless-hk" />
        </div>
        <div class="field">
          <label class="field-label" for="ci-proto">协议</label>
          <select id="ci-proto" v-model="newInProto" @change="newInNetwork === 'hysteria' && (newInNetwork = 'tcp')" class="select" style="width: 100%">
            <option value="vless">VLESS</option>
            <option value="trojan">Trojan</option>
            <option value="shadowsocks">Shadowsocks</option>
            <option value="hysteria">Hysteria2</option>
            <option value="socks">SOCKS5</option>
            <option value="http">HTTP</option>
          </select>
        </div>
        <div class="field">
          <label class="field-label" for="ci-listen">监听地址</label>
          <input id="ci-listen" v-model="newInListen" class="input mono" />
        </div>
        <div class="field">
          <label class="field-label" for="ci-port">端口</label>
          <input id="ci-port" v-model.number="newInPort" type="number" min="1" max="65535" class="input num" />
        </div>

        <div v-if="inNonLoopback" class="banner warn span-2">
          <span style="display: inline-flex; align-items: center; gap: 6px">
            <AlertTriangle :size="14" />非回环监听（{{ newInListen }}），请确认加密层与防火墙策略。
          </span>
        </div>

        <template v-if="newInProto === 'vless' || newInProto === 'trojan'">
          <div class="field">
            <label class="field-label">传输方式</label>
            <select v-model="newInNetwork" class="select" style="width: 100%">
              <option value="tcp">TCP / RAW</option>
              <option value="ws">WebSocket</option>
              <option value="xhttp">XHTTP</option>
              <option value="grpc">gRPC</option>
            </select>
          </div>
          <div class="field">
            <label class="field-label">安全层</label>
            <select v-model="newInSecurity" class="select" style="width: 100%">
              <option value="none">无（前置反代）</option>
              <option value="tls">TLS</option>
              <option v-if="newInProto === 'vless'" value="reality">REALITY</option>
            </select>
          </div>
          <div v-if="newInNetwork !== 'tcp'" class="field span-2">
            <label class="field-label">{{ newInNetwork === 'grpc' ? 'gRPC ServiceName' : '传输路径 (path)' }}</label>
            <input v-model="newInPath" class="input mono" />
          </div>
          <template v-if="newInSecurity === 'tls'">
            <div class="field">
              <label class="field-label">TLS 证书路径（可选）</label>
              <input v-model="newInCertFile" class="input mono" placeholder="/etc/ssl/certs/fullchain.pem" />
            </div>
            <div class="field">
              <label class="field-label">TLS 私钥路径（可选）</label>
              <input v-model="newInKeyFile" class="input mono" placeholder="/etc/ssl/private/privkey.pem" />
            </div>
          </template>
          <template v-if="newInSecurity === 'reality'">
            <div class="field">
              <label class="field-label">握手目标 (target)</label>
              <input v-model="newInRealityTarget" class="input mono" />
            </div>
            <div class="field">
              <label class="field-label">SNI (serverNames)</label>
              <input v-model="newInRealitySni" class="input mono" />
            </div>
            <div class="field span-2">
              <div class="toolbar">
                <label class="field-label">REALITY X25519 私钥</label>
                <div class="spacer"></div>
                <button type="button" class="btn-ghost btn-sm" :disabled="realityGenBusy" @click="genRealityPair">
                  <Sparkles :size="12" />{{ realityGenBusy ? '生成中…' : '一键生成密钥对' }}
                </button>
              </div>
              <input v-model="newInRealityKey" type="password" autocomplete="off" class="input mono" placeholder="手动填入或一键生成私钥" />
              <span v-if="newInRealityPub" class="field-hint mono">已生成对应公钥：{{ newInRealityPub.slice(0, 14) }}…（导出订阅时自动推导）</span>
            </div>
            <div class="field span-2">
              <label class="field-label">REALITY ShortID（十六进制，可选）</label>
              <input v-model="newInRealitySid" class="input mono" placeholder="如 1a2b3c4d（点上方按钮自动生成）" />
            </div>
          </template>
        </template>

        <template v-if="newInProto === 'hysteria'">
          <label class="field span-2">
            <span class="field-label">TLS 证书路径（可选）</span>
            <input v-model="newInCertFile" class="input mono" placeholder="/var/lib/xray-nexus/certs/hysteria.crt" />
          </label>
          <label class="field span-2">
            <span class="field-label">TLS 私钥路径（可选）</span>
            <input v-model="newInKeyFile" class="input mono" placeholder="/var/lib/xray-nexus/certs/hysteria.key" />
          </label>
          <label class="field span-2">
            <span class="field-label">TLS SNI（可选）</span>
            <input v-model="newInSni" class="input mono" placeholder="如 www.bing.com" />
          </label>
          <label class="field span-2">
            <span class="field-label">伪装反代地址（可选）</span>
            <input v-model="newInMasqUrl" class="input mono" />
          </label>
        </template>

        <template v-if="newInProto === 'vless' || newInProto === 'trojan' || newInProto === 'shadowsocks' || newInProto === 'hysteria'">
          <div v-if="newInProto === 'shadowsocks'" class="field span-2">
            <label class="field-label">加密算法</label>
            <select v-model="newInMethod" class="select" style="width: 100%">
              <option value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm</option>
              <option value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm</option>
              <option value="aes-128-gcm">aes-128-gcm</option>
              <option value="chacha20-ietf-poly1305">chacha20-ietf-poly1305</option>
            </select>
          </div>
          <div class="field span-2">
            <div class="toolbar">
              <label class="field-label" for="ci-secret">
                {{ newInProto === 'vless' ? '初始用户 UUID' : newInProto === 'shadowsocks' ? '密钥' : '初始用户密码' }}
              </label>
              <div class="spacer"></div>
              <button type="button" class="btn-ghost btn-sm" :disabled="credentialBusy" @click="genRandomCredential">随机生成</button>
            </div>
            <input
              id="ci-secret"
              v-model="newInSecret"
              type="password"
              autocomplete="off"
              class="input mono"
              placeholder="手动输入或点击右侧随机生成"
            />
          </div>
          <div v-if="newInProto !== 'shadowsocks'" class="field span-2">
            <label class="field-label">用户邮箱标识（可选，支持按用户分流）</label>
            <input v-model="newInEmail" class="input" placeholder="如 alice@example.com" />
          </div>
        </template>
      </div>

      <div v-if="newInErr" class="banner danger">{{ newInErr }}</div>

      <template #footer>
        <button class="btn" @click="addInModal = false">取消</button>
        <button class="btn-primary" :disabled="busy || presetBusy" @click="submitNewInbound">添加入站</button>
      </template>
    </ModalDrawer>

    <!-- ==================== CREATE OUTBOUND MODAL ==================== -->
    <ModalDrawer
      v-if="addOutModal"
      drawer
      title="新建出站"
      subtitle="支持直连、拦截、手动配置或直接导入 ss:// / vless:// / vmess:// / trojan:// 链接"
      @close="addOutModal = false"
    >
      <div class="field import-box">
        <label class="field-label" for="co-link">从分享链接导入（粘贴自动解析）</label>
        <div class="toolbar" style="gap: 6px">
          <input
            id="co-link"
            v-model="newOutLink"
            type="password"
            autocomplete="off"
            class="input mono"
            style="flex: 1"
            placeholder="ss://... 或 vless:// / vmess:// / trojan:// / socks://"
            @paste="onOutboundLinkPaste"
            @keyup.enter="importOutboundLink()"
          />
          <button type="button" class="btn btn-sm" @click="importOutboundLink()">解析填入</button>
        </div>
        <div v-if="newOutLinkInfo.length" class="pills" style="margin-top: 4px">
          <span class="tag ok">已解析链接</span>
          <span v-for="(item, idx) in newOutLinkInfo" :key="idx" class="tag mono">{{ item }}</span>
          <button type="button" class="btn-ghost btn-sm" @click="clearImportedOutboundExtras">清除传输参数</button>
        </div>
        <div v-for="(w, idx) in newOutLinkWarns" :key="idx" class="banner warn" style="margin-top: 4px">
          <span>{{ w }}</span>
        </div>
      </div>

      <div class="form-grid">
        <div class="field">
          <label class="field-label" for="co-tag">出站标签 (tag)</label>
          <input id="co-tag" v-model="newOutTag" class="input mono" placeholder="如 jp-relay / direct" />
        </div>
        <div class="field">
          <label class="field-label" for="co-proto">协议</label>
          <select id="co-proto" v-model="newOutProto" class="select" style="width: 100%" @change="onOutboundProtoChange">
            <option value="freedom">freedom（直连）</option>
            <option value="blackhole">blackhole（拦截）</option>
            <option value="shadowsocks">Shadowsocks（中转/落地）</option>
            <option value="vless">VLESS（中转/落地）</option>
            <option value="vmess">VMess（中转/落地）</option>
            <option value="trojan">Trojan（中转/落地）</option>
            <option value="socks">SOCKS5 上游</option>
            <option value="http">HTTP 上游</option>
          </select>
        </div>

        <template v-if="['vless', 'vmess', 'trojan', 'shadowsocks', 'socks', 'http'].includes(newOutProto)">
          <div class="field">
            <label class="field-label" for="co-addr">上游地址</label>
            <input id="co-addr" v-model="newOutAddr" class="input mono" placeholder="relay.example.com" />
          </div>
          <div class="field">
            <label class="field-label" for="co-port">上游端口</label>
            <input id="co-port" v-model.number="newOutPort" type="number" min="1" max="65535" class="input num" />
          </div>
          <div v-if="newOutProto === 'shadowsocks'" class="field span-2">
            <label class="field-label">加密算法</label>
            <select v-model="newOutMethod" class="select" style="width: 100%">
              <option v-for="m in ssMethodOptions" :key="m" :value="m">{{ m }}</option>
            </select>
          </div>
          <div v-if="['vless', 'vmess', 'trojan', 'shadowsocks'].includes(newOutProto)" class="field span-2">
            <label class="field-label" for="co-secret">
              {{ newOutProto === 'vless' || newOutProto === 'vmess' ? '用户 UUID' : '密码 / 密钥' }}
            </label>
            <input id="co-secret" v-model="newOutSecret" type="password" autocomplete="off" class="input mono" placeholder="手动填入或通过上方链接自动导入" />
          </div>
        </template>

        <div v-if="outbounds.filter((o) => o.tag).length" class="field span-2">
          <label class="field-label" for="co-chain">链式前置出站（dialerProxy，可选）</label>
          <select id="co-chain" v-model="newOutChain" class="select" style="width: 100%">
            <option value="">不串联（直接拨号）</option>
            <option v-for="o in outbounds.filter((x) => x.tag)" :key="o.tag" :value="o.tag">
              经由 {{ o.tag }} ({{ o.protocol }})
            </option>
          </select>
        </div>
      </div>

      <div v-if="newOutErr" class="banner danger">{{ newOutErr }}</div>

      <template #footer>
        <button class="btn" @click="addOutModal = false">取消</button>
        <button class="btn-primary" :disabled="busy" @click="submitNewOutbound">添加出站</button>
      </template>
    </ModalDrawer>

    <!-- ==================== QUICK TAG MODAL ==================== -->
    <ModalDrawer v-if="tagModal" title="补全标签 (tag)" subtitle="路由连线需要唯一标签标识" @close="tagModal = undefined">
      <div class="field">
        <label class="field-label">标签名</label>
        <input v-model="tagModal.value" class="input mono" placeholder="如 vless-in 或 direct" @keyup.enter="saveTagModal" />
      </div>
      <template #footer>
        <button class="btn" @click="tagModal = undefined">取消</button>
        <button class="btn-primary" @click="saveTagModal">保存标签</button>
      </template>
    </ModalDrawer>
  </div>
</template>

<style scoped>
.insert-tools { gap: 6px; }
@media (max-width: 540px) {
  .insert-tools { gap: 4px; }
  .insert-tools :deep(.btn) { flex: 1; padding-inline: 4px; }
}

.composer {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

.wiring-stage {
  position: relative;
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  column-gap: 128px;
  row-gap: 16px;
  padding: 18px 46px 18px 18px;
  border-radius: 14px;
  background:
    radial-gradient(circle at 1px 1px, var(--border) 1px, transparent 0) 0 0 / 20px 20px,
    var(--surface-2);
  border: 1px solid var(--border);
  user-select: none;
}

.wire-svg {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
  overflow: visible;
  z-index: 2;
}

.wire-group {
  pointer-events: auto;
  cursor: pointer;
}

.wire-pill-bg {
  fill: var(--surface);
  stroke-width: 1.3;
  filter: drop-shadow(0 1px 3px rgba(15, 23, 42, 0.08));
}

.wire-pill-text {
  font-size: 10.5px;
  font-weight: 600;
  fill: var(--ink);
  font-family: var(--font-sans);
}

.stage-col {
  position: relative;
  z-index: 3;
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}

.col-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.col-title {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 13.5px;
  font-weight: 700;
}

.col-empty {
  padding: 26px 14px;
  border-radius: 12px;
  border: 1.5px dashed var(--border-strong);
  background: var(--surface);
  text-align: center;
  color: var(--muted);
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
}

.col-empty p {
  margin: 0;
  font-size: 12.5px;
}

.node-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.io-card {
  position: relative;
  padding: 12px 14px;
  border-radius: 12px;
  background: var(--surface);
  border: 1.5px solid var(--border);
  box-shadow: var(--shadow-xs);
  display: flex;
  flex-direction: column;
  gap: 6px;
  transition: border-color 0.14s ease, box-shadow 0.14s ease, background 0.14s ease;
}

.io-card.highlighted {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-soft);
}

.io-right.drop-ready {
  border-style: dashed;
  border-color: var(--accent-border);
  cursor: pointer;
}

.io-right.drop-hover,
.io-right.drop-ready:hover {
  border-style: solid;
  border-color: var(--accent);
  box-shadow: 0 0 0 4px var(--accent-soft);
}

.io-top {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex-wrap: wrap;
}

.io-tag {
  font-size: 13.5px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.proto-badge {
  padding: 2px 6px;
  border-radius: 6px;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.02em;
  background: var(--accent-soft);
  color: var(--accent);
  flex-shrink: 0;
}

.proto-badge.ok {
  background: var(--ok-soft);
  color: var(--ok);
}

.proto-badge.danger {
  background: var(--danger-soft);
  color: var(--danger);
}

.io-meta {
  font-size: 12px;
  color: var(--muted);
  overflow-wrap: anywhere;
}

.io-links {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}

.io-links:empty {
  display: none;
}

/* Connection Port Handles */
.port-handle {
  position: absolute;
  top: 50%;
  transform: translateY(-50%);
  width: 24px;
  height: 24px;
  border-radius: 999px;
  display: grid;
  place-items: center;
  background: var(--surface);
  border: 1.5px solid var(--border-strong);
  box-shadow: var(--shadow-xs);
  z-index: 4;
  transition: transform 0.12s ease, border-color 0.12s ease, background 0.12s ease;
}

.port-out {
  right: -12px;
  cursor: crosshair;
  touch-action: none;
}

.port-out:hover,
.port-out.active {
  border-color: var(--accent);
  background: var(--accent-soft);
  transform: translateY(-50%) scale(1.12);
}

.port-in {
  left: -12px;
  pointer-events: none;
}

.port-chain {
  right: -12px;
  color: var(--ok);
  cursor: crosshair;
  touch-action: none;
}

.port-chain:hover,
.port-chain.active {
  border-color: var(--ok);
  background: var(--ok-soft);
  transform: translateY(-50%) scale(1.12);
}

.port-dot {
  width: 8px;
  height: 8px;
  border-radius: 999px;
  background: var(--accent);
}

.port-in .port-dot {
  background: var(--muted);
}

.canvas-legend {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 12px;
  color: var(--muted);
}

.canvas-legend > span {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.canvas-legend i {
  width: 10px;
  height: 3px;
  border-radius: 99px;
  display: inline-block;
}

/* Priority Routing Rules List */
.rules-panel {
  padding: 14px 16px;
  border-radius: 12px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  min-width: 0;
}

.rules-empty {
  padding: 12px 0;
  font-size: 12.5px;
  color: var(--muted);
}

.rules-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.rule-card {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
  border-radius: 10px;
  background: var(--surface);
  border: 1px solid var(--border);
  transition: border-color 0.12s ease, box-shadow 0.12s ease;
  flex-wrap: wrap;
}

.rule-card.highlighted {
  border-color: var(--accent);
}

.rule-card.drag-over {
  border-top: 2.5px solid var(--accent);
}

.drag-grip {
  color: var(--muted);
  cursor: grab;
  display: inline-grid;
  place-items: center;
}

.rule-flow {
  display: flex;
  align-items: center;
  gap: 7px;
  flex: 1;
  min-width: 0;
  flex-wrap: wrap;
}

.rule-cond {
  font-size: 12.5px;
  color: var(--ink-2);
  overflow-wrap: anywhere;
}

.rule-ops {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  margin-left: auto;
}

.rules-fallback {
  margin-top: 10px;
  padding-top: 9px;
  border-top: 1px solid var(--border);
  font-size: 12px;
  color: var(--muted);
}

.preset-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
  gap: 8px;
}

.preset-chip {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  padding: 8px 10px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--ink);
  text-align: left;
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease;
}
.preset-chip strong {
  font-size: 12.5px;
  font-weight: 600;
}
.preset-chip span {
  font-size: 11px;
  color: var(--muted);
}
.preset-chip:hover:not(:disabled) {
  border-color: var(--accent);
}
.preset-chip.active {
  border-color: var(--accent);
  background: color-mix(in srgb, var(--accent) 10%, var(--surface));
}
.preset-chip:disabled {
  opacity: 0.6;
  cursor: progress;
}

.import-box {
  margin-bottom: 12px;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--surface-2);
  border: 1px solid var(--border);
}

@media (max-width: 720px) {
  .wiring-stage {
    grid-template-columns: minmax(0, 1fr);
    padding: 14px;
    column-gap: 0;
  }
  .wire-svg,
  .port-in {
    display: none;
  }
  .port-out,
  .port-chain {
    right: 10px;
    top: auto;
    bottom: 10px;
    transform: none;
  }
  .port-out:hover,
  .port-chain:hover {
    transform: scale(1.08);
  }
  .rule-ops {
    flex-basis: 100%;
    justify-content: flex-end;
    padding-top: 4px;
    border-top: 1px dashed var(--border);
  }
}
</style>
