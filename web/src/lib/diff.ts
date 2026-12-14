import { isSecretKey, isUnsafeNumber } from './api'

export interface DiffEntry {
  kind: 'add' | 'change' | 'remove'
  label: string
  risk: boolean
  unsafe: boolean
}

const KNOWN_SEGMENTS: Record<string, string> = {
  log: '日志',
  loglevel: '日志级别',
  access: '访问日志',
  error: '错误日志',
  inbounds: '入站',
  outbounds: '出站',
  routing: '路由',
  rules: '规则',
  balancers: '均衡器',
  domainStrategy: '域名策略',
  dns: 'DNS',
  servers: '服务器',
  hosts: '静态解析',
  policy: '策略',
  tag: '标签',
  listen: '监听地址',
  port: '端口',
  protocol: '协议',
  settings: '协议设置',
  clients: '用户列表',
  accounts: '账号列表',
  auth: '认证方式',
  decryption: '解密方式',
  encryption: '加密方式',
  flow: '流控',
  email: '邮箱',
  level: '等级',
  alterId: 'alterId',
  fallbacks: '回落',
  dest: '目标',
  xver: 'PROXY 协议',
  sniffing: '嗅探',
  enabled: '启用',
  destOverride: '目标覆盖',
  streamSettings: '传输设置',
  network: '传输方式',
  security: '安全层',
  tlsSettings: 'TLS 设置',
  realitySettings: 'REALITY 设置',
  serverNames: 'SNI 列表',
  target: '握手目标',
  fingerprint: '指纹',
  vnext: '服务器组',
  users: '用户',
  address: '地址',
  method: '加密算法',
  outboundTag: '出口标签',
  inboundTag: '入站标签',
  balancerTag: '均衡组',
  selector: '选择器',
  fallbackTag: '回退出口',
  domain: '域名条件',
  ip: 'IP 条件',
  user: '用户条件',
  type: '类型',
  sockopt: '套接字选项',
  dialerProxy: '链式前置出站',
  proxySettings: '代理链设置',
  mux: '多路复用',
  concurrency: '并发数',
}

const RISK_RE = /^(port|listen|protocol|streamSettings|network|security|tlsSettings|realitySettings|inbounds|outbounds|routing|rules|dns|clients|accounts|vnext|servers|address|outboundTag|inboundTag|balancerTag|dialerProxy|proxySettings|fallbacks|dest)$/

function formatPath(path: string[]): string {
  return path
    .map((seg) => {
      if (/^\d+$/.test(seg)) return `第 ${Number(seg) + 1} 项`
      if (isSecretKey(seg)) return '私密字段'
      return KNOWN_SEGMENTS[seg] || '未知字段'
    })
    .join(' · ')
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function hasUnsafeDeep(v: unknown): boolean {
  if (isUnsafeNumber(v)) return true
  if (Array.isArray(v)) return v.some(hasUnsafeDeep)
  if (isPlainObject(v)) return Object.values(v).some(hasUnsafeDeep)
  return false
}

// Structural diff that NEVER exposes field values or unallowlisted keys.
export function diffEntries(base: unknown, next: unknown, path: string[] = []): DiffEntry[] {
  if (Object.is(base, next)) return []
  const risk = path.some((seg) => RISK_RE.test(seg))
  if (base === undefined) {
    return [{ kind: 'add', label: formatPath(path) || '根节点', risk, unsafe: hasUnsafeDeep(next) }]
  }
  if (next === undefined) {
    return [{ kind: 'remove', label: formatPath(path) || '根节点', risk, unsafe: hasUnsafeDeep(base) }]
  }
  if (Array.isArray(base) && Array.isArray(next)) {
    const out: DiffEntry[] = []
    const len = Math.max(base.length, next.length)
    for (let i = 0; i < len; i++) {
      out.push(...diffEntries(base[i], next[i], [...path, String(i)]))
    }
    return out
  }
  if (isPlainObject(base) && isPlainObject(next)) {
    const keys = new Set([...Object.keys(base), ...Object.keys(next)])
    const out: DiffEntry[] = []
    for (const k of keys) {
      out.push(...diffEntries(base[k], next[k], [...path, k]))
    }
    return out
  }
  return [
    {
      kind: 'change',
      label: formatPath(path) || '根节点',
      risk,
      unsafe: hasUnsafeDeep(base) || hasUnsafeDeep(next),
    },
  ]
}

export function diffSummary(entries: DiffEntry[]): string {
  const add = entries.filter((e) => e.kind === 'add').length
  const change = entries.filter((e) => e.kind === 'change').length
  const remove = entries.filter((e) => e.kind === 'remove').length
  return `新增 ${add} · 修改 ${change} · 删除 ${remove}`
}
