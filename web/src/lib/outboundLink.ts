export type OutboundProtocol =
  | 'freedom'
  | 'blackhole'
  | 'shadowsocks'
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'socks'
  | 'http'

export interface ParsedOutboundLink {
  protocol: Exclude<OutboundProtocol, 'freedom' | 'blackhole'>
  tag: string
  address: string
  port: number
  secret: string
  method?: string
  flow?: string
  encryption?: string
  vmessSecurity?: string
  alterId?: number
  username?: string
  streamSettings?: Record<string, unknown>
  summary: string[]
  warnings: string[]
}

function decodeBase64(input: string): string {
  const normalized = input.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '')
  if (!normalized) throw new Error('Base64 内容为空')
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
  const bin = atob(padded)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
  return new TextDecoder().decode(bytes)
}

function safeDecodeURIComponent(s: string): string {
  try {
    return decodeURIComponent(s)
  } catch {
    return s
  }
}

function cleanTag(raw: string, fallback: string): string {
  const cleaned = safeDecodeURIComponent(raw)
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim()
    .slice(0, 48)
  return cleaned || fallback
}

function parseHostPort(authority: string): { address: string; port: number } {
  const trimmed = authority.trim()
  if (!trimmed) throw new Error('缺少服务器地址和端口')
  let host = ''
  let portStr = ''
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']')
    if (end < 0) throw new Error('IPv6 地址格式无效')
    host = trimmed.slice(1, end)
    const rest = trimmed.slice(end + 1)
    if (!rest.startsWith(':')) throw new Error('缺少端口号')
    portStr = rest.slice(1)
  } else {
    const colon = trimmed.lastIndexOf(':')
    if (colon <= 0) throw new Error('缺少端口号')
    host = trimmed.slice(0, colon)
    portStr = trimmed.slice(colon + 1)
  }
  const port = Number(portStr)
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('服务器地址或端口无效（端口需在 1–65535）')
  }
  return { address: host, port }
}

function splitUrlParts(rest: string): { body: string; query: URLSearchParams; fragment: string } {
  let body = rest
  let fragment = ''
  const hashIdx = body.indexOf('#')
  if (hashIdx >= 0) {
    fragment = body.slice(hashIdx + 1)
    body = body.slice(0, hashIdx)
  }
  let queryStr = ''
  const qIdx = body.indexOf('?')
  if (qIdx >= 0) {
    queryStr = body.slice(qIdx + 1)
    body = body.slice(0, qIdx)
  }
  return { body: body.replace(/\/+$/, ''), query: new URLSearchParams(queryStr), fragment }
}

function buildStreamFromQuery(
  query: URLSearchParams,
  defaultSecurity: 'none' | 'tls' = 'none',
): { streamSettings?: Record<string, unknown>; summary: string[]; warnings: string[] } {
  const summary: string[] = []
  const warnings: string[] = []
  let network = (query.get('type') || query.get('net') || 'tcp').trim().toLowerCase()
  if (network === 'splithttp') network = 'xhttp'
  if (network === 'raw') network = 'tcp'

  const securityRaw = (query.get('security') || defaultSecurity).trim().toLowerCase()
  const security = securityRaw === 'xtls' ? 'tls' : securityRaw || defaultSecurity

  const stream: Record<string, unknown> = {}
  if (network && network !== 'tcp') stream.network = network
  else if (security !== 'none') stream.network = 'tcp'

  if (network === 'ws') {
    const ws: Record<string, unknown> = { path: query.get('path') || '/' }
    const host = query.get('host')?.trim()
    if (host) ws.host = host
    stream.wsSettings = ws
    summary.push(`ws${ws.path && ws.path !== '/' ? ` (${ws.path})` : ''}`)
  } else if (network === 'grpc') {
    const serviceName = query.get('serviceName') || query.get('path') || ''
    const grpc: Record<string, unknown> = { serviceName }
    if (query.get('mode') === 'multi') grpc.multiMode = true
    stream.grpcSettings = grpc
    summary.push(`grpc${serviceName ? ` (${serviceName})` : ''}`)
  } else if (network === 'xhttp') {
    const xhttp: Record<string, unknown> = { path: query.get('path') || '/' }
    const host = query.get('host')?.trim()
    const mode = query.get('mode')?.trim()
    if (host) xhttp.host = host
    if (mode) xhttp.mode = mode
    const extraRaw = query.get('extra')?.trim()
    if (extraRaw) {
      try {
        const parsed = JSON.parse(extraRaw)
        if (parsed && typeof parsed === 'object') xhttp.extra = parsed
      } catch {
        warnings.push('链接中的 xhttp extra 参数不是有效 JSON，已忽略')
      }
    }
    stream.xhttpSettings = xhttp
    summary.push(`xhttp${mode ? `/${mode}` : ''}`)
  } else if (network && network !== 'tcp') {
    warnings.push(`传输方式「${network}」已按原样写入 network，请检查是否需要补充传输配置`)
    summary.push(network)
  } else {
    summary.push('tcp')
  }

  if (security === 'tls') {
    stream.security = 'tls'
    const tls: Record<string, unknown> = {}
    const sni = (query.get('sni') || query.get('peer') || '').trim()
    const fp = (query.get('fp') || '').trim()
    const alpn = (query.get('alpn') || '')
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean)
    const insecure = query.get('allowInsecure') === '1' || query.get('insecure') === '1'
    if (sni) tls.serverName = sni
    if (fp) tls.fingerprint = fp
    if (alpn.length) tls.alpn = alpn
    if (insecure) tls.allowInsecure = true
    if (Object.keys(tls).length) stream.tlsSettings = tls
    summary.push(`tls${sni ? ` · SNI ${sni}` : ''}`)
  } else if (security === 'reality') {
    stream.security = 'reality'
    const sni = (query.get('sni') || '').trim()
    const fp = (query.get('fp') || 'chrome').trim()
    const pbk = (query.get('pbk') || '').trim()
    const sid = (query.get('sid') || '').trim()
    const spx = (query.get('spx') || '').trim()
    const pqv = (query.get('pqv') || '').trim()
    const reality: Record<string, unknown> = {
      serverName: sni,
      fingerprint: fp,
      publicKey: pbk,
      shortId: sid,
    }
    if (spx) reality.spiderX = spx
    if (pqv) reality.mldsa65Verify = pqv
    stream.realitySettings = reality
    if (!pbk) warnings.push('REALITY 链接缺少公钥 (pbk)，保存前请在 JSON 中补全')
    summary.push(`reality${sni ? ` · SNI ${sni}` : ''}`)
  } else if (security !== 'none') {
    stream.security = security
    summary.push(security)
  }

  const hasStream = Object.keys(stream).length > 0 && !(Object.keys(stream).length === 1 && stream.network === 'tcp')
  return { streamSettings: hasStream ? stream : undefined, summary, warnings }
}

function parseShadowsocks(rest: string): ParsedOutboundLink {
  const { body, query, fragment } = splitUrlParts(rest)
  if (!body) throw new Error('Shadowsocks 链接内容为空')

  let method = ''
  let password = ''
  let address = ''
  let port = 0

  const atIdx = body.lastIndexOf('@')
  if (atIdx >= 0) {
    // SIP002: ss://userinfo@host:port
    const userInfoRaw = body.slice(0, atIdx)
    const hostPort = parseHostPort(body.slice(atIdx + 1))
    address = hostPort.address
    port = hostPort.port

    const decodedUri = safeDecodeURIComponent(userInfoRaw)
    let pair = decodedUri
    if (!decodedUri.includes(':')) {
      pair = decodeBase64(decodedUri)
    }
    const colon = pair.indexOf(':')
    if (colon <= 0) throw new Error('Shadowsocks 链接缺少加密算法或密钥')
    method = pair.slice(0, colon).trim()
    password = pair.slice(colon + 1)
  } else {
    // Legacy: ss://BASE64(method:password@host:port)
    const decoded = decodeBase64(safeDecodeURIComponent(body))
    const decodedAt = decoded.lastIndexOf('@')
    if (decodedAt <= 0) throw new Error('无法解析 Shadowsocks 链接结构')
    const cred = decoded.slice(0, decodedAt)
    const hostPort = parseHostPort(decoded.slice(decodedAt + 1))
    address = hostPort.address
    port = hostPort.port
    const colon = cred.indexOf(':')
    if (colon <= 0) throw new Error('Shadowsocks 链接缺少加密算法或密钥')
    method = cred.slice(0, colon).trim()
    password = cred.slice(colon + 1)
  }

  if (!method || !password) throw new Error('Shadowsocks 加密算法或密钥为空')
  const warnings: string[] = []
  const plugin = query.get('plugin')?.trim()
  if (plugin) warnings.push(`链接包含 SIP002 插件（${plugin.split(';')[0]}），Xray 原生出站未自动转换插件参数`)

  return {
    protocol: 'shadowsocks',
    tag: cleanTag(fragment, `ss-${address}`),
    address,
    port,
    method,
    secret: password,
    summary: [`shadowsocks · ${method}`],
    warnings,
  }
}

function parseVless(rest: string): ParsedOutboundLink {
  const { body, query, fragment } = splitUrlParts(rest)
  const atIdx = body.lastIndexOf('@')
  if (atIdx <= 0) throw new Error('VLESS 链接缺少 UUID 或服务器地址')
  const uuid = safeDecodeURIComponent(body.slice(0, atIdx)).trim()
  if (!uuid) throw new Error('VLESS UUID 为空')
  const { address, port } = parseHostPort(body.slice(atIdx + 1))
  const flow = (query.get('flow') || '').trim()
  const encryption = (query.get('encryption') || 'none').trim() || 'none'
  const { streamSettings, summary, warnings } = buildStreamFromQuery(query, 'none')
  if (flow) summary.unshift(flow)

  return {
    protocol: 'vless',
    tag: cleanTag(fragment, `vless-${address}`),
    address,
    port,
    secret: uuid,
    flow: flow || undefined,
    encryption,
    streamSettings,
    summary,
    warnings,
  }
}

function parseTrojan(rest: string): ParsedOutboundLink {
  const { body, query, fragment } = splitUrlParts(rest)
  const atIdx = body.lastIndexOf('@')
  if (atIdx <= 0) throw new Error('Trojan 链接缺少密码或服务器地址')
  const password = safeDecodeURIComponent(body.slice(0, atIdx))
  if (!password) throw new Error('Trojan 密码为空')
  const { address, port } = parseHostPort(body.slice(atIdx + 1))
  const { streamSettings, summary, warnings } = buildStreamFromQuery(query, 'tls')

  return {
    protocol: 'trojan',
    tag: cleanTag(fragment, `trojan-${address}`),
    address,
    port,
    secret: password,
    streamSettings,
    summary,
    warnings,
  }
}

function parseVmess(rest: string): ParsedOutboundLink {
  const { body, fragment } = splitUrlParts(rest)
  if (!body) throw new Error('VMess 链接内容为空')
  let obj: Record<string, unknown>
  try {
    obj = JSON.parse(decodeBase64(body)) as Record<string, unknown>
  } catch {
    throw new Error('VMess Base64 JSON 解析失败')
  }
  const address = String(obj.add || '').trim()
  const port = Number(obj.port)
  const uuid = String(obj.id || '').trim()
  if (!address || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('VMess 服务器地址或端口无效')
  }
  if (!uuid) throw new Error('VMess UUID 为空')

  const alterId = Number(obj.aid || 0)
  const vmessSecurity = String(obj.scy || 'auto').trim() || 'auto'
  const q = new URLSearchParams()
  if (obj.net) q.set('type', String(obj.net))
  if (obj.tls) q.set('security', String(obj.tls))
  if (obj.sni) q.set('sni', String(obj.sni))
  if (obj.fp) q.set('fp', String(obj.fp))
  if (obj.alpn) q.set('alpn', String(obj.alpn))
  if (obj.host) q.set('host', String(obj.host))
  if (obj.path) q.set('path', String(obj.path))
  if (obj.type === 'multi') q.set('mode', 'multi')
  if (String(obj.net || '').toLowerCase() === 'grpc' && obj.path) q.set('serviceName', String(obj.path))

  const { streamSettings, summary, warnings } = buildStreamFromQuery(q, 'none')
  const nameRaw = String(obj.ps || fragment || '').trim()

  return {
    protocol: 'vmess',
    tag: cleanTag(nameRaw, `vmess-${address}`),
    address,
    port,
    secret: uuid,
    vmessSecurity,
    alterId: Number.isInteger(alterId) && alterId > 0 ? alterId : undefined,
    streamSettings,
    summary: [`vmess (${vmessSecurity})`, ...summary],
    warnings,
  }
}

function parseSocksOrHttp(protocol: 'socks' | 'http', rest: string): ParsedOutboundLink {
  const { body, fragment } = splitUrlParts(rest)
  if (!body) throw new Error(`${protocol.toUpperCase()} 链接内容为空`)
  let username = ''
  let password = ''
  let hostPart = body
  const atIdx = body.lastIndexOf('@')
  if (atIdx >= 0) {
    hostPart = body.slice(atIdx + 1)
    let auth = safeDecodeURIComponent(body.slice(0, atIdx))
    if (!auth.includes(':') && protocol === 'socks') {
      try {
        const decoded = decodeBase64(auth)
        if (decoded.includes(':')) auth = decoded
      } catch {
        // treat as username only
      }
    }
    const colon = auth.indexOf(':')
    if (colon >= 0) {
      username = auth.slice(0, colon)
      password = auth.slice(colon + 1)
    } else {
      username = auth
    }
  }
  const { address, port } = parseHostPort(hostPart)
  return {
    protocol,
    tag: cleanTag(fragment, `${protocol}-${address}`),
    address,
    port,
    username: username || undefined,
    secret: password,
    summary: [username ? `${protocol} (含鉴权)` : protocol],
    warnings: [],
  }
}

export function parseOutboundLink(input: string): ParsedOutboundLink {
  const raw = input.trim()
  if (!raw) throw new Error('请粘贴分享链接')
  const schemeIdx = raw.indexOf('://')
  if (schemeIdx <= 0) throw new Error('链接格式无效，需以 ss://、vless://、vmess://、trojan://、socks:// 或 http:// 开头')
  const scheme = raw.slice(0, schemeIdx).toLowerCase()
  const rest = raw.slice(schemeIdx + 3)

  switch (scheme) {
    case 'ss':
      return parseShadowsocks(rest)
    case 'vless':
      return parseVless(rest)
    case 'trojan':
      return parseTrojan(rest)
    case 'vmess':
      return parseVmess(rest)
    case 'socks':
    case 'socks5':
      return parseSocksOrHttp('socks', rest)
    case 'http':
    case 'https':
      return parseSocksOrHttp('http', rest)
    default:
      throw new Error(`暂不支持「${scheme}://」协议链接（支持 ss / vless / vmess / trojan / socks / http）`)
  }
}

export function uniqueTag(base: string, existing: Set<string>): string {
  const clean = base.trim() || 'outbound'
  if (!existing.has(clean)) return clean
  for (let i = 2; i < 1000; i++) {
    const candidate = `${clean}-${i}`
    if (!existing.has(candidate)) return candidate
  }
  return `${clean}-${Date.now().toString(36)}`
}

export function buildOutboundEntry(opts: {
  tag: string
  protocol: OutboundProtocol
  address: string
  port: number
  secret: string
  method: string
  chainTag: string
  extras?: Partial<ParsedOutboundLink>
}): Record<string, unknown> {
  const { tag, protocol, address, port, secret, method, chainTag, extras } = opts
  let settings: Record<string, unknown> = {}

  if (protocol === 'vless') {
    const user: Record<string, unknown> = { id: secret, encryption: extras?.encryption || 'none' }
    if (extras?.flow) user.flow = extras.flow
    settings = { vnext: [{ address, port, users: [user] }] }
  } else if (protocol === 'vmess') {
    const user: Record<string, unknown> = { id: secret, security: extras?.vmessSecurity || 'auto' }
    if (extras?.alterId) user.alterId = extras.alterId
    settings = { vnext: [{ address, port, users: [user] }] }
  } else if (protocol === 'trojan') {
    settings = { servers: [{ address, port, password: secret }] }
  } else if (protocol === 'shadowsocks') {
    settings = { servers: [{ address, port, method, password: secret }] }
  } else if (protocol === 'socks' || protocol === 'http') {
    const server: Record<string, unknown> = { address, port }
    if (extras?.username) server.users = [{ user: extras.username, pass: secret }]
    settings = { servers: [server] }
  }

  const entry: Record<string, unknown> = { tag, protocol, settings }

  const baseStream = extras?.streamSettings
    ? (JSON.parse(JSON.stringify(extras.streamSettings)) as Record<string, unknown>)
    : undefined
  if (chainTag) {
    const stream = baseStream || {}
    const sockopt =
      stream.sockopt && typeof stream.sockopt === 'object' ? { ...(stream.sockopt as Record<string, unknown>) } : {}
    sockopt.dialerProxy = chainTag
    stream.sockopt = sockopt
    entry.streamSettings = stream
  } else if (baseStream && Object.keys(baseStream).length > 0) {
    entry.streamSettings = baseStream
  }

  return entry
}
