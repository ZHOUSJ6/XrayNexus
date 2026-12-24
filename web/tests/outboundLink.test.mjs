import test from 'node:test'
import assert from 'node:assert/strict'
import { buildOutboundEntry, parseOutboundLink, uniqueTag } from '../src/lib/outboundLink.ts'

test('parses SIP002 base64 ss:// link', () => {
  const userinfo = Buffer.from('aes-256-gcm:my-secret-pass', 'utf8').toString('base64')
  const parsed = parseOutboundLink(`ss://${userinfo}@hk.example.com:8388#HK%20Node`)
  assert.equal(parsed.protocol, 'shadowsocks')
  assert.equal(parsed.tag, 'HK Node')
  assert.equal(parsed.address, 'hk.example.com')
  assert.equal(parsed.port, 8388)
  assert.equal(parsed.method, 'aes-256-gcm')
  assert.equal(parsed.secret, 'my-secret-pass')
  assert.deepEqual(parsed.warnings, [])
})

test('parses SS-2022 plain and multi-user colon key with IPv6', () => {
  const parsed = parseOutboundLink(
    'ss://2022-blake3-aes-256-gcm:serverKey%3D:userKey%3D@[2001:db8::1]:9443/?plugin=obfs-local%3Bobfs%3Dhttp#JP-SS2022',
  )
  assert.equal(parsed.protocol, 'shadowsocks')
  assert.equal(parsed.address, '2001:db8::1')
  assert.equal(parsed.port, 9443)
  assert.equal(parsed.method, '2022-blake3-aes-256-gcm')
  assert.equal(parsed.secret, 'serverKey=:userKey=')
  assert.equal(parsed.tag, 'JP-SS2022')
  assert.equal(parsed.warnings.length, 1)
})

test('parses legacy full-base64 ss:// link', () => {
  const payload = Buffer.from('chacha20-ietf-poly1305:p@ss:word@203.0.113.10:1080', 'utf8').toString('base64url')
  const parsed = parseOutboundLink(`ss://${payload}`)
  assert.equal(parsed.protocol, 'shadowsocks')
  assert.equal(parsed.method, 'chacha20-ietf-poly1305')
  assert.equal(parsed.secret, 'p@ss:word')
  assert.equal(parsed.address, '203.0.113.10')
  assert.equal(parsed.port, 1080)
  assert.equal(parsed.tag, 'ss-203.0.113.10')
})

test('parses vless:// REALITY + XHTTP link and preserves dialerProxy merge', () => {
  const extra = encodeURIComponent(JSON.stringify({ xPaddingBytes: '100-200' }))
  const parsed = parseOutboundLink(
    `vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=xhttp&path=%2Fapi&host=cdn.example.com&mode=packet-up&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY123&sid=1a2b&pqv=PQV456&extra=${extra}#Edge-XHTTP`,
  )
  assert.equal(parsed.protocol, 'vless')
  assert.equal(parsed.tag, 'Edge-XHTTP')
  assert.deepEqual(parsed.warnings, [])

  const entry = buildOutboundEntry({
    tag: 'Edge-XHTTP',
    protocol: parsed.protocol,
    address: parsed.address,
    port: parsed.port,
    secret: parsed.secret,
    method: '',
    chainTag: 'relay-hop',
    extras: parsed,
  })
  assert.deepEqual(entry, {
    tag: 'Edge-XHTTP',
    protocol: 'vless',
    settings: {
      vnext: [
        {
          address: 'edge.example.com',
          port: 443,
          users: [{ id: '11111111-2222-3333-4444-555555555555', encryption: 'none' }],
        },
      ],
    },
    streamSettings: {
      network: 'xhttp',
      xhttpSettings: {
        path: '/api',
        host: 'cdn.example.com',
        mode: 'packet-up',
        extra: { xPaddingBytes: '100-200' },
      },
      security: 'reality',
      realitySettings: {
        serverName: 'www.microsoft.com',
        fingerprint: 'chrome',
        publicKey: 'PUBKEY123',
        shortId: '1a2b',
        mldsa65Verify: 'PQV456',
      },
      sockopt: { dialerProxy: 'relay-hop' },
    },
  })
})

test('parses trojan:// defaulting to TLS and vmess:// Base64 JSON', () => {
  const trojan = parseOutboundLink('trojan://myPass%21@tr.example.com:443?sni=tr.example.com&type=grpc&serviceName=svc#TR-1')
  assert.equal(trojan.protocol, 'trojan')
  assert.equal(trojan.secret, 'myPass!')
  assert.equal(trojan.streamSettings.security, 'tls')

  const vmessObj = {
    v: '2',
    ps: 'SG VMess',
    add: 'sg.example.com',
    port: '443',
    id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
    aid: '0',
    scy: 'auto',
    net: 'ws',
    host: 'ws.example.com',
    path: '/vmess',
    tls: 'tls',
    sni: 'ws.example.com',
  }
  const vmess = parseOutboundLink('vmess://' + Buffer.from(JSON.stringify(vmessObj), 'utf8').toString('base64'))
  assert.equal(vmess.protocol, 'vmess')
  assert.equal(vmess.tag, 'SG VMess')
  assert.equal(vmess.port, 443)
  assert.equal(vmess.streamSettings.network, 'ws')
  assert.equal(vmess.streamSettings.security, 'tls')
})

test('parses socks5:// with auth and deduplicates tags', () => {
  const parsed = parseOutboundLink('socks5://alice:secret@127.0.0.1:1080#Local')
  assert.equal(parsed.protocol, 'socks')
  assert.equal(parsed.username, 'alice')
  assert.equal(parsed.secret, 'secret')
  const entry = buildOutboundEntry({
    tag: uniqueTag('Local', new Set(['Local', 'Local-2'])),
    protocol: parsed.protocol,
    address: parsed.address,
    port: parsed.port,
    secret: parsed.secret,
    method: '',
    chainTag: '',
    extras: parsed,
  })
  assert.equal(entry.tag, 'Local-3')
  assert.deepEqual(entry.settings, {
    servers: [{ address: '127.0.0.1', port: 1080, users: [{ user: 'alice', pass: 'secret' }] }],
  })
})

test('rejects invalid links cleanly', () => {
  assert.throws(() => parseOutboundLink(''), /请粘贴/)
  assert.throws(() => parseOutboundLink('not-a-link'), /链接格式无效/)
  assert.throws(() => parseOutboundLink('wireguard://abc'), /暂不支持/)
  assert.throws(() => parseOutboundLink('ss://invalid@host:99999'), /端口无效/)
})
