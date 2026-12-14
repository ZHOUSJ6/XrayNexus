// Run only against an ephemeral stack created by scripts/docker-smoke.sh.
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { randomBytes } from 'node:crypto'
import { chromium } from 'playwright-core'

const address = process.argv[2]
assert.match(address, /^127\.0\.0\.1:\d+$/)
const origin = 'http://' + address
const password = (await readFile('.env', 'utf8')).match(/^NEXUS_ADMIN_PASSWORD=(.+)$/m)[1]
const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
const errors = []
try {
  for (const width of [1366, 390, 320]) {
    const page = await browser.newPage({ viewport: { width, height: 850 } })
    page.setDefaultTimeout(8500)
    page.on('pageerror', (e) => {
      errors.push(e.message)
      console.warn('JS error:', e.message)
    })
    page.on('response', (r) => {
      if (r.status() >= 400 && r.status() !== 401) errors.push(new URL(r.url()).pathname + ' ' + r.status())
    })
    const nav = (title) =>
      page.locator(width <= 860 ? '.bottom-nav' : '.rail-nav').getByRole('button', { name: title }).click()
    const fits = async (stage) => {
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth),
        width,
        stage + ' overflow ' + width,
      )
      if (process.env.NEXUS_TEST_SHOTS)
        await page.screenshot({
          path: process.env.NEXUS_TEST_SHOTS + '/' + stage + '-' + width + '.png',
          mask: [page.locator('.cmd-box, input[type="password"], code, textarea')],
          fullPage: true,
        })
    }

    await page.goto(origin)
    await page.locator('#password').waitFor()
    assert.equal(await page.title(), '登录')
    const preAuthText = await page.locator('body').innerText()
    assert.ok(!/xray|nexus|代理|节点|控制台|管理员|\bXN\b/i.test(preAuthText), 'pre-auth UI leaked identity: ' + preAuthText)
    assert.equal((await page.request.get(origin + '/mark.svg')).status(), 404)
    await page.locator('#password').fill(password)
    await page.locator('#password').press('Enter')
    await page.getByRole('heading', { name: '概览' }).waitFor()
    assert.equal(await page.title(), 'Xray Nexus')

    const name = '测试节点-' + randomBytes(4).toString('hex')
    const node = await page.request.post(origin + '/api/v1/nodes', {
      headers: { 'X-Nexus-Request': 'console' },
      data: { name },
    })
    assert.equal(node.status(), 200)
    const { token, id } = await node.json()
    const epoch = randomBytes(16).toString('hex')
    const started = Date.now() - 2000
    const sample = {
      id: 1,
      started_ms: started,
      network: 'tcp',
      can_disconnect: true,
      source_ip: '2001:db8::42',
      source_port: 12345,
      user_id: 'a'.repeat(32),
      domain: 'api.openai.com',
      target_port: 443,
      inbound: 'vless',
      outbound: 'direct',
      uplink: 5000,
      downlink: 2100000,
    }
    async function send(seq, closed) {
      const now = Date.now()
      const res = await page.request.post(origin + '/api/v2/batches', {
        headers: { Authorization: 'Bearer ' + token },
        data: {
          epoch,
          seq,
          skipped: 0,
          observed_ms: now,
          flows: [{ ...sample, ended_ms: closed ? now : 0 }],
        },
      })
      assert.equal(res.status(), 200)
    }

    await send(1, false)
    await page.getByRole('button', { name: '刷新数据' }).click()
    await fits('overview')

    // 1. Traffic -> Live connections & disconnect
    await nav('流量')
    await page.getByRole('tab', { name: '实时连接' }).click()
    await page.getByLabel('搜索连接').fill(name)
    await page.locator('.flow-row').first().click()
    await page.getByText('用户标识', { exact: false }).first().waitFor()
    await fits('live')
    await page.getByRole('button', { name: '断开此连接', exact: true }).click()
    await page.getByRole('button', { name: '取消', exact: true }).click()
    await page.getByRole('button', { name: '断开此连接', exact: true }).click()
    await page.getByRole('button', { name: '确认断开此连接', exact: true }).click()
    await page.getByText(/已提交断开指令/).waitFor()
    await page.getByRole('button', { name: '关闭' }).click()
    await send(2, true)
    await page.locator('.flow-row').first().waitFor({ state: 'detached' })

    // 2. Traffic -> Multi-dim analysis, rules & CSV export
    await page.getByRole('tab', { name: '多维分析' }).click()
    await page.getByLabel('选择节点').selectOption(id)
    await page.getByLabel('交叉维度').selectOption('source_ip')
    await page.locator('button.breakdown-row').filter({ hasText: '2001:db8::42' }).first().waitFor()
    await fits('analysis')
    await page.getByRole('tab', { name: '分类与保留' }).click()
    await page.getByRole('button', { name: '保存并加载' }).click()
    await page.getByText(/规则已生效/).waitFor()
    await fits('rules')
    await page.getByRole('tab', { name: '多维分析' }).click()
    await page.getByLabel('交叉维度').selectOption('')
    await page.locator('button.breakdown-row').filter({ hasText: 'AI 服务' }).first().click()
    await page.locator('.chips').getByText(/AI 服务/).waitFor()
    const downloaded = page.waitForEvent('download')
    await page.getByRole('button', { name: '导出 CSV' }).click()
    const csv = await readFile(await (await downloaded).path(), 'utf8')
    assert.ok(csv.includes('OpenAI') && csv.includes('2100000'))
    await page.locator('.chips button').first().click()
    await page.getByRole('button', { name: '来源 IP', exact: true }).click()
    await page.locator('button.breakdown-row').filter({ hasText: '2001:db8::42' }).first().click()
    await page.locator('button.breakdown-row').filter({ hasText: 'api.openai.com' }).first().waitFor()

    // 3. Host stats + outbound probe + Nodes / Role / Billing / Batch Control
    const at = Date.now() - 6000
    for (let j = 0; j < 2; j++) {
      const res = await page.request.post(origin + '/api/v2/system', {
        headers: { Authorization: 'Bearer ' + token },
        data: {
          at_ms: at + j * 5000,
          boot: epoch,
          device: 'ens3',
          index: 2,
          rx: 12345 + j * 1780000,
          tx: 3500 + j * 1260000,
          cpu_total: 1000 + j * 500,
          cpu_idle: 300 + j * 456,
          memory_total: 589000000,
          memory_available: 102000000,
          disk_total: 11000000000,
          disk_available: 4300000000,
          load1: 0.23,
          uptime: 3500 + j * 5,
          probes: [{ tag: 'hk-exit', ok: true, at_ms: at + j * 5000, latency_ms: 42 }],
        },
      })
      assert.equal(res.status(), 204)
    }
    await nav('节点')
    const card = page.locator('article.node-card').filter({ hasText: name })
    await card.waitFor()
    await card.getByRole('button', { name: '角色', exact: true }).click()
    await page.locator('.role-opt').filter({ hasText: '纯入口' }).click()
    await page.getByRole('button', { name: '确认保存角色' }).click()
    await card.locator('.tag').filter({ hasText: '入口' }).waitFor()

    await card.getByRole('button', { name: '套餐' }).click()
    await page.getByLabel('流量额度 (GB)').fill('2000')
    await page.getByLabel('每月重置日 (1–31)').fill('31')
    await page.getByRole('button', { name: '保存套餐' }).click()
    await card.getByText(/本期采样不完整/).waitFor()
    await card.getByText(/3.04 MB/).waitFor()
    await card.getByText(/hk-exit/).waitFor()
    await fits('nodes')

    await page.getByRole('button', { name: '批量托管控制' }).click()
    const verSel = page.getByLabel(`${name} 配置版本`)
    await verSel.waitFor()
    assert.equal(await verSel.inputValue(), '0')
    await page.getByRole('button', { name: '关闭' }).click()

    // 3b. One-click GitHub installer modal, one-click command copy & live auto-discovery
    const autoName = '自动发现-' + width + '-' + randomBytes(2).toString('hex')
    await page.getByRole('button', { name: '添加节点' }).click()
    await page.getByRole('dialog', { name: '添加节点' }).waitFor()
    await fits('enroll-form')
    await page.getByPlaceholder('留空自动使用服务器主机名').fill(autoName)
    await page.getByLabel('初始角色').selectOption('entry')
    await page.getByRole('button', { name: '生成接入密钥与一键命令' }).click()
    const cmdText = await page.locator('.cmd-box').innerText()
    assert.ok(cmdText.includes('https://raw.githubusercontent.com/'), 'missing GitHub script URL')
    assert.ok(cmdText.includes(origin), 'missing central origin')
    const keyMatch = cmdText.match(/\b(ne_[0-9A-Za-z_-]{43})/)
    assert.ok(keyMatch, 'missing enroll key in command')
    assert.ok(!/sudo[^|\n]*NEXUS_ENROLL_KEY=/.test(cmdText), 'key exposed in sudo arguments')
    assert.ok(!await page.evaluate((key) =>
      [localStorage, sessionStorage].some((store) => Object.values(store).some((v) => v.includes(key))),
      keyMatch[1]), 'enrollment credential persisted in browser storage')
    await page.getByText(/等待节点执行脚本接入/).waitFor()
    await fits('enroll-command')

    // Simulate the remote VPS running the copied install script -> enroll + first system heartbeat
    const enrollRes = await page.request.post(origin + '/api/v2/enroll', {
      headers: { Authorization: 'Bearer ' + keyMatch[1] },
      data: { hostname: 'vps-' + width, arch: 'amd64', os: 'linux' },
    })
    assert.equal(enrollRes.status(), 200)
    const enrolled = await enrollRes.json()
    assert.equal(enrolled.name, autoName)
    const sysRes = await page.request.post(origin + '/api/v2/system', {
      headers: { Authorization: 'Bearer ' + enrolled.reporter_token },
      data: {
        at_ms: Date.now(),
        boot: randomBytes(16).toString('hex'),
        device: 'eth0',
        index: 2,
        rx: 2048,
        tx: 4096,
        cpu_total: 1000,
        cpu_idle: 820,
        memory_total: 1000000000,
        memory_available: 700000000,
        disk_total: 20000000000,
        disk_available: 16000000000,
        load1: 0.15,
        uptime: 90,
      },
    })
    assert.equal(sysRes.status(), 204)

    // Modal watcher should automatically discover the new node & mark it online
    await page.getByText('已自动发现新节点：').waitFor({ timeout: 8000 })
    await page.locator('.discovered-node').filter({ hasText: autoName }).getByText('在线', { exact: true }).waitFor()
    await fits('enroll-discovered')
    await page.getByRole('button', { name: '完成' }).click()
    await page.locator('article.node-card').filter({ hasText: autoName }).waitFor()

    // 4. Config -> Policy & Identity Alias
    await nav('配置')
    await page.getByLabel('目标节点').selectOption(id)
    await page.getByRole('tab', { name: '用户与 IP 策略' }).click()
    await page.locator('.subject-row').first().click()
    await page.getByLabel(/身份别名/).fill('alice-' + width)
    await page.getByLabel('备注', { exact: true }).fill('回归测试')
    await page.getByLabel(/同时在线 IP 上限/).fill('2')
    await page.getByRole('button', { name: '保存更改' }).click()
    await page.locator('.subject-row').getByText('alice-' + width, { exact: true }).waitFor()
    await page.getByRole('button', { name: '来源 IP 策略' }).click()
    await page.locator('.subject-row').filter({ hasText: '2001:db8::42' }).waitFor()
    await fits('access')

    // 5. Config -> Xray Core Tree, Wizard, Redacted Diff, Save & Subscriptions
    await page.getByRole('tab', { name: 'Xray 配置' }).click()
    await page.getByRole('button', { name: 'JSON 原文', exact: true }).click()
    const source =
      '{// UTF8 注释\n"inbounds":[{"protocol":"socks","port":31234,"settings":{"auth":"noauth"}},{"tag":"fixture-sub","port":32221,"protocol":"trojan","settings":{"clients":[{"password":"sample-user-1"}]},"streamSettings":{"security":"tls"}}],"outbounds":[{"protocol":"freedom"}],"privateKey":"fixture-only","custom":123456789123456789123}'
    await page.getByLabel('Xray 配置原文').fill(source)
    await page.getByRole('button', { name: '校验', exact: true }).click()
    await page.getByText('配置结构校验通过').waitFor()
    await page.getByRole('button', { name: '结构编辑' }).click()
    const treeText = await page.locator('.tree-box').innerText()
    assert.ok(!treeText.includes('fixture-only'), 'secret leaked in tree')
    assert.ok(!treeText.includes('sample-user-1'), 'client password leaked in tree')
    assert.ok(treeText.includes('超出安全数值范围'), 'big-int guard missing')

    // Expand inbounds[0] (#1) -> edit port 31234 -> 31235
    await page.locator('.tree-row').filter({ hasText: '#1' }).first().locator('.tree-toggle').click()
    const portRow = page.locator('.tree-row').filter({ hasText: '31234' }).first()
    await portRow.locator('button[title="编辑值"]').click()
    await page.locator('.tree-inline-edit input').fill('31235')
    await page.locator('.tree-inline-edit .btn-primary').click()
    await page.locator('.tree-row').filter({ hasText: '31235' }).first().waitFor()

    // Assert redacted diff shows structural path without secret values
    const diffText = await page.locator('details.fold').innerText()
    assert.ok(diffText.includes('脱敏变更清单'))
    assert.ok(diffText.includes('端口'))
    assert.ok(!diffText.includes('fixture-only'))
    assert.ok(!diffText.includes('sample-user-1'))
    assert.ok(!diffText.includes('31235'))

    // Save v1 & confirm big-int preserved in raw JSON
    await page.getByRole('button', { name: '保存新版本' }).click()
    await page.getByText(/已加密保存为新版本 v1/).waitFor()
    await fits('config')
    await page.getByRole('button', { name: 'JSON 原文', exact: true }).click()
    assert.equal(await page.getByLabel('Xray 配置原文').inputValue(), source.replace('31234', '31235'))

    // Quick Wizard check
    await page.getByRole('button', { name: '快捷向导' }).click()
    await page.getByRole('tab', { name: '添加出站' }).click()
    await page.locator('.wizard input').first().fill('wiz-direct')
    await page.getByRole('button', { name: '追加到出站列表' }).click()
    await page.getByText(/已更新配置草稿/).waitFor()

    // Visual Drag-and-Drop Wiring Canvas check
    await page.getByRole('button', { name: '可视化连线' }).click()
    await page.getByRole('button', { name: '新建出站' }).click()
    await page.getByLabel('出站标签 (tag)').fill('relay-jp')
    await page.getByRole('button', { name: '添加出站' }).click()
    await page.getByText(/已新建出站「relay-jp」/).waitFor()

    // Wire fixture-sub -> relay-jp with geosite:openai domain condition
    await page.getByLabel('连接入站 fixture-sub').click()
    await page.locator('.io-right').filter({ hasText: 'relay-jp' }).click()
    await page.getByRole('button', { name: '+ geosite:openai' }).click()
    await page.getByRole('button', { name: '生成连线规则' }).click()
    await page.getByText(/已添加路由连线/).waitFor()

    // Wire fixture-sub -> wiz-direct (all traffic) and reorder rule #2 -> #1
    await page.getByLabel('连接入站 fixture-sub').click()
    await page.locator('.io-right').filter({ hasText: 'wiz-direct' }).click()
    await page.getByRole('button', { name: '生成连线规则' }).click()
    await page.locator('.rule-card').nth(1).getByLabel('上移规则').click()
    await page.getByText(/已将规则 #2 移动至 #1/).waitFor()

    // Outbound -> Outbound chain (relay-jp via wiz-direct) + cycle rejection
    await page.getByLabel('链式转发 relay-jp').click()
    await page.locator('.io-right').filter({ hasText: 'wiz-direct' }).click()
    await page.getByText(/已设置链式转发：relay-jp 经由 wiz-direct/).waitFor()
    await page.getByLabel('链式转发 wiz-direct').click()
    await page.locator('.io-right').filter({ hasText: 'relay-jp' }).click()
    await page.getByText(/会形成循环引用/).waitFor()

    const canvasText = await page.locator('.composer').innerText()
    assert.ok(!canvasText.includes('fixture-only'), 'secret leaked in canvas')
    assert.ok(!canvasText.includes('sample-user-1'), 'password leaked in canvas')
    const canvasDiff = await page.locator('details.fold').innerText()
    assert.ok(canvasDiff.includes('出站') && canvasDiff.includes('路由'), 'redacted diff missing canvas edits')
    assert.ok(!canvasDiff.includes('sample-user-1'))
    await page.getByRole('button', { name: '保存新版本' }).click()
    await page.getByText(/已加密保存为新版本 v2/).waitFor()
    await page.locator('.io-right').filter({ hasText: 'relay-jp' }).locator('button[title="解除链式转发"]').click()
    const unlinkDiff = await page.locator('details.fold').innerText()
    assert.ok(unlinkDiff.includes('链式前置出站'), 'redacted diff missing dialerProxy label on existing outbound')
    await fits('canvas')

    // Subscriptions tab
    await page.getByRole('tab', { name: '订阅分发' }).click()
    await page.getByLabel('对外主机名或 IP').fill('test.example')
    await page.getByRole('button', { name: '导出分享链接' }).click()
    await page.locator('code').filter({ hasText: 'trojan://' }).waitFor()
    await page.getByRole('button', { name: '隐藏凭据' }).click()

    // 6. System -> Alerts & Probes, Security & API Token, Audit Log
    await nav('系统')
    await page.getByText('hk-exit').first().waitFor()
    await page.getByRole('button', { name: '调整阈值' }).click()
    await page.getByLabel(/CPU 阈值/).fill('91')
    await page.getByRole('button', { name: '保存并评估' }).click()
    await page.getByText(/告警阈值已保存/).waitFor()
    await fits('alerts')

    await page.getByRole('tab', { name: '安全与证书' }).click()
    await page.getByRole('button', { name: '新建令牌' }).click()
    await page.getByLabel('令牌名称').fill('test-' + name)
    await page.getByLabel('管理员密码确认').fill(password)
    await page.getByRole('button', { name: '确认签发' }).click()
    await page.getByRole('button', { name: '已保存并隐藏' }).click()
    await page.getByText('test-' + name, { exact: true }).waitFor()
    await fits('security')

    await page.getByRole('tab', { name: '审计日志' }).click()
    await page.getByText('操作审计记录').waitFor()
    await fits('audit')

    // 7. Logout
    await page.getByRole('button', { name: '退出登录' }).click()
    await page.locator('#password').waitFor()
    assert.equal(await page.title(), '登录')
    await page.close()
    console.log('PASS browser ' + width + 'px: full 5-tab console regression')
  }
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
