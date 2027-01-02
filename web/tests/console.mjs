// Run only against an ephemeral stack created by scripts/docker-smoke.sh.
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { randomBytes, randomUUID } from 'node:crypto'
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
          mask: [page.locator('.cmd-box, .qr-svg, .token-box, input[type="password"], code, textarea')],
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
    async function send(seq, closed, flows = [sample]) {
      const now = Date.now()
      const res = await page.request.post(origin + '/api/v2/batches', {
        headers: { Authorization: 'Bearer ' + token },
        data: {
          epoch,
          seq,
          skipped: 0,
          observed_ms: now,
          flows: flows.map((flow) => ({ ...flow, ended_ms: closed ? now : 0 })),
        },
      })
      assert.equal(res.status(), 200)
    }

    await send(1, false)
    const assignName = await page.request.post(origin + '/api/v1/nodes/' + id + '/fleet', {
      headers: { 'X-Nexus-Request': 'console' },
      data: { user: sample.user_id, alias: '小林', confirm: true },
    })
    assert.equal(assignName.status(), 204)
    await page.getByRole('button', { name: '刷新数据' }).click()
    await fits('overview')

    // 1. Traffic -> Live connections & disconnect
    await nav('流量')
    await page.getByRole('tab', { name: '实时连接' }).click()
    await page.getByLabel('搜索连接').fill(name)
    const liveRow = page.locator('.flow-row').filter({ hasText: '小林' }).first()
    await liveRow.waitFor()
    await fits('connections')
    await liveRow.click()
    const liveDialog = page.getByRole('dialog')
    await liveDialog.getByText('小林', { exact: true }).waitFor()
    assert.ok(!(await liveDialog.innerText()).includes(sample.user_id))
    await liveDialog.getByText('[2001:db8::42]:12345').waitFor()
    await fits('live')
    await page.getByRole('button', { name: '断开此连接', exact: true }).click()
    await page.getByRole('button', { name: '取消', exact: true }).click()
    await page.getByRole('button', { name: '断开此连接', exact: true }).click()
    await page.getByRole('button', { name: '确认断开此连接', exact: true }).click()
    await page.getByText(/已提交断开指令/).waitFor()
    await page.getByRole('button', { name: '用户限制' }).click()
    const linkedUser = page.getByRole('dialog', { name: '小林' })
    await linkedUser.waitFor()
    assert.equal(await page.getByLabel('搜索策略').inputValue(), '')
    assert.ok(!(await linkedUser.innerText()).includes(sample.user_id))
    await linkedUser.getByText('核对用户标识').click()
    await linkedUser.getByText(sample.user_id, { exact: true }).waitFor()
    await linkedUser.getByRole('button', { name: '取消' }).click()
    const otherUser = { ...sample, id: 2, user_id: 'b'.repeat(32), uplink: 0, downlink: 100 }
    await send(2, true, [sample, otherUser])
    await nav('流量')
    const refreshed = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/v1/live')
    await page.getByRole('tab', { name: '实时连接' }).click()
    const snapshot = await (await refreshed).json()
    assert.equal(snapshot.nodes.find((n) => n.id === id)?.flows?.length || 0, 0)
    await page.locator('.flow-row').first().waitFor({ state: 'detached' })

    // 2. Traffic -> Multi-dim analysis, rules & CSV export
    await page.getByRole('tab', { name: '多维分析' }).click()
    const details = page.getByRole('button', { name: '明细', exact: true })
    const charts = page.getByRole('button', { name: '趋势', exact: true })
    await page.getByLabel('选择节点').selectOption(id)
    await page.locator('.breakdown-row').filter({ hasText: 'AI 服务' }).first().waitFor()
    assert.equal(await page.getByRole('group', { name: '分析维度' }).getByRole('button').count(), 5)
    const splitBy = page.getByLabel('再按什么拆分')
    assert.equal(await splitBy.count(), 0)
    assert.equal(await page.locator('.breakdown-row .row-meta').count(), 0)
    assert.equal(await page.locator('.breakdown-row .bd-value').first().innerText(), '4.21 MB')
    assert.equal(await page.locator('.trend-canvas, .donut-wrap').count(), 0)
    await fits('analysis-default')
    await charts.click()
    await page.locator('.trend-canvas').waitFor()
    assert.equal(await page.locator('.donut-wrap').count(), 0)
    await details.click()
    const userRows = page.locator('.breakdown-row .bd-user')
    await userRows.getByText('小林', { exact: true }).waitFor()
    await userRows.getByText('bbbb…bbbb', { exact: true }).waitFor()
    const visibleAnalysis = await page.locator('.analysis-card').innerText()
    assert.ok(!visibleAnalysis.includes(sample.user_id) && !visibleAnalysis.includes(otherUser.user_id))
    assert.equal(await userRows.count(), 2)
    await page.getByRole('button', { name: /^上传/ }).click()
    await page.locator('.breakdown-row .bd-share').filter({ hasText: '100%' }).first().waitFor()
    assert.equal(await page.locator('.breakdown-row .bd-value').first().innerText(), '10 KB')
    await page.locator('.breakdown-row .row-meta').getByText('下载 4.2 MB').first().waitFor()
    await page.getByLabel('排行条数').selectOption('10')
    assert.equal(await splitBy.locator('option:checked').innerText(), '不再拆分')
    await splitBy.selectOption('source_ip')
    await page.locator('button.breakdown-row').filter({ hasText: '2001:db8::42' }).first().waitFor()
    await fits('analysis')
    await charts.click()
    await details.click()
    const splitChip = page.locator('.chips').getByText(/按来源 IP\s*拆分/)
    await splitChip.waitFor()
    await userRows.getByText('小林', { exact: true }).waitFor()
    assert.equal(await userRows.count(), 2)
    await page.getByRole('button', { name: /^总流量/ }).click()
    await page.locator('.chips').getByText('Top 10').click()
    await page.getByRole('tab', { name: '分类与保留' }).click()
    const manageRules = page.locator('summary').filter({ hasText: '管理规则' })
    await manageRules.waitFor()
    assert.ok(!await page.getByLabel('匹配模式').first().isVisible())
    await manageRules.click()
    const patterns = page.getByLabel('匹配模式')
    await patterns.first().waitFor()
    assert.ok(await patterns.count() <= 6)
    const examplePattern = await patterns.first().inputValue()
    await page.getByRole('button', { name: '下一页' }).click()
    await page.getByLabel('搜索规则').fill(examplePattern)
    assert.equal(await patterns.first().inputValue(), examplePattern)
    await page.getByRole('button', { name: '新增规则' }).click()
    assert.equal(await patterns.first().inputValue(), '')
    await page.getByRole('button', { name: '删除规则' }).first().click()
    await manageRules.click()
    const sourceSettings = page.getByText('数据源与更新设置', { exact: true })
    await sourceSettings.click()
    await page.getByLabel('更新周期').waitFor()
    await sourceSettings.click()
    await page.getByRole('button', { name: '保存并加载' }).click()
    await page.getByText(/规则已生效/).waitFor({ timeout: 15000 }).catch(async error => {
      console.warn('分类规则保存失败', await page.locator('.banner.danger').allTextContents())
      throw error
    })
    await fits('rules')
    await page.getByRole('tab', { name: '多维分析' }).click()
    await splitChip.click()
    await userRows.first().waitFor({ state: 'detached' })
    await page.locator('button.breakdown-row').filter({ hasText: 'AI 服务' }).first().click()
    await page.locator('.chips').getByText(/AI 服务/).waitFor()
    await details.click()
    await userRows.getByText('小林', { exact: true }).waitFor()
    const exportMenu = page.getByLabel('导出数据')
    await exportMenu.click()
    const downloaded = page.waitForEvent('download')
    await page.getByRole('button', { name: '导出 CSV' }).click()
    const csv = await readFile(await (await downloaded).path(), 'utf8')
    assert.ok(csv.includes('OpenAI') && csv.includes('4200000'))
    assert.ok(csv.includes('service,user_id,kind') && csv.includes(sample.user_id) && csv.includes(otherUser.user_id))
    await exportMenu.click()
    const maskedDownload = page.waitForEvent('download')
    await page.getByRole('button', { name: '脱敏导出' }).click()
    const maskedCsv = await readFile(await (await maskedDownload).path(), 'utf8')
    assert.ok(maskedCsv.includes('redacted') && !maskedCsv.includes('OpenAI') && maskedCsv.includes('4200000'))
    assert.ok(maskedCsv.includes('hidden-') && !maskedCsv.includes(sample.user_id) && !maskedCsv.includes(otherUser.user_id))
    await details.click()
    await page.locator('.breakdown-row').filter({ hasText: 'OpenAI' }).first().click()
    // Two users share one IP and domain. The compact ranking must attribute bytes to each user.
    const checkUsers = async (key) => {
      const rows = page.locator('.breakdown-row').filter({ hasText: key })
      const named = rows.filter({ hasText: '小林' })
      const unnamed = rows.filter({ hasText: 'bbbb…bbbb' })
      await named.locator('.bd-user').waitFor()
      await unnamed.locator('.bd-user').waitFor()
      assert.equal(await rows.count(), 2)
      assert.equal(await named.locator('.bd-value').innerText(), '4.21 MB')
      assert.equal(await unnamed.locator('.bd-value').innerText(), '200 B')
      assert.equal(await rows.locator('.row-meta').count(), 0)
      assert.ok(!(await rows.allInnerTexts()).join('').includes(sample.user_id))
      return named
    }
    await checkUsers(sample.domain)
    await fits('domain-users')
    await page.getByRole('button', { name: '清空下钻条件' }).click()
    assert.equal(await page.getByLabel('选择节点').inputValue(), id)
    await page.getByLabel('更多维度').selectOption('network')
    await page.locator('.breakdown-row').filter({ hasText: 'tcp' }).first().waitFor()
    await page.getByRole('button', { name: '来源 IP', exact: true }).click()
    const namedIP = await checkUsers(sample.source_ip)
    await fits('source-users')
    await namedIP.click()
    const checkUserDomain = async () => {
      await page.locator('.chip').filter({ hasText: sample.source_ip }).waitFor()
      await page.locator('.chip').filter({ hasText: '小林' }).waitFor()
      const domains = page.locator('.breakdown-row').filter({ hasText: sample.domain })
      await domains.locator('.bd-user').getByText('小林').waitFor()
      assert.equal(await domains.count(), 1)
      assert.equal(await splitBy.count(), 0)
    }
    await checkUserDomain()

    // Overview and analysis share a ranking. A row carries the node, period and dimension into analysis.
    await nav('概览')
    await page.getByLabel('选择节点').selectOption(id)
    const overviewPeriod = page.getByRole('group', { name: '统计周期' })
    await overviewPeriod.getByText('7 天').click()
    await page.getByRole('group', { name: '流量排行' }).getByText('来源 IP').click()
    const overviewIP = await checkUsers(sample.source_ip)
    await overviewIP.click()
    await checkUserDomain()
    assert.equal(await page.getByLabel('时间范围').inputValue(), '7d')
    assert.equal(await page.getByLabel('选择节点').inputValue(), id)

    // A stale snapshot is unavailable. A current snapshot with no connections is a measured zero.
    const liveURL = origin + '/api/v1/live?node=' + id
    let fresh = true
    await page.route(liveURL, (route) => route.fulfill({ json: { nodes: [{ id, fresh, flows: [] }] } }))
    await nav('概览')
    const downloadRate = page.locator('.kpi').filter({ hasText: '实时下载' })
    await downloadRate.locator('.kpi-val').getByText('0 B/s', { exact: true }).waitFor()
    await page.getByText('在线 IP 0', { exact: true }).waitFor()
    fresh = false
    await page.getByRole('button', { name: '刷新数据' }).click()
    await downloadRate.getByText('上传 —', { exact: true }).waitFor()
    await page.getByText('在线 IP —', { exact: true }).waitFor()
    assert.equal(await downloadRate.locator('.kpi-val').innerText(), '—')
    assert.ok(!(await downloadRate.innerText()).includes('过期'))
    await page.unroute(liveURL)
    await page.getByRole('button', { name: /^活跃连接/ }).click()
    assert.equal(await page.getByLabel('连接节点').inputValue(), id)

    // The two remainder groups page independently, without dropping the filter or repeating Top N.
    await send(3, true, Array.from({ length: 63 }, (_, i) => ({
      ...sample, id: i + 3, user_id: i < 42 ? sample.user_id : '',
      source_ip: '192.0.2.' + (i + 1), domain: 'site-' + (i + 1) + '.pages.test',
      uplink: (100 - i) * 1000, downlink: 100,
    })))
    await nav('概览')
    await page.getByRole('group', { name: '流量排行' }).getByText('来源 IP').click()
    await page.getByText('查看其余 39 项', { exact: true }).click()
    const drawer = page.getByRole('dialog')
    await drawer.getByText('192.0.2.5', { exact: true }).waitFor()
    await drawer.getByRole('button', { name: '关闭' }).click()
    await page.getByRole('button', { name: '全部', exact: true }).click()
    await page.getByRole('button', { name: '目标域名' }).click()
    await page.getByRole('button', { name: /^上传/ }).click()
    await page.getByLabel('搜索维度').fill('pages.test')
    const more = page.getByText('查看其余 22 项', { exact: true })
    await more.waitFor()
    await page.getByText('查看其余 1 个未知项', { exact: true }).click()
    await drawer.getByText('site-63.pages.test', { exact: true }).waitFor()
    assert.equal(await drawer.locator('.breakdown-row').count(), 1)
    assert.equal(await drawer.locator('.bd-user').innerText(), '未识别')
    await page.keyboard.press('Escape')
    const nextQuery = page.waitForRequest((r) => new URL(r.url()).searchParams.get('offset') === '20')
    await more.click()
    const detailQuery = new URL((await nextQuery).url()).searchParams
    assert.equal(detailQuery.get('period'), 'custom')
    assert.equal(detailQuery.get('group'), 'domain,user_id')
    assert.equal(detailQuery.get('f.node'), id)
    assert.equal(detailQuery.get('sort'), 'up')
    assert.equal(detailQuery.get('q'), 'pages.test')
    const first = drawer.getByText('site-21.pages.test', { exact: true })
    await first.waitFor()
    assert.equal(await drawer.locator('.breakdown-row').count(), 20)
    assert.equal(await drawer.locator('.bd-user').first().innerText(), '小林')
    assert.equal(await drawer.locator('.bd-value').first().innerText(), '160 KB')
    await fits('remainder')
    const next = drawer.getByRole('button', { name: '下一页' })
    await next.click()
    const last = drawer.getByText('site-42.pages.test', { exact: true })
    await last.waitFor()
    assert.equal(await drawer.locator('.breakdown-row').count(), 2)
    assert.ok(await next.isDisabled())
    await drawer.getByRole('button', { name: '上一页' }).click()
    await first.waitFor()
    await first.click()
    await drawer.waitFor({ state: 'detached' })
    await page.locator('.chip').filter({ hasText: 'site-21.pages.test' }).waitFor()
    await page.locator('.breakdown-row').filter({ hasText: '192.0.2.21' }).waitFor()
    await nav('概览')
    await page.getByLabel('选择节点').selectOption('')
    await overviewPeriod.getByText('24 小时').click()

    // 3. Host stats + outbound probe + vnstat history + Nodes / Role / Billing / Batch Control
    const at = Date.now() - 6000
    const todayDate = new Date(at).toISOString().slice(0, 10)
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
          history: {
            source: 'vnstat',
            updated_at_ms: at + j * 5000,
            month_bytes: 12000000,
            days: [{ date: todayDate, rx: 5000000, tx: 7000000 }],
          },
        },
      })
      assert.equal(res.status(), 204)
    }
    await nav('节点')
    const card = page.locator('article.node-card').filter({ hasText: name })
    await card.waitFor()
    // Even without a configured plan, the node card displays current monthly bidirectional NIC bytes.
    await card.locator('.plan-brief').getByText(/本月网卡双向 3.04 MB/).waitFor()
    const nodeDetails = card.locator('summary').filter({ hasText: '详情与管理' })
    const settings = card.getByRole('button', { name: '节点设置' })
    const saveSettings = page.getByRole('button', { name: '保存节点设置' })
    const planToggle = page.getByLabel(/启用 VPS 流量套餐/)
    const pubHost = `edge-${width}.example.com`
    const settingsWrites = []
    page.on('request', req => {
      if (req.method() === 'POST' && req.url().includes('/nodes/' + id + '/') && /\/(fleet|plan)$/.test(req.url()))
        settingsWrites.push(req.postDataJSON())
    })
    await settings.click()
    assert.ok(await saveSettings.isDisabled())
    await page.locator('.role-opt').filter({ hasText: '纯入口' }).click()
    await page.getByLabel(/域名或公网 IP/).fill(pubHost)
    await planToggle.check()
    // One-way billing options are removed; bidirectional is fixed and vnstat/boot hints are offered.
    assert.equal(await page.getByRole('dialog').locator('option', { hasText: '仅出站' }).count(), 0)
    await page.getByRole('dialog').getByText('本机 vnstat 历史').waitFor()
    await page.getByRole('dialog').getByText('本次开机网卡累计').waitFor()
    await page.getByLabel('流量额度 (GB)').fill('2000')
    await page.getByLabel('每月重置日 (1–31)').fill('31')
    // Simulate a lost plan request after role and host succeeded. Retry only the failed section.
    await page.route(origin + `/api/v1/nodes/${id}/plan`, route => route.abort(), { times: 1 })
    await saveSettings.click()
    await page.getByRole('dialog').getByText(/流量套餐：无法连接/).waitFor()
    await page.getByRole('dialog').getByText('节点角色已保存').waitFor()
    await saveSettings.click()
    await page.getByRole('dialog').waitFor({ state: 'detached' })
    assert.equal(settingsWrites.length, 4)
    assert.deepEqual(settingsWrites[2], settingsWrites[3])
    await card.locator('.tag').filter({ hasText: '入口' }).waitFor()
    await nodeDetails.click()
    await card.locator('.tag').filter({ hasText: pubHost }).waitFor()
    await card.getByText('账期预测').waitFor()
    await card.locator('.plan-brief').getByText(/3.04 MB/).waitFor()
    assert.equal(await card.getByText(/3.04 MB/).count(), 1)
    await fits('node-detail')
    await nodeDetails.click()
    await card.getByText('采样不完整', { exact: true }).waitFor()
    await fits('nodes')

    // Reopen settings, import vnstat history baseline in one click, verify baseline is applied.
    await settings.click()
    assert.equal(await page.locator('#plan-reset-day').inputValue(), '31')
    await page.locator('.hint-row').filter({ hasText: '本机 vnstat 历史' }).getByRole('button', { name: '填入' }).click()
    assert.equal(await page.locator('#plan-baseline-gb').inputValue(), '0.012')
    await saveSettings.click()
    await page.getByRole('dialog').waitFor({ state: 'detached' })
    await card.locator('.plan-brief').getByText('含期初', { exact: true }).waitFor()
    await card.locator('.plan-brief').getByText(/12 MB/).waitFor()

    await settings.click()
    await planToggle.uncheck()
    assert.ok(await saveSettings.isDisabled())
    await page.getByLabel(/确认清除现有套餐/).check()
    await saveSettings.click()
    await page.getByRole('dialog').waitFor({ state: 'detached' })
    assert.deepEqual(settingsWrites.slice(5), [null])
    assert.equal(await page.getByText('批量托管控制').count(), 0)
    await card.getByRole('button', { name: 'Xray 配置' }).click()
    assert.equal(await page.getByLabel('目标节点').inputValue(), id)
    assert.equal(await page.getByRole('tab', { name: 'Xray 配置' }).getAttribute('aria-selected'), 'true')
    await nav('节点')

    // A real reporter updates the manual token dialog. The page never sends reports.
    let browserReports = 0
    page.on('request', req => { if (req.url().endsWith('/reports')) browserReports++ })
    await page.getByRole('button', { name: '添加节点' }).click()
    await page.getByRole('button', { name: '手动创建节点' }).click()
    await page.getByRole('dialog').getByLabel('节点名称').fill('manual-' + width)
    const manualCreated = page.waitForResponse(r => r.url().endsWith('/api/v1/nodes') && r.request().method() === 'POST')
    await page.getByRole('button', { name: '创建并生成令牌' }).click()
    const manual = await (await manualCreated).json()
    await page.getByText('等待真实节点上报…').waitFor()
    assert.equal(await page.getByText('验证心跳').count(), 0)
    const report = await page.request.post(origin + '/api/v1/reports', {
      headers: { Authorization: 'Bearer ' + manual.token },
      data: { report_id: randomUUID(), uplink_bytes: 10, downlink_bytes: 12, active_connections: 1 },
    })
    assert.equal(report.status(), 200)
    await page.getByText('节点已上报上线').waitFor()
    assert.equal(browserReports, 0)
    await page.getByRole('button', { name: '完成' }).click()

    // Delete an active node from 详情与管理 -> 删除节点 (removes from node UI while keeping history)
    const activeDelName = 'delete-active-' + width
    const activeCreate = await page.request.post(origin + '/api/v1/nodes', {
      headers: { 'X-Nexus-Request': 'console' },
      data: { name: activeDelName },
    })
    assert.equal(activeCreate.status(), 200)
    const activeDel = await activeCreate.json()
    const activeDelBatch = await page.request.post(origin + '/api/v2/batches', {
      headers: { Authorization: 'Bearer ' + activeDel.token },
      data: {
        epoch: randomBytes(16).toString('hex'),
        seq: 1,
        skipped: 0,
        observed_ms: Date.now(),
        flows: [{
          id: 1,
          started_ms: Date.now() - 2000,
          ended_ms: Date.now(),
          network: 'tcp',
          source_ip: '203.0.113.88',
          source_port: 54321,
          domain: 'archive-keep.example',
          target_port: 443,
          inbound: 'vless',
          outbound: 'direct',
          uplink: 1200,
          downlink: 3400,
        }],
      },
    })
    assert.equal(activeDelBatch.status(), 200)
    await page.getByRole('button', { name: '刷新数据' }).click()
    const activeCard = page.locator('article.node-card').filter({ hasText: activeDelName })
    await activeCard.waitFor()
    await activeCard.locator('summary').filter({ hasText: '详情与管理' }).click()
    assert.equal(await activeCard.getByRole('button', { name: '撤销节点' }).count(), 0)
    await activeCard.getByRole('button', { name: '删除节点' }).click()
    const delDialog = page.getByRole('dialog', { name: '删除节点' })
    await delDialog.getByText(/历史流量与审计记录完整保留/).waitFor()
    await delDialog.getByRole('button', { name: '确认删除' }).click()
    await activeCard.waitFor({ state: 'detached' })
    const deletedReport = await page.request.post(origin + '/api/v1/reports', {
      headers: { Authorization: 'Bearer ' + activeDel.token },
      data: { report_id: randomUUID(), uplink_bytes: 1, downlink_bytes: 1, active_connections: 1 },
    })
    assert.equal(deletedReport.status(), 401)
    // Historical traffic of the deleted node remains queryable in Traffic Analysis.
    await nav('流量')
    await page.getByLabel('选择节点').selectOption(activeDel.id)
    await page.getByRole('button', { name: '目标域名' }).click()
    await page.locator('.breakdown-list').getByText('archive-keep.example').waitFor()
    await page.getByLabel('选择节点').selectOption('')
    await nav('节点')

    // Already-revoked legacy node exposes a direct 删除节点 button on its card
    const legacyName = 'legacy-revoked-' + width
    const legacyCreate = await page.request.post(origin + '/api/v1/nodes', {
      headers: { 'X-Nexus-Request': 'console' },
      data: { name: legacyName },
    })
    assert.equal(legacyCreate.status(), 200)
    const legacyNode = await legacyCreate.json()
    const legacyRevoke = await page.request.post(origin + '/api/v1/nodes/' + legacyNode.id + '/revoke', {
      headers: { 'X-Nexus-Request': 'console' },
      data: {},
    })
    assert.equal(legacyRevoke.status(), 200)
    await page.getByRole('button', { name: '刷新数据' }).click()
    const legacyCard = page.locator('article.node-card').filter({ hasText: legacyName })
    await legacyCard.waitFor()
    await legacyCard.locator('.tag.danger').filter({ hasText: '已撤销' }).waitFor()
    await legacyCard.getByRole('button', { name: '删除节点' }).click()
    await page.getByRole('dialog', { name: '删除节点' }).getByRole('button', { name: '确认删除' }).click()
    await legacyCard.waitFor({ state: 'detached' })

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
    await page.getByRole('tab', { name: '用户管理' }).click()
    await page.getByRole('button', { name: '节点原生策略' }).click()
    await page.getByLabel('策略节点').selectOption(id)
    const policyRow = page.locator('.subject-row').filter({ hasText: '小林' })
    await policyRow.waitFor()
    await page.locator('.subject-row').filter({ hasText: 'bbbb…bbbb' }).waitFor()
    assert.ok(!(await page.locator('.subject-row').allInnerTexts()).join('').includes(sample.user_id))
    await fits('policy-users')
    await policyRow.click()
    await page.getByLabel(/身份别名/).fill('alice-' + width)
    await page.getByLabel('备注', { exact: true }).fill('回归测试')
    await page.getByLabel(/自动重置周期/).fill('30')
    await page.getByLabel(/同时在线 IP 上限/).fill('2')
    await page.getByRole('button', { name: '保存更改' }).click()
    await page.locator('.subject-row').getByText('alice-' + width, { exact: true }).waitFor()
    await page.locator('.subject-row').getByText('每 30 天重置', { exact: true }).waitFor()
    await page.getByRole('tab', { name: 'IP 策略' }).click()
    assert.equal(await page.getByLabel('策略节点').inputValue(), id)
    await page.locator('.subject-row').filter({ hasText: '2001:db8::42' }).waitFor()
    await fits('access')

    // 5. Config -> Xray Core Tree, Canvas, Redacted Diff, Save & Subscriptions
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
    await page.getByRole('button', { name: '仅保存' }).click()
    await page.getByText(/已加密保存为新版本 v1/).waitFor()
    await fits('config')
    await page.getByRole('button', { name: 'JSON 原文', exact: true }).click()
    assert.equal(await page.getByLabel('Xray 配置原文').inputValue(), source.replace('31234', '31235'))

    const otherConfig = await page.request.post(origin + `/api/v1/nodes/${manual.id}/configs`, {
      headers: { 'X-Nexus-Request': 'console', 'If-Match': '"0"' },
      data: { text: '{"inbounds":[],"outbounds":[{"protocol":"freedom","tag":"other-node"}]}', save: true },
    })
    assert.ok(otherConfig.ok())
    await page.getByLabel('目标节点').selectOption(manual.id)
    await page.getByText(/已载入配置版本 v1/).waitFor()
    assert.ok((await page.getByLabel('Xray 配置原文').inputValue()).includes('other-node'))
    await page.getByLabel('目标节点').selectOption(id)
    await page.getByText(/已载入配置版本 v1/).waitFor()
    assert.equal(await page.getByLabel('Xray 配置原文').inputValue(), source.replace('31234', '31235'))

    // All additions now use the canvas. DNS and client inserts still use the structured editor.
    assert.equal(await page.getByText('快捷向导').count(), 0)
    await page.getByRole('button', { name: '可视化连线' }).click()
    await page.getByRole('button', { name: '添加客户端' }).click()
    const insertClient = page.getByRole('dialog', { name: '添加客户端' })
    await insertClient.getByRole('button', { name: '随机生成' }).click()
    await insertClient.getByRole('button', { name: '添加到草稿' }).click()
    await page.getByText(/已更新配置草稿/).waitFor()
    await page.getByRole('button', { name: '添加 DNS' }).click()
    await page.getByLabel('DNS 服务器地址').fill('192.0.2.1')
    await page.getByRole('button', { name: '添加到草稿' }).click()
    await page.getByText(/已更新配置草稿/).waitFor()
    await page.getByRole('button', { name: 'JSON 原文', exact: true }).click()
    const draft = await page.getByLabel('Xray 配置原文').inputValue()
    assert.ok(draft.includes('192.0.2.1') && draft.match(/"password"/g)?.length === 2)
    // Restore the one-client fixture before the simulated node applies it.
    await page.getByLabel('Xray 配置原文').fill(source.replace('31234', '31235'))
    await page.getByRole('button', { name: '校验', exact: true }).click()
    await page.getByText('配置结构校验通过').waitFor()
    await page.getByRole('button', { name: '可视化连线' }).click()
    await page.getByRole('button', { name: '新建出站' }).click()
    await page.getByLabel('出站标签 (tag)').fill('wiz-direct')
    await page.getByRole('button', { name: '添加出站' }).click()
    await page.getByText(/已新建出站「wiz-direct」/).waitFor()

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
    // Simulate managed node confirming v2 + reporting client pseudonym binding
    const ctrlRes = await page.request.post(origin + `/api/v1/nodes/${id}/manager`, {
      headers: { 'X-Nexus-Request': 'console' },
      data: { action: 'control_key', confirm: true },
    })
    assert.equal(ctrlRes.status(), 200)
    const { token: ctrlToken } = await ctrlRes.json()
    const beat1 = await page.request.post(origin + '/api/v2/control', {
      headers: { Authorization: 'Bearer ' + ctrlToken },
      data: { id: 0, result: '', state: 'running', version: '26.6.27', fingerprint: 'b'.repeat(64), uptime: 12 },
    })
    assert.equal(beat1.status(), 200)
    await page.getByLabel('刷新托管状态').click()
    await page.getByRole('button', { name: '保存并应用' }).waitFor()
    await page.getByRole('button', { name: 'JSON 原文', exact: true }).click()
    const raw = page.getByLabel('Xray 配置原文')
    await raw.fill((await raw.inputValue()).replace('31235', '31236'))
    await page.getByRole('button', { name: '保存并应用' }).click()
    const confirmation = page.getByRole('dialog')
    await confirmation.getByText(/自动回滚/).waitFor()
    await confirmation.getByText(/端口/).first().waitFor()
    assert.ok(!/fixture-only|sample-user-1|31236/.test(await confirmation.innerText()))
    const saving = page.waitForRequest(r => r.url().endsWith('/configs') && r.method() === 'POST' && r.postDataJSON().save)
    const applying = page.waitForResponse(r => r.url().endsWith('/manager') && r.request().method() === 'POST')
    await confirmation.getByRole('button', { name: '确认执行' }).click()
    assert.equal((await saving).headers()['if-match'], '"1"')
    const applyRes = await applying
    assert.equal(applyRes.status(), 202)
    assert.equal(applyRes.request().postDataJSON().revision, 2)
    const { operation_id: applyOpId } = await applyRes.json()
    await page.getByText(/v2 已保存，已下发操作/).waitFor()
    await page.getByRole('button', { name: '可视化连线' }).click()
    await page.locator('.io-right').filter({ hasText: 'relay-jp' }).locator('button[title="解除链式转发"]').click()
    const unlinkDiff = await page.locator('details.fold').innerText()
    assert.ok(unlinkDiff.includes('链式前置出站'), 'redacted diff missing dialerProxy label on existing outbound')
    await fits('canvas')

    const beat2 = await page.request.post(origin + '/api/v2/control', {
      headers: { Authorization: 'Bearer ' + ctrlToken },
      data: {
        id: applyOpId,
        result: 'confirmed',
        state: 'running',
        version: '26.6.27',
        fingerprint: 'b'.repeat(64),
        uptime: 15,
        clients: [
          {
            inbound_tag: 'fixture-sub',
            protocol: 'trojan',
            client_index: 0,
            label: 'pre-traffic@example.com',
            user_id: 'c'.repeat(32),
          },
        ],
      },
    })
    assert.equal(beat2.status(), 200)

    await page.getByLabel('配置版本').selectOption('1')
    await page.getByRole('button', { name: '应用 v1', exact: true }).waitFor()
    await page.getByLabel('配置版本').selectOption('2')
    await page.getByRole('button', { name: '应用 v2', exact: true }).waitFor()

    // Pre-traffic supervisor client binding immediately visible in Access tab
    await page.getByRole('tab', { name: '用户管理' }).click()
    await page.getByRole('button', { name: '节点原生策略' }).click()
    await page.getByLabel('策略节点').selectOption(id)
    await page.locator('.subject-row').filter({ hasText: 'pre-traffic@example.com' }).waitFor()

    // Unified Users tab: create user, sync to node inbound, toggle & verify no credential leak
    await page.getByRole('button', { name: '统一用户', exact: true }).click()
    const uname = 'user-' + width + '-' + randomBytes(2).toString('hex')
    await page.getByRole('button', { name: '新建用户' }).click()
    await page.locator('.pick-row').filter({ hasText: 'fixture-sub' }).first().waitFor()
    await page.getByLabel('用户名称 *').fill(uname)
    await page.getByLabel(/流量额度/).fill('50')
    await page.getByLabel(/自动重置周期/).fill('30')
    await page.getByRole('button', { name: '随机生成 UUID' }).click()
    await page.getByRole('button', { name: '随机生成强密码' }).click()
    await page.getByRole('button', { name: '创建用户' }).click()
    const userCard = page.locator('article.user-card').filter({ hasText: uname })
    await userCard.waitFor()
    await userCard.getByText('每 30 天重置').waitFor()
    assert.ok(!await page.getByLabel('目标节点').isVisible())
    const userMore = userCard.locator('summary')
    await userMore.click()
    await userCard.getByRole('button', { name: '同步并应用' }).waitFor()
    await userMore.click()
    await fits('users')

    // Confirm synced v3 on the simulated managed node so dynamic sub serves the user
    const beat3 = await page.request.post(origin + '/api/v2/control', {
      headers: { Authorization: 'Bearer ' + ctrlToken },
      data: { id: applyOpId, result: 'confirmed', state: 'running', version: '26.6.27', fingerprint: 'b'.repeat(64), uptime: 20 },
    })
    assert.equal(beat3.status(), 200)
    const job3 = await beat3.json()
    if (job3.id && job3.action === 'apply') {
      const beat4 = await page.request.post(origin + '/api/v2/control', {
        headers: { Authorization: 'Bearer ' + ctrlToken },
        data: {
          id: job3.id,
          result: 'confirmed',
          state: 'running',
          version: '26.6.27',
          fingerprint: 'd'.repeat(64),
          uptime: 22,
          clients: [
            {
              inbound_tag: 'fixture-sub',
              protocol: 'trojan',
              client_index: 1,
              label: uname,
              user_id: 'e'.repeat(32),
            },
          ],
        },
      })
      assert.equal(beat4.status(), 200)
    }

    // Subscriptions tab: unified routing, dynamic cross-node subscription, QR, multi-format fetch & legacy share links
    await userCard.getByRole('button', { name: '订阅', exact: true }).click()
    await page.getByText('绑定用户：' + uname).waitFor()
    assert.equal(await page.locator('#ds-user, #ds-fp, #ds-sort, #ds-interval, #ds-tpl').count(), 0)
    assert.equal(await page.getByRole('button', { name: /分流模板/ }).count(), 0)
    assert.equal(await page.getByText('分流与更新说明').count(), 0)
    assert.equal(await page.getByText('预览节点').count(), 0)
    assert.equal(await page.locator('#ds-name').inputValue(), uname)
    const subTitle = '动态订阅-' + width
    await page.getByLabel('订阅名称 *').fill(subTitle)
    await page.locator('#ds-days').fill('90')
    await page.getByText(/将下发/).waitFor()
    const updatedPreview = page.waitForRequest(r => r.url().endsWith('/subscriptions') && r.method() === 'POST'
      && r.postDataJSON().action === 'preview' && r.postDataJSON().target === 'singbox' && r.postDataJSON().options.exclude === 'unused')
    await page.locator('#ds-target').selectOption('singbox')
    await page.locator('#ds-exc').fill('unused')
    await updatedPreview
    await page.locator('.preview-box strong').filter({ hasText: 'singbox' }).waitFor()
    await page.locator('#ds-exc').fill('')
    await page.locator('#ds-target').selectOption('auto')
    await page.getByText(/将下发/).waitFor()
    await page.getByRole('button', { name: '签发动态订阅' }).click()
    const qrDialog = page.locator('.qr-dialog-body')
    await qrDialog.waitFor()
    await qrDialog.getByText(/在 Clash 的 PROXY/).waitFor()
    assert.ok((await qrDialog.locator('svg.qr-svg path').getAttribute('d')).length > 50, 'local QR SVG empty')
    const subUrlText = (await qrDialog.locator('code').innerText()).trim()
    assert.match(subUrlText, /\/sub\/ns_[0-9A-Za-z_-]{43}$/)
    await fits('sub-qr')
    await page.getByRole('button', { name: '我已妥善保存' }).click()

    // Verify /sub/{token} across Clash, sing-box, Xray, Base64 & zero-JS stealth HTML portal
    const subPath = new URL(subUrlText).pathname
    const clashRes = await page.request.get(origin + subPath + '?target=clash')
    assert.equal(clashRes.status(), 200)
    assert.ok(clashRes.headers()['subscription-userinfo']?.includes('total='), 'missing Subscription-Userinfo')
    assert.ok(clashRes.headers()['profile-title']?.startsWith('base64:'), 'missing Profile-Title')
    const yaml = await clashRes.text()
    assert.match(yaml, /type: select[\s\S]+自动选择[\s\S]+type: url-test/)
    assert.ok(Buffer.byteLength(yaml) < 4 * 1024 * 1024 && !yaml.includes('rule-providers:'))
    assert.ok(yaml.includes('geox-url:') && yaml.includes('geo-auto-update: true') && yaml.includes('geo-update-interval: 24'))
    assert.match(yaml, /rules:\n  - GEOSITE,category-ads-all,REJECT[\s\S]+GEOSITE,google-cn,DIRECT[\s\S]+DOMAIN-SUFFIX,google\.com,PROXY/)
    assert.ok(yaml.includes('GEOSITE,cn,DIRECT') && yaml.includes('GEOIP,CN,DIRECT,no-resolve'))
    assert.ok(yaml.includes('DOMAIN-SUFFIX,steampowered.com,PROXY') && yaml.endsWith('MATCH,PROXY\n'))

    const singRes = await page.request.get(origin + subPath + '?target=singbox')
    assert.equal(singRes.status(), 200)
    const singJson = await singRes.json()
    assert.equal(singJson.route.final, 'proxy')
    assert.equal(singJson.route.rules[0].action, 'reject')
    assert.ok(singJson.route.rules[0].domain_suffix.includes('adservice.google.com'))
    assert.equal(singJson.outbounds.find(o => o.type === 'selector').default, 'auto')

    const xrayRes = await page.request.get(origin + subPath + '?target=xray')
    assert.equal(xrayRes.status(), 200)
    const xrayJson = await xrayRes.json()
    assert.ok(Array.isArray(xrayJson.outbounds) && xrayJson.outbounds.length >= 2, 'invalid Xray JSON')

    const getSubscription = async () => (await (await page.request.get(origin + '/api/v1/subscriptions')).json())
      .subscriptions.find(s => s.name === subTitle)
    const createdSub = await getSubscription()
    assert.equal(createdSub.options.allow_portal, false)
    const legacyOptions = { ...createdSub.options, allow_portal: true, udp: false, emoji: false, fingerprint: 'ios', sort: 'name', update_interval: 12 }
    const legacy = await page.request.post(origin + '/api/v1/subscriptions', {
      headers: { 'X-Nexus-Request': 'console' },
      data: { action: 'update', id: createdSub.id, user_id: createdSub.user_id, name: subTitle, options: legacyOptions, days: 0 },
    })
    assert.ok(legacy.ok())
    await page.getByRole('tab', { name: '用户管理' }).click()
    await userMore.click()
    await userCard.getByTitle('编辑节点原生策略').filter({ hasText: name }).click()
    await page.getByRole('dialog').getByText(/节点限制/).waitFor()
    assert.equal(await page.getByLabel('策略节点').inputValue(), id)
    await page.getByRole('dialog').getByRole('button', { name: '取消' }).click()
    await page.getByRole('button', { name: '统一用户', exact: true }).click()
    await userCard.getByRole('button', { name: /订阅.*1/ }).click()
    await page.getByText('用户：' + uname, { exact: true }).waitFor()
    await page.getByRole('button', { name: '为 ' + uname + ' 新建订阅' }).waitFor()
    const subRow = page.locator('.sub-row').filter({ hasText: subTitle })
    await subRow.waitFor()
    assert.equal(await page.getByRole('dialog').count(), 0)
    await subRow.getByRole('button', { name: '编辑' }).click()
    const expiry = page.getByLabel('到期方式')
    assert.equal(await expiry.locator('option:checked').innerText(), '保持原到期日')
    await expiry.selectOption({ label: '重新设置有效天数' })
    assert.equal(await page.locator('#ds-days').getAttribute('min'), '1')
    await page.locator('#ds-days').fill('0')
    await page.getByRole('button', { name: '保存修改' }).click()
    await page.getByText('有效天数须为 1–3650 的整数').waitFor()
    await expiry.selectOption({ label: '保持原到期日' })
    await page.getByRole('button', { name: '保存修改' }).click()
    await page.getByText(/原订阅链接保持不变/).waitFor()
    const edited = await getSubscription()
    assert.deepEqual(edited.options, legacyOptions)
    assert.equal(edited.expires_at, createdSub.expires_at)
    await page.getByRole('button', { name: '清除筛选' }).click()
    const portalRes = await page.request.get(origin + subPath, {
      headers: { Accept: 'text/html', 'User-Agent': 'Mozilla/5.0' },
    })
    assert.equal(portalRes.status(), 200)
    const portalHtml = await portalRes.text()
    assert.ok(portalHtml.includes('<svg') && !portalHtml.includes('<script'), 'portal missing QR or has script')
    assert.ok(!/xray\s*nexus/i.test(portalHtml), 'portal leaked product brand')
    const pin = portalHtml.match(/href="([^"]+\?target=xray&amp;node=[^"]+)"/)
    assert.ok(pin, 'missing pinned Xray configuration')
    const pinUrl = new URL(pin[1].replaceAll('&amp;', '&').replaceAll('&#43;', '+'))
    assert.equal(pinUrl.pathname, subPath)
    const pinnedRes = await page.request.get(origin + subPath + pinUrl.search)
    assert.equal(pinnedRes.status(), 200)
    const pinned = await pinnedRes.json()
    assert.deepEqual(pinned.outbounds.map(o => o.tag), ['direct', 'node/' + pinUrl.searchParams.get('node'), 'block'])
    assert.equal(pinned.outbounds[2].protocol, 'blackhole')
    assert.equal(pinned.routing.rules[0].outboundTag, 'block')
    assert.ok(pinned.routing.rules[0].domain.includes('domain:adservice.google.com'))
    assert.equal(pinned.routing.rules.at(-1).outboundTag, pinned.outbounds[1].tag)
    assert.equal(pinned.routing.rules.at(-1).network, 'tcp,udp')
    assert.equal(pinned.observatory, undefined)

    // Instant single-node share links + per-link local QR
    assert.equal(await page.locator('.pick-item').count(), 0)
    const shareToggle = page.getByText('单节点即时分享链接')
    await shareToggle.click()
    await page.locator('.pick-item').first().waitFor()
    assert.equal(await page.getByLabel('分享节点').inputValue(), id)
    await page.getByLabel('对外主机名或 IP').fill('test.example')
    await page.getByRole('button', { name: '导出分享链接' }).click()
    await page.locator('code').filter({ hasText: 'trojan://' }).first().waitFor()
    await page.getByRole('button', { name: '二维码', exact: true }).first().click()
    assert.ok((await page.locator('svg.qr-svg path').first().getAttribute('d')).length > 50, 'share link QR empty')
    await page.locator('.overlay').getByRole('button', { name: '关闭' }).click()
    await page.getByRole('button', { name: '隐藏凭据' }).click()
    await shareToggle.click()
    await page.locator('.pick-item').first().waitFor({ state: 'detached' })
    await fits('subs')

    // Rotate & revoke dynamic subscription and confirm old/revoked tokens return 404
    await subRow.getByRole('button', { name: '重置地址' }).click()
    await page.getByText(/所有客户端的旧订阅地址将立即失效/).waitFor()
    await page.getByRole('dialog').getByRole('button', { name: '取消' }).click()
    assert.equal((await page.request.get(origin + subPath)).status(), 200)
    await subRow.getByRole('button', { name: '重置地址' }).click()
    await page.getByRole('button', { name: '确认重置地址' }).click()
    const rotatedUrl = (await page.locator('.qr-dialog-body code').innerText()).trim()
    await page.getByRole('button', { name: '我已妥善保存' }).click()
    assert.equal((await page.request.get(origin + subPath)).status(), 404)
    assert.equal((await page.request.get(origin + new URL(rotatedUrl).pathname)).status(), 200)
    await subRow.getByRole('button', { name: '撤销' }).click()
    await page.getByRole('dialog').getByText(/操作不可恢复/).waitFor()
    assert.equal((await page.request.get(origin + new URL(rotatedUrl).pathname)).status(), 200)
    await page.getByRole('button', { name: '确认撤销' }).click()
    await subRow.waitFor({ state: 'detached' })
    assert.equal((await page.request.get(origin + new URL(rotatedUrl).pathname)).status(), 404)

    // A failed dispatch must leave the newly encrypted revision ready for retry.
    const active = await page.request.post(origin + '/api/v2/control', {
      headers: { Authorization: 'Bearer ' + ctrlToken },
      data: { id: 0, result: '', state: 'running', version: '26.6.27', fingerprint: 'd'.repeat(64), uptime: 40 },
    })
    assert.equal(active.status(), 200)
    await page.getByRole('tab', { name: 'Xray 配置' }).click()
    await page.getByText('运行 v3', { exact: true }).waitFor()
    await page.getByLabel('配置版本').selectOption('3')
    await page.getByRole('button', { name: 'JSON 原文', exact: true }).click()
    await page.getByRole('button', { name: '应用 v3', exact: true }).waitFor()
    await raw.fill((await raw.inputValue()).replace('31236', '31237'))
    await page.getByRole('button', { name: '保存并应用' }).click()
    await confirmation.getByText(/对比运行中 v3/).waitFor()
    await page.route(origin + `/api/v1/nodes/${id}/manager`, route => route.abort(), { times: 1 })
    await confirmation.getByRole('button', { name: '确认执行' }).click()
    await page.getByText(/v4 已保存，应用下发失败/).waitFor()
    await page.getByRole('button', { name: '应用 v4', exact: true }).waitFor()
    await raw.fill((await raw.inputValue()).replace('31237', '31238'))
    await page.getByRole('button', { name: '仅保存' }).click()
    await page.getByText(/已加密保存为新版本 v5/).waitFor()

    // A user's usage row opens analysis filtered by that user.
    await page.getByRole('tab', { name: '用户管理' }).click()
    await userCard.getByRole('button', { name: /流量明细/ }).click()
    await page.locator('.chip').filter({ hasText: uname }).waitFor()

    // 6. System -> Alerts & Probes, Security & API Token, Audit Log
    await nav('系统')
    await page.getByText('hk-exit').first().waitFor()
    await page.getByRole('button', { name: '调整阈值' }).click()
    await page.getByLabel(/CPU 阈值/).fill('91')
    await page.getByRole('button', { name: '保存并评估' }).click()
    await page.getByText(/告警阈值已保存/).waitFor()
    await fits('alerts')

    await page.getByRole('tab', { name: '安全与证书' }).click()
    await page.getByRole('button', { name: '开启两步验证' }).click()
    const totp = page.getByRole('dialog')
    await totp.locator('input[type=password]').fill(password)
    await totp.getByRole('button', { name: '验证密码并生成密钥' }).click()
    await totp.getByRole('img', { name: '两步验证二维码' }).waitFor()
    assert.ok(/^[A-Z2-7]+$/.test(await totp.locator('code').innerText()))
    await totp.getByRole('button', { name: '关闭', exact: true }).click()
    await page.getByRole('button', { name: '新建令牌' }).click()
    await page.getByLabel('令牌名称').fill('test-' + name)
    await page.getByLabel('管理员密码确认').fill(password)
    await page.getByRole('button', { name: '确认签发' }).click()
    await page.getByRole('button', { name: '已保存并隐藏' }).click()
    await page.getByText('test-' + name, { exact: true }).waitFor()
    await fits('security')

    await page.getByRole('tab', { name: '审计日志' }).click()
    await page.getByRole('region', { name: '审计日志' }).waitFor()
    await page.getByText('签发 API 令牌', { exact: true }).first().waitFor()
    await page.locator('.list-row').filter({ hasText: name }).first().waitFor()
    const allRecords = page.getByRole('button', { name: /查看全部记录/ })
    if (await allRecords.isVisible()) {
      assert.equal(await page.locator('.list-row').count(), 10)
      await allRecords.click()
      assert.ok(await page.locator('.list-row').count() > 10)
      await page.getByText('删除节点', { exact: true }).first().waitFor()
      await page.getByRole('button', { name: '收起' }).click()
    } else {
      await page.getByText('删除节点', { exact: true }).first().waitFor()
    }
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
