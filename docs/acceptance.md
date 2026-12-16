# 开发与验收记录

最新安全检查请看[发布包和开发树安全复核](security-review.md)。以下较早的功能验收结果只对应当时的构建。

依据[功能清单](requirements.md#2-功能清单与验收入口)和[实验矩阵](experiments/README.md#3-下一轮验证顺序与通过条件)逐项验收。2026-12-14 开始，已发布基线为 `0.1.0-preview.1`。开发树与公开标签分别记录。局部用例通过只代表已测路径。

| 范围 | 开发树已验证路径 | 正式验收仍需覆盖 |
|---|---|---|
| F01 仪表盘 | 业务与网卡分列、CPU、趋势、套餐 | 浏览器到端点持续刷新延迟 |
| F02 流量分析 | 8 类交叉、归属库样本、分类、Top N、CSV、图表跨页联动、用户身份维度 | 大规模历史与大规则库性能 |
| F03 来源 IP | 详情、排名、备注、策略 | 非回环 IPv6 与归属库覆盖 |
| F04 实时连接 | 双向增量、终态、TCP 选择性断开 | XUDP 重挂接、传输组合覆盖 |
| F05–06 入站与出站 | JSONC 字段编辑、向导追加、可视化入站-出站拖动连线与链式转发（`dialerProxy`）、脱敏变更清单、真实入站和出口转发 | 全部协议与传输组合、链式兼容 |
| F07 用户 | 并发、禁用、过期、额度与重置、跨节点身份别名 | 不同协议的准入边界 |
| F08 核心 | 独立托管、校验、冲突恢复、离线迁移预检（双架构）、单机 SQLite 模式 | 真实 systemd PID 1 迁移切换、热更新 |
| F09–10 路由与 DNS | 路由指向、编辑保真、断引用、向导追加 | 健康探测、均衡选择、解析故障切换 |
| F11 订阅 | 分享链接、订阅签发与失效 | 客户端实机导入 |
| F12 证书 | 手动导入、加密、HTTPS、热替换 | 公共 CA 续期与代理证书生命周期 |
| F13 系统 | Linux 主机指标、网卡累计与重置、上一账期对比、工作日预测、出站探测 | 厂商账单校准 |
| F14 安全 | TOTP、恢复码、API 权限与撤销 | 反代、完整权限及审计路径 |
| F15 告警 | 回环通知、去重、恢复、出站不可达探测与恢复 | 外部渠道真实送达、冷却策略 |
| F16 数据 | 分层汇总、迟到数据、脱敏、加密恢复 | 实际容量、整机恢复 |
| F17 更新 | 本地签名源校验、两阶段崩溃恢复与回滚激活重验 | 真实 systemd 联调 |
| F18 多节点 | 离线转发补报、入口/中转/未归属口径、v1 防重拒收、逐节点批量控制 | 真实多机跨网联调 |

## 验证次序

1. 在隔离 Linux 网络中将两个本机来源分别连向受控端点。使用不等长的双向有效载荷，保持连接时核读增量，关闭后逐流逐方向与收发端核对。常规复制与 splice 分开跑。停采集器后代理仍须继续转发。
2. 接入独立 PostgreSQL 测试库，重放累计快照、乱序、重复、重启、写入失败及不可恢复窗口。对照节点、小计、分类、流量筛选与导出。
3. 严格按 T2–T7 扩充协议、策略、故障、界面、迁移和发布验证。每项分别记录环境、断言及仍未覆盖的范围。禁止用兼容执行的结果代替原生性能结论。

## 2026-12-14 · 开发树实测

以下结果由主助手在隔离环境执行。Linux ARM64 使用本机虚拟化，AMD64 使用兼容执行，未改动线上服务。复现方式见[采集与测试](node.md)。

- T1、T2 部分通过。在 Xray v26.11.9 的 SOCKS5 → Freedom 回环中，两个 IP 共用一名用户，第三条流与第一条流共用 IP 而用户不同。自动复制、禁用 splice 两组分别核验连接存续时的实际增量、每流 17 B 尾包、关闭终值、移除终态和 ACK 重传。额外复跑原生 Stats 探针，保持时三次累计下载 1,048,576、2,097,152、2,097,169 B 均一致，日志分别命中和未命中 splice 分支。尚未测正式性能目标。
- T3 部分通过。隔离 VLESS + REALITY + Vision、两个来源同一用户、Shadowsocks 2022 AES-256-GCM 中转与 Freedom 直连各一条。内层 TLS 记录与核心累计逐方向一致。一次 ARM64 对照中，关闭后中转为 5,703 / 1,053,013 B，直连为 2,384 / 68,637 B。普通 HTTPS 测试页返回 200。使用临时端口和自签测试站，仅允许本机两个临时业务端点。未验证真实 Caddy、旧核心、VLESS 协议层回落或用户实际分流。已用无 Email 的 UUID 验证本地假名化。
- T3 其他用例。ARM64 与兼容执行的 AMD64 已跑通 SOCKS UDP 单关联双目标，上下行分别为 26 / 38 B 和 42 / 63 B。VLESS/TCP 入站 Mux、XHTTP packet-up、WebSocket、gRPC，VMess/TCP 和 Trojan/TCP 各两条并发流，关闭第一条后第二条继续传输并单独结算。ARM64 加测 XHTTP `stream-up`、`stream-one`，以及 VLESS XUDP 同一关联的两个 UDP 目标，逐目标载荷、承载标识和用户 HMAC 均核对通过。未覆盖 XUDP 重挂接、所有协议的 IPv6 转发或各传输组合。
- T4 部分通过。真实核心、Go Agent、Go 中央端和 PostgreSQL 18 在同一断网 Linux 测试环境运行。中央端停机和 Agent 停止期间转发可用，恢复后对账上行 9,211 B、下行 1,114,293 B。24 次并发重放仅一次入账。验证同号异内容、跳号、流缺失、累计回退和旧代次回流拒绝，重启后新代次从零计量。队列持久化、上限和不匹配 ACK 另有单测。另测 8 个回环来源共用两个账号的 256 条 TCP 短流，全部在采集器启动前关闭。恢复后上行 8,192 B、下行 37,760 B，各来源与账号的次数和字节全部一致，重启 Agent 总量未增加。另有磁盘满故障注入，见下文。长期压力待测。
- F02–F04 部分通过。八类组合查询、精确 IP 筛选、Top N 与其余、未知、搜索和 CSV 与上述真实数据对账。独立浏览器测试以 API 构造受控 IPv6 和域名数据，1366、390、320 像素宽度分别验证登录、连接展开及关闭、交叉筛选、CSV 下载、IP 下钻、退出。修复窄屏文字与状态圆点样式冲突并增加断言。规则、归属地和控制的增量测试见后续条目。
- F01、F13、T5 部分通过。Linux 实读回环网卡并用固定样本验证默认路由选择、CPU 忙闲差、内存、负载、磁盘、网卡重建及累计值回退。PostgreSQL 检查重复采样不重复扣量、方向切换与套餐独立于业务量。账期测试覆盖 31 日重置、闰年、跨年、夏令时、自定义天数、超额和覆盖不足。尚无厂商读数、工作日模型和跨期对比。
- F04 部分通过。真实 SOCKS5 TCP 两连接同一账号，只对其中一条发起断开，目标收到 EOF，同一用户的另一条仍可下载 73 B。旧代次请求拒绝、相同请求复用操作号、收到终态才显示确认。当前不开放 UDP 和 Mux 单流取消。
- F05、F06、F08、T6 部分通过。JSONC 逐字段改写保留注释、其他字段、大整数和凭据，拒绝重复键、循环引用、端口越界。Go 模糊测试 15 秒一次运行共执行 809,907 例。配置使用节点与版本绑定的 AES-GCM 密文，修改密文、跨版本替换、过期编辑与未携带版本号分别拒绝。中央进程重启后读取原版本一致。
- F08、T4、T7 部分通过。Linux ARM64 真实 Xray 核心无效候选不重启，端口占用时通过核心静态检查但启动失败，自动恢复旧端口并完成 SOCKS 握手。覆盖核心进程被杀、保留显式停机意图、模拟未提交切换后恢复、托管与上报凭据隔离、撤销令牌后原代理继续运行。约 17 MiB 的嵌入式节点包通过托管测试。一次开发构建的 ARM64 和 AMD64 节点程序为 17,891,452 B 与 19,722,364 B，均不含中央 Web 与数据库。Debian 12 容器中 systemd-analyze verify 校验两个单元，临时目录安装及拒绝覆盖通过。尚未在真实 systemd PID 1 上启动或测原生 AMD64 性能。
- F03、F07 部分通过。真实托管核心上验证登录账号并发 IP/连接限制、名额释放、禁用、到期、软额度、重置不清历史、IP 规则和白名单确认。另以 32 路并发验证 3 个名额及重复释放，错误规则不覆盖旧策略。策略只管可辨识的对象，软额度不保证精确截断。未验每种协议或用户跨节点关联。
- F14 部分通过。用标准时间向量和独立 Python 实现验证 TOTP。重复动态码和重复恢复码被拒绝，API 令牌权限隔离、撤销、IP 网段拒绝优先测试通过。管理端浏览器回归覆盖签发只读令牌。实际反代、不同身份角色和完整审计范围仍待验证。
- F02 部分通过。域名边界、国际化域名、正则、CIDR、GeoSite 测试数据、IPv4/IPv6 最长匹配、规则优先级、未知、异常文件均有单测。端到端验证同域名变更前后分别计入原分类 777 B 和新分类 121 B。未安装第三方地理数据，未测大库性能。
- F11 部分通过。动态生成的测试凭据验证 VLESS REALITY 仅导出所选账号和推导出的公钥，不泄露私钥或其他账号。Shadowsocks 2022 订阅只允许签发已应用版本，验证重置后旧地址失效、撤销后返回 404。浏览器覆盖 Trojan TLS 分享。尚未实测各客户端导入效果。
- F12 部分通过。容器内生成两个临时域名证书，逐个验证导入、拒绝不匹配的私钥、用信任根执行 HTTPS 健康检查、安全 Cookie 及热替换。未向公共 CA 提交申请，未完成真实 ACME 续期演练。当前证书服务面向管理端。
- F15 部分通过。隔离回环中两个节点分别触发流量告警，重复评估未产生新事件，恢复后两个事件均结束。仅向临时本地 Webhook 核对触发和恢复消息，未发送实际 Telegram 或邮件。待验出站连通检查、第三方通知送达、数据库故障兜底与冷却策略。
- F16 部分通过。历史样本跨 92 天，验证重复汇总后 308 B 不变，迟到补报 17 B 后合计 325 B。低精度历史的精细查询被拒绝。脱敏 CSV 省略原筛选值、替换敏感分组值。加密备份解密到新库，节点、版本、操作、总字节数一致，新实例通过健康检查。错误密钥、截断与篡改测试均拒绝。该演练未还原独立节点文件或验证灾难恢复的时间点目标。

- F17 部分通过。采用本地临时 HTTPS 源和随机 Ed25519 密钥，核验错误签名、内容摘要不符、过期、架构不符、文件路径越界、降级及重复安装拒绝。模拟启动失败会恢复原文件并再次调用激活函数。未使用真实发布密钥，未替换任何系统文件。
- T2 零拷贝回归。开发树改为按管道写入目标 TCP 套接字成功返回的长度累计。Linux ARM64 实测跟踪版本，接收 2,097,169 B 时两端系统调用成功搬运量合计 4,194,338 B，应用层只记一次。禁用拼接时系统调用量为 0。单独检查 1,300,070 B 数据一致性、半关闭后的反向发送、非 TCP 包装回退、读超时和接收端施加背压时的写超时。25 次关闭阻塞读取后文件描述符未增加。测试脚本为 [test-splice.sh](../scripts/test-splice.sh)。
- T3、F03、F05、F09、F10 局部回归通过。将 DNS Hosts 指向测试回环，HTTP CONNECT 入站在 IPv6 上监听。IPv6 目标命中 IP 与入站规则，域名目标走仅一个候选的均衡器，实际出口标签与预期一致。两条连接按上行和下行分别为 171 / 701 B、172 / 702 B。未验多候选均衡分布及出口故障转移。
- T4 故障注入通过。4 MiB 独立 tmpfs 真实写满后，Agent 暂停确认，原连接继续传输。释放空间后，累计 531 B 上行和 1,048,716 B 下行，终态活跃数为零。另在专用 PostgreSQL 测试库令回执表拒写，验证事务中的代次、游标、回执、用户用量、小时与分钟聚合、缺口七个表无残留。恢复后重试、重复与冲突分别得到预期结果。
- F15 追加验证。使用隔离 Linux 下的临时信任根和本地 SMTP 测试接收端验证 STARTTLS、证书、认证、收件人和正文，服务拒绝 TLS 后不降级发送。Telegram 和 Webhook 的请求方法、字段、拒绝重定向及 429、503 处理通过进程内传输替身验证。未外发通知。
- T5 首次规模对照。在 Linux ARM64、PostgreSQL 18 内存盘上逐档写 20 批，每批额外执行四类分析，每 5 批重发一批。每次核对总量、Top N 和其余以及新建次数。下表 p95 采用最近秩，包含客户端与 API 耗时。结束时数据库 30,799,551 B，分钟表含索引 17,580,032 B，当时保留 WAL 83,886,080 B。仅测开发环境，未采样 WAL 峰值或真实磁盘同步延迟。

| 每批维度组合 | 连接数 | 字节合计 | 写入 p95 | 查询 p95 |
|---:|---:|---:|---:|---:|
| 8 | 160 | 4,080 | 1.58 ms | 0.53 ms |
| 128 | 2,560 | 218,880 | 10.52 ms | 0.86 ms |
| 2,048 | 40,960 | 42,823,680 | 113.28 ms | 5.77 ms |

- 双架构兼容性。Linux ARM64 和兼容执行的 AMD64 均复验 splice 跟踪、超时和描述符清理、HTTP IPv6、Vision + SS 2022、Mux、UDP 等上述路径。AMD64 兼容执行只能提供功能证据。另在开发机原生 Go ARM64 微基准中，单次上下行计数回调各一次未发生堆分配，采集 4,096 条连接的一份内存快照平均分配约 787 KB，不含编码、队列或数据库。
- Docker 升级。临时 Compose 先以已发布的 0.1.0-preview.1 写入 4,225 B 与操作记录，停止容器并保留卷，再以本地开发镜像升级到第 13 次迁移。验证已撤销令牌、原记录、总量不变，旧数据归属为未知。三档浏览器宽度通过原有用例，随后完成加密备份、独立库恢复与新实例启动。新多节点操作未计入这一轮。

## 新增边界用例

- 计量包体。4,096 条流，入站、出站及域名均使用最长的合法特殊字符标签。含 `&` 时原 JSON 编码产生 20,327,443 B，超过 8 MiB 上限，后续批次会因首批未确认而阻塞。改为关闭内部消息的 HTML 字符转义后，`TestAllValidLabelsFitReceiver` 在竞态检测下通过。含 `&`、双引号、Unicode 行分隔符三种消息分别为 4,783,123、7,891,987、7,867,411 B。逐条核验顺序、终态、计数、标签、503 后重传原字节和 ACK 后释放槽位。
- 更新恢复。模拟在切换后、首次回滚期间各中断一次，关闭临时发布源后再调用恢复。初次复现时原文件已恢复但健康检查未重试；两阶段 `.pending`（`staged`/`activated`）改造后，修复 `restore()` 先完成回滚激活再删除 `.pending` 并补充 `previous_sha256` 校验。`go test -race -v ./internal/release` 全部 10 项（含 `interrupted_recovery`）通过。

## 2026-12-14 · 第二轮开发树实测

以下项目均由主助手在隔离环境中亲自复测，未改动线上服务：

- **独立单机单文件（SQLite + 内嵌 Web + 内嵌 Xray-core）**。`scripts/build-standalone.sh` 构建出 Linux ARM64 **24,051,836 B（约 22.9 MiB）** 与 Linux AMD64 **26,050,684 B（约 24.8 MiB）** 单二进制（均低于 80 MB 目标）。在 1 核、512 MiB、`--network none`、零 PostgreSQL 容器中双架构通过 `scripts/test-standalone.sh`：SQLite WAL 12 路并发重传去重、409 冲突/跳号、维度与 Top N、CSV/脱敏导出、加密配置版本与端口占用回滚、面板进程遭 `SIGKILL` 期间代理保持转发并由队列重启补账至 `440 B 上行 / 19,917 B 下行`、错密钥拒绝启动、SQLite 完整性校验通过且日志/数据库零明文凭据。ARM64 四进程（面板 + Agent + 托管 + Xray）汇总 PSS **100,079 KiB（97.7 MiB）**、RSS 116,468 KiB；AMD64 兼容执行内存不作原生指标。专项核验单机 `overview.version` 与 `VERSION` 对齐、`systems` 返回真实今日/本月业务流量、`analysis?group=identity` 正常折叠返回。单机模式运行期零 PostgreSQL 连接，但源码尚未按 `!standalone` 拆分 `pgx` 编译依赖。
- **单机安装脚本**。`NEXUS_TEST_INSTALL_SINGLE=1 python3 scripts/check-install.py` 通过 `install-node.sh` 与 `install-standalone.sh`，核对 0700/0600 凭据权限、二次运行拒绝覆盖、保留已有 `xray.service`，以及 `xray-nexus-panel.service` 与 `xray-nexus.service.d/panel.conf`（`Wants=` 单向拉起、面板停启不影响核心）。尚未在真实 systemd PID 1 宿主机启动。
- **离线迁移预检与可恢复切换**。`cmd/migrate` 在 Linux ARM64 与兼容执行 AMD64 隔离容器中均通过 `scripts/test-migration.sh`：使用真实 Xray 执行 `run -test`、保留含注释/大整数的原 JSONC 逐字节副本、创建 0700/0600 stage、拒绝覆盖已有目录、拒绝 5 类损坏/断引用/重复键配置、标准输出与错误零凭据泄露。`switch`/`restore` 的 systemd 实机联调待补。
- **多节点归属、身份别名与防重复入账**。`scripts/test-pipeline.sh` 全套 18 组用例通过：`check_fleet` 验证 333 B 节点合计 = 111 B 入口 + 111 B 中转 + 111 B 未归属、迟到批次保留原角色、跨角色变更边界增量保持未归属、已迁移 v2 节点拒绝新 v1 上报（409）、跨节点用户身份别名。专项 PostgreSQL 核验 `identity` 联合 `node`/`user_id`/`q` 查询无列歧义，且 `traffic.minute` 21 列写入完整保留 `rule_id`、`source_geo`、`target_geo`。
- **出站健康检查与告警**。`NEXUS_TEST_EGRESS=1 scripts/test-pipeline.sh` 通过：隔离容器内通过本地回环 SOCKS5 探测自签 HTTPS 目标，拒绝 302 跳转，采样与告警响应零 URL 泄露，验证 `outbound` 告警触发、去重与恢复（204）。
- **账期对比与工作日预测**。`go test -race ./internal/billing` 全部通过；专项 PostgreSQL 测试验证 14 天周期的 `forecast.previous.used`（77,777 B，仅计指定方向且与当期分离）、`coverage`（监控起点晚于上期起点时从 `true` 变为 `false`）以及 `forecast.seasonal_predicted`（精确预测 2,200 B，缺失任一已完成日时返回 `null`）。
- **控制台全面重构（5 栏导航 + 浅/深双主题）与构建清理验证**。彻底重写 `web/src/`（精简为「概览 / 流量 / 节点 / 配置 / 系统」5 栏桌面侧边栏 + 移动端底部 5 栏导航，内置浅色/深色主题切换），移除重型 UI 组件库渲染依赖，构建产物收窄为 1 个 JS chunk（约 754 KB / gzip 254 KB）+ 1 个 CSS（23.6 KB / gzip 5.1 KB），同步使 ARM64 独立单机二进制降至 **23,920,764 B（约 22.8 MiB）** 并复测通过 `scripts/test-standalone.sh`（四进程 PSS 100,335 KiB）。`scripts/check-assets.py` 连续构建验证零残留且保留 `mark.svg`。本地开发镜像（`.dockerignore` 同步放行 `web/src/**`）复跑通过 `0.1.0-preview.1` 升级（13 次迁移保留 4,225 B 且不追溯角色）、`web/tests/console.mjs` 1366/390/320 三档全量回归（涵盖概览、实时连接抽屉与断开、多维分析/分类规则/CSV、节点角色/套餐预测/出站探测/批量托管控制、用户与 IP 策略/身份别名、Xray 树形编辑/快捷向导/脱敏变更清单零凭据泄露/大整数保真/订阅导出、告警阈值/只读 API 令牌/审计日志及退出登录，全程零 JS/HTTP 报错及零横向溢出）与 `age` 加密备份独立库恢复。
- **节点一键脚本安装（GitHub 托管）与管理端自动发现**。新增数据库迁移 `014.sql`、`internal/central/enroll.go`（`GET/POST /api/v1/enrollments`、`POST /api/v2/enroll`）、独立可托管安装脚本 [scripts/install.sh](../scripts/install.sh)、发布流 [.github/workflows/release-node.yml](../.github/workflows/release-node.yml) 与控制台 `NodeTokenModal.vue` 一键复制/实时自动发现界面。`go test -race ./...`（含 `enroll_test.go` 隐身错误口径、IP 白名单与限流单测）、`scripts/check-assets.py` 与登录前隐身资产扫描均通过；`NEXUS_TEST_UPGRADE_FROM=zhousj6/xray-nexus:0.1.0-preview.1 NEXUS_TEST_UI=1 NEXUS_TEST_BACKUP=1 scripts/docker-smoke.sh` 全量通过，含 14 次升级迁移、`scripts/check-enroll.py`（以 `sh < scripts/install.sh` 管道方式实测本地模拟 Release 源与 `SHA256SUMS` 篡改拒装且不消耗密钥、已有文件拒装保留 `xray.service`、零令牌明文回显、`0600`/`0700` 权限、单元逐字节一致、首份 `/api/v2/system` 立即标记在线、`/api/v2/control` 预托管生效、5 路并发 `max_uses=2` 限额与同名自动去重及撤销失效）以及 1366/390/320px 三视口控制台一键命令生成与实时自动发现横幅回归。真实公网 GitHub Releases 端到端下载与真机 systemd PID 1 启动留待发版后在隔离 VPS 复验。
- **5 对 × 120 秒吞吐对照（Linux ARM64 隔离回环）**。在系统空闲时以 `WARMUP=30 WINDOW=120 scripts/check-throughput.sh` 对照同工具链（Go 1.27.2，CGO=0，无 trace 补丁）构建的原版 v26.11.9（SHA-256 `6e26e727…`）与开发树候选核心（SHA-256 `55bd7949…`），按 `a b b a a b b a a b` 交替 10 轮，全部 10 轮均命中 `splice branch=true` 并通过关闭字节终值校验：原版 5 轮为 `16.4882, 16.2092, 16.1756, 16.1267, 16.1242 GiB/s`（中位数 `16.1756 GiB/s`），候选 5 轮为 `16.3364, 16.1866, 16.0831, 16.1031, 16.0835 GiB/s`（中位数 `16.1031 GiB/s`）；5 组配对差值为 `-0.92%, -0.14%, -0.57%, -0.15%, -0.25%`，**配对差值中位数 `-0.25%`，中位数比值差 `-0.45%`**（均显著低于 3% 目标）。该脚本不含活跃 IPC、入库和面板查询负载；原生 AMD64 性能与全链路混合负载仍待独立压测。
- **2026-12-14 · 内嵌核心切换为 Xray-core v26.6.27（兼容 mihomo 等第三方 REALITY 客户端）**。将固定基线由 `v26.11.9` 切至 `v26.6.27`（`45cf2898ab12e97a55dd8f1f3d78d903340bdc9e`，默认无 `minClientVer=26.3.27` 与强制 `X25519MLKEM768` 限制），并在 [corepatch/overlay.py](../corepatch/overlay.py) 回移三项上游修复（`0f127f93` Go 1.27.3+ `AccessTLSBuffers`、`e5e85ca9` `SuppressOuterCloseNotify`、`a52db8f6` `TimeoutWrapperReader` 返回 `ErrReadTimeout`），同步将 [corepatch/xray.mod](../corepatch/xray.mod) 升级至零已知漏洞依赖（`dtls/v3 v3.1.14`、`compress v1.20.2`、`brotli v1.2.7`、`grpc v1.83.2`、`x/net v0.64.0` 等）。在 Go `1.27.5` 下构建 `xray-linux-{arm64,amd64}` 与 `nexus-node-linux-{arm64,amd64}` 四份产物均通过 `govulncheck v1.11.0 -mode=binary`（`No vulnerabilities found.`）；全量通过 `arm64` 与 `amd64` `scripts/test-core.sh`（含 `check-vision.py` 0 字节精确闭合、`safari` 仅 X25519 指纹 REALITY+Vision 实测、`vmess`/`trojan`/`xhttp`/`ws`/`grpc`/`mux`/`udp`/`xudp`）、`scripts/test-splice.sh`、`NODE_BIN=bin/nexus-node-linux-arm64 scripts/test-pipeline.sh` 全套 18 组端到端用例以及 `go vet ./...` / `go test -race -count=1 ./...`。同步修复 [scripts/check-vision.py](../scripts/check-vision.py) 关闭阶段跨 1 秒快照边界时的偶发竞态。
- **2026-12-14 · Loyalsoldier/geoip 离线归属地库、安全自动更新与默认分类扩充（中央端 `0.2.0-preview.3`）**。在 [internal/classify/geo.go](../internal/classify/geo.go) 实现零新依赖的 Xray `geoip.dat` protobuf 解析（兼容原有 5 列 CSV）与零 GC 指针紧凑前缀索引（2 字母国家码/`PRIVATE` 与 `GOOGLE`/`CLOUDFLARE`/`TELEGRAM` 等组织标签分拆填入 `Country` 与 `ISP`），实测真实 16.6 MB `Loyalsoldier/geoip`（`202612111518`）解析 1,059,277 条网段仅 171 ms、查表 191 ns/op；扩充 [internal/classify/rules.go](../internal/classify/rules.go) 默认规则至 54 条常用服务。中央端新增迁移 [015.sql](../internal/central/015.sql) 与 [geoip.go](../internal/central/geoip.go)（PostgreSQL 持久化适配只读容器、仅 HTTPS `.dat` + SSRF 公网 IP 拨号校验 + `.sha256sum` 校验跳过重下 + 预编译校验失败保留旧库 + 后台定时与控制台 `GET/POST /api/v1/geoip` 一键更新）。全量通过 `go vet`/`go test -race`（含 `standalone` 与 `geoip_test.go` SSRF/重定向/校验和单测）、`govulncheck`（`No vulnerabilities found.`）、`NEXUS_TEST_UPGRADE_FROM=zhousj6/xray-nexus:0.1.0-preview.1 NEXUS_TEST_UI=1 NEXUS_TEST_BACKUP=1 scripts/docker-smoke.sh`（15 次迁移、三视口 Playwright 回归零溢出、`age` 备份恢复）、18 组离线 `scripts/test-pipeline.sh` 以及只读容器真实公网自动拉取 `Loyalsoldier/geoip` → SHA-256 命中跳过重下 → 实时入账归属（`US`/`CN`、`GOOGLE`、`AI 服务`/`开发与云`）→ 重启从 PostgreSQL 缓存秒级恢复实测。
- **2026-12-15 · 全站 IP 中文归属标注与 Loyalsoldier/v2ray-rules-dat `geosite.dat` 自动更新兜底（中央端 `0.2.0-preview.4`）**。为 `GET /api/v1/analysis`（含 `standalone`，脱敏导出自动清空 `geo`）、`GET /api/v1/nodes/{id}/access?kind=ip`、`GET /api/v1/live` 补齐实时 GeoIP 归属标注（覆盖历史老 IP），前端通过 `Intl.DisplayNames('zh-CN')` 在多维分析、筛选标签、实时连接列表/抽屉及来源 IP 策略列表/抽屉全量展示中文国家/地区与组织标签；新增迁移 [016.sql](../internal/central/016.sql) 同步持久化并自动更新 `Loyalsoldier/v2ray-rules-dat` 的 `geosite.dat`（内置 62 组社区品牌/分类/地区兜底 + 纯 IP GeoIP 组织/直连兜底）。全量通过 `go vet`/`go test -race`（含 `standalone`）、`govulncheck` 零漏洞、`0.1.0-preview.1` 升级（16 次迁移）+ 三视口 Playwright 回归（1366/390/320px 零溢出）+ `age` 加密备份恢复，以及只读容器真实公网双库自动拉取（GeoIP 1,059,277 条网段 + GeoSite 51,533 条域名）→ 全接口 IP 标注 → Bilibili/Steam/StackOverflow/Telegram/Cloudflare/IP 直连零未知分类 → 重启从 PostgreSQL 缓存秒级恢复实测。
- **2026-12-15 · 管理员显式一键「补全历史」缺失归属地与未知分类（中央端 `0.2.0-preview.5`）**。新增 [backfill.go](../internal/central/backfill.go) 与控制台「补全历史」操作（`POST /api/v1/geoip` `{"action":"backfill","confirm":true}`），按 120 桶单调游标分批在独立事务内经 `pg_advisory_xact_lock` + `FOR UPDATE` + `TID DELETE` + `GROUP BY` + `ON CONFLICT DO UPDATE` 原子回填历史缺失的 `source_geo`/`target_geo`（兼容 `{}` 与全空字段 JSONB）及 `category=''` 行，保留已分类记录原值且不触碰 `traffic.node_hour`。全量通过 `go vet`/`go test -race`（含 `backfill_test.go` 与 `standalone`）、`govulncheck` 零漏洞、`0.1.0-preview.1` 升级 + 三视口 Playwright 回归 + `age` 备份恢复，以及真实 PostgreSQL 端到端实战（无库入账 6,000 B → 在线拉取双库不静默改写历史 → 一键回填 3 条更新/3 条归属/2 条分类 → 零未知且 6,000 B 精确守恒 → 二次执行 0 条幂等）。
- **2026-12-15 · 图表与排行卡片重构 + `ip2region` 国内省市运营商与海外城市细化（中央端 `0.2.0-preview.6`）**。新增纯 Go 零外部依赖的 [xdb.go](../internal/classify/xdb.go)（兼容 ip2region v2/v3 IPv4 与 IPv6 `.xdb`，支持末桶独占 `ePtr == endPtr + segSize` 与全向量索引越界校验）与迁移 [017.sql](../internal/central/017.sql)，实现 `Loyalsoldier/geoip` + `lionsoul2014/ip2region` 混合归属查询与 ETag `If-None-Match` 304 跳过重下：中国大陆输出省市+运营商（如 `上海 · 电信`、`江苏 南京 · 电信`、`北京 · 移动`、`广东 广州 · 联通`），港澳台规范为 `香港/澳门/台湾 + 运营商`，海外融合城市与组织标签（如 `美国 · Los Angeles`、`美国 · Mountain View · Google LLC`、`荷兰 · Amsterdam · TELEGRAM`、`澳大利亚 · Brisbane · CLOUDFLARE`、`日本 · Tokyo · Linode`、`新加坡`）；升级 [backfill.go](../internal/central/backfill.go) 支持原地补全旧版仅含国家码的历史行且禁止跨国混填；为 `/api/v1/analysis` 补充 `ip_notes`（脱敏导出自动清空），前端新增纯 SVG 占比环形图 [ShareDonut.vue](../web/src/components/ShareDonut.vue)、可原地展开的来源 IP 排行 [IpRankList.vue](../web/src/components/IpRankList.vue)、概览/多维分析两段式排行与「省市地区」「运营商」快捷维度。全量通过 `go vet`/`go test -race`（含 `standalone`）、`govulncheck -mode=binary` 零漏洞、`vue-tsc`/`vite build`/`check-assets.py`、`0.1.0-preview.1` 升级（17 次迁移）+ 三视口 Playwright 回归（1366/390/320px 零溢出）+ `age` 加密备份恢复，以及只读容器真实公网三库自动拉取（GeoIP 1,059,277 条 + ip2region 554,043 段 + GeoSite 51,542 条）→ 国内/海外 IP 归属与 IP 备注 → 旧 `CN`/`NL` 历史行一键补全升级且字节守恒/二次幂等 → 禁用自动更新下重启秒级从 PostgreSQL 恢复全部三库实测。
- **2026-12-15 · 节点端配置应用/重启零中断优雅热切换（节点包 `v0.2.0-preview.4`）**。在 [corepatch/overlay.py](../corepatch/overlay.py) 为 Xray-core `v26.6.27` 植入 `Manager/AlwaysOnInboundHandler/worker/grpc.Listener` 的 `Drain()` 方法与 `main/run.go` `SIGUSR2` 排空流程（仅关闭监听套接字，不关闭 `w.proxy`/`h.mux`，经 500 ms 握手宽限后轮询 `meter.Registry.ActiveCount()` 至全部流关闭且末批计量确认后自动退出）；在 [internal/supervisor/supervisor.go](../internal/supervisor/supervisor.go) 实现基于 Linux `SO_REUSEPORT` 的先启新核 → 核对新进程端口归属 → 提交确认 → `SIGUSR2` 排空旧核并等待其监听关闭的零中断交接（默认排空上限 5 分钟，支持 `NEXUS_DRAIN_TIMEOUT` 配置 `5s`–`30m`，最多 4 个并发排空进程，新核启动失败时旧核零中断自动回滚，Unix 域套接字自动回退受控重启）；在 [internal/agent/merge.go](../internal/agent/merge.go) 实现无需改动中央端协议的多 Epoch 统一流合并器与 `merger.json` 原子持久化（单调代次/序号/流 ID/时间、Mux `Carrier` 跨核隔离、定向断连反查映射、满盘 `ENOSPC` 状态零污染回滚与超时死核清理）。全量通过 `go vet`/`go test -race`（含 10 项 `TestMerger*` 与 `standalone`）、双架构 `xray` / `nexus-node` 与 `standalone` `govulncheck -mode=binary` 零漏洞、`scripts/test-splice.sh`、`scripts/test-core.sh`、`scripts/test-standalone.sh`，以及 `NODE_BIN=bin/nexus-node-linux-arm64 scripts/test-pipeline.sh`（新增 `TestGracefulSwitchKeepsOpenConnection` 与真实 PostgreSQL `verify_graceful_switch`：同端口 `in-v1` → `in-v2` 热切换后存量连接持续收发不断连、新连接即时命中 `in-v2`、定向断开排空中的 `in-v1` 连接且 `in-v2` 存活、总计 `1443 B 上行 / 6888 B 下行` 精确守恒零缺口，以及 Agent 断连重启跨 `merger.json` 续报 `9211 B / 1114293 B` 零重计）。
- **2026-12-16 · 全站本地时区统一（中央端 `0.2.0-preview.7`）**。在 [analysis.go](../internal/central/analysis.go)、[store.go](../internal/central/store.go)、[server.go](../internal/central/server.go)、[systems.go](../internal/central/systems.go) 及单机版 [local_traffic_query.go](../internal/central/local_traffic_query.go)、[local_control_systems.go](../internal/central/local_control_systems.go) 为 `/api/v1/overview`、`/api/v1/analysis` 与 `/api/v1/systems` 新增可选 IANA `tz` 参数（缺省兼容 `UTC`，拒绝 `Local` 及非法字符，全部通过 SQL 绑定参数传递）；前端 [api.ts](../web/src/lib/api.ts)、[TrendChart.vue](../web/src/components/TrendChart.vue)、[IpRankList.vue](../web/src/components/IpRankList.vue)、[Workspace.vue](../web/src/views/Workspace.vue)、[OverviewView.vue](../web/src/views/OverviewView.vue)、[TrafficView.vue](../web/src/views/TrafficView.vue)、[NodesView.vue](../web/src/views/NodesView.vue) 与 [ConfigView.vue](../web/src/views/ConfigView.vue) 统一透传浏览器本地时区并本地化渲染趋势图 X 轴与悬浮窗、今日/自定义时段与点击下钻、账期起止日期与用户到期日。全量通过 `go vet`/`go test -race`（含 [tz_test.go](../internal/central/tz_test.go) 与 [tz_standalone_test.go](../internal/central/tz_standalone_test.go)）、`govulncheck` 零漏洞、`vue-tsc`/`vite build`/`check-assets.py`、`0.1.0-preview.1` 升级 + 三视口 Playwright 回归（1366/390/320px 零溢出）+ `age` 加密备份恢复，以及真实 PostgreSQL 18 `tz=Asia/Shanghai` 端到端校验。
