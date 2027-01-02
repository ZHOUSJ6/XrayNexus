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
| F07 用户 | 并发、禁用、过期、额度与重置（含周期自动重置 `reset_days`）、跨节点统一用户与无损 JSONC 配置同步、无流量前假名预绑定、单机 SQLite 同等策略执行 | 不同协议的准入边界 |
| F08 核心 | 独立托管、校验、冲突恢复、离线迁移预检（双架构）、单机 SQLite 模式（含完整用户/策略/动态订阅能力） | 真实 systemd PID 1 迁移切换、热更新 |
| F09–10 路由与 DNS | 路由指向、编辑保真、断引用、向导追加 | 健康探测、均衡选择、解析故障切换 |
| F11 订阅 | 动态跨节点聚合订阅（改配置不吊销）、内建 Base64 / Clash·Mihomo / sing-box / Xray JSON / 纯文本渲染（Mihomo 通过公开链接更新 GeoSite 和 GeoIP）、[统一分流、广告拦截与自动或手动选节点](node.md#订阅分流与节点选择)、标准流量头（`Subscription-Userinfo`/`Profile-Title`/`Profile-Update-Interval`）、纯本地 SVG 二维码、无 JS 隐身自助页、单节点分享链接（含 VMess）与旧版修订绑定订阅向后兼容 | 各客户端实机导入 |
| F12 证书 | 手动导入、加密、HTTPS、热替换 | 公共 CA 续期与代理证书生命周期 |
| F13 系统 | Linux 主机指标、网卡累计与重置、上一账期对比、工作日预测、出站探测 | 厂商账单校准 |
| F14 安全 | TOTP、恢复码、API 权限与撤销 | 反代、完整权限及审计路径 |
| F15 告警 | 回环通知、去重、恢复、出站不可达探测与恢复 | 外部渠道真实送达、冷却策略 |
| F16 数据 | 分层汇总、迟到数据、脱敏、加密恢复 | 实际容量、整机恢复 |
| F17 更新 | 本地签名源校验、两阶段崩溃恢复与回滚激活重验 | 真实 systemd 联调 |
| F18 多节点 | 离线转发补报、入口/中转/未归属口径、v1 防重拒收、节点设置与单节点托管控制 | 真实多机跨网联调 |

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
- **2026-12-15 · 图表与排行卡片重构 + `ip2region` 国内省市运营商与海外城市细化（中央端 `0.2.0-preview.6`）**。新增纯 Go 零外部依赖的 [xdb.go](../internal/classify/xdb.go)（兼容 ip2region v2/v3 IPv4 与 IPv6 `.xdb`，支持末桶独占 `ePtr == endPtr + segSize` 与全向量索引越界校验）与迁移 [017.sql](../internal/central/017.sql)，实现 `Loyalsoldier/geoip` + `lionsoul2014/ip2region` 混合归属查询与 ETag `If-None-Match` 304 跳过重下：中国大陆输出省市+运营商（如 `上海 · 电信`、`江苏 南京 · 电信`、`北京 · 移动`、`广东 广州 · 联通`），港澳台规范为 `香港/澳门/台湾 + 运营商`，海外融合城市与组织标签（如 `美国 · Los Angeles`、`美国 · Mountain View · Google LLC`、`荷兰 · Amsterdam · TELEGRAM`、`澳大利亚 · Brisbane · CLOUDFLARE`、`日本 · Tokyo · Linode`、`新加坡`）；升级 [backfill.go](../internal/central/backfill.go) 支持原地补全旧版仅含国家码的历史行且禁止跨国混填；为 `/api/v1/analysis` 补充 `ip_notes`（脱敏导出自动清空），前端新增纯 SVG 占比环形图 `ShareDonut.vue`、可原地展开的来源 IP 排行 `IpRankList.vue`、概览/多维分析两段式排行与「省市地区」「运营商」快捷维度。全量通过 `go vet`/`go test -race`（含 `standalone`）、`govulncheck -mode=binary` 零漏洞、`vue-tsc`/`vite build`/`check-assets.py`、`0.1.0-preview.1` 升级（17 次迁移）+ 三视口 Playwright 回归（1366/390/320px 零溢出）+ `age` 加密备份恢复，以及只读容器真实公网三库自动拉取（GeoIP 1,059,277 条 + ip2region 554,043 段 + GeoSite 51,542 条）→ 国内/海外 IP 归属与 IP 备注 → 旧 `CN`/`NL` 历史行一键补全升级且字节守恒/二次幂等 → 禁用自动更新下重启秒级从 PostgreSQL 恢复全部三库实测。
- **2026-12-15 · 节点端配置应用/重启零中断优雅热切换（节点包 `v0.2.0-preview.4`）**。在 [corepatch/overlay.py](../corepatch/overlay.py) 为 Xray-core `v26.6.27` 植入 `Manager/AlwaysOnInboundHandler/worker/grpc.Listener` 的 `Drain()` 方法与 `main/run.go` `SIGUSR2` 排空流程（仅关闭监听套接字，不关闭 `w.proxy`/`h.mux`，经 500 ms 握手宽限后轮询 `meter.Registry.ActiveCount()` 至全部流关闭且末批计量确认后自动退出）；在 [internal/supervisor/supervisor.go](../internal/supervisor/supervisor.go) 实现基于 Linux `SO_REUSEPORT` 的先启新核 → 核对新进程端口归属 → 提交确认 → `SIGUSR2` 排空旧核并等待其监听关闭的零中断交接（默认排空上限 5 分钟，支持 `NEXUS_DRAIN_TIMEOUT` 配置 `5s`–`30m`，最多 4 个并发排空进程，新核启动失败时旧核零中断自动回滚，Unix 域套接字自动回退受控重启）；在 [internal/agent/merge.go](../internal/agent/merge.go) 实现无需改动中央端协议的多 Epoch 统一流合并器与 `merger.json` 原子持久化（单调代次/序号/流 ID/时间、Mux `Carrier` 跨核隔离、定向断连反查映射、满盘 `ENOSPC` 状态零污染回滚与超时死核清理）。全量通过 `go vet`/`go test -race`（含 10 项 `TestMerger*` 与 `standalone`）、双架构 `xray` / `nexus-node` 与 `standalone` `govulncheck -mode=binary` 零漏洞、`scripts/test-splice.sh`、`scripts/test-core.sh`、`scripts/test-standalone.sh`，以及 `NODE_BIN=bin/nexus-node-linux-arm64 scripts/test-pipeline.sh`（新增 `TestGracefulSwitchKeepsOpenConnection` 与真实 PostgreSQL `verify_graceful_switch`：同端口 `in-v1` → `in-v2` 热切换后存量连接持续收发不断连、新连接即时命中 `in-v2`、定向断开排空中的 `in-v1` 连接且 `in-v2` 存活、总计 `1443 B 上行 / 6888 B 下行` 精确守恒零缺口，以及 Agent 断连重启跨 `merger.json` 续报 `9211 B / 1114293 B` 零重计）。
- **2026-12-16 · 全站本地时区统一（中央端 `0.2.0-preview.7`）**。在 [analysis.go](../internal/central/analysis.go)、[store.go](../internal/central/store.go)、[server.go](../internal/central/server.go)、[systems.go](../internal/central/systems.go) 及单机版 [local_traffic_query.go](../internal/central/local_traffic_query.go)、[local_control_systems.go](../internal/central/local_control_systems.go) 为 `/api/v1/overview`、`/api/v1/analysis` 与 `/api/v1/systems` 新增可选 IANA `tz` 参数（缺省兼容 `UTC`，拒绝 `Local` 及非法字符，全部通过 SQL 绑定参数传递）；前端 [api.ts](../web/src/lib/api.ts)、[TrendChart.vue](../web/src/components/TrendChart.vue)、`IpRankList.vue`、[Workspace.vue](../web/src/views/Workspace.vue)、[OverviewView.vue](../web/src/views/OverviewView.vue)、[TrafficView.vue](../web/src/views/TrafficView.vue)、[NodesView.vue](../web/src/views/NodesView.vue) 与 [ConfigView.vue](../web/src/views/ConfigView.vue) 统一透传浏览器本地时区并本地化渲染趋势图 X 轴与悬浮窗、今日/自定义时段与点击下钻、账期起止日期与用户到期日。全量通过 `go vet`/`go test -race`（含 [tz_test.go](../internal/central/tz_test.go) 与 [tz_standalone_test.go](../internal/central/tz_standalone_test.go)）、`govulncheck` 零漏洞、`vue-tsc`/`vite build`/`check-assets.py`、`0.1.0-preview.1` 升级 + 三视口 Playwright 回归（1366/390/320px 零溢出）+ `age` 加密备份恢复，以及真实 PostgreSQL 18 `tz=Asia/Shanghai` 端到端校验。
- **2026-12-16 · 升回官方 Xray-core v26.11.9 根治 SS2022 空闲连接泄漏 + 消除 `write_error` 误报（中央端 `0.2.0-preview.8` / 节点包 `v0.2.0-preview.5`）**。针对 `v26.6.27` 上 `vless-in (DispatchLink)` → `ss2022-out (singbridge.CopyConn)` 因 `*buf.TimeoutWrapperReader` 无 `Interrupt()` 导致空闲与异常连接永久泄漏的问题，将固定核心升回原版 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/676eaf66f8f05d4d558ee7a74b4736623d3feeb9)（原生 Shadowsocks-2022，移除 [corepatch/overlay.py](../corepatch/overlay.py) 中的 `v26.6.27` 专属回移补丁，保留 `SIGUSR2` 零中断排空与零漏洞 `corepatch/xray.mod`）；在 [dispatcher.go.in](../corepatch/dispatcher.go.in) 中过滤正常对端关闭错误（`io.ErrClosedPipe`/`net.ErrClosed`/`EPIPE`/`ECONNRESET`/`ECONNABORTED`/`context.Canceled`/`DeadlineExceeded`）避免误标 `partial`（仍不计入失败缓冲防高估）；在 [alerts.go](../internal/central/alerts.go)、[analysis.go](../internal/central/analysis.go) 与 [local_traffic_query.go](../internal/central/local_traffic_query.go) 排除 `write_error` 引发的误报「采集缺口」告警与缺口计数，并在 [delta.go](../internal/central/delta.go) 将 `merger.go` 回收的崩溃排空核残留流归为真实 `interrupted` 缺口。全量通过 `go vet`/`go test -race`（含 [delta_test.go](../internal/central/delta_test.go) `TestAdvancePartialGapClassification` 与 [gaps_standalone_test.go](../internal/central/gaps_standalone_test.go) `TestStandaloneAnalysisExcludesWriteErrorGaps`）、双架构 6 份产物 `govulncheck v1.11.0 -mode=binary` 零漏洞、`scripts/test-splice.sh`、`scripts/test-core.sh`（新增 [check-vision.py](../scripts/check-vision.py) `PASS Vision ss2022 idle reclaim` 与 `PASS Vision abrupt close non-partial`）、`scripts/test-standalone.sh` 及完整 `NODE_BIN=bin/nexus-node-linux-arm64 scripts/test-pipeline.sh`。
- **2026-12-16 · 用户管理与多格式动态订阅三阶段全量落地（中央端 `0.2.0-preview.9` PostgreSQL + 单机 SQLite 对齐 + 控制台 UI，零新增 Go 外部依赖）**。
  - **节点托管与多格式引擎**：[internal/supervisor/clients.go](../internal/supervisor/clients.go) 在节点本地基于 `user.key`（与 `meter.Registry.User` 逐字节同源 HMAC）计算非敏感 `ClientBinding`（零私钥/UUID/密码上行），使配置中的客户端在产生流量前即可见并下发准入策略；[internal/share/](../internal/share/) 实现零外部依赖的多格式订阅渲染（`base64`、`links`、`clash`、`singbox`、`xray`，支持 VMess 与 XHTTP `extra`/MLDSA65 保真，不兼容项显式 `SkipWarning` 拒绝静默降级）、UA 自动识别、ACL4SSR 风格 4 档内置与自定义模板、标准响应头（`Subscription-Userinfo`/`Profile-Title`/`Profile-Update-Interval`）、纯 Go ISO/IEC 18004 二维码 SVG、无 JS 隐身自助页与 6 类安全密钥生成（`POST /api/v1/keygen`）。
  - **中央端与单机端全量对齐**：中央端新增迁移 [018.sql](../internal/central/018.sql) 与 [users.go](../internal/central/users.go)、[user_sync.go](../internal/central/user_sync.go)、[dynamic_subscriptions.go](../internal/central/dynamic_subscriptions.go)、[sub_delivery.go](../internal/central/sub_delivery.go)、当时的 `sub_templates.go`（模板接口已在开发树移除），落地统一跨节点用户（Vault AES-GCM 加密凭据、无损 JSONC 同步、自动应用、跨节点合并限额、周期自动重置 `reset_days`、删用户自动撤销关联订阅）、解耦配置版本的跨节点动态订阅、节点默认 `public_host`、流量分析与实时连接可读用户标签（脱敏导出自动清空），同时 100% 保持旧版 `/api/v1/nodes/{id}/subscriptions` 修订绑定兼容；单机版（[local_users_sub.go](../internal/central/local_users_sub.go)、[local_access.go](../internal/central/local_access.go)、[local_control.go](../internal/central/local_control.go) 等）完成 SQLite 升级与全套接口对齐并启用真实 `access.json` 准入执行。
  - **控制台 UI**：新增 [UsersPanel.vue](../web/src/components/UsersPanel.vue)、[SubscriptionsPanel.vue](../web/src/components/SubscriptionsPanel.vue)、[QrCode.vue](../web/src/components/QrCode.vue) 与纯 TS 本地 QR 编码器 [qr.ts](../web/src/lib/qr.ts)，在 `ConfigView`、`NodesView`、`TrafficView`、`ConfigWizard`、`ConfigCanvas`、`SystemView` 补齐统一用户、动态订阅/模板/格式预览/本地扫码/一键导入、对外地址编辑、随机密钥/REALITY 密钥对生成与可读标签展示，保持登录前隐身资产零品牌/协议字样。
  - **完整实测证据**：`go mod verify`、`npm --prefix web audit`（0 漏洞）、`go vet`（含 `standalone`）、全包 `go test -race -count=1`（含 `share` 90.4% 覆盖率、`supervisor`、`central` 与 `standalone`）、`govulncheck`（源码 + `nexus-node` 与 `nexus-standalone` 双架构 4 份二进制均 `No vulnerabilities found.`）、`scripts/check-assets.py` 与登录前隐身扫描通过；`NODE_BIN=bin/nexus-node-linux-arm64 scripts/test-pipeline.sh` 全部 19 组真实 PostgreSQL 18 + 真实 Xray + 真实托管用例通过（含 `TestDisposableLedger/unified_user_accounting_and_delivery`、旧版修订订阅与新版三阶段动态订阅改配置不吊销）；`NEXUS_TEST_UPGRADE_FROM=zhousj6/xray-nexus:0.1.0-preview.1 NEXUS_TEST_UI=1 NEXUS_TEST_BACKUP=1 scripts/docker-smoke.sh` 完整通过（18 次迁移保留 4,225 B、1366/390/320px 三档 Playwright 5 栏全量回归零报错零溢出、一键接入与 `age` 加密备份恢复）；双架构单机单文件产物（ARM64 `30,146,684 B` / 28.8 MiB、四进程 PSS `106,790 KiB`；AMD64 `32,546,940 B` / 31.0 MiB）在 1 核 512 MiB 断网零 PostgreSQL 容器通过全套 `scripts/test-standalone.sh`（含单机实时策略阻断/放行、统一用户 VLESS REALITY 无损同步、动态 Clash/sing-box/自助门户页及数据库/WAL/日志零明文凭据）与离线迁移/安装脚本回归。尚未进行第三方客户端真机实网导入验证。

## 2026-12-18 · 现网节点上报流量诊断

Linux AMD64 节点运行 Xray-core `v26.6.27`，链路为 VLESS REALITY 入站和 Shadowsocks-2022 出站。只读采样确认 `eth0` 在 12 分 03 秒内发送 449.33 MB、接收 24.07 MB。另一轮约 15 秒的 TCP 连接计数采样中，网卡发送 10.678 MB，`xray-nexus-agent.service` 向中央端发送 10.351 MB（96.9%），Xray 核心发送 0.102 MB。

连续四个上报批次各 610,847–611,458 B，包含 1,922–1,924 条连接。相邻批次有 1,913–1,917 条连接的上下行和结束状态未变，1,886 条持续打开至少 10 分钟。内核同一轮检查中，公网入站有 1,918 条已建立 TCP 连接，Shadowsocks 出站只有 48 条。队列持续推进，最近 30 分钟没有匹配到上报失败重试。旧核心的空闲连接堆积将[每秒全量计量快照](../internal/meter/meter.go#L242)放大到约 0.61 MB，继续以此速率上报约为 2.2 GB/小时。上报字节计入主机网卡发送量，Xray 业务统计只累计代理逻辑流的字节增量。

已发布的 [`v0.2.0-preview.5` 节点包](https://github.com/ZHOUSJ6/XrayNexus/releases/tag/v0.2.0-preview.5)包含修复空闲连接回收的核心 `v26.11.9`，隔离实测见上文 2026-12-16 记录。诊断阶段保留了现网版本。

后续按用户授权先更新 Clash Verge 的生产节点（mihomo v1.19.33，`chrome` 指纹，`reality-opts.support-x25519mlkem768: true`），再在 Debian 节点升级到 `v0.2.0-preview.5`。在独立网络命名空间用现有配置验证新核心监听 443，核对发布包与运行中 Agent 的 SHA-256。生产切换由 VPS 的 systemd 执行，SSH 短暂断开后重新连接。确认核心为 `26.11.9`、Agent 上报可用、生产配置校验和一致且 Clash Verge 实测可用后解除回滚定时器。生产客户端连续三次延迟测试为 146–149 ms。

升级后 15.88 秒实测网卡发送 1.978 MB、接收 1.703 MB，Agent TCP 发送 265,505 B（较升级前约 15 秒的 10.351 MB 减少约 97%）。14 个上报批次的大小中位数约 16.2 kB，观察到 15 个新序号、49–55 条活跃流、45 条已建立的 443 入站 TCP 连接。采样结束时上报队列为 0，检查的 Agent 日志没有上报重试或本地存储告警。这是切换后的短时采样。

同日，隔离 PostgreSQL 复现中央端 `0.2.0-preview.9` 与旧节点包混用的表现：已有 934 B 时，旧心跳对应的统一用户显示 0 B、明细 0 行；收到携带客户端假名映射的新心跳后，已有 934 B 和 1 行明细直接可查。随后在生产 AMD64 节点原地安装支持该映射的本地构建（SHA-256 `044d8702a08ea7e8e56ad85d5c43bde1ee144009f4aa4f88f0a9f67841030e2e`），核对托管与 Agent 进程、Xray `26.11.9` 监听 443、计量套接字、原配置和密钥摘要。节点重启后收到中央端下发的 1 条默认用户策略，上报队列为空。新建用户的首笔订阅流量尚未实测。

## 2026-12-18 · 订阅补齐 Mihomo REALITY ML-KEM 字段（中央端 `0.2.0-preview.10`）

`0.2.0-preview.9` 生成的 Clash/Mihomo 订阅在 `reality-opts` 下只有 `public-key` 和 `short-id`。节点核心 `v26.11.9` 的 REALITY 需要 mihomo 客户端开启 X25519MLKEM768，此前只能手动补 `support-x25519mlkem768: true`。该版对 REALITY 节点固定输出该布尔字段，当时内置模板与自定义模板输出一致（当前实现见 [clash.go](../internal/share/clash.go)），非 REALITY 节点不输出。[share_test.go](../internal/share/share_test.go) 断言该字段恰好出现在全部 REALITY 节点、不出现在其他节点和其他格式，[check-pipeline.py](../scripts/check-pipeline.py) 在真实订阅接口的 Clash 输出上断言同一字段。

`go vet ./...`、`go test -race -count=1 ./...` 与 `go test -count=1 -tags standalone ./internal/central ./internal/share` 通过。生成 YAML 经 PyYAML 解析确认字段为布尔值且仅限 REALITY 节点，`verge-mihomo -t` 配置测试通过。`scripts/test-pipeline.sh` 19 组通过（含 `Phase 1-3 central`），`scripts/docker-smoke.sh` 对本地验证镜像和已发布镜像各通过一次。

发布：`zhousj6/xray-nexus:0.2.0-preview.10` 与 `:latest` 为同一清单 `sha256:3daf67c3d74628b209ab519bccca7d7c99e55f6158595e73686213630c639523`（`linux/amd64` `sha256:7a9caa5811a3d8f8f516deeb4807e4976b9b479137cbc590cd80789589094fda`，`linux/arm64` `sha256:103e3cc9b496f665336f83f785eb9a7c4fff26a8b7d2e6890d11b2e797749702`）。回拉的两架构均报告 `0.2.0-preview.10`，arm64 镜像 ID 与本地通过冒烟测试的镜像一致。本版没有新增迁移（仍为 18），导出的 Compose 与 `0.2.0-preview.9` 只差默认镜像标签。尚未在真实客户端上用新版订阅做实网连接验证。

生产中央端在本记录写入时仍运行 `0.2.0-preview.9`，`/healthz` 返回 `{"status":"ok","version":"0.2.0-preview.9"}`，升级尚未执行。升级步骤已在本机一次性 `0.2.0-preview.9` 栈上演练：`pg_dump` 备份可被 `pg_restore -l` 读取，拉取镜像的摘要与发布清单一致，切换后健康检查返回 `0.2.0-preview.10`、迁移号仍为 18，临时订阅创建后可拉取、吊销后返回 404。经 stdin 送入 `bash -s` 的脚本会被 `docker compose exec -T` 读走剩余内容而静默中断，远端脚本须落盘后执行；控制台 `POST` 需带 `X-Nexus-Request: console`。

## 2026-12-18 · 中央端 0.2.0-preview.11

自定义订阅按客户端凭据引用绑定，统一用户只接受唯一匹配的凭据。客户端排序变化、同名用户及旧引用的处理见[节点管理说明](node.md)。生产切换前有两条有效订阅，均为统一用户订阅，无旧自定义订阅需要重新绑定。

Go 全量竞态测试、go vet、standalone 中央端与分享包测试、前端构建、PostgreSQL/Xray 集成测试和本地 ARM64 镜像冒烟通过。REALITY 检查脚本接受有效布尔字段，拒绝空节点和字符串形式的 true。模拟新容器启动失败验证旧镜像回滚，未在生产注入故障。

Docker Hub 双架构镜像与 latest 清单摘要均为 `sha256:7c3699ade5992d61704f4567ab8e21e6b96d34a4b22ae3a8adbf81176e809728`。生产中央端从 preview.9 切换后，公网 /healthz 返回 ok 和 0.2.0-preview.11。未使用生产订阅令牌做实网下载，切换后未能从 SSH 独立复核节点上报和备份文件。

## 2026-12-19 · 增量上报与现网验证

中央端镜像 `zhousj6/xray-nexus:0.2.0-preview.12` 清单摘要为 `sha256:33ba673f5c9b322a9b40531c4fdda7024fd26aec64f7f40895a5eb8e197cd585`，包含 Linux AMD64、ARM64。生产使用本地构建的 AMD64 节点，SHA-256 为 `67c7a97c8ba0fe3943bea6b5bfd55a9c29901b1993b670c6949bdd5fcc973375`。本次未发布 GitHub 节点包，未移动 latest。

- Go vet、全量竞态测试、单机模式测试、Docker 冒烟、真实 PostgreSQL/Xray 管线 19 组及单机容器测试通过。测试涵盖压缩包损坏和超限、基线错误、丢失回执、接收端降级、离线重放、断开指定连接及热切换。1,922 条合成连接中仅 9 条有增量时，正文从 578,376 B 降至 209 B。
- 备份并校验数据库转储后，仅升级中央容器，迁移号仍为 18。该节点仅重启 Agent。主管和 Xray 进程号保持不变，重启前 56 条 TCP 连接中有 54 条在约三秒后仍能对应，另两条结束原因未知。未在现网重启主管验证目录缓存。
- 首分钟确认 62 批，其中增量 61 批。相同批次的原始正文合计 1,319,323 B，实际成功上报正文 43,995 B，减少 96.67%。另取两段各 20.48 秒的 Agent 套接字采样，旧版有 72–76 条活跃流，发送 477,303 B、接收 11,888 B。新版有 65–71 条活跃流，发送 9,150 B、接收 11,906 B。两段业务负载不同，不能直接外推整月账单。
- 北京时间 14:47 通过独立 Mihomo、VLESS Vision 和 SS2022 完成跨上报周期的 512 KiB 下载，客户端 TLS 收发与中央端入账均为上行 1,740 B、下行 532,309 B。14:45 至 14:48:14 查询时已确认序号 110298–110492 共 195 批，缺号和新增计量缺口均为 0，小时汇总与明细总量相差 0 B，节点补报队列为空。

## 2026-12-19 · 订阅统一分流与节点选择（中央端 `0.2.0-preview.13`）

中央端已发布 [Docker Hub 固定版本](https://hub.docker.com/r/zhousj6/xray-nexus/tags) `zhousj6/xray-nexus:0.2.0-preview.13`，清单摘要为 `sha256:1c3d9fc6d956a64fc63360dceb8415611ae5d59c52add7998379adb45eb56271`。Linux AMD64 和 ARM64 回拉的程序与对应架构通过冒烟测试的本地程序逐字节一致。导出的 Compose 与 `.12` 只差默认镜像标签。未移动 `latest`，未发布节点包。升级与回滚步骤见[中央端部署](docker.md#配置与运维)。

在本机临时 Compose 项目演练从 `.12` 升到 `.13`，验证数据保留且 PostgreSQL 容器未重建。模拟新容器启动失败时，脚本回退到原镜像。北京时间 15:35 在生产完成配置和数据库备份，用 `pg_restore` 完整读取转储，保留并核对原镜像回滚标签。只重建中央端 server，数据库迁移号仍为 18，未重启节点或 Xray。内外网健康检查均返回 `ok` 和 `0.2.0-preview.13`。15:35:43 至 15:36:31 收到上报序号 113341–113389 共 49 批，缺号及新增计量缺口均为 0。

两条原订阅的 ID 和令牌摘要在升级前后保持一致。通过生产服务器回环地址签发一条临时订阅，核对 Clash、sing-box 和 Xray 返回的 6 条广告域名规则，以及 Clash 的 Apple 更新、Steam 登录与下载分流和 Clash、sing-box 的节点选择配置。临时订阅随即撤销，复查返回 404。未替用户刷新客户端或修改既有订阅。

恢复[内置广告拦截](node.md#订阅分流与节点选择)后，在本地用 Mihomo v1.19.35、sing-box v1.14.9 和 Xray v26.11.9 分别校验单节点与空节点配置。使用回环服务模拟直连及代理出口，逐个请求旧版 6 个广告域名和各自的测试子域。三个核心均拦截全部 12 个请求，两个出口均未收到这些请求。另测 5 个直连和 3 个代理目标通过，涵盖相似域名、Google 下载与搜索、Apple 更新、Steam 登录与下载。分享包、中央端和单机端的相关竞态测试、前端构建和三档宽度的控制台回归均通过。

[订阅规则及调研来源](node.md#订阅分流与节点选择)适用于中央端和单机端。通过 PostgreSQL 与 SQLite 用例验证四个旧预设及自定义模板 ID 对同一链接的输出不再产生影响，原模板数据仍在。旧修订订阅导出完整配置时仅包含已选账号。自助页固定节点链接覆盖中文、Emoji、空格和特殊字符，名字无效时拒绝下载。

用临时凭据生成双节点 VLESS REALITY 配置，通过 Mihomo v1.19.35、sing-box v1.14.9 和 Xray v26.11.9 的配置校验。另以回环 SOCKS 服务替代节点传输，使用本机测试地址和约 15 毫秒、300 毫秒两档模拟响应延迟，保留生成的路由和节点选择逻辑。三个核心均通过 9 个直连和 8 个代理域名，自动选中低延迟节点。Mihomo、sing-box 切换到慢节点后，Steam 登录改走指定节点，Apple 更新仍直连。Xray 单节点导出也通过相同分流用例。没有使用生产令牌，未测量真实运营商线路、Steam 下载区或下载吞吐量。

前端构建、两种构建模式的 Go vet 和全包竞态测试通过。单机测试在临时源码目录中按构建脚本复制控制台静态资源。PostgreSQL 与真实 Xray 集成测试 19 组、ARM64 单机离线测试、本地 Docker 镜像冒烟与 1366、390、320 像素控制台回归通过，覆盖取消模板入口及按节点下载 Xray 配置。

## 2026-12-19 · 订阅复用 GeoSite 广告分类（中央端 `0.2.0-preview.14` 发布前验证）

在本地核对[默认 GeoSite 来源](node.md#订阅分流与节点选择)发布的 SHA-256，样本摘要为 `c2ca0b42b2589dc224db3c9d7edc98c724b27e728b54207866a0689383b3a174`。`category-ads-all` 有 216,499 条记录，筛选后导出 216,498 条。用临时单节点凭据生成 Mihomo、sing-box 和 Xray 完整配置，未压缩分别约 7.16、4.99 和 6.50 MB。自助页、预览、Base64 和纯文本链接不附带域名表。

Mihomo v1.19.35、sing-box v1.14.9 和 Xray v26.11.9 均通过完整配置校验。用本地回环服务模拟直连和代理出口，每个核心均拦截 12 个国内外广告请求，两个出口均未收到这些请求。另有 7 个直连和 3 个代理请求全部按预期到达，包括 Apple 更新、Steam 下载与登录、Google 下载与搜索，以及与广告域名相似的正常域名。测试只验证分流结果，不代表所有网站的广告拦截率。

自动化用例覆盖分类与订阅独立、精确域名和子域区分、去重和无效条目过滤、无库时的基础拦截，以及原动态订阅与旧修订链接读取当前规则。临时挂载该样本后，在 1366、390 和 320 像素宽度下核对控制台计数、Mihomo 内联规则、sing-box 和固定节点 Xray 规则数。PostgreSQL 与真实 Xray 的 19 组集成测试通过。
前端构建、中央端与单机端的 Go vet 和全包竞态测试、本地 Docker 冒烟测试均通过。单机端测试在临时目录中按构建方式复制控制台资源。

## 2026-12-19 · 未匹配的目标走代理（中央端 `0.2.0-preview.14` 发布前验证）

[订阅分流](node.md#订阅分流与节点选择)沿用同一份 GeoSite 和 GeoIP 快照。实测样本包含 216,498 条广告规则、8,569 条国内域名规则和 5,427 条国内网段规则。单节点 Mihomo、sing-box、Xray 配置未压缩分别约 7.51、5.21、6.79 MB。

在本机复现一个未列入清单的面板域名直连间歇拒绝连接。Clash 与两个独立 DNS 返回相同的两个 IPv4 地址。使用原节点和新规则在独立 Mihomo 实例中复测，面板域名三次命中兜底代理，健康检查均成功。Gemini 三次命中 Google 显式代理规则，均能取得页面。未清空缓存，无法据此确定首次 Gemini 断连的原因。

三个核心的单节点、多节点、空节点配置均通过校验。回环服务按每种配置 24 个目标验证直连、代理和拦截，涵盖国内站点、Apple 更新、Steam 下载和登录、陌生域名、IPv4 和 IPv6。Mihomo 空节点测试曾有一次直连请求未到达本地服务，随后连续 10 次独立启动复测通过。无节点时未匹配的流量拒绝连接。中央端和单机端 Go vet 与全包竞态测试、前端构建、19 组 PostgreSQL 集成测试、ARM64 单机离线测试、Docker 冒烟和三个宽度的控制台回归均通过。

## 2026-12-19 · 中央端 `0.2.0-preview.14` 生产部署

已发布 [Docker Hub 固定版本](https://hub.docker.com/r/zhousj6/xray-nexus/tags) `zhousj6/xray-nexus:0.2.0-preview.14`，清单摘要为 `sha256:f8d21a5a738f36e2d67c80a3f6eacc4e70d8004d476357ac06f2ec7b7e15204c`。AMD64 和 ARM64 两份回拉程序均与本地构建逐字节一致。固定版本的本地 Docker 冒烟及 1366、390、320 像素控制台回归通过。与 `.13` 相比，Compose 只更新中央端镜像版本。未移动 `latest` 或发布节点包。

临时 Compose 项目完成从 `.13` 到 `.14` 的[升级演练](docker.md#配置与运维)。北京时间 16:23:00 开始生产升级。先备份配置和数据库，使用 pg_restore 完整读取约 38 MiB 的归档，并核对旧版回滚标签。只重建中央端 server，16:23:16 确认健康。PostgreSQL 容器 ID、迁移号 18 和两条原动态订阅的 ID 及令牌摘要均未变。未重启节点或 Xray。至 16:24:03 收到 116178–116241 共 64 批上报，缺号和新增计量缺口均为 0。

通过 HTTPS 核对公网版本并重新读取原订阅，Mihomo、sing-box、Xray 的未匹配流量均走代理。生产缓存下发 214,968 条广告规则、5,564 条国内域名规则、5,445 条直连网段规则（含内置网段）。使用独立 Mihomo 加载原链接下发的配置，面板健康检查命中兜底代理，Gemini 首页命中 Google 代理规则，两者均返回 HTTP 200。未改动日常使用的 Clash Verge 配置。

## 2026-12-19 · Mihomo 原生 GeoSite 分流（中央端 `0.2.0-preview.15` 发布前验证）

Clash Verge 2.6.0 在线导入 `.14` 的 7,386,315 字节订阅时报告 `length limit exceeded`。[该版本的读取上限](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.6.0/src-tauri/src/utils/network.rs#L232-L242) 为 4 MiB。切换为[原生 GeoSite 和 GeoIP 分类](node.md#订阅分流与节点选择)后，单个 VLESS REALITY 测试节点生成 12,069 字节，200 个节点生成 100,704 字节。服务端有无规则快照时输出逐字节相同。中央端已用 `clash-verge/v2.6.0` 请求临时订阅验证响应大小和内容。未在日常使用的 Clash Verge 中导入或切换订阅。

使用本机 Mihomo v1.19.35 在空目录加载新配置，内核分别下载两份数据库，SHA-256 与上游发布值一致。GeoSite 含 216,499 条广告记录和 108,259 条 `cn` 记录，GeoIP 含 5,427 个国内网段。另用客户端原有库的副本验证兼容性。该库的广告分类仅含 918 条，`steam@cn` 包含 `steamserver.net`，因此保留登录与下载例外，首次切换建议手动更新两库。

两份库分别校验空节点、单节点、双节点及 200 节点配置。首次回环测试在端口监听后立即发起，内核尚未完成初始化，部分连接提前关闭。等待内核就绪后，使用本地模拟出口对空、单、双节点配置各跑两轮，每轮 47 个目标全部通过。日志确认国内站点、Google 国内服务、Apple 与 Windows 更新、游戏下载、广告、受限站点和国内 IP 命中对应分类，Steam 登录和 Gemini 使用代理。中央端和单机端 Go vet 与全包竞态测试、前端构建、19 组 PostgreSQL 集成测试、ARM64 单机离线测试、Docker 冒烟和三个宽度的控制台回归均通过。

## 2026-12-20 · 中央端 `0.2.0-preview.15` 生产部署

已发布 [Docker Hub 固定版本](https://hub.docker.com/r/zhousj6/xray-nexus/tags) `zhousj6/xray-nexus:0.2.0-preview.15`，清单摘要为 `sha256:508a5ebdc8a57b75e96363cb8f1de2dc09530d056df338070f088e473ef09ece`。回拉的 AMD64、ARM64 程序分别与本地构建逐字节一致。中央端和单机端订阅测试、本地 Docker 冒烟及 1366、390、320 像素控制台回归通过。Compose 相比 `.14` 只更改默认镜像标签。未改动 `latest` 或发布节点包。

临时 Compose 项目完成从 `.14` 到 `.15` 的[升级演练](docker.md#配置与运维)。北京时间 09:55:02 开始生产升级。备份配置及数据库，用 pg_restore 读取完整转储（约 42 MiB），核对旧版回滚镜像。只重建 server，09:55:22 健康检查通过，公网 HTTPS 返回 200 和新版本。PostgreSQL 容器 ID、迁移号 18 及两条原动态订阅的 ID 和令牌摘要未变。至 09:55:45 收到序号 179300–179342 共 43 批上报，没有缺号或新增计量缺口。

在生产回环接口按两条原订阅的用户、目标和选项各签发一条临时订阅，用 `clash-verge/v2.6.0` 请求。两份 YAML 均为 12,157 字节，自动识别和显式 `?target=clash` 的输出相同。已核对公开下载地址、24 小时更新、广告拦截、国内直连、Steam 分流、节点选择和兜底代理。测试后立即撤销两条临时链接，复查均返回 404。未在用户的另一台设备上操作或验证刷新。

## 2026-12-21 · 多维分析界面与用户明细（开发树）

- 本地前端类型检查与生产构建通过。使用临时 Docker Compose 和 PostgreSQL 运行 [控制台回归](../web/tests/console.mjs)，1366、390、320 像素三档均通过。默认显示 5 个常用维度和单指标排行，趋势图和占比图按需展开。回归覆盖指标切换、交叉分组、排行条数、下钻及清空条件。
- 同一来源 IP 下两个用户访问同一域名，默认按业务合计，展开「明细」后按用户分行，显示已有名称或短标识。明细 CSV 保留分组标识和字节数，脱敏 CSV 不含两个原始标识。另用模拟数据验证别名、未知用户、图表点击、长节点名和 320 至 1800 像素间 22 种宽度的布局。未部署到生产环境。

## 2026-12-21 · 控制台列表精简（开发树）

- 前端类型检查和生产构建通过。临时 Docker Compose 与 PostgreSQL 环境跑通 [控制台回归](../web/tests/console.mjs)，覆盖 1366、390、320 像素。复查了实时连接按名称显示用户、从连接进入对应准入策略、展开核对原标识、分类规则的分页和搜索、节点详情、统一用户操作、单节点分享及审计记录展开。
- 390 × 850 视口下，54 条分类规则默认收起，分类与保留页完整显示在一屏内。另用模拟数据检查概览的服务排行、来源 IP 下钻时的时间范围，及单机模式下的深色外观和长名称。告警阈值文案按后端实际统计的 60 个分钟桶显示，未修改告警计算。未部署到生产环境。

## 2026-12-21 · 控制台功能合并（开发树）

- 概览和多维分析共用[流量排行](../web/src/components/TrafficRanking.vue)。占比直接显示在每一行，删除环形图、独立 IP 展开列表和手动切换图形的按钮。实测从概览点来源 IP 后，分析保留所选节点、近 7 天和来源 IP，直接列出目标域名。点活跃连接同样保留所选节点。
- 「用户管理」按统一用户或具体节点切换，两个范围共用[限额表单](../web/src/components/UserLimits.vue)，分别保存。验证了单节点用户改别名和限制、统一用户创建和同步、点用量进入对应明细。可视化连线合并原有向导，验证了添加客户端、DNS 和出站，以及路由连线。审计日志按时间合并节点操作和安全事件。
- 前端类型检查、生产构建、本地 Docker Compose 和 PostgreSQL 冒烟、[控制台五页回归](../web/tests/console.mjs)均通过，覆盖 1366、390、320 像素。另用模拟数据检查了具名用户明细、同一时段的服务和来源 IP 切换、单机模式的用户管理和审计。未部署到生产环境。

## 2026-12-21 · 控制台精简与订阅归属修复（中央端 `0.2.0-preview.16` 镜像发布）

已发布 [Docker Hub 固定版本](https://hub.docker.com/r/zhousj6/xray-nexus/tags) `zhousj6/xray-nexus:0.2.0-preview.16`，多平台清单摘要为 `sha256:0bf023ff641a7054439173e6d5633f1e4114a6e9b6fa071c82e55b688fa7b07d`。AMD64 和 ARM64 回拉程序分别与本地测试程序逐字节一致。Compose 相比 `.15` 只更改默认镜像标签，迁移号仍为 18。未更新 `latest` 或节点包。

全包 Go 竞态测试和 vet、单机模式的中央端及订阅测试通过。两种架构均通过 Docker 冒烟及 1366、390、320 像素的控制台回归。ARM64 另验证加密备份、独立库还原和启动。使用临时 Compose 环境演练[升级](docker.md#配置与运维)，从 `.15` 切换到 `.16` 后 PostgreSQL 容器 ID 保持不变，原有流量和审计记录可查。核对了登录页、登录后的控制台脚本、业务、来源 IP、用户明细查询及用户、订阅、安全和实时连接接口。

另在隔离环境模拟切换后的健康检查失败。脚本自动恢复原 `.15` 镜像 ID，数据库容器未重建，已保存的流量和操作记录复测通过。

## 2026-12-21 · 中央端 `0.2.0-preview.16` 生产部署

北京时间 12:29:23 开始升级。按上述镜像摘要拉取，备份配置和数据库，用 pg_restore 完整读取 49,486,525 字节的转储，复核回滚标签对应的原镜像 ID。仅重建 server，12:30:03 健康检查通过。PostgreSQL 容器 ID、迁移号 18 及两条原订阅的 ID 和令牌摘要未变。至 12:30:35 收到序号 274961–275032 共 72 批上报，缺号和新增计量缺口均为 0。节点核心未重启。

公网 HTTPS 健康检查返回 200 和新版本号。登录页、入口脚本、样式及生产回环登录后的控制台脚本与本地构建逐字节一致。未登录访问控制台脚本返回 404。业务、来源 IP、按业务和用户拆分的近 24 小时查询均返回数据，明细响应带有用户名称映射。用户、安全、订阅、实时连接接口均正常。另在隔离环境通过 [PostgreSQL 和节点集成测试](../scripts/test-pipeline.sh)，覆盖断网补报、用户计量、交叉分析、订阅轮换和选择性断连。

## 2026-12-21 · 来源 IP 和域名排行显示用户（收录于中央端 `0.2.0-preview.17`）

- 概览与多维分析共用按用户拆分的来源 IP 排行，域名排行同样显示用户。原「交叉维度」改为「再按什么拆分」。在临时 PostgreSQL 环境用两个用户从同一 IPv6 地址访问同一域名，分别显示「小林」和短标识，流量分别为 2.11 MB 和 100 B。点击其中一行，目标域名只保留对应用户的记录，节点和时段不变。
- 概览移除「节点过期」提示。模拟实时上报延迟时，下载、上传和在线 IP 显示「—」。收到有效的空连接列表时，速率显示 0 B/s，在线 IP 显示 0。另用模拟数据确认多节点中仅统计有效上报，缺少用户标识时显示「未识别」。
- 前端类型检查、生产构建、Docker 冒烟和 [1366、390、320 像素控制台回归](../web/tests/console.mjs)通过。本轮未部署。

## 2026-12-21 · 排行剩余条目详情（收录于中央端 `0.2.0-preview.17`）

- 概览和多维分析中的汇总行显示剩余条数。点击「查看其余 … 项」可逐页查看，每页最多 20 条。已知项和含未知值的条目分别翻页。打开详情时沿用原排行的起止时间、时区、筛选、搜索、分组和排序。占比的分母始终是全部匹配记录的对应指标。
- PostgreSQL 集成测试和单机 SQLite 测试验证了翻页、末页、越界、总量和占比。使用临时 Docker Compose 写入 42 条有用户标识和 21 条缺少用户标识的记录，按域名和用户查看前 20 名后，余下 22 条已知项分两页，另 1 条未知项可独立打开。验证了从详情继续查来源 IP、关闭后返回排行，另用模拟数据验证请求失败后的重试。
- 前端类型检查和构建、全包 Go 竞态测试、Go vet、Docker 冒烟及 [1366、390、320 像素控制台回归](../web/tests/console.mjs)通过。未部署到生产环境。

## 2026-12-24 · 统一用户身份上报与节点升级验证

在隔离的 Linux ARM64 和 PostgreSQL 环境，用中央端 `0.2.0-preview.17` 和 GitHub 上的旧节点包 `v0.2.0-preview.5` 创建两个绑定同一 VLESS REALITY 入站的用户。订阅已包含该节点，两名用户都没有对应的节点标识。保留原状态，改用 `v0.2.0-preview.6` 构建重启 Agent 和托管进程后，两名用户在产生流量前均已匹配。配置版本、加密状态、密钥、令牌和原订阅内容均未变化。测试没有操作生产节点。

节点和内嵌核心的 AMD64、ARM64 构建经 govulncheck 检查均未报告已知漏洞。前端类型检查、构建、资源清理、Go vet、全包竞态测试、单机模式与 PostgreSQL 集成测试通过。节点安装测试确认不会覆盖现有安装。

## 2026-12-24 · 中央端 `0.2.0-preview.17` 双架构发布

[Docker Hub](https://hub.docker.com/r/zhousj6/xray-nexus/tags) 固定标签 `zhousj6/xray-nexus:0.2.0-preview.17` 的多平台清单摘要为 `sha256:46d4332a49fadbcef732b91470c7f52b5adbcf6feb2bfef606cc53e399d6ddd8`。两个架构从仓库回拉的程序均与本地测试程序逐字节一致，Docker 的 `latest` 摘要未变。两种架构均通过 Docker 冒烟、一键接入及 1366、390 和 320 像素控制台回归。ARM64 另验证加密备份和独立恢复。迁移号仍为 18。[升级说明](docker.md#配置与运维)使用发布清单摘要。

在隔离 Compose 项目中从 `0.2.0-preview.16` 升级，脚本完成备份与恢复可读性检查，切换后健康检查、原有流量和审计记录复查均通过，PostgreSQL 容器 ID 未变。此次演练在 macOS 上用系统文件锁代替 Linux 的 flock 命令，未操作生产服务。

## 2026-12-24 · 中央端 `0.2.0-preview.18` 双架构发布与节点 `v0.2.0-preview.7`

[Docker Hub](https://hub.docker.com/r/zhousj6/xray-nexus/tags) 固定标签 `zhousj6/xray-nexus:0.2.0-preview.18` 的多平台清单摘要为 `sha256:8b4db08086c2f863b38e4fa51b43f30d59a27bcfd8b2e599173f81d69711bee6`（`linux/amd64`：`sha256:9315f364ce1008b80a40b49fd057dd86fd6cbe303c72818e1eb70613c6f3c98c`；`linux/arm64`：`sha256:260059e6fa2d672bf2895a08479774329b620e90b86fd0d70484f66c7e92ae51`），`latest` 未变动，迁移号仍为 18。发布前已通过全包与单机模式 Go 竞态测试、隔离 PostgreSQL 公网 IP 自动填充用例、前端构建与隐身静态资源双构建校验、`outboundLink` 7/7 单元测试、Docker 完整冒烟及 1366/390/320px 控制台回归。节点包标签 `v0.2.0-preview.7` 由 GitHub Actions `release-node.yml` 自动构建 AMD64/ARM64 并执行 `govulncheck` 后发布。

## 2026-12-30 · 中央端 `0.2.0-preview.19` 双架构发布与节点 `v0.2.0-preview.8`

[Docker Hub](https://hub.docker.com/r/zhousj6/xray-nexus/tags) 固定标签 `zhousj6/xray-nexus:0.2.0-preview.19` 的多平台清单摘要为 `sha256:9b57ab89e7a7430d93628cd6dbf81d21e17ac0ec48a6666a68567b067beba693`（`linux/amd64`：`sha256:be7cf35ea0ba7b3434d56d62bdd09a01dba3930b8fd33afb34011ed31d59549a`；`linux/arm64`：`sha256:cc3c7066f6b48e1eafd2362f139658835eef18d3f4bf6431cfac359e5a082c0f`），`latest` 未变动，迁移号仍为 18。覆盖 2× 业务流量双向折算（底层保留 1× 原始载荷）、VPS 套餐固定双向计费与期初基线防重叠、未配套餐卡片直接显示当月网卡双向累计、以及 `vnstat` v1/v2 + 开机网卡累计参考一键导入。发布前已通过全包与单机模式 Go 竞态测试、`go vet`、Linux AMD64 交叉编译、前端双构建隐身资产检查、`billingHints` / `outboundLink` 单元测试，及完整 Docker 冒烟与 1366/390/320px 控制台浏览器回归。节点包标签 `v0.2.0-preview.8` 由 GitHub Actions `release-node.yml` 自动构建 AMD64/ARM64 并执行 `govulncheck` 后发布。

## 2026-12-30 · 中央端 `0.2.0-preview.20` 双架构发布与节点 `v0.2.0-preview.9`

[Docker Hub](https://hub.docker.com/r/zhousj6/xray-nexus/tags) 固定标签 `zhousj6/xray-nexus:0.2.0-preview.20` 的多平台清单摘要为 `sha256:4faf5bf20ced1895c35fe1874a4ef1f40af86d0c30107f2a00da074b22e813e6`（`linux/amd64`：`sha256:7e1240ecb73c6c64cd01492e3469ea61a00a25616e110df6f16f6b1855bcb7c4`；`linux/arm64`：`sha256:a146d114b20cab3e7ff0f98ae8b6898b05183e97af8612296de1121787c42e80`），`latest` 未变动，迁移号升至 19（新增 `control.inbound_export_meta` 表与 `inbound_meta` 审计动作）。覆盖 Xray-core v26.11.9 原生 Hysteria2 入站支持、内核 UDP 对端 IP 准入观测、Hysteria2 客户端绑定上报与受控重启切换、入站级订阅导出参数（端口跳跃、`hop_interval`、SNI、自签证书跳过校验与 SHA-256/SPKI 固定、上下行速率提示），以及 Clash Verge (Mihomo) / Shadowrocket (URI/Base64) / sing-box 多格式订阅同步落地中央端与单机模式。发布前已通过全包与单机模式 Go 竞态测试、`go vet`、前端类型检查与构建、Docker 完整冒烟（PostgreSQL 18 迁移 019）、`scripts/build-core.sh` + `scripts/test-core.sh`，以及断网容器内 Xray-core v26.11.9 Hysteria2 自签证书固定转发、域名嗅探、`meter.sock` 用户归属计量与 UDP 对端 IP 白/黑名单拦截实测。节点包标签 `v0.2.0-preview.9` 由 GitHub Actions `release-node.yml` 自动构建 AMD64/ARM64 并执行 `govulncheck` 后发布。

## 2027-01-02 · 中央端 `0.2.0-preview.21` 双架构发布

[Docker Hub](https://hub.docker.com/r/zhousj6/xray-nexus/tags) 固定标签 `zhousj6/xray-nexus:0.2.0-preview.21` 的多平台清单摘要为 `sha256:c862c14a0fc03d16da5f8281f7f8ed204441229a7d654ef7fe119ec939de70fd`（`linux/amd64`：`sha256:831900b87a2f744931fc41f7506a0d245d0c7b8518715d7a49e700155a38c4bb`；`linux/arm64`：`sha256:0cef73d0e50f3ed9764867e20513098516be518cefa98f69d40833504f12ff9a`），`latest` 未变动，迁移号升至 20（为 `control.nodes` 新增 `deleted_at` 软删除列与局部唯一索引、增加 `delete` 审计动作）。节点管理页由「撤销节点」改为「删除节点」（历史已撤销节点直接提供删除按钮），删除后从节点、配置、主机资源与探测界面移除，立即吊销令牌与节点订阅、清理动态订阅关联并关闭未恢复告警，同时完整保留历史流量、概览周期总计、多维分析归档筛选、已恢复告警及操作审计记录，并允许复用同名节点。发布前已通过前端类型检查/双构建资源校验、全包与单机模式 Go 竞态测试与 `go vet`、PostgreSQL 18 隔离集成测试 `TestDisposableLedger`（含 `node_deletion_and_cleanup`）以及完整 Docker 冒烟与 1366/390/320px Playwright 控制台回归。本次仅发布中央端镜像，无需更新节点包。

## 2027-01-02 · 中央端 `0.2.0-preview.22` 双架构发布

[Docker Hub](https://hub.docker.com/r/zhousj6/xray-nexus/tags) 固定标签 `zhousj6/xray-nexus:0.2.0-preview.22` 的多平台清单摘要为 `sha256:5031e223232d952a58129bc1ec6bafd7c0a7c82b59591b74c072ac622dc80c98`（`linux/amd64`：`sha256:8e4d27003fb0b89d95e62ac692229ef12bf2b6645aa375551ccd179fa94cd9db`；`linux/arm64`：`sha256:cffc9931f0724ae3f8d059eaf5b8153b7667ad1bd4d036a7a32abf1fbaf543cc`），`latest` 未变动，迁移号保持 20（无新增数据库结构迁移）。Clash/Mihomo 订阅默认开启域名嗅探（`sniffer`，覆盖 HTTP/TLS/QUIC，`force-dns-mapping` / `parse-pure-ip` / `override-destination`，`skip-domain` 跳过 `Mijia Cloud` 与 `+.push.apple.com`），内置精简 Fake-IP 与国内直连 DNS 配置（不写 `listen` 避免端口冲突），并在 `GEOSITE,category-ads-all,REJECT` 后精确拦截 `chrome.cloudflare-dns.com` 以防止 Chromium/Electron 在 TUN 模式下自动升级 DoH 绕过 Fake-IP 分流。发布前已通过全包 Go 单元测试与竞态测试、`go vet`、本机 `verge-mihomo`（`Mihomo Meta v1.19.35`）`-t` 真实内核配置校验，以及本地构建与回拉发布摘要镜像的完整 `scripts/docker-smoke.sh` 冒烟验证。本次仅发布中央端镜像，无需更新节点包。
