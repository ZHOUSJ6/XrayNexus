# 开发树 · 节点采集与分析

## 当前范围

[安全复核](security-review.md)涵盖 0.2.0-preview.1 发布包和工作区修复。下列实验命令只用于开发验证。历史镜像 `0.1.0-preview.1` 只接收 `/api/v1/reports` 的汇总增量。连接分析需使用当前源码构建的中央端、Agent 和带观测点的 Xray。原版核心没有此接口。既有 VPS 保留原服务，切换前须独立验证配置和回退。

## 构建与测试

工具为 Go 1.27.5 或更高版本、Git、Python 3.10+、Docker Compose、Node 24 和 npm。下例使用构建机架构，可显式指定 `GOARCH=amd64` 或 `GOARCH=arm64`。Linux 代理核心固定为 [Xray-core v26.6.27](https://github.com/XTLS/Xray-core/tree/45cf2898ab12e97a55dd8f1f3d78d903340bdc9e)（保留对 mihomo 等第三方 REALITY 客户端的兼容）。脚本校验干净提交，以 Go overlay 加入观测点并回移上游三项修复（`0f127f93` Go 1.27.3+ Vision `AccessTLSBuffers`、`e5e85ca9` 外层 `SuppressOuterCloseNotify`、`a52db8f6` `TimeoutWrapperReader` 超时返回 `ErrReadTimeout`），使用 [xray.mod](../corepatch/xray.mod) 和 [xray.sum](../corepatch/xray.sum) 固定零已知漏洞的本地依赖补丁版本，退出时移除临时目录。可设置 `XRAY_SOURCE` 为指定提交的干净检出目录。该构建未发布，对外分发时须附带许可证和对应源码等合规材料。

```sh
set -eu
export GOARCH="${GOARCH:-$(go env GOARCH)}"
scripts/build-core.sh
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "bin/nexus-agent-$GOARCH" ./cmd/agent
npm --prefix web ci
npm --prefix web run build
scripts/test-core.sh
scripts/test-pipeline.sh
docker build -t nexus-central:dev .
scripts/docker-smoke.sh nexus-central:dev
```

在开发机本地架构上另跑 `go test -race ./...` 和 `go vet ./...`。已安装 Chrome 时可用 `NEXUS_TEST_UI=1 scripts/docker-smoke.sh nexus-central:dev` 跑真实浏览器流程。集成脚本会创建临时项目、生成随机测试密钥，自动删除临时容器和数据卷。核心测试和端到端采集测试使用断开外部网络的容器，只有回环端点。首次构建与拉镜像需要联网。详见[实测范围](acceptance.md)。

## 在隔离环境运行

1. 中央端使用[首次安装](docker.md#首次安装)中的新建目录、提取 Compose 和生成密码步骤，镜像变量改为 `nexus-central:dev` 并省略拉取。**启动前**将 `NEXUS_IMAGE=nexus-central:dev` 写入新目录的 `.env`，否则 Compose 会选用公开版本。用不同的 Compose 项目名和端口避免与原部署混用。不要复用生产数据库。
2. 创建专用测试节点。将新令牌放在仅 Agent 运行账户可读的文件，勿使用命令行参数或日志传递凭据。测试服务器地址使用可信 HTTPS；仅数字回环 IP 允许 HTTP。节点不持有数据库口令。
3. 以下两个独立进程用同一非特权账户运行。在私有目录生成一次独立随机密钥，如 `umask 077` 后运行 `openssl rand -hex 32 > user.key`。持久保管该文件，丢失或更换会改变用户标识。VLESS 与 VMess 使用本机对 UUID 进行 HMAC 后的标识，其余已有具名用户使用入站认证标签。无密钥或无可用身份时标记未知。上报不包含原始账号凭据或通信正文。

在节点本地测试目录启动 Agent。`NEXUS_STATE` 必须由运行用户持有且权限为 0700。`NEXUS_NODE_TOKEN_FILE` 指向上一步的私密文件。

```sh
NEXUS_STATE="$PWD/state" NEXUS_CENTRAL=https://central.example.test \
NEXUS_NODE_TOKEN_FILE="$PWD/node.token" ./nexus-agent-arm64
```

另一终端使用同一私有目录和专用测试配置。测试入站只监听本地地址并避开已有端口。启动前确认 Xray 自身的日志设置，不要在访问日志记录敏感数据。

```sh
./xray-linux-arm64 run -test -c fixture.json
NEXUS_METER_SOCKET="$PWD/state/meter.sock" NEXUS_USER_KEY_FILE="$PWD/user.key" \
  ./xray-linux-arm64 run -c fixture.json
```

## 计量与故障处理

- [观测点](../corepatch/dispatcher.go.in)在选定出站后记录逻辑流。上行按协议读取的实际缓冲长度，下行按向客户端侧链路写入成功的缓冲长度。失败而无法确认部分成功时标记质量异常。Linux splice 按管道成功写入目标套接字的实际长度计量，单独跟踪构建可用 `scripts/test-splice.sh` 复验。请求 IP 与原始目标域名来自已有元数据。经中转时不会把中继 IP 当作目标。还不能保证域名和实际拨号 IP 同时可得。
- [核心计量](../internal/meter/meter.go)每秒产生一次累计快照，按进程代次和序列编号。仅在本地 Unix socket 收到确认后移除已关闭流。未获确认重传同一内容，等待期间继续内存计数。单核心最多保留 4096 个活动或待确认对象，超过上限继续转发并计入缺口。核心在持久化前崩溃仍可能丢失最后窗口。
- [Agent](../internal/agent/agent.go)通过多代次流合并器（[merge.go](../internal/agent/merge.go)）将并发的活跃核心与排空中的旧核心折叠为单一单调代次与连续序号（同时保留独立的多路复用 `Carrier` 隔离和定向断连路由），先暂存合并状态再将快照写入权限 0600 的文件，完成文件和目录同步后才向核心确认。按序调用 `POST /api/v2/batches`，校验返回的代次和序号，仅在确认后删除队列项。默认上限 64 MiB 或 16,384 份，以较早到达为准，`NEXUS_QUEUE_MIB` 可调为 8–4096；容量用完暂停确认并保持合并状态未提交，不抛弃旧文件。保护好状态目录，短期队列和 `merger.json` 中会存有 IP、域名等敏感元数据。
- [中央端](../internal/central/batches.go)锁定节点并重新检查令牌，在同一事务写入回执、连续游标、活动基线、分钟维度、小时合计和缺口。相同内容重放返回原批次确认。遇到跳号、回退或同号异内容返回 409，需检查队列和数据库恢复点。不要删除队列或复用同一个令牌同时启动多个核心。活跃快照超过 5 秒视为陈旧。新代次重新计量。
- 登录后 `GET /api/v1/live` 查看活跃逻辑流，`GET /api/v1/analysis?group=source_ip,category&period=7d&limit=20&tz=Asia/Shanghai` 查看交叉查询，`f.source_ip` 等精确筛选，`q` 搜索，`format=csv` 导出。底层存储采用 UTC 自然分钟边界，区间左闭右开；`/api/v1/overview`、`/api/v1/analysis` 与 `/api/v1/systems` 均支持可选 IANA `tz` 参数（缺省回退 UTC），控制台默认传递浏览器本地时区。仅 v2 计量有联合维度。未知单列，已知剩余项归入其余。采集间隔变长时按观察到流量的时间归档并标为不精确，不能据此精确计费。
- 当前开发版每秒持久化全量活跃快照，分层汇总已有专项测试，仍需按目标负载做持续写入测试。用户和目标只供受信任的管理者使用。普通 SOCKS 和 VLESS 的部分非复用 TCP 连接支持单流取消。请求绑定节点、代次与连接 ID，过期和不可控对象拒绝。收到核心关闭终态后才确认。

## 内置核心与托管

开发树中的中央端从 `init-env` 生成独立随机的 `NEXUS_CONFIG_KEY`。请与数据库分开保管并备份。旧环境需额外生成 32 字节十六进制密钥，如 `openssl rand -hex 32`，同时更新 Compose 环境变量。也支持 `NEXUS_CONFIG_KEY_FILE`。缺失密钥时配置编辑不可用，密钥与数据库不匹配时中央端拒绝启动以避免写入不可读版本。启动新版本前备份数据库，已升级的库不能直接交给旧版。不要重新生成整份密码文件。

在源码目录运行 `GOARCH=arm64 scripts/build-node.sh` 或 `GOARCH=amd64 scripts/build-node.sh` 生成单个节点文件。嵌入核心启动时在受限目录校验 SHA-256 并原子展开，运行中使用独立进程。可先运行 `NODE_BIN="$PWD/bin/nexus-node-linux-arm64" scripts/test-pipeline.sh` 验证本机构建。核对[服务单元](../deploy/systemd/xray-nexus.service)及[Agent 单元](../deploy/systemd/xray-nexus-agent.service)，在目标测试机上使用 [install-node.sh](../scripts/install-node.sh) 安装。它只安装新服务，不操作现有 Xray，不覆盖已有部署，也不会自动启用。

1. 在中央控制台创建节点，保存上报令牌。在「核心配置」选择节点，生成单独的托管令牌。两个文件均保存在节点的 `/etc/xray-nexus/` 下，限 root 可读，末尾换行可选。上报令牌放入 `reporter.token`，托管令牌放入 `controller.token`。通过 [systemd LoadCredential](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) 提供给各服务。
2. 在同目录的 `node.env` 填入 HTTPS 中央端源地址及单个目标网卡。仅支持 IPv6 默认路由的机器请明确指定接口。设为 `off` 可禁止系统指标。使用反代时需按用途转发 `/api/v2/batches`、`/api/v2/system` 和 `/api/v2/control`，保持请求体与鉴权头。只有受信任的管理员和节点应持有托管访问权。原有核心不会自动接入。
3. 在隔离机器确认用户名、路径、资产和空闲端口后启动 `systemctl enable --now xray-nexus`。第一次运行等待管理员选择版本。可单独重启 `xray-nexus-agent`，无需重启正在转发的核心。两个服务使用同一专用系统账户，未提供针对该账户失陷的隔离。单元面向普通 TCP/UDP 节点，不授予修改主机网络、透明代理或创建 TUN 所需权限。
4. 「核心配置」支持导入单文件 JSON/JSONC、按原文或字段编辑、加密保存、读取历史版本和申请应用。保存不会修改运行服务。应用前请妥善保存原有配置、证书、规则文件和服务启动方式，首次测试选用独立端口。托管进程先执行同版核心校验，写入加密恢复记录；对常规 TCP/UDP 入站配置采用零中断优雅切换——利用 Linux `SO_REUSEPORT` 先启动并核对新核心端口归属，提交确认后再向旧核心发送 `SIGUSR2` 仅关闭监听套接字（gRPC 使用 `GracefulStop`），等待存量连接结束且末批计量确认后自动退出（默认排空上限 5 分钟，可通过 `NEXUS_DRAIN_TIMEOUT` 在 `5s`–`30m` 范围内配置，最多保留 4 个排空进程，显式 `stop` 或进程关闭时同步清理；若新核心启动或端口绑定失败则旧核心保持零中断直接回滚；Unix 域套接字入站自动回退受控重启）。配置从标准输入传给子进程，默认运行目录为 `/var/lib/xray-nexus/core`，如需本地资产可设置 `NEXUS_WORKDIR`。多文件迁移、复杂端口的完整探测和外部转发探活未验收。
5. 控制台撤销节点令牌会同时取消托管准入。无法保证已取走的任务被撤回。离线时仍按本地加密状态维持最后一次确认的运行或停止意图。请保护 `current.enc` 和同目录下的本节点密钥，备份时分别安全保管。远程服务无法替代节点本地系统管理权限。原始核心日志默认不透传，避免泄露配置。

6. **一键安装与自动发现**。在「添加节点」设置短期密钥及预期角色，优先选单次使用。发布工作流只接受已存在的版本标签。确认仓库、脚本与发布文件来源后再使用远程安装。当前已发布节点包的风险和离线方式见[安全复核](security-review.md)和[安装示例](../README.md)。在反代同步放行 `POST /api/v2/enroll`，不要记录请求头或响应体。

[安装脚本](../scripts/install.sh)支持 `--key-stdin` 与 `--key-file`。命令中的密钥仍可能留在终端历史和剪贴板。专用文件应只允许本人读取。仅数字回环允许明文 HTTP。自定义镜像必须提供摘要或摘要清单。与二进制同源的摘要只能检查一致性，不能替代独立来源校验。安装或网络中断后，先在「节点」确认注册结果，再决定是否重新签发。撤销接入密钥不会撤销已经签发的节点凭据。

## 准入、分类和管理端安全

- 「用户策略」按节点显示真实上报过的用户标识或来源 IP。支持备注、标签、禁用、到期、IP 数及连接数限制和总量软额度。额度统计双向字节，重置只移动已入账用量的起点。达到阈值后由中央端产生新策略，经托管进程同步至本地，限制新连接；已建立的连接和离线期间的新流量可能超出配额。身份缺失时不猜测用户。用户凭据仍在「核心配置」编辑。
- IP 黑白名单只用于可核对来源且非共享的代理连接。白名单只要有一项，就会拒绝其余可辨认的来源。只保存了策略还不能证明代理已执行，页面依据核心采集到的策略摘要标记状态。托管离线时仍保留最近的本地策略。来源策略与管理端 IP 访问控制相互独立。
- 在「流量分析 → 分类规则」设置完整域名、后缀、正则、IP/CIDR 或 GeoSite 整组。优先级越大越先匹配，同级依次比较完整域名、后缀、GeoSite、正则、IP，再按更长的前后缀和规则 ID 排序。规则只影响新入账的数据，已入账的分类和规则指纹保持不变。未命中保留未知。分类不触发网络解析，也不参与路由。
- 规则数据可选。将本地文件以只读卷挂到中央服务，并在 server.environment 中设置 `NEXUS_GEOSITE` 为容器内 GeoSite 数据路径、`NEXUS_LOCATIONS` 为归属地 CSV 路径。CSV 首行固定为 `cidr,country,region,isp,asn`，每行一个规范化网段，可放 IPv4 或 IPv6。重叠时选择最长前缀。数据源及授权由部署者提供。保存分类时会重新加载这些文件，校验失败保留运行中的上一版。库文件单个最大 128 MiB。字段为空或未安装规则库时相应维度为未知。
- 「安全管理」可绑定 [TOTP](https://www.rfc-editor.org/rfc/rfc6238) 验证器，采用 6 位码、30 秒时间步，允许相邻时间步的偏差。启用时保存一次性恢复码。关闭时需管理员密码和未使用的动态码或恢复码。若用恢复码登录，该会话在 5 分钟内可以仅凭密码关闭一次。切换状态会注销其他会话。使用恢复码仍需要正确的管理密码。请保护时钟同步、配置密钥和会话。API 凭据与节点令牌分开，`summary` 只读概览和主机，`traffic` 增加实时连接及流量分析，均不能读写配置。通过 `Authorization: Bearer` 传递，仅在 HTTPS 或本地回环使用。
- 管理端 `NEXUS_ADMIN_ALLOW` 和 `NEXUS_ADMIN_DENY` 为逗号分隔的地址或网段，拒绝优先。检查 TCP 对端地址，不信任请求中转发头；有反向代理或 Docker NAT 时请先核对实际对端并在入口实施访问控制。节点专用接口自行认证，不走管理端 IP 策略。

## 订阅与证书

在「核心配置」读取已保存版本后，选择需要导出的用户和对应服务器地址。导出支持 VLESS REALITY/TLS、Trojan TLS 和部分 Shadowsocks 组合。REALITY 从私钥推导客户端公钥并选用首个 SNI 和 Short ID。请先核对这些值是否适用于实际客户端。当前不自动转换无法表达的高级传输参数，不支持的协议需用原客户端配置。仅已应用的版本可以签发订阅。订阅下载路径为 `/sub/<令牌>`，默认返回 Base64，查询参数 `format=links` 返回逐行链接。反代请对该路径禁用访问日志、缓存和第三方分析，单独限制请求速率。更换地址不撤回已导出的凭据。需要终止使用时禁用相应账号并轮换凭据。

中央端默认使用 HTTP 回环映射。可以在 HTTPS 反代后运行。若由内置服务终止 TLS，提供两种方式。

- 手动证书。先用受保护的本地管理会话在安全管理页面导入 PEM 格式证书链和匹配私钥，设置 `NEXUS_TLS_DOMAIN`、`NEXUS_TLS_MODE=manual`，重建中央服务。后续导入通过后热替换，校验错误时保留原证书。自签测试环境需将受信根挂载到容器并指定 `NEXUS_TLS_CA_FILE` 供健康检查读取。代理核心的证书由对应节点配置和资产管理。
- 自动证书。依赖 [autocert](https://pkg.go.dev/golang.org/x/crypto/acme/autocert) 和 [TLS-ALPN-01](https://letsencrypt.org/docs/challenge-types/)。仅在已控制域名、确认 CA 条款并将该域名的公网 443 TLS 直达本服务的环境，设置 `NEXUS_TLS_MODE=acme`、`NEXUS_TLS_DOMAIN`、`NEXUS_ACME_EMAIL` 和 `NEXUS_ACME_ACCEPT_TOS=true`。该选项会联系公共 CA。默认 Compose 回环映射本身不能完成外部验证。不要占用现有代理的 443。缓存由中央配置密钥加密。

## 告警通知

管理端每 30 秒检查资源、套餐、核心、采集中断及用户和 IP 阈值。外部渠道默认全部关闭。按需通过 Compose 的 server.environment 注入 `NEXUS_WEBHOOK`，或 `NEXUS_TELEGRAM_TOKEN` 和 `NEXUS_TELEGRAM_CHAT`，或 `NEXUS_SMTP`（主机与端口）、`NEXUS_SMTP_FROM`、`NEXUS_SMTP_TO`、`NEXUS_SMTP_USER`、`NEXUS_SMTP_PASSWORD`。只使用受控目标。Webhook 需要 HTTPS，数字回环地址允许 HTTP 以便测试。邮件要求 STARTTLS。消息使用节点 ID 与事件类型，不包含原始 IP、域名和账号。每个事件按渠道分别记录触发、恢复和最多 5 次投递尝试。外部通知可能因网络重试重复送达。

## 维护与备份

在「流量分析」设定明细保留周期。按 UTC 完整日降采样，默认保留分钟 7 天、小时 90 天和长期日汇总。调整后会执行一轮限量维护，后台继续执行。历史无法满足指定粒度时，需使用整日范围或更粗分组。连接回执超过保留期后旧批次仍受序列检查保护。此设置不清除账号、策略、操作记录及原预览版的独立汇总回执。脱敏导出使用每文件随机密钥替换标识，不等同于完全匿名。

[备份脚本](../scripts/backup.sh)使用 [age](https://pkg.go.dev/filippo.io/age) 加密数据库逻辑备份。由安装目录执行，使用当前开发镜像和配套 PostgreSQL 服务。以下命令假定已把脚本复制到此目录。首次生成的私钥应移出服务器单独保存，定期备份只需公钥。备份配置密钥、环境文件、证书及各节点状态时分别安全保管。

```sh
umask 077
recipient=$(./backup.sh keygen restore.identity)
./backup.sh save "$recipient" nexus.dump.age
./backup.sh restore restore.identity nexus.dump.age
```

恢复使用私有临时文件，先验证解密和归档目录，再向单独的随机命名数据库写入。恢复后输出新库名，不会切换当前服务。仅恢复可信来源的备份，确认匹配的配置密钥、应用权限、统计游标和业务数据后再选择切换。恢复前暂停实际外发通知并隔离所有真实节点以避免重复控制。可用 `NEXUS_TEST_UI=1 NEXUS_TEST_BACKUP=1 scripts/docker-smoke.sh nexus-central:dev` 在临时项目复验。

## 数据可靠性复验

以下命令依赖与本机构建架构匹配的 Linux 核心。每条命令使用单独的临时容器和测试数据。网络只在容器回环内可达，测试套件不会自动切换现有 Xray。

```sh
scripts/test-splice.sh
NEXUS_TEST_FAULTS=1 scripts/test-pipeline.sh
NEXUS_TEST_EGRESS=1 scripts/test-pipeline.sh
NEXUS_TEST_STORAGE=1 scripts/test-pipeline.sh
scripts/build-standalone.sh && scripts/test-standalone.sh
scripts/test-migration.sh
NEXUS_TEST_INSTALL_SINGLE=1 python3 scripts/check-install.py
python3 scripts/check-assets.py
NEXUS_TEST_UPGRADE_FROM=zhousj6/xray-nexus:0.1.0-preview.1 \
NEXUS_TEST_UI=1 NEXUS_TEST_BACKUP=1 scripts/docker-smoke.sh nexus-central:dev
```

- 拼接跟踪构建只用于验证内核调用。实际速度对照的构建和复现参数见[计量实验](experiments/README.md#12-持续下载吞吐初筛)。
- 故障套件只会写满额外挂载的 4 MiB 测试内存盘。脚本先核对挂载点和大小。数据库故障使用随机创建的临时数据库，验证写入失败的事务不会留下半份统计。另验证 256 条短连接全部在采集端启动前关闭时的恢复与重传。
- 存储套件包含重放、每批 8 至 2,048 种维度组合和四类查询。输出延迟、测试数据库及分钟表大小和结束时 WAL 占用量。
- 镜像升级验证单独创建一套测试环境。首先用预览版写入汇总流量，再用本地开发镜像迁移。验证持久化、界面、导出和备份时只使用生成的临时密码。首次下载需要联网。

## 主机更新工具

[主机端更新程序](../cmd/update/main.go)由运维人员在本机调用。面板和节点令牌不能触发该程序。稳定与测试渠道分别使用 `stable`、`preview`。组件可选 `node`、`central`、`core`、`geosite`、`locations`。签名源和信任公钥需自行维护，项目未发布可供生产使用的签名源。

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/nexus-update-linux-amd64 ./cmd/update
# 在测试主机上只检查清单，不替换文件。域名为占位符。
./nexus-update-linux-amd64 -channel preview -component node \
  -key /etc/xray-nexus/release.pub -feed https://updates.example.invalid/node/manifest.json
```

公钥文件使用标准 Base64 编码的 32 字节 Ed25519 公钥，应独立核对公钥来源。清单采用[Manifest 结构](../internal/release/update.go)，原始 JSON 字节的签名以 Base64 放在同一 URL 追加 `.sig` 的位置。组件文件须在清单同目录，按架构、有效期、兼容版本、文件长度及 SHA-256 校验。版本序号递增，组件路径和 systemd 单元由本机操作者指定。只检查清单无法验证最终载荷或运行健康。

实际切换需要另行显式指定 `-apply`、`-target` 绝对路径和 `-service` 单元名，可用 `-health` 指定本地回环健康地址。先独立备份配置、密钥和数据库。不要覆盖由内置核心摘要管理的展开文件。该工具不负责 Compose 镜像更新和数据库降级。本地单元测试已覆盖两阶段 `.pending`（`staged`/`activated`）及回滚中断后的重入健康校验，真实 systemd 宿主联调仍须在隔离机复核，不能把文件回退当成数据恢复。
