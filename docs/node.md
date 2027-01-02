# 开发树 · 节点采集与分析

## 当前范围

[安全复核](security-review.md)涵盖 0.2.0-preview.1 发布包和工作区修复。下列实验命令只用于开发验证。历史镜像 `0.1.0-preview.1` 只接收 `/api/v1/reports` 的汇总增量。连接分析需使用当前源码构建的中央端、Agent 和带观测点的 Xray。原版核心没有此接口。既有 VPS 保留原服务，切换前须独立验证配置和回退。

## 构建与测试

工具为 Go 1.27.5 或更高版本、Git、Python 3.10+、Docker Compose、Node 24 和 npm。下例使用构建机架构，可显式指定 `GOARCH=amd64` 或 `GOARCH=arm64`。Linux 代理核心固定为 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/676eaf66f8f05d4d558ee7a74b4736623d3feeb9)（原生 Shadowsocks-2022，无旧版 `singbridge` 空闲连接泄漏；第三方 REALITY 客户端如 Clash Verge / mihomo 需启用 `support-x25519mlkem768: true`）。脚本校验干净提交，以 Go overlay 加入计量观测点与 `SIGUSR2` 优雅排空支持，使用 [xray.mod](../corepatch/xray.mod) 和 [xray.sum](../corepatch/xray.sum) 固定零已知漏洞的本地依赖补丁版本，退出时移除临时目录。可设置 `XRAY_SOURCE` 为指定提交的干净检出目录。[节点发布页](https://github.com/ZHOUSJ6/XrayNexus/releases/tag/v0.2.0-preview.9)提供 Linux AMD64 和 ARM64 二进制包、校验清单与源码。内嵌核心使用[上游 MPL 2.0 许可](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/LICENSE)，修改见 [corepatch](../corepatch) 和 [meter](../internal/meter)。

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
- 本地队列每秒持久化全量活跃快照，跨机传输使用[增量上报](#增量上报)，分层汇总已有专项测试，仍需按目标负载做持续写入测试。用户和目标只供受信任的管理者使用。普通 SOCKS 和 VLESS 的部分非复用 TCP 连接支持单流取消。请求绑定节点、代次与连接 ID，过期和不可控对象拒绝。收到核心关闭终态后才确认。

## 内置核心与托管

开发树中的中央端从 `init-env` 生成独立随机的 `NEXUS_CONFIG_KEY`。请与数据库分开保管并备份。旧环境需额外生成 32 字节十六进制密钥，如 `openssl rand -hex 32`，同时更新 Compose 环境变量。也支持 `NEXUS_CONFIG_KEY_FILE`。缺失密钥时配置编辑不可用，密钥与数据库不匹配时中央端拒绝启动以避免写入不可读版本。启动新版本前备份数据库，已升级的库不能直接交给旧版。不要重新生成整份密码文件。

在源码目录运行 `GOARCH=arm64 scripts/build-node.sh` 或 `GOARCH=amd64 scripts/build-node.sh` 生成单个节点文件。嵌入核心启动时在受限目录校验 SHA-256 并原子展开，运行中使用独立进程。可先运行 `NODE_BIN="$PWD/bin/nexus-node-linux-arm64" scripts/test-pipeline.sh` 验证本机构建。核对[服务单元](../deploy/systemd/xray-nexus.service)及[Agent 单元](../deploy/systemd/xray-nexus-agent.service)，在目标测试机上使用 [install-node.sh](../scripts/install-node.sh) 安装。它只安装新服务，不操作现有 Xray，不覆盖已有部署，也不会自动启用。

1. 在中央控制台手动创建节点，保存上报令牌。令牌窗口等待节点真实上报后显示上线。在节点卡片点击「Xray 配置」，生成单独的托管令牌。两个文件均保存在节点的 `/etc/xray-nexus/` 下，限 root 可读，末尾换行可选。上报令牌放入 `reporter.token`，托管令牌放入 `controller.token`。通过 [systemd LoadCredential](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) 提供给各服务。
2. 在同目录的 `node.env` 填入 HTTPS 中央端源地址及单个目标网卡。仅支持 IPv6 默认路由的机器请明确指定接口。设为 `off` 可禁止系统指标。使用反代时需按用途转发 `/api/v2/batches`、`/api/v2/system` 和 `/api/v2/control`，保持请求体与鉴权头。只有受信任的管理员和节点应持有托管访问权。原有核心不会自动接入。
3. 在隔离机器确认用户名、路径、资产和空闲端口后启动 `systemctl enable --now xray-nexus`。第一次运行等待管理员选择版本。可单独重启 `xray-nexus-agent`，无需重启正在转发的核心。两个服务使用同一专用系统账户，未提供针对该账户失陷的隔离。单元面向普通 TCP/UDP 节点，不授予修改主机网络、透明代理或创建 TUN 所需权限。
4. 「Xray 配置」支持导入单文件 JSON/JSONC、加密保存、读取历史版本和申请应用。在「可视化连线」上方添加入站、出站、路由或 DNS。配置中已有支持用户列表的入站时，还可添加客户端。也可切换到「结构编辑」或「JSON 原文」修改同一份草稿。「仅保存」只生成加密版本。托管在线时，「保存并应用」会校验原文，确认脱敏变更后保存并下发新版本。若下发失败，可选择已保存的版本重新应用。应用前请妥善保存原有配置、证书、规则文件和服务启动方式，首次测试选用独立端口。托管进程先执行同版核心校验，写入加密恢复记录；对常规 TCP/UDP 入站配置采用零中断优雅切换——利用 Linux `SO_REUSEPORT` 先启动并核对新核心端口归属，提交确认后再向旧核心发送 `SIGUSR2` 仅关闭监听套接字（gRPC 使用 `GracefulStop`），等待存量连接结束且末批计量确认后自动退出（默认排空上限 5 分钟，可通过 `NEXUS_DRAIN_TIMEOUT` 在 `5s`–`30m` 范围内配置，最多保留 4 个排空进程，显式 `stop` 或进程关闭时同步清理；若新核心启动或端口绑定失败则旧核心保持零中断直接回滚；Unix 域套接字入站自动回退受控重启）。配置从标准输入传给子进程，默认运行目录为 `/var/lib/xray-nexus/core`，如需本地资产可设置 `NEXUS_WORKDIR`。多文件迁移、复杂端口的完整探测和外部转发探活未验收。
5. 节点对外地址留空时，中央端在注册或上报时优先采用节点上报的本机公网 IP，其次采用连接来源公网 IP。仅当直连来源是回环或私网地址时才读取反向代理转发头。单机版在启动或上报时从本机网卡或节点上报获取地址。检测不访问外部查 IP 服务。若出口地址与实际入口不同，请手动设置域名或中转入口。已填地址不会自动覆盖，清空后可在下次有效上报时重新填写。
6. 节点卡片的「节点设置」可修改对外地址，中央端还可设置角色和套餐。清除原套餐需单独确认。「详情与管理」可重置上报令牌或删除节点（历史已撤销的节点也会在卡片直接提供删除入口）。删除节点会将该节点从节点列表移除，立即拒绝上报与托管同步、吊销节点订阅，并从跨节点动态订阅移除该节点（若仅包含该节点则自动吊销），同时完整保留历史流量、审计记录和已恢复告警，且节点名称可重新使用。无法保证已取走的任务被撤回，节点上正在运行的代理转发不会被强制中断。离线时仍按本地加密状态维持最后一次确认的运行或停止意图。请保护 `current.enc` 和同目录下的本节点密钥，备份时分别安全保管。远程服务无法替代节点本地系统管理权限。原始核心日志默认不透传，避免泄露配置。

7. **一键安装与自动发现**。在「添加节点」设置短期密钥及预期角色，优先选单次使用。发布工作流只接受已存在的版本标签。确认仓库、脚本与发布文件来源后再使用远程安装。当前已发布节点包的风险和离线方式见[安全复核](security-review.md)和[安装示例](../README.md)。在反代同步放行 `POST /api/v2/enroll`，不要记录请求头或响应体。

[安装脚本](../scripts/install.sh)支持 `--key-stdin` 与 `--key-file`。命令中的密钥仍可能留在终端历史和剪贴板。专用文件应只允许本人读取。仅数字回环允许明文 HTTP。自定义镜像必须提供摘要或摘要清单。与二进制同源的摘要只能检查一致性，不能替代独立来源校验。安装或网络中断后，先在「节点」确认注册结果，再决定是否重新签发。撤销接入密钥不会撤销已经签发的节点凭据。

## 已有节点升级

`v0.2.0-preview.9` 在 `v0.2.0-preview.8` 基础上新增 Xray 原生 Hysteria2 入站的 UDP 对端 IP 准入观测、客户端身份绑定上报（兼容 `clients`/`users`）与受控重启切换。中央端和节点包的版本号分别递增。建议先升级中央端至 `0.2.0-preview.20`（迁移号 19，旧节点不跑 Hysteria2 时无需立即升级）。节点上显示的 Xray 核心版本 `26.11.9` 无法区分这几版节点包。

1. 已用一键脚本接入的节点无需重新注册。保留 `/etc/xray-nexus` 和 `/var/lib/xray-nexus` 下的配置、令牌、密钥和计量队列。备份原程序和状态，分别妥善保管。在维护窗口进行下一步，重启托管服务会中断现有连接。
2. 从[固定版本发布页](https://github.com/ZHOUSJ6/XrayNexus/releases/tag/v0.2.0-preview.9)下载 `SHA256SUMS` 和对应程序。x86_64 选 `nexus-node-linux-amd64`，aarch64 选 `nexus-node-linux-arm64`。核对来源与 SHA-256 后，将程序以 root 所有、权限 0755 写入 `/opt/xray-nexus/` 下的临时文件，再在同一目录原子替换 `nexus-node`。
3. 依次重启 `xray-nexus-agent.service` 和 `xray-nexus.service`。用户身份由后者上报。只重启 Agent 或在面板重启 Xray 核心，原托管进程仍会运行。
4. 确认两个服务正常，核对「配置 → Xray 配置」中的运行版本，再刷新「用户管理」展开对应用户。绿勾表示已关联节点上报的用户标识。订阅能够导出和用户标识已关联是两项独立检查。无需产生新流量或重新签发订阅。若升级失败，恢复备份的旧程序并重启这两个服务。

## 准入、分类和管理端安全

- 在「配置 → 用户管理 → 统一用户」管理跨节点凭据和合计限额。点用量行查看该用户的流量明细。「更多操作」可查看绑定入站、重置用量、同步配置、启停或删除用户。
- 切换到「节点原生策略」设置节点限制。中央端可选择目标节点。也可点击统一用户卡片中已关联的入站标签，直接编辑对应策略。用户优先显示身份别名或客户端名称，缺少名称时使用短标识。可在「核对用户标识」查看完整值。两种范围共用额度、到期日、重置周期、同时在线 IP 和并发连接字段，分别保存。额度统计双向字节，重置只移动已入账用量的起点。达到阈值后由中央端产生新策略，经托管进程同步至本地，限制新连接。已建立的连接和离线期间的新流量可能超出配额。身份缺失时不猜测用户。
- 在「配置 → IP 策略」按节点管理来源 IP、备注和标签。IP 黑白名单只用于可核对来源且非共享的代理连接。白名单只要有一项，就会拒绝其余可辨认的来源。只保存了策略还不能证明代理已执行，页面依据核心采集到的策略摘要标记状态。托管离线时仍保留最近的本地策略。来源策略与管理端 IP 访问控制相互独立。
- 在「流量 → 分类与保留 → 管理规则」按域名、分类或服务搜索规则，每页显示 6 条。「保存并加载」提交全部规则。支持完整域名、后缀、正则、IP/CIDR 或 GeoSite 整组。优先级越大越先匹配，同级依次比较完整域名、后缀、GeoSite、正则、IP，再按更长的前后缀和规则 ID 排序。规则只影响新入账的数据，已入账的分类和规则指纹保持不变。未命中保留未知。分类不触发网络解析，也不参与路由。
- 规则数据可选。将本地文件以只读卷挂到中央服务，并在 server.environment 中设置 `NEXUS_GEOSITE` 为容器内 GeoSite 数据路径、`NEXUS_LOCATIONS` 为归属地 CSV 路径。CSV 首行固定为 `cidr,country,region,isp,asn`，每行一个规范化网段，可放 IPv4 或 IPv6。重叠时选择最长前缀。数据源及授权由部署者提供。保存分类时会重新加载这些文件，校验失败保留运行中的上一版。库文件单个最大 128 MiB。字段为空或未安装规则库时相应维度为未知。
- 中央端在「系统 → 审计日志」按时间查看节点操作和安全事件。单机端在「系统」查看操作记录。
- 「系统 → 安全与证书」可绑定 [TOTP](https://www.rfc-editor.org/rfc/rfc6238) 验证器，采用 6 位码、30 秒时间步，允许相邻时间步的偏差。启用时用验证器扫描本地生成的二维码，或手动输入 Base32 密钥。请保存一次性恢复码。关闭时需管理员密码和未使用的动态码或恢复码。若用恢复码登录，该会话在 5 分钟内可以仅凭密码关闭一次。切换状态会注销其他会话。使用恢复码仍需要正确的管理密码。请保护时钟同步、配置密钥和会话。API 凭据与节点令牌分开，`summary` 只读概览和主机，`traffic` 增加实时连接及流量分析，均不能读写配置。通过 `Authorization: Bearer` 传递，仅在 HTTPS 或本地回环使用。
- 管理端 `NEXUS_ADMIN_ALLOW` 和 `NEXUS_ADMIN_DENY` 为逗号分隔的地址或网段，拒绝优先。检查 TCP 对端地址，不信任请求中转发头；有反向代理或 Docker NAT 时请先核对实际对端并在入口实施访问控制。节点专用接口自行认证，不走管理端 IP 策略。

## 订阅与证书

在统一用户卡片点「订阅」，已有订阅时按用户筛选，没有订阅时直接新建。也可在「订阅分发」选择跨节点客户端。输出格式和筛选条件变化后自动预览兼容性。新建订阅默认开启旗帜与 UDP，关闭浏览器自助页。编辑时保留原有选项和到期日，重新设置有效期可选 1–3650 天。「重置地址」确认后旧地址立即失效，新地址和二维码仅展示一次。「撤销」确认后停止提供该订阅。

从 `0.2.0-preview.11` 起，统一用户的订阅仅按凭据唯一匹配。自定义订阅创建和编辑时，从 `GET /api/v1/subscriptions` 的 `available_clients` 取回 `client_ref`，与节点 ID、入站标签一起提交。引用按节点、协议、入站和凭据计算。凭据变更或旧自定义订阅缺少引用时，系统跳过该客户端。管理员在订阅管理中重新勾选并保存即可沿用原链接。

### 订阅分流与节点选择

中央端和单机端使用[同一份分流清单](../internal/share/routing.go)。升级服务后刷新原订阅 URL 即可，无需重新签发。旧的四档预设和自定义模板 ID 均不再生效，历史模板数据保留，控制台和管理 API 已移除模板入口。地区组和按服务单独选节点的设置不再下发。订阅分流只影响导出的客户端配置，不改节点上的 Xray 路由。

**订阅旗帜（中央端 `0.2.0-preview.16` 起和开发树单机端）**　开启自动添加旗帜后，中央端和单机端按[订阅归属规则](requirements.md#33-实时处置与用户)查询实际下发的连接地址，配置了订阅地址覆盖时以覆盖值为准。域名由服务端系统 DNS 解析，订阅中仍保留域名。旗帜表示连接地址的归属地，可能与代理出口不同。名称开头已有手动添加的旗帜时保留原样。

同一次预览或下载中，每个域名最多解析一次，共用 1.5 秒超时。仅解析到内网或 Fake-IP（`198.18.0.0/15`）、没有加载归属库、查询超时、公网地址归属未知或多个公网地址归属不一致时，保留原名。升级服务后刷新订阅即可。若 Xray 固定节点链接中的旧名称带有错误旗帜，请从自助页重新选择节点。

**中央端从 `0.2.0-preview.15` 起和开发树单机端的 Clash/Mihomo 配置**通过 [`geox-url`](https://wiki.metacubex.one/config/general/) 指定 [Loyalsoldier GeoSite](https://github.com/Loyalsoldier/v2ray-rules-dat#readme) 和 [GeoIP](https://github.com/Loyalsoldier/geoip#readme) 的公开下载地址，使用 `.dat` 格式，每 24 小时检查更新。订阅不携带整库域名或网段，也不会把服务端自定义下载地址或凭据发给客户端。旧版中央端 `0.2.0-preview.14` 内嵌这些条目，可能超过 [Clash Verge 2.6.0 的 4 MiB 在线导入上限](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.6.0/src-tauri/src/utils/network.rs#L232-L242)。

首次导入需要支持 [GEOSITE 和 GEOIP](https://wiki.metacubex.one/config/rules/) 的 Mihomo 内核。无本地库时，内核需能访问下载地址。已有可用的旧库时，[初始化会先读本地文件](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/component/geodata/init.go#L86-L112)，更换订阅不会立即强制替换。建议首次切换后手动更新一次 GeoSite 和 GeoIP。已通过本地文件导入的配置不会随远程订阅更新，需要重新导入原订阅链接。

Clash/Mihomo 订阅默认开启域名嗅探（`sniffer`），内置精简的 Fake-IP 和国内直连 DNS 配置。在 Clash Verge 的 TUN 模式下，即使应用直接连接 IP，内核也能尝试从 HTTP、TLS 或 QUIC 流量中识别域名，减少国内站点误走代理的情况。广告规则之后紧接一条精确匹配规则，仅拦截 `chrome.cloudflare-dns.com`，防止 Chromium/Electron 自动启用 DoH 绕过 Fake-IP 分流。

**sing-box 和 Xray JSON** 仍使用服务端已加载的规则快照，管理端的广告条数只反映此快照。中央端沿用「分类与保留」的更新设置，默认每 168 小时检查一次，下载或校验失败保留原库。单机端通过 `NEXUS_GEOSITE` 指定本地文件。导出时只取有效的域名后缀和精确域名，跳过关键词、正则、IP 和公共后缀。没有可用的 GeoSite 广告分类时，JSON 格式保留 6 条基础拦截规则。

规则按下列顺序匹配，先命中即停止。测速只比较代理节点，不探测正在访问的网站。

| 顺序 | 目标 | 出口与筛选依据 |
|---|---|---|
| 1 | GeoSite 广告域名，如 `ad.qq.com`、`cpro.baidu.com`、`doubleclick.net`、`amazon-adsystem.com` | 优先拦截 `category-ads-all`。Mihomo 使用 `REJECT`，sing-box 使用 `reject` 动作，Xray 使用 `blackhole` 出站。优先于直连和代理规则，手动选择节点后仍生效。 |
| 2 | Apple 更新、恢复、应用下载，Windows 更新、Microsoft Store 和 Office 下载 | 直连。按 [Apple 主机表](https://support.apple.com/zh-cn/101555)和 [Microsoft 传递优化说明](https://learn.microsoft.com/en-us/windows/deployment/do/waas-delivery-optimization-faq)区分更新目录、签名和下载端点，另核对 [Apple 国内 CDN](https://github.com/felixonmars/dnsmasq-china-list/blob/master/apple.china.conf)。 |
| 2 | Steam 游戏内容与客户端更新，部分 Epic、Xbox 和 PlayStation 下载 | 直连。按[游戏下载域名](https://github.com/v2fly/domain-list-community/blob/master/data/category-game-platforms-download)和[独立下载清单](https://ruleset.skk.moe/Clash/domainset/download.txt)识别 SteamPipe、国内 CDN 和 `content.steampowered.com`。客户端更新主机在 `steamstatic.com` 通用规则前匹配。 |
| 2 | Google 下载、字体、部分更新和联网检测 | 直连。依据[国内可用主机清单](https://github.com/felixonmars/dnsmasq-china-list/blob/master/google.china.conf)优先匹配 `dl.google.com`、`fonts.googleapis.com` 等例外。 |
| 2 | Mihomo 的国内服务与下载分类 | `apple-cn`、`google-cn`、`win-update`、`category-game-platforms-download` 直连。先判断广告，再判断下载，最后匹配 Google 和 Steam 等服务的通用后缀。 |
| 3 | Steam 登录、连接管理、商店和社区 | 代理。结合 [Steam 网络说明](https://help.steampowered.com/zh-cn/faqs/view/2ea8-4d75-da21-31eb)、[Steam 域名分类](https://github.com/v2fly/domain-list-community/blob/master/data/steam)和[大陆连通性样本](https://en.greatfire.org/domain/steampowered.com)，覆盖 `login.steampowered.com`、`api.steampowered.com`、`steamserver.net` 等。 |
| 3 | Google 搜索、YouTube、GitHub、ChatGPT、Claude、Telegram 等清单内服务 | 代理。参照[公开访问受限域名列表](https://github.com/Loyalsoldier/v2ray-rules-dat/blob/release/gfw.txt)和[应用依赖](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps)筛选，另匹配 [Telegram 公布的 IPv4 和 IPv6 网段](https://core.telegram.org/resources/cidr.txt)。 |
| 3 | Mihomo 的 `gfw` 分类 | 代理。排在 `cn` 之前，避免两类重叠时受限站点误走直连。 |
| 4 | 国内站点、局域网和国内 IP | 直连。Mihomo 使用 `GEOSITE,cn` 和 `GEOIP,CN`，后者加 `no-resolve` 避免为了匹配网段而额外解析域名。JSON 格式沿用服务端的 `geolocation-cn` 与 `CN` 网段。各格式都保留本地后缀、`.cn`、回环、私有及链路本地网段等规则。 |
| 5 | 未匹配的域名和 IP | 默认走代理。Mihomo 使用 `MATCH,PROXY`，sing-box 使用 `route.final = proxy`，Xray 由最后一条 TCP/UDP 规则指向选定节点或自动测速组。 |

不同来源的同名 GeoSite 分类可能存在差异。例如，实测 Clash Verge 随附库的 `steam@cn` 包含会话服务 `steamserver.net`，而 [Steam 的上游分类](https://github.com/v2fly/domain-list-community/blob/master/data/steam)中还包含登录、社区和下载。为避免误分，保留明确的下载端点和会话规则，不将整组 Steam 服务设为直连。

JSON 格式没有可用的国内站点分类时，保留百度、腾讯、淘宝、京东等常用域名直连。没有 GeoIP 国内网段时，只有 IP 的请求仍匹配内置网段，其余走代理。自定义归属地 CSV 和流量分类规则不参与分流。若导出的节点数为零，仍允许直连目标，其余目标拒绝连接，防止本应代理的流量直接发出。

域名拦截无法单独过滤与正文共用同一域名的广告。固定规则无法判断特定运营商的即时速度，也无法决定 Steam 分配的下载区。直连和代理目标变更时，需更新清单及[分流测试](../internal/share/share_test.go)。

- **Clash / Mihomo** 使用规则模式。在 `PROXY` 中保留「自动选择」或点选具体节点。VLESS REALITY 节点的 `reality-opts` 保留 `support-x25519mlkem768: true`。
- **sing-box** 在支持选择器的客户端进入 `proxy`，选择 `auto` 或指定节点。配置提供 `127.0.0.1:10808` 本地混合代理入口。
- **Xray JSON** 多节点通过[连接观测](https://xtls.github.io/config/observatory.html)和 [leastPing](https://xtls.github.io/config/routing.html)自动选择，初次测速完成前使用首个代理节点。手动选择时，已启用自助页的订阅可在对应节点旁下载固定节点配置，也可用 `?target=xray&node=<经 URL 编码的完整节点名>`。名字按过滤、排序及去重后的显示值匹配。匹配失败返回 404。单节点配置不启动测速。
- **测速参数** 配置每 5 分钟通过代理节点访问一次 `https://www.gstatic.com/generate_204` 以比较响应延迟。Clash 和 sing-box 设置 50 毫秒切换容差。实际探测时机受客户端空闲策略影响。
- **Base64 和纯文本** 只包含节点 URI。需要上述规则时，应使用 Clash、sing-box 或 Xray 完整配置。旧版按修订绑定的订阅仍受原生效版本和已选账号限制，同样支持这三种配置。

### 分享与证书

在「配置 → 订阅分发」展开「单节点即时分享链接」，选择节点、已保存版本、需要导出的用户和服务器地址。收起面板后页面会隐藏已导出的链接。导出支持 VLESS REALITY/TLS、VMess、Trojan TLS、部分 Shadowsocks 组合及 Xray 原生 Hysteria2（`protocol: "hysteria"`、`version: 2`、`security: "tls"`）。Hysteria2 可在「配置 → Xray 配置」对应入站卡片点「订阅参数」填写端口跳跃范围、跳跃间隔、SNI 覆盖、自签证书 `pinSHA256`、`insecure` 与 sing-box 公钥指纹（纯公开导出元数据，不改动 Xray 配置原文且无需重启核心），支持 Clash/Mihomo、Base64/纯文本 URI 与 sing-box 输出，Xray JSON 目标自动跳过并给出兼容提示。REALITY 从私钥推导客户端公钥并选用首个 SNI 和 Short ID。请先核对这些值是否适用于实际客户端。当前不自动转换无法表达的高级传输参数，不支持的协议需用原客户端配置。仅已应用的版本可以签发订阅。订阅下载路径为 `/sub/<令牌>`，自动识别时按客户端请求选择格式，未识别时返回 Base64。查询参数 `format=links` 返回逐行链接。反代请对该路径禁用访问日志、缓存和第三方分析，单独限制请求速率。更换地址不撤回已导出的凭据。需要终止使用时禁用相应账号并轮换凭据。

中央端默认使用 HTTP 回环映射。可以在 HTTPS 反代后运行。若由内置服务终止 TLS，提供两种方式。

- 手动证书。先用受保护的本地管理会话在安全管理页面导入 PEM 格式证书链和匹配私钥，设置 `NEXUS_TLS_DOMAIN`、`NEXUS_TLS_MODE=manual`，重建中央服务。后续导入通过后热替换，校验错误时保留原证书。自签测试环境需将受信根挂载到容器并指定 `NEXUS_TLS_CA_FILE` 供健康检查读取。代理核心的证书由对应节点配置和资产管理。
- 自动证书。依赖 [autocert](https://pkg.go.dev/golang.org/x/crypto/acme/autocert) 和 [TLS-ALPN-01](https://letsencrypt.org/docs/challenge-types/)。仅在已控制域名、确认 CA 条款并将该域名的公网 443 TLS 直达本服务的环境，设置 `NEXUS_TLS_MODE=acme`、`NEXUS_TLS_DOMAIN`、`NEXUS_ACME_EMAIL` 和 `NEXUS_ACME_ACCEPT_TOS=true`。该选项会联系公共 CA。默认 Compose 回环映射本身不能完成外部验证。不要占用现有代理的 443。缓存由中央配置密钥加密。

## 告警通知

中央端在「系统 → 告警与探测」查看各节点的探测结果和告警。节点卡片标出探测失败项。单机端在节点详情中查看探测结果。告警优先展示未恢复事件，可展开已恢复事件。管理端每 30 秒检查资源、套餐、核心、采集中断及用户和 IP 阈值。单 IP、单用户流量阈值按最近 60 个分钟桶的字节数计算。外部渠道默认全部关闭。按需通过 Compose 的 server.environment 注入 `NEXUS_WEBHOOK`，或 `NEXUS_TELEGRAM_TOKEN` 和 `NEXUS_TELEGRAM_CHAT`，或 `NEXUS_SMTP`（主机与端口）、`NEXUS_SMTP_FROM`、`NEXUS_SMTP_TO`、`NEXUS_SMTP_USER`、`NEXUS_SMTP_PASSWORD`。只使用受控目标。Webhook 需要 HTTPS，数字回环地址允许 HTTP 以便测试。邮件要求 STARTTLS。消息使用节点 ID 与事件类型，不包含原始 IP、域名和账号。每个事件按渠道分别记录触发、恢复和最多 5 次投递尝试。外部通知可能因网络重试重复送达。

## 维护与备份

中央端可在「流量 → 分类与保留」设定明细保留周期。按 UTC 完整日降采样，默认保留分钟 7 天、小时 90 天和长期日汇总。调整后会执行一轮限量维护，后台继续执行。历史无法满足指定粒度时，需使用整日范围或更粗分组。连接回执超过保留期后旧批次仍受序列检查保护。此设置不清除账号、策略、操作记录及原预览版的独立汇总回执。在「流量 → 多维分析」的导出菜单中可选择「脱敏导出」。每次导出使用独立的随机密钥替换标识，仍需妥善保管导出文件。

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

## 增量上报

中央端从 `0.2.0-preview.12` 起与 GitHub 节点包 `v0.2.0-preview.6` 支持 `X-Nexus-Batch: delta-v1`。先升级中央端，再升级 Agent。首次请求保留原 JSON，只有上批确认声明支持时才启用增量和按需 gzip。上报频率仍为每秒一次。用户标签、来源和目标随新连接发送，存量连接按 ID 顺序跳过未变项，变化项只发跳过数量、标志、上下行增量和可选结束时间。每逢序号为 900 的倍数发送完整检查点。Xray 到本机 Agent 的 Unix socket 及磁盘队列仍传递完整快照。

接收端锁定节点后按同代次、连续序号的持久化游标恢复快照，复核完整快照的 SHA-256，再按原事务入账。压缩前后各限 8 MiB。确认丢失、基线冲突或服务降级时，Agent 可用同号原始快照重试，接收端按原始内容去重。网络错误继续退避。只有匹配的成功回执才允许出队，重启后从完整快照重新协商。勿删除队列或 merger.json。

升级已托管的节点时，保留旧包，核对新包摘要并在同一文件系统原子替换 `nexus-node`。只重启 `xray-nexus-agent.service` 即启用计量增量传输，不需要重启转发进程。必要时换回旧包并重启同一个 Agent 服务。单独更新 Agent 时，运行中的主管进程仍是旧版。下次主管正常启动后，已获确认的客户端目录将只在指纹变化或五分钟校准时重发，已落盘且未变更的策略可以省略响应正文。

用 `journalctl -u xray-nexus-agent -g 'meter acknowledged'` 核对成功批次。首次约一分钟，此后每小时记录一条汇总。frames、deltas 分别是成功批次和增量批次数，snapshot_bytes 为原始队列字节，body_bytes 为对应成功请求正文的字节。重试、系统指标、控制心跳、响应和网络层开销不在正文统计内，核对套餐仍以网卡和服务商账单为准。
