# sing-box 能否替代 Xray-core 做连接级统计

## 当前结论

2026-12-13 · 按[现网基线](../requirements.md#4-配置迁移和运维)复测后，建议优先用 sing-box 原生连接订阅做分析原型。两处 `xver` 均为 0，早期担心的 PROXY v1 头差异不再是这台主机的已知阻碍。普通 HTTPS 访问、直连和中转均通过了[隔离复测](#5-按现网参数复测)。正式迁移仍取决于实际分流规则、VLESS 回落需求与原生机器资源验证。未切换现网服务或变更项目的正式核心选型。

代理来源 IP 取自已认证代理连接的来源元数据。客户端直接连接核心时，面板统计不依赖 OpenList 收到 PROXY 头。若前置中转隐藏了真实来源，要另行验证来源可信度。建议将独立的网站访问与代理用户用量分开，VPS 套餐仍按所选网卡的实际收发量计算。

基线为 [sing-box v1.14.9](https://github.com/SagerNet/sing-box/releases/tag/v1.14.9)，提交 [45705f2f](https://github.com/SagerNet/sing-box/commit/45705f2fd5aaece9b64ee55802b5ec04e658c6a0)。早期实验使用官方 Linux ARM64 核心，原生 API 返回版本 4。第 5 节使用 Linux AMD64 构建。Xray 对照见[上轮实验](README.md)。

2026-12-14 更新。用户已确认项目代理核心采用 **Xray-core**（不转向 sing-box）；本页实验数据保留为历史对照，当前[开发树](../node.md)采用 Xray 构建覆盖和独立 Agent，未迁移线上服务。

## 1. 哪些能力可以直接用

- 从 1.14 起可启用[原生 API 服务](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/service/api.md)。独立管理进程订阅 [SubscribeConnections](https://github.com/SagerNet/sing-box/blob/v1.14.9/daemon/started_service.proto#L156-L215)，接收初始快照、建立、增量和关闭事件，默认更新间隔一秒。还可调用 CloseConnection 按 ID 关闭，SubscribeStatus 读取总量。建议仅限本机、启用随机密钥、关闭不需要的 dashboard，权限由面板统一控制。
- [原生连接结构](https://github.com/SagerNet/sing-box/blob/v1.14.9/daemon/started_service.go#L1049-L1103)包含来源、用户、目标、域名、协议、入出站、链路、时间和双向字节。[Clash API 的连接快照](https://github.com/SagerNet/sing-box/blob/v1.14.9/experimental/clashapi/connections.go#L32-L105)没有同等的入站用户和关闭事件，单独轮询会漏掉短流。
- [VLESS 入站](https://github.com/SagerNet/sing-box/blob/v1.14.9/protocol/vless/inbound.go#L172-L203)在配置了 name 时才写入用户元数据。应用应通过配置版本、入站和唯一名称映射内部用户 ID。域名与实际拨号 IP 也不保证同时获得。未知维度、业务分类、联合聚合、套餐和配额策略仍由管理端负责。
- 该版本依赖的 [sing Linux splice 实现](https://github.com/SagerNet/sing/blob/46da6330808e12e899f799b22ad5011112f02650/common/bufio/splice_linux.go#L73-L97)在循环内更新读写计数。此次实测确认了连接期间的增量，未跟踪该次传输的内核调用，不能据此断言一定走了 splice 或性能损失低于 3%。

## 2. 官方核心回环实测

Linux ARM64 隔离环境，只开放本地回环。单个认证 SOCKS5 入站接 direct 出站，两个客户端绑定不同的 127/8 地址，共用测试账号，分别访问两个受控 TCP 端点。先订阅再发流量，分段核对两端有效载荷、事件增量及关闭总量。

| 来源 → 目标 | 上传 B | 下载 B | 观察 |
|---|---:|---:|---|
| 127.0.0.2 → 127.0.0.4 | 8,192 | 2,097,169 | 两轮各 1 MiB 下载再发 17 B，均在保持连接期间可见，按 ID 关闭后收到 EOF |
| 127.0.0.3 → 127.0.0.5 | 777 | 65,554 | 第一条被关闭后再发 17 B，第二条继续传输 |

两条连接 ID 不同，用户、来源、目标和入出站正确，终值与接收端一致。再次订阅时，快照将这两条已关闭记录以 NEW 事件并附 closedAt 发回。消费端要识别 reset、closedAt 与连接 ID，不能把每个 NEW 都算作新建，也不能把关闭总量再次加到已记增量上。见[初始快照及事件构造](https://github.com/SagerNet/sing-box/blob/v1.14.9/daemon/started_service.go#L883-L945)。

### 离线补账有多可靠

每轮重启测试核心，先不订阅，依次建立并关闭 N 条短连接，每条上传 1 B、下载 2 B，等待 300 ms 再读取第一份快照和全局累计。下表记录本次运行，明细条数随垃圾回收时机变化。

| 短连接数 | 正常 GC 三次返回的已关闭明细数 | 关闭自动 GC 的单次对照 | 所有轮次全局上传 / 下载 B |
|---:|---|---:|---:|
| 300 | 65、111、26 | 300 | 300 / 600 |
| 1,005 | 33、28、40 | 1,000 | 1,005 / 2,010 |

[Manager](https://github.com/SagerNet/sing-box/blob/v1.14.9/common/trafficcontrol/manager.go#L30-L107)最多暂存 1,000 条关闭记录，还通过[垃圾回收触发的回调](https://github.com/SagerNet/sing/blob/46da6330808e12e899f799b22ad5011112f02650/common/cleanup/cleanup.go)执行 [Clear](https://github.com/SagerNet/sing-box/blob/v1.14.9/common/trafficcontrol/manager.go#L175-L183)，仅保留全局累计。关闭自动 GC 仅用于隔离变量。事件订阅也有[队列满时丢弃的路径](https://github.com/SagerNet/sing/blob/46da6330808e12e899f799b22ad5011112f02650/common/observable/subscriber.go#L14-L24)。这些实验测的是迟到订阅，不能用来估算正常在线订阅的漏报率。

**建议分两步验证**。先用官方服务做实时连接、可控断开、按 IP / 用户 / 目标聚合的原型。收到更新按增量记账，关闭时有累计值则只补差额，重连比较可用总量，归属无法恢复时标记缺口。若要求高并发短流可靠入库，可在独立核心程序启动前通过 [Box.Router()](https://github.com/SagerNet/sing-box/blob/v1.14.9/box.go#L674-L676) 与 [AppendTracker](https://github.com/SagerNet/sing-box/blob/v1.14.9/adapter/router.go#L29) 注册自定义 [ConnectionTracker](https://github.com/SagerNet/sing-box/blob/v1.14.9/adapter/router.go#L108-L112)，复用[计量方案](../metering.md)中的批次、重放及幂等提交。此路线需要自编译和维护适配层，尚未验证。

## 3. 迁移和发布代价

- 基线提供 [VLESS Vision](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/inbound/vless.md) 与 [REALITY](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/shared/tls.md#reality-fields) 配置。实测基础 VLESS 配置通过检查，仅加上 `transport.type = xhttp` 后，官方 `check` 返回退出码 1 和 `unknown transport type: xhttp`。其[传输类型列表](https://github.com/SagerNet/sing-box/blob/v1.14.9/option/v2ray_transport.go#L46-L65)没有 XHTTP。Mux、UDP 和域名识别仍待实测。
- Xray JSON 需要逐项转换和差异报告。路由、DNS、复用、策略和证书字段要重新验证，不能静默替换传输。[GeoIP / Geosite 路由字段](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/deprecated.md#geosite)已被移除，可迁到 rule-set。面板独立分类仍可读自己的 GeoSite 规则。原生 StartedService 也没有通用的 VLESS 用户热增删接口。
- 已核对官方两份 Linux 压缩包的 SHA-256。解包后的核心 ARM64 为 76,480,741 B，AMD64 为 82,034,917 B。单独 gzip 后约 25.1 / 27.7 MB，建议验证压缩嵌入、运行时展开。官方这两个文件都声明了动态加载器，ARM64 版在本次 Alpine 3.21 环境启动失败，在 glibc 环境运行成功。需测试目标发行版或自行裁剪构建。
- [上游许可](https://github.com/SagerNet/sing-box/blob/v1.14.9/LICENSE)写明 GPL-3.0-or-later 及名称与关联声明限制。对外分发时核查相应源码、声明和组合方式。采用独立进程也需履行所分发核心的许可义务。

## 4. 主要入站的兼容性实验

本节保留早期按截图假设的 PROXY v1 兼容性对照。选型依据已更新至第 5 节。

2026-12-13 · 使用 Linux ARM64 隔离回环、临时生成的凭据和本地 TLS 1.3 测试端点。Xray v26.11.9 客户端依次接入官方 sing-box v1.14.9 与 Xray v26.11.9 服务端，使用 VLESS/TCP + REALITY，按 `xtls-rprx-vision` 测试。两者都走 [Shadowsocks 2022](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/outbound/shadowsocks.md#method) 的 AES-128-GCM 示例出站，再由同一测试中继转发。Flow、算法及强制经过该出站均为实验假设。未访问用户实际服务。

| 检查 | sing-box 服务端 | Xray 服务端 |
|---|---|---|
| 客户端应用数据 | 上行 4,096 B，下行 1,048,593 B，内容一致 | 同左 |
| 内层 TLS 字节 | 原生事件记录用户、入站、出站、端点，保持和关闭时均为上行 5,683 B、下行 1,052,909 B | 测试用户配置 Email 并打开计数，连接保持时的用户累计值与左侧一致 |
| 本地 REALITY 握手目标所见 | 先收到 TLS | 配置 `realitySettings.xver=1` 时先收到 PROXY v1 头 |

TLS 字节由测试客户端的内存 BIO 独立统计，含握手及记录开销。此例不代表所有 TLS 会话开销相同。Xray 的 [SS2022 出站](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/shadowsocks_2022/outbound.go#L76-L82)将 CanSpliceCopy 设为 3，即[禁用该路径的 splice](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/session/session.go#L73-L75)。因此不能把 Freedom 直连时的延迟结算推广到此场景。Xray 的用户总量仍不足以拆分并发连接。

迁移需要分别核对两处 `xver`。

- [REALITY 握手目标](https://github.com/XTLS/REALITY/blob/4bb46b2afd8b4f1f082fbaccae34fd3c7a3f8973/tls.go#L169-L179)与 [VLESS 按名称回落](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/inbound/inbound.go#L302-L354)属于不同处理阶段。后者可单独[发送 PROXY 头](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/inbound/inbound.go#L435-L489)。不能从配置片段断言两者指向同一端口，实验也未触发业务回落。
- 在通过校验的 sing-box 配置上逐项追加 `inbounds[].fallbacks`、`tls.reality.xver`、`tls.reality.handshake.xver` 或 `tls.reality.handshake.proxy_protocol`，均被官方 check 判作未知字段。参见 [VLESS 入站选项](https://github.com/SagerNet/sing-box/blob/v1.14.9/option/vless.go#L3-L9)与 [REALITY 选项](https://github.com/SagerNet/sing-box/blob/v1.14.9/option/tls.go#L211-L222)。若原后端要求 PROXY v1，直接替换有握手失败风险。应保留原配置并报告行为差异，不能自动删除字段。

## 5. 按现网参数复测

2026-12-13 · 本地隔离回环。在 ARM64 主机上兼容运行 Debian 12.15 AMD64 容器，限 1 CPU、512 MiB，禁用外部网络。核验了 [Xray 26.2.6](https://github.com/XTLS/Xray-core/releases/tag/v26.2.6)（12ee51e）、[sing-box 1.14.9](https://github.com/SagerNet/sing-box/releases/tag/v1.14.9) 和 [Caddy 2.11.9](https://github.com/caddyserver/caddy/releases/tag/v2.11.9) 发布包摘要。测试凭据、证书和服务均临时生成。Caddy 版本、客户端版本和路由规则为实验选择，未访问用户服务器。

### 实际覆盖

- 两个 Xray 26.2.6 测试客户端共用一个账号，从两个回环 IP 同时访问不同目标。服务端依次为 Xray、官方 sing-box 和裁剪版 sing-box。443 入站为 VLESS/TCP + REALITY + Vision，本机 8443 为 Caddy。使用 AES-256-GCM 的 Shadowsocks 2022 中转和独立直连出口。
- Xray 组保留了指向 8443 的 VLESS 回落，两个 `xver` 都为 0。sing-box 组仅配置其支持的 REALITY 握手目标。三组直接请求 8443 和通过 443 普通 HTTPS 访问都返回测试页面及 HTTP 200。此检查没有覆盖 REALITY 握手通过后发生的 VLESS 层回落，也没有访问真实 OpenList。
- 依据 [Xray 路由语义](https://xtls.github.io/config/routing.html)，未命中规则的流量走首个出站。实验用一条按目标端口匹配的规则让第二条流直连，第一条走默认中转。现网仅知道规则数量，不能由出站顺序推断全部业务都经过中转。

### 逐连接对账

测试用户在 sing-box 中有唯一名称，在 Xray 对照组中有 Email 并启用用户统计。用内层 TLS 两端的计数独立核对实际字节，包含 TLS 记录和关闭通知。表中单位为 B。

| 同一用户的两条并发流 | 保持期间上传 / 下载 | 关闭后上传 / 下载 | 结果 |
|---|---:|---:|---|
| 来源 A，经 Shadowsocks 2022 | 5,718 / 1,052,699 | 5,718 / 1,052,723 | 两个 sing-box 构建均匹配来源、用户、目标、出口与字节 |
| 来源 B，直连 | 2,355 / 68,279 | 2,355 / 68,342 | A 关闭后 B 继续传输，两种构建均逐字节一致 |

首次测试先关闭客户端原始套接字，导致接收端少读 24 B。改为服务端发送 TLS 关闭通知、客户端读至 EOF 后，独立记录到每条流关闭时双方均收发 24 B。该差异来自测试关闭顺序。Xray 组保持期间一次采样的用户下载累计为 1,111,567 B，同期端点合计 1,120,978 B。关闭后用户累计为上行 8,073 B、下行 1,121,065 B，与两端合计一致。未跟踪本轮内核调用，不能仅依此样本归因。

### 小内存主机的初筛

每组仅启动一个服务端核心，配置保持一致，未运行中继、Caddy、面板和 SQLite。启动后第 3 秒与第 8 秒读取进程的 smaps_rollup。两次读数一致。裁剪构建使用同版 sing-box 源码、Go 1.27.2、CGO 关闭、仅启用可选标签 `with_utls`，保留了原生 gRPC。本实验没有覆盖全量可选功能。

| 核心 | RSS | PSS |
|---|---:|---:|
| Xray 官方 | 38.1 MiB | 37.7 MiB |
| sing-box 官方 | 96.2 MiB | 95.2 MiB |
| sing-box 裁剪构建 | 72.3 MiB | 71.9 MiB |

兼容执行、Go 版本、文件映射和预热时长都会影响结果。不能用表中读数预测现网净增量或宣称达成整套产品 100 MB 目标。建议先测现有核心在高峰期的 PSS、系统可用内存与换页，再在原生 AMD64 比较替换前后的整机余量。另按[历史存储估算](../architecture.md#联合事实表)实测分钟组合数，为 WAL 和备份预留空间。正常在线对账通过也不消除第 2 节的离线明细缺失问题。

### 现网资源复核

2026-12-13 · 用户随后提供了[同一 VPS](../requirements.md#4-配置迁移和运维)的进程、systemd 和换页快照。Xray 进程 RSS 为 177.1 MiB，服务 MemoryCurrent 为 182.6 MiB。Caddy 分别为 35.9 和 36.8 MiB，OpenList 进程 RSS 为 19.8 MiB。[进程 RSS](https://manpages.debian.org/bookworm/procps/ps.1.en.html) 和[服务控制组用量](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory)的范围重叠，不能相加。输出没有 MemoryPeak，无法由单次占用推断峰值或内存泄漏。

按 [Debian vmstat 说明](https://manpages.debian.org/bookworm/procps/vmstat.8.en.html)，排除首行的启动以来平均值后，4 个一秒区间内 CPU 空闲 98%–99%，换入和换出均为 0。已有约 50.8 MiB 交换空间在用。此窗口没有持续换页迹象，不能代表繁忙时段。

建议按单核心替换方式评估轻量版。保留 Caddy 与 OpenList，先比较相同负载下原服务与新核心、托管进程、面板和 SQLite 的整套资源占用。测试覆盖高峰转发、历史查询与批量入库同时发生的时段，记录整机可用内存最低值、换页和转发延迟。原服务保留恢复入口，避免两个完整核心长期并行。该结论仅用于容量规划，尚未在现网切换或压测。
