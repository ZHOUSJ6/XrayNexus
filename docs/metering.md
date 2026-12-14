# Xray-core 逻辑连接计量调研

## 当前结论

2026-12-13 · 基线为 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)，提交 [676eaf66f8f05d4d558ee7a74b4736623d3feeb9](https://github.com/XTLS/Xray-core/commit/676eaf66f8f05d4d558ee7a74b4736623d3feeb9)。[中央端预览版](docker.md)目前接收节点提供的增量总量，未接入下文的逻辑连接采集和连续批次协议。下文区分上游行为、本次实验和建议设计。升级后需重新核对这些入口。

建议**保留上游控制 API**，在逻辑流分发、路由选择、实际拨号和特殊复制路径增加少量观测点。普通路径有可复用的计数位置。Linux 上持续观测 splice 有实验依据，尚需验证协议覆盖、错误处理和完整开销。优先让受控端点与查询结果逐字节对账，暂不承诺精确限额或所有路径一秒更新。

- **已实测**。在 Linux ARM64 的 SOCKS5 → Freedom TCP 回环中，官方版本进入 splice 分支后，下载 2 MiB 再加 17 B，连接保持期间三次读取用户下载量均为 0，关闭后补齐。临时改用分段复制后，三次均与已接收字节一致，系统调用记录确认数据经过 splice。详见[实验记录和复现命令](experiments/README.md)。
- **验证范围**。上述实验只改了已有用户计数器的可见时机。[REALITY Vision 经 Shadowsocks 2022 出站的对照](experiments/sing-box.md#4-主要入站的兼容性实验)验证了单流传输与用户计数。这轮实验没有验证独立连接计量、并发归属、持久化及控制。不能由单流 ARM64 样本推出其他路径满足性能目标。

**2026-12-14 开发更新**。[采集实现](node.md)已覆盖分流后的逻辑连接、Mux 子流、XHTTP packet-up、UDP 多目标和 Linux 管道计量，实测边界见[逐项验收](acceptance.md)。以上结论描述官方版和早期实验。下文的完整采集方案仍包含待实现内容。

## 1. 现有接口能回答什么

| 候选 | 可获取的证据 | 无法据此还原的内容 |
|---|---|---|
| [StatsService](https://github.com/XTLS/Xray-core/blob/v26.11.9/app/stats/command/command.proto#L49-L93) 及 [GetUsersStats 实现](https://github.com/XTLS/Xray-core/blob/v26.11.9/app/stats/command/command.go#L88-L162) | 具名计数器、在线 IP 及最近时间，在线用户可附带该用户上下行合计。用户统计依赖 [Email 与 Policy](https://xtls.github.io/config/stats.html) | IP 列表与用户合计没有逐 IP、逐目标、逐流的字节分配。读取用 `reset=false`，避免影响其他消费者 |
| [RoutingService](https://github.com/XTLS/Xray-core/blob/v26.11.9/app/router/command/command.proto#L12-L53) 和访问日志 | 路由上下文含用户、目标、协议和出站等，适合诊断 | 缺少持续的双向流量及完整结算。相同时间、用户和目标可能有多条并发流 |
| 网卡计数、抓包或外部套接字观测 | 主机接口开销、传输端点和连接层行为 | 无法从共享承载唯一分出逻辑流的用户和域名。保留网卡口径用于套餐 |
| 仅包装普通读写器 | 部分逻辑流的缓冲区长度 | 直接复制可绕过包装。包装还可能改变接口断言及 Mux 等待行为 |
| **建议的最小改动** | 在核心内共享一个逻辑流状态，按路径选择唯一计量点，管理进程异步处理维度与时间 | 承担必要的上游重放测试、观测覆盖和回退维护 |

一个反例足以排除按比例分配。用户 U 同时来自 A、B 两个 IP，共下载 100 MB。A 向服务甲下载 90 MB、B 向乙下载 10 MB，与 A 下载 10 MB、B 下载 90 MB，会给出相同的用户名、在线 IP 列表、访问次数和用户总量。任何只用这些信息的算法都无法唯一确定 IP × 业务的分布。

## 2. 源码路径和最小改动面

| 上游位置 | 核查结果 | 建议插入点或回归检查 |
|---|---|---|
| [session](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/session/session.go#L16-L94) | 入站有 Source、Tag、User，出站有 OriginalTarget、Target、RouteTarget。上游日志 ID 来自 32 位随机数 | 在逻辑流建立时生成独立 ID。复制必要标量，避免异步读取已复用的上下文 |
| [Dispatch 与 DispatchLink](https://github.com/XTLS/Xray-core/blob/v26.11.9/app/dispatcher/default.go#L266-L376) | 前者建立 pipe，异步路由，后者接收现有 Link。嗅探依赖 `*pipe.Reader` 或 `buf.TimeoutReader` | 两入口都覆盖。保留原始目标、已有嗅探结果及覆盖后的目标。禁止早于类型断言随意包裹 Reader |
| [getLink / WrapLink](https://github.com/XTLS/Xray-core/blob/v26.11.9/app/dispatcher/default.go#L140-L222) 和 [TimeoutWrapperReader](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/buf/io.go#L31-L78) | 上行分别从入站往 pipe 写、从 Link 读。下行均可经过出站侧 Writer。原生用户统计受 Email 和策略控制 | 独立于原生统计开关创建观测状态。上行超时、嗅探缓存回放、读到字节同时 EOF 均只计一次 |
| [SizeStatWriter](https://github.com/XTLS/Xray-core/blob/v26.11.9/app/dispatcher/stats.go#L9-L25) | 在委托写入前就累加长度，底层只返回 error | 写前暂存长度，成功后入账。失败且已部分写出时用更低层实际 n 或标明无法精确结算，严禁把整批尝试量当成成功量 |
| [routedDispatch](https://github.com/XTLS/Xray-core/blob/v26.11.9/app/dispatcher/default.go#L434-L508) 和 [出站处理](https://github.com/XTLS/Xray-core/blob/v26.11.9/app/proxyman/outbound/handler.go#L177-L260) | 强制、路由或默认出站选定后记录 handler.Tag()。出站还能解析或改写目的地址 | 记录实际所选标签，独立存储中转链与拨号结果。路由失败和拒绝单独标记，不伪造成功目的地 |
| [Freedom](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/freedom/freedom.go#L369-L467) | 直连成功后可读 RemoteAddr，TCP 下载有条件转到 CopyRawConnIfExist | 仅确认直达最终目标时标记实际 IP。代理链下一跳、候选 DNS 答案及远端解析分开记录 |
| [CopyRawConnIfExist](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/proxy.go#L733-L815) | 受系统、TCP 类型和全链 CanSpliceCopy 状态约束。走 `tc.ReadFrom` 时，返回后才更新计数，且对 Writer 断言具体类型 `*dispatcher.SizeStatWriter` | 直接复制与常规缓冲区互斥计数。保持原有计数器和类型可见，分段后不能在结束时再加总量 |

**建议固定业务边界**。上行计已由逻辑入口移交给转发链的有效载荷，下行计已从转发链移交给客户端方向的有效载荷。排除外层代理握手、复用帧头、外层加密和重传。服务端收到的 TCP ACK、对端应用已读取、代理链交接成功是不同事件。正常完整传输按两端已知载荷逐字节核对，错误和部分写单独核对交接点。上游用户合计只做旁路比对。

## 3. 特殊路径与真实归属

| 路径 | 必须识别的边界 | 推荐处理 |
|---|---|---|
| [VLESS 入站与 Vision](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/inbound/inbound.go#L548-L632)、[Vision 读写切换](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/proxy.go#L252-L282)、[XtlsRead](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/encoding/encoding.go#L175-L198) | REALITY/TLS、Vision 处理、直接复制和真正的内核 splice 是不同条件。下载可在运行中切换，不能假设双向对称 | 在同一流内记录复制模式变化。切换前后的缓冲尾部、直读部分和 EOF 分别对账。不能依据协议名称认定已走 splice |
| [Mux 服务端](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/mux/server.go#L157-L290)、[Mux 客户端](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/mux/client.go#L299-L330) | 新子会话能再次 Dispatch。客户端对 `*pipe.Reader` 的判断影响是否等待，返回时子流可能仍活跃 | 为子流单独分配 ID，保留 carrier_id。承载不再计业务量。以子流读写双方结束结算，不能只在 Dispatch 返回或父上下文取消时结算 |
| [UDP Dispatcher](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/udp/dispatcher.go#L71-L165)、[XUDP 重挂接](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/mux/server.go#L196-L263) | 可复用 Link，不同包可能有自己的 `b.UDP`，XUDP 还可能沿用旧会话 | 按包读取目标元数据及有效负载长度。建议以认证上下文、入站、来源端点、会话代次、目标端点划分子流，按空闲超时结束。重挂接保留仍有效的逻辑 ID，未知目标进独立桶。一个包不能同时记给父流和子流 |
| [XHTTP](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/splithttp/hub.go#L155-L202)、[转发头处理](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/protocol/http/headers.go#L13-L39) | 多个 HTTP 请求可拼成会话，RemoteAddr 可能被替换，来源端口可能变成 0 | 在会话重组和协议解码之后计量。保留可得的直连对端及来源依据。只有经受信入口、清洗转发头且链路可验证时才信任转发来源。缺证据标未知，端口 0 不当真实端口 |
| 链式出站、回环、内部 DNS、健康探测 | 同一业务可能多次分发，内部请求也可能进入路由 | 显式传播流 ID、用途和计量所有权，内部探测排除在用户账外。记录链路标签，不将每一跳相加 |

### 3.1 splice 的候选实现

1. 官方整段 `ReadFrom` 保留为对照和回退。只在结束时补齐会使期间速率和跨账期分摊不可用。调高 Stats 轮询频率不能改变这一点。
2. **已验证的小实验**。单读者 TCP 下用 [TIOCINQ / SIOCINQ](https://man7.org/linux/man-pages/man7/tcp.7.html) 查询排队字节，限制本次 `io.LimitedReader` 的上限为 1 B 到 1 MiB。队列为空时最多等 1 B，使一个小突发也有机会及时返回。仅累加 `ReadFrom` 实际返回的 n。Go 的 [spliceFrom](https://go.dev/src/net/splice_linux.go) 能识别具体类型的 LimitedReader，仍需按工具链版本复测。固定的大块上限可能等不到小尾包填满。
3. **早期风险**。慢客户端阻塞写出时，分段也无法保证一秒内返回。频繁 ioctl、很小的分段及额外调度有成本。若无法达标，对照直接在 Linux [pipe 到目标 socket 的成功写入](https://go.dev/src/internal/poll/splice_linux.go) 后累加的方案。后者要承担短写、EAGAIN、EINTR、超时、半关闭、管道清理和版本维护成本。
4. **开发树选择**。采用[每个复制方向独占的非阻塞管道](../corepatch/splice_linux.go.in)。读端与写端通过 Go 网络轮询器在需要时等待，只有管道写到目标套接字成功才累计。系统无法创建管道或源套接字不支持时转到有界缓冲复制。独立的[跟踪测试](../scripts/test-splice.sh)核对两次内核搬运和一次业务计量的关系。
4. 生产实现必须允许停用观测且继续转发。未消费任何新字节时可切回原复制路径，已进入 pipe 的数据必须先正确排空或按真实失败处理。禁止把已经消费的原始输入重新读一遍。不能输出中间进度时显示「延迟结算」，跨桶无法精确定位的部分单列。**实验补丁遇到不支持的输入或 ioctl 失败会返回错误，禁止直接用于生产。**

## 4. 建议的连接事件与分类

以下为待验证的数据契约，字段样例为管理端补充分类后的累计快照。实际本地传输可用 Protobuf，HTTP 输出 64 位计数时可用十进制字符串避免 JavaScript 精度损失。

```json
{
  "schema_version": 1,
  "node_id": "local",
  "core_epoch": "boot-a",
  "batch_seq": 42,
  "connection_id": "boot-a/718",
  "carrier_id": "boot-a/56",
  "state": "active",
  "source_ip": "203.0.113.21",
  "source_port": 53216,
  "source_kind": "peer",
  "user_id": "user-a",
  "inbound_tag": "vless-reality",
  "outbound_tag": "direct",
  "target_domain": "api.openai.com",
  "domain_kind": "requested",
  "target_ip": "192.0.2.100",
  "target_ip_kind": "direct_dial",
  "target_port": 443,
  "network": "tcp",
  "category": "ai",
  "service": "openai",
  "ruleset_version": 7,
  "uplink_bytes": 102400,
  "downlink_bytes": 819200,
  "started_at": 1790000000,
  "observed_at_ms": 1790000003200,
  "duration_ms": 3200,
  "quality": "complete",
  "can_disconnect": true
}
```

- **身份**。`core_epoch` 每次核心启动随机生成，配合单调分配的 ID 和节点标识使用。用户的内部 ID 来自入站认证对象与配置版本的映射。Email 可空、可变或同名，无法可靠绑定就置空并给出原因。禁止将密码、私钥、明文 UUID 或完整上下文发往流量管线。
- **目标**。分别保留客户端请求地址、已有嗅探得到的域名、路由使用的地址、实际直连 IP 和下一跳。请求域名优先，冲突保留依据，IP 直连且无域名证据时为空。不追加 DNS 查询、不反查猜域名、不自动开启嗅探。多域名共享一个加密连接时，只能归到有证据的连接目标，无法拆出每个 HTTPS 请求的流量。
- **分类**。管理端异步规范化域名、IPv4/IPv6 和国际化域名，使用独立版本的 [GeoSite 规则数据](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/geodata/geodat.proto) 和自定义规则。建议按用户优先级、匹配精度、稳定规则 ID 依次裁决，完整域名和边界匹配的后缀优先于弱证据。IP/CIDR 只使用合适的目标 IP。单一主分类计入占比，辅助标签不可相加。规则先编译校验再切换，失败沿用旧版。保存版本及命中依据，默认按当时规则查询。
- **地区与 ASN 分开查询**。来源和目标分别使用离线库，保留库版本。可选 GeoIP 或 [IP2Region](https://github.com/lionsoul2014/ip2region) 提供地区信息。IP2Region 默认字段含地区和 ISP，ASN 需另接如 [GeoLite ASN](https://dev.maxmind.com/geoip/docs/databases/asn/) 的授权数据。路由用 geoip.dat 不保证具备这些字段，缺失值留空。避免将原始客户 IP 发送给在线查询服务。
- **结束与控制**。建立、活动、半关闭、结束或异常中断分开处理。正常结束只发布一次最终累计值和结束原因，短连接可合并成内含开始时间的终态。单流取消句柄须绑定节点、启动代次和逻辑 ID。旧代次、已结束或只有共享承载可关时拒绝操作。

## 5. 从内存累计到可靠入库

1. 每个方向使用单调累计计数器，在数据路径执行固定开销的更新。元数据初始化一次，活跃索引分片。采样线程按约一秒读取变化项，记录单调时钟间隔和 UTC 窗口。关闭时将最终快照交给有界队列，不能等待数据库、分类器或远端订阅者。
2. 核心采集器或节点 Agent 按 `(node_id, core_epoch, batch_seq)` 连续编号，保留有界重放缓冲。代次随计数来源重置而变化，短暂断网不更换代次。每批的时间窗和内容固定，批内同一流仅留一份最新累计状态，跨分钟先切窗。管理端用上一份累计值算增量，实时视图先使用内存结果。快照中途丢失但计数连续时总量可以追回，无法证明具体落在哪一分钟时保留时间不确定标记。
3. 约每 30 秒在**同一数据库事务**内提交增量聚合、活跃流的累计基线、最高连续批次及缺口记录。中央端在 PostgreSQL 中锁定对应节点与代次的游标行，独立单机模式由 SQLite 写入端串行处理。终态的基线删除和末次增量也在事务内完成。提交成功后才 ACK，响应丢失时重传原批次。已确认的序号不再累加，摘要保留期内同号异载荷报告冲突。收到跳号先补批，未补齐前不可越过缺口确认。见[单库验证与边界](experiments/postgresql/README.md)。
4. 管理端重启从持久化游标请求重放。有界缓冲耗尽时，明确登记不可补区间，再用完整活跃快照建立新的连续起点。已有基线且同一代次时可恢复已知差额。失去终态的短流不能凭估计补齐。旧代次残留流标记中断，绝不对新核心计数做跨代次相减。
5. 同代次累计值回退时冻结异常方向，记录重置或乱序原因，经核实重建基线。磁盘满或写失败时暂停 ACK、有界退避、显示未持久化窗口，超限显式报告丢失。核心采集器自身必须限制队列和内存，隔离可恢复异常，停止统计也不能阻塞代理。进程内的 OOM、致命错误仍是剩余风险。
6. 查询覆盖已提交历史与未落盘增量时用同一个提交游标切分。分钟、小时和日汇总只选择互不重叠的区间。异常窗口可呈现已有下界和缺失原因，禁止按零流量或将全部未知增量灌入最后一分钟。

**重放验收样例**。同一流依次累计下载 100、180、180、250 B，最后一次为关闭。应入账 100、80、0、70 B，合计 250 B，新建一次。事务提交后 ACK 丢失，重放相同批次仍是 250 B。若新代次首条新流累计 12 B，则新流独立入账 12 B。若上一代最后快照丢失，保留已知部分并另列缺口。

**资源预算需实测**。按「每秒变化流数 × 单条编码长度 × 保留秒数」估算重放内存。假设每秒 10,000 条变化、每条 100 B、保留 30 秒，仅批次内容就约 30 MB。应使用整数维度 ID、差异化元数据和有界缓存。拥塞时优先保留终态，允许合并中间快照，同时标记时间精度损失。详细日志默认关闭，活跃基线、历史联合维度和短时重放仍需受访问与保留策略保护。
