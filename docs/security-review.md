# Xray Nexus 安全复核

2026-12-14 · 基线为 Git 提交 `2220f9d`、节点标签 `v0.2.0-preview.1` 和中央端镜像 `zhousj6/xray-nexus:0.2.0-preview.1`。以下修复均已合入 `0.2.0-preview.2` 并在隔离环境完成回归，未接触生产服务。

## 优先处置

1. 暂缓部署已发布的两个节点包。对已部署节点，先确认来源、保留可恢复备份，再在隔离节点试用修复构建，安排维护窗口更新。单独更新中央端不能更新节点内嵌的 Xray。新安装器会在发出注册请求前拒绝这两个已知文件摘要。若远程最新版本仍是旧包，应改用核对过的本地文件。该检查不替代后续版本的安全扫描。
2. 旧版命令可能在终端历史、剪贴板和进程参数留下接入密钥。撤销未使用的长期或多次密钥，核对接入记录。若发现异常节点，单独撤销其节点凭据并复核已下发配置。接入密钥失效不会回收已签发的节点令牌。
3. 管理端保留回环监听。跨机经可信 HTTPS 入口，在反向代理启用 TLS 时设置 `NEXUS_SECURE_COOKIE=true`。代理需独立做访问控制和限速，避免记录订阅 URL、认证头、请求及响应体。面板按 TCP 对端判断来源，不信任用户提供的转发头。管理数据库只在内部网络开放，配置密钥、备份解密密钥与数据库备份分开保管。

## 依赖和实际构建

使用 [Go 官方漏洞数据库和工具](https://go.dev/doc/security/vuln/) 的 `govulncheck v1.11.0` 执行源代码和二进制检查。对压缩嵌入的 Xray 另外提取并检查。发布包下载后先对照 [GitHub Release](https://github.com/ZHOUSJ6/XrayNexus/releases/tag/v0.2.0-preview.1) 的 `SHA256SUMS`。下表数字为扫描工具报告的已知安全公告数，多个构建之间有重叠，不应相加。二进制符号命中还需结合具体配置判断影响，不能证明发生过入侵。

| 检查对象 | 修复前 | 复测 |
|---|---|---|
| 中央端镜像，ARM64 | Go 1.27.5，未命中已知公告 | 本地重建后未命中 |
| 应用源码 | 本机默认 Go 1.27.2 命中 6 条标准库公告 | Go 1.27.5 常规和单机模式均未命中 |
| AMD64、ARM64 节点程序 | Go 1.27.0，各命中 20 条 | 两架构均未命中 |
| 两架构的内嵌核心 | Go 1.27.0，各命中 28 条 | 两架构均未命中 |
| 只升级编译器的 Xray 对照组 | Go 1.27.5 仍命中 10 条 | 更新依赖后，已复核带计量覆盖的核心 |
| 本地单机包 | 无同版本公开单机包对照 | 两架构均未命中，内嵌核心与各自受测文件逐字节一致 |

Xray 保持上游提交 `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`。构建在进入上游源码目录前固定实际 Go 可执行文件，并使用 [独立模块文件](../corepatch/xray.mod) 和[校验清单](../corepatch/xray.sum)。关键变更包括 Pion DTLS 3.1.14、klauspost/compress 1.20.2、x/net 0.64.0、x/crypto 0.60.0。具体公告见 [GO-2026-7069](https://pkg.go.dev/vuln/GO-2026-7069)、[GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052)、[GO-2026-6865](https://pkg.go.dev/vuln/GO-2026-6865)、[GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932)。在本机另行确认强制 Go 1.27.2 时构建被拒绝。CI 增加应用、核心与产物的扫描。

检查本机旧 PostgreSQL 18.6 容器的包清单时，发现 Alpine 3.24 中的 OpenSSL 等组件有待应用的修复。新版模板固定到 PostgreSQL 18.7 的多架构索引 `sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58`。在 ARM64 变体上按安装包的源包名与版本核对 [Alpine 3.25 安全数据](https://secdb.alpinelinux.org/v3.25/) 的 main、community，未发现低于已列修复版本的匹配包。此方法只覆盖该数据库列出的 Alpine 包，PostgreSQL 本体另参阅[官方安全公告](https://www.postgresql.org/support/security/18/)。固定摘要后需要定期复查并更新。已有数据卷不会重新执行初始化授权。

## 加固与回归证据

- 登录与管理权限。验证管理接口无会话拒绝、跨站请求拒绝、响应禁止缓存、只读令牌不能签发接入凭据、IPv4 映射地址与 CIDR 一致性。接入与登录限速分开。并发注册期间等待行锁导致密钥过期时，拒绝注册且不消耗次数。
- TOTP。关闭时验证新动态码或恢复码。刚用恢复码登录的会话有 5 分钟的单次应急窗口，仍须密码。验证错误及重复验证码、旧会话失效、其他会话不能共享应急授权、到期拒绝。审计表拒写时关闭操作整体回滚，TOTP 保持开启。
- 安装与发布。远程自定义镜像缺校验来源、摘要错误、回环重定向、已存在文件和目录软链均在注册前拒绝。检查标准输入、专用密钥文件和兼容路径，验证安装后双令牌隔离、并发限次、自动发现与撤销。发布流程限制写权限、按标签提交构建并在发布前复核，拒绝覆盖已有 Release。命令仍含一次性密钥，自动化环境优先使用权限为 0600 的密钥文件。相同站点的文件和校验清单不构成独立签名。
- 文件与进程。SQLite 状态目录仅限服务账号，数据库、日志侧文件、节点 ID 拒绝软链和多重硬链接。重新建连仍设置 WAL、外键与同步参数。迁移预检只向核心传递必要的环境变量，拒绝不可信属主、符号链接和同组或其他用户可写的核心。临时目录安装未覆盖原有 Xray 单元。
- 验收。Go 竞态检查、静态检查、模块校验、npm 审计、Actionlint、Gitleaks 历史与工作树扫描均已执行。Gitleaks 首次报告的固定测试示例已替换为每次随机生成的临时值。Docker 验证覆盖迁移、三档浏览器宽度、注册、加密备份与独立库恢复。单机包在无外部网络容器内验证 SQLite 完整性、错误密钥、配置冲突回滚和面板中断期间继续转发。
- 协议兼容。Linux ARM64 虚拟化、AMD64 兼容执行均完成转发回归。首次 ARM64 Vision 用例内层握手提前结束一次，随后的单独复测与完整双架构回归均通过，未确定首次错误原因。仍需长期观察，不能据此推断公网稳定性。

## 复验入口

```sh
go mod verify
go vet ./...
go vet -tags standalone ./internal/central
go test -race -count=1 ./...
go test -race -count=1 -tags standalone ./internal/central
npm --prefix web ci
npm --prefix web audit
npm --prefix web run build
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
govulncheck ./...
govulncheck -tags standalone ./internal/central
scripts/build-core.sh
scripts/build-node.sh
scripts/build-standalone.sh
arch=$(go env GOARCH)
govulncheck -mode=binary "bin/xray-linux-$arch"
govulncheck -mode=binary "bin/nexus-node-linux-$arch"
govulncheck -mode=binary "bin/nexus-standalone-linux-$arch"
scripts/test-core.sh
NODE_BIN="$PWD/bin/nexus-node-linux-$arch" scripts/test-pipeline.sh
scripts/test-standalone.sh
scripts/test-migration.sh
docker build -t nexus-central:dev .
NEXUS_TEST_UI=1 NEXUS_TEST_BACKUP=1 scripts/docker-smoke.sh nexus-central:dev
```

没有连接用户的生产 VPS、验证公网反代或运行真实 GitHub 发布。尚未覆盖原生 AMD64 长期压力、实际 systemd PID 1 切换、公共 CA 和外部通知渠道。扫描结果只反映当时已知的公告与受测路径。
