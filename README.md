# Xray Nexus

> **版本说明 · 2026-12-15**　旧版 `v0.2.0-preview.1` 节点包已停用（新安装脚本会在注册前自动拒绝其摘要），请使用 **`0.2.0-preview.6`**（或 `:latest`）中央端镜像与 **`v0.2.0-preview.4`** 节点包：节点端新增**配置应用/重启零中断优雅热切换**（`SO_REUSEPORT` 先启新核心、等待旧监听释放再对旧核心发送 `SIGUSR2` 优雅排空，默认排空上限 5 分钟可经 `NEXUS_DRAIN_TIMEOUT` 配置；Agent 内置多 Epoch 统一流合并与状态持久化，不改动中央端协议即可精准守恒新旧核心流量并支持断开排空中的存量连接）；中央端内置 [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip)、[lionsoul2014/ip2region](https://github.com/lionsoul2014/ip2region)（`ip2region_v4.xdb`）与 [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)（`geosite.dat`）三库离线解析、PostgreSQL 持久化与安全自动更新——中国大陆 IP 细化至省市与运营商（如 `上海 · 电信`、`江苏 南京 · 电信`、`北京 · 移动`），海外 IP 融合城市与组织标签；概览与多维分析新增纯 SVG 业务占比环形图、细分服务排行与可原地展开的来源 IP 流量排行卡片，支持管理员一键「补全历史」回填省市/运营商与缺失分类；节点包内嵌 `Xray-core v26.6.27`（兼容 mihomo 等第三方 REALITY 客户端），双端均基于 Go 1.27.5 且 `govulncheck` 零漏洞。详见[安全复核报告](docs/security-review.md)。

面向自托管 Linux VPS 的 **Xray-core 节点管理、可视化配置与连接级流量分析平台**。

核心目标是在连接尚未结束时，就能把同一用户从不同来源 IP 访问不同目标域名、服务和出口的真实上下行流量精确拆分清楚，并把配置版本加密托管、节点一键接入、套餐账期预测与运维告警收拢到一套轻量的自托管控制台中。

- **技术栈**：Go 1.27.5+ · Vue 3 + TypeScript + Vite · ECharts · PostgreSQL 18 / SQLite · Xray-core `v26.6.27`
- **目标平台**：Linux `amd64` / `arm64`
- **两种部署形态**：中央控制台 + 多节点（Docker Compose + PostgreSQL），或独立单机单文件（内嵌 SQLite + Web + Xray-core，约 23 MiB，零数据库依赖）

---

## 核心特性

### 连接级流量计量与多维分析
- **内核级精确观测**：通过 Go overlay 在 [Xray-core v26.6.27](https://github.com/XTLS/Xray-core/releases/tag/v26.6.27) 的分发与 Linux `splice` 路径植入计量观测点（[corepatch/](corepatch/)），支持活跃连接实时增量、关闭终值与本地持久化离线队列（`0600` 同步落盘，队列容量内补报，按代次和序号去重，未持久化窗口仍有丢失风险）。
- **实时连接与选择性断连**：查看每个节点的活跃逻辑流、瞬时速率、来源/目标归属地与业务分类，支持针对单条 TCP 连接下发精准断开指令。
- **多维交叉分析与离线 GeoIP / ip2region / GeoSite**：支持按节点、来源 IP、用户身份别名、域名、目标 IP、国家/地区、省市地区、运营商/组织、业务分类、服务、入站、出站等 20+ 维度交叉下钻与趋势图点击联动，概览与分析页内置纯 SVG 业务流量占比环形图、细分服务横条排行与可原地展开的来源 IP 流量排行卡片（附归属地与管理员备注）；支持 CSV 及脱敏 CSV 导出与分层保留压缩（分钟 / 小时 / 日）。内置原生 `geoip.dat`、`ip2region_v4.xdb`（兼容 v2/v3 IPv4 与 IPv6）与 `geosite.dat` 紧凑解析引擎，自动校验 `.sha256sum` / `ETag` 持久化入库并热更新，提供中国大陆省市+运营商、海外城市+组织标注与 60+ 社区域名分组兜底分类，适配只读根文件系统容器。
- **多节点流量归属口径**：按节点角色（纯入口 `entry` / 纯中转 `relay` / 未设定 `unknown`）按时间生效拆分全网流量，不回溯改写历史账目，避免入口与中转重复计费。

### Xray 可视化配置与安全托管
- **四种模式无缝切换**：
  - **可视化连线**：卡片式管理入站与出站，拖拽或点击圆点直接生成分流规则、拖拽调整路由优先级，支持出站到出站的链式转发（`dialerProxy`）并自动检测防循环。
  - **快捷向导**：表单化快速新增入站（`VLESS` / `Trojan` / `Shadowsocks` / `SOCKS` / `HTTP`）、客户端凭据、出站、路由规则与 DNS。
  - **结构编辑**：树形逐字段修改，自动对私钥/密码等敏感字段打码脱敏，大整数防精度丢失。
  - **JSON 原文与导入**：支持 JSONC 注释导入，局部改写时原样保留原文件注释、大整数和高级传输参数。
- **加密版本、零中断热切换与失败自动回滚**：配置使用 `NEXUS_CONFIG_KEY`（AES-GCM，绑定节点与版本号）加密落库；应用前先由节点侧托管进程执行同版核心 `run -test` 校验并以标准输入启动新核心（通过 Linux `SO_REUSEPORT` 共享端口并核对新进程端口归属），确认就绪后向旧核心发送 `SIGUSR2` 仅关闭监听套接字并等待存量连接自然排空退出（默认上限 5 分钟，可通过 `NEXUS_DRAIN_TIMEOUT` 在 `5s`–`30m` 内调整；Unix 域套接字监听配置自动回退受控重启），新核心绑定失败时旧核心保持运行零中断自动回滚。
- **离线迁移预检**：内置 [cmd/migrate](cmd/migrate/main.go) 工具，支持对既有 Xray 服务做只读配置/证书/地理库检查，并生成带恢复指引的切换现场。

### 一键脚本接入与自动发现
- **服务端签发限时密钥**：控制台一键签发单次或限次接入密钥（`ne_...`，仅存 SHA-256 哈希，支持预设初始角色、有效时长与即时撤销），自动拼装单行安装命令一键复制。
- **独立脚本零仓库依赖**：[scripts/install.sh](scripts/install.sh) 可直接托管在 GitHub Raw，节点执行后自动校验架构、从 GitHub Releases 拉取节点包并强校验 `SHA256SUMS`、通过 `0600` 私有配置向 `/api/v2/enroll` 注册并同时获取上报令牌（`nx_`）与托管令牌（`nc_`），落盘加固 systemd 单元后启动即被管理端自动发现上线。
- **绝不破坏已有服务**：检测到任一目标路径已存在时立即中止且零文件修改，绝不覆盖或触碰宿主机原有的 `xray.service`。

### 主机监控、策略与运维安全
- **主机资源与 VPS 套餐预测**：采集 CPU、内存、磁盘、负载、网卡流量与自定义 SOCKS5 出站健康探测；支持自然月/固定天数/时区账期计算、线性与工作日/周末差异化用量预测及上一账期对比。
- **用户策略与订阅分发**：支持按节点设置用户/IP 封禁、有效期、软额度、同时在线 IP 数与并发连接上限，支持跨节点用户身份别名；已应用版本支持导出 VLESS REALITY/TLS、Trojan TLS 与部分 Shadowsocks 分享链接及订阅地址。
- **安全加固与隐身登录**：未登录时默认呈现中性登录页（不含产品/代理字样，懒加载受认证保护的业务脚本），支持 TOTP 动态码与一次性恢复码、管理端 IP 白/黑名单、只读 API 令牌、手动/ACME TLS 证书管理、Webhook / Telegram / SMTP 告警，以及基于 `age` 的加密逻辑备份与独立库恢复。

---

## 架构概览

```text
                        HTTPS / Bearer Token
  ┌─────────────────────────┐          ┌──────────────────────────────────────────┐
  │   中央控制台 (nexus)     │◄────────►│      Linux 节点 (nexus-node)             │
  │  · Go HTTP + Vue 3 UI   │          │  · xray-nexus.service (supervisor + Xray)│
  │  · PostgreSQL 18 单库   │          │  · xray-nexus-agent.service (metrics/队列)│
  │  · /api/v1/* (控制台)   │          │  · /etc/xray-nexus/ (0600 凭据)          │
  │  · /api/v2/* (节点接入) │          └──────────────────────────────────────────┘
  └─────────────────────────┘

  单机模式 (xray-nexus standalone):
  单二进制内嵌 Panel(SQLite WAL) + Agent + Supervisor + Xray-core，仅监听 127.0.0.1:8080
```

---

## 快速开始

### 方式一：部署中央控制台（Docker Compose）

需要 Docker 与 Docker Compose 2.23.1+。镜像已发布至 Docker Hub（[`zhousj6/xray-nexus:latest`](https://hub.docker.com/r/zhousj6/xray-nexus/tags)，当前指向 `0.2.0-preview.6`，支持 `linux/amd64` 与 `linux/arm64`）。

#### 方式 A：一行命令自动初始化（推荐，自动生成 4 组强随机密钥）

```sh
(
  set -eu
  umask 077
  mkdir xray-nexus
  cd xray-nexus
  image=zhousj6/xray-nexus:latest
  docker pull "$image"
  docker run --rm --network none "$image" compose > compose.yaml
  docker run --rm --network none "$image" init-env > .env
  printf 'NEXUS_IMAGE=%s\n' "$image" >> .env
  docker compose up -d --wait
)
```

#### 方式 B：标准 `docker-compose.yml`（习惯手改配置）

新建目录后创建以下两个文件，然后执行 `docker compose up -d` 即可：

**1. `.env`（请将 4 个占位符替换为独立随机强密钥，可用 `openssl rand -hex 32` 生成，`chmod 600 .env`）：**

```env
POSTGRES_PASSWORD=请替换为随机强密码
NEXUS_DB_PASSWORD=请替换为随机强密码
NEXUS_ADMIN_PASSWORD=请替换为控制台登录密码
NEXUS_CONFIG_KEY=请替换为64位十六进制密钥_openssl_rand_hex_32
NEXUS_PORT=8080
# 如经 HTTPS 反向代理访问，建议设为 true
NEXUS_SECURE_COOKIE=false
```

**2. `docker-compose.yml`：**

```yaml
name: xray-nexus
services:
  postgres:
    image: ${NEXUS_POSTGRES_IMAGE:-postgres:18-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58}
    restart: unless-stopped
    environment:
      POSTGRES_USER: postgres
      POSTGRES_DB: nexus
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in .env}
      NEXUS_DB_PASSWORD: ${NEXUS_DB_PASSWORD:?Set NEXUS_DB_PASSWORD in .env}
    configs:
      - source: init-role
        target: /docker-entrypoint-initdb.d/01-nexus.sql
    volumes:
      - postgres-data:/var/lib/postgresql
    healthcheck:
      test: ["CMD", "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres", "-d", "nexus"]
      interval: 5s
      timeout: 3s
      retries: 12
      start_period: 10s
  server:
    image: ${NEXUS_IMAGE:-zhousj6/xray-nexus:latest}
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    environment:
      PGHOST: postgres
      PGPORT: '5432'
      PGUSER: nexus
      PGDATABASE: nexus
      PGPASSWORD: ${NEXUS_DB_PASSWORD:?Set NEXUS_DB_PASSWORD in .env}
      PGSSLMODE: disable
      NEXUS_ADMIN_PASSWORD: ${NEXUS_ADMIN_PASSWORD:?Set NEXUS_ADMIN_PASSWORD in .env}
      NEXUS_CONFIG_KEY: ${NEXUS_CONFIG_KEY:-}
      NEXUS_SECURE_COOKIE: ${NEXUS_SECURE_COOKIE:-false}
      NEXUS_TLS_MODE: ${NEXUS_TLS_MODE:-off}
      NEXUS_TLS_DOMAIN: ${NEXUS_TLS_DOMAIN:-}
      NEXUS_ACME_EMAIL: ${NEXUS_ACME_EMAIL:-}
      NEXUS_ACME_ACCEPT_TOS: ${NEXUS_ACME_ACCEPT_TOS:-false}
      NEXUS_ADMIN_ALLOW: ${NEXUS_ADMIN_ALLOW:-}
      NEXUS_ADMIN_DENY: ${NEXUS_ADMIN_DENY:-}
      NEXUS_INSTALL_REPO: ${NEXUS_INSTALL_REPO:-zhousj6/XrayNexus}
      NEXUS_INSTALL_REF: ${NEXUS_INSTALL_REF:-main}
    ports:
      - "127.0.0.1:${NEXUS_PORT:-8080}:8080"
    read_only: true
    security_opt: ["no-new-privileges:true"]
    cap_drop: [ALL]
    pids_limit: 128
    stop_grace_period: 20s
volumes:
  postgres-data:
configs:
  init-role:
    content: |
      \set ON_ERROR_STOP on
      \getenv dbpass NEXUS_DB_PASSWORD
      BEGIN;
      CREATE ROLE nexus LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'dbpass';
      REVOKE CONNECT ON DATABASE nexus FROM PUBLIC;
      GRANT CONNECT, CREATE ON DATABASE nexus TO nexus;
      COMMIT;
```

启动与日常更新：

```sh
docker compose up -d
# 后续拉取最新镜像升级
docker compose pull && docker compose up -d
```

浏览器访问 `http://127.0.0.1:8080/`，使用 `.env` 中的 `NEXUS_ADMIN_PASSWORD` 登录。反向代理、HTTPS、外部 PostgreSQL 与加密备份详见 [docs/docker.md](docs/docker.md)。

### 方式二：一键接入 Linux 节点（自动发现上线）

1. 在管理控制台点击 **添加节点 → 一键脚本接入**，按需填写名称备注、初始角色与有效期，点击 **生成接入密钥与一键命令**。
2. 点击 **一键复制安装命令**，在目标 Linux（`amd64` / `arm64`，systemd）服务器上执行（密钥通过 `printf` 标准输入传递，不进入 `sudo` 进程参数）：

```sh
(set -eu
install_sh="$(mktemp)"
trap 'rm -f "$install_sh"' EXIT
curl -q -fsSL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 60 \
  'https://raw.githubusercontent.com/ZHOUSJ6/XrayNexus/main/scripts/install.sh' -o "$install_sh"
printf '%s\n' '<ne_...>' | sudo sh "$install_sh" --central 'https://your-panel.example.com' --repo 'ZHOUSJ6/XrayNexus' --key-stdin)
```

3. 自动化或离线场景推荐将短期密钥放入权限为 `0600` 的文件，并配合独立核对的 SHA-256 摘要执行：

```sh
sudo sh ./install.sh --central https://your-panel.example.com \
  --key-file ./enrollment.key --binary ./nexus-node-linux-amd64 \
  --sha256 '<已核对的 64 位小写十六进制摘要>'
```

4. 安装脚本自动校验 `SHA256SUMS`（并拒绝已停用的旧包摘要）、完成注册、写入 `0600` 凭据并启动 `xray-nexus.service`。控制台弹窗会在数秒内自动发现新节点并显示 **在线**，随后即可在 **配置 → Xray 配置** 中可视化编排并下发配置。

如使用 `--binary-url` 指定远程镜像，必须同时提供 `--sha256` 或 `--checksums-url`。复制的安装命令仍含限时密钥，应防止剪贴板和终端历史泄漏。

### 方式三：独立单机单文件（零 PostgreSQL / 零 Docker）

适合单台轻量 VPS（512 MiB 内存即可运行）：

```sh
# 在构建机生成单文件（含内置 Xray-core、Web 面板与 SQLite）
GOARCH=amd64 scripts/build-standalone.sh bin/xray-nexus-linux-amd64

# 传到目标 Linux 服务器执行单机安装
sudo ./scripts/install-standalone.sh ./xray-nexus-linux-amd64
sudo systemctl enable --now xray-nexus.service
```

---

## 目录结构

```text
.
├── cmd/
│   ├── nexus/          # 中央控制台服务（Go + 内嵌前端静态资源）
│   ├── agent/          # 节点端二进制（supervise / agent / standalone panel）
│   ├── migrate/        # 既有 Xray 离线预检与可恢复切换工具
│   └── update/         # 主机端 Ed25519 签名校验与两阶段崩溃恢复更新工具
├── corepatch/          # Xray-core v26.6.27 计量、splice 观测点与 Go 1.27.5 兼容补丁 Go overlay
├── internal/           # 中央存储/接口、计量、队列、托管、Xray 配置、账期、告警、分类、备份
├── web/                # Vue 3 + TypeScript 控制台前端与 Playwright 三视口回归套件
├── deploy/             # Docker Compose 模板、加固 systemd 单元与第三方声明
├── scripts/            # 构建脚本、一键安装脚本、加密备份及全套隔离测试脚本
├── docs/               # 需求、架构、计量调研、部署说明、实验与验收记录
└── .github/workflows/  # CI 验证（verify.yml）与节点双架构自动发版（release-node.yml）
```

---

## 本地构建与验证

依赖工具：Go 1.27.5+、Node 24、Python 3.10+、Docker Compose。

```sh
# 单元测试（含竞态检测与单机 SQLite 模式）
go vet ./...
go test -race -count=1 ./...
go test -race -count=1 -tags standalone ./internal/central

# 前端构建、资产清理校验与打包演练
npm --prefix web ci
npm --prefix web run build
python3 scripts/check-assets.py
NEXUS_TEST_INSTALL_SINGLE=1 python3 scripts/check-install.py

# 完整容器栈集成测试（旧版升级迁移 + 一键脚本接入 + 三视口浏览器 + age 加密备份）
docker build -t xray-nexus:dev .
NEXUS_TEST_UPGRADE_FROM=zhousj6/xray-nexus:0.1.0-preview.1 \
  NEXUS_TEST_UI=1 NEXUS_TEST_BACKUP=1 scripts/docker-smoke.sh xray-nexus:dev
```

---

## 文档导航

| 文档 | 内容说明 |
|---|---|
| [docs/docker.md](docs/docker.md) | 中央端 Docker 部署、反代、外置 PostgreSQL、安全设置与备份 |
| [docs/node.md](docs/node.md) | 节点构建、一键接入脚本、内置核心托管、告警与可靠性复验指南 |
| [docs/acceptance.md](docs/acceptance.md) | 逐模块实测记录、吞吐对照数据与当前尚未覆盖的边界 |
| [docs/requirements.md](docs/requirements.md) | 18 个功能模块定义、流量口径与验收范围 |
| [docs/architecture.md](docs/architecture.md) | 中央 PostgreSQL、单机 SQLite、进程隔离、迁移与更新恢复设计 |
| [docs/metering.md](docs/metering.md) | Xray-core 逻辑连接计量、Mux / Vision / XHTTP / UDP / splice 调研 |
| [docs/experiments/README.md](docs/experiments/README.md) | 字节对账、吞吐基准、存储规模与 sing-box 备选评估记录 |

---

## 当前状态与已知边界

- 核心功能闭环均已在隔离容器、回环网络与三档浏览器视口（1366 / 390 / 320px）下通过自动化验证，详情见 [docs/acceptance.md](docs/acceptance.md)。
- 真实公网 VPS 上的 systemd PID 1 实机启停、ACME 公网 443 续期、外部告警渠道送达及旧 Xray 实机切换，请在隔离测试机先行验证后再用于生产。
- 下发新 Xray 配置采用受控重启（会短暂中断存量连接）；节点系统单元面向常规 TCP/UDP 代理，不授予透明代理或 TUN 所需特权。
