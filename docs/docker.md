# Xray Nexus 中央端部署

当前公开版本号以 [README](../README.md) 为准，发布后的加固变更见[安全复核](security-review.md)。使用本地修复时需从工作区构建镜像，并从该镜像导出 Compose，将 `NEXUS_IMAGE` 设为本地标签。新模板默认固定 PostgreSQL 18.7 的多架构摘要，可通过 `NEXUS_POSTGRES_IMAGE` 显式覆盖。旧卷不会重跑首装授权。更新前应备份并在隔离环境恢复演练，勿覆盖现有 `.env` 和配置密钥。

## 0.1.0-preview.1 历史部署和兼容接口

以下说明保留用于旧版升级检查。新部署请使用 [README](../README.md) 与[节点指南](node.md)。

[Docker Hub 发布页](https://hub.docker.com/r/zhousj6/xray-nexus/tags) · `zhousj6/xray-nexus:0.1.0-preview.1` · Linux AMD64 / ARM64

中央端包含中文 Web 控制台、Go API 和数据库迁移。配套 Compose 启动中央服务及一个 PostgreSQL 18 实例。可创建节点、管理令牌、查看节点操作记录和上下行趋势。预览版只接收调用方提交的节点汇总数据，不含节点 Agent、Xray-core 或 sing-box。不会自动访问、接管或修改现有代理服务。暂不支持按 IP、用户、域名拆分，亦不适合直接用作计费依据。

## 首次安装

在中央服务器上准备 Docker 和支持 [configs.content](https://docs.docker.com/reference/compose-file/configs/) 的 Docker Compose 2.23.1 或更新版本。安装不要求检出源码。以下命令使用新目录和默认的 `xray-nexus` Compose 项目名。已有同名项目的主机请先确认项目名与端口，勿重复初始化。

```sh
(
  set -eu
  umask 077
  mkdir xray-nexus
  cd xray-nexus
  image=zhousj6/xray-nexus:0.1.0-preview.1
  docker pull "$image"
  docker run --rm --network none "$image" compose > compose.yaml
  docker run --rm --network none "$image" init-env > .env
  docker compose up -d --wait
)
```

1. 进入 `xray-nexus` 目录。`docker compose ps` 应显示两个服务健康，`curl -fsS http://127.0.0.1:8080/healthz` 应返回 `status=ok` 和版本号。健康检查包含数据库连通性。
2. 用私密编辑器打开 `.env`，取 `NEXUS_ADMIN_PASSWORD` 的值登录 [本机控制台](http://127.0.0.1:8080/)。服务器在远端时，在个人电脑上执行 `ssh -N -L 18080:127.0.0.1:8080 用户@中央服务器` 并打开 [隧道入口](http://127.0.0.1:18080/)。
3. 选择「添加节点」，保存只显示一次的令牌。点「验证心跳」，控制台会发送一次零流量、零活跃连接的报告。测试节点短暂显示在线只代表这次上报成功。要持续更新数据，需要由采集程序调用上报接口。
4. 重启或后续启动在安装目录执行 `docker compose up -d --wait`。勿重复运行 `init-env`。若主机端口冲突，在 `.env` 增加 `NEXUS_PORT=18081` 后再启动，并相应修改访问端口。可用 `docker compose logs --tail 60 server postgres` 排查启动异常。

## 节点上报

`POST /api/v1/reports` 使用 `Content-Type: application/json` 和 `Authorization: Bearer <节点令牌>`。令牌决定节点身份。远程调用须使用可信 HTTPS 入口或受保护的隧道，不要把明文管理端口暴露到公网。

| 字段 | 含义 |
|---|---|
| `report_id` | 每份新报告使用一个随机、非零 UUID。重试时保持 ID 和数值不变 |
| `uplink_bytes` | 本次新增的上行字节，客户端到目标，整数 0 至 2⁵⁰ |
| `downlink_bytes` | 本次新增的下行字节，目标到客户端，范围同上 |
| `active_connections` | 发送时的活跃连接数快照，整数 0 至 10,000,000 |

以下 Bash 示例只在**测试节点**执行，会实际写入 1024 B 上行、4096 B 下行和 1 个活跃连接。使用 Linux 的随机 UUID。粘贴令牌时终端不回显，命令行不携带令牌值。

```bash
(
  set -eu
  read -r -s -p '测试节点令牌 ' token
  printf '\n'
  id=$(cat /proc/sys/kernel/random/uuid)
  printf 'Authorization: Bearer %s\n' "$token" |
    curl -fsS -H @- -H 'Content-Type: application/json' \
      --data "{\"report_id\":\"$id\",\"uplink_bytes\":1024,\"downlink_bytes\":4096,\"active_connections\":1}" \
      http://127.0.0.1:8080/api/v1/reports
)
```

| 返回 | 调用方处理 |
|---|---|
| `200 {"duplicate":false}` | 已提交。后续报告只发送新产生的字节 |
| `200 {"duplicate":true}` | 同一节点的相同报告已提交，不重复加总，也不刷新心跳 |
| `400` / `401` | 检查数据格式、数值或节点令牌。重置、撤销会使旧令牌失效 |
| `409` | 同一节点复用了报告 ID 且内容不同。检查本地报告记录，避免换 ID 重试造成重复入账 |
| `503` 或响应丢失 | 保留原报告，退避后按相同 ID 及数值重试。上述一次性示例每次执行会生成新报告 |

中央端按**接收时间**归入 UTC 小时，补传计入收到时所在的小时。24 小时视图含当前小时，7 天和 30 天含当前 UTC 日。空时间段的 `reported` 为 `false`。页面可见时每 10 秒刷新，令牌有效且最近 90 秒收到新报告才显示在线。活跃连接只统计在线节点的最近快照。各节点直接求和，多级中转暂未跨节点去重。

## 配置与运维

- 默认映射 `127.0.0.1:8080`，数据库未映射到宿主机。部署在 HTTPS 反向代理后时，保留原始 Host，在 `.env` 中设置 `NEXUS_SECURE_COOKIE=true` 并重建中央端。可将对外节点入口限制为 `POST /api/v1/reports`，管理界面仍走内网或隧道。
- `init-env` 分别生成数据库管理员、应用角色、控制台的随机密码。保护好 `.env`、备份和 Docker 管理权限，避免把展开的 Compose 配置贴到日志或工单。控制台为单管理员，密码 12 至 256 字节，登录会话最长 12 小时。修改 `NEXUS_ADMIN_PASSWORD` 后执行 `docker compose up -d --wait server`，重建服务会清空会话。节点令牌只存摘要，遗失后重置即可。
- [PostgreSQL 官方镜像](https://hub.docker.com/_/postgres)在空卷首次启动时初始化数据库和应用角色。已有数据时，仅修改 `POSTGRES_PASSWORD` 或 `NEXUS_DB_PASSWORD` 不会修改库内角色密码。默认卷挂在 `/var/lib/postgresql`。`docker compose down` 保留卷，附加 `-v` 会删除卷。
- 使用已有实例时，单独运行 `server`，去掉 Compose 中的 `postgres`、相关 `depends_on`、初始化配置和卷。为应用分配独立空数据库和非超级用户，授予该库 `CONNECT`、`CREATE` 权限。将 `server.environment` 中的数据库设置替换为 `DATABASE_URL`，或设置 `PGHOST`、`PGPORT`、`PGUSER`、`PGDATABASE`、`PGPASSWORD`、`PGSSLMODE`。跨主机建议 `verify-full` 并配置可信 CA。应用支持 `DATABASE_URL_FILE`、`PGPASSWORD_FILE`、`NEXUS_ADMIN_PASSWORD_FILE`，与各自的明文变量二选一，挂载文件须可由容器用户 65532 读取。
- 服务启动时等待数据库并执行内置迁移。请勿导入设计实验里的 SQL。若目标库版本高于当前程序支持的版本，服务拒绝启动。预览版尚无自动保留期限，回执按每份新报告增长，操作记录只展示最近 50 条。部署前应规划存储、监控和备份。

升级前保存当前镜像版本、`compose.yaml`、`.env` 及数据库备份。以下命令在安装目录创建受限的备份文件，并检查归档目录能否读取。正式恢复前在独立空库进行还原验证。

```sh
(
  set -eu
  umask 077
  backup="nexus-$(date -u +%Y%m%dT%H%M%SZ).dump"
  docker compose exec -T postgres pg_dump -U postgres -d nexus -Fc > "$backup"
  docker compose exec -T postgres pg_restore -l < "$backup" > /dev/null
)
```

升级时核对目标版本说明与 Compose 差异，在 `.env` 设置明确的 `NEXUS_IMAGE`，执行 `docker compose pull server` 和 `docker compose up -d --wait`。若新版本更改了表结构，回退应恢复匹配旧版的备份到独立数据库，确认数据后再切换。不要直接降级 PostgreSQL 数据卷。

从中央端 `0.2.0-preview.9` 至 `0.2.0-preview.20` 中的任一版本升级到 `0.2.0-preview.21`（迁移号 18/19 → 20），可将 [upgrade-central.sh](../scripts/upgrade-central.sh) 保存到部署服务器，在含 `.env` 和 `compose.yaml` 的部署目录运行以下命令。需要 Bash、flock，并确保 Compose 的 server 镜像引用 `NEXUS_IMAGE`。本次包含数据库结构迁移（为 `control.nodes` 增加 `deleted_at` 软删除列与局部唯一索引、增加 `delete` 审计动作），若迁移后需回退旧版本，请恢复备份目录中的 `db.dump` 至独立库再切换。

```sh
bash ./upgrade-central.sh sha256:c862c14a0fc03d16da5f8281f7f8ed204441229a7d654ef7fe119ec939de70fd
```

脚本先给正在运行的旧镜像 ID 加本地标签，在 `backup/preview21.*` 备份配置并用 pg_restore 读取完整转储。切换仅重建 server 并校验迁移号升至 20 与健康检查。若在数据库迁移前失败，脚本自动切回旧镜像；若迁移已执行，请先按备份恢复数据库。请保密备份目录并保留回滚镜像，避免使用会变动的 `latest` 回退。

仅升级中央端无需重启节点。若旧节点使用 `v0.2.0-preview.5` 且需统一用户匹配，请单独[升级节点程序](node.md#已有节点升级)。中央端重建后需重新登录控制台。概览排行和多维分析会沿用相同的节点和时间范围。使用 Clash Verge 时，刷新原远程订阅即可取得[精简的 Mihomo 配置](node.md#订阅分流与节点选择)。首次切换后建议手动更新一次 GeoSite 和 GeoIP。

在安装了 PyYAML 的可信环境中，用 `python3 scripts/check-reality-subscription.py < subscription.yaml` 检查已下载的 Clash 配置。至少需一个 REALITY 节点，且每个 REALITY 节点的 `reality-opts` 都须含公钥和布尔值 `support-x25519mlkem768: true`。配置含凭据，请勿上传或写入日志。

通过 SSH 远程执行升级脚本时，先把脚本写到远端文件再执行。经 stdin 送入 `bash -s` 的脚本会被 `docker compose exec -T` 读走剩余内容，在备份之后静默中断。调用控制台 API 的 `POST` 请求须带 `X-Nexus-Request: console`。动态订阅令牌只保存摘要，无法从数据库取回原文；需要在服务器上核对订阅输出时，可创建一条短期订阅，读取后立即吊销。

## 发布与复验

`0.1.0-preview.1` 的多平台清单摘要为 `sha256:7b8d3a5034c85401730612f46fc59b027dacb44ded500a270c753d75a852257c`。可用 `docker buildx imagetools inspect zhousj6/xray-nexus:0.1.0-preview.1` 核对。若要按摘要固定应用镜像，把 `NEXUS_IMAGE` 设为 `zhousj6/xray-nexus@sha256:7b8d3a5034c85401730612f46fc59b027dacb44ded500a270c753d75a852257c`。数据库镜像独立管理。

在源码根目录执行以下命令。冒烟测试需要 Docker Compose、OpenSSL 和 Python 3，会创建随机命名的临时项目，退出时只清理该测试项目及其测试卷。

```sh
npm --prefix web ci
npm --prefix web run build
go test -race ./...
go vet ./...
scripts/docker-smoke.sh zhousj6/xray-nexus:0.1.0-preview.1
```

本次验证覆盖原生 ARM64 和兼容执行的 AMD64。两种镜像均通过独立 Compose 测试，发布后已回拉核验两种架构，并用 ARM64 回拉版重测并发重传、冲突、令牌重置与撤销、容器重建后数据保留。原生 AMD64 性能、真实采集和大规模负载仍待验证。

维护者发布下一版时，同步修改 `VERSION` 和 `deploy/compose.yaml` 的默认镜像，核对依赖许可，更新文档并在双架构验证完毕后，用已登录且能发布到目标仓库的多平台 Buildx 构建器运行 `scripts/publish-preview.sh`。脚本仅接受 `主.次.修订-preview.序号`，遇到已存在的标签会停止。
