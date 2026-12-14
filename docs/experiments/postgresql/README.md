# PostgreSQL 单库入账验证

## 当前结论

2026-12-13 · [中央端数据库选型](../../requirements.md#1-产品边界)已确认。[schema.sql](schema.sql) 和 [verify.sql](verify.sql) 是可执行的设计验证，只在新建的空白实验库中运行。它们覆盖节点与流量入账，不是正式安装脚本。[预览版](../../docker.md)使用单独的[应用迁移](../../../internal/central/001.sql)，已支持节点、令牌摘要、节点操作记录、上报回执与小时汇总。用户、权限和配置版本仍按[架构方案](../../architecture.md#中央端-postgresql-单库)规划。实验库与应用库不可混用。

已在隔离的 Linux ARM64、PostgreSQL 18.6 上跑通，使用本地 Unix socket，未连接现网。数据库只用标准功能。复现本实验可使用临时容器或本地 PostgreSQL 实例。

## 已验证的行为

| 检查 | 结果 |
|---|---|
| 单流跨日与关闭 | 累计下载 100、180、180、250 B，最终 250 B，仅新建一次，关闭后不再保存活跃基线 |
| 失败与回滚 | 显式回滚后，累计基线、明细、摘要和游标一并还原。批内第二条计数回退时，第一条写入也撤销 |
| 重复与异常 | 已提交批次重放不累加。拒绝同号异内容、跳号、单批重复流、计数回退及缺分区写入 |
| 节点和代次隔离 | 不同节点、同节点重启复用相同流号，独立统计。相同用户在来源 101、102 的下载分别为 262、38 B |
| 迟到与汇总 | 增量晚到后整日重算两次，分钟、小时、日分别核对到总上行 30 B、下行 300 B、新建 3 次 |
| 逻辑备份与恢复 | 整库导出再恢复至隔离空库，重跑汇总和进度检查通过。恢复库只用于演练 |
| 并发重放 | 恢复库上 8 个客户端各提交同一新批次 16 次，128 次请求均完成。仅增加上行 13 B、下行 105 B、新建 1 次 |

## 如何复现

在仓库根目录执行。使用专门的本地 PostgreSQL 实验实例，需有创建数据库的权限，客户端工具与服务端版本匹配。下例创建两个名字包含进程号的临时数据库，并在退出时清理本次创建的库和临时文件。第二个库模拟灾难恢复，线上部署只需要一个库。

```bash
(
    set -eu
    dir=docs/experiments/postgresql
    lab="nexus_lab_$$"
    restored="nexus_restore_$$"
    work="$(mktemp -d)"
    created_lab=0
    created_restore=0
    cleanup_nexus_lab() {
        if [ "$created_restore" = 1 ]; then dropdb "$restored"; fi
        if [ "$created_lab" = 1 ]; then dropdb "$lab"; fi
        rm -f "$work/snapshot.dump" "$work/retry.sql"
        rmdir "$work"
    }
    trap cleanup_nexus_lab EXIT
    createdb "$lab"
    created_lab=1
    psql -X -v ON_ERROR_STOP=1 -d "$lab" -f "$dir/schema.sql"
    psql -X -v ON_ERROR_STOP=1 -d "$lab" -f "$dir/verify.sql"
    pg_dump -Fc -d "$lab" -f "$work/snapshot.dump"
    createdb "$restored"
    created_restore=1
    pg_restore --exit-on-error --single-transaction -d "$restored" "$work/snapshot.dump"
    sed -n '/^-- 恢复后可以再次执行/,$p' "$dir/verify.sql" |
        psql -X -v ON_ERROR_STOP=1 -d "$restored"
    cat > "$work/retry.sql" <<'SQL'
SELECT traffic.ingest(2,'00000000-0000-4000-8000-000000000001',2,
    '2026-12-14 00:02Z', ARRAY[ROW(55,1,13,105,true,true)::traffic.observation]);
SQL
    pgbench -n -c 8 -j 2 -t 16 -f "$work/retry.sql" "$restored"
    result="$(psql -XAt -v ON_ERROR_STOP=1 -d "$restored" -c '
        SELECT sum(up_bytes), sum(down_bytes), sum(starts),
               (SELECT ack_seq FROM traffic.ingest_cursor WHERE node_id=2),
               (SELECT count(*) FROM traffic.receipt)
        FROM traffic.minute_usage')"
    test "$result" = '43|405|4|2|7'
    echo "PASS $result"
)
```

## 实验边界

- 固定两个 UTC 日分区。实验输入为已完成身份映射的累计快照，每条流在一个批次内只出现一次，重发时顺序与内容固定。示例对已保留摘要的同号异内容报错，摘要过期后仅凭游标阻止旧批次重复入账。
- 真实服务仍需验证批次认证、采集缺口处理、分区预建与过期、时区、同一汇总窗口的并发调度、节点离线缓存和恢复后对账。缺口或计数复位不能靠盲目重试消除。
- 本实验按行处理小批次，未测持续写入上限。并发测试包含大量已确认重试，不能当作新流量吞吐结果。正式实现应验证批量写入、真实维度基数、长查询和热分区维护。逻辑恢复测试也不代表已验证生产时间点恢复。
