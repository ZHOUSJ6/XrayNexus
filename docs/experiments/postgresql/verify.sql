-- 在只加载了 schema.sql 的空实验库中运行。测试数据全部为合成整数。
SET TIME ZONE 'UTC';
INSERT INTO control.node VALUES (1, 'alpha'), (2, 'beta');
INSERT INTO traffic.dimension_set VALUES
    (1, 1, 101, 7, 31, 41, 1, 8, 1, 3, 5, 9, 1, 0),
    (2, 1, 102, 7, 31, 41, 1, 8, 1, 3, 5, 9, 1, 0);
INSERT INTO traffic.ingest_cursor (node_id, epoch) VALUES
    (1, '00000000-0000-4000-8000-000000000001'),
    (1, '00000000-0000-4000-8000-000000000002'),
    (2, '00000000-0000-4000-8000-000000000001');

-- 独立提交后模拟 ACK 丢失。重放不能再次加流量。
SELECT traffic.ingest(1, '00000000-0000-4000-8000-000000000001', 1,
    '2026-12-13 23:59Z', ARRAY[ROW(42,1,10,100,true,false)::traffic.observation]);

-- 模拟实际事务在写完后被取消。
BEGIN;
SELECT traffic.ingest(1, '00000000-0000-4000-8000-000000000001', 2,
    '2026-12-14 00:00Z', ARRAY[ROW(42,1,12,180,false,false)::traffic.observation]);
ROLLBACK;

DO $$
DECLARE
    a constant uuid := '00000000-0000-4000-8000-000000000001';
    b constant uuid := '00000000-0000-4000-8000-000000000002';
    t constant timestamptz := '2026-12-14 00:00Z';
    rejected integer := 0;
BEGIN
    IF traffic.ingest(1,a,1,t-interval '1 min',
        ARRAY[ROW(42,1,10,100,true,false)::traffic.observation]) <> 'duplicate' THEN
        RAISE EXCEPTION 'retry counted twice';
    END IF;
    -- 内容冲突、跳号、同一批重复流、计数回退均须拒绝。
    BEGIN
        PERFORM traffic.ingest(1,a,1,t,ARRAY[ROW(42,1,10,101,true,false)::traffic.observation]);
    EXCEPTION WHEN invalid_parameter_value THEN rejected := rejected+1;
    END;
    BEGIN
        PERFORM traffic.ingest(1,a,3,t,ARRAY[ROW(42,1,12,180,false,false)::traffic.observation]);
    EXCEPTION WHEN invalid_parameter_value THEN rejected := rejected+1;
    END;
    BEGIN
        PERFORM traffic.ingest(1,a,2,t,ARRAY[
            ROW(42,1,12,180,false,false)::traffic.observation,
            ROW(42,1,12,180,false,false)::traffic.observation]);
    EXCEPTION WHEN invalid_parameter_value THEN rejected := rejected+1;
    END;
    BEGIN
        -- 第一条已产生写入，第二条回退，整个批次必须撤销。
        PERFORM traffic.ingest(1,a,2,t,ARRAY[
            ROW(43,1,5,9,true,true)::traffic.observation,
            ROW(42,1,10,99,false,false)::traffic.observation]);
    EXCEPTION WHEN invalid_parameter_value THEN rejected := rejected+1;
    END;
    BEGIN
        -- 实验分区只覆盖两个 UTC 日，越界写入不得推进游标。
        PERFORM traffic.ingest(1,a,2,t+interval '1 day',
            ARRAY[ROW(42,1,12,180,false,false)::traffic.observation]);
    EXCEPTION WHEN check_violation THEN rejected := rejected+1;
    END;
    IF rejected <> 5 OR (SELECT count(*) FROM traffic.minute_usage) <> 1
       OR (SELECT count(*) FROM traffic.receipt) <> 1
       OR (SELECT count(*) FROM traffic.active_flow) <> 1
       OR (SELECT down_bytes FROM traffic.active_flow) IS DISTINCT FROM 100
       OR (SELECT ack_seq FROM traffic.ingest_cursor WHERE node_id=1 AND epoch=a) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'rejection or rollback invariant failed';
    END IF;

    PERFORM traffic.ingest(1,a,2,t,ARRAY[ROW(42,1,12,180,false,false)::traffic.observation]);
    PERFORM traffic.ingest(1,a,3,t,ARRAY[ROW(42,1,12,180,false,false)::traffic.observation]);
    PERFORM traffic.ingest(1,a,4,t+interval '1 min',
        ARRAY[ROW(42,1,25,250,false,true)::traffic.observation]);
    BEGIN
        PERFORM traffic.ingest(1,a,2,t,ARRAY[ROW(42,1,12,181,false,false)::traffic.observation]);
        RAISE EXCEPTION 'conflicting older retry was accepted';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
    IF traffic.ingest(1,a,4,t+interval '1 min',
        ARRAY[ROW(42,1,25,250,false,true)::traffic.observation]) <> 'duplicate'
       OR EXISTS (SELECT FROM traffic.active_flow)
       OR (SELECT sum(down_bytes) FROM traffic.minute_usage) IS DISTINCT FROM 250
       OR (SELECT sum(starts) FROM traffic.minute_usage) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'closed flow or totals mismatch';
    END IF;

    -- 同一节点重启、另一节点使用相同流 ID 和批次号，分别计量。
    PERFORM traffic.ingest(1,b,1,t+interval '1 min',
        ARRAY[ROW(42,1,2,12,true,true)::traffic.observation]);
    PERFORM traffic.rebuild_day('2026-12-13');
    PERFORM traffic.rebuild_day('2026-12-14');
    -- 迟到增量到达后重复重算。
    PERFORM traffic.ingest(2,a,1,t,
        ARRAY[ROW(42,1,3,38,true,true)::traffic.observation]);
    PERFORM traffic.rebuild_day('2026-12-14');
    PERFORM traffic.rebuild_day('2026-12-14');
END $$;

-- 恢复后可以再次执行本文件中从这一行开始的检查。
DO $$
DECLARE
    tab regclass;
    u numeric;
    d numeric;
    s numeric;
BEGIN
    FOREACH tab IN ARRAY ARRAY['traffic.minute_usage'::regclass,
                'traffic.hour_usage'::regclass, 'traffic.day_usage'::regclass] LOOP
        EXECUTE format('SELECT sum(up_bytes),sum(down_bytes),sum(starts) FROM %s',tab)
        INTO u,d,s;
        IF (u,d,s) IS DISTINCT FROM (30::numeric,300::numeric,3::numeric) THEN
            RAISE EXCEPTION 'totals mismatch in %',tab;
        END IF;
    END LOOP;
    IF (SELECT sum(down_bytes) FROM traffic.day_usage
        WHERE bucket='2026-12-13 00:00Z') IS DISTINCT FROM 100
       OR (SELECT sum(ack_seq) FROM traffic.ingest_cursor) IS DISTINCT FROM 6
       OR (SELECT count(*) FROM traffic.receipt) <> 6
       OR EXISTS (SELECT FROM traffic.active_flow) THEN
        RAISE EXCEPTION 'bucket or cursor mismatch';
    END IF;
END $$;

SELECT user_id, source_id, sum(up_bytes) AS up, sum(down_bytes) AS down, sum(starts) AS starts
FROM traffic.day_usage JOIN traffic.dimension_set USING (node_id, dim_id)
GROUP BY user_id, source_id ORDER BY source_id;
