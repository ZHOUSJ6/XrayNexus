-- 仅用于新建的空白实验库。固定日期分区，未包含生产鉴权和迁移逻辑。
BEGIN;
SET LOCAL TIME ZONE 'UTC';

CREATE SCHEMA control;
CREATE SCHEMA traffic;

CREATE TABLE control.node (
    node_id bigint PRIMARY KEY,
    label text NOT NULL UNIQUE
);

-- 字典已分配整数键，0 表示该维度未知。元组一经引用就不再改写。
CREATE TABLE traffic.dimension_set (
    node_id bigint REFERENCES control.node,
    dim_id bigint,
    source_id bigint NOT NULL,
    user_id bigint NOT NULL,
    domain_id bigint NOT NULL,
    target_ip_id bigint NOT NULL,
    inbound_id bigint NOT NULL,
    outbound_id bigint NOT NULL,
    network_id integer NOT NULL,
    category_id bigint NOT NULL,
    service_id bigint NOT NULL,
    geo_id bigint NOT NULL,
    ruleset_id bigint NOT NULL,
    quality integer NOT NULL,
    PRIMARY KEY (node_id, dim_id),
    UNIQUE (node_id, source_id, user_id, domain_id, target_ip_id,
            inbound_id, outbound_id, network_id, category_id, service_id,
            geo_id, ruleset_id, quality)
);
CREATE INDEX dimension_user ON traffic.dimension_set (user_id, node_id, dim_id);
CREATE INDEX dimension_source ON traffic.dimension_set (source_id, node_id, dim_id);

CREATE TABLE traffic.ingest_cursor (
    node_id bigint REFERENCES control.node,
    epoch uuid,
    ack_seq bigint NOT NULL DEFAULT 0 CHECK (ack_seq >= 0),
    PRIMARY KEY (node_id, epoch)
);

-- 在可重放窗口内保留摘要。裁掉摘要后仍用游标拦截旧批次。
CREATE TABLE traffic.receipt (
    node_id bigint,
    epoch uuid,
    seq bigint CHECK (seq > 0),
    digest bytea NOT NULL,
    accepted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, epoch, seq),
    FOREIGN KEY (node_id, epoch) REFERENCES traffic.ingest_cursor
);

-- 仅保留活跃流累计基线。终态和游标在同一个事务内处理。
CREATE TABLE traffic.active_flow (
    node_id bigint,
    epoch uuid,
    flow_id bigint,
    dim_id bigint NOT NULL,
    up_bytes bigint NOT NULL CHECK (up_bytes >= 0),
    down_bytes bigint NOT NULL CHECK (down_bytes >= 0),
    PRIMARY KEY (node_id, epoch, flow_id),
    FOREIGN KEY (node_id, epoch) REFERENCES traffic.ingest_cursor,
    FOREIGN KEY (node_id, dim_id) REFERENCES traffic.dimension_set
);

CREATE TABLE traffic.minute_usage (
    bucket timestamptz,
    node_id bigint,
    dim_id bigint,
    up_bytes bigint NOT NULL CHECK (up_bytes >= 0),
    down_bytes bigint NOT NULL CHECK (down_bytes >= 0),
    starts bigint NOT NULL CHECK (starts >= 0),
    PRIMARY KEY (bucket, node_id, dim_id),
    FOREIGN KEY (node_id, dim_id) REFERENCES traffic.dimension_set
) PARTITION BY RANGE (bucket);
CREATE TABLE traffic.minute_20261213 PARTITION OF traffic.minute_usage
    FOR VALUES FROM ('2026-12-13') TO ('2026-12-14');
CREATE TABLE traffic.minute_20261214 PARTITION OF traffic.minute_usage
    FOR VALUES FROM ('2026-12-14') TO ('2026-12-15');
CREATE INDEX minute_dim_time ON traffic.minute_usage (node_id, dim_id, bucket);

CREATE TABLE traffic.hour_usage (
    LIKE traffic.minute_usage INCLUDING ALL,
    FOREIGN KEY (node_id, dim_id) REFERENCES traffic.dimension_set
);
CREATE TABLE traffic.day_usage (
    LIKE traffic.minute_usage INCLUDING ALL,
    FOREIGN KEY (node_id, dim_id) REFERENCES traffic.dimension_set
);

-- 每个实验批次仅覆盖一个 UTC 分钟，同一流最多一行，输入为累计值。
CREATE TYPE traffic.observation AS (
    flow_id bigint, dim_id bigint, up_bytes bigint, down_bytes bigint,
    is_new boolean, is_closed boolean
);

CREATE FUNCTION traffic.ingest(
    p_node bigint, p_epoch uuid, p_seq bigint,
    p_bucket timestamptz, p_events traffic.observation[]
) RETURNS text LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    cur traffic.ingest_cursor%ROWTYPE;
    old_flow traffic.active_flow%ROWTYPE;
    e traffic.observation;
    fingerprint bytea;
BEGIN
    IF p_bucket IS NULL OR NOT isfinite(p_bucket)
       OR p_bucket <> date_trunc('minute', p_bucket, 'UTC')
       OR p_seq IS NULL OR p_seq < 1 OR coalesce(cardinality(p_events), 0) = 0 THEN
        RAISE EXCEPTION 'invalid batch' USING ERRCODE = '22023';
    END IF;

    -- 同一节点、同一核心启动代次串行推进。不同节点可同时上报。
    SELECT * INTO STRICT cur FROM traffic.ingest_cursor
    WHERE node_id = p_node AND epoch = p_epoch FOR UPDATE;
    fingerprint := sha256(convert_to(
        jsonb_build_array(extract(epoch FROM p_bucket), p_events)::text, 'UTF8'));
    IF p_seq <= cur.ack_seq THEN
        IF EXISTS (SELECT FROM traffic.receipt
                   WHERE node_id = p_node AND epoch = p_epoch AND seq = p_seq
                     AND digest <> fingerprint) THEN
            RAISE EXCEPTION 'conflicting retry' USING ERRCODE = '22023';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF p_seq <> cur.ack_seq + 1 THEN
        RAISE EXCEPTION 'missing batch' USING ERRCODE = '22023';
    END IF;
    IF EXISTS (SELECT 1 FROM unnest(p_events) GROUP BY flow_id HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'repeated flow in batch' USING ERRCODE = '22023';
    END IF;

    FOREACH e IN ARRAY p_events LOOP
        IF e IS NOT NULL AND e.up_bytes >= 0 AND e.down_bytes >= 0 THEN
            SELECT * INTO old_flow FROM traffic.active_flow
            WHERE node_id = p_node AND epoch = p_epoch AND flow_id = e.flow_id;
            IF FOUND = e.is_new OR old_flow.dim_id <> e.dim_id
               OR old_flow.up_bytes > e.up_bytes OR old_flow.down_bytes > e.down_bytes THEN
                RAISE EXCEPTION 'invalid flow baseline' USING ERRCODE = '22023';
            END IF;
        ELSE
            RAISE EXCEPTION 'invalid observation' USING ERRCODE = '22023';
        END IF;

        INSERT INTO traffic.minute_usage AS u
        VALUES (p_bucket, p_node, e.dim_id, e.up_bytes - coalesce(old_flow.up_bytes, 0),
                e.down_bytes - coalesce(old_flow.down_bytes, 0), e.is_new::integer)
        ON CONFLICT (bucket, node_id, dim_id) DO UPDATE
        SET up_bytes = u.up_bytes + excluded.up_bytes,
            down_bytes = u.down_bytes + excluded.down_bytes,
            starts = u.starts + excluded.starts;

        IF e.is_closed THEN
            DELETE FROM traffic.active_flow
            WHERE node_id = p_node AND epoch = p_epoch AND flow_id = e.flow_id;
        ELSE
            INSERT INTO traffic.active_flow
            VALUES (p_node, p_epoch, e.flow_id, e.dim_id, e.up_bytes, e.down_bytes)
            ON CONFLICT (node_id, epoch, flow_id) DO UPDATE
            SET up_bytes = excluded.up_bytes, down_bytes = excluded.down_bytes;
        END IF;
    END LOOP;
    INSERT INTO traffic.receipt (node_id, epoch, seq, digest)
    VALUES (p_node, p_epoch, p_seq, fingerprint);
    UPDATE traffic.ingest_cursor SET ack_seq = p_seq
    WHERE node_id = p_node AND epoch = p_epoch;
    RETURN 'applied';
END $$;

-- 只对仍有完整分钟数据的整天执行。生产调度还要串行化同一窗口和处理迟到批次。
CREATE FUNCTION traffic.rebuild_day(p_day date)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    lo timestamptz := p_day::timestamp AT TIME ZONE 'UTC';
    hi timestamptz := (p_day + 1)::timestamp AT TIME ZONE 'UTC';
BEGIN
    DELETE FROM traffic.hour_usage WHERE bucket >= lo AND bucket < hi;
    INSERT INTO traffic.hour_usage
    SELECT date_trunc('hour', bucket, 'UTC'), node_id, dim_id,
           sum(up_bytes), sum(down_bytes), sum(starts)
    FROM traffic.minute_usage WHERE bucket >= lo AND bucket < hi
    GROUP BY 1, 2, 3;

    DELETE FROM traffic.day_usage WHERE bucket = lo;
    INSERT INTO traffic.day_usage
    SELECT lo, node_id, dim_id, sum(up_bytes), sum(down_bytes), sum(starts)
    FROM traffic.hour_usage WHERE bucket >= lo AND bucket < hi
    GROUP BY node_id, dim_id;
END $$;
COMMIT;
