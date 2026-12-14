-- The latest snapshot is a baseline, never an additional historical total.
CREATE TABLE traffic.epochs (
    node_id uuid NOT NULL REFERENCES control.nodes,
    epoch text NOT NULL,
    PRIMARY KEY (node_id, epoch)
);
CREATE TABLE traffic.cursors (
    node_id uuid PRIMARY KEY REFERENCES control.nodes,
    epoch text NOT NULL,
    seq bigint NOT NULL,
    last_id bigint NOT NULL,
    observed_at timestamptz NOT NULL,
    skipped bigint NOT NULL,
    live jsonb NOT NULL,
    FOREIGN KEY(node_id,epoch) REFERENCES traffic.epochs
);
CREATE TABLE traffic.batch_receipts (
    node_id uuid NOT NULL,
    epoch text NOT NULL,
    seq bigint NOT NULL,
    digest bytea NOT NULL CHECK(octet_length(digest)=32),
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(node_id,epoch,seq),
    FOREIGN KEY(node_id,epoch) REFERENCES traffic.epochs
);
CREATE INDEX batch_receipts_age ON traffic.batch_receipts(received_at);
CREATE TABLE traffic.gaps (
    node_id uuid NOT NULL REFERENCES control.nodes,
    observed_at timestamptz NOT NULL,
    reason text NOT NULL,
    affected bigint NOT NULL
);
CREATE INDEX gaps_time ON traffic.gaps(node_id,observed_at);
CREATE TABLE traffic.minute (
    node_id uuid NOT NULL REFERENCES control.nodes,
    bucket timestamptz NOT NULL,
    source_ip text NOT NULL,
    user_id text NOT NULL,
    domain text NOT NULL,
    target_ip text NOT NULL,
    inbound text NOT NULL,
    outbound text NOT NULL,
    network text NOT NULL,
    category text NOT NULL,
    service text NOT NULL,
    rule_version text NOT NULL,
    partial boolean NOT NULL,
    uplink bigint NOT NULL CHECK(uplink>=0),
    downlink bigint NOT NULL CHECK(downlink>=0),
    starts bigint NOT NULL CHECK(starts>=0),
    first_at timestamptz NOT NULL,
    last_at timestamptz NOT NULL,
    PRIMARY KEY(node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial)
);
CREATE INDEX minute_time ON traffic.minute(bucket);
CREATE INDEX minute_source ON traffic.minute(source_ip,bucket);
CREATE INDEX minute_user ON traffic.minute(user_id,bucket);
