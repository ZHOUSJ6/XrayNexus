-- Runs once inside a transaction protected by the application migration lock.
CREATE SCHEMA IF NOT EXISTS traffic;
CREATE TABLE control.nodes (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (char_length(name) BETWEEN 1 AND 48),
    token_sha bytea UNIQUE CHECK (octet_length(token_sha) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz,
    connections integer NOT NULL DEFAULT 0 CHECK (connections >= 0)
);
CREATE TABLE control.operations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES control.nodes,
    action text NOT NULL CHECK (action IN ('create','rotate','revoke')),
    at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE traffic.receipts (
    node_id uuid NOT NULL REFERENCES control.nodes,
    report_id uuid NOT NULL,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    accepted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, report_id)
);
CREATE INDEX receipts_time ON traffic.receipts(accepted_at);
CREATE TABLE traffic.node_hour (
    node_id uuid NOT NULL REFERENCES control.nodes,
    bucket timestamptz NOT NULL,
    uplink bigint NOT NULL CHECK (uplink >= 0),
    downlink bigint NOT NULL CHECK (downlink >= 0),
    PRIMARY KEY (node_id, bucket)
);
CREATE INDEX node_hour_time ON traffic.node_hour(bucket);
