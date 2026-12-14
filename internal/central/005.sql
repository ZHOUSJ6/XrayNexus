ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK(action IN
  ('create','rotate','revoke','plan','disconnect','config','apply','start','stop','restart','control_key'));
ALTER TABLE control.operations ADD COLUMN revision bigint;
CREATE TABLE control.vault (
    singleton boolean PRIMARY KEY CHECK(singleton),
    challenge bytea NOT NULL
);
CREATE TABLE control.configs (
    node_id uuid NOT NULL REFERENCES control.nodes,
    revision bigint NOT NULL CHECK(revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ciphertext bytea NOT NULL,
    PRIMARY KEY(node_id,revision)
);
CREATE TABLE control.managed (
    node_id uuid PRIMARY KEY REFERENCES control.nodes,
    token_sha bytea UNIQUE CHECK(octet_length(token_sha)=32),
    applied bigint,
    last_seen timestamptz,
    state text NOT NULL DEFAULT 'unknown',
    version text NOT NULL DEFAULT '',
    fingerprint text NOT NULL DEFAULT '',
    FOREIGN KEY(node_id,applied) REFERENCES control.configs
);
CREATE UNIQUE INDEX one_core_command ON control.operations(node_id)
 WHERE outcome='queued' AND action IN ('apply','start','stop','restart');
