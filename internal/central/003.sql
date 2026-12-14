ALTER TABLE control.nodes ADD COLUMN plan jsonb;
ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK(action IN ('create','rotate','revoke','plan'));
CREATE TABLE control.systems (
    node_id uuid PRIMARY KEY REFERENCES control.nodes,
    sample jsonb NOT NULL,
    diff jsonb NOT NULL,
    first_at timestamptz NOT NULL
);
CREATE TABLE traffic.interface_minute (
    node_id uuid NOT NULL REFERENCES control.nodes,
    bucket timestamptz NOT NULL,
    device text NOT NULL,
    rx bigint NOT NULL CHECK (rx >= 0),
    tx bigint NOT NULL CHECK (tx >= 0),
    partial boolean NOT NULL,
    PRIMARY KEY(node_id,bucket,device)
);
