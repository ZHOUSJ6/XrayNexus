CREATE TABLE control.subscriptions (
 id uuid PRIMARY KEY,
 node_id uuid NOT NULL,
 revision bigint NOT NULL,
 name text NOT NULL,
 selections jsonb NOT NULL,
 host text NOT NULL,
 expires_at timestamptz NOT NULL,
 token_sha bytea UNIQUE CHECK(octet_length(token_sha)=32),
 FOREIGN KEY(node_id,revision) REFERENCES control.configs
);
CREATE INDEX subscription_node ON control.subscriptions(node_id);
ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK(action IN
 ('create','rotate','revoke','plan','disconnect','config','apply','start','stop','restart','control_key','policy','reset_usage','subscribe','rotate_subscription','revoke_subscription'));
