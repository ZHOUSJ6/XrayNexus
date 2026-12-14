-- Do not re-attribute old bytes when an administrator changes a node's role.
CREATE TABLE control.roles (
 node_id uuid NOT NULL REFERENCES control.nodes,
 effective timestamptz NOT NULL DEFAULT clock_timestamp(),
 role text NOT NULL CHECK(role IN ('unknown','entry','relay')),
 PRIMARY KEY(node_id,effective)
);
ALTER TABLE traffic.node_hour ADD COLUMN entry_bytes bigint NOT NULL DEFAULT 0,
 ADD COLUMN relay_bytes bigint NOT NULL DEFAULT 0;
ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK(action IN
 ('create','rotate','revoke','plan','disconnect','config','apply','start','stop','restart','control_key','policy','reset_usage','subscribe','rotate_subscription','revoke_subscription','role','identity'));
CREATE TABLE control.identities (
 node_id uuid NOT NULL REFERENCES control.nodes,
 user_id text NOT NULL,
 alias text NOT NULL,
 PRIMARY KEY(node_id,user_id)
);
CREATE INDEX identity_members ON control.identities(alias);
