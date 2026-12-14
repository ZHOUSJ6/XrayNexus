ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK(action IN ('create','rotate','revoke','plan','disconnect'));
ALTER TABLE control.operations ADD COLUMN epoch text;
ALTER TABLE control.operations ADD COLUMN flow_id bigint;
ALTER TABLE control.operations ADD COLUMN expires_at timestamptz;
ALTER TABLE control.operations ADD COLUMN outcome text;
CREATE INDEX active_requests ON control.operations(node_id,epoch,flow_id) WHERE outcome='pending';
