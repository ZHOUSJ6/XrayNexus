ALTER TABLE control.nodes ADD COLUMN deleted_at timestamptz;
ALTER TABLE control.nodes DROP CONSTRAINT nodes_name_key;
CREATE UNIQUE INDEX nodes_active_name_key ON control.nodes(name) WHERE deleted_at IS NULL;

ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK (action IN
 ('create','rotate','revoke','delete','plan','disconnect','config','apply','start','stop','restart','control_key','policy','reset_usage','subscribe','rotate_subscription','revoke_subscription','role','identity','enroll',
 'host','user','user_sync','dynamic_subscribe','rotate_dynamic_subscription','revoke_dynamic_subscription','sub_template','inbound_meta'));
