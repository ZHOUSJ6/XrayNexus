CREATE TABLE control.inbound_export_meta (
    node_id uuid NOT NULL REFERENCES control.nodes(id) ON DELETE CASCADE,
    inbound_tag text NOT NULL,
    meta jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, inbound_tag)
);

ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK (action IN
 ('create','rotate','revoke','plan','disconnect','config','apply','start','stop','restart','control_key','policy','reset_usage','subscribe','rotate_subscription','revoke_subscription','role','identity','enroll',
 'host','user','user_sync','dynamic_subscribe','rotate_dynamic_subscription','revoke_dynamic_subscription','sub_template','inbound_meta'));
