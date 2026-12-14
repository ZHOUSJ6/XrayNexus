CREATE TABLE control.enrollments (
 id uuid PRIMARY KEY,
 token_sha bytea UNIQUE CHECK (octet_length(token_sha) = 32),
 label text NOT NULL DEFAULT '',
 role text NOT NULL DEFAULT 'unknown' CHECK (role IN ('unknown', 'entry', 'relay')),
 max_uses integer NOT NULL DEFAULT 1 CHECK (max_uses BETWEEN 1 AND 100),
 used integer NOT NULL DEFAULT 0 CHECK (used >= 0),
 expires_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE control.enrollment_nodes (
 enrollment_id uuid NOT NULL REFERENCES control.enrollments,
 node_id uuid NOT NULL REFERENCES control.nodes,
 enrolled_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (enrollment_id, node_id)
);
CREATE INDEX enrollment_nodes_time ON control.enrollment_nodes(enrollment_id, enrolled_at DESC);
ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK (action IN
 ('create','rotate','revoke','plan','disconnect','config','apply','start','stop','restart','control_key','policy','reset_usage','subscribe','rotate_subscription','revoke_subscription','role','identity','enroll'));
