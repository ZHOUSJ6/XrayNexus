ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK(action IN
  ('create','rotate','revoke','plan','disconnect','config','apply','start','stop','restart','control_key','policy','reset_usage'));
ALTER TABLE traffic.cursors ADD COLUMN policy text NOT NULL DEFAULT '';
CREATE TABLE traffic.subjects (
 node_id uuid NOT NULL REFERENCES control.nodes,
 kind text NOT NULL CHECK(kind IN ('ip','user')),
 subject text NOT NULL,
 usage bigint NOT NULL CHECK(usage>=0),
 first_at timestamptz NOT NULL,
 last_at timestamptz NOT NULL,
 PRIMARY KEY(node_id,kind,subject)
);
INSERT INTO traffic.subjects
 SELECT node_id,k,s,sum(uplink+downlink)::bigint,min(first_at),max(last_at)
 FROM traffic.minute CROSS JOIN LATERAL (VALUES ('ip',source_ip),('user',user_id)) AS names(k,s)
 WHERE s<>'' GROUP BY node_id,k,s;
CREATE TABLE control.access (
 node_id uuid NOT NULL REFERENCES control.nodes,
 kind text NOT NULL CHECK(kind IN ('ip','user')),
 subject text NOT NULL,
 note text NOT NULL,
 tags text NOT NULL,
 mode text NOT NULL CHECK(mode IN ('normal','block','allow')),
 quota bigint NOT NULL CHECK(quota>=0),
 baseline bigint NOT NULL DEFAULT 0 CHECK(baseline>=0),
 expiry bigint NOT NULL,
 max_ips integer NOT NULL,
 max_connections integer NOT NULL,
 PRIMARY KEY(node_id,kind,subject)
);
