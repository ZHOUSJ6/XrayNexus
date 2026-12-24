ALTER TABLE control.nodes ADD COLUMN public_host text NOT NULL DEFAULT '';
ALTER TABLE traffic.subjects
 ADD COLUMN uplink bigint NOT NULL DEFAULT 0 CHECK(uplink>=0),
 ADD COLUMN downlink bigint NOT NULL DEFAULT 0 CHECK(downlink>=0);

-- Each grain in minute owns disjoint traffic after compaction.
UPDATE traffic.subjects t SET uplink=m.up,downlink=m.down
FROM (
 SELECT node_id,k,s,sum(uplink)::bigint up,sum(downlink)::bigint down
 FROM traffic.minute CROSS JOIN LATERAL (VALUES ('ip',source_ip),('user',user_id)) AS names(k,s)
 WHERE s<>'' GROUP BY node_id,k,s
) m
WHERE (t.node_id,t.kind,t.subject)=(m.node_id,m.k,m.s)
 AND t.usage>0 AND t.uplink=0 AND t.downlink=0;

ALTER TABLE control.access
 ADD COLUMN reset_days integer NOT NULL DEFAULT 0 CHECK(reset_days BETWEEN 0 AND 365),
 ADD COLUMN last_reset_at timestamptz,
 ADD COLUMN baseline_up bigint NOT NULL DEFAULT 0 CHECK(baseline_up>=0),
 ADD COLUMN baseline_down bigint NOT NULL DEFAULT 0 CHECK(baseline_down>=0);

CREATE TABLE control.node_clients (
 node_id uuid NOT NULL REFERENCES control.nodes ON DELETE CASCADE,
 inbound_tag text NOT NULL,
 client_index integer NOT NULL CHECK(client_index>=0),
 protocol text NOT NULL,
 label text NOT NULL DEFAULT '',
 user_id text NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(node_id,inbound_tag,client_index)
);
CREATE INDEX node_client_user ON control.node_clients(node_id,user_id);

CREATE TABLE control.users (
 id uuid PRIMARY KEY,
 name text NOT NULL UNIQUE,
 email text NOT NULL DEFAULT '',
 note text NOT NULL DEFAULT '',
 tags text NOT NULL DEFAULT '',
 enabled boolean NOT NULL DEFAULT true,
 quota bigint NOT NULL DEFAULT 0 CHECK(quota>=0),
 baseline bigint NOT NULL DEFAULT 0 CHECK(baseline>=0),
 baseline_up bigint NOT NULL DEFAULT 0 CHECK(baseline_up>=0),
 baseline_down bigint NOT NULL DEFAULT 0 CHECK(baseline_down>=0),
 expiry bigint NOT NULL DEFAULT 0 CHECK(expiry>=0),
 reset_days integer NOT NULL DEFAULT 0 CHECK(reset_days BETWEEN 0 AND 365),
 last_reset_at timestamptz,
 max_ips integer NOT NULL DEFAULT 0 CHECK(max_ips>=0),
 max_connections integer NOT NULL DEFAULT 0 CHECK(max_connections>=0),
 secret_ciphertext bytea NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE control.user_bindings (
 user_id uuid NOT NULL REFERENCES control.users(id) ON DELETE CASCADE,
 node_id uuid NOT NULL REFERENCES control.nodes(id) ON DELETE CASCADE,
 inbound_tag text NOT NULL,
 protocol text NOT NULL DEFAULT '',
 pseudonym text NOT NULL DEFAULT '',
 synced_revision bigint NOT NULL DEFAULT 0,
 PRIMARY KEY(user_id,node_id,inbound_tag)
);
CREATE INDEX user_binding_subject ON control.user_bindings(node_id,pseudonym);

CREATE TABLE control.sub_templates (
 id uuid PRIMARY KEY,
 name text NOT NULL UNIQUE,
 target text NOT NULL CHECK(target IN ('clash','singbox','xray')),
 content text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE control.dynamic_subscriptions (
 id uuid PRIMARY KEY,
 name text NOT NULL,
 user_id uuid REFERENCES control.users(id) ON DELETE SET NULL,
 targets jsonb NOT NULL DEFAULT '[]'::jsonb,
 options jsonb NOT NULL DEFAULT '{}'::jsonb,
 expires_at timestamptz,
 token_sha bytea UNIQUE CHECK(octet_length(token_sha)=32),
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX dynamic_subscription_user ON control.dynamic_subscriptions(user_id);

ALTER TABLE control.operations DROP CONSTRAINT operations_action_check;
ALTER TABLE control.operations ADD CONSTRAINT operations_action_check CHECK (action IN
 ('create','rotate','revoke','plan','disconnect','config','apply','start','stop','restart','control_key','policy','reset_usage','subscribe','rotate_subscription','revoke_subscription','role','identity','enroll',
 'host','user','user_sync','dynamic_subscribe','rotate_dynamic_subscription','revoke_dynamic_subscription','sub_template'));
