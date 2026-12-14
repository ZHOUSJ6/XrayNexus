CREATE TABLE control.rule_sets (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 version text NOT NULL,
 rules jsonb NOT NULL,
 applied_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE traffic.minute ADD COLUMN rule_id text NOT NULL DEFAULT '';
ALTER TABLE traffic.minute ADD COLUMN source_geo jsonb NOT NULL DEFAULT '{}';
ALTER TABLE traffic.minute ADD COLUMN target_geo jsonb NOT NULL DEFAULT '{}';
