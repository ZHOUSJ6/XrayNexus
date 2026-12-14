CREATE TABLE control.alert_settings (
 singleton boolean PRIMARY KEY CHECK(singleton),
 settings jsonb NOT NULL
);
INSERT INTO control.alert_settings VALUES(true,'{"cpu":90,"memory":90,"disk":90,"connections":500,"ips":10,"ip_bytes":0,"user_bytes":0,"offline":120}');
CREATE TABLE control.incidents (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 object text NOT NULL,
 kind text NOT NULL,
 opened timestamptz NOT NULL DEFAULT now(),
 closed timestamptz
);
CREATE UNIQUE INDEX unique_open ON control.incidents(object,kind) WHERE closed IS NULL;
CREATE TABLE control.deliveries (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 incident bigint NOT NULL REFERENCES control.incidents,
 phase text NOT NULL,
 channel text NOT NULL,
 attempts int NOT NULL DEFAULT 0,
 next_attempt timestamptz NOT NULL DEFAULT now(),
 sent_at timestamptz,
 UNIQUE(incident,phase,channel)
);
CREATE INDEX deliveries_pending ON control.deliveries(next_attempt) WHERE sent_at IS NULL AND attempts<5;
