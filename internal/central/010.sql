ALTER TABLE traffic.minute ADD COLUMN grain smallint NOT NULL DEFAULT 0 CHECK(grain BETWEEN 0 AND 2);
ALTER TABLE traffic.minute DROP CONSTRAINT minute_pkey;
ALTER TABLE traffic.minute ADD PRIMARY KEY(node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain);
CREATE INDEX tier_age ON traffic.minute(grain,bucket);
CREATE TABLE control.retention (
 singleton boolean PRIMARY KEY CHECK(singleton),
 minute_days int NOT NULL DEFAULT 7,
 hour_days int NOT NULL DEFAULT 90,
 receipt_days int NOT NULL DEFAULT 14,
 last_run timestamptz
);
INSERT INTO control.retention(singleton) VALUES(true);
