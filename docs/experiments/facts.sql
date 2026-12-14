-- Run once in a new disposable SQLite database. Synthetic integer dimension IDs.
-- 360 minutes x 1,000 distinct tuples. No real addresses or credentials.
PRAGMA page_size = 4096;
PRAGMA journal_mode = WAL;
CREATE TABLE fact_minute (
    minute INTEGER, source INTEGER, user_id INTEGER, domain INTEGER,
    target_ip INTEGER, inbound INTEGER, outbound INTEGER, network INTEGER,
    category INTEGER, service INTEGER, geo INTEGER, ruleset INTEGER, quality INTEGER,
    up INTEGER NOT NULL, down INTEGER NOT NULL, starts INTEGER NOT NULL,
    PRIMARY KEY (minute, source, user_id, domain, target_ip, inbound, outbound,
                 network, category, service, geo, ruleset, quality)
) WITHOUT ROWID;

WITH RECURSIVE
    minutes(m) AS (VALUES(0) UNION ALL SELECT m+1 FROM minutes WHERE m<359),
    slots(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM slots WHERE i<999)
INSERT INTO fact_minute
SELECT 1800000000 + m*60, 1+i%250, 1+i%97, 1+(i*37+m)%9973,
       1+(i*17+m)%1999, 1+i%4, 1+i%5, 1+i%2,
       1+i%6, 1+i%36, 1+(i%250)%11, 1, 0, 4096, 1048576, 1
FROM minutes CROSS JOIN slots;

SELECT sqlite_version() AS engine, count(*) AS rows, sum(up) AS up,
       sum(down) AS down, sum(starts) AS starts FROM fact_minute;
SELECT 'base' AS phase, page_count * 4096 AS bytes FROM pragma_page_count;
CREATE INDEX by_source ON fact_minute(source, minute);
CREATE INDEX by_user ON fact_minute(user_id, minute);
SELECT 'indexed' AS phase, page_count * 4096 AS bytes FROM pragma_page_count;

-- One IP across a half-open time range, grouped by service.
SELECT service, sum(up) AS up, sum(down) AS down, sum(starts) AS starts
FROM fact_minute
WHERE source = 1 AND minute >= 1800000000 AND minute < 1800021600
GROUP BY service ORDER BY sum(up + down) DESC, service;

-- Rebuild an hour from minute rows. A second refresh must not add it twice.
CREATE TABLE hourly AS SELECT * FROM fact_minute WHERE 0;
CREATE VIEW first_hour AS
SELECT 1800000000 AS minute, source, user_id, domain, target_ip, inbound, outbound,
       network, category, service, geo, ruleset, quality,
       sum(up) AS up, sum(down) AS down, sum(starts) AS starts
FROM fact_minute WHERE minute >= 1800000000 AND minute < 1800003600
GROUP BY source, user_id, domain, target_ip, inbound, outbound,
         network, category, service, geo, ruleset, quality;
INSERT INTO hourly SELECT * FROM first_hour;
BEGIN;
DELETE FROM hourly WHERE minute = 1800000000;
INSERT INTO hourly SELECT * FROM first_hour;
COMMIT;
SELECT sum(up) AS up, sum(down) AS down, sum(starts) AS starts FROM hourly;
