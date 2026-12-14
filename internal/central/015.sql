CREATE TABLE control.geoip (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  auto_update boolean NOT NULL DEFAULT true,
  interval_hours integer NOT NULL DEFAULT 168 CHECK (interval_hours BETWEEN 24 AND 720),
  source_url text NOT NULL DEFAULT 'https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip.dat',
  sha256 text NOT NULL DEFAULT '',
  entries integer NOT NULL DEFAULT 0,
  data bytea NOT NULL DEFAULT ''::bytea,
  updated_at timestamptz,
  last_checked_at timestamptz,
  last_error text NOT NULL DEFAULT ''
);
INSERT INTO control.geoip(singleton) VALUES (true);
