ALTER TABLE control.geoip
  ADD COLUMN geosite_url text NOT NULL DEFAULT 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat',
  ADD COLUMN geosite_sha256 text NOT NULL DEFAULT '',
  ADD COLUMN geosite_entries integer NOT NULL DEFAULT 0,
  ADD COLUMN geosite_data bytea NOT NULL DEFAULT ''::bytea,
  ADD COLUMN geosite_updated_at timestamptz;
