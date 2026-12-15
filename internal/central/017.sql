ALTER TABLE control.geoip
  ADD COLUMN region_url text NOT NULL DEFAULT 'https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb',
  ADD COLUMN region_sha256 text NOT NULL DEFAULT '',
  ADD COLUMN region_etag text NOT NULL DEFAULT '',
  ADD COLUMN region_entries integer NOT NULL DEFAULT 0,
  ADD COLUMN region_data bytea NOT NULL DEFAULT ''::bytea,
  ADD COLUMN region_updated_at timestamptz;
