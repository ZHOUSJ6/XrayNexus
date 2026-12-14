CREATE TABLE control.cert_cache (
 name text PRIMARY KEY,
 sealed bytea NOT NULL,
 saved_at timestamptz NOT NULL DEFAULT now()
);
