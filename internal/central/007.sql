CREATE TABLE control.auth (
 singleton boolean PRIMARY KEY CHECK(singleton),
 otp bytea,
 last_step bigint NOT NULL DEFAULT -1,
 recovery bytea
);
INSERT INTO control.auth(singleton) VALUES(true);
CREATE TABLE control.api_keys (
 id uuid PRIMARY KEY,
 name text NOT NULL UNIQUE,
 token_sha bytea UNIQUE CHECK(octet_length(token_sha)=32),
 scope text NOT NULL CHECK(scope IN ('summary','traffic')),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL
);
CREATE TABLE control.security_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 action text NOT NULL,
 at timestamptz NOT NULL DEFAULT now(),
 subject uuid
);
