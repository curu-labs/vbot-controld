ALTER TABLE app_connections ADD COLUMN refresh_cipher TEXT NOT NULL DEFAULT '';

ALTER TABLE app_connections ADD COLUMN expires_at_ms BIGINT NOT NULL DEFAULT 0;

ALTER TABLE app_connections ADD COLUMN refresh_expires_at_ms BIGINT NOT NULL DEFAULT 0;

ALTER TABLE app_connections ADD COLUMN oauth_client_id TEXT NOT NULL DEFAULT '';

ALTER TABLE app_connections ADD COLUMN oauth_client_secret_cipher TEXT NOT NULL DEFAULT '';

ALTER TABLE app_connections ADD COLUMN refresh_lease_id TEXT NOT NULL DEFAULT '';

ALTER TABLE app_connections ADD COLUMN refresh_lease_until_ms BIGINT NOT NULL DEFAULT 0;
