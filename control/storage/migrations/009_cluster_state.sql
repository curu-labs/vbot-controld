CREATE TABLE IF NOT EXISTS oauth_state_tickets (
    state TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    app_slug TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret_cipher TEXT NOT NULL DEFAULT '',
    redirect_uri TEXT NOT NULL DEFAULT '',
    return_origin TEXT NOT NULL DEFAULT '',
    expires_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oauth_state_tickets_exp ON oauth_state_tickets (expires_at_ms);

CREATE TABLE IF NOT EXISTS oauth_device_flows (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    app_slug TEXT NOT NULL,
    run_id TEXT NOT NULL,
    state TEXT NOT NULL,
    user_code TEXT NOT NULL DEFAULT '',
    verification_uri TEXT NOT NULL DEFAULT '',
    expires_at_ms BIGINT NOT NULL DEFAULT 0,
    connection_id TEXT NOT NULL DEFAULT '',
    error_msg TEXT NOT NULL DEFAULT '',
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, user_id, app_slug)
);

CREATE TABLE IF NOT EXISTS feishu_bind_codes (
    code TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    expires_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feishu_bind_codes_exp ON feishu_bind_codes (expires_at_ms);

CREATE TABLE IF NOT EXISTS feishu_qr_scans (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    status TEXT NOT NULL,
    qr_url TEXT NOT NULL DEFAULT '',
    expires_at_ms BIGINT NOT NULL DEFAULT 0,
    app_id TEXT NOT NULL DEFAULT '',
    bound_open_id TEXT NOT NULL DEFAULT '',
    error_msg TEXT NOT NULL DEFAULT '',
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS mcp_sessions (
    connection_id TEXT PRIMARY KEY,
    endpoint_url TEXT NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    tools_json TEXT NOT NULL DEFAULT '',
    cached_at_ms BIGINT NOT NULL DEFAULT 0,
    updated_at_ms BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cloud_sandbox_locks (
    lock_key TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL,
    lease_until_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cloud_sandbox_locks_exp ON cloud_sandbox_locks (lease_until_ms);
