CREATE TABLE IF NOT EXISTS users (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    department TEXT NOT NULL DEFAULT '',
    auth_source TEXT NOT NULL DEFAULT 'local',
    is_admin INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    last_login_at_ms BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_users_org_updated ON users (org_id, updated_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_users_org_email ON users (org_id, email);

CREATE TABLE IF NOT EXISTS user_identities (
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    external_username TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    department TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (provider, subject)
);
CREATE INDEX IF NOT EXISTS idx_user_identities_user ON user_identities (org_id, user_id);

CREATE TABLE IF NOT EXISTS auth_sessions (
    session_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    auth_method TEXT NOT NULL DEFAULT 'sso',
    refresh_hash TEXT NOT NULL UNIQUE,
    user_agent TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL,
    last_used_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    revoked_at_ms BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions (org_id, user_id, revoked_at_ms);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_exp ON auth_sessions (expires_at_ms);

CREATE TABLE IF NOT EXISTS oidc_auth_states (
    state_id TEXT PRIMARY KEY,
    code_verifier TEXT NOT NULL DEFAULT '',
    return_origin TEXT NOT NULL DEFAULT '',
    redirect_uri TEXT NOT NULL DEFAULT '',
    expires_at_ms BIGINT NOT NULL,
    consumed_at_ms BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_oidc_auth_states_exp ON oidc_auth_states (expires_at_ms);

INSERT INTO users (
    org_id, user_id, username, display_name, email, department, auth_source,
    is_admin, disabled, created_at_ms, updated_at_ms, last_login_at_ms
)
SELECT
    la.org_id,
    la.username,
    la.username,
    la.username,
    '',
    '',
    'local',
    COALESCE(ac.is_admin, 0),
    COALESCE(ac.disabled, 0),
    la.created_at_ms,
    la.updated_at_ms,
    0
FROM local_accounts la
LEFT JOIN user_admin_controls ac ON ac.org_id = la.org_id AND ac.user_id = la.username
WHERE 1 = 1
ON CONFLICT (org_id, user_id) DO NOTHING;

INSERT INTO users (
    org_id, user_id, username, display_name, email, department, auth_source,
    is_admin, disabled, created_at_ms, updated_at_ms, last_login_at_ms
)
SELECT
    u.org_id,
    u.user_id,
    u.user_id,
    u.user_id,
    '',
    '',
    'sso',
    COALESCE(ac.is_admin, 0),
    COALESCE(ac.disabled, 0),
    u.ts,
    u.ts,
    0
FROM (
    SELECT org_id, user_id, MAX(updated_at_ms) AS ts FROM (
        SELECT org_id, user_id, updated_at_ms FROM bots
        UNION ALL
        SELECT org_id, user_id, updated_at_ms FROM agent_sessions
        UNION ALL
        SELECT org_id, user_id, updated_at_ms FROM user_llm_configs
        UNION ALL
        SELECT org_id, user_id, updated_at_ms FROM user_admin_controls
    ) combined
    GROUP BY org_id, user_id
) u
LEFT JOIN user_admin_controls ac ON ac.org_id = u.org_id AND ac.user_id = u.user_id
WHERE 1 = 1
ON CONFLICT (org_id, user_id) DO NOTHING;
