CREATE TABLE IF NOT EXISTS platform_settings (
    org_id TEXT PRIMARY KEY,
    max_tpm_per_org INTEGER NOT NULL DEFAULT 0,
    max_tpm_per_user INTEGER NOT NULL DEFAULT 0,
    max_turns_per_user INTEGER NOT NULL DEFAULT 0,
    allow_private_mcp INTEGER NOT NULL DEFAULT -1,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at_ms BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    actor_user_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_org_time ON admin_audit_logs (org_id, created_at_ms DESC);
