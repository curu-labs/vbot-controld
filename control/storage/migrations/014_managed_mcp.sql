-- A route survives revocation as a tombstone. Re-enabling even the same
-- digest creates a new revision so pending calls cannot inherit consent.
CREATE TABLE IF NOT EXISTS agent_mcp_routes (
    session_id TEXT NOT NULL REFERENCES agent_sessions(session_id) ON DELETE CASCADE,
    bot_id TEXT NOT NULL,
    name TEXT NOT NULL,
    revision TEXT NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (session_id, bot_id, name)
);
CREATE TABLE IF NOT EXISTS agent_mcp_versions (
    session_id TEXT NOT NULL REFERENCES agent_sessions(session_id) ON DELETE CASCADE,
    bot_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    manifest TEXT NOT NULL,
    action_id TEXT NOT NULL,
    verified_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    goal BIGINT NOT NULL,
    PRIMARY KEY (session_id, bot_id, name, version)
);
CREATE INDEX IF NOT EXISTS idx_agent_mcp_expiry ON agent_mcp_versions(expires_at_ms) WHERE expires_at_ms > 0;
CREATE INDEX IF NOT EXISTS idx_agent_mcp_messages ON agent_inbox(session_id,kind,sender,status);
