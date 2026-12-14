-- The empty user holds the tenant total. Active loop limits use session leases.
CREATE TABLE IF NOT EXISTS vbot_token_limits (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    minute_id BIGINT NOT NULL,
    tokens BIGINT NOT NULL,
    PRIMARY KEY (org_id,user_id)
);
CREATE INDEX idx_agent_sessions_active ON agent_sessions(org_id,user_id,lease_until_ms) WHERE loop_owner <> '';
