CREATE INDEX IF NOT EXISTS idx_agent_sessions_user ON agent_sessions (org_id, user_id);

CREATE INDEX IF NOT EXISTS idx_agent_messages_session ON agent_messages (session_id, created_at_ms);

CREATE INDEX IF NOT EXISTS idx_agent_inbox_due ON agent_inbox (status, deliver_at_ms);

CREATE INDEX IF NOT EXISTS idx_agent_inbox_session ON agent_inbox (session_id, status);

CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_inbox_dedupe ON agent_inbox (dedupe_key) WHERE dedupe_key <> '';

CREATE INDEX IF NOT EXISTS idx_agent_tasks_status ON agent_tasks (status);

CREATE INDEX IF NOT EXISTS idx_agent_actions_session ON agent_actions (session_id, status);

CREATE INDEX IF NOT EXISTS idx_agent_sessions_resume ON agent_sessions (resume_at_ms);

CREATE INDEX IF NOT EXISTS idx_bot_deliverables_bot ON bot_deliverables(bot_id, updated_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_bot_usage_owner ON bot_usage_daily(org_id, user_id, day_key DESC);

CREATE INDEX IF NOT EXISTS idx_bot_memories_scoped ON bot_memories(org_id, user_id, scope, bot_id, tier, created_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_bot_memory_journal_scope ON bot_memory_journal(org_id, user_id, scope, bot_id, created_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_bot_skills_lookup ON bot_skills(scope, org_id, user_id, enabled);

CREATE INDEX IF NOT EXISTS idx_bots_owner ON bots(org_id, user_id, is_primary DESC, created_at_ms ASC);

CREATE INDEX IF NOT EXISTS idx_bot_memories_bot ON bot_memories(bot_id, created_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_bot_schedules_due ON bot_schedules(enabled, next_run_ms);

CREATE INDEX IF NOT EXISTS idx_bot_usage_calls_user_time ON bot_usage_calls(org_id, user_id, created_at_ms);

CREATE INDEX IF NOT EXISTS idx_bot_usage_calls_bot_time ON bot_usage_calls(bot_id, created_at_ms);

CREATE INDEX IF NOT EXISTS idx_app_conns_owner ON app_connections(org_id, user_id);
