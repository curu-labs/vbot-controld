ALTER TABLE agent_tasks ADD COLUMN runner_id TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_tasks ADD COLUMN runner_lease TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_tasks ADD COLUMN launch_key TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_tasks ADD COLUMN output_offset BIGINT NOT NULL DEFAULT 0;
ALTER TABLE agent_tasks ADD COLUMN poll_until_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE agent_tasks ADD COLUMN foreground INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agent_tasks ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agent_tasks ADD COLUMN desktop_key TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_tasks ADD COLUMN device_revision TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX idx_active_shell ON agent_tasks (session_id, runner_id)
    WHERE status='running' AND runner_id<>'';
CREATE INDEX idx_agent_tasks_due ON agent_tasks (status, poll_until_ms, started_at_ms);
CREATE INDEX idx_agent_tasks_remote ON agent_tasks (kind, remote_id);
