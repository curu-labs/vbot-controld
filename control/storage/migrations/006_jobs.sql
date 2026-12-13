CREATE TABLE IF NOT EXISTS vbot_jobs (
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    revision TEXT NOT NULL,
    due_ms BIGINT NOT NULL,
    lease_id TEXT NOT NULL DEFAULT '',
    lease_until_ms BIGINT NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    result_json TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (kind, target)
);
CREATE INDEX idx_vbot_jobs_due ON vbot_jobs (kind, due_ms, lease_until_ms) WHERE due_ms > 0;
