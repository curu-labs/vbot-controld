CREATE TABLE user_devices (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    runner_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    workspace_key TEXT NOT NULL,
    grant_mode TEXT NOT NULL DEFAULT 'ask' CHECK (grant_mode IN ('never','ask','edit','all')),
    revision TEXT NOT NULL,
    last_seen_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, user_id, runner_id)
);

CREATE TABLE device_rules (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    runner_id TEXT NOT NULL,
    rule TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id, runner_id, rule)
);

CREATE TABLE bot_authorizations (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    action_kind TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, user_id, bot_id, action_kind, scope)
);
