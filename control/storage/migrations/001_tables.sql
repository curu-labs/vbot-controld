CREATE TABLE IF NOT EXISTS agent_sessions (
    session_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    bot_id TEXT NOT NULL DEFAULT '',
    runner_id TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'idle',
    active_run_id TEXT NOT NULL DEFAULT '',
    loop_owner TEXT NOT NULL DEFAULT '',
    lease_until_ms BIGINT NOT NULL DEFAULT 0,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    notes_md TEXT NOT NULL DEFAULT '',
    notes_version BIGINT NOT NULL DEFAULT 0,
    window_start_seq BIGINT NOT NULL DEFAULT 0,
    resume_at_ms BIGINT NOT NULL DEFAULT 0,
    fail_count INTEGER NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_entries (
    session_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    run_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL,
    kind TEXT NOT NULL,
    blocks_json TEXT NOT NULL,
    thinking TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (session_id, seq)
);

CREATE TABLE IF NOT EXISTS agent_messages (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    peer TEXT NOT NULL,
    peer_name TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL,
    attachments_json TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_events (
    session_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    run_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (session_id, seq)
);

CREATE TABLE IF NOT EXISTS agent_inbox (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    sender TEXT NOT NULL,
    sender_name TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '',
    depth INTEGER NOT NULL DEFAULT 0,
    taint INTEGER NOT NULL DEFAULT 0,
    deliver_at_ms BIGINT NOT NULL,
    dedupe_key TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    claimed_run_id TEXT NOT NULL DEFAULT '',
    consumed_at_ms BIGINT NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_tasks (
    handle TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    remote_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    result TEXT NOT NULL DEFAULT '',
    timeout_ms BIGINT NOT NULL DEFAULT 0,
    started_at_ms BIGINT NOT NULL,
    ended_at_ms BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS agent_actions (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    run_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    tool_call_id TEXT NOT NULL DEFAULT '',
    tool_name TEXT NOT NULL,
    args_json TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    preview_json TEXT NOT NULL DEFAULT '',
    tainted INTEGER NOT NULL DEFAULT 0,
    precondition_hash TEXT NOT NULL DEFAULT '',
    feedback TEXT NOT NULL DEFAULT '',
    patched INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    decided_at_ms BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS bot_deliverables (
    deliverable_id TEXT PRIMARY KEY,
    bot_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'file',
    name TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (bot_id, kind, target_ref)
);

CREATE TABLE IF NOT EXISTS bot_usage_daily (
    bot_id TEXT NOT NULL,
    day_key TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    turns_count BIGINT NOT NULL DEFAULT 0,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (bot_id, day_key)
);

CREATE TABLE IF NOT EXISTS bot_budgets (
    bot_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    daily_token_limit BIGINT NOT NULL DEFAULT 0,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_export_drafts (
    draft_id TEXT PRIMARY KEY,
    bot_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_shares (
    share_code TEXT PRIMARY KEY,
    bot_id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    chats_json TEXT NOT NULL DEFAULT '',
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_market_templates (
    template_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    avatar TEXT NOT NULL DEFAULT '🤖',
    role TEXT NOT NULL DEFAULT 'general',
    tagline TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'seed',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT '',
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_memory_journal (
    journal_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    bot_id TEXT NOT NULL DEFAULT '',
    group_id TEXT NOT NULL DEFAULT '',
    memory_id TEXT NOT NULL,
    op TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    before_json TEXT NOT NULL DEFAULT '',
    after_json TEXT NOT NULL DEFAULT '',
    undone INTEGER NOT NULL DEFAULT 0,
    undone_of TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_memory_review_cursors (
    target_key TEXT PRIMARY KEY,
    cursor_val BIGINT NOT NULL DEFAULT 0,
    last_entry_id TEXT NOT NULL DEFAULT '',
    updated_at_ms BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS bot_skills (
    skill_id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    org_id TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    body TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    prev_name TEXT NOT NULL DEFAULT '',
    prev_description TEXT NOT NULL DEFAULT '',
    prev_body TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (scope, org_id, user_id, name)
);

CREATE TABLE IF NOT EXISTS bot_skill_uses (
    bot_id TEXT NOT NULL,
    skill_id TEXT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (bot_id, skill_id)
);

CREATE TABLE IF NOT EXISTS bots (
    bot_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    session_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    avatar TEXT NOT NULL DEFAULT '🤖',
    role TEXT NOT NULL DEFAULT 'general',
    first_skill TEXT NOT NULL DEFAULT '',
    instructions TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    runner_id TEXT NOT NULL DEFAULT '',
    tools_json TEXT NOT NULL DEFAULT '[]',
    require_rules_json TEXT NOT NULL DEFAULT '[]',
    allow_rules_json TEXT NOT NULL DEFAULT '[]',
    is_primary INTEGER NOT NULL DEFAULT 0,
    last_finished_seq BIGINT NOT NULL DEFAULT 0,
    last_quiet_seq BIGINT NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_facts (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    fact_key TEXT NOT NULL,
    fact_value TEXT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, user_id, fact_key)
);

CREATE TABLE IF NOT EXISTS bot_memories (
    memory_id TEXT PRIMARY KEY,
    bot_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_schedules (
    schedule_id TEXT PRIMARY KEY,
    bot_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    cron_expr TEXT NOT NULL DEFAULT '',
    interval_minutes INTEGER NOT NULL DEFAULT 0,
    once_at_ms BIGINT NOT NULL DEFAULT 0,
    prompt TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_ms BIGINT NOT NULL,
    claim_until_ms BIGINT NOT NULL DEFAULT 0,
    retry_count INTEGER NOT NULL DEFAULT 0,
    last_run_ms BIGINT NOT NULL DEFAULT 0,
    last_status TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_usage_calls (
    call_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    bot_name TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    input_tokens BIGINT NOT NULL DEFAULT 0,
    cache_read_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS feishu_configs (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    app_id TEXT NOT NULL,
    app_secret_cipher TEXT NOT NULL DEFAULT '',
    secret_mask TEXT NOT NULL DEFAULT '',
    verification_token TEXT NOT NULL DEFAULT '',
    api_base_url TEXT NOT NULL DEFAULT 'https://open.feishu.cn',
    bound_open_id TEXT NOT NULL DEFAULT '',
    away_mode INTEGER NOT NULL DEFAULT 0,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS feishu_event_dedup (
    event_id TEXT PRIMARY KEY,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS feishu_approval_cards (
    approval_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    card_schema TEXT NOT NULL DEFAULT '',
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS desktop_takeovers (
    bot_id TEXT PRIMARY KEY,
    conn_id TEXT NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    target_url TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1,
    taken_at_ms BIGINT NOT NULL,
    last_touch_ms BIGINT NOT NULL,
    lease_until_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_connections (
    connection_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    kind TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    auth_header TEXT NOT NULL DEFAULT 'Authorization',
    auth_prefix TEXT NOT NULL DEFAULT 'Bearer ',
    headers_json TEXT NOT NULL DEFAULT '{}',
    secret_cipher TEXT NOT NULL DEFAULT '',
    secret_mask TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ok',
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_app_grants (
    bot_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    tool_perms_json TEXT NOT NULL DEFAULT '{}',
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (bot_id, connection_id)
);

CREATE TABLE IF NOT EXISTS app_catalog (
    app_id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    icon TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'mcp_http',
    auth_type TEXT NOT NULL DEFAULT 'token',
    endpoint_url TEXT NOT NULL,
    token_header TEXT NOT NULL DEFAULT 'Authorization',
    token_prefix TEXT NOT NULL DEFAULT 'Bearer ',
    headers_json TEXT NOT NULL DEFAULT '{}',
    token_hint TEXT NOT NULL DEFAULT '',
    oauth_authorize_url TEXT NOT NULL DEFAULT '',
    oauth_token_url TEXT NOT NULL DEFAULT '',
    oauth_token_body TEXT NOT NULL DEFAULT 'form',
    oauth_scopes TEXT NOT NULL DEFAULT '',
    oauth_client_id TEXT NOT NULL DEFAULT '',
    oauth_client_secret_cipher TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'hub',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_accounts (
    org_id TEXT NOT NULL,
    username_lower TEXT NOT NULL,
    username TEXT NOT NULL,
    pass_hash TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, username_lower)
);

CREATE TABLE IF NOT EXISTS cursor_sessions (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    access_cipher TEXT NOT NULL,
    refresh_cipher TEXT NOT NULL DEFAULT '',
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS cursor_pending_logins (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    login_uuid TEXT NOT NULL,
    verifier_cipher TEXT NOT NULL,
    login_url TEXT NOT NULL,
    started_at_ms BIGINT NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS user_llm_configs (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    provider_kind TEXT NOT NULL DEFAULT 'anthropic',
    base_url TEXT NOT NULL DEFAULT '',
    api_key_cipher TEXT NOT NULL DEFAULT '',
    key_mask TEXT NOT NULL DEFAULT '',
    default_model TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS user_admin_controls (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    is_admin INTEGER NOT NULL DEFAULT 0,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS oidc_consumed_states (
    nonce TEXT PRIMARY KEY,
    expires_at_ms BIGINT NOT NULL
);
