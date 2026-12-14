-- Source: eacd86e. Explicit sequence values replace dialect-specific auto-increment.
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
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'org_default',
    user_id TEXT NOT NULL DEFAULT 'user_default',
    runner_id TEXT NOT NULL,
    model TEXT NOT NULL,
    permission_mode TEXT NOT NULL,
    system_prompt TEXT NOT NULL,
    is_sidechain INTEGER NOT NULL DEFAULT 0,
    todos_json TEXT NOT NULL DEFAULT '[]',
    active_leaf_id TEXT NOT NULL DEFAULT '',
    active_turn_id TEXT NOT NULL DEFAULT '',
    turn_status TEXT NOT NULL DEFAULT 'idle',
    turn_lease_until_ms BIGINT NOT NULL DEFAULT 0,
    turn_owner TEXT NOT NULL DEFAULT '',
    next_seq BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
    seq_order BIGINT PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL,
    turn_id TEXT NOT NULL DEFAULT '',
    event_seq BIGINT NOT NULL DEFAULT 0,
    parent_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL,
    subtype TEXT NOT NULL DEFAULT '',
    blocks_json TEXT NOT NULL,
    streamed_thinking_json TEXT NOT NULL DEFAULT '',
    preserved_json TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS turn_checkpoints (
    gate_id TEXT PRIMARY KEY,
    gate_kind TEXT NOT NULL,
    session_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    iteration INTEGER NOT NULL,
    rule_key TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_messages (seq_order BIGINT PRIMARY KEY, message_id TEXT NOT NULL UNIQUE, session_id TEXT NOT NULL, prompt TEXT NOT NULL, priority TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS session_waits (
    wait_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    turn_id TEXT NOT NULL DEFAULT '',
    event_kind TEXT NOT NULL,
    wait_key TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    origin_prompt TEXT NOT NULL DEFAULT '',
    deadline_ms BIGINT NOT NULL,
    arrived INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL
);

INSERT INTO bots(bot_id,org_id,user_id,session_id,name,created_at_ms,updated_at_ms) VALUES ('b','o','u','s','员工',1,3);
INSERT INTO sessions(session_id,org_id,user_id,runner_id,model,permission_mode,system_prompt,is_sidechain,created_at_ms) VALUES
 ('s','o','u','desktop','llm','default','',0,1),
 ('side','o','u','desktop','llm','default','',1,2),
 ('deleted','o','other','desktop','llm','default','',0,3);
INSERT INTO entries(seq_order,id,session_id,role,blocks_json,created_at_ms) VALUES
 (1,'a','s','user','[{"type":"text","text":"请整理报告"}]',1),
 (2,'b','s','assistant','[{"type":"text","text":"已完成"}]',2),
 (3,'c','s','user','[{"type":"tool_result","content":"private"}]',3),
 (4,'d','side','assistant','[{"type":"text","text":"subtask"}]',4),
 (5,'e','deleted','user','[{"type":"text","text":"another user"}]',5);
INSERT INTO pending_messages(seq_order,message_id,session_id,prompt,priority) VALUES (1,'p','s','待处理','now');
INSERT INTO turn_checkpoints(gate_id,gate_kind,session_id,org_id,user_id,turn_id,iteration,payload_json,created_at_ms)
 VALUES ('g','approval','s','o','u','t',1,'{"secret":"private"}',4);
INSERT INTO session_waits(wait_id,session_id,org_id,user_id,event_kind,deadline_ms,created_at_ms) VALUES ('w','s','o','u','notice',10,5);
