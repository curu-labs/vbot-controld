package db

// AgentSessionRecord is the declarative GORM schema for `agent_sessions`.
type AgentSessionRecord struct {
	SessionID       string `gorm:"column:session_id;type:text;primaryKey"`
	OrgID           string `gorm:"column:org_id;type:text;not null;index:idx_agent_sessions_user,priority:1"`
	UserID          string `gorm:"column:user_id;type:text;not null;index:idx_agent_sessions_user,priority:2"`
	BotID           string `gorm:"column:bot_id;type:text;not null;default:''"`
	RunnerID        string `gorm:"column:runner_id;type:text;not null;default:''"`
	Model           string `gorm:"column:model;type:text;not null;default:''"`
	Status          string `gorm:"column:status;type:text;not null;default:'idle'"`
	ActiveRunID     string `gorm:"column:active_run_id;type:text;not null;default:''"`
	LoopOwner       string `gorm:"column:loop_owner;type:text;not null;default:''"`
	LeaseUntilMs    int64  `gorm:"column:lease_until_ms;not null;default:0"`
	CancelRequested int    `gorm:"column:cancel_requested;not null;default:0"`
	NotesMD         string `gorm:"column:notes_md;type:text;not null;default:''"`
	NotesVersion    int64  `gorm:"column:notes_version;not null;default:0"`
	WindowStartSeq  int64  `gorm:"column:window_start_seq;not null;default:0"`
	ResumeAtMs      int64  `gorm:"column:resume_at_ms;not null;default:0;index:idx_agent_sessions_resume"`
	FailCount       int    `gorm:"column:fail_count;not null;default:0"`
	CreatedAtMs     int64  `gorm:"column:created_at_ms;not null"`
	UpdatedAtMs     int64  `gorm:"column:updated_at_ms;not null"`
}

func (AgentSessionRecord) TableName() string { return "agent_sessions" }

// AgentEntryRecord is the declarative GORM schema for `agent_entries`.
type AgentEntryRecord struct {
	SessionID   string `gorm:"column:session_id;type:text;not null;primaryKey;priority:1"`
	Seq         int64  `gorm:"column:seq;not null;primaryKey;priority:2;autoIncrement:false"`
	RunID       string `gorm:"column:run_id;type:text;not null;default:''"`
	Role        string `gorm:"column:role;type:text;not null"`
	Kind        string `gorm:"column:kind;type:text;not null"`
	BlocksJSON  string `gorm:"column:blocks_json;type:text;not null"`
	Thinking    string `gorm:"column:thinking;type:text;not null;default:''"`
	CreatedAtMs int64  `gorm:"column:created_at_ms;not null"`
}

func (AgentEntryRecord) TableName() string { return "agent_entries" }

// AgentMessageRecord is the declarative GORM schema for `agent_messages`.
type AgentMessageRecord struct {
	ID              string `gorm:"column:id;type:text;primaryKey"`
	SessionID       string `gorm:"column:session_id;type:text;not null;index:idx_agent_messages_session,priority:1"`
	Direction       string `gorm:"column:direction;type:text;not null"`
	Peer            string `gorm:"column:peer;type:text;not null"`
	PeerName        string `gorm:"column:peer_name;type:text;not null;default:''"`
	Text            string `gorm:"column:text;type:text;not null"`
	AttachmentsJSON string `gorm:"column:attachments_json;type:text;not null;default:''"`
	CreatedAtMs     int64  `gorm:"column:created_at_ms;not null;index:idx_agent_messages_session,priority:2"`
}

func (AgentMessageRecord) TableName() string { return "agent_messages" }

// AgentEventRecord is the declarative GORM schema for `agent_events`.
type AgentEventRecord struct {
	SessionID   string `gorm:"column:session_id;type:text;not null;primaryKey;priority:1"`
	Seq         int64  `gorm:"column:seq;not null;primaryKey;priority:2;autoIncrement:false"`
	RunID       string `gorm:"column:run_id;type:text;not null;default:''"`
	Kind        string `gorm:"column:kind;type:text;not null"`
	PayloadJSON string `gorm:"column:payload_json;type:text;not null"`
	CreatedAtMs int64  `gorm:"column:created_at_ms;not null"`
}

func (AgentEventRecord) TableName() string { return "agent_events" }

// AgentInboxRecord is the declarative GORM schema for `agent_inbox`.
// Note: partial unique index `idx_agent_inbox_dedupe` (on non-empty `dedupe_key`) is ensured in `postMigrateHooks`.
type AgentInboxRecord struct {
	ID           string `gorm:"column:id;type:text;primaryKey"`
	SessionID    string `gorm:"column:session_id;type:text;not null;index:idx_agent_inbox_session,priority:1"`
	Kind         string `gorm:"column:kind;type:text;not null"`
	Sender       string `gorm:"column:sender;type:text;not null"`
	SenderName   string `gorm:"column:sender_name;type:text;not null;default:''"`
	Text         string `gorm:"column:text;type:text;not null"`
	DataJSON     string `gorm:"column:data_json;type:text;not null;default:''"`
	Depth        int    `gorm:"column:depth;not null;default:0"`
	Taint        int    `gorm:"column:taint;not null;default:0"`
	DeliverAtMs  int64  `gorm:"column:deliver_at_ms;not null;index:idx_agent_inbox_due,priority:2"`
	DedupeKey    string `gorm:"column:dedupe_key;type:text;not null;default:''"`
	Status       string `gorm:"column:status;type:text;not null;index:idx_agent_inbox_due,priority:1;index:idx_agent_inbox_session,priority:2"`
	ClaimedRunID string `gorm:"column:claimed_run_id;type:text;not null;default:''"`
	ConsumedAtMs int64  `gorm:"column:consumed_at_ms;not null;default:0"`
	Traceparent  string `gorm:"column:traceparent;type:text;not null;default:''"`
	CreatedAtMs  int64  `gorm:"column:created_at_ms;not null"`
}

func (AgentInboxRecord) TableName() string { return "agent_inbox" }

// AgentTaskRecord is the declarative GORM schema for `agent_tasks`.
// Note: partial unique index `idx_active_shell` (on running tasks with non-empty `runner_id`) is ensured in `postMigrateHooks`.
type AgentTaskRecord struct {
	Handle          string `gorm:"column:handle;type:text;primaryKey"`
	SessionID       string `gorm:"column:session_id;type:text;not null"`
	Kind            string `gorm:"column:kind;type:text;not null;index:idx_agent_tasks_remote,priority:1"`
	Title           string `gorm:"column:title;type:text;not null;default:''"`
	RemoteID        string `gorm:"column:remote_id;type:text;not null;default:'';index:idx_agent_tasks_remote,priority:2"`
	Status          string `gorm:"column:status;type:text;not null;index:idx_agent_tasks_status;index:idx_agent_tasks_due,priority:1"`
	Result          string `gorm:"column:result;type:text;not null;default:''"`
	TimeoutMs       int64  `gorm:"column:timeout_ms;not null;default:0"`
	StartedAtMs     int64  `gorm:"column:started_at_ms;not null;index:idx_agent_tasks_due,priority:3"`
	EndedAtMs       int64  `gorm:"column:ended_at_ms;not null;default:0"`
	RunnerID        string `gorm:"column:runner_id;type:text;not null;default:''"`
	RunnerLease     string `gorm:"column:runner_lease;type:text;not null;default:''"`
	LaunchKey       string `gorm:"column:launch_key;type:text;not null;default:''"`
	OutputOffset    int64  `gorm:"column:output_offset;not null;default:0"`
	PollUntilMs     int64  `gorm:"column:poll_until_ms;not null;default:0;index:idx_agent_tasks_due,priority:2"`
	Foreground      int    `gorm:"column:foreground;not null;default:0"`
	CancelRequested int    `gorm:"column:cancel_requested;not null;default:0"`
	DesktopKey      string `gorm:"column:desktop_key;type:text;not null;default:''"`
	DeviceRevision  string `gorm:"column:device_revision;type:text;not null;default:''"`
	NextPollMs      int64  `gorm:"column:next_poll_ms;not null;default:0"`
}

func (AgentTaskRecord) TableName() string { return "agent_tasks" }

// AgentActionRecord is the declarative GORM schema for `agent_actions`.
type AgentActionRecord struct {
	ID               string `gorm:"column:id;type:text;primaryKey"`
	SessionID        string `gorm:"column:session_id;type:text;not null;index:idx_agent_actions_session,priority:1"`
	RunID            string `gorm:"column:run_id;type:text;not null;default:''"`
	Kind             string `gorm:"column:kind;type:text;not null"`
	ToolCallID       string `gorm:"column:tool_call_id;type:text;not null;default:''"`
	ToolName         string `gorm:"column:tool_name;type:text;not null"`
	ArgsJSON         string `gorm:"column:args_json;type:text;not null;default:''"`
	Reason           string `gorm:"column:reason;type:text;not null;default:''"`
	PreviewJSON      string `gorm:"column:preview_json;type:text;not null;default:''"`
	Tainted          int    `gorm:"column:tainted;not null;default:0"`
	PreconditionHash string `gorm:"column:precondition_hash;type:text;not null;default:''"`
	Feedback         string `gorm:"column:feedback;type:text;not null;default:''"`
	Patched          int    `gorm:"column:patched;not null;default:0"`
	Status           string `gorm:"column:status;type:text;not null;index:idx_agent_actions_session,priority:2"`
	CreatedAtMs      int64  `gorm:"column:created_at_ms;not null"`
	DecidedAtMs      int64  `gorm:"column:decided_at_ms;not null;default:0"`
}

func (AgentActionRecord) TableName() string { return "agent_actions" }
