package db

// BotRecord is the declarative GORM schema for `bots`.
type BotRecord struct {
	BotID            string `gorm:"column:bot_id;type:text;primaryKey"`
	OrgID            string `gorm:"column:org_id;type:text;not null;index:idx_bots_owner,priority:1"`
	UserID           string `gorm:"column:user_id;type:text;not null;index:idx_bots_owner,priority:2"`
	SessionID        string `gorm:"column:session_id;type:text;not null;uniqueIndex:idx_bots_session_id"`
	Name             string `gorm:"column:name;type:text;not null"`
	Avatar           string `gorm:"column:avatar;type:text;not null;default:''"`
	Role             string `gorm:"column:role;type:text;not null;default:''"`
	FirstSkill       string `gorm:"column:first_skill;type:text;not null;default:''"`
	Instructions     string `gorm:"column:instructions;type:text;not null;default:''"`
	Model            string `gorm:"column:model;type:text;not null;default:''"`
	RunnerID         string `gorm:"column:runner_id;type:text;not null;default:''"`
	ToolsJSON        string `gorm:"column:tools_json;type:text;not null;default:''"`
	RequireRulesJSON string `gorm:"column:require_rules_json;type:text;not null;default:''"`
	AllowRulesJSON   string `gorm:"column:allow_rules_json;type:text;not null;default:''"`
	IsPrimary        int    `gorm:"column:is_primary;not null;default:0;index:idx_bots_owner,priority:3,sort:desc"`
	LastFinishedSeq  int64  `gorm:"column:last_finished_seq;not null;default:0"`
	LastQuietSeq     int64  `gorm:"column:last_quiet_seq;not null;default:0"`
	CreatedAtMs      int64  `gorm:"column:created_at_ms;not null;index:idx_bots_owner,priority:4,sort:asc"`
	UpdatedAtMs      int64  `gorm:"column:updated_at_ms;not null"`
}

func (BotRecord) TableName() string { return "bots" }

// UserFactRecord is the declarative GORM schema for `user_facts`.
type UserFactRecord struct {
	OrgID       string `gorm:"column:org_id;type:text;not null;primaryKey;priority:1"`
	UserID      string `gorm:"column:user_id;type:text;not null;primaryKey;priority:2"`
	FactKey     string `gorm:"column:fact_key;type:text;not null;primaryKey;priority:3"`
	FactValue   string `gorm:"column:fact_value;type:text;not null"`
	UpdatedAtMs int64  `gorm:"column:updated_at_ms;not null"`
}

func (UserFactRecord) TableName() string { return "user_facts" }

// BotMemoryRecord is the declarative GORM schema for `bot_memories`.
type BotMemoryRecord struct {
	MemoryID    string `gorm:"column:memory_id;type:text;primaryKey"`
	BotID       string `gorm:"column:bot_id;type:text;not null;index:idx_bot_memories_bot,priority:1;index:idx_bot_memories_scoped,priority:4"`
	OrgID       string `gorm:"column:org_id;type:text;not null;index:idx_bot_memories_scoped,priority:1"`
	UserID      string `gorm:"column:user_id;type:text;not null;index:idx_bot_memories_scoped,priority:2"`
	Content     string `gorm:"column:content;type:text;not null"`
	Scope       string `gorm:"column:scope;type:text;not null;default:'bot';index:idx_bot_memories_scoped,priority:3"`
	GroupID     string `gorm:"column:group_id;type:text;not null;default:''"`
	Tier        string `gorm:"column:tier;type:text;not null;default:'hot';index:idx_bot_memories_scoped,priority:5"`
	Actor       string `gorm:"column:actor;type:text;not null;default:''"`
	CreatedAtMs int64  `gorm:"column:created_at_ms;not null;index:idx_bot_memories_bot,priority:2,sort:desc;index:idx_bot_memories_scoped,priority:6,sort:desc"`
	UpdatedAtMs int64  `gorm:"column:updated_at_ms;not null;default:0"`
}

func (BotMemoryRecord) TableName() string { return "bot_memories" }

// BotMemoryJournalRecord is the declarative GORM schema for `bot_memory_journal`.
type BotMemoryJournalRecord struct {
	JournalID   string `gorm:"column:journal_id;type:text;primaryKey"`
	OrgID       string `gorm:"column:org_id;type:text;not null;index:idx_bot_memory_journal_scope,priority:1"`
	UserID      string `gorm:"column:user_id;type:text;not null;index:idx_bot_memory_journal_scope,priority:2"`
	Scope       string `gorm:"column:scope;type:text;not null;index:idx_bot_memory_journal_scope,priority:3"`
	BotID       string `gorm:"column:bot_id;type:text;not null;default:'';index:idx_bot_memory_journal_scope,priority:4"`
	GroupID     string `gorm:"column:group_id;type:text;not null;default:''"`
	MemoryID    string `gorm:"column:memory_id;type:text;not null"`
	Op          string `gorm:"column:op;type:text;not null"`
	Actor       string `gorm:"column:actor;type:text;not null;default:''"`
	BeforeJSON  string `gorm:"column:before_json;type:text;not null;default:''"`
	AfterJSON   string `gorm:"column:after_json;type:text;not null;default:''"`
	Undone      int    `gorm:"column:undone;not null;default:0"`
	UndoneOf    string `gorm:"column:undone_of;type:text;not null;default:''"`
	CreatedAtMs int64  `gorm:"column:created_at_ms;not null;index:idx_bot_memory_journal_scope,priority:5,sort:desc"`
}

func (BotMemoryJournalRecord) TableName() string { return "bot_memory_journal" }

// BotMemoryReviewCursorRecord is the declarative GORM schema for `bot_memory_review_cursors`.
type BotMemoryReviewCursorRecord struct {
	TargetKey   string `gorm:"column:target_key;type:text;primaryKey"`
	CursorVal   int64  `gorm:"column:cursor_val;not null;default:0"`
	LastEntryID string `gorm:"column:last_entry_id;type:text;not null;default:''"`
	UpdatedAtMs int64  `gorm:"column:updated_at_ms;not null;default:0"`
}

func (BotMemoryReviewCursorRecord) TableName() string { return "bot_memory_review_cursors" }

// BotScheduleRecord is the declarative GORM schema for `bot_schedules`.
type BotScheduleRecord struct {
	ScheduleID      string `gorm:"column:schedule_id;type:text;primaryKey"`
	BotID           string `gorm:"column:bot_id;type:text;not null"`
	OrgID           string `gorm:"column:org_id;type:text;not null"`
	UserID          string `gorm:"column:user_id;type:text;not null"`
	Name            string `gorm:"column:name;type:text;not null;default:''"`
	CronExpr        string `gorm:"column:cron_expr;type:text;not null;default:''"`
	IntervalMinutes int    `gorm:"column:interval_minutes;not null;default:0"`
	OnceAtMs        int64  `gorm:"column:once_at_ms;not null;default:0"`
	Prompt          string `gorm:"column:prompt;type:text;not null"`
	Enabled         int    `gorm:"column:enabled;not null;default:0;index:idx_bot_schedules_due,priority:1"`
	NextRunMs       int64  `gorm:"column:next_run_ms;not null;index:idx_bot_schedules_due,priority:2"`
	ClaimUntilMs    int64  `gorm:"column:claim_until_ms;not null;default:0"`
	RetryCount      int    `gorm:"column:retry_count;not null;default:0"`
	LastRunMs       int64  `gorm:"column:last_run_ms;not null;default:0"`
	LastStatus      string `gorm:"column:last_status;type:text;not null;default:''"`
	CreatedAtMs     int64  `gorm:"column:created_at_ms;not null"`
}

func (BotScheduleRecord) TableName() string { return "bot_schedules" }

// BotDeliverableRecord is the declarative GORM schema for `bot_deliverables`.
type BotDeliverableRecord struct {
	DeliverableID string `gorm:"column:deliverable_id;type:text;primaryKey"`
	BotID         string `gorm:"column:bot_id;type:text;not null;uniqueIndex:idx_bot_deliverables_uniq,priority:1;index:idx_bot_deliverables_bot,priority:1"`
	OrgID         string `gorm:"column:org_id;type:text;not null"`
	UserID        string `gorm:"column:user_id;type:text;not null"`
	SessionID     string `gorm:"column:session_id;type:text;not null"`
	Kind          string `gorm:"column:kind;type:text;not null;default:'';uniqueIndex:idx_bot_deliverables_uniq,priority:2"`
	Name          string `gorm:"column:name;type:text;not null"`
	TargetRef     string `gorm:"column:target_ref;type:text;not null;uniqueIndex:idx_bot_deliverables_uniq,priority:3"`
	Note          string `gorm:"column:note;type:text;not null;default:''"`
	UpdatedAtMs   int64  `gorm:"column:updated_at_ms;not null;index:idx_bot_deliverables_bot,priority:2,sort:desc"`
}

func (BotDeliverableRecord) TableName() string { return "bot_deliverables" }

// BotUsageDailyRecord is the declarative GORM schema for `bot_usage_daily`.
type BotUsageDailyRecord struct {
	BotID        string `gorm:"column:bot_id;type:text;not null;primaryKey;priority:1"`
	DayKey       string `gorm:"column:day_key;type:text;not null;primaryKey;priority:2;index:idx_bot_usage_owner,priority:3,sort:desc"`
	OrgID        string `gorm:"column:org_id;type:text;not null;index:idx_bot_usage_owner,priority:1"`
	UserID       string `gorm:"column:user_id;type:text;not null;index:idx_bot_usage_owner,priority:2"`
	InputTokens  int64  `gorm:"column:input_tokens;not null;default:0"`
	OutputTokens int64  `gorm:"column:output_tokens;not null;default:0"`
	TurnsCount   int64  `gorm:"column:turns_count;not null;default:0"`
	UpdatedAtMs  int64  `gorm:"column:updated_at_ms;not null"`
}

func (BotUsageDailyRecord) TableName() string { return "bot_usage_daily" }

// BotUsageCallRecord is the declarative GORM schema for `bot_usage_calls`.
type BotUsageCallRecord struct {
	CallID          string `gorm:"column:call_id;type:text;primaryKey"`
	OrgID           string `gorm:"column:org_id;type:text;not null;index:idx_bot_usage_calls_user_time,priority:1"`
	UserID          string `gorm:"column:user_id;type:text;not null;index:idx_bot_usage_calls_user_time,priority:2"`
	BotID           string `gorm:"column:bot_id;type:text;not null;index:idx_bot_usage_calls_bot_time,priority:1"`
	BotName         string `gorm:"column:bot_name;type:text;not null;default:''"`
	Model           string `gorm:"column:model;type:text;not null;default:''"`
	Purpose         string `gorm:"column:purpose;type:text;not null;default:''"`
	InputTokens     int64  `gorm:"column:input_tokens;not null;default:0"`
	CacheReadTokens int64  `gorm:"column:cache_read_tokens;not null;default:0"`
	OutputTokens    int64  `gorm:"column:output_tokens;not null;default:0"`
	CreatedAtMs     int64  `gorm:"column:created_at_ms;not null;index:idx_bot_usage_calls_user_time,priority:3;index:idx_bot_usage_calls_bot_time,priority:2"`
}

func (BotUsageCallRecord) TableName() string { return "bot_usage_calls" }

// BotBudgetRecord is the declarative GORM schema for `bot_budgets`.
type BotBudgetRecord struct {
	BotID           string `gorm:"column:bot_id;type:text;primaryKey"`
	OrgID           string `gorm:"column:org_id;type:text;not null"`
	UserID          string `gorm:"column:user_id;type:text;not null"`
	DailyTokenLimit int64  `gorm:"column:daily_token_limit;not null;default:0"`
	UpdatedAtMs     int64  `gorm:"column:updated_at_ms;not null"`
}

func (BotBudgetRecord) TableName() string { return "bot_budgets" }

// BotExportDraftRecord is the declarative GORM schema for `bot_export_drafts`.
type BotExportDraftRecord struct {
	DraftID     string `gorm:"column:draft_id;type:text;primaryKey"`
	BotID       string `gorm:"column:bot_id;type:text;not null"`
	OrgID       string `gorm:"column:org_id;type:text;not null"`
	UserID      string `gorm:"column:user_id;type:text;not null"`
	PayloadJSON string `gorm:"column:payload_json;type:text;not null"`
	CreatedAtMs int64  `gorm:"column:created_at_ms;not null"`
}

func (BotExportDraftRecord) TableName() string { return "bot_export_drafts" }

// BotShareRecord is the declarative GORM schema for `bot_shares`.
type BotShareRecord struct {
	ShareCode   string `gorm:"column:share_code;type:text;primaryKey"`
	BotID       string `gorm:"column:bot_id;type:text;not null;uniqueIndex:idx_bot_shares_bot_id"`
	OrgID       string `gorm:"column:org_id;type:text;not null"`
	UserID      string `gorm:"column:user_id;type:text;not null"`
	PayloadJSON string `gorm:"column:payload_json;type:text;not null"`
	ChatsJSON   string `gorm:"column:chats_json;type:text;not null;default:''"`
	UpdatedAtMs int64  `gorm:"column:updated_at_ms;not null"`
}

func (BotShareRecord) TableName() string { return "bot_shares" }

// BotMarketTemplateRecord is the declarative GORM schema for `bot_market_templates`.
type BotMarketTemplateRecord struct {
	TemplateID  string `gorm:"column:template_id;type:text;primaryKey"`
	Name        string `gorm:"column:name;type:text;not null"`
	Avatar      string `gorm:"column:avatar;type:text;not null;default:''"`
	Role        string `gorm:"column:role;type:text;not null;default:''"`
	Tagline     string `gorm:"column:tagline;type:text;not null;default:''"`
	PayloadJSON string `gorm:"column:payload_json;type:text;not null"`
	Source      string `gorm:"column:source;type:text;not null;default:''"`
	Enabled     int    `gorm:"column:enabled;not null;default:0"`
	CreatedBy   string `gorm:"column:created_by;type:text;not null;default:''"`
	UpdatedAtMs int64  `gorm:"column:updated_at_ms;not null"`
}

func (BotMarketTemplateRecord) TableName() string { return "bot_market_templates" }

// BotSkillRecord is the declarative GORM schema for `bot_skills`.
type BotSkillRecord struct {
	SkillID         string `gorm:"column:skill_id;type:text;primaryKey"`
	Scope           string `gorm:"column:scope;type:text;not null;uniqueIndex:idx_bot_skills_uniq,priority:1;index:idx_bot_skills_lookup,priority:1"`
	OrgID           string `gorm:"column:org_id;type:text;not null;default:'';uniqueIndex:idx_bot_skills_uniq,priority:2;index:idx_bot_skills_lookup,priority:2"`
	UserID          string `gorm:"column:user_id;type:text;not null;default:'';uniqueIndex:idx_bot_skills_uniq,priority:3;index:idx_bot_skills_lookup,priority:3"`
	Name            string `gorm:"column:name;type:text;not null;uniqueIndex:idx_bot_skills_uniq,priority:4"`
	Description     string `gorm:"column:description;type:text;not null"`
	Body            string `gorm:"column:body;type:text;not null"`
	SHA256          string `gorm:"column:sha256;type:text;not null"`
	PrevName        string `gorm:"column:prev_name;type:text;not null;default:''"`
	PrevDescription string `gorm:"column:prev_description;type:text;not null;default:''"`
	PrevBody        string `gorm:"column:prev_body;type:text;not null;default:''"`
	Enabled         int    `gorm:"column:enabled;not null;default:0;index:idx_bot_skills_lookup,priority:4"`
	Source          string `gorm:"column:source;type:text;not null;default:''"`
	CreatedAtMs     int64  `gorm:"column:created_at_ms;not null"`
	UpdatedAtMs     int64  `gorm:"column:updated_at_ms;not null"`
}

func (BotSkillRecord) TableName() string { return "bot_skills" }

// BotSkillUseRecord is the declarative GORM schema for `bot_skill_uses`.
type BotSkillUseRecord struct {
	BotID       string `gorm:"column:bot_id;type:text;not null;primaryKey;priority:1"`
	SkillID     string `gorm:"column:skill_id;type:text;not null;primaryKey;priority:2"`
	UpdatedAtMs int64  `gorm:"column:updated_at_ms;not null"`
}

func (BotSkillUseRecord) TableName() string { return "bot_skill_uses" }

// BotAuthorizationRecord is the declarative GORM schema for `bot_authorizations`.
type BotAuthorizationRecord struct {
	OrgID       string `gorm:"column:org_id;type:text;not null;primaryKey;priority:1"`
	UserID      string `gorm:"column:user_id;type:text;not null;primaryKey;priority:2"`
	BotID       string `gorm:"column:bot_id;type:text;not null;primaryKey;priority:3"`
	ActionKind  string `gorm:"column:action_kind;type:text;not null;primaryKey;priority:4"`
	Scope       string `gorm:"column:scope;type:text;not null;primaryKey;priority:5"`
	CreatedAtMs int64  `gorm:"column:created_at_ms;not null"`
}

func (BotAuthorizationRecord) TableName() string { return "bot_authorizations" }
