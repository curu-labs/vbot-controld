package db

import "time"

// FeishuConfigRecord is the declarative GORM schema for `feishu_configs`.
type FeishuConfigRecord struct {
	OrgID             string `gorm:"column:org_id;type:text;not null;primaryKey;priority:1"`
	UserID            string `gorm:"column:user_id;type:text;not null;primaryKey;priority:2"`
	AppID             string `gorm:"column:app_id;type:text;not null"`
	AppSecretCipher   string `gorm:"column:app_secret_cipher;type:text;not null;default:''"`
	SecretMask        string `gorm:"column:secret_mask;type:text;not null;default:''"`
	VerificationToken string `gorm:"column:verification_token;type:text;not null;default:''"`
	APIBaseURL        string `gorm:"column:api_base_url;type:text;not null;default:''"`
	BoundOpenID       string `gorm:"column:bound_open_id;type:text;not null;default:''"`
	AwayMode          int    `gorm:"column:away_mode;not null;default:0"`
	PushEnabled       int    `gorm:"column:push_enabled;not null;default:0"`
	PushDelaySec      int    `gorm:"column:push_delay_sec;not null;default:0"`
	UpdatedAtMs       int64  `gorm:"column:updated_at_ms;not null"`
}

func (FeishuConfigRecord) TableName() string { return "feishu_configs" }

// FeishuEventDedupRecord is the declarative GORM schema for `feishu_event_dedup`.
type FeishuEventDedupRecord struct {
	EventID     string `gorm:"column:event_id;type:text;primaryKey"`
	CreatedAtMs int64  `gorm:"column:created_at_ms;not null"`
}

func (FeishuEventDedupRecord) TableName() string { return "feishu_event_dedup" }

// FeishuApprovalCardRecord is the declarative GORM schema for `feishu_approval_cards`.
type FeishuApprovalCardRecord struct {
	ApprovalID  string `gorm:"column:approval_id;type:text;primaryKey"`
	SessionID   string `gorm:"column:session_id;type:text;not null"`
	OrgID       string `gorm:"column:org_id;type:text;not null"`
	UserID      string `gorm:"column:user_id;type:text;not null"`
	MessageID   string `gorm:"column:message_id;type:text;not null"`
	Status      string `gorm:"column:status;type:text;not null;default:''"`
	CardSchema  string `gorm:"column:card_schema;type:text;not null;default:''"`
	UpdatedAtMs int64  `gorm:"column:updated_at_ms;not null"`
}

func (FeishuApprovalCardRecord) TableName() string { return "feishu_approval_cards" }

// FeishuBindCodeRecord is the declarative GORM schema for `feishu_bind_codes`.
type FeishuBindCodeRecord struct {
	Code        string `gorm:"column:code;type:text;primaryKey"`
	OrgID       string `gorm:"column:org_id;type:text;not null"`
	UserID      string `gorm:"column:user_id;type:text;not null"`
	ExpiresAtMs int64  `gorm:"column:expires_at_ms;not null;index:idx_feishu_bind_codes_exp"`
}

func (FeishuBindCodeRecord) TableName() string { return "feishu_bind_codes" }

// FeishuQRScanRecord is the declarative GORM schema for `feishu_qr_scans`.
type FeishuQRScanRecord struct {
	OrgID       string `gorm:"column:org_id;type:text;not null;primaryKey;priority:1"`
	UserID      string `gorm:"column:user_id;type:text;not null;primaryKey;priority:2"`
	RunID       string `gorm:"column:run_id;type:text;not null"`
	Status      string `gorm:"column:status;type:text;not null"`
	QRURL       string `gorm:"column:qr_url;type:text;not null;default:''"`
	ExpiresAtMs int64  `gorm:"column:expires_at_ms;not null;default:0"`
	AppID       string `gorm:"column:app_id;type:text;not null;default:''"`
	BoundOpenID string `gorm:"column:bound_open_id;type:text;not null;default:''"`
	ErrorMsg    string `gorm:"column:error_msg;type:text;not null;default:''"`
	UpdatedAtMs int64  `gorm:"column:updated_at_ms;not null"`
}

func (FeishuQRScanRecord) TableName() string { return "feishu_qr_scans" }

// VBotJobRecord is the declarative GORM schema for `vbot_jobs`.
// Note: partial index `idx_vbot_jobs_due` (`WHERE due_ms > 0`) is ensured in `postMigrateHooks`.
type VBotJobRecord struct {
	Kind         string `gorm:"column:kind;type:text;not null;primaryKey;priority:1"`
	Target       string `gorm:"column:target;type:text;not null;primaryKey;priority:2"`
	Revision     string `gorm:"column:revision;type:text;not null"`
	DueMs        int64  `gorm:"column:due_ms;not null"`
	LeaseID      string `gorm:"column:lease_id;type:text;not null;default:''"`
	LeaseUntilMs int64  `gorm:"column:lease_until_ms;not null;default:0"`
	Failures     int    `gorm:"column:failures;not null;default:0"`
	ResultJSON   string `gorm:"column:result_json;type:text;not null;default:''"`
}

func (VBotJobRecord) TableName() string { return "vbot_jobs" }

// VBotTokenLimitRecord is the declarative GORM schema for `vbot_token_limits`.
type VBotTokenLimitRecord struct {
	OrgID    string `gorm:"column:org_id;type:text;not null;primaryKey;priority:1"`
	UserID   string `gorm:"column:user_id;type:text;not null;primaryKey;priority:2"`
	MinuteID int64  `gorm:"column:minute_id;not null"`
	Tokens   int64  `gorm:"column:tokens;not null"`
}

func (VBotTokenLimitRecord) TableName() string { return "vbot_token_limits" }

// CloudSandboxLockRecord is the declarative GORM schema for `cloud_sandbox_locks`.
type CloudSandboxLockRecord struct {
	LockKey      string `gorm:"column:lock_key;type:text;primaryKey"`
	LeaseID      string `gorm:"column:lease_id;type:text;not null"`
	LeaseUntilMs int64  `gorm:"column:lease_until_ms;not null;index:idx_cloud_sandbox_locks_exp"`
}

func (CloudSandboxLockRecord) TableName() string { return "cloud_sandbox_locks" }

// VBotSchemaVersionRecord tracks historical step stamps (`vbot_schema_versions`)
// so databases created prior to GORM declarative migration remain backward-compatible.
type VBotSchemaVersionRecord struct {
	Version   int       `gorm:"column:version;primaryKey;autoIncrement:false"`
	AppliedAt time.Time `gorm:"column:applied_at;not null;default:CURRENT_TIMESTAMP"`
}

func (VBotSchemaVersionRecord) TableName() string { return "vbot_schema_versions" }
