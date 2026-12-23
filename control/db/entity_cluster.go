package db

// FeishuConfigRecord is the declarative GORM schema for `feishu_configs`.
type FeishuConfigRecord struct {
	OrgID             string `gorm:"column:org_id;type:text;not null;primaryKey;priority:1"`
	UserID            string `gorm:"column:user_id;type:text;not null;primaryKey;priority:2"`
	AppID             string `gorm:"column:app_id;type:text;not null"`
	AppSecretCipher   string `gorm:"column:app_secret_cipher;type:text;not null;default:''"`
	SecretMask        string `gorm:"column:secret_mask;type:text;not null;default:''"`
	VerificationToken string `gorm:"column:verification_token;type:text;not null;default:''"`
	APIBaseURL        string `gorm:"column:api_base_url;type:text;not null;default:'https://open.feishu.cn'"`
	BoundOpenID       string `gorm:"column:bound_open_id;type:text;not null;default:''"`
	AwayMode          int    `gorm:"column:away_mode;not null;default:0"`
	PushEnabled       int    `gorm:"column:push_enabled;not null;default:1"`
	PushDelaySec      int    `gorm:"column:push_delay_sec;not null;default:180"`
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

// PlatformSettingRecord is the declarative GORM schema for `platform_settings`.
type PlatformSettingRecord struct {
	OrgID           string `gorm:"column:org_id;type:text;primaryKey"`
	MaxTPMPerOrg    int    `gorm:"column:max_tpm_per_org;not null;default:0"`
	MaxTPMPerUser   int    `gorm:"column:max_tpm_per_user;not null;default:0"`
	MaxTurnsPerUser int    `gorm:"column:max_turns_per_user;not null;default:5"`
	AllowPrivateMCP int    `gorm:"column:allow_private_mcp;not null;default:0"`
	UpdatedBy       string `gorm:"column:updated_by;type:text;not null;default:''"`
	UpdatedAtMs     int64  `gorm:"column:updated_at_ms;not null;default:0"`
	// vbot-hub 远程同步设置（docs/design/hub-remote-sync.md §6）。操作人和时间与上面的限流设置分开记录，
	// 免得只改过 hub 设置的管理员被显示成"限流设置的最后修改人"。
	HubRepo            string `gorm:"column:hub_repo;type:text;not null;default:''"`
	HubRef             string `gorm:"column:hub_ref;type:text;not null;default:''"`
	HubPollIntervalSec int    `gorm:"column:hub_poll_interval_sec;not null;default:0"`
	HubTokenCipher     string `gorm:"column:hub_token_cipher;type:text;not null;default:''"`
	HubUpdatedBy       string `gorm:"column:hub_updated_by;type:text;not null;default:''"`
	HubUpdatedAtMs     int64  `gorm:"column:hub_updated_at_ms;not null;default:0"`
}

func (PlatformSettingRecord) TableName() string { return "platform_settings" }

// AdminAuditLogRecord is the declarative GORM schema for `admin_audit_logs`.
type AdminAuditLogRecord struct {
	ID          string `gorm:"column:id;type:text;primaryKey"`
	OrgID       string `gorm:"column:org_id;type:text;not null;index:idx_admin_audit_org_time,priority:1"`
	ActorUserID string `gorm:"column:actor_user_id;type:text;not null;default:''"`
	Action      string `gorm:"column:action;type:text;not null"`
	TargetType  string `gorm:"column:target_type;type:text;not null;default:''"`
	TargetID    string `gorm:"column:target_id;type:text;not null;default:''"`
	DetailJSON  string `gorm:"column:detail_json;type:text;not null;default:'{}'"`
	CreatedAtMs int64  `gorm:"column:created_at_ms;not null;index:idx_admin_audit_org_time,priority:2,sort:desc"`
}

func (AdminAuditLogRecord) TableName() string { return "admin_audit_logs" }
