package db

// ChannelAdapterRecord stores an administrator-registered external messaging channel adapter
// (e.g. Feishu, WeCom, DingTalk, Slack) that implements the VBot Channel Gateway HTTP+HMAC protocol.
// Adapters are managed live via /admin without restarting controld.
type ChannelAdapterRecord struct {
	ChannelID        string `gorm:"column:channel_id;primaryKey;not null"`
	Title            string `gorm:"column:title;not null;default:''"`
	Description      string `gorm:"column:description;not null;default:''"`
	EndpointURL      string `gorm:"column:endpoint_url;not null;default:''"`
	AuthSecretCipher string `gorm:"column:auth_secret_cipher;not null;default:''"`
	SecretMask       string `gorm:"column:secret_mask;not null;default:''"`
	CapabilitiesJSON string `gorm:"column:capabilities_json;not null;default:'[]'"`
	Enabled          int    `gorm:"column:enabled;not null;default:1"`
	UpdatedAtMs      int64  `gorm:"column:updated_at_ms;not null"`
}

func (ChannelAdapterRecord) TableName() string { return "channel_adapters" }

// ChannelBindingRecord stores per-user channel binding, away-mode, delayed push policy,
// structured activity timestamps (replacing text-prefix sniffing), and opaque non-secret
// adapter status metadata.
type ChannelBindingRecord struct {
	UserID          string `gorm:"column:user_id;primaryKey;not null"`
	ChannelID       string `gorm:"column:channel_id;primaryKey;not null;index:idx_channel_bindings_ext,priority:1"`
	InstallID       string `gorm:"column:install_id;not null;default:'';index:idx_channel_bindings_ext,priority:2"`
	ExternalUserID  string `gorm:"column:external_user_id;not null;default:'';index:idx_channel_bindings_ext,priority:3"`
	Configured      int    `gorm:"column:configured;not null;default:0"`
	AwayMode        int    `gorm:"column:away_mode;not null;default:0"`
	PushEnabled     int    `gorm:"column:push_enabled;not null;default:1"`
	PushDelaySec    int    `gorm:"column:push_delay_sec;not null;default:180"`
	LastInboundAtMs int64  `gorm:"column:last_inbound_at_ms;not null;default:0"`
	LastDesktopAtMs int64  `gorm:"column:last_desktop_at_ms;not null;default:0"`
	ConfigMetaJSON  string `gorm:"column:config_meta_json;not null;default:'{}'"`
	UpdatedAtMs     int64  `gorm:"column:updated_at_ms;not null"`
}

func (ChannelBindingRecord) TableName() string { return "channel_bindings" }

// ChannelBindCodeRecord stores single-use, time-bounded pairing codes shared across pods.
type ChannelBindCodeRecord struct {
	Code        string `gorm:"column:code;primaryKey;not null"`
	ChannelID   string `gorm:"column:channel_id;not null;index:idx_channel_bind_codes_ch"`
	UserID      string `gorm:"column:user_id;not null"`
	ExpiresAtMs int64  `gorm:"column:expires_at_ms;not null"`
}

func (ChannelBindCodeRecord) TableName() string { return "channel_bind_codes" }

// ChannelInboundEventRecord deduplicates inbound adapter events by composite key
// (channel_id, install_id, external_event_id) and tracks delivery status so storage or
// delivery failures remain safely retryable instead of silently dropping messages.
type ChannelInboundEventRecord struct {
	ChannelID       string `gorm:"column:channel_id;primaryKey;not null"`
	InstallID       string `gorm:"column:install_id;primaryKey;not null"`
	ExternalEventID string `gorm:"column:external_event_id;primaryKey;not null"`
	Status          string `gorm:"column:status;not null;default:'received'"`
	UserID          string `gorm:"column:user_id;not null;default:''"`
	SessionID       string `gorm:"column:session_id;not null;default:''"`
	CreatedAtMs     int64  `gorm:"column:created_at_ms;not null;index:idx_channel_inbound_created"`
}

func (ChannelInboundEventRecord) TableName() string { return "channel_inbound_events" }

// ChannelActionDeliveryRecord tracks per-channel push state of pending approvals, questions,
// and takeovers across replicas so delayed push claims once and resolution closes cards cleanly.
type ChannelActionDeliveryRecord struct {
	ActionID          string `gorm:"column:action_id;primaryKey;not null"`
	ChannelID         string `gorm:"column:channel_id;primaryKey;not null"`
	UserID            string `gorm:"column:user_id;not null;index:idx_channel_action_user"`
	SessionID         string `gorm:"column:session_id;not null"`
	ExternalMessageID string `gorm:"column:external_message_id;not null;default:''"`
	Status            string `gorm:"column:status;not null;default:'claiming'"`
	CreatedAtMs       int64  `gorm:"column:created_at_ms;not null"`
	UpdatedAtMs       int64  `gorm:"column:updated_at_ms;not null"`
}

func (ChannelActionDeliveryRecord) TableName() string { return "channel_action_deliveries" }
