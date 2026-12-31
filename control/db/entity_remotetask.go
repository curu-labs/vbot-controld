package db

// RemoteTaskEngineRecord stores an administrator-registered remote asynchronous task execution
// engine (e.g. a remote coding/build engine) configured live via /admin without restarting controld.
type RemoteTaskEngineRecord struct {
	EngineID            string `gorm:"column:engine_id;primaryKey;not null"`
	Slug                string `gorm:"column:slug;uniqueIndex;not null"`
	Title               string `gorm:"column:title;not null;default:''"`
	BaseURL             string `gorm:"column:base_url;not null;default:''"`
	ServiceTokenHeader  string `gorm:"column:service_token_header;not null;default:'X-Service-Token'"`
	ServiceTokenCipher  string `gorm:"column:service_token_cipher;not null;default:''"`
	ServiceTokenMask    string `gorm:"column:service_token_mask;not null;default:''"`
	WorkspacesPath      string `gorm:"column:workspaces_path;not null;default:'/v1/workspaces'"`
	WebhookURL          string `gorm:"column:webhook_url;not null;default:''"`
	WebhookSecretCipher string `gorm:"column:webhook_secret_cipher;not null;default:''"`
	WebhookSecretMask   string `gorm:"column:webhook_secret_mask;not null;default:''"`
	WebhookSigHeader    string `gorm:"column:webhook_sig_header;not null;default:'X-VBot-Signature'"`
	WorkspaceCapability string `gorm:"column:workspace_capability;not null;default:'workspace_host'"`
	CodeHostCapability  string `gorm:"column:code_host_capability;not null;default:'code_host'"`
	Enabled             int    `gorm:"column:enabled;not null;default:1"`
	IsDefault           int    `gorm:"column:is_default;not null;default:0"`
	UpdatedAtMs         int64  `gorm:"column:updated_at_ms;not null"`
}

func (RemoteTaskEngineRecord) TableName() string { return "remote_task_engines" }
