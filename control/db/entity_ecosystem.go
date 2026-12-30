package db

// AppConnectionRecord is the declarative GORM schema for `app_connections`.
type AppConnectionRecord struct {
	ConnectionID            string `gorm:"column:connection_id;type:text;primaryKey"`
	UserID                  string `gorm:"column:user_id;type:text;not null;index:idx_app_conns_owner"`
	Name                    string `gorm:"column:name;type:text;not null"`
	Slug                    string `gorm:"column:slug;type:text;not null"`
	Kind                    string `gorm:"column:kind;type:text;not null"`
	EndpointURL             string `gorm:"column:endpoint_url;type:text;not null"`
	AuthHeader              string `gorm:"column:auth_header;type:text;not null;default:''"`
	AuthPrefix              string `gorm:"column:auth_prefix;type:text;not null;default:''"`
	HeadersJSON             string `gorm:"column:headers_json;type:text;not null;default:''"`
	SecretCipher            string `gorm:"column:secret_cipher;type:text;not null;default:''"`
	SecretMask              string `gorm:"column:secret_mask;type:text;not null;default:''"`
	RefreshTokenCipher      string `gorm:"column:refresh_token_cipher;type:text;not null;default:''"`
	TokenExpiresAtMs        int64  `gorm:"column:token_expires_at_ms;not null;default:0"`
	OAuthTokenURL           string `gorm:"column:oauth_token_url;type:text;not null;default:''"`
	OAuthTokenBody          string `gorm:"column:oauth_token_body;type:text;not null;default:''"`
	OAuthClientID           string `gorm:"column:oauth_client_id;type:text;not null;default:''"`
	OAuthClientSecretCipher string `gorm:"column:oauth_client_secret_cipher;type:text;not null;default:''"`
	Status                  string `gorm:"column:status;type:text;not null;default:''"`
	CreatedAtMs             int64  `gorm:"column:created_at_ms;not null"`
	UpdatedAtMs             int64  `gorm:"column:updated_at_ms;not null"`
}

func (AppConnectionRecord) TableName() string { return "app_connections" }

// BotAppGrantRecord is the declarative GORM schema for `bot_app_grants`.
type BotAppGrantRecord struct {
	BotID         string `gorm:"column:bot_id;type:text;not null;primaryKey;priority:1"`
	ConnectionID  string `gorm:"column:connection_id;type:text;not null;primaryKey;priority:2"`
	UserID        string `gorm:"column:user_id;type:text;not null"`
	Enabled       int    `gorm:"column:enabled;not null;default:0"`
	ToolPermsJSON string `gorm:"column:tool_perms_json;type:text;not null;default:''"`
	UpdatedAtMs   int64  `gorm:"column:updated_at_ms;not null"`
}

func (BotAppGrantRecord) TableName() string { return "bot_app_grants" }

// AppCatalogRecord is the declarative GORM schema for `app_catalog`.
type AppCatalogRecord struct {
	AppID                   string `gorm:"column:app_id;type:text;primaryKey"`
	Slug                    string `gorm:"column:slug;type:text;not null;uniqueIndex:idx_app_catalog_slug"`
	Title                   string `gorm:"column:title;type:text;not null"`
	Icon                    string `gorm:"column:icon;type:text;not null;default:''"`
	Description             string `gorm:"column:description;type:text;not null;default:''"`
	Kind                    string `gorm:"column:kind;type:text;not null;default:''"`
	AuthType                string `gorm:"column:auth_type;type:text;not null;default:''"`
	EndpointURL             string `gorm:"column:endpoint_url;type:text;not null"`
	TokenHeader             string `gorm:"column:token_header;type:text;not null;default:''"`
	TokenPrefix             string `gorm:"column:token_prefix;type:text;not null;default:''"`
	HeadersJSON             string `gorm:"column:headers_json;type:text;not null;default:''"`
	TokenHint               string `gorm:"column:token_hint;type:text;not null;default:''"`
	TokenCreateURL          string `gorm:"column:token_create_url;type:text;not null;default:''"`
	OAuthAuthorizeURL       string `gorm:"column:oauth_authorize_url;type:text;not null;default:''"`
	OAuthTokenURL           string `gorm:"column:oauth_token_url;type:text;not null;default:''"`
	OAuthAuthorizePath      string `gorm:"column:oauth_authorize_path;type:text;not null;default:''"`
	OAuthTokenPath          string `gorm:"column:oauth_token_path;type:text;not null;default:''"`
	OAuthTokenBody          string `gorm:"column:oauth_token_body;type:text;not null;default:''"`
	OAuthScopes             string `gorm:"column:oauth_scopes;type:text;not null;default:''"`
	OAuthClientID           string `gorm:"column:oauth_client_id;type:text;not null;default:''"`
	OAuthClientSecretCipher string `gorm:"column:oauth_client_secret_cipher;type:text;not null;default:''"`
	Source                  string `gorm:"column:source;type:text;not null;default:''"`
	Enabled                 int    `gorm:"column:enabled;not null;default:0"`
	UpdatedAtMs             int64  `gorm:"column:updated_at_ms;not null"`
}

func (AppCatalogRecord) TableName() string { return "app_catalog" }

// OAuthStateTicketRecord is the declarative GORM schema for `oauth_state_tickets`.
type OAuthStateTicketRecord struct {
	State              string `gorm:"column:state;type:text;primaryKey"`
	UserID             string `gorm:"column:user_id;type:text;not null"`
	AppSlug            string `gorm:"column:app_slug;type:text;not null"`
	ClientID           string `gorm:"column:client_id;type:text;not null"`
	ClientSecretCipher string `gorm:"column:client_secret_cipher;type:text;not null;default:''"`
	CodeVerifierCipher string `gorm:"column:code_verifier_cipher;type:text;not null;default:''"`
	TokenURL           string `gorm:"column:token_url;type:text;not null;default:''"`
	TokenBody          string `gorm:"column:token_body;type:text;not null;default:''"`
	EndpointURL        string `gorm:"column:endpoint_url;type:text;not null;default:''"`
	ResourceURL        string `gorm:"column:resource_url;type:text;not null;default:''"`
	BotID              string `gorm:"column:bot_id;type:text;not null;default:''"`
	RedirectURI        string `gorm:"column:redirect_uri;type:text;not null;default:''"`
	ReturnOrigin       string `gorm:"column:return_origin;type:text;not null;default:''"`
	ExpiresAtMs        int64  `gorm:"column:expires_at_ms;not null;index:idx_oauth_state_tickets_exp"`
}

func (OAuthStateTicketRecord) TableName() string { return "oauth_state_tickets" }

// OAuthDynamicClientRecord caches RFC 7591 Dynamic Client Registration (DCR) credentials
// per (endpoint_url, redirect_uri) in SQL so all control-plane replicas share them.
type OAuthDynamicClientRecord struct {
	EndpointURL             string `gorm:"column:endpoint_url;type:text;not null;primaryKey;priority:1"`
	RedirectURI             string `gorm:"column:redirect_uri;type:text;not null;primaryKey;priority:2"`
	ResourceURL             string `gorm:"column:resource_url;type:text;not null;default:''"`
	AuthorizationEndpoint   string `gorm:"column:authorization_endpoint;type:text;not null;default:''"`
	TokenEndpoint           string `gorm:"column:token_endpoint;type:text;not null;default:''"`
	RegistrationEndpoint    string `gorm:"column:registration_endpoint;type:text;not null;default:''"`
	ClientID                string `gorm:"column:client_id;type:text;not null;default:''"`
	ClientSecretCipher      string `gorm:"column:client_secret_cipher;type:text;not null;default:''"`
	Scopes                  string `gorm:"column:scopes;type:text;not null;default:''"`
	TokenEndpointAuthMethod string `gorm:"column:token_endpoint_auth_method;type:text;not null;default:''"`
	UpdatedAtMs             int64  `gorm:"column:updated_at_ms;not null;default:0"`
}

func (OAuthDynamicClientRecord) TableName() string { return "oauth_dynamic_clients" }

// OAuthDeviceFlowRecord is the declarative GORM schema for `oauth_device_flows`.
type OAuthDeviceFlowRecord struct {
	UserID          string `gorm:"column:user_id;type:text;not null;primaryKey;priority:1"`
	AppSlug         string `gorm:"column:app_slug;type:text;not null;primaryKey;priority:2"`
	RunID           string `gorm:"column:run_id;type:text;not null"`
	State           string `gorm:"column:state;type:text;not null"`
	UserCode        string `gorm:"column:user_code;type:text;not null;default:''"`
	VerificationURI string `gorm:"column:verification_uri;type:text;not null;default:''"`
	ExpiresAtMs     int64  `gorm:"column:expires_at_ms;not null;default:0"`
	ConnectionID    string `gorm:"column:connection_id;type:text;not null;default:''"`
	ErrorMsg        string `gorm:"column:error_msg;type:text;not null;default:''"`
	UpdatedAtMs     int64  `gorm:"column:updated_at_ms;not null"`
}

func (OAuthDeviceFlowRecord) TableName() string { return "oauth_device_flows" }

// MCPSessionRecord is the declarative GORM schema for `mcp_sessions`.
type MCPSessionRecord struct {
	ConnectionID string `gorm:"column:connection_id;type:text;primaryKey"`
	EndpointURL  string `gorm:"column:endpoint_url;type:text;not null"`
	SessionID    string `gorm:"column:session_id;type:text;not null;default:''"`
	ToolsJSON    string `gorm:"column:tools_json;type:text;not null;default:''"`
	CachedAtMs   int64  `gorm:"column:cached_at_ms;not null;default:0"`
	UpdatedAtMs  int64  `gorm:"column:updated_at_ms;not null;default:0"`
}

func (MCPSessionRecord) TableName() string { return "mcp_sessions" }

// CursorSessionRecord is the declarative GORM schema for `cursor_sessions`.
type CursorSessionRecord struct {
	UserID        string `gorm:"column:user_id;type:text;primaryKey"`
	AccessCipher  string `gorm:"column:access_cipher;type:text;not null"`
	RefreshCipher string `gorm:"column:refresh_cipher;type:text;not null;default:''"`
	UpdatedAtMs   int64  `gorm:"column:updated_at_ms;not null"`
}

func (CursorSessionRecord) TableName() string { return "cursor_sessions" }

// CursorPendingLoginRecord is the declarative GORM schema for `cursor_pending_logins`.
type CursorPendingLoginRecord struct {
	UserID         string `gorm:"column:user_id;type:text;primaryKey"`
	LoginUUID      string `gorm:"column:login_uuid;type:text;not null"`
	VerifierCipher string `gorm:"column:verifier_cipher;type:text;not null"`
	LoginURL       string `gorm:"column:login_url;type:text;not null"`
	StartedAtMs    int64  `gorm:"column:started_at_ms;not null"`
	LastError      string `gorm:"column:last_error;type:text;not null;default:''"`
}

func (CursorPendingLoginRecord) TableName() string { return "cursor_pending_logins" }

// UserLLMConfigRecord is the declarative GORM schema for `user_llm_configs`.
type UserLLMConfigRecord struct {
	UserID        string `gorm:"column:user_id;type:text;primaryKey"`
	ProviderKind  string `gorm:"column:provider_kind;type:text;not null;default:''"`
	BaseURL       string `gorm:"column:base_url;type:text;not null;default:''"`
	APIKeyCipher  string `gorm:"column:api_key_cipher;type:text;not null;default:''"`
	KeyMask       string `gorm:"column:key_mask;type:text;not null;default:''"`
	DefaultModel  string `gorm:"column:default_model;type:text;not null;default:''"`
	Enabled       int    `gorm:"column:enabled;not null;default:0"`
	ContextWindow int    `gorm:"column:context_window;not null;default:0"`
	UpdatedAtMs   int64  `gorm:"column:updated_at_ms;not null"`
}

func (UserLLMConfigRecord) TableName() string { return "user_llm_configs" }

// UserDeviceRecord is the declarative GORM schema for `user_devices`.
type UserDeviceRecord struct {
	UserID       string `gorm:"column:user_id;type:text;not null;primaryKey;priority:1"`
	RunnerID     string `gorm:"column:runner_id;type:text;not null;primaryKey;priority:2"`
	Hostname     string `gorm:"column:hostname;type:text;not null"`
	OS           string `gorm:"column:os;type:text;not null"`
	Arch         string `gorm:"column:arch;type:text;not null"`
	Name         string `gorm:"column:name;type:text;not null;default:''"`
	WorkspaceKey string `gorm:"column:workspace_key;type:text;not null"`
	GrantMode    string `gorm:"column:grant_mode;type:text;not null;default:'ask';check:chk_user_devices_grant_mode,grant_mode IN ('never','ask','edit','all')"`
	Revision     string `gorm:"column:revision;type:text;not null"`
	LastSeenMs   int64  `gorm:"column:last_seen_ms;not null"`
}

func (UserDeviceRecord) TableName() string { return "user_devices" }

// DeviceRuleRecord is the declarative GORM schema for `device_rules`.
type DeviceRuleRecord struct {
	UserID   string `gorm:"column:user_id;type:text;not null;primaryKey;priority:1"`
	RunnerID string `gorm:"column:runner_id;type:text;not null;primaryKey;priority:2"`
	Rule     string `gorm:"column:rule;type:text;not null;primaryKey;priority:3"`
}

func (DeviceRuleRecord) TableName() string { return "device_rules" }

// DesktopTakeoverRecord is the declarative GORM schema for `desktop_takeovers`.
type DesktopTakeoverRecord struct {
	BotID        string `gorm:"column:bot_id;type:text;primaryKey"`
	ConnID       string `gorm:"column:conn_id;type:text;not null"`
	SessionID    string `gorm:"column:session_id;type:text;not null;default:''"`
	TargetURL    string `gorm:"column:target_url;type:text;not null;default:''"`
	Active       int    `gorm:"column:active;not null;default:0"`
	TakenAtMs    int64  `gorm:"column:taken_at_ms;not null"`
	LastTouchMs  int64  `gorm:"column:last_touch_ms;not null"`
	LeaseUntilMs int64  `gorm:"column:lease_until_ms;not null"`
}

func (DesktopTakeoverRecord) TableName() string { return "desktop_takeovers" }
