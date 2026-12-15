package db

// UserRecord is the declarative GORM schema for `users`.
type UserRecord struct {
	OrgID         string `gorm:"column:org_id;type:text;not null;primaryKey;priority:1;index:idx_users_org_updated,priority:1;index:idx_users_org_email,priority:1"`
	UserID        string `gorm:"column:user_id;type:text;not null;primaryKey;priority:2"`
	Username      string `gorm:"column:username;type:text;not null;default:''"`
	DisplayName   string `gorm:"column:display_name;type:text;not null;default:''"`
	Email         string `gorm:"column:email;type:text;not null;default:'';index:idx_users_org_email,priority:2"`
	Department    string `gorm:"column:department;type:text;not null;default:''"`
	AuthSource    string `gorm:"column:auth_source;type:text;not null;default:''"`
	IsAdmin       int    `gorm:"column:is_admin;not null;default:0"`
	Disabled      int    `gorm:"column:disabled;not null;default:0"`
	CreatedAtMs   int64  `gorm:"column:created_at_ms;not null"`
	UpdatedAtMs   int64  `gorm:"column:updated_at_ms;not null;index:idx_users_org_updated,priority:2,sort:desc"`
	LastLoginAtMs int64  `gorm:"column:last_login_at_ms;not null;default:0"`
}

func (UserRecord) TableName() string { return "users" }

// UserIdentityRecord is the declarative GORM schema for `user_identities`.
type UserIdentityRecord struct {
	Provider         string `gorm:"column:provider;type:text;not null;primaryKey;priority:1"`
	Subject          string `gorm:"column:subject;type:text;not null;primaryKey;priority:2"`
	OrgID            string `gorm:"column:org_id;type:text;not null;index:idx_user_identities_user,priority:1"`
	UserID           string `gorm:"column:user_id;type:text;not null;index:idx_user_identities_user,priority:2"`
	ExternalUsername string `gorm:"column:external_username;type:text;not null;default:''"`
	Email            string `gorm:"column:email;type:text;not null;default:''"`
	Department       string `gorm:"column:department;type:text;not null;default:''"`
	CreatedAtMs      int64  `gorm:"column:created_at_ms;not null"`
	UpdatedAtMs      int64  `gorm:"column:updated_at_ms;not null"`
}

func (UserIdentityRecord) TableName() string { return "user_identities" }

// AuthSessionRecord is the declarative GORM schema for `auth_sessions`.
type AuthSessionRecord struct {
	SessionID    string `gorm:"column:session_id;type:text;primaryKey"`
	OrgID        string `gorm:"column:org_id;type:text;not null;index:idx_auth_sessions_user,priority:1"`
	UserID       string `gorm:"column:user_id;type:text;not null;index:idx_auth_sessions_user,priority:2"`
	AuthMethod   string `gorm:"column:auth_method;type:text;not null;default:''"`
	RefreshHash  string `gorm:"column:refresh_hash;type:text;not null;uniqueIndex:idx_auth_sessions_refresh_hash"`
	UserAgent    string `gorm:"column:user_agent;type:text;not null;default:''"`
	CreatedAtMs  int64  `gorm:"column:created_at_ms;not null"`
	LastUsedAtMs int64  `gorm:"column:last_used_at_ms;not null"`
	ExpiresAtMs  int64  `gorm:"column:expires_at_ms;not null;index:idx_auth_sessions_exp"`
	RevokedAtMs  int64  `gorm:"column:revoked_at_ms;not null;default:0;index:idx_auth_sessions_user,priority:3"`
}

func (AuthSessionRecord) TableName() string { return "auth_sessions" }

// OIDCAuthStateRecord is the declarative GORM schema for `oidc_auth_states`.
type OIDCAuthStateRecord struct {
	StateID      string `gorm:"column:state_id;type:text;primaryKey"`
	CodeVerifier string `gorm:"column:code_verifier;type:text;not null;default:''"`
	ReturnOrigin string `gorm:"column:return_origin;type:text;not null;default:''"`
	RedirectURI  string `gorm:"column:redirect_uri;type:text;not null;default:''"`
	ExpiresAtMs  int64  `gorm:"column:expires_at_ms;not null;index:idx_oidc_auth_states_exp"`
	ConsumedAtMs int64  `gorm:"column:consumed_at_ms;not null;default:0"`
}

func (OIDCAuthStateRecord) TableName() string { return "oidc_auth_states" }

// OIDCConsumedStateRecord is the declarative GORM schema for `oidc_consumed_states`.
type OIDCConsumedStateRecord struct {
	Nonce       string `gorm:"column:nonce;type:text;primaryKey"`
	ExpiresAtMs int64  `gorm:"column:expires_at_ms;not null"`
}

func (OIDCConsumedStateRecord) TableName() string { return "oidc_consumed_states" }

// LocalAccountRecord is the declarative GORM schema for `local_accounts`.
type LocalAccountRecord struct {
	OrgID         string `gorm:"column:org_id;type:text;not null;primaryKey;priority:1"`
	UsernameLower string `gorm:"column:username_lower;type:text;not null;primaryKey;priority:2"`
	Username      string `gorm:"column:username;type:text;not null"`
	PassHash      string `gorm:"column:pass_hash;type:text;not null"`
	CreatedAtMs   int64  `gorm:"column:created_at_ms;not null"`
	UpdatedAtMs   int64  `gorm:"column:updated_at_ms;not null"`
}

func (LocalAccountRecord) TableName() string { return "local_accounts" }

// UserAdminControlRecord is the declarative GORM schema for `user_admin_controls`.
type UserAdminControlRecord struct {
	OrgID       string `gorm:"column:org_id;type:text;not null;primaryKey;priority:1"`
	UserID      string `gorm:"column:user_id;type:text;not null;primaryKey;priority:2"`
	Disabled    int    `gorm:"column:disabled;not null;default:0"`
	IsAdmin     int    `gorm:"column:is_admin;not null;default:0"`
	UpdatedAtMs int64  `gorm:"column:updated_at_ms;not null"`
}

func (UserAdminControlRecord) TableName() string { return "user_admin_controls" }
