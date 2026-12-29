package db

// PluginDeclarationRecord is the declarative GORM schema for `plugin_declarations`.
//
// One row per vbot-hub plugin package. The declaration is stored as the raw
// JSON document (declaration_json) plus a small set of envelope columns used
// for lookup and change detection. The engine always consumes a whole
// declaration at once, so splitting tools into rows would buy no query power
// while making partial updates possible; the envelope columns are the only
// fields read outside full-document unmarshalling.
type PluginDeclarationRecord struct {
	Slug            string `gorm:"column:slug;type:text;primaryKey"`
	Family          string `gorm:"column:family;type:text;not null;default:''"`
	Format          string `gorm:"column:format;type:text;not null;default:''"`
	DeclarationJSON string `gorm:"column:declaration_json;type:text;not null"`
	SHA256          string `gorm:"column:sha256;type:text;not null;default:''"`
	Source          string `gorm:"column:source;type:text;not null;default:''"`
	Enabled         int    `gorm:"column:enabled;not null;default:1"`
	UpdatedAtMs     int64  `gorm:"column:updated_at_ms;not null"`
}

func (PluginDeclarationRecord) TableName() string { return "plugin_declarations" }
