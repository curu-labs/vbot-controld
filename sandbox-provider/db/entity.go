package db

import "github.com/curu-labs/vbot-controld/sandbox-provider/model"

// SandboxRecord is the declarative GORM schema for the `cloud_sandboxes` table.
//
// Schema Evolution Guide (new-api style):
//   - Adding a new column or index: add the struct field with an explicit `gorm:"..."` tag
//     (always specify `not null;default:...` or nullable semantics for rolling-upgrade safety).
//     `Migrate()` will automatically issue `ALTER TABLE ... ADD COLUMN` / `CREATE INDEX` on both
//     PostgreSQL and SQLite at startup.
//   - Renaming a column, changing column types, or backfilling data: register an idempotent step
//     in `preMigrateHooks` / `postMigrateHooks` inside `migrate.go` using `gdb.Migrator()`.
type SandboxRecord struct {
	SandboxID    string `gorm:"column:sandbox_id;type:varchar(128);primaryKey"`
	OrgID        string `gorm:"column:org_id;type:varchar(128);not null;index:idx_cloud_sandboxes_owner,priority:1"`
	OwnerUserID  string `gorm:"column:owner_user_id;type:varchar(128);not null;index:idx_cloud_sandboxes_owner,priority:2"`
	Username     string `gorm:"column:username;type:varchar(128);not null;default:''"`
	Driver       string `gorm:"column:driver;type:varchar(64);not null"`
	Image        string `gorm:"column:image;type:varchar(512);not null;default:''"`
	Status       string `gorm:"column:status;type:varchar(32);not null;index:idx_cloud_sandboxes_reap,priority:2"`
	Persistent   bool   `gorm:"column:persistent;not null;default:false;index:idx_cloud_sandboxes_reap,priority:1"`
	RepoURL      string `gorm:"column:repo_url;type:text;not null;default:''"`
	GitBranch    string `gorm:"column:git_branch;type:varchar(255);not null;default:''"`
	WorkspaceDir string `gorm:"column:workspace_dir;type:text;not null;default:'/workspace'"`
	TokenID      string `gorm:"column:token_id;type:varchar(128);not null;default:''"`
	CreatedAtMs  int64  `gorm:"column:created_at_ms;not null"`
	LastActiveMs int64  `gorm:"column:last_active_ms;not null"`
	ExpiresAtMs  int64  `gorm:"column:expires_at_ms;not null;index:idx_cloud_sandboxes_reap,priority:3"`
}

func (SandboxRecord) TableName() string {
	return "cloud_sandboxes"
}

// SandboxLockRecord is the declarative GORM schema for `cloud_sandbox_locks`
// used for cross-replica lifecycle coordination.
type SandboxLockRecord struct {
	LockKey      string `gorm:"column:lock_key;type:varchar(255);primaryKey"`
	LeaseID      string `gorm:"column:lease_id;type:varchar(128);not null"`
	LeaseUntilMs int64  `gorm:"column:lease_until_ms;not null;index:idx_cloud_sandbox_locks_exp"`
}

func (SandboxLockRecord) TableName() string {
	return "cloud_sandbox_locks"
}

func toRecord(inst model.SandboxInstance) SandboxRecord {
	ws := inst.WorkspaceDir
	if ws == "" {
		ws = "/workspace"
	}
	return SandboxRecord{
		SandboxID:    inst.SandboxID,
		OrgID:        inst.OrgID,
		OwnerUserID:  inst.OwnerUserID,
		Username:     inst.Username,
		Driver:       inst.Driver,
		Image:        inst.Image,
		Status:       string(inst.Status),
		Persistent:   inst.Persistent,
		RepoURL:      inst.RepoURL,
		GitBranch:    inst.GitBranch,
		WorkspaceDir: ws,
		TokenID:      inst.TokenID,
		CreatedAtMs:  inst.CreatedAtMs,
		LastActiveMs: inst.LastActiveMs,
		ExpiresAtMs:  inst.ExpiresAtMs,
	}
}

func (r SandboxRecord) toDomain() model.SandboxInstance {
	return model.SandboxInstance{
		SandboxID:    r.SandboxID,
		OrgID:        r.OrgID,
		OwnerUserID:  r.OwnerUserID,
		Username:     r.Username,
		Driver:       r.Driver,
		Image:        r.Image,
		Status:       model.SandboxStatus(r.Status),
		Persistent:   r.Persistent,
		RepoURL:      r.RepoURL,
		GitBranch:    r.GitBranch,
		WorkspaceDir: r.WorkspaceDir,
		TokenID:      r.TokenID,
		CreatedAtMs:  r.CreatedAtMs,
		LastActiveMs: r.LastActiveMs,
		ExpiresAtMs:  r.ExpiresAtMs,
	}
}
