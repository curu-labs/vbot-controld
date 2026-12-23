package db

import (
	"context"
	"database/sql"
	"errors"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SQLMetadataStore implements `model.MetadataStore` backed by GORM (`postgres` and `sqlite` dialects).
type SQLMetadataStore struct {
	gdb     *gorm.DB
	dialect Dialect
}

var (
	_ model.MetadataStore     = (*SQLMetadataStore)(nil)
	_ model.DistributedLocker = (*SQLMetadataStore)(nil)
)

// Open opens a standalone GORM-backed `SQLMetadataStore` by auto-detecting PostgreSQL vs SQLite from `cfg.DSN`
// and running declarative schema migration unless `cfg.SkipAutoMigrate` is set.
func Open(ctx context.Context, cfg Config) (*SQLMetadataStore, error) {
	gdb, dialect, err := OpenDialector(cfg)
	if err != nil {
		return nil, err
	}
	if !cfg.SkipAutoMigrate {
		if err := Migrate(ctx, gdb); err != nil {
			if rawDB, derr := gdb.DB(); derr == nil {
				_ = rawDB.Close()
			}
			return nil, err
		}
	}
	return &SQLMetadataStore{gdb: gdb, dialect: dialect}, nil
}

// NewFromGORM constructs a `SQLMetadataStore` from a pre-configured `*gorm.DB` and runs `Migrate`.
func NewFromGORM(ctx context.Context, gdb *gorm.DB) (*SQLMetadataStore, error) {
	if gdb == nil {
		return nil, errors.New("nil gorm.DB")
	}
	if err := Migrate(ctx, gdb); err != nil {
		return nil, err
	}
	return &SQLMetadataStore{
		gdb:     gdb,
		dialect: Dialect(gdb.Dialector.Name()),
	}, nil
}

// NewSQLMetadataStore wraps an existing `*sql.DB` pool (`postgres` or `sqlite`) in GORM
// and automatically migrates all `SandboxRecord` columns and indexes.
func NewSQLMetadataStore(rawDB *sql.DB, isPostgres bool) (*SQLMetadataStore, error) {
	gdb, dialect, err := WrapSQLDB(rawDB, isPostgres)
	if err != nil {
		return nil, err
	}
	if err := Migrate(context.Background(), gdb); err != nil {
		return nil, err
	}
	return &SQLMetadataStore{gdb: gdb, dialect: dialect}, nil
}

// GORM returns the underlying `*gorm.DB` handle.
func (s *SQLMetadataStore) GORM() *gorm.DB {
	return s.gdb
}

// Dialect returns the active SQL dialect (`postgres` or `sqlite`).
func (s *SQLMetadataStore) Dialect() Dialect {
	return s.dialect
}

func (s *SQLMetadataStore) SaveSandbox(ctx context.Context, inst model.SandboxInstance) error {
	rec := toRecord(inst)
	return s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "sandbox_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"image",
				"status",
				"persistent",
				"workspace_dir",
				"token_id",
				"last_active_ms",
				"expires_at_ms",
			}),
		}).
		Create(&rec).Error
}

func (s *SQLMetadataStore) GetSandbox(ctx context.Context, sandboxID string) (model.SandboxInstance, bool, error) {
	var rec SandboxRecord
	err := s.gdb.WithContext(ctx).
		Where("sandbox_id = ?", sandboxID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return model.SandboxInstance{}, false, nil
	}
	if err != nil {
		return model.SandboxInstance{}, false, err
	}
	return rec.toDomain(), true, nil
}

func (s *SQLMetadataStore) ListSandboxesForUser(ctx context.Context, orgID, userID string) ([]model.SandboxInstance, error) {
	var recs []SandboxRecord
	err := s.gdb.WithContext(ctx).
		Where("org_id = ? AND owner_user_id = ? AND status <> ?", orgID, userID, string(model.StatusTerminated)).
		Order("persistent DESC, created_at_ms DESC").
		Find(&recs).Error
	if err != nil {
		return nil, err
	}
	out := make([]model.SandboxInstance, len(recs))
	for i := range recs {
		out[i] = recs[i].toDomain()
	}
	return out, nil
}

func (s *SQLMetadataStore) ListSandboxesForOrg(ctx context.Context, orgID string) ([]model.SandboxInstance, error) {
	var recs []SandboxRecord
	q := s.gdb.WithContext(ctx).Where("status <> ?", string(model.StatusTerminated))
	if orgID != "" {
		q = q.Where("org_id = ?", orgID)
	}
	if err := q.Order("persistent DESC, last_active_ms DESC, created_at_ms DESC").Find(&recs).Error; err != nil {
		return nil, err
	}
	out := make([]model.SandboxInstance, len(recs))
	for i := range recs {
		out[i] = recs[i].toDomain()
	}
	return out, nil
}

func (s *SQLMetadataStore) TouchSandbox(ctx context.Context, sandboxID string, lastActiveMs, expiresAtMs int64) error {
	return s.gdb.WithContext(ctx).
		Model(&SandboxRecord{}).
		Where("sandbox_id = ?", sandboxID).
		Updates(map[string]any{
			"last_active_ms": lastActiveMs,
			"expires_at_ms":  expiresAtMs,
		}).Error
}

func (s *SQLMetadataStore) DeleteSandbox(ctx context.Context, sandboxID string) error {
	return s.gdb.WithContext(ctx).
		Where("sandbox_id = ?", sandboxID).
		Delete(&SandboxRecord{}).Error
}

func (s *SQLMetadataStore) TryAcquireLock(ctx context.Context, key, leaseID string, nowMs, ttlMs int64) (bool, error) {
	if ttlMs <= 0 {
		ttlMs = 60_000
	}
	rec := SandboxLockRecord{
		LockKey:      key,
		LeaseID:      leaseID,
		LeaseUntilMs: nowMs + ttlMs,
	}
	res := s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "lock_key"}},
			DoUpdates: clause.Assignments(map[string]any{
				"lease_id":       rec.LeaseID,
				"lease_until_ms": rec.LeaseUntilMs,
			}),
			Where: clause.Where{
				Exprs: []clause.Expression{
					clause.Expr{SQL: "cloud_sandbox_locks.lease_until_ms <= ?", Vars: []any{nowMs}},
				},
			},
		}).
		Create(&rec)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

func (s *SQLMetadataStore) ReleaseLock(ctx context.Context, key, leaseID string) error {
	return s.gdb.WithContext(ctx).
		Where("lock_key = ? AND lease_id = ?", key, leaseID).
		Delete(&SandboxLockRecord{}).Error
}

func (s *SQLMetadataStore) TakeExpiredSandboxes(ctx context.Context, nowMs int64) ([]string, error) {
	var deleted []SandboxRecord
	err := s.gdb.WithContext(ctx).
		Clauses(clause.Returning{Columns: []clause.Column{{Name: "sandbox_id"}}}).
		Where("expires_at_ms <= ? AND persistent = ?", nowMs, false).
		Delete(&deleted).Error
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(deleted))
	for i := range deleted {
		ids[i] = deleted[i].SandboxID
	}
	return ids, nil
}

func (s *SQLMetadataStore) ListExpiredPersistentSandboxes(ctx context.Context, nowMs int64) ([]model.SandboxInstance, error) {
	var recs []SandboxRecord
	err := s.gdb.WithContext(ctx).
		Where("persistent = ? AND status = ? AND expires_at_ms <= ?", true, string(model.StatusReady), nowMs).
		Find(&recs).Error
	if err != nil {
		return nil, err
	}
	out := make([]model.SandboxInstance, len(recs))
	for i := range recs {
		out[i] = recs[i].toDomain()
	}
	return out, nil
}

func (s *SQLMetadataStore) ListOutdatedPersistentSandboxes(ctx context.Context, desiredImage string) ([]model.SandboxInstance, error) {
	var recs []SandboxRecord
	err := s.gdb.WithContext(ctx).
		Where("persistent = ? AND status = ? AND image <> ?", true, string(model.StatusReady), desiredImage).
		Order("last_active_ms ASC").
		Find(&recs).Error
	if err != nil {
		return nil, err
	}
	out := make([]model.SandboxInstance, len(recs))
	for i := range recs {
		out[i] = recs[i].toDomain()
	}
	return out, nil
}
