package sandboxprovider

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
)

// MetadataStore persists Cloud Sandbox VM ownership and lifecycle state across pods and restarts.
type MetadataStore interface {
	SaveSandbox(ctx context.Context, inst SandboxInstance) error
	GetSandbox(ctx context.Context, sandboxID string) (SandboxInstance, bool, error)
	ListSandboxesForUser(ctx context.Context, orgID, userID string) ([]SandboxInstance, error)
	TouchSandbox(ctx context.Context, sandboxID string, lastActiveMs, expiresAtMs int64) error
	DeleteSandbox(ctx context.Context, sandboxID string) error
	TakeExpiredSandboxes(ctx context.Context, nowMs int64) ([]string, error)
	ListExpiredPersistentSandboxes(ctx context.Context, nowMs int64) ([]SandboxInstance, error)
}

// DistributedLocker coordinates sandbox lifecycle transitions (create, wake, hibernate, reap)
// across multiple Control Plane pods sharing a SQL database.
type DistributedLocker interface {
	TryAcquireLock(ctx context.Context, key, leaseID string, nowMs, ttlMs int64) (bool, error)
	ReleaseLock(ctx context.Context, key, leaseID string) error
}

type SQLMetadataStore struct {
	db       *sql.DB
	postgres bool
}

func NewSQLMetadataStore(db *sql.DB, postgres bool) (*SQLMetadataStore, error) {
	if db == nil {
		return nil, errors.New("nil database handle")
	}
	s := &SQLMetadataStore{db: db, postgres: postgres}
	if err := s.initSchema(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *SQLMetadataStore) rebind(query string) string {
	if !s.postgres {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 16)
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			out.WriteByte('$')
			out.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			out.WriteByte(query[i])
		}
	}
	return out.String()
}

func (s *SQLMetadataStore) initSchema() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS cloud_sandboxes (
		sandbox_id TEXT PRIMARY KEY,
		org_id TEXT NOT NULL,
		owner_user_id TEXT NOT NULL,
		driver TEXT NOT NULL,
		status TEXT NOT NULL,
		persistent INTEGER NOT NULL DEFAULT 0,
		repo_url TEXT NOT NULL DEFAULT '',
		git_branch TEXT NOT NULL DEFAULT '',
		workspace_dir TEXT NOT NULL DEFAULT '/workspace',
		created_at_ms BIGINT NOT NULL,
		last_active_ms BIGINT NOT NULL,
		expires_at_ms BIGINT NOT NULL
	);`)
	if err != nil {
		return err
	}
	_, _ = s.db.Exec(`ALTER TABLE cloud_sandboxes ADD COLUMN persistent INTEGER NOT NULL DEFAULT 0;`)
	if _, err = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_cloud_sandboxes_owner ON cloud_sandboxes(org_id, owner_user_id);`); err != nil {
		return err
	}
	if _, err = s.db.Exec(`CREATE TABLE IF NOT EXISTS cloud_sandbox_locks (
		lock_key TEXT PRIMARY KEY,
		lease_id TEXT NOT NULL,
		lease_until_ms BIGINT NOT NULL
	);`); err != nil {
		return err
	}
	_, err = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_cloud_sandbox_locks_exp ON cloud_sandbox_locks(lease_until_ms);`)
	return err
}

func (s *SQLMetadataStore) TryAcquireLock(ctx context.Context, key, leaseID string, nowMs, ttlMs int64) (bool, error) {
	if ttlMs <= 0 {
		ttlMs = 60_000
	}
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO cloud_sandbox_locks (lock_key, lease_id, lease_until_ms)
			VALUES (?, ?, ?)
			ON CONFLICT (lock_key) DO UPDATE SET
				lease_id = EXCLUDED.lease_id,
				lease_until_ms = EXCLUDED.lease_until_ms
			WHERE cloud_sandbox_locks.lease_until_ms <= ?`),
		key, leaseID, nowMs+ttlMs, nowMs,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *SQLMetadataStore) ReleaseLock(ctx context.Context, key, leaseID string) error {
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`DELETE FROM cloud_sandbox_locks WHERE lock_key = ? AND lease_id = ?`),
		key, leaseID,
	)
	return err
}

func (s *SQLMetadataStore) SaveSandbox(ctx context.Context, inst SandboxInstance) error {
	pers := 0
	if inst.Persistent {
		pers = 1
	}
	q := `INSERT INTO cloud_sandboxes (sandbox_id, org_id, owner_user_id, driver, status, persistent, repo_url, git_branch, workspace_dir, created_at_ms, last_active_ms, expires_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (sandbox_id) DO UPDATE SET
			status = EXCLUDED.status,
			persistent = EXCLUDED.persistent,
			workspace_dir = EXCLUDED.workspace_dir,
			last_active_ms = EXCLUDED.last_active_ms,
			expires_at_ms = EXCLUDED.expires_at_ms`
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(q),
		inst.SandboxID,
		inst.OrgID,
		inst.OwnerUserID,
		inst.Driver,
		string(inst.Status),
		pers,
		inst.RepoURL,
		inst.GitBranch,
		inst.WorkspaceDir,
		inst.CreatedAtMs,
		inst.LastActiveMs,
		inst.ExpiresAtMs,
	)
	return err
}

func (s *SQLMetadataStore) GetSandbox(ctx context.Context, sandboxID string) (SandboxInstance, bool, error) {
	var inst SandboxInstance
	var st string
	var pers int
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT sandbox_id, org_id, owner_user_id, driver, status, persistent, repo_url, git_branch, workspace_dir, created_at_ms, last_active_ms, expires_at_ms FROM cloud_sandboxes WHERE sandbox_id = ?`),
		sandboxID,
	).Scan(
		&inst.SandboxID,
		&inst.OrgID,
		&inst.OwnerUserID,
		&inst.Driver,
		&st,
		&pers,
		&inst.RepoURL,
		&inst.GitBranch,
		&inst.WorkspaceDir,
		&inst.CreatedAtMs,
		&inst.LastActiveMs,
		&inst.ExpiresAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SandboxInstance{}, false, nil
	}
	if err != nil {
		return SandboxInstance{}, false, err
	}
	inst.Status = SandboxStatus(st)
	inst.Persistent = pers != 0
	return inst, true, nil
}

func (s *SQLMetadataStore) ListSandboxesForUser(ctx context.Context, orgID, userID string) ([]SandboxInstance, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT sandbox_id, org_id, owner_user_id, driver, status, persistent, repo_url, git_branch, workspace_dir, created_at_ms, last_active_ms, expires_at_ms FROM cloud_sandboxes WHERE org_id = ? AND owner_user_id = ? AND status <> 'terminated' ORDER BY persistent DESC, created_at_ms DESC`),
		orgID,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SandboxInstance
	for rows.Next() {
		var inst SandboxInstance
		var st string
		var pers int
		if err := rows.Scan(
			&inst.SandboxID,
			&inst.OrgID,
			&inst.OwnerUserID,
			&inst.Driver,
			&st,
			&pers,
			&inst.RepoURL,
			&inst.GitBranch,
			&inst.WorkspaceDir,
			&inst.CreatedAtMs,
			&inst.LastActiveMs,
			&inst.ExpiresAtMs,
		); err != nil {
			return nil, err
		}
		inst.Status = SandboxStatus(st)
		inst.Persistent = pers != 0
		out = append(out, inst)
	}
	return out, rows.Err()
}

func (s *SQLMetadataStore) TouchSandbox(ctx context.Context, sandboxID string, lastActiveMs, expiresAtMs int64) error {
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE cloud_sandboxes SET last_active_ms = ?, expires_at_ms = ? WHERE sandbox_id = ?`),
		lastActiveMs,
		expiresAtMs,
		sandboxID,
	)
	return err
}

func (s *SQLMetadataStore) DeleteSandbox(ctx context.Context, sandboxID string) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM cloud_sandboxes WHERE sandbox_id = ?`), sandboxID)
	return err
}

func (s *SQLMetadataStore) TakeExpiredSandboxes(ctx context.Context, nowMs int64) ([]string, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`DELETE FROM cloud_sandboxes WHERE expires_at_ms <= ? AND persistent = 0 RETURNING sandbox_id`),
		nowMs,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *SQLMetadataStore) ListExpiredPersistentSandboxes(ctx context.Context, nowMs int64) ([]SandboxInstance, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT sandbox_id, org_id, owner_user_id, driver, status, persistent, repo_url, git_branch, workspace_dir, created_at_ms, last_active_ms, expires_at_ms FROM cloud_sandboxes WHERE persistent = 1 AND status = 'ready' AND expires_at_ms <= ?`),
		nowMs,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SandboxInstance
	for rows.Next() {
		var inst SandboxInstance
		var st string
		var pers int
		if err := rows.Scan(
			&inst.SandboxID,
			&inst.OrgID,
			&inst.OwnerUserID,
			&inst.Driver,
			&st,
			&pers,
			&inst.RepoURL,
			&inst.GitBranch,
			&inst.WorkspaceDir,
			&inst.CreatedAtMs,
			&inst.LastActiveMs,
			&inst.ExpiresAtMs,
		); err != nil {
			return nil, err
		}
		inst.Status = SandboxStatus(st)
		inst.Persistent = pers != 0
		out = append(out, inst)
	}
	return out, rows.Err()
}
