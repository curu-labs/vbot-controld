package ecosystem

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
)

type cacheReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *AppStore) cachedTools(ctx context.Context, db cacheReader, conn AppConnection) ([]RemoteMcpTool, error) {
	if conn.Kind != ConnKindMCPHTTP {
		return []RemoteMcpTool{}, nil
	}
	var raw string
	var at int64
	err := db.QueryRowContext(ctx, s.rebind(`SELECT tools_json,cached_at_ms FROM mcp_sessions WHERE connection_id=? AND endpoint_url=?`), conn.ConnectionID, conn.EndpointURL).Scan(&raw, &at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	tools, status := mcpCache(conn.Status, raw, at)
	return tools, mcpStatusError(status)
}

// DiscoverTools is the connection owner's API. A preview never decrypts a
// credential and never falls through to a live discovery on a cache miss.
func (s *AppStore) DiscoverTools(ctx context.Context, p tenant.Principal, connID string, forceRefresh bool) ([]RemoteMcpTool, error) {
	conn, err := s.GetConnection(ctx, p, connID)
	if err != nil {
		return nil, err
	}
	if !forceRefresh || conn.Kind != ConnKindMCPHTTP {
		return s.cachedTools(ctx, s.db, conn)
	}
	return s.refreshMCP(ctx, conn, "", 0)
}

// RefreshGrantedMCP performs discovery only, never tools/call. A Bot cannot
// borrow another Bot's grant or the account owner's settings privileges.
func (s *AppStore) RefreshGrantedMCP(ctx context.Context, p tenant.Principal, botID, connectionID string) (int, error) {
	if botID == "" {
		return 0, ErrMCPNotGranted
	}
	var stamp int64
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT updated_at_ms FROM bot_app_grants WHERE connection_id=? AND org_id=? AND user_id=? AND bot_id=? AND enabled=1`), connectionID, p.OrgID, p.UserID, botID).Scan(&stamp)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrMCPNotGranted
	}
	if err != nil {
		return 0, err
	}
	conn, err := s.GetConnection(ctx, p, connectionID)
	if err != nil {
		return 0, err
	}
	if conn.Kind != ConnKindMCPHTTP {
		return 0, ValidationError{Msg: "该连接不是 MCP 服务"}
	}
	tools, err := s.refreshMCP(ctx, conn, botID, stamp)
	return len(tools), err
}

// Snapshot endpoint, credential, grant and session in one SQL statement just
// before dispatch. No credential is selected if a grant has been revoked.
func (s *AppStore) mcpSession(ctx context.Context, c AppConnection, botID string, grantRevision int64) (*streamableMcpSession, map[string]string, error) {
	q := `SELECT c.secret_cipher,CASE WHEN m.cached_at_ms>0 AND c.status='ok' THEN m.session_id ELSE NULL END
        FROM app_connections c LEFT JOIN mcp_sessions m ON c.connection_id=m.connection_id AND c.endpoint_url=m.endpoint_url
        WHERE c.org_id=? AND c.user_id=? AND c.connection_id=? AND c.updated_at_ms=?`
	args := []any{c.OrgID, c.UserID, c.ConnectionID, c.UpdatedAtMs}
	if botID != "" {
		q += ` AND EXISTS(SELECT 1 FROM bot_app_grants g WHERE g.org_id=c.org_id AND g.user_id=c.user_id AND g.connection_id=c.connection_id AND g.bot_id=? AND g.enabled=1 AND g.updated_at_ms=?)`
		args = append(args, botID, grantRevision)
	}
	var cipher, secret string
	var sid sql.NullString
	err := s.db.QueryRowContext(ctx, s.rebind(q), args...).Scan(&cipher, &sid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrMCPChanged
	}
	if err != nil {
		return nil, nil, err
	}
	if cipher != "" {
		secret, err = s.vault.Decrypt(cipher)
		if err != nil {
			return nil, nil, err
		}
	}
	return &streamableMcpSession{url: c.EndpointURL, sessionID: sid.String, ready: sid.Valid}, buildConnectionHeaders(c, secret), nil
}

func (s *AppStore) refreshMCP(ctx context.Context, c AppConnection, botID string, grantRevision int64) ([]RemoteMcpTool, error) {
	sess, headers, err := s.mcpSession(ctx, c, botID, grantRevision)
	if err != nil {
		return nil, err
	}
	tools, err := s.fetchAllTools(ctx, sess, headers, c.Slug)
	if err != nil {
		return nil, s.mcpFailure(ctx, c, err)
	}

	// Lock the connection before changing its cache and grants. Discard a
	// slow response if the account changed while the request was in flight.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := max(time.Now().UnixMilli(), c.UpdatedAtMs+1)
	res, err := tx.ExecContext(ctx, s.rebind(`UPDATE app_connections SET status='ok',updated_at_ms=? WHERE connection_id=? AND org_id=? AND user_id=? AND updated_at_ms=?`), now, c.ConnectionID, c.OrgID, c.UserID, c.UpdatedAtMs)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, ErrMCPChanged
	}
	if botID != "" {
		var stamp int64
		err := tx.QueryRowContext(ctx, s.rebind(`SELECT updated_at_ms FROM bot_app_grants WHERE connection_id=? AND org_id=? AND user_id=? AND bot_id=? AND enabled=1`), c.ConnectionID, c.OrgID, c.UserID, botID).Scan(&stamp)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrMCPNotGranted
		}
		if err != nil {
			return nil, err
		}
		if stamp != grantRevision {
			return nil, ErrMCPChanged
		}
	}
	if err := s.publishMCPTools(ctx, tx, c, sess.sessionID, tools); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return tools, nil
}

func (s *AppStore) mcpFailure(ctx context.Context, c AppConnection, cause error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	status, err := "error", ErrMCPUnavailable
	if errors.Is(cause, ErrMCPCredentials) {
		status, err = "expired", ErrMCPCredentials
	}
	// Failure status is diagnostic only. Never return a remote error body or
	// URL, either of which can contain credentials.
	_, _ = s.db.ExecContext(ctx, s.rebind(`UPDATE app_connections SET status=?,updated_at_ms=? WHERE connection_id=? AND org_id=? AND user_id=? AND updated_at_ms=?`), status, max(time.Now().UnixMilli(), c.UpdatedAtMs+1), c.ConnectionID, c.OrgID, c.UserID, c.UpdatedAtMs)
	return err
}

func (s *AppStore) publishMCPTools(ctx context.Context, tx *sql.Tx, c AppConnection, sid string, tools []RemoteMcpTool) error {
	var oldRaw string
	err := tx.QueryRowContext(ctx, s.rebind(`SELECT tools_json FROM mcp_sessions WHERE connection_id=? AND endpoint_url=?`), c.ConnectionID, c.EndpointURL).Scan(&oldRaw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var old []RemoteMcpTool
	_ = json.Unmarshal([]byte(oldRaw), &old)
	current := make(map[string]string, len(tools))
	for _, t := range tools {
		current[t.Name] = toolSignature(t)
	}
	unchanged := make(map[string]bool, len(old))
	for _, t := range old {
		if current[t.Name] == toolSignature(t) {
			unchanged[t.Name] = true
		}
	}
	if len(unchanged) != len(old) || len(unchanged) != len(tools) || old == nil {
		if err := s.restrictGrants(ctx, tx, c, unchanged); err != nil {
			return err
		}
	}
	if tools == nil {
		tools = []RemoteMcpTool{}
	}
	raw, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	_, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO mcp_sessions(connection_id,endpoint_url,session_id,tools_json,cached_at_ms,updated_at_ms)
        VALUES (?,?,?,?,?,?) ON CONFLICT(connection_id) DO UPDATE SET endpoint_url=EXCLUDED.endpoint_url,
        session_id=EXCLUDED.session_id,tools_json=EXCLUDED.tools_json,cached_at_ms=EXCLUDED.cached_at_ms,updated_at_ms=EXCLUDED.updated_at_ms`), c.ConnectionID, c.EndpointURL, sid, string(raw), now, now)
	return err
}

// restrictGrants keeps explicit denials across updates and removes only
// approvals for operations whose definitions no longer match. A nil set
// indicates an account change, so the connection itself must be re-granted.
func (s *AppStore) restrictGrants(ctx context.Context, tx *sql.Tx, c AppConnection, unchanged map[string]bool) error {
	rows, err := tx.QueryContext(ctx, s.rebind(`SELECT bot_id,tool_perms_json,updated_at_ms FROM bot_app_grants WHERE connection_id=? AND org_id=? AND user_id=?`), c.ConnectionID, c.OrgID, c.UserID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var grants []BotConnectionGrant
	for rows.Next() {
		var g BotConnectionGrant
		var raw string
		if err := rows.Scan(&g.BotID, &raw, &g.UpdatedAtMs); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &g.ToolPerms); err != nil {
			return err
		}
		grants = append(grants, g)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, g := range grants {
		changed := unchanged == nil
		for name, mode := range g.ToolPerms {
			if mode == PermModeAllow && !unchanged[name] {
				delete(g.ToolPerms, name)
				changed = true
			}
		}
		if changed {
			raw, _ := json.Marshal(g.ToolPerms)
			_, err = tx.ExecContext(ctx, s.rebind(`UPDATE bot_app_grants SET tool_perms_json=?,updated_at_ms=?,enabled=CASE WHEN ?=1 THEN 0 ELSE enabled END WHERE connection_id=? AND org_id=? AND user_id=? AND bot_id=?`),
				string(raw), max(time.Now().UnixMilli(), g.UpdatedAtMs+1), boolInt(unchanged == nil), c.ConnectionID, c.OrgID, c.UserID, g.BotID)
			if err != nil {
				return err
			}
		}
	}
	prefix := c.ConnectionID + ":"
	rows, err = tx.QueryContext(ctx, s.rebind(`SELECT DISTINCT scope FROM bot_authorizations WHERE org_id=? AND user_id=? AND action_kind='mcp_call' AND substr(scope,1,length(?))=?`), c.OrgID, c.UserID, prefix, prefix)
	if err != nil {
		return err
	}
	defer rows.Close()
	var stale []string
	for rows.Next() {
		var scope string
		if err := rows.Scan(&scope); err != nil {
			return err
		}
		if !unchanged[scope[len(prefix):]] {
			stale = append(stale, scope)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, scope := range stale {
		if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM bot_authorizations WHERE org_id=? AND user_id=? AND action_kind='mcp_call' AND scope=?`), c.OrgID, c.UserID, scope); err != nil {
			return err
		}
	}
	return nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
