package agent

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/curu-labs/vbot-controld/control/managedmcp"
)

var errMCPStale = errors.New("原请求、授权或 MCP 版本已变化。请核对最新委托和 mcp_status，旧请求不会执行")

// Only messages from the owner advance this boundary. Approval callbacks
// are action results, not new requests. Reject work even during the interval
// between enqueueing a correction and the loop reading it.
func (s *Store) mcpGoal(ctx context.Context, db dbtx, sess Session) (int64, error) {
	var n int64
	err := db.QueryRowContext(ctx, s.rebind(`SELECT (SELECT COUNT(*) FROM agent_inbox WHERE session_id=a.session_id AND kind='message' AND sender='user')
 FROM agent_sessions a WHERE session_id=? AND org_id=? AND user_id=? AND bot_id=? AND cancel_requested=0
 AND NOT EXISTS(SELECT 1 FROM agent_inbox WHERE session_id=a.session_id AND kind='message' AND sender='user' AND status IN ('pending','processing'))`), sess.SessionID, sess.OrgID, sess.UserID, sess.BotID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, errMCPStale
	}
	return n, err
}

type mcpRoute struct {
	revision, version string
	expires           int64
}

func (s *Store) mcpRoute(ctx context.Context, db dbtx, sess Session, name string, goal int64) (mcpRoute, error) {
	var m mcpRoute
	err := db.QueryRowContext(ctx, s.rebind(`SELECT r.revision,COALESCE(v.version,''),COALESCE(v.expires_at_ms,0)
 FROM agent_mcp_routes r LEFT JOIN agent_mcp_versions v ON v.session_id=r.session_id AND v.bot_id=r.bot_id AND v.name=r.name AND v.version=r.version
 AND (v.expires_at_ms=0 OR (v.expires_at_ms>? AND v.goal=?))
 WHERE r.session_id=? AND r.bot_id=? AND r.name=?`), nowMs(), goal, sess.SessionID, sess.BotID, name).Scan(&m.revision, &m.version, &m.expires)
	if errors.Is(err, sql.ErrNoRows) {
		return m, nil
	}
	return m, err
}

func (s *Store) checkTemporary(ctx context.Context, db dbtx, sess Session, a *managedmcp.Artifact, current mcpRoute) error {
	if current.version != "" && current.expires == 0 {
		return errors.New("临时部署不能替换长期版本，请选择新名称")
	}
	var n int
	err := db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM agent_mcp_versions WHERE session_id=? AND bot_id=? AND name=? AND version=? AND expires_at_ms=0`), sess.SessionID, sess.BotID, a.Name, a.Version).Scan(&n)
	if err != nil {
		return err
	}
	if n != 0 {
		return errors.New("该版本已长期保存，恢复它请使用 keep=true；临时使用请另取名称")
	}
	return nil
}

type mcpRelease struct {
	*managedmcp.Artifact
	revision          string
	expires, verified int64
	active, invalid   bool
}

func (s *Store) mcpVersions(ctx context.Context, sess Session, goal int64, history bool) ([]mcpRelease, error) {
	q := `SELECT v.name,v.version,v.manifest,v.expires_at_ms,v.verified_at_ms,r.revision,r.version
 FROM agent_mcp_versions v JOIN agent_mcp_routes r ON v.session_id=r.session_id AND v.bot_id=r.bot_id AND v.name=r.name
 WHERE v.session_id=? AND v.bot_id=? AND (v.expires_at_ms=0 OR (v.expires_at_ms>? AND v.goal=?))`
	if !history {
		q += " AND v.version=r.version"
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(q+" ORDER BY v.name,v.verified_at_ms DESC LIMIT 41"), sess.SessionID, sess.BotID, nowMs(), goal)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var versions []mcpRelease
	for rows.Next() {
		var name, version, manifest, current string
		var m mcpRelease
		if err := rows.Scan(&name, &version, &manifest, &m.expires, &m.verified, &m.revision, &current); err != nil {
			return nil, err
		}
		a, err := managedmcp.Parse([]byte(manifest))
		if err != nil || a.Version != version || name != a.Name {
			// Keep the route identifiable and revocable even after an
			// engine upgrade. Never offer old or corrupt code for execution.
			m.invalid = true
			a = &managedmcp.Artifact{Name: name, Version: version}
		}
		m.Artifact, m.active = a, current == version
		versions = append(versions, m)
	}
	return versions, rows.Err()
}

// The session row serializes quota checks and releases across pods. The
// expected revision is captured at proposal time, before the approval wait.
func (s *Store) switchMCP(ctx context.Context, c Call, p managedPreview, a *managedmcp.Artifact, keep bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id, bot := c.Session.SessionID, c.Session.BotID
	exec := func(q string, args ...any) error { _, err := tx.ExecContext(ctx, s.rebind(q), args...); return err }
	if err = exec("UPDATE agent_sessions SET bot_id=bot_id WHERE session_id=?", id); err != nil {
		return err
	}
	goal, err := s.mcpGoal(ctx, tx, c.Session)
	if err != nil || goal != p.Goal {
		return errMCPStale
	}
	old, err := s.mcpRoute(ctx, tx, c.Session, a.Name, goal)
	if err != nil || old.revision != p.Revision || old.version != p.Previous {
		return errMCPStale
	}
	now := nowMs()
	version := ""
	if c.Name == mcpDeploy {
		if !keep {
			if err = s.checkTemporary(ctx, tx, c.Session, a, old); err != nil {
				return err
			}
		}
		if old.version == "" {
			var count int
			err = tx.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM agent_mcp_versions v JOIN agent_mcp_routes r ON v.session_id=r.session_id AND v.bot_id=r.bot_id AND v.name=r.name AND v.version=r.version
 WHERE v.session_id=? AND v.bot_id=? AND (v.expires_at_ms=0 OR (v.expires_at_ms>? AND v.goal=?))`), id, bot, now, goal).Scan(&count)
			if err != nil {
				return err
			}
			if count >= maxComponents {
				return errors.New("最多同时部署 8 个 MCP 组件，请先停用闲置组件")
			}
		}
		version = a.Version
		expires := int64(0)
		if !keep {
			expires = now + time.Hour.Milliseconds()
		}
		if err = exec(`INSERT INTO agent_mcp_versions(session_id,bot_id,name,version,manifest,action_id,verified_at_ms,expires_at_ms,goal)
 VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(session_id,bot_id,name,version) DO UPDATE SET manifest=excluded.manifest,action_id=excluded.action_id,verified_at_ms=excluded.verified_at_ms,expires_at_ms=excluded.expires_at_ms,goal=excluded.goal`,
			id, bot, a.Name, version, string(a.Raw()), c.Approved.ActionID, now, expires, goal); err != nil {
			return err
		}
	} else if c.Name != mcpDisable || old.version != a.Version {
		return errMCPStale
	}
	if err = exec(`INSERT INTO agent_mcp_routes(session_id,bot_id,name,revision,version) VALUES(?,?,?,?,?)
 ON CONFLICT(session_id,bot_id,name) DO UPDATE SET revision=excluded.revision,version=excluded.version`, id, bot, a.Name, newID("mount_"), version); err != nil {
		return err
	}
	if err = exec(`DELETE FROM agent_mcp_versions WHERE session_id=? AND bot_id=? AND expires_at_ms>0 AND
 (goal<>? OR expires_at_ms<=? OR (name=? AND version<>?))`, id, bot, goal, now, a.Name, version); err != nil {
		return err
	}
	// Keep the latest 32 inactive permanent versions per employee, never
	// evict a currently mounted release.
	if err = exec(`DELETE FROM agent_mcp_versions WHERE session_id=? AND bot_id=? AND version IN (
 SELECT v.version FROM agent_mcp_versions v JOIN agent_mcp_routes r ON v.session_id=r.session_id AND v.bot_id=r.bot_id AND v.name=r.name
 WHERE v.session_id=? AND v.bot_id=? AND v.version<>r.version ORDER BY v.verified_at_ms DESC,v.version LIMIT 1000 OFFSET 32)`, id, bot, id, bot); err != nil {
		return err
	}
	return tx.Commit()
}
