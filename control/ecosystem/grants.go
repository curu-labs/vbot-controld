package ecosystem

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// clearConnectionScopes removes standing approvals with the grant so reconnecting an app
// never silently restores approvals granted before access was revoked.
func (s *AppStore) clearConnectionScopes(tx *gorm.DB, p auth.Principal, connID, botID string) error {
	prefix := connID + ":"
	q := tx.Where("user_id = ? AND action_kind = 'mcp_call' AND substr(scope, 1, length(?)) = ?",
		p.UserID, prefix, prefix)
	if botID != "" {
		q = q.Where("bot_id = ?", botID)
	}
	return q.Delete(&controldb.BotAuthorizationRecord{}).Error
}

func (s *AppStore) SaveBotGrant(ctx context.Context, caller auth.Principal, grant BotConnectionGrant) error {
	if _, err := s.GetConnection(ctx, caller, grant.ConnectionID); err != nil {
		return err
	}
	cleanPerms := make(map[string]string)
	for k, v := range grant.ToolPerms {
		switch v {
		case PermModeAllow, PermModeAsk, PermModeDeny:
			cleanPerms[k] = v
		}
	}
	permsJSON, _ := json.Marshal(cleanPerms)
	enabledInt := 0
	if grant.Enabled {
		enabledInt = 1
	}
	nowMs := time.Now().UnixMilli()
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		rec := controldb.BotAppGrantRecord{
			BotID:         grant.BotID,
			ConnectionID:  grant.ConnectionID,
			UserID:        caller.UserID,
			Enabled:       enabledInt,
			ToolPermsJSON: string(permsJSON),
			UpdatedAtMs:   nowMs,
		}
		if err := tx.Select("*").Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "bot_id"}, {Name: "connection_id"}},
			DoUpdates: clause.Assignments(map[string]any{
				"enabled":         enabledInt,
				"tool_perms_json": string(permsJSON),
				"updated_at_ms":   nowMs,
			}),
		}).Create(&rec).Error; err != nil {
			return err
		}
		if !grant.Enabled {
			return s.clearConnectionScopes(tx, caller, grant.ConnectionID, grant.BotID)
		}
		for tool, mode := range cleanPerms {
			if mode == PermModeDeny {
				if err := tx.Where("user_id = ? AND bot_id = ? AND action_kind = 'mcp_call' AND scope = ?",
					caller.UserID, grant.BotID, grant.ConnectionID+":"+tool).
					Delete(&controldb.BotAuthorizationRecord{}).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (s *AppStore) ListBotGrants(ctx context.Context, caller auth.Principal, botID string) ([]BotConnectionGrant, error) {
	var rows []controldb.BotAppGrantRecord
	if err := s.gdb.WithContext(ctx).
		Where("bot_id = ? AND user_id = ?", botID, caller.UserID).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]BotConnectionGrant, len(rows))
	for i, r := range rows {
		g := BotConnectionGrant{
			BotID:        r.BotID,
			ConnectionID: r.ConnectionID,
			Enabled:      r.Enabled != 0,
			UpdatedAtMs:  r.UpdatedAtMs,
		}
		_ = json.Unmarshal([]byte(r.ToolPermsJSON), &g.ToolPerms)
		out[i] = g
	}
	return out, nil
}

// LookupGrantedForgeConnection returns non-secret connection metadata for an enabled `github` or `gitea`
// connection granted to `botID` WITHOUT decrypting the stored credential from the Vault.
func (s *AppStore) LookupGrantedForgeConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, error) {
	grants, err := s.ListBotGrants(ctx, caller, botID)
	if err != nil {
		return AppConnection{}, err
	}
	grantedSet := make(map[string]bool)
	for _, g := range grants {
		if g.Enabled {
			grantedSet[g.ConnectionID] = true
		}
	}
	conns, err := s.ListConnections(ctx, caller)
	if err != nil {
		return AppConnection{}, err
	}
	for _, c := range conns {
		if c.Kind != ConnKindGitHub && c.Kind != ConnKindGitea {
			continue
		}
		if preferConnID != "" && c.ConnectionID != preferConnID {
			continue
		}
		if grantedSet[c.ConnectionID] {
			return c, nil
		}
	}
	return AppConnection{}, errors.New("no authorized GitHub/Gitea connection granted to this Bot (configure & grant in Connections tab)")
}

// WithGrantedForgeSecret scopes decrypted GitHub/Gitea credentials strictly to the outbound `fn` callback.
func (s *AppStore) WithGrantedForgeSecret(
	ctx context.Context,
	caller auth.Principal,
	botID, preferConnID string,
	fn func(conn AppConnection, token string) error,
) error {
	conn, secret, err := s.FindGrantedForgeConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return err
	}
	return fn(conn, secret)
}

// FindGrantedForgeConnection finds an enabled `github` or `gitea` connection granted to `botID`
// and decrypts its credential for outbound execution.
func (s *AppStore) FindGrantedForgeConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, string, error) {
	c, err := s.LookupGrantedForgeConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return AppConnection{}, "", err
	}
	return s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
}

// LookupGrantedCoderConnection returns non-secret metadata for an enabled `coder` connection
// granted to `botID` (or user-scoped when `botID == ""`) WITHOUT decrypting the Vault ciphertext.
func (s *AppStore) LookupGrantedCoderConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, error) {
	grantedSet := make(map[string]bool)
	if strings.TrimSpace(botID) != "" {
		grants, err := s.ListBotGrants(ctx, caller, botID)
		if err != nil {
			return AppConnection{}, err
		}
		for _, g := range grants {
			if g.Enabled {
				grantedSet[g.ConnectionID] = true
			}
		}
	}
	conns, err := s.ListConnections(ctx, caller)
	if err != nil {
		return AppConnection{}, err
	}
	for _, c := range conns {
		if c.Kind != ConnKindCoder {
			continue
		}
		if preferConnID != "" && c.ConnectionID != preferConnID {
			continue
		}
		if strings.TrimSpace(botID) == "" || grantedSet[c.ConnectionID] {
			return c, nil
		}
	}
	return AppConnection{}, errors.New("no authorized K8s Coder connection found (connect your personal Coder token in Connections tab)")
}

// WithGrantedCoderSecret scopes decrypted Coder credentials strictly to the outbound `fn` callback.
func (s *AppStore) WithGrantedCoderSecret(
	ctx context.Context,
	caller auth.Principal,
	botID, preferConnID string,
	fn func(conn AppConnection, token string) error,
) error {
	conn, secret, err := s.FindGrantedCoderConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return err
	}
	return fn(conn, secret)
}

// FindGrantedCoderConnection locates an enabled `coder` connection granted to `botID`
// (or falls back to the user's sole Coder connection when `botID == ""`).
func (s *AppStore) FindGrantedCoderConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, string, error) {
	c, err := s.LookupGrantedCoderConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return AppConnection{}, "", err
	}
	return s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
}
