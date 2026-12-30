package ecosystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

const (
	CapabilityCodeHost      = "code_host"
	CapabilityWorkspaceHost = "workspace_host"
	CapabilityWebSearch     = "web_search"
)

func (s *AppStore) catalogCapabilitiesBySlug(ctx context.Context) map[string][]string {
	cats, err := s.ListCatalog(ctx, true)
	if err != nil {
		return nil
	}
	out := make(map[string][]string, len(cats))
	for _, c := range cats {
		if len(c.Provides) > 0 {
			out[strings.ToLower(c.Slug)] = c.Provides
		}
	}
	return out
}

func connectionMatchesCapability(conn AppConnection, capability string, capsBySlug map[string][]string) bool {
	if caps := capsBySlug[strings.ToLower(conn.Slug)]; len(caps) > 0 {
		return toolInList(caps, capability)
	}
	// Legacy fallback for existing connections before hub catalog re-sync populates `provides`.
	switch capability {
	case CapabilityCodeHost:
		return conn.Kind == ConnKindGitHub || conn.Kind == ConnKindGitea
	case CapabilityWorkspaceHost:
		return conn.Kind == ConnKindCoder
	default:
		return false
	}
}

// LookupGrantedConnectionByCapability returns non-secret connection metadata for an enabled
// connection declaring `capability` in its catalog `provides` list (with legacy fallback),
// granted to `botID` (or user-scoped when `botID == ""`), WITHOUT decrypting the Vault ciphertext.
func (s *AppStore) LookupGrantedConnectionByCapability(ctx context.Context, caller auth.Principal, botID, capability, preferConnID string) (AppConnection, error) {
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
	capsBySlug := s.catalogCapabilitiesBySlug(ctx)
	for _, c := range conns {
		if !connectionMatchesCapability(c, capability, capsBySlug) {
			continue
		}
		if preferConnID != "" && c.ConnectionID != preferConnID {
			continue
		}
		if strings.TrimSpace(botID) == "" || grantedSet[c.ConnectionID] {
			return c, nil
		}
	}
	return AppConnection{}, fmt.Errorf("no authorized %s connection granted to this Bot", capability)
}

// WithGrantedCapabilitySecret scopes decrypted credentials for a capability-matched connection
// strictly to the outbound `fn` callback.
func (s *AppStore) WithGrantedCapabilitySecret(
	ctx context.Context,
	caller auth.Principal,
	botID, capability, preferConnID string,
	fn func(conn AppConnection, token string) error,
) error {
	c, err := s.LookupGrantedConnectionByCapability(ctx, caller, botID, capability, preferConnID)
	if err != nil {
		return err
	}
	conn, secret, err := s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
	if err != nil {
		return err
	}
	return fn(conn, secret)
}

// LookupGrantedForgeConnection returns non-secret connection metadata for an enabled code-host
// connection granted to `botID` WITHOUT decrypting the stored credential from the Vault.
func (s *AppStore) LookupGrantedForgeConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, error) {
	c, err := s.LookupGrantedConnectionByCapability(ctx, caller, botID, CapabilityCodeHost, preferConnID)
	if err != nil {
		return AppConnection{}, errors.New("no authorized GitHub/Gitea connection granted to this Bot (configure & grant in Connections tab)")
	}
	return c, nil
}

// WithGrantedForgeSecret scopes decrypted code-host credentials strictly to the outbound `fn` callback.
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

// FindGrantedForgeConnection finds an enabled code-host connection granted to `botID`
// and decrypts its credential for outbound execution.
func (s *AppStore) FindGrantedForgeConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, string, error) {
	c, err := s.LookupGrantedForgeConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return AppConnection{}, "", err
	}
	return s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
}

// LookupGrantedCoderConnection returns non-secret metadata for an enabled workspace-host connection
// granted to `botID` (or user-scoped when `botID == ""`) WITHOUT decrypting the Vault ciphertext.
func (s *AppStore) LookupGrantedCoderConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, error) {
	c, err := s.LookupGrantedConnectionByCapability(ctx, caller, botID, CapabilityWorkspaceHost, preferConnID)
	if err != nil {
		return AppConnection{}, errors.New("no authorized K8s Coder connection found (connect your personal Coder token in Connections tab)")
	}
	return c, nil
}

// WithGrantedCoderSecret scopes decrypted workspace-host credentials strictly to the outbound `fn` callback.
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

// FindGrantedCoderConnection locates an enabled workspace-host connection granted to `botID`
// (or falls back to the user's sole workspace-host connection when `botID == ""`).
func (s *AppStore) FindGrantedCoderConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, string, error) {
	c, err := s.LookupGrantedCoderConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return AppConnection{}, "", err
	}
	return s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
}
