package transport

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/connectors/gitforge"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/models"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) ensureAppStore() *ecosystem.AppStore {
	cp.appsMu.Lock()
	if cp.Apps != nil {
		s := cp.Apps
		cp.appsMu.Unlock()
		return s
	}
	cp.appsMu.Unlock()

	gdb, ok := cp.gormDatabase()
	if !ok {
		return nil
	}
	s, err := ecosystem.NewAppStore(gdb, cp.credentialVault(), cp.AllowPrivateEndpoints)
	if err != nil {
		return nil
	}
	s.SetTrustedCoderURL(cp.TrustedCoderURL)

	cp.appsMu.Lock()
	if cp.Apps == nil {
		s.SetOnAppConnected(func(ctx context.Context, caller tenant.Principal, slug, _ string) {
			cp.autoResolvePendingToolGate(ctx, caller, office.ToolAppConnect, slug)
		})
		cp.Apps = s
	} else {
		s = cp.Apps
	}
	if cp.Forge == nil {
		cp.Forge = gitforge.NewClient(cp.AllowPrivateEndpoints)
	}
	cp.appsMu.Unlock()
	return s
}

func (cp *ControlPlane) ensureModelStore() *models.Store {
	cp.appsMu.Lock()
	if cp.Models != nil {
		s := cp.Models
		cp.appsMu.Unlock()
		return s
	}
	cp.appsMu.Unlock()

	gdb, ok := cp.gormDatabase()
	if !ok {
		return nil
	}
	s, err := models.NewStore(gdb, cp.credentialVault(), cp.AllowPrivateEndpoints)
	if err != nil {
		return nil
	}
	cp.appsMu.Lock()
	if cp.Models == nil {
		cp.Models = s
	} else {
		s = cp.Models
	}
	cp.appsMu.Unlock()
	return s
}

func (cp *ControlPlane) ensureLocalAuthStore() *localauth.Store {
	cp.appsMu.Lock()
	if cp.LocalAuth != nil {
		s := cp.LocalAuth
		cp.appsMu.Unlock()
		return s
	}
	cp.appsMu.Unlock()

	gdb, ok := cp.gormDatabase()
	if !ok {
		return nil
	}
	s, err := localauth.NewStore(gdb)
	if err != nil {
		return nil
	}
	cp.appsMu.Lock()
	if cp.LocalAuth == nil {
		cp.LocalAuth = s
	} else {
		s = cp.LocalAuth
	}
	cp.appsMu.Unlock()
	return s
}

func (cp *ControlPlane) ensureForgeClient() *gitforge.Client {
	_ = cp.ensureAppStore()
	cp.appsMu.Lock()
	defer cp.appsMu.Unlock()
	if cp.Forge == nil {
		cp.Forge = gitforge.NewClient(cp.AllowPrivateEndpoints)
	}
	return cp.Forge
}

// --- JSON-RPC Handlers for Multi-User Connections & Per-Bot Grants ---

type BotGrantView struct {
	Connection ecosystem.AppConnection `json:"connection"`
	Enabled    bool                    `json:"enabled"`
	ToolPerms  map[string]string       `json:"tool_perms,omitempty"`
}

func (cp *ControlPlane) handleEcosystemRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	apps := cp.ensureAppStore()
	switch method {
	case "ecosystem.connections.list":
		if apps == nil {
			return map[string]any{"connections": []ecosystem.AppConnection{}}, nil, true
		}
		list, err := apps.ListConnections(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"connections": list}, nil, true

	case "ecosystem.connections.save":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var in ecosystem.SaveConnectionInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		saved, _, err := apps.SaveAndVerifyConnection(ctx, caller, in)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return saved, nil, true

	case "ecosystem.connections.test":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var in ecosystem.SaveConnectionInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		var existingSecret string
		if strings.TrimSpace(in.ConnectionID) != "" {
			if cur, plain, derr := apps.DecryptConnectionSecret(ctx, caller, in.ConnectionID); derr == nil {
				existingSecret = plain
				if strings.TrimSpace(in.Kind) == "" {
					in.Kind = cur.Kind
				}
				if strings.TrimSpace(in.EndpointURL) == "" {
					in.EndpointURL = cur.EndpointURL
				}
				if strings.TrimSpace(in.AuthHeader) == "" {
					in.AuthHeader = cur.AuthHeader
				}
				if in.AuthPrefix == nil {
					p := cur.AuthPrefix
					in.AuthPrefix = &p
				}
				if len(in.Headers) == 0 && len(cur.Headers) > 0 {
					in.Headers = cur.Headers
				}
			}
		}
		res, err := apps.ProbeConnection(ctx, in, existingSecret)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return res, nil, true

	case "ecosystem.connections.delete":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			ConnectionID string `json:"connection_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.ConnectionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing connection_id"}, true
		}
		if err := apps.DeleteConnection(ctx, caller, p.ConnectionID); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"deleted": true}, nil, true

	case "ecosystem.connections.tools":
		if apps == nil {
			return map[string]any{"tools": []ecosystem.RemoteMcpTool{}}, nil, true
		}
		var p struct {
			ConnectionID string `json:"connection_id"`
			Refresh      bool   `json:"refresh"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.ConnectionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing connection_id"}, true
		}
		tools, err := apps.DiscoverTools(ctx, caller, p.ConnectionID, p.Refresh)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"tools": tools}, nil, true

	case "bot.grants.list":
		if apps == nil {
			return map[string]any{"grants": []BotGrantView{}}, nil, true
		}
		var p struct {
			BotID string `json:"bot_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		if st := cp.ensureBotStore(); st != nil {
			if _, err := st.GetBot(ctx, caller, p.BotID); err != nil {
				return nil, mapDomainError(err), true
			}
		}
		conns, err := apps.ListConnections(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		grants, err := apps.ListBotGrants(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		byConn := make(map[string]ecosystem.BotConnectionGrant, len(grants))
		for _, g := range grants {
			byConn[g.ConnectionID] = g
		}
		views := make([]BotGrantView, 0, len(conns))
		for _, c := range conns {
			g := byConn[c.ConnectionID]
			views = append(views, BotGrantView{
				Connection: c,
				Enabled:    g.Enabled,
				ToolPerms:  g.ToolPerms,
			})
		}
		return map[string]any{"grants": views}, nil, true

	case "bot.grants.save":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var in ecosystem.BotConnectionGrant
		if err := json.Unmarshal(params, &in); err != nil || in.BotID == "" || in.ConnectionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.grants.save"}, true
		}
		if st := cp.ensureBotStore(); st != nil {
			if _, err := st.GetBot(ctx, caller, in.BotID); err != nil {
				return nil, mapDomainError(err), true
			}
		}
		if err := apps.SaveBotGrant(ctx, caller, in); err != nil {
			return nil, mapDomainError(err), true
		}
		if in.Enabled {
			if conns, cerr := apps.ListConnections(ctx, caller); cerr == nil {
				for _, c := range conns {
					if c.ConnectionID == in.ConnectionID {
						cp.autoResolvePendingGrantGate(ctx, caller, in.BotID, c)
						break
					}
				}
			}
		}
		return map[string]any{"ok": true}, nil, true
	}

	return nil, nil, false
}
