package runner

import (
	"context"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/tenant"
)

type desktopCall struct {
	WorkspaceKey string                     `json:"workspace_key"`
	Params       protocol.ToolExecuteParams `json:"params"`
}

func desktopMatch(r cluster.RunnerRoute, p tenant.Principal, key string) bool {
	return r.Mode == protocol.RunnerModeDesktopLocal && !r.Sandboxed &&
		p.UserID != "" && p.OrgID != "" && p.UserID == r.OwnerUserID && p.OrgID == r.OrgID &&
		key != "" && r.WorkspaceKey == key
}

func (h *Hub) DesktopOnline(ctx context.Context, p tenant.Principal, id, key string) bool {
	if c := h.local(id); c != nil {
		return desktopMatch(c.route(h), p, key)
	}
	r, ok := h.remote(ctx, id)
	return ok && desktopMatch(r, p, key)
}

// ExecuteDesktop never falls back to a cloud connection or another root.
// Don't retry an ambiguous write across a desktop restart.
func (h *Hub) ExecuteDesktop(ctx context.Context, caller tenant.Principal, id, key string, params protocol.ToolExecuteParams) (protocol.ToolExecuteResult, error) {
	var out protocol.ToolExecuteResult
	if c := h.local(id); c != nil {
		if !desktopMatch(c.route(h), caller, key) {
			return out, tenant.ErrForbidden
		}
		return h.sendTool(ctx, c, params, nil)
	}
	route, ok := h.remote(ctx, id)
	if !ok || route.PodID == h.podID || route.PodPeerURL == "" {
		return out, ErrRunnerOffline
	}
	if !desktopMatch(route, caller, key) {
		return out, tenant.ErrForbidden
	}
	err := h.forward(tenant.WithPrincipal(ctx, caller), route.PodPeerURL, id, "desktop.execute", desktopCall{key, params}, &out)
	return out, err
}
