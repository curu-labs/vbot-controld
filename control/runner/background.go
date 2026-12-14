package runner

import (
	"context"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/tenant"
)

type pinnedCall struct {
	Workspace string                     `json:"workspace,omitempty"`
	Lease     string                     `json:"lease"`
	Params    protocol.ToolExecuteParams `json:"params"`
}

// BackgroundLease identifies a single registration. Runner task numbers are
// process-local, so looking up the runner by name alone is unsafe for stop.
func (h *Hub) BackgroundLease(ctx context.Context, id, workspace string) (string, error) {
	var route cluster.RunnerRoute
	if c := h.local(id); c != nil {
		route = c.route(h)
	} else {
		var ok bool
		route, ok = h.remote(ctx, id)
		if !ok || route.PodID == h.podID || route.PodPeerURL == "" {
			return "", ErrRunnerOffline
		}
	}
	if err := h.callerMayUse(ctx, route.OrgID, route.OwnerUserID); err != nil {
		return "", err
	}
	caller, _ := tenant.LookupContext(ctx)
	if !matchesWorkspace(route, caller, workspace) {
		return "", tenant.ErrForbidden
	}
	if !protocol.Ops().Supports("bash.task_output", route.Capabilities) || !protocol.Ops().Supports("bash.task_stop", route.Capabilities) {
		return "", nil
	}
	if route.LeaseID == "" {
		return "", ErrRunnerOffline
	}
	return route.LeaseID, nil
}

func matchesWorkspace(route cluster.RunnerRoute, caller tenant.Principal, key string) bool {
	if key != "" {
		return desktopMatch(route, caller, key)
	}
	return route.Mode == protocol.RunnerModeCloudVM && route.Sandboxed
}

// ExecutePinned deliberately never retries a command against a new connection.
func (h *Hub) ExecutePinned(ctx context.Context, id, workspace, lease string, p protocol.ToolExecuteParams) (protocol.ToolExecuteResult, error) {
	var out protocol.ToolExecuteResult
	caller, _ := tenant.LookupContext(ctx)
	if lease == "" {
		return out, ErrRunnerOffline
	}
	if c := h.local(id); c != nil {
		if err := h.callerMayUse(ctx, c.reg.OrgID, c.reg.OwnerUserID); err != nil {
			return out, err
		}
		if c.lease != lease {
			return out, ErrRunnerOffline
		}
		if !matchesWorkspace(c.route(h), caller, workspace) {
			return out, tenant.ErrForbidden
		}
		return h.sendTool(ctx, c, p, nil)
	}
	route, ok := h.remote(ctx, id)
	if !ok || route.LeaseID != lease || route.PodID == h.podID || route.PodPeerURL == "" {
		return out, ErrRunnerOffline
	}
	if err := h.callerMayUse(ctx, route.OrgID, route.OwnerUserID); err != nil {
		return out, err
	}
	if !matchesWorkspace(route, caller, workspace) {
		return out, tenant.ErrForbidden
	}
	err := h.forward(ctx, route.PodPeerURL, id, "background.execute", pinnedCall{workspace, lease, p}, &out)
	return out, err
}
