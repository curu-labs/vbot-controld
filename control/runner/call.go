package runner

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// ExecuteTool runs an operation on a runner, wherever it is connected. A call
// with an idempotency key is retried once when the socket drops mid-call (the
// runner deduplicates by key); a runner that is reconnecting gets a few
// seconds to come back.
func (h *Hub) ExecuteTool(ctx context.Context, runnerID string, p protocol.ToolExecuteParams, onStream func(protocol.ToolStreamParams)) (_ protocol.ToolExecuteResult, retErr error) {
	if p.ExecutionID == "" {
		p.ExecutionID = "exec_" + uuid.NewString()
	}
	ctx = telemetry.WithAttrs(ctx, telemetry.RunnerID(runnerID), telemetry.ExecutionID(p.ExecutionID))
	ctx, span := telemetry.Tracer("control/runner").Start(ctx, "runner.rpc/tool.execute")
	if p.Traceparent == "" {
		p.Traceparent = telemetry.ExtractTraceparent(ctx)
	}
	span.SetAttributes(
		attribute.String("runner_id", runnerID),
		attribute.String("execution_id", p.ExecutionID),
		attribute.String("tool_name", p.ToolName),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	for attempt := 0; attempt < 2; attempt++ {
		if c := h.local(runnerID); c != nil {
			if err := h.callerMayUse(ctx, c.reg.OrgID, c.reg.OwnerUserID); err != nil {
				return protocol.ToolExecuteResult{}, err
			}
			res, err := h.execute(ctx, c, p, onStream)
			if err == nil || !errors.Is(err, protocol.ErrPeerClosed) || p.IdempotencyKey == "" {
				if err != nil {
					slog.WarnContext(ctx, "runner tool.execute failed", "tool_name", p.ToolName, "attempt", attempt+1, "error", err)
				}
				return res, err
			}
			slog.WarnContext(ctx, "runner peer closed mid-call, retrying", "tool_name", p.ToolName, "attempt", attempt+1)
		} else if r, ok := h.remote(ctx, runnerID); ok && r.PodID != h.podID && r.PodPeerURL != "" {
			if err := h.callerMayUse(ctx, r.OrgID, r.OwnerUserID); err != nil {
				return protocol.ToolExecuteResult{}, err
			}
			var res protocol.ToolExecuteResult
			if ferr := h.forward(ctx, r.PodPeerURL, runnerID, "tool.execute", p, &res); ferr == nil {
				return res, nil
			} else {
				slog.WarnContext(ctx, "runner peer forward failed", "tool_name", p.ToolName, "peer_pod_id", r.PodID, "attempt", attempt+1, "error", ferr)
			}
		}
		if err := h.waitBriefly(ctx, runnerID); err != nil {
			slog.WarnContext(ctx, "runner offline for tool.execute", "tool_name", p.ToolName, "error", err)
			return protocol.ToolExecuteResult{}, err
		}
	}
	slog.WarnContext(ctx, "runner offline after retry", "tool_name", p.ToolName)
	return protocol.ToolExecuteResult{}, fmt.Errorf("%w: %s", ErrRunnerOffline, runnerID)
}

func (h *Hub) waitBriefly(ctx context.Context, runnerID string) error {
	ctx, cancel := context.WithTimeout(ctx, waitOnline)
	defer cancel()
	return h.WaitForRunner(ctx, runnerID)
}

// execute calls a runner on this pod. The name may be canonical, a model name
// or a legacy one; the runner gets the name its protocol dispatches, and never
// an operation it did not advertise. A cancelled call is cancelled on the
// runner too.
func (h *Hub) execute(ctx context.Context, c *conn, p protocol.ToolExecuteParams, onStream func(protocol.ToolStreamParams)) (protocol.ToolExecuteResult, error) {
	// Recheck the live connection after reconnects and peer forwarding.
	if !c.info.IsCloud() {
		return protocol.ToolExecuteResult{}, fmt.Errorf("%w: a cloud workspace is required", tenant.ErrForbidden)
	}
	return h.sendTool(ctx, c, p, onStream)
}

func (h *Hub) sendTool(ctx context.Context, c *conn, p protocol.ToolExecuteParams, onStream func(protocol.ToolStreamParams)) (protocol.ToolExecuteResult, error) {
	ops := protocol.Ops()
	if !ops.Supports(p.ToolName, c.info.Capabilities) {
		op, known := ops.Lookup(p.ToolName)
		if !known {
			return protocol.ToolExecuteResult{ExecutionID: p.ExecutionID, Status: protocol.ToolStatusDenied, Output: "unsupported office operation: " + p.ToolName}, nil
		}
		return protocol.ToolExecuteResult{ExecutionID: p.ExecutionID, Status: protocol.ToolStatusError, Output: fmt.Sprintf(
			"runner %s does not support %s (missing capability %q, runner protocol %s); upgrade vbot-runner to %s",
			c.reg.RunnerID, op.Name, op.Capability, c.info.ProtocolVersion, protocol.CoreVersion)}, nil
	}
	p.ToolName = ops.WireName(p.ToolName, c.info.ProtocolVersion)
	if onStream != nil {
		defer c.stream(p.ExecutionID, onStream)()
	}
	var res protocol.ToolExecuteResult
	err := c.peer.Call(ctx, "tool.execute", p, &res)
	if err != nil && ctx.Err() != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = c.peer.Call(stopCtx, "tool.cancel", protocol.ToolCancelParams{ExecutionID: p.ExecutionID, Reason: "turn cancelled"}, nil)
		cancel()
		return protocol.ToolExecuteResult{}, ctx.Err()
	}
	return res, err
}

// WorkspaceSnapshot asks a runner, wherever it is connected, for a summary of
// its workspace.
func (h *Hub) WorkspaceSnapshot(ctx context.Context, runnerID string, p protocol.WorkspaceSnapshotParams) (_ protocol.WorkspaceSnapshotResult, retErr error) {
	ctx = telemetry.WithAttrs(ctx, telemetry.RunnerID(runnerID))
	ctx, span := telemetry.Tracer("control/runner").Start(ctx, "runner.rpc/workspace.snapshot")
	if p.Traceparent == "" {
		p.Traceparent = telemetry.ExtractTraceparent(ctx)
	}
	span.SetAttributes(attribute.String("runner_id", runnerID))
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	var out protocol.WorkspaceSnapshotResult
	for attempt := 0; attempt < 2; attempt++ {
		if c := h.local(runnerID); c != nil {
			if err := h.callerMayUse(ctx, c.reg.OrgID, c.reg.OwnerUserID); err != nil {
				return out, err
			}
			if !c.info.IsCloud() {
				return out, tenant.ErrForbidden
			}
			err := c.peer.Call(ctx, "workspace.snapshot", p, &out)
			return out, err
		}
		if r, ok := h.remote(ctx, runnerID); ok && r.PodID != h.podID && r.PodPeerURL != "" {
			if err := h.callerMayUse(ctx, r.OrgID, r.OwnerUserID); err != nil {
				return out, err
			}
			err := h.forward(ctx, r.PodPeerURL, runnerID, "workspace.snapshot", p, &out)
			return out, err
		}
		if err := h.waitBriefly(ctx, runnerID); err != nil {
			return out, err
		}
	}
	return out, fmt.Errorf("%w: %s", ErrRunnerOffline, runnerID)
}

// ── Pod-to-pod forwarding ───────────────────────────────────────────────────

const secretHeader = "X-VCoder-Internal-Secret"

type forwarded struct {
	OrgID    string          `json:"org_id"`
	UserID   string          `json:"user_id"`
	RunnerID string          `json:"runner_id"`
	Method   string          `json:"method"` // tool.execute | workspace.snapshot
	Params   json.RawMessage `json:"params"`
}

// forward sends a call to the pod that holds the runner.
func (h *Hub) forward(ctx context.Context, peerURL, runnerID, method string, params, out any) error {
	if h.internalSecret == "" {
		return fmt.Errorf("%w: internal peer secret is not configured", tenant.ErrForbidden)
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	caller, _ := tenant.LookupContext(ctx)
	body, _ := json.Marshal(forwarded{OrgID: caller.OrgID, UserID: caller.UserID, RunnerID: runnerID, Method: method, Params: raw})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(peerURL, "/")+"/internal/runner-rpc", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(secretHeader, h.internalSecret)
	resp, err := h.peerClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("peer pod %s returned %d: %s", peerURL, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// ServeInternalForward runs a call forwarded by another pod on a runner
// connected here. Without the shared secret it refuses everything.
func (h *Hub) ServeInternalForward(w http.ResponseWriter, r *http.Request) {
	if h.internalSecret == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get(secretHeader)), []byte(h.internalSecret)) != 1 {
		http.Error(w, "unauthorized peer call", http.StatusUnauthorized)
		return
	}
	var f forwarded
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	c := h.local(f.RunnerID)
	if c == nil {
		http.Error(w, ErrRunnerOffline.Error(), http.StatusNotFound)
		return
	}
	if (f.Method != "desktop.execute" && f.Method != "background.execute" && !c.info.IsCloud()) || checkOwner(tenant.Principal{OrgID: f.OrgID, UserID: f.UserID}, c.reg.OrgID, c.reg.OwnerUserID) != nil {
		http.Error(w, "cloud workspace unavailable", http.StatusForbidden)
		return
	}
	var out any
	switch f.Method {
	case "desktop.execute":
		var d desktopCall
		if json.Unmarshal(f.Params, &d) != nil || !desktopMatch(c.route(h), tenant.Principal{OrgID: f.OrgID, UserID: f.UserID}, d.WorkspaceKey) {
			http.Error(w, "desktop unavailable", http.StatusForbidden)
			return
		}
		res, err := h.sendTool(r.Context(), c, d.Params, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out = res
	case "background.execute":
		var d pinnedCall
		if json.Unmarshal(f.Params, &d) != nil || d.Lease == "" || d.Lease != c.lease {
			http.Error(w, "runner registration changed", http.StatusConflict)
			return
		}
		if !matchesWorkspace(c.route(h), tenant.Principal{OrgID: f.OrgID, UserID: f.UserID}, d.Workspace) {
			http.Error(w, "workspace unavailable", http.StatusForbidden)
			return
		}
		res, err := h.sendTool(r.Context(), c, d.Params, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out = res
	case "tool.execute":
		var p protocol.ToolExecuteParams
		if err := json.Unmarshal(f.Params, &p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := h.execute(r.Context(), c, p, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out = res
	case "workspace.snapshot":
		var p protocol.WorkspaceSnapshotParams
		_ = json.Unmarshal(f.Params, &p)
		var res protocol.WorkspaceSnapshotResult
		if err := c.peer.Call(r.Context(), "workspace.snapshot", p, &res); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out = res
	default:
		http.Error(w, "unsupported forward method", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
