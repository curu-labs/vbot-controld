package runner

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"

	"github.com/google/uuid"
)

// conn is one registered runner connection.
type conn struct {
	reg      protocol.RunnerRegisterParams // OrgID/OwnerUserID come from the token
	info     RunnerInfo
	lease    string
	peer     *protocol.Peer
	lastSeen time.Time // guarded by Hub.mu

	streamMu sync.Mutex
	streams  map[string]func(protocol.ToolStreamParams) // execution id → output sink
}

func (c *conn) route(h *Hub) cluster.RunnerRoute {
	return cluster.RunnerRoute{
		RunnerID: c.reg.RunnerID, OrgID: c.reg.OrgID, OwnerUserID: c.reg.OwnerUserID, Mode: c.reg.Mode,
		PodID: h.podID, LeaseID: c.lease, PodPeerURL: h.podPeerURL, WorkspaceKey: c.reg.WorkspaceKey(),
		Capabilities: c.info.Capabilities, ProtocolVersion: c.info.ProtocolVersion, Sandboxed: c.info.Sandboxed,
	}
}

func (c *conn) stream(executionID string, sink func(protocol.ToolStreamParams)) (stop func()) {
	c.streamMu.Lock()
	c.streams[executionID] = sink
	c.streamMu.Unlock()
	return func() {
		c.streamMu.Lock()
		delete(c.streams, executionID)
		c.streamMu.Unlock()
	}
}

func (c *conn) deliver(chunk protocol.ToolStreamParams) {
	c.streamMu.Lock()
	sink := c.streams[chunk.ExecutionID]
	c.streamMu.Unlock()
	if sink != nil {
		sink(chunk)
	}
}

// session is the state of one WebSocket while it lives. mu orders registration
// against the connection closing, so a late registration never publishes a
// dead connection.
type session struct {
	h      *Hub
	r      *http.Request
	peer   *protocol.Peer
	mu     sync.Mutex
	closed bool
	bound  *conn
}

// ServeWS serves one runner connection: runner.register, then heartbeats and
// tool output streams; controld calls the runner over the same socket.
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	ws, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	s := &session{h: h, r: r}
	s.peer = protocol.NewPeer(ws, s.onRequest, s.onNotify)
	_ = s.peer.Serve(r.Context())
	s.close()
}

func (s *session) onRequest(ctx context.Context, method string, params json.RawMessage) (any, *protocol.RpcError) {
	if method != "runner.register" {
		return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}
	}
	var reg protocol.RunnerRegisterParams
	if err := json.Unmarshal(params, &reg); err != nil || reg.RunnerID == "" {
		return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid runner.register"}
	}
	// Versions first: an outdated runner learns what to upgrade rather than
	// failing authentication.
	if rej := protocol.CheckRunnerProtocol(reg.ProtocolVersion); rej != nil {
		slog.WarnContext(ctx, "runner registration rejected by protocol version",
			"runner_id", reg.RunnerID,
			"protocol_version", reg.ProtocolVersion,
			"reason", rej.Message,
		)
		return nil, rej
	}
	if err := s.h.authenticate(s.r, &reg); err != nil {
		slog.WarnContext(ctx, "runner authentication failed",
			"runner_id", reg.RunnerID,
			"mode", reg.Mode,
			"error", err,
		)
		return nil, &protocol.RpcError{Code: -32001, Message: err.Error()}
	}

	if reg.Mode == protocol.RunnerModeDesktopLocal && reg.OwnerUserID != "" {
		s.h.mu.Lock()
		register := s.h.registerDesktop
		s.h.mu.Unlock()
		if register != nil {
			public := reg
			public.AuthToken = ""
			if err := register(ctx, public); err != nil {
				slog.ErrorContext(ctx, "runner desktop registration failed",
					"runner_id", reg.RunnerID,
					"org_id", reg.OrgID,
					"user_id", reg.OwnerUserID,
					"error", err,
				)
				return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "desktop registration failed"}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "connection closed"}
	}
	proto := protocol.EffectiveProtocolVersion(reg.ProtocolVersion)
	c := &conn{
		reg:      reg,
		info:     RunnerInfo{Mode: reg.Mode, Capabilities: protocol.Ops().Capabilities(reg.Capabilities, proto), ProtocolVersion: proto, Sandboxed: reg.IsSandboxed()},
		lease:    "lease_" + uuid.NewString(),
		peer:     s.peer,
		lastSeen: time.Now(),
		streams:  map[string]func(protocol.ToolStreamParams){},
	}
	res := protocol.RunnerRegisterResult{LeaseID: c.lease, HeartbeatIntervalMs: uint64(heartbeatInterval.Milliseconds()), ServerVersion: protocol.CoreVersion}
	if reg.ProtocolVersion != "" {
		// Only runners that negotiate get the field.
		res.ProtocolVersion = protocol.ProtocolVersion
	}
	// The runner drops requests that reach it before its registration result,
	// so it becomes routable only after the result is written.
	return protocol.AfterResponse{Result: res, After: func() { s.publish(c) }}, nil
}

func (s *session) publish(c *conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	h := s.h
	h.mu.Lock()
	if prev := h.runners[c.reg.RunnerID]; prev != nil && prev.peer != s.peer {
		prev.peer.Close() // the runner reconnected; the old socket goes
	}
	h.runners[c.reg.RunnerID] = c
	for _, ready := range h.waiters[c.reg.RunnerID] {
		close(ready)
	}
	delete(h.waiters, c.reg.RunnerID)
	onCloud := h.cloudOnline
	h.mu.Unlock()
	s.bound = c
	if h.dir != nil {
		if err := h.dir.PutRoute(context.Background(), c.route(h), routeTTL); err != nil {
			slog.Warn("runner route publish failed", "runner_id", c.reg.RunnerID, "lease_id", c.lease, "error", err)
		}
	}
	slog.Info("runner online",
		"runner_id", c.reg.RunnerID,
		"org_id", c.reg.OrgID,
		"user_id", c.reg.OwnerUserID,
		"mode", c.reg.Mode,
		"protocol_version", c.info.ProtocolVersion,
		"lease_id", c.lease,
	)
	if onCloud != nil && c.info.IsCloud() && c.reg.OwnerUserID != "" {
		onCloud(c.reg.OrgID, c.reg.OwnerUserID, c.reg.RunnerID)
	}
}

func (s *session) onNotify(method string, params json.RawMessage) {
	h := s.h
	switch method {
	case "runner.heartbeat":
		var hb protocol.RunnerHeartbeatParams
		if json.Unmarshal(params, &hb) != nil {
			return
		}
		h.mu.Lock()
		c := h.runners[hb.RunnerID]
		current := c != nil && c.peer == s.peer && c.lease == hb.LeaseID
		if current {
			c.lastSeen = time.Now()
		}
		h.mu.Unlock()
		if current && h.dir != nil {
			_ = h.dir.RefreshRoute(context.Background(), c.route(h), routeTTL)
		}
	case "tool.stream":
		var chunk protocol.ToolStreamParams
		s.mu.Lock()
		c := s.bound
		s.mu.Unlock()
		if c != nil && json.Unmarshal(params, &chunk) == nil {
			c.deliver(chunk)
		}
	}
}

// close forgets the connection unless the runner already reconnected; the
// directory only deletes a route of this lease.
func (s *session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	c := s.bound
	if c == nil {
		return
	}
	h := s.h
	h.mu.Lock()
	current := h.runners[c.reg.RunnerID] == c
	if current {
		delete(h.runners, c.reg.RunnerID)
	}
	h.mu.Unlock()
	if current && h.dir != nil {
		_ = h.dir.DeleteRoute(context.Background(), c.reg.RunnerID, h.podID, c.lease)
	}
	slog.Info("runner disconnected",
		"runner_id", c.reg.RunnerID,
		"org_id", c.reg.OrgID,
		"user_id", c.reg.OwnerUserID,
		"mode", c.reg.Mode,
		"lease_id", c.lease,
		"replaced", !current,
	)
}

// authenticate binds the runner to its owner:
//   - with JWT auth on, the device token decides the owner, and its runner id
//     must match (see deviceAllows);
//   - otherwise a static token, when configured, must match;
//   - otherwise (tests only: the server requires a JWT secret) the runner is
//     unowned in devOrgID.
func (h *Hub) authenticate(r *http.Request, reg *protocol.RunnerRegisterParams) error {
	token := reg.AuthToken
	if token == "" {
		token = r.Header.Get("Authorization")
	}
	switch {
	case h.authn != nil && h.authn.Enabled():
		p, err := h.authn.VerifyBearer(token)
		if err != nil {
			return err
		}
		if reg.Mode == protocol.RunnerModeCloudVM && p.RunnerID == "" {
			return fmt.Errorf("cloud runner requires a device token")
		}
		if !deviceAllows(p.RunnerID, *reg) {
			return fmt.Errorf("runner_id mismatch with device token")
		}
		h.mu.Lock()
		guard := h.principalGuard
		devGuard := h.deviceTokenGuard
		h.mu.Unlock()
		if guard != nil && p.RunnerID == "" {
			if err := guard(r.Context(), p); err != nil {
				return err
			}
		}
		if devGuard != nil && reg.Mode == protocol.RunnerModeCloudVM {
			if err := devGuard(r.Context(), reg.RunnerID, p.SessionID); err != nil {
				return err
			}
		}
		reg.OrgID, reg.OwnerUserID = p.OrgID, p.UserID
	case h.staticToken != "":
		if reg.AuthToken != h.staticToken {
			return fmt.Errorf("unauthorized runner token")
		}
	}
	if reg.OrgID == "" {
		reg.OrgID = devOrgID
	}
	return nil
}

// deviceAllows: a device token admits its own runner id, or — for a desktop —
// "<id>::workspace::<sha256 of the workspace path>", the id the desktop derives
// per opened workspace. Any other id is refused.
func deviceAllows(tokenRunnerID string, reg protocol.RunnerRegisterParams) bool {
	if tokenRunnerID == "" || tokenRunnerID == reg.RunnerID {
		return true
	}
	if reg.Mode != protocol.RunnerModeDesktopLocal || reg.WorkspaceRoot == "" {
		return false
	}
	return reg.RunnerID == fmt.Sprintf("%s::workspace::%x", tokenRunnerID, sha256.Sum256([]byte(reg.WorkspaceRoot)))
}

// devOrgID owns runners registered without authentication, which only happens
// in tests: the server refuses to start without a JWT secret.
const devOrgID = "org_default"
