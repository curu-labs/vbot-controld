// Package runner connects controld to vbot-runner computers: desktops and
// cloud sandboxes dial in over WebSocket and controld calls their operations.
// With several pods, a shared directory says which pod holds each runner and
// calls are forwarded there.
package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

var ErrRunnerOffline = errors.New("target runner is offline")

const (
	routeTTL          = 30 * time.Second
	heartbeatInterval = 5 * time.Second
	// waitOnline bounds how long a call waits for a reconnecting runner.
	waitOnline = 3 * time.Second
)

// RunnerSummary is an online runner as clients list it.
type RunnerSummary struct {
	RunnerID      string              `json:"runner_id"`
	Mode          protocol.RunnerMode `json:"mode"`
	Hostname      string              `json:"hostname"`
	OS            string              `json:"os"`
	Arch          string              `json:"arch"`
	WorkspaceRoot string              `json:"workspace_root"`
	// Capabilities include those implied by an old protocol version.
	Capabilities    []string `json:"capabilities"`
	ProtocolVersion string   `json:"protocol_version"`
	RunnerVersion   string   `json:"runner_version,omitempty"`
	Sandboxed       bool     `json:"sandboxed"`
	LastSeenMs      int64    `json:"last_seen_ms"`
}

// RunnerInfo is what the negotiation settled for a runner.
type RunnerInfo struct {
	Mode            protocol.RunnerMode
	Capabilities    []string
	ProtocolVersion string
	Sandboxed       bool
}

func (info RunnerInfo) IsCloud() bool {
	return info.Mode == protocol.RunnerModeCloudVM && info.Sandboxed
}

type HubOptions struct {
	PodID      string
	PodPeerURL string
	// Directory is shared by all pods; nil for a single pod.
	Directory     cluster.RunnerDirectory
	Authenticator tenant.TokenVerifier
	// InternalSecret authenticates calls forwarded between pods.
	InternalSecret string
	PeerHTTPClient *http.Client
}

// Hub holds this pod's runner connections.
type Hub struct {
	staticToken    string
	podID          string
	podPeerURL     string
	dir            cluster.RunnerDirectory
	authn          tenant.TokenVerifier
	internalSecret string
	peerClient     *http.Client
	upgrader       websocket.Upgrader

	cloudOnline      func(orgID, userID, runnerID string)
	registerDesktop  func(context.Context, protocol.RunnerRegisterParams) error
	principalGuard   func(context.Context, tenant.Principal) error
	deviceTokenGuard func(ctx context.Context, sandboxID, tokenID string) error
	mu               sync.Mutex
	runners          map[string]*conn
	waiters          map[string][]chan struct{}
	desktopTunnels   map[string]*desktopTunnelConn
	desktopWaiters   map[string][]chan struct{}
}

// SetCloudOnline wakes durable work after a machine becomes routable.
func (h *Hub) SetCloudOnline(f func(orgID, userID, runnerID string)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cloudOnline = f
}

// SetDesktopRegistration installs the durable registry before serving sockets.
func (h *Hub) SetDesktopRegistration(f func(context.Context, protocol.RunnerRegisterParams) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.registerDesktop = f
}

// SetPrincipalGuard validates authenticated user principals on desktop runner
// connections (e.g. rejecting disabled accounts or revoked login sessions).
func (h *Hub) SetPrincipalGuard(f func(context.Context, tenant.Principal) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.principalGuard = f
}

// SetDeviceTokenGuard validates cloud sandbox device tokens against active sandbox instances
// so hibernated, destroyed, or superseded sandboxes cannot reconnect with old tokens.
func (h *Hub) SetDeviceTokenGuard(f func(ctx context.Context, sandboxID, tokenID string) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.deviceTokenGuard = f
}

// DisconnectUserRunners closes any runner connections currently owned by `(orgID, userID)`.
func (h *Hub) DisconnectUserRunners(orgID, userID string) {
	h.mu.Lock()
	var victims []*protocol.Peer
	for _, c := range h.runners {
		if c.reg.OrgID == orgID && c.reg.OwnerUserID == userID && c.peer != nil {
			victims = append(victims, c.peer)
		}
	}
	h.mu.Unlock()
	for _, peer := range victims {
		peer.Close()
	}
}

// NewHub is a single-pod hub; a non-empty token is required from runners when
// no authenticator is configured.
func NewHub(staticToken string) *Hub { return NewClusterHub(staticToken, HubOptions{}) }

func NewClusterHub(staticToken string, o HubOptions) *Hub {
	if o.PodID == "" {
		o.PodID = "pod_" + uuid.NewString()[:8]
	}
	if o.PeerHTTPClient == nil {
		o.PeerHTTPClient = &http.Client{
			Timeout:   90 * time.Second,
			Transport: telemetry.NewHTTPTransport(nil),
		}
	}
	return &Hub{
		staticToken:    staticToken,
		podID:          o.PodID,
		podPeerURL:     strings.TrimRight(o.PodPeerURL, "/"),
		dir:            o.Directory,
		authn:          o.Authenticator,
		internalSecret: o.InternalSecret,
		peerClient:     o.PeerHTTPClient,
		upgrader: websocket.Upgrader{
			// Runners are non-browser daemons (vbot-runner) that never send an Origin header;
			// rejecting non-empty Origins blocks cross-site browser WebSocket CSRF probing.
			CheckOrigin: func(r *http.Request) bool {
				return strings.TrimSpace(r.Header.Get("Origin")) == ""
			},
		},
		runners:        map[string]*conn{},
		waiters:        map[string][]chan struct{}{},
		desktopTunnels: map[string]*desktopTunnelConn{},
		desktopWaiters: map[string][]chan struct{}{},
	}
}

func (h *Hub) local(runnerID string) *conn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.runners[runnerID]
}

// remote is the directory route of a runner connected to another pod.
func (h *Hub) remote(ctx context.Context, runnerID string) (cluster.RunnerRoute, bool) {
	if h.dir == nil {
		return cluster.RunnerRoute{}, false
	}
	r, ok, err := h.dir.GetRoute(ctx, runnerID)
	if err != nil || !ok {
		return cluster.RunnerRoute{}, false
	}
	return r, true
}

// owner of a runner connected here or on another pod.
func (h *Hub) owner(ctx context.Context, runnerID string) (orgID, userID string, ok bool) {
	if c := h.local(runnerID); c != nil {
		return c.reg.OrgID, c.reg.OwnerUserID, true
	}
	if r, ok := h.remote(ctx, runnerID); ok {
		return r.OrgID, r.OwnerUserID, true
	}
	return "", "", false
}

// AuthorizeRunnerAccess refuses a runner that belongs to another org or user.
// Unknown runners are allowed (they may connect later and are checked then).
func (h *Hub) AuthorizeRunnerAccess(ctx context.Context, caller tenant.Principal, runnerID string) error {
	if runnerID == "" {
		return nil
	}
	if org, user, ok := h.owner(ctx, runnerID); ok {
		return checkOwner(caller, org, user)
	}
	return nil
}

// LookupRunnerOwner reports the owner of an online runner on any pod.
func (h *Hub) LookupRunnerOwner(ctx context.Context, runnerID string) (orgID, ownerUserID string, found bool) {
	if h == nil || runnerID == "" {
		return "", "", false
	}
	return h.owner(ctx, runnerID)
}

// AdminRunnerSummary is an online runner returned to platform administrators.
type AdminRunnerSummary struct {
	RunnerID      string              `json:"runner_id"`
	OrgID         string              `json:"org_id"`
	OwnerUserID   string              `json:"owner_user_id"`
	Mode          protocol.RunnerMode `json:"mode"`
	Hostname      string              `json:"hostname,omitempty"`
	OS            string              `json:"os,omitempty"`
	Arch          string              `json:"arch,omitempty"`
	WorkspaceRoot string              `json:"workspace_root,omitempty"`
	Sandboxed     bool                `json:"sandboxed"`
	RunnerVersion string              `json:"runner_version,omitempty"`
	LastSeenMs    int64               `json:"last_seen_ms"`
}

// ListRunnersForOrg lists online runners connected to this pod belonging to `orgID`
// (or all orgs when `orgID == ""`).
func (h *Hub) ListRunnersForOrg(orgID string) []AdminRunnerSummary {
	if h == nil {
		return []AdminRunnerSummary{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]AdminRunnerSummary, 0, len(h.runners))
	for _, c := range h.runners {
		if orgID != "" && c.reg.OrgID != "" && c.reg.OrgID != orgID {
			continue
		}
		out = append(out, AdminRunnerSummary{
			RunnerID:      c.reg.RunnerID,
			OrgID:         c.reg.OrgID,
			OwnerUserID:   c.reg.OwnerUserID,
			Mode:          c.reg.Mode,
			Hostname:      c.reg.Hostname,
			OS:            c.reg.OS,
			Arch:          c.reg.Arch,
			WorkspaceRoot: c.reg.WorkspaceRoot,
			Sandboxed:     c.info.Sandboxed,
			RunnerVersion: c.reg.RunnerVersion,
			LastSeenMs:    c.lastSeen.UnixMilli(),
		})
	}
	return out
}

// ListRunners lists the caller's runners connected to this pod.
func (h *Hub) ListRunners(_ context.Context, caller tenant.Principal) []RunnerSummary {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]RunnerSummary, 0, len(h.runners))
	for _, c := range h.runners {
		if checkOwner(caller, c.reg.OrgID, c.reg.OwnerUserID) != nil {
			continue
		}
		out = append(out, RunnerSummary{
			RunnerID: c.reg.RunnerID, Mode: c.reg.Mode, Hostname: c.reg.Hostname, OS: c.reg.OS, Arch: c.reg.Arch,
			WorkspaceRoot: c.reg.WorkspaceRoot, Capabilities: c.info.Capabilities, ProtocolVersion: c.info.ProtocolVersion,
			RunnerVersion: c.reg.RunnerVersion, Sandboxed: c.info.Sandboxed, LastSeenMs: c.lastSeen.UnixMilli(),
		})
	}
	return out
}

// RunnerInfo of an online runner on any pod.
func (h *Hub) RunnerInfo(ctx context.Context, runnerID string) (RunnerInfo, bool) {
	if h == nil || runnerID == "" {
		return RunnerInfo{}, false
	}
	if c := h.local(runnerID); c != nil {
		return c.info, true
	}
	if r, ok := h.remote(ctx, runnerID); ok {
		return RunnerInfo{Mode: r.Mode, Capabilities: r.Capabilities, ProtocolVersion: protocol.EffectiveProtocolVersion(r.ProtocolVersion), Sandboxed: r.Sandboxed}, true
	}
	return RunnerInfo{}, false
}

// WaitForRunner returns once the runner is online here or on another pod.
func (h *Hub) WaitForRunner(ctx context.Context, runnerID string) error {
	h.mu.Lock()
	if h.runners[runnerID] != nil {
		h.mu.Unlock()
		return nil
	}
	ready := make(chan struct{})
	h.waiters[runnerID] = append(h.waiters[runnerID], ready)
	h.mu.Unlock()

	poll := time.NewTicker(40 * time.Millisecond)
	defer poll.Stop()
	for {
		if _, ok := h.remote(ctx, runnerID); ok {
			return nil
		}
		select {
		case <-ready:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("%w: %s", ErrRunnerOffline, runnerID)
		case <-poll.C:
		}
	}
}

func checkOwner(caller tenant.Principal, orgID, ownerUserID string) error {
	if orgID != "" && caller.OrgID != "" && orgID != caller.OrgID {
		return tenant.ErrForbidden
	}
	if ownerUserID != "" && caller.UserID != "" && caller.UserID != ownerUserID {
		return fmt.Errorf("%w: runner belongs to another user", tenant.ErrForbidden)
	}
	return nil
}

// callerMayUse checks the principal in ctx, when authentication is on.
func (h *Hub) callerMayUse(ctx context.Context, orgID, ownerUserID string) error {
	if h.authn == nil || !h.authn.Enabled() {
		return nil
	}
	if caller, ok := tenant.LookupContext(ctx); ok {
		return checkOwner(caller, orgID, ownerUserID)
	}
	return nil
}
