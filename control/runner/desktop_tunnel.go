package runner

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/tunnel"
	"github.com/google/uuid"
	"github.com/hashicorp/yamux"
)

const desktopTunnelRoutePrefix = "desktop-tunnel:"

// ErrDesktopTunnelOffline indicates no active reverse desktop tunnel exists for the target sandbox.
var ErrDesktopTunnelOffline = errors.New("desktop tunnel is offline")

type desktopTunnelConn struct {
	sandboxID   string
	orgID       string
	ownerUserID string
	lease       string
	session     *yamux.Session
}

func desktopTunnelRouteKey(sandboxID string) string {
	return desktopTunnelRoutePrefix + sandboxID
}

func (c *desktopTunnelConn) route(h *Hub) cluster.RunnerRoute {
	return cluster.RunnerRoute{
		RunnerID:    desktopTunnelRouteKey(c.sandboxID),
		OrgID:       c.orgID,
		OwnerUserID: c.ownerUserID,
		Mode:        protocol.RunnerModeCloudVM,
		PodID:       h.podID,
		LeaseID:     c.lease,
		PodPeerURL:  h.podPeerURL,
		Sandboxed:   true,
	}
}

// InternalSecretHeader returns the HTTP header name used for pod-to-pod internal forwarding.
func InternalSecretHeader() string {
	return secretHeader
}

// InternalSecret returns the configured pod-to-pod shared secret.
func (h *Hub) InternalSecret() string {
	if h == nil {
		return ""
	}
	return h.internalSecret
}

// VerifyInternalSecret validates the pod-to-pod internal secret header on an incoming request.
func (h *Hub) VerifyInternalSecret(r *http.Request) bool {
	if h == nil || h.internalSecret == "" || r == nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(r.Header.Get(secretHeader)), []byte(h.internalSecret)) == 1
}

// ServeDesktopTunnelWS accepts a reverse WebSocket tunnel initiated by inside-sandbox `sandboxd`.
// It authenticates using the same device token (`VBOT_RUNNER_TOKEN`) as `/ws/runner`, establishes
// a yamux client session over the WebSocket, and publishes the route to the shared directory.
func (h *Hub) ServeDesktopTunnelWS(w http.ResponseWriter, r *http.Request) {
	sandboxID := strings.TrimSpace(r.URL.Query().Get("sandbox_id"))
	if sandboxID == "" {
		slog.WarnContext(r.Context(), "desktop tunnel rejected: missing sandbox_id", "remote_addr", r.RemoteAddr)
		http.Error(w, "missing sandbox_id", http.StatusBadRequest)
		return
	}

	orgID, ownerUserID, err := h.authenticateDesktopTunnel(r, sandboxID)
	if err != nil {
		slog.WarnContext(r.Context(), "desktop tunnel authentication failed",
			"sandbox_id", sandboxID,
			"error", err,
		)
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	ws, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		slog.WarnContext(r.Context(), "desktop tunnel websocket upgrade failed",
			"sandbox_id", sandboxID,
			"origin", r.Header.Get("Origin"),
			"error", err,
		)
		return
	}
	defer ws.Close()

	sess, err := yamux.Client(tunnel.WrapWSConn(ws), tunnel.YamuxConfig())
	if err != nil {
		slog.WarnContext(r.Context(), "desktop tunnel yamux init failed",
			"sandbox_id", sandboxID,
			"error", err,
		)
		return
	}
	defer sess.Close()

	tc := h.registerDesktopTunnel(sandboxID, orgID, ownerUserID, sess)
	defer h.unregisterDesktopTunnel(tc)

	stopRefresh := h.startDesktopTunnelRefresh(tc)
	defer close(stopRefresh)

	select {
	case <-sess.CloseChan():
	case <-r.Context().Done():
		_ = sess.Close()
	}
}

func (h *Hub) registerDesktopTunnel(sandboxID, orgID, ownerUserID string, sess *yamux.Session) *desktopTunnelConn {
	tc := &desktopTunnelConn{
		sandboxID:   sandboxID,
		orgID:       orgID,
		ownerUserID: ownerUserID,
		lease:       uuid.NewString(),
		session:     sess,
	}

	h.mu.Lock()
	if h.desktopTunnels == nil {
		h.desktopTunnels = map[string]*desktopTunnelConn{}
	}
	prev := h.desktopTunnels[sandboxID]
	h.desktopTunnels[sandboxID] = tc
	waiters := h.desktopWaiters[sandboxID]
	delete(h.desktopWaiters, sandboxID)
	h.mu.Unlock()

	for _, ch := range waiters {
		close(ch)
	}

	replacedLease := ""
	if prev != nil {
		replacedLease = prev.lease
		if prev.session != nil {
			_ = prev.session.Close()
		}
	}

	if h.dir != nil {
		if err := h.dir.PutRoute(context.Background(), tc.route(h), routeTTL); err != nil {
			slog.Warn("desktop tunnel directory publish failed",
				"sandbox_id", sandboxID,
				"lease_id", tc.lease,
				"error", err,
			)
		}
	}

	slog.Info("desktop tunnel registered",
		"sandbox_id", sandboxID,
		"org_id", orgID,
		"user_id", ownerUserID,
		"lease_id", tc.lease,
		"replaced_lease_id", replacedLease,
	)
	return tc
}

func (h *Hub) startDesktopTunnelRefresh(tc *desktopTunnelConn) chan struct{} {
	stop := make(chan struct{})
	if h.dir == nil {
		return stop
	}
	go func() {
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tc.session.CloseChan():
				return
			case <-ticker.C:
				if err := h.dir.RefreshRoute(context.Background(), tc.route(h), routeTTL); err != nil {
					slog.Warn("desktop tunnel directory refresh failed",
						"sandbox_id", tc.sandboxID,
						"lease_id", tc.lease,
						"error", err,
					)
				}
			}
		}
	}()
	return stop
}

func (h *Hub) unregisterDesktopTunnel(tc *desktopTunnelConn) {
	h.mu.Lock()
	current := h.desktopTunnels[tc.sandboxID] == tc
	if current {
		delete(h.desktopTunnels, tc.sandboxID)
	}
	h.mu.Unlock()

	if current && h.dir != nil {
		if err := h.dir.DeleteRoute(context.Background(), desktopTunnelRouteKey(tc.sandboxID), h.podID, tc.lease); err != nil {
			slog.Warn("desktop tunnel directory delete failed",
				"sandbox_id", tc.sandboxID,
				"lease_id", tc.lease,
				"error", err,
			)
		}
	}

	slog.Info("desktop tunnel disconnected",
		"sandbox_id", tc.sandboxID,
		"lease_id", tc.lease,
		"replaced", !current,
	)
}

func (h *Hub) authenticateDesktopTunnel(r *http.Request, sandboxID string) (orgID, ownerUserID string, err error) {
	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	switch {
	case h.authn != nil && h.authn.Enabled():
		p, err := h.authn.VerifyBearer(rawAuth)
		if err != nil {
			return "", "", err
		}
		if p.RunnerID == "" {
			return "", "", fmt.Errorf("desktop tunnel requires a sandbox device token")
		}
		if p.RunnerID != sandboxID {
			return "", "", fmt.Errorf("sandbox_id mismatch with device token")
		}
		h.mu.Lock()
		devGuard := h.deviceTokenGuard
		h.mu.Unlock()
		if devGuard != nil {
			if err := devGuard(r.Context(), sandboxID, p.SessionID); err != nil {
				return "", "", err
			}
		}
		return p.OrgID, p.UserID, nil
	case h.staticToken != "":
		tok := rawAuth
		if len(tok) > 7 && strings.EqualFold(tok[:7], "bearer ") {
			tok = strings.TrimSpace(tok[7:])
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(h.staticToken)) != 1 {
			return "", "", fmt.Errorf("unauthorized desktop tunnel token")
		}
		return devOrgID, "", nil
	default:
		return devOrgID, "", nil
	}
}

func (h *Hub) localDesktopTunnel(sandboxID string) *desktopTunnelConn {
	if h == nil || sandboxID == "" {
		return nil
	}
	h.mu.Lock()
	tc := h.desktopTunnels[sandboxID]
	h.mu.Unlock()
	if tc == nil || tc.session == nil || tc.session.IsClosed() {
		return nil
	}
	return tc
}

// HasLocalDesktopTunnel reports whether this pod currently holds an open desktop tunnel for `sandboxID`.
func (h *Hub) HasLocalDesktopTunnel(sandboxID string) bool {
	return h.localDesktopTunnel(sandboxID) != nil
}

// DesktopTunnelOnline reports whether a live desktop reverse tunnel exists for `sandboxID`
// on this pod or on a reachable peer pod in the shared cluster directory.
func (h *Hub) DesktopTunnelOnline(ctx context.Context, sandboxID string) bool {
	if h.localDesktopTunnel(sandboxID) != nil {
		return true
	}
	_, ok := h.DesktopTunnelPeerURL(ctx, sandboxID)
	return ok
}

// WaitDesktopTunnelOnline waits up to `timeout` (defaulting to `waitOnline`) for a desktop
// reverse tunnel to appear on this pod or in the shared cluster directory.
func (h *Hub) WaitDesktopTunnelOnline(ctx context.Context, sandboxID string, timeout time.Duration) bool {
	if h == nil || sandboxID == "" {
		return false
	}
	if h.DesktopTunnelOnline(ctx, sandboxID) {
		return true
	}
	if timeout <= 0 {
		timeout = waitOnline
	}

	ch := make(chan struct{})
	h.mu.Lock()
	if tc := h.desktopTunnels[sandboxID]; tc != nil && tc.session != nil && !tc.session.IsClosed() {
		h.mu.Unlock()
		return true
	}
	if h.desktopWaiters == nil {
		h.desktopWaiters = map[string][]chan struct{}{}
	}
	h.desktopWaiters[sandboxID] = append(h.desktopWaiters[sandboxID], ch)
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		list := h.desktopWaiters[sandboxID]
		for i, w := range list {
			if w == ch {
				h.desktopWaiters[sandboxID] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(h.desktopWaiters[sandboxID]) == 0 {
			delete(h.desktopWaiters, sandboxID)
		}
		h.mu.Unlock()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var pollC <-chan time.Time
	if h.dir != nil {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		pollC = ticker.C
	}

	for {
		select {
		case <-ch:
			return true
		case <-pollC:
			if h.DesktopTunnelOnline(ctx, sandboxID) {
				return true
			}
		case <-timer.C:
			return h.DesktopTunnelOnline(ctx, sandboxID)
		case <-ctx.Done():
			return false
		}
	}
}

// DesktopTunnelPeerURL returns the peer pod URL holding the desktop tunnel for `sandboxID`
// when it is connected to another pod.
func (h *Hub) DesktopTunnelPeerURL(ctx context.Context, sandboxID string) (string, bool) {
	if h == nil || h.dir == nil || sandboxID == "" {
		return "", false
	}
	r, ok, err := h.dir.GetRoute(ctx, desktopTunnelRouteKey(sandboxID))
	if err != nil || !ok || r.PodID == h.podID || r.PodPeerURL == "" {
		return "", false
	}
	return r.PodPeerURL, true
}

// DialDesktopTunnel opens a new multiplexed yamux stream to the sandbox connected to this pod.
func (h *Hub) DialDesktopTunnel(ctx context.Context, sandboxID string) (net.Conn, error) {
	tc := h.localDesktopTunnel(sandboxID)
	if tc == nil {
		return nil, fmt.Errorf("%w: %s", ErrDesktopTunnelOffline, sandboxID)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stream, err := tc.session.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open desktop tunnel stream: %w", err)
	}
	return stream, nil
}
