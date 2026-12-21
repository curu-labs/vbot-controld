package controlhttp

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/runner"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

const (
	desktopTicketAud     = "desktop_ticket"
	desktopSessionAud    = "desktop_session"
	desktopCookieName    = "vbot_desktop_session"
	desktopProxyPrefix   = "/api/v1/machine/desktop/proxy"
	desktopLaunchPath    = "/api/v1/machine/desktop/launch"
	desktopInternalPath  = "/internal/desktop-proxy"
	desktopTicketTTL     = 2 * time.Minute
	desktopSessionTTL    = 12 * time.Hour
	desktopTouchInterval = 1 * time.Minute
	codeMachineNotReady  = "machine_not_ready"
)

var desktopTunnelWaitTimeout = 3 * time.Second

type desktopTokenClaims struct {
	Aud       string `json:"aud"`
	OrgID     string `json:"org_id"`
	UserID    string `json:"user_id"`
	SandboxID string `json:"sandbox_id"`
	ExpUnix   int64  `json:"exp"`
}

func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
	if proto == "https" {
		return true
	}
	if proto == "http" {
		return false
	}
	return r.TLS != nil
}

func isWebSocketUpgrade(r *http.Request) bool {
	if r == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, token := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

// handleMachineDesktopSession handles `POST /api/v1/machine/desktop/session`.
// It verifies that the caller's dedicated cloud machine is online and its reverse
// desktop tunnel is connected, then issues a short-lived launch ticket URL.
func (cp *Server) handleMachineDesktopSession(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Sandboxes == nil {
		abortHTTPError(c, internalErr("cloud machine pool is not enabled on this server"))
		return
	}
	if cp.Authn == nil || !cp.Authn.Enabled() {
		abortHTTPError(c, internalErr("authenticator is not configured"))
		return
	}

	machineID := providersvc.UserMachineID(caller)
	var readyInst *providermodel.SandboxInstance
	for _, inst := range cp.Sandboxes.ListForUser(caller) {
		if inst.SandboxID == machineID || inst.Persistent {
			copyInst := inst
			readyInst = &copyInst
			break
		}
	}
	if readyInst == nil || readyInst.Status != providermodel.StatusReady {
		status := ""
		if readyInst != nil {
			status = string(readyInst.Status)
		}
		slog.WarnContext(ctx, "desktop session rejected: machine not ready",
			"sandbox_id", machineID,
			"machine_status", status,
		)
		response.AbortCodeJSON(c, http.StatusConflict, codeMachineNotReady, "云电脑尚未就绪，请先唤醒云电脑")
		return
	}

	ctx = telemetry.WithAttrs(ctx, telemetry.SandboxID(readyInst.SandboxID))
	c.Request = c.Request.WithContext(ctx)

	if cp.Runners == nil || !cp.Runners.WaitDesktopTunnelOnline(ctx, readyInst.SandboxID, desktopTunnelWaitTimeout) {
		slog.WarnContext(ctx, "desktop session rejected: desktop tunnel offline")
		response.AbortCodeJSON(c, http.StatusConflict, codeMachineNotReady, "云电脑桌面通道尚未就绪，请稍后重试")
		return
	}

	ticket, err := cp.Authn.SignScopedToken(desktopTokenClaims{
		Aud:       desktopTicketAud,
		OrgID:     caller.OrgID,
		UserID:    caller.UserID,
		SandboxID: readyInst.SandboxID,
		ExpUnix:   time.Now().Add(desktopTicketTTL).Unix(),
	})
	if err != nil {
		slog.ErrorContext(ctx, "desktop session ticket sign failed", "error", err)
		abortHTTPError(c, internalErr("failed to sign desktop ticket: "+err.Error()))
		return
	}

	slog.InfoContext(ctx, "desktop session issued",
		"ticket_ttl_s", int(desktopTicketTTL.Seconds()),
	)
	c.JSON(http.StatusOK, gin.H{
		"vnc_url": desktopLaunchPath + "?ticket=" + url.QueryEscape(ticket),
	})
}

// handleMachineDesktopLaunch handles `GET /api/v1/machine/desktop/launch?ticket=...`.
// It exchanges the short-lived ticket for an HttpOnly session cookie scoped to the desktop proxy
// prefix and redirects the iframe to the proxied noVNC entry page.
func (cp *Server) handleMachineDesktopLaunch(c *gin.Context) {
	ctx := c.Request.Context()
	if cp.Authn == nil || !cp.Authn.Enabled() {
		abortHTTPError(c, unauthorizedErr("authenticator is not configured"))
		return
	}
	ticket := strings.TrimSpace(c.Query("ticket"))
	var claims desktopTokenClaims
	if err := cp.Authn.VerifyScopedToken(ticket, desktopTicketAud, &claims); err != nil ||
		claims.OrgID == "" || claims.UserID == "" || claims.SandboxID == "" {
		slog.WarnContext(ctx, "desktop launch ticket rejected", "error", err)
		abortHTTPError(c, unauthorizedErr("invalid or expired desktop launch ticket"))
		return
	}

	ctx = telemetry.WithAttrs(ctx,
		telemetry.OrgID(claims.OrgID),
		telemetry.UserID(claims.UserID),
		telemetry.SandboxID(claims.SandboxID),
	)
	c.Request = c.Request.WithContext(ctx)

	caller := tenant.Principal{OrgID: claims.OrgID, UserID: claims.UserID}
	if local := cp.LocalAuth; local != nil && local.IsUserDisabled(ctx, caller) {
		slog.WarnContext(ctx, "desktop launch rejected: user disabled")
		abortHTTPError(c, forbiddenErr("账号已被管理员禁用"))
		return
	}

	sessionTok, err := cp.Authn.SignScopedToken(desktopTokenClaims{
		Aud:       desktopSessionAud,
		OrgID:     claims.OrgID,
		UserID:    claims.UserID,
		SandboxID: claims.SandboxID,
		ExpUnix:   time.Now().Add(desktopSessionTTL).Unix(),
	})
	if err != nil {
		slog.ErrorContext(ctx, "desktop session cookie sign failed", "error", err)
		abortHTTPError(c, internalErr("failed to sign desktop session: "+err.Error()))
		return
	}

	secure := isHTTPSRequest(c.Request)
	sameSite := http.SameSiteLaxMode
	if secure {
		sameSite = http.SameSiteNoneMode
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     desktopCookieName,
		Value:    sessionTok,
		Path:     desktopProxyPrefix,
		MaxAge:   int(desktopSessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: sameSite,
	})
	c.Header("Cache-Control", "no-store")

	slog.InfoContext(ctx, "desktop session launched", "secure_cookie", secure)
	wsPath := strings.TrimPrefix(desktopProxyPrefix, "/") + "/websockify"
	redirectTarget := desktopProxyPrefix + "/vnc.html?autoconnect=1&reconnect=1&reconnect_delay=2000&resize=scale&path=" + url.QueryEscape(wsPath)
	c.Redirect(http.StatusFound, redirectTarget)
}

// handleMachineDesktopProxy handles `GET/HEAD /api/v1/machine/desktop/proxy/*filepath`.
// It authenticates the desktop session cookie, keeps the sandbox alive during active sessions,
// and forwards both HTTP assets and WebSocket traffic over the sandbox's reverse yamux tunnel
// (either locally on this pod or via peer pod forwarding in multi-replica deployments).
func (cp *Server) handleMachineDesktopProxy(c *gin.Context) {
	ctx := c.Request.Context()
	if cp.Authn == nil || !cp.Authn.Enabled() {
		abortHTTPError(c, unauthorizedErr("authenticator is not configured"))
		return
	}
	cookie, err := c.Request.Cookie(desktopCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		slog.WarnContext(ctx, "desktop proxy auth rejected: missing cookie", "path", c.Request.URL.Path)
		abortHTTPError(c, unauthorizedErr("missing desktop session cookie"))
		return
	}
	var claims desktopTokenClaims
	if err := cp.Authn.VerifyScopedToken(cookie.Value, desktopSessionAud, &claims); err != nil ||
		claims.OrgID == "" || claims.UserID == "" || claims.SandboxID == "" {
		slog.WarnContext(ctx, "desktop proxy auth rejected: invalid cookie", "path", c.Request.URL.Path, "error", err)
		abortHTTPError(c, unauthorizedErr("invalid or expired desktop session"))
		return
	}

	ctx = telemetry.WithAttrs(ctx,
		telemetry.OrgID(claims.OrgID),
		telemetry.UserID(claims.UserID),
		telemetry.SandboxID(claims.SandboxID),
	)
	c.Request = c.Request.WithContext(ctx)

	caller := tenant.Principal{OrgID: claims.OrgID, UserID: claims.UserID}
	if local := cp.LocalAuth; local != nil && local.IsUserDisabled(ctx, caller) {
		slog.WarnContext(ctx, "desktop proxy rejected: user disabled", "path", c.Request.URL.Path)
		abortHTTPError(c, forbiddenErr("账号已被管理员禁用"))
		return
	}
	if cp.Sandboxes == nil || cp.Runners == nil {
		slog.WarnContext(ctx, "desktop proxy rejected: sandbox pool or runner hub unavailable")
		response.AbortCodeJSON(c, http.StatusServiceUnavailable, codeMachineNotReady, "cloud machine pool is not enabled")
		return
	}

	upstreamPath := c.Param("filepath")
	if upstreamPath == "" {
		upstreamPath = "/"
	}

	routeMode, peerURL, ok := cp.resolveDesktopRoute(ctx, claims.SandboxID)
	if !ok {
		slog.WarnContext(ctx, "desktop proxy rejected: tunnel offline", "path", upstreamPath)
		response.AbortCodeJSON(c, http.StatusBadGateway, codeMachineNotReady, "云电脑桌面通道不可达，请重试或重新唤醒")
		return
	}

	if isWebSocketUpgrade(c.Request) {
		releaseView := cp.Sandboxes.View(claims.SandboxID)
		defer releaseView()
		cp.Sandboxes.Touch(claims.SandboxID)

		wsStart := time.Now()
		slog.InfoContext(ctx, "desktop vnc ws connected",
			"path", upstreamPath,
			"route", routeMode,
			"peer_url", peerURL,
		)
		defer func() {
			slog.InfoContext(ctx, "desktop vnc ws disconnected",
				"path", upstreamPath,
				"route", routeMode,
				"peer_url", peerURL,
				"duration_ms", time.Since(wsStart).Milliseconds(),
			)
		}()

		stopKeepalive := make(chan struct{})
		defer close(stopKeepalive)
		go func() {
			ticker := time.NewTicker(desktopTouchInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-stopKeepalive:
					return
				case <-ticker.C:
					cp.Sandboxes.Touch(claims.SandboxID)
				}
			}
		}()
	} else {
		cp.Sandboxes.Touch(claims.SandboxID)
	}

	if routeMode == "peer" {
		cp.serveDesktopPeerProxy(c, peerURL, claims.SandboxID, upstreamPath)
		return
	}
	cp.serveDesktopTunnelProxy(c, claims.SandboxID, upstreamPath)
}

// handleInternalDesktopProxy handles `GET/HEAD /internal/desktop-proxy/:sandbox_id/*filepath`.
// It accepts requests forwarded by another controld pod (authenticated by the shared internal
// secret) and proxies them directly over this pod's local yamux tunnel.
func (cp *Server) handleInternalDesktopProxy(c *gin.Context) {
	ctx := c.Request.Context()
	if cp.Runners == nil || !cp.Runners.VerifyInternalSecret(c.Request) {
		slog.WarnContext(ctx, "internal desktop proxy rejected: invalid secret",
			"path", c.Request.URL.Path,
			"remote_addr", c.Request.RemoteAddr,
		)
		http.Error(c.Writer, "unauthorized peer call", http.StatusUnauthorized)
		return
	}
	sandboxID := strings.TrimSpace(c.Param("sandbox_id"))
	if sandboxID == "" {
		slog.WarnContext(ctx, "internal desktop proxy rejected: missing sandbox_id", "path", c.Request.URL.Path)
		http.Error(c.Writer, "missing sandbox_id", http.StatusBadRequest)
		return
	}
	upstreamPath := c.Param("filepath")
	if upstreamPath == "" {
		upstreamPath = "/"
	}
	if !cp.Runners.HasLocalDesktopTunnel(sandboxID) {
		slog.WarnContext(ctx, "internal desktop proxy rejected: local tunnel offline",
			"sandbox_id", sandboxID,
			"path", upstreamPath,
		)
		response.AbortCodeJSON(c, http.StatusBadGateway, codeMachineNotReady, "云电脑桌面通道不可达")
		return
	}
	cp.serveDesktopTunnelProxy(c, sandboxID, upstreamPath)
}

func (cp *Server) lookupDesktopRoute(ctx context.Context, sandboxID string) (routeMode, peerURL string, ok bool) {
	if cp.Runners.HasLocalDesktopTunnel(sandboxID) {
		return "local", "", true
	}
	if peer, remote := cp.Runners.DesktopTunnelPeerURL(ctx, sandboxID); remote {
		return "peer", peer, true
	}
	return "", "", false
}

func (cp *Server) resolveDesktopRoute(ctx context.Context, sandboxID string) (routeMode, peerURL string, ok bool) {
	if mode, peer, found := cp.lookupDesktopRoute(ctx, sandboxID); found {
		return mode, peer, true
	}
	if !cp.Runners.WaitDesktopTunnelOnline(ctx, sandboxID, desktopTunnelWaitTimeout) {
		return "", "", false
	}
	return cp.lookupDesktopRoute(ctx, sandboxID)
}

func (cp *Server) serveDesktopTunnelProxy(c *gin.Context, sandboxID, upstreamPath string) {
	target := &url.URL{
		Scheme: "http",
		Host:   "127.0.0.1:6080",
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return cp.Runners.DialDesktopTunnel(ctx, sandboxID)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	proxy := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = upstreamPath
			pr.Out.URL.RawPath = ""
			pr.Out.Host = target.Host
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del(runner.InternalSecretHeader())
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			slog.WarnContext(r.Context(), "desktop tunnel proxy error", "sandbox_id", sandboxID, "path", upstreamPath, "error", err)
			response.WriteErrorJSON(w, http.StatusBadGateway, "无法连接到云电脑桌面服务")
		},
	}
	proxy.ServeHTTP(c.Writer, c.Request)
}

func (cp *Server) serveDesktopPeerProxy(c *gin.Context, peerURL, sandboxID, upstreamPath string) {
	secret := cp.Runners.InternalSecret()
	if secret == "" {
		slog.WarnContext(c.Request.Context(), "desktop peer proxy rejected: internal secret not configured", "peer_url", peerURL)
		response.AbortCodeJSON(c, http.StatusBadGateway, codeMachineNotReady, "内部跨节点转发未配置密钥")
		return
	}
	target, err := url.Parse(strings.TrimRight(peerURL, "/"))
	if err != nil || target.Host == "" {
		slog.WarnContext(c.Request.Context(), "desktop peer proxy invalid peer url", "peer_url", peerURL, "error", err)
		response.AbortCodeJSON(c, http.StatusBadGateway, codeMachineNotReady, "云电脑桌面通道不可达")
		return
	}
	peerPath := desktopInternalPath + "/" + url.PathEscape(sandboxID) + upstreamPath
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = peerPath
			pr.Out.URL.RawPath = ""
			pr.Out.Host = target.Host
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Set(runner.InternalSecretHeader(), secret)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			slog.WarnContext(r.Context(), "desktop peer proxy upstream error", "peer_url", peerURL, "sandbox_id", sandboxID, "path", upstreamPath, "error", err)
			response.WriteErrorJSON(w, http.StatusBadGateway, "无法连接到云电脑桌面服务")
		},
	}
	proxy.ServeHTTP(c.Writer, c.Request)
}
