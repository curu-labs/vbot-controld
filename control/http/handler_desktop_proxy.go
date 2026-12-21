package controlhttp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/http/response"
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
	desktopTicketTTL     = 2 * time.Minute
	desktopSessionTTL    = 12 * time.Hour
	desktopPodIPCacheTTL = 8 * time.Second
	desktopTouchInterval = 1 * time.Minute
	codeMachineNotReady  = "machine_not_ready"
)

var desktopVNCPort = 6080

type desktopTokenClaims struct {
	Aud       string `json:"aud"`
	OrgID     string `json:"org_id"`
	UserID    string `json:"user_id"`
	SandboxID string `json:"sandbox_id"`
	ExpUnix   int64  `json:"exp"`
}

type cachedPodIP struct {
	ip        string
	expiresAt time.Time
}

type desktopPodIPCache struct {
	mu      sync.RWMutex
	entries map[string]cachedPodIP
}

func (c *desktopPodIPCache) get(sandboxID string) (string, bool) {
	c.mu.RLock()
	entry, ok := c.entries[sandboxID]
	c.mu.RUnlock()
	if !ok || entry.ip == "" || time.Now().After(entry.expiresAt) {
		return "", false
	}
	return entry.ip, true
}

func (c *desktopPodIPCache) set(sandboxID, ip string) {
	if sandboxID == "" || ip == "" {
		return
	}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]cachedPodIP)
	}
	c.entries[sandboxID] = cachedPodIP{
		ip:        ip,
		expiresAt: time.Now().Add(desktopPodIPCacheTTL),
	}
	c.mu.Unlock()
}

func (c *desktopPodIPCache) delete(sandboxID string) {
	c.mu.Lock()
	delete(c.entries, sandboxID)
	c.mu.Unlock()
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

func (cp *Server) resolveDesktopPodIP(ctx context.Context, sandboxID string, bypassCache bool) (ip string, fromCache bool, err error) {
	if !bypassCache {
		if cached, ok := cp.desktopPodCache.get(sandboxID); ok {
			return cached, true, nil
		}
	}
	st, err := cp.Sandboxes.Status(ctx, sandboxID)
	if err != nil {
		return "", false, err
	}
	if st.State != providermodel.RuntimeStateRunning || strings.TrimSpace(st.PodIP) == "" {
		return "", false, fmt.Errorf("sandbox %s is not running (state=%s, pod_ip=%q)", sandboxID, st.State, st.PodIP)
	}
	ip = strings.TrimSpace(st.PodIP)
	cp.desktopPodCache.set(sandboxID, ip)
	return ip, false, nil
}

// handleMachineDesktopSession handles `POST /api/v1/machine/desktop/session`.
// It verifies that the caller's dedicated cloud machine is online and issues a short-lived
// desktop launch ticket URL for the frontend iframe.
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

	podIP, _, err := cp.resolveDesktopPodIP(ctx, readyInst.SandboxID, true)
	if err != nil {
		slog.WarnContext(ctx, "desktop session rejected: pod ip unavailable", "error", err)
		response.AbortCodeJSON(c, http.StatusConflict, codeMachineNotReady, "云电脑运行实例尚未就绪，请稍后重试")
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
		"pod_ip", podIP,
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
	redirectTarget := desktopProxyPrefix + "/vnc.html?autoconnect=1&resize=scale&path=" + url.QueryEscape(wsPath)
	c.Redirect(http.StatusFound, redirectTarget)
}

// handleMachineDesktopProxy handles `GET/HEAD /api/v1/machine/desktop/proxy/*filepath`.
// It authenticates the desktop session cookie, resolves the user's sandbox Pod IP, keeps the
// sandbox alive during active sessions, and reverse-proxies both HTTP assets and WebSocket traffic.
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
	if cp.Sandboxes == nil {
		slog.WarnContext(ctx, "desktop proxy rejected: sandbox pool unavailable")
		response.AbortCodeJSON(c, http.StatusServiceUnavailable, codeMachineNotReady, "cloud machine pool is not enabled")
		return
	}

	podIP, fromCache, err := cp.resolveDesktopPodIP(ctx, claims.SandboxID, false)
	if err != nil {
		slog.WarnContext(ctx, "desktop proxy failed to resolve pod ip", "error", err)
		response.AbortCodeJSON(c, http.StatusBadGateway, codeMachineNotReady, "云电脑实例不可达，请重试或重新唤醒")
		return
	}

	upstreamPath := c.Param("filepath")
	if upstreamPath == "" {
		upstreamPath = "/"
	}

	if isWebSocketUpgrade(c.Request) {
		releaseView := cp.Sandboxes.View(claims.SandboxID)
		defer releaseView()
		cp.Sandboxes.Touch(claims.SandboxID)

		wsStart := time.Now()
		slog.InfoContext(ctx, "desktop vnc ws connected", "pod_ip", podIP, "path", upstreamPath)
		defer func() {
			slog.InfoContext(ctx, "desktop vnc ws disconnected",
				"pod_ip", podIP,
				"path", upstreamPath,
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

	if retry := cp.serveDesktopReverseProxy(c, podIP, upstreamPath, fromCache); retry {
		cp.desktopPodCache.delete(claims.SandboxID)
		freshIP, _, err := cp.resolveDesktopPodIP(ctx, claims.SandboxID, true)
		if err != nil {
			slog.WarnContext(ctx, "desktop proxy retry failed to resolve pod ip", "stale_pod_ip", podIP, "error", err)
			response.AbortCodeJSON(c, http.StatusBadGateway, codeMachineNotReady, "云电脑实例不可达，请重试或重新唤醒")
			return
		}
		slog.WarnContext(ctx, "desktop proxy retrying with refreshed pod ip",
			"stale_pod_ip", podIP,
			"fresh_pod_ip", freshIP,
			"path", upstreamPath,
		)
		podIP = freshIP
		cp.serveDesktopReverseProxy(c, freshIP, upstreamPath, false)
	}
}

func (cp *Server) serveDesktopReverseProxy(c *gin.Context, podIP, upstreamPath string, allowRetry bool) (shouldRetry bool) {
	target := &url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(podIP, strconv.Itoa(desktopVNCPort)),
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = upstreamPath
			pr.Out.URL.RawPath = ""
			pr.Out.Host = target.Host
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Del("Authorization")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if allowRetry && !errors.Is(err, context.Canceled) {
				shouldRetry = true
				return
			}
			if errors.Is(err, context.Canceled) {
				return
			}
			slog.WarnContext(r.Context(), "desktop reverse proxy upstream error", "target", target.Host, "path", upstreamPath, "error", err)
			response.WriteErrorJSON(w, http.StatusBadGateway, "无法连接到云电脑桌面服务")
		},
	}
	proxy.ServeHTTP(c.Writer, c.Request)
	return shouldRetry
}
