package controlhttp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/curu-labs/vbot-controld/tunnel"
	"github.com/gorilla/websocket"
)

type fakeDesktopDriver struct {
	mu          sync.Mutex
	deviceToken string
}

func (d *fakeDesktopDriver) Name() string { return "fake-desktop" }
func (d *fakeDesktopDriver) CreateSandbox(_ context.Context, spec providermodel.SandboxSpec) (string, error) {
	d.mu.Lock()
	d.deviceToken = spec.DeviceToken
	d.mu.Unlock()
	return "/workspace", nil
}
func (d *fakeDesktopDriver) DestroySandbox(_ context.Context, _ string) error { return nil }
func (d *fakeDesktopDriver) lastDeviceToken() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.deviceToken
}

func startFakeNoVNCServer(t *testing.T, onReq func(*http.Request)) (addr string, closeFn func()) {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if onReq != nil {
			onReq(r)
		}
		if r.URL.Path == "/websockify" {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			for {
				mt, msg, err := conn.ReadMessage()
				if err != nil {
					return
				}
				if err := conn.WriteMessage(mt, append([]byte("echo:"), msg...)); err != nil {
					return
				}
			}
		}
		if r.URL.Path == "/vnc.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html>noVNC-ok</html>"))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse fake noVNC url: %v", err)
	}
	return u.Host, srv.Close
}

func waitForTunnelState(t *testing.T, hub *runner.Hub, sandboxID string, want bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hub.DesktopTunnelOnline(context.Background(), sandboxID) == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for desktop tunnel online=%v for %s", want, sandboxID)
}

func TestMachineDesktopReverseTunnelEndToEnd(t *testing.T) {
	origWait := desktopTunnelWaitTimeout
	desktopTunnelWaitTimeout = 300 * time.Millisecond
	t.Cleanup(func() { desktopTunnelWaitTimeout = origWait })

	var (
		seenMu      sync.Mutex
		seenCookies []string
		seenAuths   []string
	)
	vncAddr, _ := startFakeNoVNCServer(t, func(r *http.Request) {
		seenMu.Lock()
		seenCookies = append(seenCookies, r.Header.Get("Cookie"))
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		seenMu.Unlock()
	})

	authn := tenant.NewAuthenticator("desktop-proxy-test-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	drv := &fakeDesktopDriver{}
	cp := newTestCP(t, nil, hub, nil, authn)
	cp.Sandboxes = providersvc.NewManager(drv, authn, nil, providersvc.ManagerConfig{
		ControlPlaneWSURL: "ws://127.0.0.1:8787",
		IdleTTL:           10 * time.Minute,
	})
	hub.SetDeviceTokenGuard(cp.Sandboxes.VerifyDeviceToken)

	alice := tenant.Principal{
		OrgID:    "acme",
		UserID:   "u_alice",
		Username: "alice",
		ExpUnix:  time.Now().Add(time.Hour).Unix(),
	}
	aliceBearer, err := authn.SignToken(alice)
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}

	httpSrv := httptest.NewServer(cp.Handler())
	t.Cleanup(httpSrv.Close)

	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Before machine is woken, POST /api/v1/machine/desktop/session returns 409 machine_not_ready.
	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/v1/machine/desktop/session", nil)
	req.Header.Set("Authorization", "Bearer "+aliceBearer)
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("session before wake: %v", err)
	}
	var errBody struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&errBody)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict || errBody.Code != codeMachineNotReady {
		t.Fatalf("expected 409 %s before wake, got %d %q", codeMachineNotReady, resp.StatusCode, errBody.Code)
	}

	// 2. Wake user's persistent machine, but without reverse tunnel connected -> still 409 machine_not_ready.
	if _, err := cp.Sandboxes.EnsureUserMachine(context.Background(), alice); err != nil {
		t.Fatalf("EnsureUserMachine: %v", err)
	}
	machineID := providersvc.UserMachineID(alice)

	req, _ = http.NewRequest(http.MethodPost, httpSrv.URL+"/api/v1/machine/desktop/session", nil)
	req.Header.Set("Authorization", "Bearer "+aliceBearer)
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("session before tunnel: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 before desktop tunnel connects, got %d", resp.StatusCode)
	}

	// 3. Reject tunnel dial with invalid or mismatched token.
	tunnelWSURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + tunnel.DefaultDesktopTunnelPath
	wrongTok, _ := authn.SignToken(tenant.Principal{
		OrgID:    "acme",
		UserID:   "u_alice",
		RunnerID: "other-sandbox",
		ExpUnix:  time.Now().Add(time.Hour).Unix(),
	})
	_, badResp, err := websocket.DefaultDialer.Dial(tunnelWSURL+"?sandbox_id="+url.QueryEscape(machineID), http.Header{
		"Authorization": []string{"Bearer " + wrongTok},
	})
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for mismatched sandbox_id token, got err=%v resp=%v", err, badResp)
	}

	// 4. Connect reverse desktop tunnel using the sandbox device token issued by EnsureUserMachine.
	deviceTok := drv.lastDeviceToken()
	if deviceTok == "" {
		t.Fatal("expected EnsureUserMachine to issue a device token")
	}
	parsedDev, err := authn.VerifyBearer(deviceTok)
	if err != nil || parsedDev.ExpUnix != 0 || parsedDev.SessionID == "" {
		t.Fatalf("expected non-expiring lifecycle-bound device token, got principal=%+v err=%v", parsedDev, err)
	}

	tunnelCtx, cancelTunnel := context.WithCancel(context.Background())
	defer cancelTunnel()
	go tunnel.RunClient(tunnelCtx, tunnel.ClientConfig{
		TunnelURL:  tunnelWSURL,
		SandboxID:  machineID,
		Token:      deviceTok,
		TargetAddr: vncAddr,
	})
	waitForTunnelState(t, hub, machineID, true)

	// 5. Issue desktop session ticket.
	req, _ = http.NewRequest(http.MethodPost, httpSrv.URL+"/api/v1/machine/desktop/session", nil)
	req.Header.Set("Authorization", "Bearer "+aliceBearer)
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("session after tunnel: %v", err)
	}
	var sessBody struct {
		VNCURL string `json:"vnc_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sessBody); err != nil {
		t.Fatalf("decode session response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(sessBody.VNCURL, desktopLaunchPath+"?ticket=") {
		t.Fatalf("unexpected session response: status=%d body=%+v", resp.StatusCode, sessBody)
	}

	// 6. Launch with ticket -> sets HttpOnly Secure SameSite=None cookie and 302s.
	req, _ = http.NewRequest(http.MethodGet, httpSrv.URL+sessBody.VNCURL, nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from launch, got %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "autoconnect=1") || !strings.Contains(loc, "reconnect=1") {
		t.Fatalf("expected autoconnect & reconnect params in redirect location, got %q", loc)
	}
	var sessionCookie *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == desktopCookieName {
			sessionCookie = ck
			break
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || !sessionCookie.Secure || sessionCookie.SameSite != http.SameSiteNoneMode || sessionCookie.Path != desktopProxyPrefix {
		t.Fatalf("unexpected desktop session cookie: %+v", sessionCookie)
	}

	// 7. Unauthenticated access to proxy returns 401.
	resp, err = noRedirectClient.Get(httpSrv.URL + desktopProxyPrefix + "/vnc.html")
	if err != nil {
		t.Fatalf("proxy without cookie: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without cookie, got %d", resp.StatusCode)
	}

	// 8. Authenticated HTTP asset request over reverse tunnel succeeds and strips Cookie/Authorization.
	req, _ = http.NewRequest(http.MethodGet, httpSrv.URL+desktopProxyPrefix+"/vnc.html", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set("Authorization", "Bearer should-be-stripped")
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("proxy http: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "noVNC-ok") {
		t.Fatalf("unexpected proxied vnc.html: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 9. Authenticated WebSocket upgrade over reverse tunnel succeeds and echoes messages.
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + desktopProxyPrefix + "/websockify"
	wsHdr := http.Header{}
	wsHdr.Set("Cookie", sessionCookie.Name+"="+sessionCookie.Value)
	wsConn, wsResp, err := websocket.DefaultDialer.Dial(wsURL, wsHdr)
	if err != nil {
		status := 0
		if wsResp != nil {
			status = wsResp.StatusCode
		}
		t.Fatalf("websocket dial failed (status=%d): %v", status, err)
	}
	if err := wsConn.WriteMessage(websocket.TextMessage, []byte("ping-rfb")); err != nil {
		t.Fatalf("ws write: %v", err)
	}
	_, reply, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	_ = wsConn.Close()
	if string(reply) != "echo:ping-rfb" {
		t.Fatalf("unexpected ws reply: %q", string(reply))
	}

	seenMu.Lock()
	for i := range seenCookies {
		if seenCookies[i] != "" || seenAuths[i] != "" {
			seenMu.Unlock()
			t.Fatalf("expected Cookie and Authorization headers to be stripped, got cookie=%q auth=%q", seenCookies[i], seenAuths[i])
		}
	}
	seenMu.Unlock()

	// 10. Closing the tunnel makes proxy return 502; reconnecting restores 200.
	cancelTunnel()
	waitForTunnelState(t, hub, machineID, false)

	req, _ = http.NewRequest(http.MethodGet, httpSrv.URL+desktopProxyPrefix+"/vnc.html", nil)
	req.AddCookie(sessionCookie)
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("proxy when tunnel offline: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when tunnel offline, got %d", resp.StatusCode)
	}

	// 11. Request arriving just before reconnect waits within desktopTunnelWaitTimeout and succeeds.
	tunnelCtx2, cancelTunnel2 := context.WithCancel(context.Background())
	defer cancelTunnel2()
	go func() {
		time.Sleep(80 * time.Millisecond)
		tunnel.RunClient(tunnelCtx2, tunnel.ClientConfig{
			TunnelURL:  tunnelWSURL,
			SandboxID:  machineID,
			Token:      deviceTok,
			TargetAddr: vncAddr,
		})
	}()

	req, _ = http.NewRequest(http.MethodGet, httpSrv.URL+desktopProxyPrefix+"/vnc.html", nil)
	req.AddCookie(sessionCookie)
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("proxy waiting for reconnect: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 while waiting for tunnel reconnect, got %d", resp.StatusCode)
	}

	// 12. Hibernating the sandbox revokes the old device token; waking issues a new valid token.
	cancelTunnel2()
	waitForTunnelState(t, hub, machineID, false)

	if err := cp.Sandboxes.Hibernate(context.Background(), machineID); err != nil {
		t.Fatalf("Hibernate: %v", err)
	}
	_, revokedResp, err := websocket.DefaultDialer.Dial(tunnelWSURL+"?sandbox_id="+url.QueryEscape(machineID), http.Header{
		"Authorization": []string{"Bearer " + deviceTok},
	})
	if err == nil || revokedResp == nil || revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked device token after hibernate, got err=%v resp=%v", err, revokedResp)
	}

	if _, err := cp.Sandboxes.EnsureUserMachine(context.Background(), alice); err != nil {
		t.Fatalf("EnsureUserMachine wake: %v", err)
	}
	freshTok := drv.lastDeviceToken()
	if freshTok == "" || freshTok == deviceTok {
		t.Fatalf("expected a new device token on wake")
	}
	// Old token remains rejected even after the sandbox is woken again.
	_, staleResp, err := websocket.DefaultDialer.Dial(tunnelWSURL+"?sandbox_id="+url.QueryEscape(machineID), http.Header{
		"Authorization": []string{"Bearer " + deviceTok},
	})
	if err == nil || staleResp == nil || staleResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for superseded device token after wake, got err=%v resp=%v", err, staleResp)
	}
}

func TestMachineDesktopPeerPodForwarding(t *testing.T) {
	var (
		seenMu         sync.Mutex
		seenSecretHdrs []string
	)
	vncAddr, _ := startFakeNoVNCServer(t, func(r *http.Request) {
		seenMu.Lock()
		seenSecretHdrs = append(seenSecretHdrs, r.Header.Get(runner.InternalSecretHeader()))
		seenMu.Unlock()
	})

	const internalSecret = "peer-secret-test-value"
	authn := tenant.NewAuthenticator("desktop-peer-test-secret")
	dir := cluster.NewMemoryRunnerDirectory()

	// Pod A holds the reverse tunnel; Pod B receives browser requests and forwards to Pod A.
	podASrv := httptest.NewUnstartedServer(nil)
	hubA := runner.NewClusterHub("", runner.HubOptions{
		PodID:          "pod-a",
		PodPeerURL:     "http://" + podASrv.Listener.Addr().String(),
		Directory:      dir,
		Authenticator:  authn,
		InternalSecret: internalSecret,
	})
	cpA := newTestCP(t, nil, hubA, nil, authn)
	podASrv.Config.Handler = cpA.Handler()
	podASrv.Start()
	t.Cleanup(podASrv.Close)

	hubB := runner.NewClusterHub("", runner.HubOptions{
		PodID:          "pod-b",
		PodPeerURL:     "http://pod-b.invalid",
		Directory:      dir,
		Authenticator:  authn,
		InternalSecret: internalSecret,
	})
	cpB := newTestCP(t, nil, hubB, nil, authn)
	drv := &fakeDesktopDriver{}
	cpB.Sandboxes = providersvc.NewManager(drv, authn, nil, providersvc.ManagerConfig{
		ControlPlaneWSURL: "ws://127.0.0.1:8787",
		IdleTTL:           10 * time.Minute,
	})
	podBSrv := httptest.NewServer(cpB.Handler())
	t.Cleanup(podBSrv.Close)

	alice := tenant.Principal{
		OrgID:    "acme",
		UserID:   "u_alice",
		Username: "alice",
		ExpUnix:  time.Now().Add(time.Hour).Unix(),
	}
	aliceBearer, _ := authn.SignToken(alice)
	if _, err := cpB.Sandboxes.EnsureUserMachine(context.Background(), alice); err != nil {
		t.Fatalf("EnsureUserMachine: %v", err)
	}
	machineID := providersvc.UserMachineID(alice)
	deviceTok, _ := authn.SignToken(tenant.Principal{
		OrgID:    "acme",
		UserID:   "u_alice",
		RunnerID: machineID,
		ExpUnix:  time.Now().Add(time.Hour).Unix(),
	})

	// Connect sandboxd tunnel to Pod A only.
	tunnelCtx, cancelTunnel := context.WithCancel(context.Background())
	defer cancelTunnel()
	go tunnel.RunClient(tunnelCtx, tunnel.ClientConfig{
		TunnelURL:  "ws" + strings.TrimPrefix(podASrv.URL, "http") + tunnel.DefaultDesktopTunnelPath,
		SandboxID:  machineID,
		Token:      deviceTok,
		TargetAddr: vncAddr,
	})
	waitForTunnelState(t, hubB, machineID, true)

	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Internal endpoint rejects requests without valid secret.
	unauthResp, err := noRedirectClient.Get(podASrv.URL + desktopInternalPath + "/" + machineID + "/vnc.html")
	if err != nil {
		t.Fatalf("internal endpoint unauth: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on internal endpoint without secret, got %d", unauthResp.StatusCode)
	}

	// Issue session & launch on Pod B (which does not hold the tunnel locally).
	req, _ := http.NewRequest(http.MethodPost, podBSrv.URL+"/api/v1/machine/desktop/session", nil)
	req.Header.Set("Authorization", "Bearer "+aliceBearer)
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("podB session: %v", err)
	}
	var sessBody struct {
		VNCURL string `json:"vnc_url"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sessBody)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from podB session, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, podBSrv.URL+sessBody.VNCURL, nil)
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("podB launch: %v", err)
	}
	resp.Body.Close()
	var sessionCookie *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == desktopCookieName {
			sessionCookie = ck
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("missing session cookie from podB launch")
	}

	// HTTP asset request to Pod B -> forwarded to Pod A -> yamux -> fake noVNC.
	req, _ = http.NewRequest(http.MethodGet, podBSrv.URL+desktopProxyPrefix+"/vnc.html", nil)
	req.AddCookie(sessionCookie)
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("podB http proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "noVNC-ok") {
		t.Fatalf("unexpected peer-forwarded vnc.html: status=%d body=%q", resp.StatusCode, string(body))
	}

	// WebSocket upgrade to Pod B -> forwarded to Pod A -> yamux -> fake noVNC.
	wsURL := "ws" + strings.TrimPrefix(podBSrv.URL, "http") + desktopProxyPrefix + "/websockify"
	wsConn, wsResp, err := websocket.DefaultDialer.Dial(wsURL, http.Header{
		"Cookie": []string{sessionCookie.Name + "=" + sessionCookie.Value},
	})
	if err != nil {
		status := 0
		if wsResp != nil {
			status = wsResp.StatusCode
		}
		t.Fatalf("podB ws dial failed (status=%d): %v", status, err)
	}
	if err := wsConn.WriteMessage(websocket.TextMessage, []byte("peer-rfb")); err != nil {
		t.Fatalf("ws write: %v", err)
	}
	_, reply, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	_ = wsConn.Close()
	if string(reply) != "echo:peer-rfb" {
		t.Fatalf("unexpected peer ws reply: %q", string(reply))
	}

	// Ensure internal secret was stripped before reaching the sandbox noVNC upstream.
	seenMu.Lock()
	for _, s := range seenSecretHdrs {
		if s != "" {
			seenMu.Unlock()
			t.Fatalf("internal secret leaked to sandbox upstream: %q", s)
		}
	}
	seenMu.Unlock()
}
