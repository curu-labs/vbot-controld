package controlhttp

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
)

type fakeDesktopDriver struct {
	mu    sync.Mutex
	podIP string
	state providermodel.RuntimeState
}

func (d *fakeDesktopDriver) Name() string { return "fake-desktop" }
func (d *fakeDesktopDriver) CreateSandbox(_ context.Context, _ providermodel.SandboxSpec) (string, error) {
	return "/workspace", nil
}
func (d *fakeDesktopDriver) DestroySandbox(_ context.Context, _ string) error { return nil }
func (d *fakeDesktopDriver) StatusSandbox(_ context.Context, id string) (providermodel.RuntimeStatus, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return providermodel.RuntimeStatus{
		SandboxID:    id,
		State:        d.state,
		WorkspaceDir: "/workspace",
		PodIP:        d.podIP,
	}, nil
}

func (d *fakeDesktopDriver) setRuntime(state providermodel.RuntimeState, podIP string) {
	d.mu.Lock()
	d.state = state
	d.podIP = podIP
	d.mu.Unlock()
}

func startFakeNoVNCServer(t *testing.T, onReq func(*http.Request)) (host string, port int, closeFn func()) {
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
	h, pStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("atoi port: %v", err)
	}
	return h, p, srv.Close
}

func TestMachineDesktopProxyEndToEndAndRetry(t *testing.T) {
	var (
		seenMu      sync.Mutex
		seenCookies []string
		seenAuths   []string
	)
	vncHost, vncPort, _ := startFakeNoVNCServer(t, func(r *http.Request) {
		seenMu.Lock()
		seenCookies = append(seenCookies, r.Header.Get("Cookie"))
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		seenMu.Unlock()
	})

	origPort := desktopVNCPort
	desktopVNCPort = vncPort
	t.Cleanup(func() { desktopVNCPort = origPort })

	authn := tenant.NewAuthenticator("desktop-proxy-test-secret")
	drv := &fakeDesktopDriver{state: providermodel.RuntimeStateRunning, podIP: vncHost}
	cp := newTestCP(t, nil, runner.NewHub(""), nil, authn)
	cp.Sandboxes = providersvc.NewManager(drv, authn, nil, providersvc.ManagerConfig{
		ControlPlaneWSURL: "ws://127.0.0.1:8787/ws/runner",
		IdleTTL:           10 * time.Minute,
	})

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

	// 2. Wake user's persistent machine.
	if _, err := cp.Sandboxes.EnsureUserMachine(context.Background(), alice); err != nil {
		t.Fatalf("EnsureUserMachine: %v", err)
	}

	// 3. Issue desktop session ticket.
	req, _ = http.NewRequest(http.MethodPost, httpSrv.URL+"/api/v1/machine/desktop/session", nil)
	req.Header.Set("Authorization", "Bearer "+aliceBearer)
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("session after wake: %v", err)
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

	// 4. Launch with ticket (simulate HTTPS proxy) -> sets HttpOnly Secure SameSite=None cookie and 302s.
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
	if !strings.HasPrefix(loc, desktopProxyPrefix+"/vnc.html?") || !strings.Contains(loc, "autoconnect=1") {
		t.Fatalf("unexpected redirect location: %q", loc)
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

	// 5. Unauthenticated access to proxy returns 401.
	resp, err = noRedirectClient.Get(httpSrv.URL + desktopProxyPrefix + "/vnc.html")
	if err != nil {
		t.Fatalf("proxy without cookie: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without cookie, got %d", resp.StatusCode)
	}

	// 6. Authenticated HTTP asset request succeeds and strips Cookie/Authorization headers upstream.
	req, _ = http.NewRequest(http.MethodGet, httpSrv.URL+desktopProxyPrefix+"/vnc.html", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set("Authorization", "Bearer should-be-stripped")
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("proxy http: %v", err)
	}
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(buf[:n]), "noVNC-ok") {
		t.Fatalf("unexpected proxied vnc.html: status=%d body=%q", resp.StatusCode, string(buf[:n]))
	}

	// 7. Authenticated WebSocket upgrade succeeds and echoes messages.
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

	// 8. Stale cached PodIP triggers cache invalidation and retry against fresh PodIP.
	machineID := providersvc.UserMachineID(alice)
	// Point cache to 127.0.0.2 (fake server only binds to 127.0.0.1:vncPort, so dial fails).
	cp.desktopPodCache.set(machineID, "127.0.0.2")
	drv.setRuntime(providermodel.RuntimeStateRunning, vncHost)

	req, _ = http.NewRequest(http.MethodGet, httpSrv.URL+desktopProxyPrefix+"/vnc.html", nil)
	req.AddCookie(sessionCookie)
	resp, err = noRedirectClient.Do(req)
	if err != nil {
		t.Fatalf("proxy retry: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after stale podIP cache retry, got %d", resp.StatusCode)
	}
}
