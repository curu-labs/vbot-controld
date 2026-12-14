package transport

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
)

// The client WebSocket authenticates by subprotocol or header, never by URL,
// and only from allowed browser origins (C2 §1.1).
func TestClientWSAuthentication(t *testing.T) {
	authn := tenant.NewAuthenticator(testJWTSecret)
	cp := NewAuthenticatedControlPlane(newTestRuntime(t, nil), runner.NewHub(""), noopProvider{}, authn)
	srv := httptest.NewServer(cp.Handler())
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/client"
	tok, err := authn.SignToken(tenant.Principal{OrgID: "acme", UserID: "alice", ExpUnix: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	dial := func(url string, protocols []string, hdr http.Header) (*http.Response, error) {
		d := websocket.Dialer{Subprotocols: protocols, HandshakeTimeout: 5 * time.Second}
		conn, resp, err := d.Dial(url, hdr)
		if conn != nil {
			_ = conn.Close()
		}
		return resp, err
	}
	status := func(resp *http.Response) int {
		if resp == nil {
			return 0
		}
		return resp.StatusCode
	}

	resp, err := dial(wsURL, []string{"vbot.v2", "vbot.jwt." + tok}, http.Header{"Origin": {"tauri://localhost"}})
	if err != nil || resp.Header.Get("Sec-WebSocket-Protocol") != "vbot.v2" {
		t.Fatalf("subprotocol JWT from the desktop app: err=%v status=%d protocol=%q", err, status(resp), resp.Header.Get("Sec-WebSocket-Protocol"))
	}
	for _, origin := range []string{"http://127.0.0.1:18787", "http://127.0.0.1:18788", "http://127.0.0.1:18789"} {
		if resp, err := dial(wsURL, []string{"vbot.v2", "vbot.jwt." + tok}, http.Header{"Origin": {origin}}); err != nil || status(resp) != http.StatusSwitchingProtocols {
			t.Fatalf("desktop origin %s: %v (%d)", origin, err, status(resp))
		}
	}
	if _, err := dial(wsURL, nil, http.Header{"Authorization": {"Bearer " + tok}}); err != nil {
		t.Fatalf("Authorization header from a non-browser client: %v", err)
	}
	for name, tc := range map[string]struct {
		url       string
		protocols []string
		hdr       http.Header
		want      int
	}{
		"token in url":        {wsURL + "?token=" + tok, nil, nil, http.StatusUnauthorized},
		"no credentials":      {wsURL, []string{"vbot.v2"}, nil, http.StatusUnauthorized},
		"forged jwt":          {wsURL, []string{"vbot.v2", "vbot.jwt." + tok + "x"}, nil, http.StatusUnauthorized},
		"plain org:user":      {wsURL, nil, http.Header{"Authorization": {"Bearer acme:alice"}}, http.StatusUnauthorized},
		"other loopback port": {wsURL, []string{"vbot.v2", "vbot.jwt." + tok}, http.Header{"Origin": {"http://127.0.0.1:18790"}}, http.StatusForbidden},
		"foreign origin":      {wsURL, []string{"vbot.v2", "vbot.jwt." + tok}, http.Header{"Origin": {"https://evil.example"}}, http.StatusForbidden},
		"unknown protocol":    {wsURL, []string{"vbot.v1", "vbot.jwt." + tok}, nil, http.StatusBadRequest},
	} {
		resp, err := dial(tc.url, tc.protocols, tc.hdr)
		if err == nil || status(resp) != tc.want {
			t.Errorf("%s: err=%v status=%d, want %d", name, err, status(resp), tc.want)
		}
	}

	// HTTP RPC ignores ?token= as well.
	rec := httptest.NewRecorder()
	cp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/rpc?token="+tok, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"auth.whoami"}`)))
	if !strings.Contains(rec.Body.String(), "-32001") && rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected /rpc?token= to be unauthorized, got %d %s", rec.Code, rec.Body.String())
	}
}
