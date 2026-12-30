package controlhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/runner"
)

func TestReadyzProbeAndStreamShutdown(t *testing.T) {
	authn := auth.NewAuthenticator("test-readyz-secret-min-32-bytes!!")
	cp := newTestCP(t, noopProvider{}, runner.NewHub(""), nil, authn)
	handler := cp.Handler()

	// 1. /healthz and /readyz both return 200 ok before drain.
	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d (%s), want 200", path, rec.Code, rec.Body.String())
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["status"] != "ok" {
			t.Fatalf("GET %s body = %s, want status=ok", path, rec.Body.String())
		}
	}

	if isSafeCustomCallbackPath("/readyz") {
		t.Fatal("/readyz must be reserved and rejected as custom OIDC callback path")
	}

	// 2. Marking draining flips /readyz to 503 while /healthz stays 200.
	cp.SetDraining(true)

	recReady := httptest.NewRecorder()
	handler.ServeHTTP(recReady, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz while draining = %d, want 503", recReady.Code)
	}
	var readyBody map[string]string
	if err := json.Unmarshal(recReady.Body.Bytes(), &readyBody); err != nil || readyBody["status"] != "draining" {
		t.Fatalf("GET /readyz draining body = %s, want status=draining", recReady.Body.String())
	}

	recHealth := httptest.NewRecorder()
	handler.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("GET /healthz while draining = %d, want 200", recHealth.Code)
	}

	// 3. CloseStreams promptly terminates an active SSE stream so http.Server.Shutdown does not stall.
	sess, err := cp.Agent.Store().CreateSession(context.Background(), agent.Session{UserID: "u_sse", BotID: "b_sse"})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := authn.SignToken(auth.Principal{UserID: "u_sse", ExpUnix: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/api/v1/sessions/"+sess.SessionID+"/events?mode=live", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open SSE stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}

	eofCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 256)
		for {
			_, rerr := resp.Body.Read(buf)
			if rerr != nil {
				eofCh <- rerr
				return
			}
		}
	}()

	cp.CloseStreams()

	select {
	case <-eofCh:
	case <-time.After(3 * time.Second):
		t.Fatal("SSE stream did not close after CloseStreams()")
	}
}
