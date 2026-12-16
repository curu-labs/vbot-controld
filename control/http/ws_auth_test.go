package controlhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/tenant"
)

// Client REST and SSE endpoints authenticate strictly via Authorization: Bearer <jwt>,
// never via URL query parameters, and emit allowlisted CORS headers for desktop origins.
func TestClientRESTAndSSEAuthentication(t *testing.T) {
	authn := tenant.NewAuthenticator(testJWTSecret)
	cp := NewAuthenticatedControlPlane(newTestRuntime(t, nil), runner.NewHub(""), noopProvider{}, authn)
	h := cp.Handler()

	tok, err := authn.SignToken(tenant.Principal{OrgID: "acme", UserID: "alice", ExpUnix: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	// Valid Bearer token on REST endpoint with allowed desktop origins.
	for _, origin := range []string{"tauri://localhost", "http://127.0.0.1:18787", "http://127.0.0.1:18788", "http://127.0.0.1:18789"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("origin %s: expected 200, got %d (%s)", origin, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Fatalf("origin %s: expected ACAO=%q, got %q", origin, origin, got)
		}
	}

	// Disallowed origins do not receive Access-Control-Allow-Origin.
	for _, origin := range []string{"http://127.0.0.1:18790", "https://evil.example"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("foreign origin %s unexpectedly received ACAO=%q", origin, got)
		}
	}

	// Unauthenticated / invalid tokens / URL ?token= are rejected on both REST and SSE.
	for name, tc := range map[string]struct {
		path string
		auth string
	}{
		"rest token in url":   {"/api/v1/auth/me?token=" + tok, ""},
		"rest no credentials": {"/api/v1/auth/me", ""},
		"rest forged jwt":     {"/api/v1/auth/me", "Bearer " + tok + "x"},
		"rest plain org:user": {"/api/v1/auth/me", "Bearer acme:alice"},
		"sse token in url":    {"/api/v1/sessions/sess_1/events?token=" + tok, ""},
		"sse no credentials":  {"/api/v1/sessions/sess_1/events", ""},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: got status %d (%s), want 401", name, rec.Code, rec.Body.String())
		}
	}

	// Legacy /rpc and /ws/client routes are removed.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/rpc"},
		{http.MethodGet, "/ws/client"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected legacy %s %s to return 404, got %d", tc.method, tc.path, rec.Code)
		}
	}
}
