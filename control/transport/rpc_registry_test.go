package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/transport/middleware"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

func TestRPCRegistry_UniqueMethodsAndDuplicatePanics(t *testing.T) {
	authn := tenant.NewAuthenticator(strings.Repeat("r", 32))
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)

	methods := cp.RegisteredRPCMethods()
	if len(methods) < 120 {
		t.Fatalf("expected full client RPC registry (>=120 methods), got %d", len(methods))
	}
	for _, mustHave := range []string{
		"auth.whoami",
		"bot.list",
		"bot.memories.list",
		"bot.memories.tidy",
		"session.list",
		"turn.submit",
		"apps.catalog.list",
		"channel.feishu.bind_code",
		"user.llm.save",
		"admin.overview",
		"vcoder.tasks.dispatch",
	} {
		if !slices.Contains(methods, mustHave) {
			t.Errorf("missing expected RPC method %q in registry", mustHave)
		}
	}

	// Duplicate registration must panic immediately.
	reg := newRPCRegistry()
	noop := func(context.Context, tenant.Principal, json.RawMessage) (any, *protocol.RpcError) { return nil, nil }
	reg.register("test.method", noop)
	didPanic := false
	func() {
		defer func() {
			if recover() != nil {
				didPanic = true
			}
		}()
		reg.register("test.method", noop)
	}()
	if !didPanic {
		t.Fatal("expected duplicate RPC registration to panic")
	}
}

func TestRPCRegistry_AdminGuardAndUnknownMethod(t *testing.T) {
	authn := tenant.NewAuthenticator(strings.Repeat("a", 32))
	exp := time.Now().Add(time.Hour).Unix()
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "alice", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	handler := cp.Handler()

	// Non-admin calling registered admin.* RPC fails closed with CodeForbidden.
	resp := callRPC(t, handler, aliceTok, "admin.overview", map[string]any{})
	if resp.Error == nil || resp.Error.Code != CodeForbidden {
		t.Fatalf("expected CodeForbidden for non-admin admin.overview, got %+v", resp.Error)
	}

	// Unknown RPC method returns CodeMethodNotFound.
	unknown := callRPC(t, handler, aliceTok, "nonexistent.method", map[string]any{})
	if unknown.Error == nil || unknown.Error.Code != protocol.CodeMethodNotFound {
		t.Fatalf("expected CodeMethodNotFound, got %+v", unknown.Error)
	}
}

func TestHTTPMiddleware_RecoverAndMethodRouting(t *testing.T) {
	authn := tenant.NewAuthenticator(strings.Repeat("m", 32))
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	handler := cp.Handler()

	// 1. Go 1.26 ServeMux method routing returns 405 on wrong HTTP method.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/rpc", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /rpc, got %d", rec.Code)
	}

	// 2. OPTIONS preflight still succeeds with CORS headers before method check.
	optReq := httptest.NewRequest(http.MethodOptions, "/api/auth/login", nil)
	optReq.Header.Set("Origin", "tauri://localhost")
	optRec := httptest.NewRecorder()
	handler.ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusNoContent || optRec.Header().Get("Access-Control-Allow-Origin") != "tauri://localhost" {
		t.Fatalf("expected 204 + allowlisted CORS on OPTIONS /api/auth/login, got %d origin=%q",
			optRec.Code, optRec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 3. middleware.Recovery catches handler panics and returns 500 JSON cleanly.
	gin.SetMode(gin.ReleaseMode)
	panicking := gin.New()
	panicking.Use(middleware.RequestID(), middleware.Recovery())
	panicking.GET("/boom", func(*gin.Context) {
		panic("boom")
	})
	pRec := httptest.NewRecorder()
	panicking.ServeHTTP(pRec, httptest.NewRequest(http.MethodGet, "/boom", nil))
	if pRec.Code != http.StatusInternalServerError || !strings.Contains(pRec.Body.String(), "internal server error") {
		t.Fatalf("expected 500 JSON from middleware.Recovery, got %d: %s", pRec.Code, pRec.Body.String())
	}
}
