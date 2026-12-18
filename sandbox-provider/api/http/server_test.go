package http_test

import (
	"context"
	"encoding/json"
	"errors"
	nethttp "net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	providerhttp "github.com/curu-labs/vbot-controld/sandbox-provider/api/http"
	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/client"
	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/response"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
)

type stubBackendDriver struct {
	mu     sync.Mutex
	states map[string]model.RuntimeState
}

func newStubBackendDriver() *stubBackendDriver {
	return &stubBackendDriver{states: make(map[string]model.RuntimeState)}
}

func (d *stubBackendDriver) Name() string { return "stub" }

func (d *stubBackendDriver) CreateSandbox(_ context.Context, spec model.SandboxSpec) (string, error) {
	d.mu.Lock()
	d.states[spec.SandboxID] = model.RuntimeStateRunning
	d.mu.Unlock()
	return "/workspace", nil
}

func (d *stubBackendDriver) StartSandbox(ctx context.Context, spec model.SandboxSpec) (string, error) {
	d.mu.Lock()
	_, ok := d.states[spec.SandboxID]
	d.mu.Unlock()
	if !ok {
		return "", model.ErrRuntimeAbsent
	}
	return d.CreateSandbox(ctx, spec)
}

func (d *stubBackendDriver) StopSandbox(_ context.Context, id string) error {
	d.mu.Lock()
	d.states[id] = model.RuntimeStateStopped
	d.mu.Unlock()
	return nil
}

func (d *stubBackendDriver) DestroySandbox(ctx context.Context, id string) error {
	return d.DestroySandboxWithOptions(ctx, id, true)
}

func (d *stubBackendDriver) DestroySandboxWithOptions(_ context.Context, id string, purgeStorage bool) error {
	d.mu.Lock()
	if purgeStorage {
		delete(d.states, id)
	} else {
		d.states[id] = model.RuntimeStateStopped
	}
	d.mu.Unlock()
	return nil
}

func (d *stubBackendDriver) StatusSandbox(_ context.Context, id string) (model.RuntimeStatus, error) {
	d.mu.Lock()
	st, ok := d.states[id]
	d.mu.Unlock()
	if !ok {
		return model.RuntimeStatus{SandboxID: id, State: model.RuntimeStateAbsent}, nil
	}
	return model.RuntimeStatus{SandboxID: id, State: st, WorkspaceDir: "/workspace"}, nil
}

func TestProvisionerdGinAuthAndEndToEndClientProtocol(t *testing.T) {
	// 1. Empty PROVISIONER_TOKEN must be rejected on startup
	if _, err := providerhttp.NewServer(providerhttp.ServerConfig{
		Token:  "   ",
		Driver: newStubBackendDriver(),
	}); err == nil {
		t.Fatalf("expected NewServer to reject empty PROVISIONER_TOKEN")
	}

	srv, err := providerhttp.NewServer(providerhttp.ServerConfig{
		Token:  "cluster-provisioner-secret",
		Driver: newStubBackendDriver(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 2. Unauthenticated client requests must fail with 401 error body
	badClient := client.New(ts.URL, "wrong-secret", ts.Client())
	if _, err := badClient.CreateSandbox(context.Background(), model.SandboxSpec{SandboxID: "m-unauth-01"}); err == nil || !strings.Contains(err.Error(), response.CodeUnauthorized) {
		t.Fatalf("expected 401 unauthorized error with wrong token, got: %v", err)
	}

	// 3. Invalid sandbox ID path parameter must be rejected with 400 invalid_argument error body
	cli := client.New(ts.URL, "cluster-provisioner-secret", ts.Client())
	ctx := context.Background()
	if _, err := cli.CreateSandbox(ctx, model.SandboxSpec{SandboxID: "-bad$id"}); err == nil || !strings.Contains(err.Error(), response.CodeInvalidArgument) {
		t.Fatalf("expected 400 invalid_argument error, got: %v", err)
	}

	// 4. Legacy `/v1/machines/create` route must no longer exist (404 not_found error body)
	legacyReq, _ := nethttp.NewRequest(nethttp.MethodPost, ts.URL+"/v1/machines/create", strings.NewReader(`{}`))
	legacyReq.Header.Set("Authorization", "Bearer cluster-provisioner-secret")
	legacyResp, err := ts.Client().Do(legacyReq)
	if err != nil {
		t.Fatalf("legacy route request: %v", err)
	}
	var legacyErr response.ErrorBody
	_ = json.NewDecoder(legacyResp.Body).Decode(&legacyErr)
	_ = legacyResp.Body.Close()
	if legacyResp.StatusCode != nethttp.StatusNotFound || legacyErr.Code != response.CodeNotFound || legacyErr.RequestID == "" {
		t.Fatalf("expected 404 not_found error body with request_id on removed legacy route, got status=%d err=%+v", legacyResp.StatusCode, legacyErr)
	}

	// 5. Authenticated HTTP Client drives full `/api/v1/machines/:id` lifecycle
	st, err := cli.StatusSandbox(ctx, "m-alice-http")
	if err != nil || st.State != model.RuntimeStateAbsent {
		t.Fatalf("expected initial absent state, got %+v err=%v", st, err)
	}

	// StartSandbox on absent runtime transparently falls back to CreateSandbox via 404 envelope mapping
	ws, err := cli.StartSandbox(ctx, model.SandboxSpec{
		SandboxID:         "m-alice-http",
		OrgID:             "org_acme",
		OwnerUserID:       "alice",
		ControlPlaneWSURL: "ws://controld:8787/ws/runner",
		Persistent:        true,
	})
	if err != nil || ws == "" {
		t.Fatalf("StartSandbox fallback to CreateSandbox over HTTP: ws=%q err=%v", ws, err)
	}

	st, err = cli.StatusSandbox(ctx, "m-alice-http")
	if err != nil || st.State != model.RuntimeStateRunning {
		t.Fatalf("expected running state over HTTP, got %+v err=%v", st, err)
	}

	if err := cli.StopSandbox(ctx, "m-alice-http"); err != nil {
		t.Fatalf("StopSandbox over HTTP: %v", err)
	}
	st, _ = cli.StatusSandbox(ctx, "m-alice-http")
	if st.State != model.RuntimeStateStopped {
		t.Fatalf("expected stopped state over HTTP, got %+v", st)
	}

	if _, err := cli.StartSandbox(ctx, model.SandboxSpec{
		SandboxID:         "m-alice-http",
		ControlPlaneWSURL: "ws://controld:8787/ws/runner",
	}); err != nil {
		t.Fatalf("StartSandbox over HTTP: %v", err)
	}

	// Persistent destroy (`purge_storage=false`) keeps workspace; `purge_storage=true` removes it
	if err := cli.DestroySandboxWithOptions(ctx, "m-alice-http", false); err != nil {
		t.Fatalf("DestroySandboxWithOptions(false): %v", err)
	}
	st, _ = cli.StatusSandbox(ctx, "m-alice-http")
	if st.State != model.RuntimeStateStopped {
		t.Fatalf("expected stopped (storage preserved) after purge_storage=false, got %+v", st)
	}

	if err := cli.DestroySandboxWithOptions(ctx, "m-alice-http", true); err != nil {
		t.Fatalf("DestroySandboxWithOptions(true): %v", err)
	}
	st, _ = cli.StatusSandbox(ctx, "m-alice-http")
	if st.State != model.RuntimeStateAbsent {
		t.Fatalf("expected absent after purge_storage=true, got %+v", st)
	}

	// 6. Healthz & Readyz return direct JSON without auth and preserve caller X-Request-ID header
	probeReq, _ := nethttp.NewRequest(nethttp.MethodGet, ts.URL+"/healthz", nil)
	probeReq.Header.Set(response.HeaderRequestID, "req-probe-42")
	resp, err := ts.Client().Do(probeReq)
	if err != nil || resp.StatusCode != nethttp.StatusOK {
		t.Fatalf("expected 200 on /healthz, got resp=%v err=%v", resp, err)
	}
	var health response.HealthStatus
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatalf("decode /healthz payload: %v", err)
	}
	_ = resp.Body.Close()
	if health.Status != "ok" || health.Driver != "stub" {
		t.Fatalf("unexpected /healthz payload: %+v", health)
	}
	if gotHdr := resp.Header.Get(response.HeaderRequestID); gotHdr != "req-probe-42" {
		t.Fatalf("expected echoed X-Request-ID header req-probe-42, got %q", gotHdr)
	}

	readyResp, err := nethttp.Get(ts.URL + "/readyz")
	if err != nil || readyResp.StatusCode != nethttp.StatusOK {
		t.Fatalf("expected 200 on /readyz, got resp=%v err=%v", readyResp, err)
	}
	_ = readyResp.Body.Close()
}

type unreadyStubDriver struct {
	*stubBackendDriver
	readyErr error
}

func (d *unreadyStubDriver) CheckReady(_ context.Context) error {
	return d.readyErr
}

func TestProvisionerdReadyzReflectsDriverReadiness(t *testing.T) {
	srv, err := providerhttp.NewServer(providerhttp.ServerConfig{
		Token:  "cluster-provisioner-secret",
		Driver: &unreadyStubDriver{stubBackendDriver: newStubBackendDriver(), readyErr: errors.New("k8s client init failed")},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := nethttp.Get(ts.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != nethttp.StatusServiceUnavailable {
		t.Fatalf("expected 503 on /readyz when driver is unready, got %d", resp.StatusCode)
	}
}
