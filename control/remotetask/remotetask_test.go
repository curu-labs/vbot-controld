package remotetask

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
)

type memRoundTripper struct{ h http.Handler }

func (m memRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	m.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func TestStoreLiveAdminCRUDAndWebhookVerification(t *testing.T) {
	ctx := context.Background()
	gdb, rawDB, _, err := controldb.Open(ctx, controldb.Config{DSN: "file:rt_test?mode=memory&cache=shared", MaxOpenConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	authn := auth.NewAuthenticator(strings.Repeat("a", 32))
	v := vault.New(strings.Repeat("b", 32))
	st, err := NewStore(gdb, v, authn, true)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/workspaces", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Engine-Token") != "svc-secret-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(ListWorkspacesResponse{
			Workspaces: []Workspace{{ID: "ws-1", Name: "dev", Status: "running", WebIDEURL: "https://ide.example/dev"}},
		})
	})
	st.SetHTTPClient(&http.Client{Transport: memRoundTripper{h: mux}})

	svcTok := "svc-secret-123"
	whSec := strings.Repeat("w", 32)
	eng, err := st.SaveEngineAdmin(ctx, SaveEngineInput{
		Slug:               "swe-engine",
		Title:              "Remote SWE Engine",
		BaseURL:            "http://engine.internal:8788",
		ServiceTokenHeader: "X-Engine-Token",
		ServiceToken:       &svcTok,
		WorkspacesPath:     "/v1/workspaces",
		WebhookURL:         "https://office.example/webhooks/remote-task/swe-engine",
		WebhookSecret:      &whSec,
		WebhookSigHeader:   "X-VBot-Signature",
	})
	if err != nil {
		t.Fatalf("SaveEngineAdmin: %v", err)
	}
	if !eng.IsDefault || !eng.HasServiceToken || !eng.HasWebhookSecret {
		t.Fatalf("unexpected saved engine: %+v", eng)
	}

	// Resolve live client immediately without restart and call engine.
	cli, resolved, err := st.ResolveClient(ctx, "")
	if err != nil || resolved.Slug != "swe-engine" {
		t.Fatalf("ResolveClient: eng=%+v err=%v", resolved, err)
	}
	ws, err := cli.ListWorkspaces(ctx, auth.Principal{UserID: "alice"}, "http://ws.internal", "tok")
	if err != nil || len(ws) != 1 || ws[0].EffectiveWebIDEURL() != "https://ide.example/dev" {
		t.Fatalf("ListWorkspaces: ws=%+v err=%v", ws, err)
	}

	// Verify HMAC webhook signature with replay window check.
	body := []byte(`{"event":"task.done","timestamp_ms":1000}`)
	mac := hmac.New(sha256.New, []byte(whSec))
	mac.Write(body)
	hdr := http.Header{}
	hdr.Set("X-VBot-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	now := time.Now()
	if _, ok := st.VerifyWebhookRequest(ctx, "swe-engine", hdr, body, now.UnixMilli(), now); !ok {
		t.Fatal("expected valid webhook signature")
	}
	if _, ok := st.VerifyWebhookRequest(ctx, "swe-engine", hdr, body, now.Add(-6*time.Minute).UnixMilli(), now); ok {
		t.Fatal("expected stale webhook timestamp to fail")
	}
	hdr.Set("X-VBot-Signature", "sha256=deadbeef")
	if _, ok := st.VerifyWebhookRequest(ctx, "swe-engine", hdr, body, now.UnixMilli(), now); ok {
		t.Fatal("expected invalid signature to fail")
	}

	// Toggle off -> ResolveClient fails with ErrEngineDisabled.
	if _, err := st.ToggleEngineAdmin(ctx, "swe-engine", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ResolveClient(ctx, "swe-engine"); err != ErrEngineDisabled {
		t.Fatalf("expected ErrEngineDisabled, got %v", err)
	}

	// Regression guard: saving a new engine with Enabled=false must persist false (not DB default 1).
	disabled := false
	disEng, err := st.SaveEngineAdmin(ctx, SaveEngineInput{
		Slug:    "disabled-eng",
		Title:   "Disabled Engine",
		BaseURL: "http://disabled-eng.internal:8788",
		Enabled: &disabled,
	})
	if err != nil || disEng.Enabled {
		t.Fatalf("expected SaveEngineAdmin(Enabled=false) to persist false, got eng=%+v err=%v", disEng, err)
	}
}
