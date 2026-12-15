package channel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

type memFeishuTransport struct {
	handler http.Handler
}

func (m memFeishuTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	m.handler.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func openSharedFeishuBridges(t *testing.T, handler http.Handler) (*FeishuBridge, *FeishuBridge) {
	t.Helper()
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "cluster_feishu.sqlite") + "?_pragma=busy_timeout(5000)"
	gdb1, db1, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db1.Close() })
	gdb2, db2, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db2.Close() })

	v := vault.New(strings.Repeat("f", 32))
	var hc *http.Client
	if handler != nil {
		hc = &http.Client{Transport: memFeishuTransport{handler: handler}}
	}
	podA, err := NewFeishuBridge(gdb1, v, hc)
	if err != nil {
		t.Fatal(err)
	}
	podB, err := NewFeishuBridge(gdb2, v, hc)
	if err != nil {
		t.Fatal(err)
	}
	return podA, podB
}

func TestMultiReplica_FeishuBindCodeAcrossPods(t *testing.T) {
	podA, podB := openSharedFeishuBridges(t, nil)
	ctx := context.Background()
	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}
	sec := "cli_sec_123"
	if _, err := podA.SaveConfig(ctx, alice, SaveFeishuConfigInput{
		AppID:     "cli_app_1",
		AppSecret: &sec,
	}); err != nil {
		t.Fatal(err)
	}

	// Pod A generates the 6-char bind code; webhook arrives on Pod B!
	code := podA.GenerateBindCode(alice)
	if len(code) != 6 {
		t.Fatalf("expected 6-char code, got %q", code)
	}
	gotPrin, ok := podB.RedeemBindCode(ctx, strings.ToLower(code), "ou_alice_99")
	if !ok || gotPrin.OrgID != alice.OrgID || gotPrin.UserID != alice.UserID {
		t.Fatalf("podB.RedeemBindCode failed: prin=%+v ok=%v", gotPrin, ok)
	}

	// Replaying the consumed bind code on Pod A or Pod B must fail closed.
	if _, ok := podA.RedeemBindCode(ctx, code, "ou_attacker"); ok {
		t.Fatal("expected bind code replay on podA to fail")
	}

	cfg, err := podA.GetConfig(ctx, alice)
	if err != nil || cfg.BoundOpenID != "ou_alice_99" {
		t.Fatalf("expected bound_open_id persisted across pods, got %+v err=%v", cfg, err)
	}
}

func TestMultiReplica_FeishuQRScanAcrossPods(t *testing.T) {
	var ready atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/v1/app/registration", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.FormValue("action") {
		case "begin":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               "feishu_dev_1",
				"verification_uri_complete": "https://open.feishu.cn/qr/scan-1",
				"expires_in":                300,
				"interval":                  1,
			})
		case "poll":
			if !ready.Load() {
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id":     "cli_qr_app",
				"client_secret": "cli_qr_secret",
				"user_info":     map[string]any{"open_id": "ou_qr_alice", "tenant_brand": "feishu"},
			})
		}
	})

	podA, podB := openSharedFeishuBridges(t, mux)
	podA.SetRegistrationURL("http://127.0.0.1/oauth/v1/app/registration")
	podB.SetRegistrationURL("http://127.0.0.1/oauth/v1/app/registration")

	ctx := context.Background()
	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}

	st, err := podA.StartQRScan(ctx, alice)
	if err != nil || st.Status != "pending" || st.QRURL != "https://open.feishu.cn/qr/scan-1" {
		t.Fatalf("podA.StartQRScan: st=%+v err=%v", st, err)
	}

	// Pod B immediately observes pending QR status via SQL.
	if bSt := podB.GetQRScanStatus(alice); bSt.Status != "pending" || bSt.QRURL != "https://open.feishu.cn/qr/scan-1" {
		t.Fatalf("podB expected pending QR scan, got %+v", bSt)
	}

	// User scans and confirms on phone -> Pod A's poller saves config & updates SQL -> Pod B observes connected!
	ready.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bSt := podB.GetQRScanStatus(alice)
		if bSt.Status == "connected" && bSt.AppID == "cli_qr_app" && bSt.BoundOpenID == "ou_qr_alice" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("podB did not observe connected QR scan status: %+v", podB.GetQRScanStatus(alice))
}
