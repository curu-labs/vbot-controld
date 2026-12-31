package channel

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func openSharedGateways(t *testing.T) (*Gateway, *Gateway) {
	t.Helper()
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "cluster_channel.sqlite") + "?_pragma=busy_timeout(5000)"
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

	v := vault.New(strings.Repeat("c", 32))
	podA, err := NewGateway(gdb1, v, nil)
	if err != nil {
		t.Fatal(err)
	}
	podB, err := NewGateway(gdb2, v, nil)
	if err != nil {
		t.Fatal(err)
	}
	return podA, podB
}

func TestHMACSignatureVerificationFailsClosed(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	now := time.Now()
	body := []byte(`{"text":"hello"}`)
	req := httptest.NewRequest(http.MethodPost, "/internal/channel-gateway/im/inbound/message", bytes.NewReader(body))
	SignRequest(req, "im", secret, body, now)

	if err := VerifySignature(secret, req.Header.Get(HeaderTimestamp), req.Header.Get(HeaderSignature), req.Method, req.URL.Path, body, now); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}
	if err := VerifySignature("", req.Header.Get(HeaderTimestamp), req.Header.Get(HeaderSignature), req.Method, req.URL.Path, body, now); err == nil {
		t.Fatal("expected empty secret to fail closed")
	}
	if err := VerifySignature("wrong-secret-0123456789", req.Header.Get(HeaderTimestamp), req.Header.Get(HeaderSignature), req.Method, req.URL.Path, body, now); err == nil {
		t.Fatal("expected wrong secret to fail closed")
	}
	if err := VerifySignature(secret, req.Header.Get(HeaderTimestamp), req.Header.Get(HeaderSignature), req.Method, req.URL.Path, []byte(`{"text":"tampered"}`), now); err == nil {
		t.Fatal("expected tampered body to fail closed")
	}
	if err := VerifySignature(secret, req.Header.Get(HeaderTimestamp), req.Header.Get(HeaderSignature), req.Method, req.URL.Path, body, now.Add(6*time.Minute)); err == nil {
		t.Fatal("expected expired timestamp to fail closed")
	}
}

func TestParseApprovalDecisionStrictWhitelist(t *testing.T) {
	if dec, allow, ok := ParseApprovalDecision("allow_once"); !ok || !allow || dec != api.DecisionAllowOnce {
		t.Fatalf("allow_once: dec=%q allow=%v ok=%v", dec, allow, ok)
	}
	if dec, allow, ok := ParseApprovalDecision("allow"); !ok || !allow || dec != api.DecisionAllowOnce {
		t.Fatalf("allow: dec=%q allow=%v ok=%v", dec, allow, ok)
	}
	if dec, allow, ok := ParseApprovalDecision("deny"); !ok || allow || dec != api.DecisionDeny {
		t.Fatalf("deny: dec=%q allow=%v ok=%v", dec, allow, ok)
	}
	for _, bad := range []string{"", "yes", "approve", "allow_always", "unknown", "DENY_ALL"} {
		if _, _, ok := ParseApprovalDecision(bad); ok {
			t.Fatalf("expected %q to be rejected by strict whitelist", bad)
		}
	}
}

func TestTransactionalCompositeEventDedup(t *testing.T) {
	podA, podB := openSharedGateways(t)
	ctx := context.Background()

	// Empty event ID must fail closed.
	if _, err := podA.BeginInboundEvent(ctx, "im", "inst_1", ""); err == nil {
		t.Fatal("expected empty external_event_id to fail")
	}

	// First attempt receives event, crashes before MarkInboundEventDelivered -> retry is allowed!
	dup, err := podA.BeginInboundEvent(ctx, "im", "inst_1", "ev_1")
	if err != nil || dup {
		t.Fatalf("first begin: dup=%v err=%v", dup, err)
	}
	dup, err = podB.BeginInboundEvent(ctx, "im", "inst_1", "ev_1")
	if err != nil || dup {
		t.Fatalf("retry before delivery committed must not be treated as duplicate: dup=%v err=%v", dup, err)
	}

	// After durable delivery, retries across pods are deduplicated.
	if err := podB.MarkInboundEventDelivered(ctx, "im", "inst_1", "ev_1", "alice", "sess_1"); err != nil {
		t.Fatal(err)
	}
	dup, err = podA.BeginInboundEvent(ctx, "im", "inst_1", "ev_1")
	if err != nil || !dup {
		t.Fatalf("retry after delivery must be deduplicated: dup=%v err=%v", dup, err)
	}

	// Same external_event_id on a different install_id is distinct (composite key!).
	dup, err = podA.BeginInboundEvent(ctx, "im", "inst_2", "ev_1")
	if err != nil || dup {
		t.Fatalf("different install_id must not collide: dup=%v err=%v", dup, err)
	}
}

func TestMultiReplicaBindCodeRedemptionAndStructuredActivity(t *testing.T) {
	podA, podB := openSharedGateways(t)
	ctx := context.Background()
	alice := auth.Principal{UserID: "alice"}

	code := podA.GenerateBindCode(ctx, alice, "chat")
	if len(code) != 6 {
		t.Fatalf("expected 6-char code, got %q", code)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			gw := podA
			if idx%2 == 1 {
				gw = podB
			}
			if _, ok := gw.RedeemBindCode(ctx, "chat", strings.ToLower(code), "inst_a", "ext_user"); ok {
				wins.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected strictly 1 atomic bind-code redemption, got %d", wins.Load())
	}

	// Structured channel vs desktop activity tracking (zero text-prefix sniffing).
	if podA.IsUserActiveOnChannel(ctx, alice, "chat") {
		t.Fatal("expected inactive on channel before any inbound message")
	}
	podA.RecordInboundActivity(ctx, alice.UserID, "chat")
	if !podB.IsUserActiveOnChannel(ctx, alice, "chat") {
		t.Fatal("expected active on channel after inbound message")
	}
	time.Sleep(2 * time.Millisecond)
	podB.RecordDesktopActivity(ctx, alice)
	if podA.IsUserActiveOnChannel(ctx, alice, "chat") {
		t.Fatal("expected desktop activity to clear channel-active flag")
	}

	// Regression guard for GORM zero-value + default:1 / default:180 upsert semantics:
	// explicit Enabled=false, PushEnabled=false, and PushDelaySec=0 must persist cleanly.
	sec := "0123456789abcdef0123456789abcdef"
	disabled := false
	ad, err := podA.SaveAdapterAdmin(ctx, SaveAdapterInput{
		ChannelID:   "disabled_ch",
		Title:       "Disabled Channel",
		EndpointURL: "http://disabled.internal:8796",
		AuthSecret:  &sec,
		Enabled:     &disabled,
	})
	if err != nil || ad.Enabled {
		t.Fatalf("expected SaveAdapterAdmin(Enabled=false) to persist false, got ad=%+v err=%v", ad, err)
	}
	zero := 0
	pushOff := false
	b, err := podA.SetPushPolicy(ctx, alice, "chat", &pushOff, &zero)
	if err != nil || b.PushEnabled || b.PushDelaySec != 0 {
		t.Fatalf("expected SetPushPolicy(false, 0) to persist exact zeros, got b=%+v err=%v", b, err)
	}
}
