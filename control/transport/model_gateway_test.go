package transport

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/llm"
)

func TestPurposeRoutesAndLedger(t *testing.T) {
	t.Setenv("VBOT_COMPACT_MODEL", "claude-sonnet-5-5")
	t.Setenv("VBOT_MEMORY_MODEL", "claude-opus-5.5")
	t.Setenv("VBOT_DEFAULT_MODEL", "claude-haiku-5.5")
	t.Setenv("VBOT_MODELS_JSON", "")
	h := newSessionRPCHarness(t)
	ctx := t.Context()
	meta, err := h.st.GetSession(ctx, h.sid)
	if err != nil {
		t.Fatal(err)
	}
	want := map[llm.Purpose]string{llm.PurposeMain: "claude-haiku-5.5", llm.PurposeCompact: "claude-sonnet-5.5", llm.PurposeMemory: "claude-opus-5.5"}
	call := func(req llm.StreamRequest) (llm.StreamResult, error) {
		if req.Model != want[req.Purpose] {
			t.Errorf("unexpected routing %s -> %s", req.Purpose, req.Model)
		}
		return llm.StreamResult{Usage: llm.Usage{InputTokens: 30, CacheReadTokens: 12, OutputTokens: 6}}, nil
	}
	h.cp.TokenLimits.PerOrg = 150
	h.cp.TokenLimits.PerUser = 150
	h.cp.Provider = llm.NewScriptedProvider(call, call, call, func(req llm.StreamRequest) (llm.StreamResult, error) {
		return llm.StreamResult{Usage: llm.Usage{InputTokens: 10}}, context.Canceled
	})
	g, err := h.cp.gateway(ctx, meta)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []llm.Purpose{llm.PurposeMain, llm.PurposeCompact, llm.PurposeMemory} {
		if _, err = g.StreamTurn(ctx, llm.StreamRequest{Purpose: purpose, Model: "ignore-me"}, llm.StreamCallbacks{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = g.StreamTurn(ctx, llm.StreamRequest{Purpose: llm.PurposeMain}, llm.StreamCallbacks{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err = g.StreamTurn(ctx, llm.StreamRequest{Purpose: llm.PurposeMemory, SystemPrompt: strings.Repeat("a", 500)}, llm.StreamCallbacks{}); domainHTTPError(err) == nil || domainHTTPError(err).Status != http.StatusTooManyRequests {
		t.Fatalf("oversized request reached provider %v", err)
	}
	rep, err := g.usage.QueryUserUsage(ctx, meta.Principal(), "24h", "", "", 480, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.ByPurpose) != 3 || rep.Totals.Calls != 4 || rep.Totals.Total != 118 || rep.Totals.CacheRead != 36 {
		t.Fatalf("billing mismatch: %+v", rep)
	}
	for _, cell := range rep.Cells {
		if want[llm.Purpose(cell.Purpose)] != cell.Model {
			t.Fatalf("wrong billed model: %+v", cell)
		}
	}
	h.cp.CompactModel = "bad-route"
	if _, err = h.cp.gateway(ctx, meta); err == nil {
		t.Fatal("invalid compact route accepted")
	}
}

func TestBudgetRequest(t *testing.T) {
	m := llm.Model{ID: "byok", ContextWindow: 2000}
	req := llm.StreamRequest{SystemPrompt: strings.Repeat("x", 3000), MaxTokens: 8192}
	if err := budgetRequest(&req, m); err != nil || req.MaxTokens < 900 || req.MaxTokens > 1000 {
		t.Fatalf("budget %d: %v", req.MaxTokens, err)
	}
	req.SystemPrompt = strings.Repeat("x", 7000)
	if err := budgetRequest(&req, m); err == nil {
		t.Fatal("sent an oversized request")
	}
}
