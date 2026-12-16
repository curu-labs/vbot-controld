package service

import (
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/llm"
)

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
