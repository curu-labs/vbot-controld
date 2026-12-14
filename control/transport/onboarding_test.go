package transport

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

const onboardingGreeting = "你好！我是你的专属 AI 助理，请问想怎么称呼我？"

// onboardingRecordingProvider greets the user with send when an inbox batch
// arrives and ends the run after the tool result. It records the requests that
// opened a batch.
type onboardingRecordingProvider struct {
	mu       sync.Mutex
	requests []llm.StreamRequest
}

func (p *onboardingRecordingProvider) StreamTurn(_ context.Context, req llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	if n := len(req.Messages); n > 0 {
		for _, b := range req.Messages[n-1].Blocks {
			if b.Type == "tool_result" {
				return llm.StreamResult{Text: "greeted"}, nil
			}
		}
	}
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.mu.Unlock()
	args, _ := json.Marshal(map[string]string{"to": "user", "text": onboardingGreeting})
	return llm.StreamResult{ToolCalls: []llm.ToolCall{{ID: "c_greet", Name: agent.ToolSend, Arguments: args}}}, nil
}

func (p *onboardingRecordingProvider) snapshot() []llm.StreamRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]llm.StreamRequest, len(p.requests))
	copy(out, p.requests)
	return out
}

// onboardingPrompt is the text of the latest message of a request.
func onboardingPrompt(req llm.StreamRequest) string {
	if len(req.Messages) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, b := range req.Messages[len(req.Messages)-1].Blocks {
		sb.WriteString(b.Text)
	}
	return sb.String()
}

func TestOnboarding_DeferredUntilLLMReady_AndOneShotBootstrap(t *testing.T) {
	ctx := context.Background()
	authn := tenant.NewAuthenticator("onboarding-secret")
	exp := time.Now().Add(time.Hour).Unix()
	alice := tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp}
	aliceTok, _ := authn.SignToken(alice)

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	prov := &onboardingRecordingProvider{}
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.SetVault(vault.New("onboarding-vault-key"))
	cp.HubDir = resolveTestHubDir(t)
	if _, err := cp.SyncHub(ctx, true); err != nil {
		t.Fatalf("SyncHub failed: %v", err)
	}
	handler := cp.Handler()

	// 1. Before the LLM is ready, `bot.list(auto_bootstrap: true)` keeps
	// `first_skill` intact and puts nothing in the inbox.
	listResp := callRPC(t, handler, aliceTok, "bot.list", map[string]any{"auto_bootstrap": true})
	if listResp.Error != nil {
		t.Fatalf("bot.list failed: %+v", listResp.Error)
	}
	var listOut struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(listResp.Result, &listOut)
	if len(listOut.Bots) != 1 {
		t.Fatalf("expected 1 bootstrapped bot, got %d", len(listOut.Bots))
	}
	primary := listOut.Bots[0]
	if primary.FirstSkill != "assistant-getting-started" {
		t.Fatalf("expected deferred first_skill='assistant-getting-started', got %q", primary.FirstSkill)
	}
	if pending, _ := cp.Agent.Store().PendingInbox(ctx, primary.SessionID); len(pending) != 0 {
		t.Fatalf("expected an empty inbox before the LLM is ready, got %+v", pending)
	}
	if len(prov.snapshot()) != 0 {
		t.Fatalf("expected no model call before the LLM is ready, got %d", len(prov.snapshot()))
	}

	// 2. Once the LLM is ready, saving LLM settings resumes the deferred
	// onboarding: a system note asks the employee to load the skill and greet.
	cp.EnableAutoOnboarding = true
	saveResp := callRPC(t, handler, aliceTok, "user.llm.save", map[string]any{
		"provider_kind": "anthropic",
		"default_model": "claude-sonnet-5.5",
		"enabled":       false,
	})
	if saveResp.Error != nil {
		t.Fatalf("user.llm.save failed: %+v", saveResp.Error)
	}
	waitFor(t, "onboarding greeting", func() bool { return len(sentToUser(t, cp, primary.SessionID)) == 1 })
	waitSessionIdle(t, cp, primary.SessionID)

	reqs := prov.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("expected 1 onboarding wake, got %d", len(reqs))
	}
	if p := onboardingPrompt(reqs[0]); !strings.Contains(p, `skill_load("assistant-getting-started")`) || !strings.Contains(p, "send") {
		t.Fatalf("expected onboarding note to request skill_load(\"assistant-getting-started\") and send, got %q", p)
	}

	// The system note stays out of the chat view: only the greeting shows.
	msgs, _ := cp.Agent.Store().ListMessages(ctx, primary.SessionID, agent.SenderUser, "", 0, 10)
	if len(msgs) != 1 || msgs[0].Direction != "out" || msgs[0].Text != onboardingGreeting {
		t.Fatalf("expected the chat view to hold only the greeting, got %+v", msgs)
	}

	// `first_skill` was claimed and cleared; saving the settings again does
	// not re-run onboarding.
	listAfter := callRPC(t, handler, aliceTok, "bot.list", map[string]any{})
	var listAfterOut struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(listAfter.Result, &listAfterOut)
	if listAfterOut.Bots[0].FirstSkill != "" {
		t.Fatalf("expected first_skill cleared after claim, got %q", listAfterOut.Bots[0].FirstSkill)
	}
	_ = callRPC(t, handler, aliceTok, "user.llm.save", map[string]any{
		"provider_kind": "anthropic",
		"default_model": "claude-sonnet-5.5",
		"enabled":       false,
	})
	if pending, _ := cp.Agent.Store().PendingInbox(ctx, primary.SessionID); len(pending) != 0 {
		t.Fatalf("expected one-shot onboarding not to re-deliver, got %+v", pending)
	}
	waitSessionIdle(t, cp, primary.SessionID)
	if len(prov.snapshot()) != 1 {
		t.Fatalf("expected one-shot onboarding not to re-run, got %d wakes", len(prov.snapshot()))
	}

	// 3. Creating a specialist Bot when the LLM is ready starts its onboarding skill.
	createResp := callRPC(t, handler, aliceTok, "bot.create", map[string]any{
		"template_id": "plane-pm",
	})
	if createResp.Error != nil {
		t.Fatalf("bot.create(plane-pm) failed: %+v", createResp.Error)
	}
	var planeBot bot.Bot
	_ = json.Unmarshal(createResp.Result, &planeBot)
	waitFor(t, "plane-pm greeting", func() bool { return len(sentToUser(t, cp, planeBot.SessionID)) == 1 })
	waitSessionIdle(t, cp, planeBot.SessionID)

	reqs = prov.snapshot()
	if len(reqs) != 2 || !strings.Contains(onboardingPrompt(reqs[1]), `skill_load("plane-onboarding")`) {
		t.Fatalf("expected plane-pm onboarding with plane-onboarding, got %d wakes", len(reqs))
	}
}
