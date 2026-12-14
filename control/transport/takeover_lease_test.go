package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/tenant"
)

// Only the window holding the lease can hand the desktop back; an idle lease
// lapses with desktop_released(idle) but leaves the takeover pending, and the
// same window can still complete it afterwards.
func TestTakeoverReleaseNeedsTheLeaseHolder(t *testing.T) {
	prov := scriptedBotProvider{fn: func(req llm.StreamRequest) llm.StreamResult {
		if strings.Contains(m4LatestInbox(req), "登录") {
			return llm.StreamResult{ToolCalls: []llm.ToolCall{{ID: "c_take", Name: "request_takeover",
				Arguments: json.RawMessage(`{"reason":"需要登录 SSO","url":"https://sso.example.com/login"}`)}}}
		}
		return llm.StreamResult{Text: "(idle)"}
	}}
	authn := tenant.NewAuthenticator("")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.HubDir = resolveTestHubDir(t)
	h := cp.Handler()
	const tok = "acme:tk-user"
	ok := func(method string, params any) json.RawMessage {
		t.Helper()
		resp := callRPC(t, h, tok, method, params)
		if resp.Error != nil {
			t.Fatalf("%s: %+v", method, resp.Error)
		}
		return resp.Result
	}
	var list struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(ok("bot.list", map[string]any{"auto_bootstrap": true}), &list)
	b := list.Bots[0]
	ok("turn.submit", map[string]any{"session_id": b.SessionID, "prompt": "帮我登录内网"})
	ctx := context.Background()
	var action agent.Action
	waitFor(t, "the takeover action", func() bool {
		acts, _ := cp.Agent.Store().PendingActions(ctx, b.SessionID)
		if len(acts) == 1 && acts[0].Kind == agent.ActionTakeover {
			action = acts[0]
			return true
		}
		return false
	})
	waitSessionIdle(t, cp, b.SessionID)
	events := func(kind string) []json.RawMessage {
		evs, _ := cp.Agent.Store().ListEventsSince(ctx, b.SessionID, 0)
		var out []json.RawMessage
		for _, e := range evs {
			if e.Kind == kind {
				out = append(out, e.Payload)
			}
		}
		return out
	}
	var req api.TakeoverRequested
	if evs := events(api.EventTakeoverRequested); len(evs) != 1 || json.Unmarshal(evs[0], &req) != nil || req.URL != "https://sso.example.com/login" {
		t.Fatalf("takeover_requested %s", evs)
	}

	// The lease is exactly the C2 TakeoverLeaseView.
	dec := json.NewDecoder(bytes.NewReader(ok("takeover.acquire", map[string]any{"bot_id": b.BotID, "conn_id": "win_a"})))
	dec.DisallowUnknownFields()
	var lease api.TakeoverLeaseView
	if err := dec.Decode(&lease); err != nil || !lease.Active || lease.ConnID != "win_a" || lease.LeaseUntilMs <= lease.TakenAtMs {
		t.Fatalf("lease %+v %v", lease, err)
	}
	if r := callRPC(t, h, tok, "takeover.release", map[string]any{"bot_id": b.BotID}); r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("release without conn_id: %+v", r.Error)
	}
	var rel struct {
		Released bool     `json:"released"`
		Resolved []string `json:"resolved_action_ids"`
	}
	_ = json.Unmarshal(ok("takeover.release", map[string]any{"bot_id": b.BotID, "conn_id": "win_b"}), &rel)
	if rel.Released || len(rel.Resolved) != 0 || len(events(api.EventDesktopReleased)) != 0 {
		t.Fatalf("another window released: %+v", rel)
	}

	// The user walks away: the lease lapses, the takeover stays pending.
	cp.TickScheduler(ctx, time.Now().Add(10*time.Minute))
	var idle api.DesktopTakeover
	if evs := events(api.EventDesktopReleased); len(evs) != 1 || json.Unmarshal(evs[0], &idle) != nil || idle.Reason != "idle" || idle.ConnID != "win_a" {
		t.Fatalf("idle desktop_released %s", evs)
	}
	if got, _ := cp.Agent.Store().GetAction(ctx, action.ActionID); got.Status != "pending" {
		t.Fatalf("idle lapse resolved the takeover: %s", got.Status)
	}

	_ = json.Unmarshal(ok("takeover.release", map[string]any{"bot_id": b.BotID, "conn_id": "win_a", "note": "登好了"}), &rel)
	if !rel.Released || len(rel.Resolved) != 1 || rel.Resolved[0] != action.ActionID {
		t.Fatalf("late release %+v", rel)
	}
	if got, _ := cp.Agent.Store().GetAction(ctx, action.ActionID); got.Status == "pending" {
		t.Fatal("takeover still pending after the hand-back")
	}
}
