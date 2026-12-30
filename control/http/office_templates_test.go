package controlhttp

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
)

func TestOfficeTemplatesAndSilentPatrol(t *testing.T) {
	var inspected atomic.Bool
	provider := llm.NewScriptedProvider(func(req llm.StreamRequest) (llm.StreamResult, error) {
		inspected.Store(true)
		for _, spec := range req.Tools {
			switch spec.Name {
			case "no_update", "Write", "Edit", "swe_propose_pr", "vcoder_task_dispatch":
				t.Errorf("unexpected patrol operation %s", spec.Name)
			}
		}
		return llm.StreamResult{Text: "检查完成，未发现新异常。"}, nil
	})
	cp := newTestCP(t, provider, runner.NewHub(""), nil, nil)
	useTestHub(t, cp, resolveTestHubDir(t))
	handler := cp.Handler()
	call := func(method, path string, body any, out any) {
		t.Helper()
		res := doAPI(t, handler, userToken(t, cp, "observer"), method, path, body)
		res.Decode(t, out)
	}
	var catalog struct {
		Templates []bot.BotTemplate `json:"templates"`
	}
	call(http.MethodGet, "/api/v1/bots/templates", nil, &catalog)
	if len(catalog.Templates) == 0 {
		t.Fatal("empty template catalog")
	}
	known := map[string]bool{agent.ToolSend: true, agent.ToolHistory: true, agent.ToolTasks: true, agent.ToolNotesUpdate: true, agent.ToolRemindMe: true, agent.ToolAskUserQuestion: true}
	// Code-review tool names are served by declarative plugins now; the names
	// are still listed here because bot templates reference them in allowlists.
	for _, name := range []string{office.ToolRepoList, office.ToolPRList, office.ToolPRFetch, office.ToolPRComment, office.ToolPRResolveThread} {
		known[name] = true
	}
	for _, specs := range [][]llm.ToolSpec{office.ComputerToolSpecs(), office.BotIntrinsicToolSpecs(), office.BotFeishuOnboardingToolSpecs(), office.BotBrowserToolSpecs(), office.BotVCoderCloudToolSpecs()} {
		for _, s := range specs {
			known[s.Name] = true
		}
	}
	for _, tpl := range catalog.Templates {
		for _, name := range tpl.ToolsAllowlist {
			if !known[name] {
				t.Errorf("%s: unknown tool %s", tpl.TemplateID, name)
			}
		}
		for _, retired := range []string{"send_message", "handoff", "no_update", "EnterWorktree", "wait_for("} {
			if strings.Contains(tpl.Instructions, retired) {
				t.Errorf("%s references %s", tpl.TemplateID, retired)
			}
		}
	}
	var b bot.Bot
	call(http.MethodPost, "/api/v1/bots", map[string]string{"template_id": "oncall-sentinel"}, &b)
	if len(b.ToolsAllowlist) == 0 && strings.HasPrefix(b.Instructions, "prompt for ") {
		t.Skip("external vbot-hub not checked out")
	}
	if b.Role != "oncall" || !strings.Contains(b.Instructions, "休眠") {
		t.Fatalf("invalid patrol role: %+v", b)
	}
	_, err := cp.Agent.Deliver(t.Context(), agent.InboxItem{SessionID: b.SessionID, Kind: agent.KindReminder, Sender: "system", Text: "构建巡检"})
	if err != nil {
		t.Fatal(err)
	}
	waitSessionIdle(t, cp, b.SessionID)
	if !inspected.Load() {
		t.Fatal("patrol did not run")
	}
	var hist api.SessionHistoryResult
	call(http.MethodGet, "/api/v1/sessions/"+b.SessionID+"/history", nil, &hist)
	if len(hist.Messages) != 0 || len(hist.PendingActions) != 0 || hist.Session.TurnStatus != "idle" {
		t.Fatalf("quiet patrol: %+v", hist)
	}
}
