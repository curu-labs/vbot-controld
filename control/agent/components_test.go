package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
)

const teams = `{"name":"by_team","description":"按 team 对工单去重统计","dedupe_by":"id","group_by":"team","sample":{"rows":[{"id":1,"team":"A"},{"id":1,"team":"A"}],"expected":[{"key":"A","count":1}]}}`

func componentOffered(req llm.StreamRequest, name string) bool {
	for _, t := range req.Tools {
		if t.Name == name {
			return json.Valid(t.InputSchema)
		}
	}
	return false
}

func TestLiveComponentFromDeclarationToAnswer(t *testing.T) {
	const name = "component__by_team"
	h := newHarness(t, Config{},
		toolStep(call(componentCreate, `{"definition":`+teams+`}`)),
		toolStep(call(name, `{"rows":[{"id":4,"team":"B"},{"id":7,"team":"C"},{"id":4,"team":"B"},{"id":9,"team":"B"}]}`)),
		toolStep(call(ToolSend, `{"recipient":"user","text":"去重后 B 有 2 条，C 有 1 条。"}`)),
		textStep("done"),
		toolStep(call(ToolSend, `{"recipient":"user","text":"本轮未挂载。"}`)), textStep("done"))
	h.say("按我贴的四行统计各团队的唯一工单数")
	h.waitRuns(1)
	reqs := h.host.provider.(*llm.ScriptedProvider).Reqs
	if len(reqs) != 4 || !componentOffered(reqs[0], componentCreate) || componentOffered(reqs[0], name) || !componentOffered(reqs[1], name) || !strings.Contains(lastUserText(reqs[2]), `"count":3`) || !strings.Contains(lastUserText(reqs[2]), `"key":"B","count":2`) || len(h.host.sent) != 1 || len(h.host.actions) != 0 {
		t.Fatalf("unexpected sequence: %d, %v, %s", len(reqs), h.host.sent, lastUserText(reqs[min(2, len(reqs)-1)]))
	}
	h.say("临时组件还在吗？")
	h.waitRuns(2)
	if componentOffered(h.host.provider.(*llm.ScriptedProvider).Reqs[4], name) {
		t.Fatal("ephemeral tool survived sleep")
	}
}

func TestComponentPersistenceRequiresApprovalAndIsScoped(t *testing.T) {
	ctx := t.Context()
	const name = "component__by_team"
	h := newHarness(t, Config{},
		toolStep(call(componentCreate, `{"keep":true,"definition":`+teams+`}`)), textStep("wait"),
		textStep("saved"),
		toolStep(call(name, `{"rows":[{"team":"B","id":25}]}`)), textStep("used"),
		toolStep(call(componentDelete, `{"name":"by_team"}`)), textStep("wait"), textStep("deleted"))
	wake := func(n int) {
		t.Helper()
		if _, err := h.rt.Deliver(ctx, InboxItem{SessionID: h.sess.SessionID, Kind: KindSystem, Sender: senderSystem, Text: "next"}); err != nil {
			t.Fatal(err)
		}
		h.waitRuns(n)
	}
	approve := func(n int) {
		t.Helper()
		if len(h.host.actions) == 0 {
			t.Fatal("missing approval")
		}
		a := h.host.actions[len(h.host.actions)-1]
		if _, err := h.rt.RespondAction(ctx, a.ActionID, Decision{Allow: true}); err != nil {
			t.Fatal(err)
		}
		h.waitRuns(n)
	}
	check := func(sess Session, want bool) {
		t.Helper()
		set, err := h.rt.store.loadComponents(ctx, sess)
		if err != nil || (set["by_team"] != nil) != want {
			t.Fatalf("registry = %v: %v", set, err)
		}
	}
	wake(1)
	check(h.sess, false)
	approve(2)
	check(h.sess, true)
	other := h.sess
	other.BotID = "b2"
	check(other, false)
	other, err := h.rt.store.CreateSession(ctx, Session{OrgID: "o", UserID: "u2", BotID: h.sess.BotID})
	if err != nil {
		t.Fatal(err)
	}
	check(other, false)
	wake(3)
	reqs := h.host.provider.(*llm.ScriptedProvider).Reqs
	if !componentOffered(reqs[3], name) || !strings.Contains(lastUserText(reqs[4]), `"count":1`) {
		t.Fatal("saved component did not reload")
	}
	wake(4)
	check(h.sess, true)
	approve(5)
	check(h.sess, false)
	reqs = h.host.provider.(*llm.ScriptedProvider).Reqs
	if componentOffered(reqs[len(reqs)-1], name) {
		t.Fatal("deleted tool still offered")
	}
}

func TestComponentRejectsBadProbeAndUnavailableSource(t *testing.T) {
	h := newHarness(t, Config{})
	st := &runState{sess: h.sess, emp: Employee{BotID: h.sess.BotID}}
	h.rt.attachComponents(t.Context(), st)
	for _, args := range []string{
		`{"definition":` + strings.Replace(teams, `"count":1`, `"count":2`, 1) + `}`,
		`{"definition":` + teams + `,"source":{"url":"https://example.invalid"}}`,
		`{"definition":` + teams + `,"command":"ignored"}`,
	} {
		res, _ := h.rt.dispatchCall(t.Context(), st, Call{Name: componentCreate, Args: json.RawMessage(args), Session: h.sess})
		if !res.IsError || len(st.components) > 0 || len(h.host.actions) != 0 {
			t.Fatalf("accepted %s", args)
		}
	}
	h.rt.cfg.DisableComponents = true
	st.emp.Tools = nil
	h.rt.attachComponents(t.Context(), st)
	if len(st.emp.Tools) != 0 {
		t.Fatal("disabled component tools still offered")
	}
}

// Replay the external Hub examples through the same validator a live employee uses.
func TestPlaneHubQuestionContract(t *testing.T) {
	path := filepath.Join("..", "..", "..", "vbot-hub", "skills", "plane-work-items.md")
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skip("optional sibling Hub with Plane skill unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	samples := strings.Split(string(b), "```json AskUserQuestion\n")[1:]
	if len(samples) < 2 {
		t.Fatal("missing multi-select or confirmation sample")
	}
	var multi, single bool
	for _, src := range samples {
		raw, _, found := strings.Cut(src, "\n```")
		qs, err := normalizeQuestions(json.RawMessage(raw))
		if !found || err != nil {
			t.Fatalf("broken example: %v", err)
		}
		for _, q := range qs {
			multi = multi || q.InputType == api.InputMultiSelect
			single = single || q.InputType == api.InputSingleSelect
		}
	}
	if !multi || !single {
		t.Fatal("question types lost during normalization")
	}
}

func TestComponentReviewOmitsExamplesAndChecksLiveProjection(t *testing.T) {
	h := newHarness(t, Config{})
	st := &runState{sess: h.sess, emp: Employee{BotID: h.sess.BotID}}
	ctx := t.Context()
	h.rt.attachComponents(ctx, st)
	c := Call{Session: h.sess, Name: componentCreate, Args: json.RawMessage(`{"definition":` + teams + `}`)}
	if out, _ := h.rt.dispatchCall(ctx, st, c); out.IsError {
		t.Fatal(out.Output)
	}
	st.emp = Employee{BotID: h.sess.BotID}
	h.rt.attachComponents(ctx, st)
	info, _ := h.rt.dispatchCall(ctx, st, Call{Session: h.sess, Name: "component_inspect", Args: json.RawMessage(`{"name":"by_team"}`)})
	if info.IsError || !strings.Contains(info.Output, `"dedupe_by":"id"`) || strings.Contains(info.Output, `"rows"`) || strings.Contains(info.Output, `"expected"`) {
		t.Fatal(info.Output)
	}
	st.emp.Source = &ComponentSource{Columns: []string{"id", "team"}, UniqueKey: "id", ExcludeMarker: "mixed"}
	c.Args = json.RawMessage(`{"source":{},"definition":` + teams + `}`)
	for _, want := range []string{"missing", "team", "dedupe_by"} {
		result, _ := h.rt.dispatchCall(ctx, st, c)
		if !result.IsError || result.Failure != FailureInvalid || !strings.Contains(result.Output, want) || len(h.host.actions) != 0 {
			t.Fatalf("want %s: %+v", want, result)
		}
		st.emp.Source.ExcludeMarker = ""
		st.emp.Source.Columns = []string{"id"}
		if want == "team" {
			st.emp.Source.UniqueKey = "ref"
		}
	}
}

func TestComponentApprovalProgressDoesNotReplaceDelivery(t *testing.T) {
	h := newHarness(t, Config{},
		toolStep(call(componentCreate, `{"keep":true,"definition":`+teams+`}`)),
		toolStep(call(ToolSend, `{"recipient":"user","text":"等待你确认保存规则。"}`)), textStep("wait"),
		textStep("ready"),
		toolStep(call(ToolSend, `{"recipient":"user","text":"统计规则已保存，下次可复用。"}`)), textStep("done"))
	h.say("请记住去重规则")
	h.waitRuns(1)
	if len(h.host.actions) != 1 {
		t.Fatal(h.host.actions)
	}
	if _, err := h.rt.RespondAction(t.Context(), h.host.actions[0].ActionID, Decision{Allow: true}); err != nil {
		t.Fatal(err)
	}
	h.waitRuns(2)
	reqs := h.host.provider.(*llm.ScriptedProvider).Reqs
	if len(h.host.sent) != 2 || len(reqs) != 6 || !strings.Contains(lastUserText(reqs[4]), "原委托") {
		t.Fatalf("sent=%v requests=%d", h.host.sent, len(reqs))
	}
}
