package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
)

func TestNormalizeQuestions(t *testing.T) {
	qs, err := normalizeQuestions(json.RawMessage(`{"questions":[
		{"id":"when","question":"哪天复盘？","input_type":"date"},
		{"id":"","question":"选哪个方案？","options":[{"label":"A"},{"label":" B "},{"label":""}]},
		{"id":"note","question":"还有补充吗？","required":false}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(qs) != 3 || qs[0].InputType != api.InputDate || !qs[0].Required ||
		qs[1].ID != "q2" || qs[1].InputType != api.InputSingleSelect || len(qs[1].Options) != 2 || qs[1].Options[1].Label != "B" ||
		qs[2].InputType != api.InputText || qs[2].Required {
		t.Fatalf("%+v", qs)
	}
	for _, bad := range []string{
		`{"questions":[]}`,
		`{"questions":[{"id":"a","question":"x"},{"id":"a","question":"y"}]}`,
		`{"questions":[{"id":"a","question":" "}]}`,
		`{"questions":[{"id":"a","question":"x","input_type":"multi_select","options":[{"label":"only"}]}]}`,
		`{"questions":[{"id":"a","question":"x","input_type":"slider"}]}`,
		`{"questions":[{"question":"1"},{"question":"2"},{"question":"3"},{"question":"4"},{"question":"5"}]}`,
	} {
		if _, err := normalizeQuestions(json.RawMessage(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestAskUserQuestionRoundTrip(t *testing.T) {
	var answered string
	h := newHarness(t, Config{},
		toolStep(call(ToolAskUserQuestion, `{"questions":[
			{"id":"plan","question":"选哪个方案？","input_type":"multi_select","options":[{"label":"A","recommended":true},{"label":"B"}]},
			{"id":"day","question":"哪天上线？","input_type":"date"}]}`)),
		textStep("等回答"),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			answered = lastUserText(req)
			return llm.StreamResult{Text: "好"}, nil
		},
	)
	h.say("帮我定上线计划")
	h.waitRuns(1)
	if len(h.host.actions) != 1 || h.host.actions[0].Kind != ActionQuestion {
		t.Fatalf("actions %+v", h.host.actions)
	}
	a, _ := h.rt.store.GetAction(context.Background(), h.host.actions[0].ActionID)
	qs := QuestionsOf(a)
	if len(qs) != 2 || qs[0].ID != "plan" || !qs[0].Options[0].Recommended || !qs[1].Required {
		t.Fatalf("questions %+v", qs)
	}
	var req api.QuestionRequested
	h.event(api.EventQuestionRequested, &req)
	if req.ActionID != a.ActionID || len(req.Questions) != 2 || req.Questions[1].InputType != api.InputDate {
		t.Fatalf("question_requested %+v", req)
	}
	if err := CheckAnswers(qs, map[string]string{"plan": "A"}); err == nil {
		t.Fatal("a required question went unanswered")
	}
	if err := CheckAnswers(qs, map[string]string{"plan": "A", "day": "2026-12-15", "x": "?"}); err == nil {
		t.Fatal("an unknown question id passed")
	}
	if err := CheckAnswers(qs, nil); err != nil {
		t.Fatalf("skipping is allowed: %v", err)
	}
	if text := answersText(a, nil, "不用问我"); !strings.Contains(text, "跳过") || !strings.Contains(text, "不用问我") {
		t.Fatalf("skip text %q", text)
	}
	if _, err := h.rt.RespondAction(context.Background(), a.ActionID, Decision{Allow: true, Via: api.ViaDesktop,
		Answers: map[string]string{"day": "2026-12-15", "plan": "A、B"}, Feedback: "越快越好"}); err != nil {
		t.Fatal(err)
	}
	h.waitRuns(2)
	plan, day := strings.Index(answered, "选哪个方案？ → A、B"), strings.Index(answered, "哪天上线？ → 2026-12-15")
	if plan < 0 || day < plan || !strings.Contains(answered, "越快越好") {
		t.Fatalf("answers reached the employee as %q", answered)
	}
	if len(h.host.resolved) != 1 || h.host.resolved[0] != a.ActionID+":answered:desktop" {
		t.Fatalf("resolved hook %v", h.host.resolved)
	}
}

func TestExpiredActionClosesItsCards(t *testing.T) {
	h := newHarness(t, Config{ActionTTL: time.Minute},
		toolStep(call(ToolAskUserQuestion, `{"questions":[{"id":"x","question":"要继续吗？","options":[{"label":"要"},{"label":"不要"}]}]}`)))
	h.say("开始")
	h.waitRuns(1)
	id := h.host.actions[0].ActionID
	h.rt.Tick(context.Background(), time.Now().Add(2*time.Minute))
	h.waitRuns(2)
	if len(h.host.resolved) != 1 || h.host.resolved[0] != id+":expired:system" {
		t.Fatalf("resolved hook %v", h.host.resolved)
	}
}
