package channel

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
)

var cardQuestions = []api.QuestionSpec{
	{ID: "plan", Question: "选哪个方案？", InputType: api.InputSingleSelect, Required: true,
		Options: []api.QuestionOptionSpec{{Label: "A", Recommended: true}, {Label: "B"}}},
	{ID: "people", Question: "通知谁？", InputType: api.InputMultiSelect,
		Options: []api.QuestionOptionSpec{{Label: "张三"}, {Label: "李四"}, {Label: "王五"}}},
	{ID: "day", Question: "哪天？", InputType: api.InputDate, Required: true},
	{ID: "at", Question: "几点开会？", InputType: api.InputDatetime},
}

func TestQuestionCardIsAForm(t *testing.T) {
	raw, _ := json.Marshal(QuestionCard("s1", "act_1", "小助", append(cardQuestions, api.QuestionSpec{ID: "note", Question: "补充", InputType: api.InputText})))
	var card struct {
		Schema string `json:"schema"`
		Body   struct {
			Elements []struct {
				Tag      string           `json:"tag"`
				Elements []map[string]any `json:"elements"`
			} `json:"elements"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &card); err != nil || card.Schema != "2.0" || len(card.Body.Elements) != 1 || card.Body.Elements[0].Tag != "form" {
		t.Fatalf("card %s", raw)
	}
	var tags []string
	for _, e := range card.Body.Elements[0].Elements {
		if e["tag"] != "markdown" {
			tags = append(tags, e["tag"].(string)+":"+asString(e["name"]))
		}
	}
	want := "select_static:q0 multi_select_static:q1 date_picker:q2 picker_datetime:q3 input:q4 button:submit"
	if strings.Join(tags, " ") != want {
		t.Fatalf("fields %v", tags)
	}
	if !strings.Contains(string(raw), `"question_id":"act_1"`) || !strings.Contains(string(raw), "A（推荐）") {
		t.Fatalf("card %s", raw)
	}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func TestParseQuestionForm(t *testing.T) {
	got, err := ParseQuestionForm(cardQuestions, map[string]any{
		"q0": "1", "q1": []any{"0", "2"}, "q2": "2026-12-15 +0800", "q3": "2026-12-15 09:30 +0800",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"plan": "B", "people": "张三、王五", "day": "2026-12-15", "at": "2026-12-15 09:30"}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %q, want %q (all %v)", k, got[k], v, got)
		}
	}
	// Optional questions left empty are omitted; a required one is an error.
	if got, err := ParseQuestionForm(cardQuestions, map[string]any{"q0": "0", "q2": "2026-01-02"}); err != nil || len(got) != 2 {
		t.Fatalf("optional empty: %v %v", got, err)
	}
	if _, err := ParseQuestionForm(cardQuestions, map[string]any{"q0": "0"}); err == nil || !strings.Contains(err.Error(), "哪天") {
		t.Fatalf("missing required: %v", err)
	}
	if _, err := ParseQuestionForm(cardQuestions, map[string]any{"q0": "9", "q2": "2026-01-02"}); err == nil {
		t.Fatal("an unknown option answered a required select")
	}
}

func TestResolvedCardNote(t *testing.T) {
	for _, c := range [][3]string{
		{"feishu", "answered", "✓ 已在飞书端处理（已回答）"},
		{"desktop", "deny", "✓ 已在桌面端处理（已拒绝）"},
		{"system", "expired", "已过期，未处理"},
	} {
		if got := ResolvedCardNote(c[0], c[1]); got != c[2] {
			t.Fatalf("%v: %q", c, got)
		}
	}
}
