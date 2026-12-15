package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
)

// ToolAskUserQuestion asks the user structured questions (design R3). It
// never blocks: the question waits as a pending action and the answers reach
// the inbox.
const ToolAskUserQuestion = "AskUserQuestion"

const (
	maxQuestions       = 4
	maxQuestionOptions = 10
)

func askUserQuestionSpec() llm.ToolSpec {
	return llm.ToolSpec{
		Name: ToolAskUserQuestion,
		Description: "向用户提出 1–4 个结构化问题（单选、多选、日期、日期时间或文字），用户在桌面端或飞书作答。" +
			"只在缺少关键信息、需要用户拍板时使用；能自己判断的不要问。提问后不要等待：继续做别的事或休眠，回答会作为消息发给你。",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"questions":{"type":"array","minItems":1,"maxItems":4,"items":{"type":"object","properties":{` +
			`"id":{"type":"string","description":"问题标识，回答按它对应"},` +
			`"question":{"type":"string"},` +
			`"input_type":{"type":"string","enum":["single_select","multi_select","text","date","datetime"]},` +
			`"options":{"type":"array","maxItems":10,"items":{"type":"object","properties":{"label":{"type":"string"},"description":{"type":"string"},"recommended":{"type":"boolean"}},"required":["label"],"additionalProperties":false}},` +
			`"placeholder":{"type":"string"},` +
			`"required":{"type":"boolean"}},"required":["id","question"],"additionalProperties":false}}},"required":["questions"],"additionalProperties":false}`),
	}
}

// normalizeQuestions validates the model's questions and fills defaults:
// ids q1…, an input type from the options, required unless set.
func normalizeQuestions(raw json.RawMessage) ([]api.QuestionSpec, error) {
	var p struct {
		Questions []struct {
			api.QuestionSpec
			Required *bool `json:"required"`
		} `json:"questions"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("参数无效：%v", err)
	}
	if len(p.Questions) == 0 || len(p.Questions) > maxQuestions {
		return nil, fmt.Errorf("一次请提 1–%d 个问题", maxQuestions)
	}
	seen := map[string]bool{}
	out := make([]api.QuestionSpec, 0, len(p.Questions))
	for i, in := range p.Questions {
		q := in.QuestionSpec
		q.ID = strings.TrimSpace(q.ID)
		if q.ID == "" {
			q.ID = fmt.Sprintf("q%d", i+1)
		}
		if seen[q.ID] {
			return nil, fmt.Errorf("问题 id %q 重复", q.ID)
		}
		seen[q.ID] = true
		q.Question = strings.TrimSpace(q.Question)
		if q.Question == "" {
			return nil, fmt.Errorf("问题 %s 缺少内容", q.ID)
		}
		var opts []api.QuestionOptionSpec
		for _, o := range q.Options {
			if o.Label = strings.TrimSpace(o.Label); o.Label != "" {
				opts = append(opts, o)
			}
		}
		if len(opts) > maxQuestionOptions {
			return nil, fmt.Errorf("问题 %s 的选项最多 %d 个", q.ID, maxQuestionOptions)
		}
		q.Options = opts
		switch q.InputType {
		case "":
			q.InputType = api.InputText
			if len(opts) > 0 {
				q.InputType = api.InputSingleSelect
			}
		case api.InputSingleSelect, api.InputMultiSelect:
			if len(opts) < 2 {
				return nil, fmt.Errorf("选择题 %s 至少要 2 个选项", q.ID)
			}
		case api.InputText, api.InputDate, api.InputDatetime:
			q.Options = nil
		default:
			return nil, fmt.Errorf("问题 %s 的 input_type %q 不支持", q.ID, q.InputType)
		}
		q.Required = in.Required == nil || *in.Required
		out = append(out, q)
	}
	return out, nil
}

func (r *Runtime) toolAskUserQuestion(ctx context.Context, st *runState, c Call) Result {
	qs, err := normalizeQuestions(c.Args)
	if err != nil {
		return Result{Output: err.Error(), IsError: true, Failure: FailureInvalid}
	}
	preview, _ := json.Marshal(api.ActionPreview{Kind: "questions", Questions: qs})
	a, err := r.store.CreateAction(ctx, Action{SessionID: st.sess.SessionID, RunID: st.runID, Kind: ActionQuestion,
		ToolCallID: c.ID, ToolName: c.Name, Arguments: c.Args, Preview: preview, Tainted: st.tainted})
	if err != nil {
		return errResult("无法提问：%v", err)
	}
	r.emitRequested(st.sess, a)
	r.host.ActionCreated(ctx, st.sess, st.emp.Name, a)
	// Asking the user answers them for now: no nudge to send as well.
	st.owed = false
	return Result{Output: fmt.Sprintf("已向用户提问（%s）。回答会作为消息发给你；不要等待，继续做别的事或休眠。", a.ActionID)}
}

// QuestionsOf returns the questions of a question action.
func QuestionsOf(a Action) []api.QuestionSpec {
	if p := a.PreviewView(); p != nil {
		return p.Questions
	}
	return nil
}

// CheckAnswers checks answers against the questions: every key is a question
// id and every required question has a non-empty answer. No answers at all
// means the user skipped the question, which is allowed.
func CheckAnswers(qs []api.QuestionSpec, answers map[string]string) error {
	if len(answers) == 0 {
		return nil
	}
	known := map[string]bool{}
	for _, q := range qs {
		known[q.ID] = true
		if q.Required && strings.TrimSpace(answers[q.ID]) == "" {
			return fmt.Errorf("question %s needs an answer", q.ID)
		}
	}
	for id := range answers {
		if !known[id] {
			return fmt.Errorf("unknown question %s", id)
		}
	}
	return nil
}

// answersText tells the employee the answers, in the order of the questions.
func answersText(a Action, answers map[string]string, feedback string) string {
	var b strings.Builder
	if len(answers) == 0 {
		b.WriteString("用户跳过了你的问题（" + a.ActionID + "），没有作答。")
		if strings.TrimSpace(feedback) != "" {
			b.WriteString("\n用户说明：" + feedback)
		}
		return b.String()
	}
	b.WriteString("用户回答了你的问题（" + a.ActionID + "）：")
	qs := QuestionsOf(a)
	done := map[string]bool{}
	for _, q := range qs {
		ans := strings.TrimSpace(answers[q.ID])
		if ans == "" {
			ans = "（未回答）"
		}
		fmt.Fprintf(&b, "\n- %s → %s", q.Question, ans)
		done[q.ID] = true
	}
	for id, ans := range answers {
		if !done[id] {
			fmt.Fprintf(&b, "\n- %s → %s", id, ans)
		}
	}
	if strings.TrimSpace(feedback) != "" {
		b.WriteString("\n用户补充：" + feedback)
	}
	return b.String()
}
