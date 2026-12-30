package channel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm/clause"
)

type FeishuCardRecord struct {
	ApprovalID  string `json:"approval_id"`
	SessionID   string `json:"session_id"`
	UserID      string `json:"user_id"`
	MessageID   string `json:"message_id"`
	Status      string `json:"status"` // pending | resolved_desktop | resolved_feishu
	UpdatedAtMs int64  `json:"updated_at_ms"`
}

// cardSchemaV2 marks a card sent in card JSON 2.0: Feishu only updates it with
// a 2.0 card.
const cardSchemaV2 = "2.0"

// PushApprovalCard sends an interactive approval card to Feishu and stores `message_id` in SQL
// so resolving it on EITHER Desktop or Feishu updates the card state idempotently (`0006` §5).
func (b *FeishuBridge) PushApprovalCard(ctx context.Context, caller auth.Principal, sessionID, approvalID, botName, toolName, reason string) (string, error) {
	cfg, err := b.GetConfig(ctx, caller)
	if err != nil || cfg.BoundOpenID == "" || !cfg.HasSecret {
		return "", nil
	}
	tok, err := b.tenantAccessToken(ctx, cfg)
	if err != nil {
		return "", err
	}
	card := map[string]any{
		"header": map[string]any{
			"title": map[string]any{"tag": "plain_text", "content": fmt.Sprintf("待审批 · %s (%s)", botName, toolName)},
		},
		"elements": []map[string]any{
			{
				"tag":     "markdown",
				"content": reason,
			},
			{
				"tag": "action",
				"actions": []map[string]any{
					{
						"tag":  "button",
						"type": "primary",
						"text": map[string]any{"tag": "plain_text", "content": "批准执行"},
						"value": map[string]any{
							"approval_id": approvalID,
							"session_id":  sessionID,
							"decision":    "allow_once",
						},
					},
					{
						"tag":  "button",
						"type": "danger",
						"text": map[string]any{"tag": "plain_text", "content": "拒绝"},
						"value": map[string]any{
							"approval_id": approvalID,
							"session_id":  sessionID,
							"decision":    "deny",
						},
					},
				},
			},
		},
	}
	cardBytes, _ := json.Marshal(card)
	messageID, err := b.sendCard(ctx, cfg, tok, cardBytes)
	if err != nil || messageID == "" {
		return messageID, err
	}
	b.saveCard(ctx, caller, approvalID, sessionID, messageID, "")
	return messageID, nil
}

// SyncCardResolved updates a previously pushed Feishu approval card when resolved in Desktop or Feishu,
// graying out action buttons and displaying where it was handled (`resolved_desktop` vs `resolved_feishu`).
func (b *FeishuBridge) SyncCardResolved(ctx context.Context, approvalID, resolvedBy, decision string) {
	if b == nil || approvalID == "" {
		return
	}
	var rec controldb.FeishuApprovalCardRecord
	if err := b.gdb.WithContext(ctx).
		Where("approval_id = ?", approvalID).
		First(&rec).Error; err != nil || rec.MessageID == "" || rec.Status != "pending" {
		return
	}
	newStatus := "resolved_" + resolvedBy
	_ = b.gdb.WithContext(ctx).
		Model(&controldb.FeishuApprovalCardRecord{}).
		Where("approval_id = ?", approvalID).
		Updates(map[string]any{
			"status":        newStatus,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error

	caller := auth.Principal{UserID: rec.UserID}
	cfg, err := b.GetConfig(ctx, caller)
	if err != nil || !cfg.HasSecret {
		return
	}
	tok, err := b.tenantAccessToken(ctx, cfg)
	if err != nil {
		return
	}
	note := ResolvedCardNote(resolvedBy, decision)
	var updatedCard []byte
	if rec.CardSchema == cardSchemaV2 {
		updatedCard, _ = json.Marshal(map[string]any{
			"schema": cardSchemaV2,
			"header": map[string]any{"title": map[string]any{"tag": "plain_text", "content": note}, "template": "grey"},
			"body":   map[string]any{"elements": []map[string]any{{"tag": "markdown", "content": note}}},
		})
	} else {
		updatedCard, _ = json.Marshal(map[string]any{
			"header":   map[string]any{"title": map[string]any{"tag": "plain_text", "content": note}},
			"elements": []map[string]any{{"tag": "markdown", "content": note}},
		})
	}
	body, _ := json.Marshal(map[string]string{"content": string(updatedCard)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, cfg.APIBaseURL+"/open-apis/im/v1/messages/"+rec.MessageID, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		slog.WarnContext(ctx, "feishu sync card resolved failed", "approval_id", approvalID, "message_id", rec.MessageID, "error", err)
		return
	}
	if resp != nil {
		if resp.StatusCode >= 300 {
			slog.WarnContext(ctx, "feishu sync card resolved non-2xx", "approval_id", approvalID, "message_id", rec.MessageID, "status", resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
}

func (b *FeishuBridge) GetCardRecord(ctx context.Context, gateID string) (FeishuCardRecord, bool) {
	if b == nil || strings.TrimSpace(gateID) == "" {
		return FeishuCardRecord{}, false
	}
	var rec controldb.FeishuApprovalCardRecord
	if err := b.gdb.WithContext(ctx).
		Where("approval_id = ?", strings.TrimSpace(gateID)).
		First(&rec).Error; err != nil {
		return FeishuCardRecord{}, false
	}
	return FeishuCardRecord{
		ApprovalID:  rec.ApprovalID,
		SessionID:   rec.SessionID,
		UserID:      rec.UserID,
		MessageID:   rec.MessageID,
		Status:      rec.Status,
		UpdatedAtMs: rec.UpdatedAtMs,
	}, true
}

// PushQuestionCard sends an AskUserQuestion action to Feishu as a form card
// (card JSON 2.0): every question with its widget (single or multi select,
// date, date-time, text) and one submit button. The answers come back through
// the card callback; ParseQuestionForm maps them to question ids.
func (b *FeishuBridge) PushQuestionCard(ctx context.Context, caller auth.Principal, sessionID, actionID, botName string, questions []api.QuestionSpec) (string, error) {
	cfg, err := b.GetConfig(ctx, caller)
	if err != nil || cfg.BoundOpenID == "" || !cfg.HasSecret || len(questions) == 0 {
		return "", nil
	}
	tok, err := b.tenantAccessToken(ctx, cfg)
	if err != nil {
		return "", err
	}
	cardBytes, _ := json.Marshal(QuestionCard(sessionID, actionID, botName, questions))
	messageID, err := b.sendCard(ctx, cfg, tok, cardBytes)
	if err != nil || messageID == "" {
		return messageID, err
	}
	b.saveCard(ctx, caller, actionID, sessionID, messageID, cardSchemaV2)
	return messageID, nil
}

// questionField is the form field name of question i (Feishu names allow only
// letters, digits and underscores; question ids may not).
func questionField(i int) string { return "q" + strconv.Itoa(i) }

// QuestionCard builds the form card of an AskUserQuestion action.
func QuestionCard(sessionID, actionID, botName string, questions []api.QuestionSpec) map[string]any {
	text := func(s string) map[string]any { return map[string]any{"tag": "plain_text", "content": s} }
	var form []map[string]any
	for i, q := range questions {
		label := q.Question
		if q.Required {
			label += " *"
		}
		form = append(form, map[string]any{"tag": "markdown", "content": "**" + label + "**"})
		placeholder := q.Placeholder
		field := map[string]any{"name": questionField(i), "required": q.Required, "width": "fill"}
		switch q.InputType {
		case api.InputSingleSelect, api.InputMultiSelect:
			field["tag"] = "select_static"
			if q.InputType == api.InputMultiSelect {
				field["tag"] = "multi_select_static"
			}
			var opts []map[string]any
			for j, o := range q.Options {
				content := o.Label
				if o.Recommended {
					content += "（推荐）"
				}
				opts = append(opts, map[string]any{"text": text(content), "value": strconv.Itoa(j)})
			}
			field["options"] = opts
			if placeholder == "" {
				placeholder = "请选择"
			}
		case api.InputDate:
			field["tag"] = "date_picker"
			if placeholder == "" {
				placeholder = "选择日期"
			}
		case api.InputDatetime:
			field["tag"] = "picker_datetime"
			if placeholder == "" {
				placeholder = "选择日期和时间"
			}
		default:
			field["tag"] = "input"
			if placeholder == "" {
				placeholder = "请输入"
			}
		}
		field["placeholder"] = text(placeholder)
		form = append(form, field)
	}
	form = append(form, map[string]any{
		"tag": "button", "name": "submit", "type": "primary", "text": text("提交回答"),
		"form_action_type": "submit",
		"behaviors": []map[string]any{{"type": "callback", "value": map[string]any{
			"question_id": actionID, "session_id": sessionID,
		}}},
	})
	return map[string]any{
		"schema": cardSchemaV2,
		"header": map[string]any{"title": text(fmt.Sprintf("待确认问题 · %s", botName)), "template": "blue"},
		"body": map[string]any{"elements": []map[string]any{
			{"tag": "form", "name": "answers", "elements": form},
		}},
	}
}

// ParseQuestionForm maps a submitted question card's form values to answers
// keyed by question id: option labels for selects (joined by "、" for multi
// select), the date as YYYY-MM-DD, the date-time as YYYY-MM-DD HH:MM, text as
// typed. A required question left empty is an error.
func ParseQuestionForm(questions []api.QuestionSpec, form map[string]any) (map[string]string, error) {
	out := map[string]string{}
	for i, q := range questions {
		var ans string
		if raw, ok := form[questionField(i)]; ok {
			ans = formAnswer(q, raw)
		}
		if strings.TrimSpace(ans) == "" {
			if q.Required {
				return nil, fmt.Errorf("请回答：%s", q.Question)
			}
			continue
		}
		out[q.ID] = ans
	}
	return out, nil
}

func formAnswer(q api.QuestionSpec, raw any) string {
	label := func(v string) string {
		if j, err := strconv.Atoi(v); err == nil && j >= 0 && j < len(q.Options) {
			return q.Options[j].Label
		}
		return ""
	}
	switch v := raw.(type) {
	case string:
		switch q.InputType {
		case api.InputSingleSelect, api.InputMultiSelect:
			return label(v)
		case api.InputDate, api.InputDatetime:
			// Feishu sends "2026-12-15 +0800" or "2026-12-15 09:30 +0800".
			if f := strings.Fields(v); len(f) > 1 && (strings.HasPrefix(f[len(f)-1], "+") || strings.HasPrefix(f[len(f)-1], "-")) {
				return strings.Join(f[:len(f)-1], " ")
			}
		}
		return strings.TrimSpace(v)
	case []any:
		var labels []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				if l := label(s); l != "" {
					labels = append(labels, l)
				}
			}
		}
		return strings.Join(labels, "、")
	}
	return ""
}

// sendCard sends an interactive card to the bound user and returns its message id.
func (b *FeishuBridge) sendCard(ctx context.Context, cfg FeishuConfig, tok string, card []byte) (string, error) {
	payload, _ := json.Marshal(map[string]string{
		"receive_id": cfg.BoundOpenID,
		"msg_type":   "interactive",
		"content":    string(card),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.APIBaseURL+"/open-apis/im/v1/messages?receive_id_type=open_id", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var res struct {
		Data struct {
			MessageID string `json:"message_id"`
		} `json:"data"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&res)
	return res.Data.MessageID, nil
}

// saveCard records a pushed card so its callback can be verified and the card
// closed later.
func (b *FeishuBridge) saveCard(ctx context.Context, caller auth.Principal, actionID, sessionID, messageID, schema string) {
	rec := controldb.FeishuApprovalCardRecord{
		ApprovalID:  actionID,
		SessionID:   sessionID,
		UserID:      caller.UserID,
		MessageID:   messageID,
		Status:      "pending",
		CardSchema:  schema,
		UpdatedAtMs: time.Now().UnixMilli(),
	}
	_ = b.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "approval_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"message_id", "status", "card_schema", "updated_at_ms"}),
		}).
		Create(&rec).Error
}

// ResolvedCardNote is the line a closed card shows.
func ResolvedCardNote(resolvedBy, decision string) string {
	if decision == "expired" {
		return "已过期，未处理"
	}
	where := map[string]string{"desktop": "桌面端", "feishu": "飞书端", "system": "系统"}[resolvedBy]
	if where == "" {
		where = "其他入口"
	}
	label := map[string]string{"answered": "已回答", "allow_once": "已批准", "allow_always": "已批准并记住",
		"allow_with_patch": "已修改后批准", "deny": "已拒绝", "released": "已交还"}[decision]
	if label == "" {
		label = decision
	}
	return fmt.Sprintf("✓ 已在%s处理（%s）", where, label)
}
