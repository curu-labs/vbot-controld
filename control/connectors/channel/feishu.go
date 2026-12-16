package channel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/tenant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	defaultFeishuAPIBase      = "https://open.feishu.cn"
	DefaultFeishuPushDelaySec = 180
	MaxFeishuPushDelaySec     = 86400
)

// FeishuConfig stores an organization/user's Feishu self-built app credentials (encrypted at rest).
type FeishuConfig struct {
	OrgID             string `json:"org_id"`
	UserID            string `json:"user_id"`
	AppID             string `json:"app_id"`
	HasSecret         bool   `json:"has_secret"`
	SecretMask        string `json:"secret_mask,omitempty"`
	VerificationToken string `json:"verification_token,omitempty"`
	APIBaseURL        string `json:"api_base_url"`
	BoundOpenID       string `json:"bound_open_id,omitempty"`
	Away              bool   `json:"away"`
	PushEnabled       bool   `json:"push_enabled"`
	PushDelaySec      int    `json:"push_delay_sec"`
	UpdatedAtMs       int64  `json:"updated_at_ms"`
	appSecretCipher   string
}

func fromDBFeishuConfig(r controldb.FeishuConfigRecord) FeishuConfig {
	delay := r.PushDelaySec
	if delay < 0 {
		delay = 0
	}
	return FeishuConfig{
		OrgID:             r.OrgID,
		UserID:            r.UserID,
		AppID:             r.AppID,
		HasSecret:         r.AppSecretCipher != "",
		SecretMask:        r.SecretMask,
		VerificationToken: r.VerificationToken,
		APIBaseURL:        r.APIBaseURL,
		BoundOpenID:       r.BoundOpenID,
		Away:              r.AwayMode != 0,
		PushEnabled:       r.PushEnabled != 0,
		PushDelaySec:      delay,
		UpdatedAtMs:       r.UpdatedAtMs,
		appSecretCipher:   r.AppSecretCipher,
	}
}

type SaveFeishuConfigInput struct {
	AppID             string  `json:"app_id"`
	AppSecret         *string `json:"app_secret,omitempty"`
	VerificationToken string  `json:"verification_token,omitempty"`
	APIBaseURL        string  `json:"api_base_url,omitempty"`
}

type FeishuCardRecord struct {
	ApprovalID  string `json:"approval_id"`
	SessionID   string `json:"session_id"`
	OrgID       string `json:"org_id"`
	UserID      string `json:"user_id"`
	MessageID   string `json:"message_id"`
	Status      string `json:"status"` // pending | resolved_desktop | resolved_feishu
	UpdatedAtMs int64  `json:"updated_at_ms"`
}

// FeishuBridge manages Feishu private-chat bindings, event deduplication, outbound notifications,
// and bidirectional interactive approval card synchronization with VBot's Pending Hub via GORM.
type FeishuBridge struct {
	gdb        *gorm.DB
	vault      *vault.Vault
	httpClient *http.Client

	mu       sync.Mutex
	tokCache map[string]cachedTenantToken
	scan     feishuScanRuntime
}

type cachedTenantToken struct {
	token   string
	expires time.Time
}

func NewFeishuBridge(gdb *gorm.DB, v *vault.Vault, client *http.Client) (*FeishuBridge, error) {
	if gdb == nil {
		return nil, errors.New("feishu bridge requires non-nil *gorm.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	if client == nil {
		client = &http.Client{
			Timeout:   15 * time.Second,
			Transport: telemetry.NewHTTPTransport(nil),
		}
	}
	return &FeishuBridge{
		gdb:        gdb,
		vault:      v,
		httpClient: client,
		tokCache:   make(map[string]cachedTenantToken),
	}, nil
}

func (b *FeishuBridge) SaveConfig(ctx context.Context, caller tenant.Principal, in SaveFeishuConfigInput) (FeishuConfig, error) {
	appID := strings.TrimSpace(in.AppID)
	if appID == "" {
		return FeishuConfig{}, errors.New("app_id is required")
	}
	apiBase := strings.TrimRight(strings.TrimSpace(in.APIBaseURL), "/")
	if apiBase == "" {
		apiBase = defaultFeishuAPIBase
	}

	cur, _ := b.GetConfig(ctx, caller)
	cipher := cur.appSecretCipher
	mask := cur.SecretMask
	if in.AppSecret != nil && strings.TrimSpace(*in.AppSecret) != "" {
		raw := strings.TrimSpace(*in.AppSecret)
		enc, err := b.vault.Encrypt(raw)
		if err != nil {
			return FeishuConfig{}, err
		}
		cipher = enc
		mask = vault.MaskSecret(raw)
	}
	nowMs := time.Now().UnixMilli()
	vTok := strings.TrimSpace(in.VerificationToken)
	if vTok == "" {
		vTok = cur.VerificationToken
	}

	rec := controldb.FeishuConfigRecord{
		OrgID:             caller.OrgID,
		UserID:            caller.UserID,
		AppID:             appID,
		AppSecretCipher:   cipher,
		SecretMask:        mask,
		VerificationToken: vTok,
		APIBaseURL:        apiBase,
		BoundOpenID:       cur.BoundOpenID,
		PushEnabled:       1,
		PushDelaySec:      DefaultFeishuPushDelaySec,
		UpdatedAtMs:       nowMs,
	}
	err := b.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"app_id",
				"app_secret_cipher",
				"secret_mask",
				"verification_token",
				"api_base_url",
				"updated_at_ms",
			}),
		}).
		Create(&rec).Error
	if err != nil {
		return FeishuConfig{}, err
	}
	return b.GetConfig(ctx, caller)
}

func (b *FeishuBridge) GetConfig(ctx context.Context, caller tenant.Principal) (FeishuConfig, error) {
	var rec controldb.FeishuConfigRecord
	err := b.gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return FeishuConfig{
			OrgID:        caller.OrgID,
			UserID:       caller.UserID,
			APIBaseURL:   defaultFeishuAPIBase,
			PushEnabled:  true,
			PushDelaySec: DefaultFeishuPushDelaySec,
		}, nil
	}
	if err != nil {
		return FeishuConfig{}, err
	}
	return fromDBFeishuConfig(rec), nil
}

// GenerateBindCode creates a 10-minute one-time 6-hex-char code (`绑定 a1b2c3`) persisted in SQL
// so a Feishu DM user can redeem it on any Control Plane replica (`0006` §3).
func (b *FeishuBridge) GenerateBindCode(caller tenant.Principal) string {
	var raw [3]byte
	_, _ = rand.Read(raw[:])
	code := strings.ToUpper(hex.EncodeToString(raw[:]))
	nowMs := time.Now().UnixMilli()
	expMs := time.Now().Add(10 * time.Minute).UnixMilli()
	ctx := context.Background()
	_ = b.gdb.WithContext(ctx).Where("expires_at_ms <= ?", nowMs).Delete(&controldb.FeishuBindCodeRecord{}).Error
	rec := controldb.FeishuBindCodeRecord{
		Code:        code,
		OrgID:       caller.OrgID,
		UserID:      caller.UserID,
		ExpiresAtMs: expMs,
	}
	_ = b.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "code"}},
			DoUpdates: clause.AssignmentColumns([]string{"org_id", "user_id", "expires_at_ms"}),
		}).
		Create(&rec).Error
	return code
}

func (b *FeishuBridge) RedeemBindCode(ctx context.Context, code, openID string) (tenant.Principal, bool) {
	clean := strings.ToUpper(strings.TrimSpace(code))
	cleanOpenID := strings.TrimSpace(openID)
	if clean == "" || cleanOpenID == "" {
		return tenant.Principal{}, false
	}
	var deleted []controldb.FeishuBindCodeRecord
	err := b.gdb.WithContext(ctx).
		Clauses(clause.Returning{Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}, {Name: "expires_at_ms"}}}).
		Where("code = ?", clean).
		Delete(&deleted).Error
	if err != nil || len(deleted) == 0 || time.Now().UnixMilli() > deleted[0].ExpiresAtMs {
		return tenant.Principal{}, false
	}
	caller := tenant.Principal{OrgID: deleted[0].OrgID, UserID: deleted[0].UserID}
	_ = b.gdb.WithContext(ctx).
		Model(&controldb.FeishuConfigRecord{}).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		Updates(map[string]any{
			"bound_open_id": cleanOpenID,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error
	return caller, true
}

func (b *FeishuBridge) LookupPrincipalByOpenID(ctx context.Context, appID, openID string) (tenant.Principal, bool) {
	if openID == "" {
		return tenant.Principal{}, false
	}
	var rec controldb.FeishuConfigRecord
	q := b.gdb.WithContext(ctx).Select("org_id, user_id").Where("bound_open_id = ?", openID)
	if appID != "" {
		q = q.Where("app_id = ?", appID)
	}
	if err := q.First(&rec).Error; err != nil || rec.OrgID == "" {
		return tenant.Principal{}, false
	}
	return tenant.Principal{OrgID: rec.OrgID, UserID: rec.UserID}, true
}

// MarkEventSeen returns `true` the first time `eventID` is seen, and `false` on duplicate retries.
func (b *FeishuBridge) MarkEventSeen(ctx context.Context, eventID string) bool {
	if eventID == "" {
		return true
	}
	rec := controldb.FeishuEventDedupRecord{
		EventID:     eventID,
		CreatedAtMs: time.Now().UnixMilli(),
	}
	res := b.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "event_id"}},
			DoNothing: true,
		}).
		Create(&rec)
	return res.Error == nil && res.RowsAffected > 0
}

func (b *FeishuBridge) tenantAccessToken(ctx context.Context, cfg FeishuConfig) (string, error) {
	if cfg.AppID == "" || cfg.appSecretCipher == "" {
		return "", errors.New("feishu app_id or app_secret is not configured")
	}
	b.mu.Lock()
	if cached, ok := b.tokCache[cfg.AppID]; ok && time.Now().Before(cached.expires) {
		b.mu.Unlock()
		return cached.token, nil
	}
	b.mu.Unlock()

	secret, err := b.vault.Decrypt(cfg.appSecretCipher)
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]string{
		"app_id":     cfg.AppID,
		"app_secret": secret,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.APIBaseURL+"/open-apis/auth/v3/tenant_access_token/internal", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var parsed struct {
		Code              int    `json:"code"`
		Msg               string `json:"msg"`
		TenantAccessToken string `json:"tenant_access_token"`
		Expire            int    `json:"expire"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&parsed); err != nil {
		return "", err
	}
	if parsed.Code != 0 || parsed.TenantAccessToken == "" {
		slog.WarnContext(ctx, "feishu tenant access token rejected", "app_id", cfg.AppID, "code", parsed.Code, "msg", parsed.Msg)
		return "", fmt.Errorf("feishu auth error (%d): %s", parsed.Code, parsed.Msg)
	}
	ttl := time.Duration(parsed.Expire-60) * time.Second
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	b.mu.Lock()
	b.tokCache[cfg.AppID] = cachedTenantToken{token: parsed.TenantAccessToken, expires: time.Now().Add(ttl)}
	b.mu.Unlock()
	return parsed.TenantAccessToken, nil
}

// SendPrivateText pushes a message directly to the user's bound Feishu `open_id` (`notify_feishu`).
func (b *FeishuBridge) SendPrivateText(ctx context.Context, caller tenant.Principal, botName, text string) error {
	cfg, err := b.GetConfig(ctx, caller)
	if err != nil {
		return err
	}
	if cfg.BoundOpenID == "" {
		return errors.New("feishu account is not bound yet (generate a bind code in VBot settings)")
	}
	tok, err := b.tenantAccessToken(ctx, cfg)
	if err != nil {
		return err
	}
	prefix := ""
	if botName != "" {
		prefix = fmt.Sprintf("【%s】", botName)
	}
	contentBytes, _ := json.Marshal(map[string]string{"text": prefix + text})
	payload, _ := json.Marshal(map[string]string{
		"receive_id": cfg.BoundOpenID,
		"msg_type":   "text",
		"content":    string(contentBytes),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.APIBaseURL+"/open-apis/im/v1/messages?receive_id_type=open_id", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		slog.WarnContext(ctx, "feishu send private text failed", "app_id", cfg.AppID, "error", err)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		slog.WarnContext(ctx, "feishu send private text non-2xx", "app_id", cfg.AppID, "status", resp.StatusCode)
		return fmt.Errorf("feishu send message HTTP %d: %s", resp.StatusCode, string(raw))
	}
	return nil
}

// PushApprovalCard sends an interactive approval card to Feishu and stores `message_id` in SQL
// so resolving it on EITHER Desktop or Feishu updates the card state idempotently (`0006` §5).
func (b *FeishuBridge) PushApprovalCard(ctx context.Context, caller tenant.Principal, sessionID, approvalID, botName, toolName, reason string) (string, error) {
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

	caller := tenant.Principal{OrgID: rec.OrgID, UserID: rec.UserID}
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

func (b *FeishuBridge) CardStatus(ctx context.Context, approvalID string) string {
	var rec controldb.FeishuApprovalCardRecord
	if err := b.gdb.WithContext(ctx).
		Select("status").
		Where("approval_id = ?", approvalID).
		First(&rec).Error; err != nil {
		return ""
	}
	return rec.Status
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
		OrgID:       rec.OrgID,
		UserID:      rec.UserID,
		MessageID:   rec.MessageID,
		Status:      rec.Status,
		UpdatedAtMs: rec.UpdatedAtMs,
	}, true
}

// VerifyWebhookToken validates `header.token` / `token` when `verification_token` is configured for `(org_id, user_id)` or `app_id`.
func (b *FeishuBridge) VerifyWebhookToken(ctx context.Context, caller *tenant.Principal, appID, incomingToken string) bool {
	if b == nil {
		return false
	}
	var rec controldb.FeishuConfigRecord
	if caller != nil && caller.UserID != "" {
		_ = b.gdb.WithContext(ctx).
			Select("verification_token").
			Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
			First(&rec).Error
	} else if strings.TrimSpace(appID) != "" {
		_ = b.gdb.WithContext(ctx).
			Select("verification_token").
			Where("app_id = ? AND verification_token <> ''", strings.TrimSpace(appID)).
			First(&rec).Error
	}
	expected := strings.TrimSpace(rec.VerificationToken)
	if expected == "" {
		return true
	}
	got := strings.TrimSpace(incomingToken)
	return len(got) == len(expected) && subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// PushQuestionCard sends an AskUserQuestion action to Feishu as a form card
// (card JSON 2.0): every question with its widget (single or multi select,
// date, date-time, text) and one submit button. The answers come back through
// the card callback; ParseQuestionForm maps them to question ids.
func (b *FeishuBridge) PushQuestionCard(ctx context.Context, caller tenant.Principal, sessionID, actionID, botName string, questions []api.QuestionSpec) (string, error) {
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

// cardSchemaV2 marks a card sent in card JSON 2.0: Feishu only updates it with
// a 2.0 card.
const cardSchemaV2 = "2.0"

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
func (b *FeishuBridge) saveCard(ctx context.Context, caller tenant.Principal, actionID, sessionID, messageID, schema string) {
	rec := controldb.FeishuApprovalCardRecord{
		ApprovalID:  actionID,
		SessionID:   sessionID,
		OrgID:       caller.OrgID,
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
