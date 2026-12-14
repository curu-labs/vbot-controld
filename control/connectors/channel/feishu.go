package channel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/storage/migrations"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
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
// and bidirectional interactive approval card synchronization with VBot's Pending Hub.
type FeishuBridge struct {
	db         *sql.DB
	postgres   bool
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

func NewFeishuBridge(db *sql.DB, postgres bool, v *vault.Vault, client *http.Client) (*FeishuBridge, error) {
	if db == nil {
		return nil, errors.New("feishu bridge requires non-nil *sql.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	b := &FeishuBridge{
		db:         db,
		postgres:   postgres,
		vault:      v,
		httpClient: client,
		tokCache:   make(map[string]cachedTenantToken),
	}
	if err := migrations.Apply(db, postgres); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *FeishuBridge) rebind(query string) string {
	if !b.postgres {
		return query
	}
	var sb strings.Builder
	sb.Grow(len(query) + 16)
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			sb.WriteByte('$')
			sb.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			sb.WriteByte(query[i])
		}
	}
	return sb.String()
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

	_, err := b.db.ExecContext(
		ctx,
		b.rebind(`INSERT INTO feishu_configs (org_id, user_id, app_id, app_secret_cipher, secret_mask, verification_token, api_base_url, bound_open_id, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (org_id, user_id) DO UPDATE SET app_id=EXCLUDED.app_id, app_secret_cipher=EXCLUDED.app_secret_cipher, secret_mask=EXCLUDED.secret_mask, verification_token=EXCLUDED.verification_token, api_base_url=EXCLUDED.api_base_url, updated_at_ms=EXCLUDED.updated_at_ms`),
		caller.OrgID, caller.UserID, appID, cipher, mask, vTok, apiBase, cur.BoundOpenID, nowMs,
	)
	if err != nil {
		return FeishuConfig{}, err
	}
	return b.GetConfig(ctx, caller)
}

func (b *FeishuBridge) GetConfig(ctx context.Context, caller tenant.Principal) (FeishuConfig, error) {
	var cfg FeishuConfig
	var awayInt, pushEnabledInt int
	err := b.db.QueryRowContext(
		ctx,
		b.rebind(`SELECT org_id, user_id, app_id, app_secret_cipher, secret_mask, verification_token, api_base_url, bound_open_id, away_mode, push_enabled, push_delay_sec, updated_at_ms FROM feishu_configs WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(&cfg.OrgID, &cfg.UserID, &cfg.AppID, &cfg.appSecretCipher, &cfg.SecretMask, &cfg.VerificationToken, &cfg.APIBaseURL, &cfg.BoundOpenID, &awayInt, &pushEnabledInt, &cfg.PushDelaySec, &cfg.UpdatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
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
	cfg.HasSecret = cfg.appSecretCipher != ""
	cfg.Away = awayInt != 0
	cfg.PushEnabled = pushEnabledInt != 0
	if cfg.PushDelaySec < 0 {
		cfg.PushDelaySec = 0
	}
	return cfg, nil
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
	_, _ = b.db.ExecContext(ctx, b.rebind(`DELETE FROM feishu_bind_codes WHERE expires_at_ms <= ?`), nowMs)
	_, _ = b.db.ExecContext(
		ctx,
		b.rebind(`INSERT INTO feishu_bind_codes (code, org_id, user_id, expires_at_ms)
			VALUES (?, ?, ?, ?)
			ON CONFLICT (code) DO UPDATE SET org_id = EXCLUDED.org_id, user_id = EXCLUDED.user_id, expires_at_ms = EXCLUDED.expires_at_ms`),
		code, caller.OrgID, caller.UserID, expMs,
	)
	return code
}

func (b *FeishuBridge) RedeemBindCode(ctx context.Context, code, openID string) (tenant.Principal, bool) {
	clean := strings.ToUpper(strings.TrimSpace(code))
	cleanOpenID := strings.TrimSpace(openID)
	if clean == "" || cleanOpenID == "" {
		return tenant.Principal{}, false
	}
	var (
		caller tenant.Principal
		expMs  int64
	)
	err := b.db.QueryRowContext(
		ctx,
		b.rebind(`DELETE FROM feishu_bind_codes WHERE code = ? RETURNING org_id, user_id, expires_at_ms`),
		clean,
	).Scan(&caller.OrgID, &caller.UserID, &expMs)
	if errors.Is(err, sql.ErrNoRows) || err != nil || time.Now().UnixMilli() > expMs {
		return tenant.Principal{}, false
	}
	_, _ = b.db.ExecContext(
		ctx,
		b.rebind(`UPDATE feishu_configs SET bound_open_id = ?, updated_at_ms = ? WHERE org_id = ? AND user_id = ?`),
		cleanOpenID, time.Now().UnixMilli(), caller.OrgID, caller.UserID,
	)
	return caller, true
}

func (b *FeishuBridge) LookupPrincipalByOpenID(ctx context.Context, appID, openID string) (tenant.Principal, bool) {
	if openID == "" {
		return tenant.Principal{}, false
	}
	var orgID, userID string
	var err error
	if appID != "" {
		err = b.db.QueryRowContext(
			ctx,
			b.rebind(`SELECT org_id, user_id FROM feishu_configs WHERE app_id = ? AND bound_open_id = ? LIMIT 1`),
			appID, openID,
		).Scan(&orgID, &userID)
	} else {
		err = b.db.QueryRowContext(
			ctx,
			b.rebind(`SELECT org_id, user_id FROM feishu_configs WHERE bound_open_id = ? LIMIT 1`),
			openID,
		).Scan(&orgID, &userID)
	}
	if err != nil || orgID == "" {
		return tenant.Principal{}, false
	}
	return tenant.Principal{OrgID: orgID, UserID: userID}, true
}

// MarkEventSeen returns `true` the first time `eventID` is seen, and `false` on duplicate retries.
func (b *FeishuBridge) MarkEventSeen(ctx context.Context, eventID string) bool {
	if eventID == "" {
		return true
	}
	res, err := b.db.ExecContext(
		ctx,
		b.rebind(`INSERT INTO feishu_event_dedup (event_id, created_at_ms) VALUES (?, ?) ON CONFLICT (event_id) DO NOTHING`),
		eventID, time.Now().UnixMilli(),
	)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n > 0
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
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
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
	payload, _ := json.Marshal(map[string]string{
		"receive_id": cfg.BoundOpenID,
		"msg_type":   "interactive",
		"content":    string(cardBytes),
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
	if res.Data.MessageID != "" {
		_, _ = b.db.ExecContext(
			ctx,
			b.rebind(`INSERT INTO feishu_approval_cards (approval_id, session_id, org_id, user_id, message_id, status, updated_at_ms)
				VALUES (?, ?, ?, ?, ?, 'pending', ?)
				ON CONFLICT (approval_id) DO UPDATE SET message_id=EXCLUDED.message_id, status='pending', updated_at_ms=EXCLUDED.updated_at_ms`),
			approvalID, sessionID, caller.OrgID, caller.UserID, res.Data.MessageID, time.Now().UnixMilli(),
		)
	}
	return res.Data.MessageID, nil
}

// SyncCardResolved updates a previously pushed Feishu approval card when resolved in Desktop or Feishu,
// graying out action buttons and displaying where it was handled (`resolved_desktop` vs `resolved_feishu`).
func (b *FeishuBridge) SyncCardResolved(ctx context.Context, approvalID, resolvedBy, decision string) {
	if b == nil || approvalID == "" {
		return
	}
	var rec FeishuCardRecord
	var schema string
	err := b.db.QueryRowContext(
		ctx,
		b.rebind(`SELECT approval_id, session_id, org_id, user_id, message_id, status, card_schema, updated_at_ms FROM feishu_approval_cards WHERE approval_id = ?`),
		approvalID,
	).Scan(&rec.ApprovalID, &rec.SessionID, &rec.OrgID, &rec.UserID, &rec.MessageID, &rec.Status, &schema, &rec.UpdatedAtMs)
	if err != nil || rec.MessageID == "" || rec.Status != "pending" {
		return
	}
	newStatus := "resolved_" + resolvedBy
	_, _ = b.db.ExecContext(
		ctx,
		b.rebind(`UPDATE feishu_approval_cards SET status = ?, updated_at_ms = ? WHERE approval_id = ?`),
		newStatus, time.Now().UnixMilli(), approvalID,
	)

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
	if schema == cardSchemaV2 {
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
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

func (b *FeishuBridge) CardStatus(ctx context.Context, approvalID string) string {
	var status string
	_ = b.db.QueryRowContext(
		ctx,
		b.rebind(`SELECT status FROM feishu_approval_cards WHERE approval_id = ?`),
		approvalID,
	).Scan(&status)
	return status
}

func (b *FeishuBridge) GetCardRecord(ctx context.Context, gateID string) (FeishuCardRecord, bool) {
	if b == nil || strings.TrimSpace(gateID) == "" {
		return FeishuCardRecord{}, false
	}
	var rec FeishuCardRecord
	err := b.db.QueryRowContext(
		ctx,
		b.rebind(`SELECT approval_id, session_id, org_id, user_id, message_id, status, updated_at_ms FROM feishu_approval_cards WHERE approval_id = ?`),
		strings.TrimSpace(gateID),
	).Scan(&rec.ApprovalID, &rec.SessionID, &rec.OrgID, &rec.UserID, &rec.MessageID, &rec.Status, &rec.UpdatedAtMs)
	return rec, err == nil
}

// VerifyWebhookToken validates `header.token` / `token` when `verification_token` is configured for `(org_id, user_id)` or `app_id`.
func (b *FeishuBridge) VerifyWebhookToken(ctx context.Context, caller *tenant.Principal, appID, incomingToken string) bool {
	if b == nil {
		return false
	}
	var expected string
	if caller != nil && caller.UserID != "" {
		_ = b.db.QueryRowContext(
			ctx,
			b.rebind(`SELECT verification_token FROM feishu_configs WHERE org_id = ? AND user_id = ?`),
			caller.OrgID, caller.UserID,
		).Scan(&expected)
	} else if strings.TrimSpace(appID) != "" {
		_ = b.db.QueryRowContext(
			ctx,
			b.rebind(`SELECT verification_token FROM feishu_configs WHERE app_id = ? AND verification_token <> '' LIMIT 1`),
			strings.TrimSpace(appID),
		).Scan(&expected)
	}
	expected = strings.TrimSpace(expected)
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
	_, _ = b.db.ExecContext(
		ctx,
		b.rebind(`INSERT INTO feishu_approval_cards (approval_id, session_id, org_id, user_id, message_id, status, card_schema, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
			ON CONFLICT (approval_id) DO UPDATE SET message_id=EXCLUDED.message_id, status='pending', card_schema=EXCLUDED.card_schema, updated_at_ms=EXCLUDED.updated_at_ms`),
		actionID, sessionID, caller.OrgID, caller.UserID, messageID, schema, time.Now().UnixMilli(),
	)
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
