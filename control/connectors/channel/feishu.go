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
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/telemetry"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	defaultFeishuAPIBase      = "https://open.feishu.cn"
	DefaultFeishuPushDelaySec = 180
	MaxFeishuPushDelaySec     = 86400
)

// FeishuConfig stores a user's Feishu self-built app credentials (encrypted at rest).
type FeishuConfig struct {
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

func (b *FeishuBridge) SaveConfig(ctx context.Context, caller auth.Principal, in SaveFeishuConfigInput) (FeishuConfig, error) {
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
			Columns: []clause.Column{{Name: "user_id"}},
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

func (b *FeishuBridge) GetConfig(ctx context.Context, caller auth.Principal) (FeishuConfig, error) {
	var rec controldb.FeishuConfigRecord
	err := b.gdb.WithContext(ctx).
		Where("user_id = ?", caller.UserID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return FeishuConfig{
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
func (b *FeishuBridge) GenerateBindCode(caller auth.Principal) string {
	var raw [3]byte
	_, _ = rand.Read(raw[:])
	code := strings.ToUpper(hex.EncodeToString(raw[:]))
	nowMs := time.Now().UnixMilli()
	expMs := time.Now().Add(10 * time.Minute).UnixMilli()
	ctx := context.Background()
	_ = b.gdb.WithContext(ctx).Where("expires_at_ms <= ?", nowMs).Delete(&controldb.FeishuBindCodeRecord{}).Error
	rec := controldb.FeishuBindCodeRecord{
		Code:        code,
		UserID:      caller.UserID,
		ExpiresAtMs: expMs,
	}
	_ = b.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "code"}},
			DoUpdates: clause.AssignmentColumns([]string{"user_id", "expires_at_ms"}),
		}).
		Create(&rec).Error
	return code
}

func (b *FeishuBridge) RedeemBindCode(ctx context.Context, code, openID string) (auth.Principal, bool) {
	clean := strings.ToUpper(strings.TrimSpace(code))
	cleanOpenID := strings.TrimSpace(openID)
	if clean == "" || cleanOpenID == "" {
		return auth.Principal{}, false
	}
	var deleted []controldb.FeishuBindCodeRecord
	err := b.gdb.WithContext(ctx).
		Clauses(clause.Returning{Columns: []clause.Column{{Name: "user_id"}, {Name: "expires_at_ms"}}}).
		Where("code = ?", clean).
		Delete(&deleted).Error
	if err != nil || len(deleted) == 0 || time.Now().UnixMilli() > deleted[0].ExpiresAtMs {
		return auth.Principal{}, false
	}
	caller := auth.Principal{UserID: deleted[0].UserID}
	_ = b.gdb.WithContext(ctx).
		Model(&controldb.FeishuConfigRecord{}).
		Where("user_id = ?", caller.UserID).
		Updates(map[string]any{
			"bound_open_id": cleanOpenID,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error
	return caller, true
}

func (b *FeishuBridge) LookupPrincipalByOpenID(ctx context.Context, appID, openID string) (auth.Principal, bool) {
	if openID == "" {
		return auth.Principal{}, false
	}
	var rec controldb.FeishuConfigRecord
	q := b.gdb.WithContext(ctx).Select("user_id").Where("bound_open_id = ?", openID)
	if appID != "" {
		q = q.Where("app_id = ?", appID)
	}
	if err := q.First(&rec).Error; err != nil || rec.UserID == "" {
		return auth.Principal{}, false
	}
	return auth.Principal{UserID: rec.UserID}, true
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
func (b *FeishuBridge) SendPrivateText(ctx context.Context, caller auth.Principal, botName, text string) error {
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

// VerifyWebhookToken validates `header.token` / `token` when `verification_token` is configured for `user_id` or `app_id`.
func (b *FeishuBridge) VerifyWebhookToken(ctx context.Context, caller *auth.Principal, appID, incomingToken string) bool {
	if b == nil {
		return false
	}
	var rec controldb.FeishuConfigRecord
	if caller != nil && caller.UserID != "" {
		_ = b.gdb.WithContext(ctx).
			Select("verification_token").
			Where("user_id = ?", caller.UserID).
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
