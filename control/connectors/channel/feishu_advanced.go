package channel

// Advanced Feishu Private Channel Capabilities (`bot-lite` `feishu_scan.go` + `feishu_tools.go` + `away` mode parity):
// - `away_mode`: auto-exits when user interacts on Desktop (`ClearAwayIfActive`), toggled via UI or `set_away` tool
// - QR-Code One-Click Self-Built App Registration (`StartQRScan` / `GetQRScanStatus`): obtains Feishu onboarding QR URL,
//   polls until user confirms on phone, stores encrypted `AppID`/`AppSecret` + `BoundOpenID` strictly in Control Plane Vault,
//   and invokes `onConnected` so any parked `request_feishu_connect` gate resumes automatically without exposing secrets to LLM.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/tenant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	defaultFeishuRegistrationURL = "https://accounts.feishu.cn/oauth/v1/app/registration"
	larkAPIBaseURL               = "https://open.larksuite.com"
)

type FeishuQRScanStatus struct {
	Status      string `json:"status"` // none | pending | connected | denied | expired | error
	QRURL       string `json:"qr_url,omitempty"`
	ExpiresIn   int    `json:"expires_in,omitempty"`
	AppID       string `json:"app_id,omitempty"`
	BoundOpenID string `json:"bound_open_id,omitempty"`
	Error       string `json:"error,omitempty"`
}

type feishuScanCancel struct {
	runID  string
	cancel context.CancelFunc
}

type feishuScanRuntime struct {
	mu              sync.Mutex
	registrationURL string
	cancels         map[string]feishuScanCancel
	onConnected     func(ctx context.Context, caller tenant.Principal, appID string, paired bool)
}

func feishuUserKey(caller tenant.Principal) string {
	return caller.OrgID + "|" + caller.UserID
}

func (b *FeishuBridge) SetRegistrationURL(raw string) {
	b.scan.mu.Lock()
	b.scan.registrationURL = strings.TrimRight(strings.TrimSpace(raw), "/")
	b.scan.mu.Unlock()
}

func (b *FeishuBridge) SetOnScanConnected(fn func(ctx context.Context, caller tenant.Principal, appID string, paired bool)) {
	b.scan.mu.Lock()
	b.scan.onConnected = fn
	b.scan.mu.Unlock()
}

func (b *FeishuBridge) SetAway(ctx context.Context, caller tenant.Principal, away bool) error {
	awayInt := 0
	if away {
		awayInt = 1
	}
	nowMs := time.Now().UnixMilli()
	rec := controldb.FeishuConfigRecord{
		OrgID:        caller.OrgID,
		UserID:       caller.UserID,
		AppID:        "",
		APIBaseURL:   defaultFeishuAPIBase,
		AwayMode:     awayInt,
		PushEnabled:  1,
		PushDelaySec: DefaultFeishuPushDelaySec,
		UpdatedAtMs:  nowMs,
	}
	return b.gdb.WithContext(ctx).
		Select("*").
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
			DoUpdates: clause.Assignments(map[string]any{
				"away_mode":     awayInt,
				"updated_at_ms": nowMs,
			}),
		}).
		Create(&rec).Error
}

// ClearAwayIfActive turns off `away_mode` when the user sends a message from Desktop (`bot-lite` `postMessage` parity).
func (b *FeishuBridge) ClearAwayIfActive(ctx context.Context, caller tenant.Principal) bool {
	cfg, err := b.GetConfig(ctx, caller)
	if err != nil || !cfg.Away {
		return false
	}
	if err := b.SetAway(ctx, caller, false); err != nil {
		return false
	}
	return true
}

// SavePushPolicy updates a user's Feishu push toggle (`push_enabled`) and timeout delay (`push_delay_sec`).
func (b *FeishuBridge) SavePushPolicy(ctx context.Context, caller tenant.Principal, enabled *bool, delaySec *int) (FeishuConfig, error) {
	cur, err := b.GetConfig(ctx, caller)
	if err != nil {
		return FeishuConfig{}, err
	}
	nextEnabled := cur.PushEnabled
	if enabled != nil {
		nextEnabled = *enabled
	}
	nextDelay := cur.PushDelaySec
	if delaySec != nil {
		if *delaySec < 0 || *delaySec > MaxFeishuPushDelaySec {
			return FeishuConfig{}, fmt.Errorf("push_delay_sec must be between 0 and %d", MaxFeishuPushDelaySec)
		}
		nextDelay = *delaySec
	}
	enabledInt := 0
	if nextEnabled {
		enabledInt = 1
	}
	nowMs := time.Now().UnixMilli()
	rec := controldb.FeishuConfigRecord{
		OrgID:        caller.OrgID,
		UserID:       caller.UserID,
		AppID:        "",
		APIBaseURL:   defaultFeishuAPIBase,
		PushEnabled:  enabledInt,
		PushDelaySec: nextDelay,
		UpdatedAtMs:  nowMs,
	}
	if err := b.gdb.WithContext(ctx).
		Select("*").
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
			DoUpdates: clause.Assignments(map[string]any{
				"push_enabled":   enabledInt,
				"push_delay_sec": nextDelay,
				"updated_at_ms":  nowMs,
			}),
		}).
		Create(&rec).Error; err != nil {
		return FeishuConfig{}, err
	}
	return b.GetConfig(ctx, caller)
}

// ListPushEnabledConfigs returns all bound, secret-configured Feishu accounts with push enabled.
func (b *FeishuBridge) ListPushEnabledConfigs(ctx context.Context) ([]FeishuConfig, error) {
	var rows []controldb.FeishuConfigRecord
	if err := b.gdb.WithContext(ctx).
		Where("push_enabled = 1 AND bound_open_id <> '' AND app_secret_cipher <> ''").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]FeishuConfig, len(rows))
	for i := range rows {
		out[i] = fromDBFeishuConfig(rows[i])
	}
	return out, nil
}

// ClaimActionPush atomically reserves an action ID so only one pod or tick ever pushes it to Feishu.
func (b *FeishuBridge) ClaimActionPush(ctx context.Context, caller tenant.Principal, sessionID, actionID string) bool {
	if b == nil || strings.TrimSpace(actionID) == "" {
		return false
	}
	rec := controldb.FeishuApprovalCardRecord{
		ApprovalID:  strings.TrimSpace(actionID),
		SessionID:   sessionID,
		OrgID:       caller.OrgID,
		UserID:      caller.UserID,
		MessageID:   "",
		Status:      "claiming",
		UpdatedAtMs: time.Now().UnixMilli(),
	}
	res := b.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "approval_id"}},
			DoNothing: true,
		}).
		Create(&rec)
	return res.Error == nil && res.RowsAffected > 0
}

// MarkActionNotified updates a claimed Feishu notification record (e.g. for takeover text notices).
func (b *FeishuBridge) MarkActionNotified(ctx context.Context, actionID, status string) {
	if b == nil || strings.TrimSpace(actionID) == "" {
		return
	}
	_ = b.gdb.WithContext(ctx).
		Model(&controldb.FeishuApprovalCardRecord{}).
		Where("approval_id = ?", strings.TrimSpace(actionID)).
		Updates(map[string]any{
			"status":        status,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error
}

// ReleaseActionPush releases an unfinished claim if the outbound Feishu call failed so a future tick can retry.
func (b *FeishuBridge) ReleaseActionPush(ctx context.Context, actionID string) {
	if b == nil || strings.TrimSpace(actionID) == "" {
		return
	}
	_ = b.gdb.WithContext(ctx).
		Where("approval_id = ? AND status = 'claiming'", strings.TrimSpace(actionID)).
		Delete(&controldb.FeishuApprovalCardRecord{}).Error
}

func (b *FeishuBridge) StartQRScan(ctx context.Context, caller tenant.Principal) (FeishuQRScanStatus, error) {
	b.scan.mu.Lock()
	regURL := b.scan.registrationURL
	b.scan.mu.Unlock()
	if regURL == "" {
		regURL = defaultFeishuRegistrationURL
	}

	form := url.Values{
		"action":            {"begin"},
		"archetype":         {"PersonalAgent"},
		"auth_method":       {"client_secret"},
		"request_user_info": {"open_id"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regURL, strings.NewReader(form.Encode()))
	if err != nil {
		return FeishuQRScanStatus{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return FeishuQRScanStatus{}, err
	}
	defer resp.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil {
		return FeishuQRScanStatus{}, err
	}
	var beginResp struct {
		DeviceCode      string `json:"device_code"`
		QRURL           string `json:"qr_url"`
		VerificationURI string `json:"verification_uri_complete"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		ErrorCode       string `json:"error"`
		ErrorDesc       string `json:"error_description"`
	}
	if err := json.Unmarshal(rawBody, &beginResp); err != nil {
		snippet := strings.TrimSpace(string(rawBody))
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		if snippet != "" {
			return FeishuQRScanStatus{}, fmt.Errorf("飞书扫码初始化失败 (HTTP %d): %s", resp.StatusCode, snippet)
		}
		return FeishuQRScanStatus{}, fmt.Errorf("飞书扫码初始化失败 (HTTP %d): %w", resp.StatusCode, err)
	}
	qr := strings.TrimSpace(beginResp.QRURL)
	if qr == "" {
		qr = strings.TrimSpace(beginResp.VerificationURI)
	}
	if beginResp.DeviceCode == "" || qr == "" {
		if msg := strings.TrimSpace(beginResp.ErrorDesc); msg != "" {
			return FeishuQRScanStatus{}, errors.New(msg)
		}
		if code := strings.TrimSpace(beginResp.ErrorCode); code != "" {
			return FeishuQRScanStatus{}, fmt.Errorf("飞书扫码初始化失败: %s", code)
		}
		return FeishuQRScanStatus{}, fmt.Errorf("飞书扫码初始化失败 (HTTP %d)", resp.StatusCode)
	}
	if beginResp.ExpiresIn <= 0 {
		beginResp.ExpiresIn = 300
	}
	if beginResp.Interval <= 0 {
		beginResp.Interval = 3
	}

	exp := time.Now().Add(time.Duration(beginResp.ExpiresIn) * time.Second)
	var runBytes [16]byte
	_, _ = rand.Read(runBytes[:])
	runID := hex.EncodeToString(runBytes[:])
	nowMs := time.Now().UnixMilli()
	scanRec := controldb.FeishuQRScanRecord{
		OrgID:       caller.OrgID,
		UserID:      caller.UserID,
		RunID:       runID,
		Status:      "pending",
		QRURL:       qr,
		ExpiresAtMs: exp.UnixMilli(),
		AppID:       "",
		BoundOpenID: "",
		ErrorMsg:    "",
		UpdatedAtMs: nowMs,
	}
	if err := b.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"run_id",
				"status",
				"qr_url",
				"expires_at_ms",
				"app_id",
				"bound_open_id",
				"error_msg",
				"updated_at_ms",
			}),
		}).
		Create(&scanRec).Error; err != nil {
		return FeishuQRScanStatus{}, err
	}

	pollCtx, cancel := context.WithDeadline(context.Background(), exp.Add(15*time.Second))
	key := feishuUserKey(caller)
	b.scan.mu.Lock()
	if b.scan.cancels == nil {
		b.scan.cancels = make(map[string]feishuScanCancel)
	}
	if old, ok := b.scan.cancels[key]; ok && old.cancel != nil {
		old.cancel()
	}
	b.scan.cancels[key] = feishuScanCancel{runID: runID, cancel: cancel}
	b.scan.mu.Unlock()

	go b.pollQRScan(pollCtx, caller, regURL, beginResp.DeviceCode, time.Duration(beginResp.Interval)*time.Second, runID, cancel)
	return FeishuQRScanStatus{
		Status:    "pending",
		QRURL:     qr,
		ExpiresIn: beginResp.ExpiresIn,
	}, nil
}

func (b *FeishuBridge) qrScanPendingForRun(ctx context.Context, caller tenant.Principal, runID string) bool {
	var rec controldb.FeishuQRScanRecord
	err := b.gdb.WithContext(ctx).
		Select("run_id, status").
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		First(&rec).Error
	return err == nil && rec.RunID == runID && rec.Status == "pending"
}

func (b *FeishuBridge) updateQRScanStatus(ctx context.Context, caller tenant.Principal, runID, status, appID, openID, errMsg string) {
	_ = b.gdb.WithContext(ctx).
		Model(&controldb.FeishuQRScanRecord{}).
		Where("org_id = ? AND user_id = ? AND run_id = ? AND status = 'pending'", caller.OrgID, caller.UserID, runID).
		Updates(map[string]any{
			"status":        status,
			"app_id":        appID,
			"bound_open_id": openID,
			"error_msg":     errMsg,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error
}

func (b *FeishuBridge) pollQRScan(ctx context.Context, caller tenant.Principal, regURL, deviceCode string, interval time.Duration, runID string, cancel context.CancelFunc) {
	defer func() {
		cancel()
		key := feishuUserKey(caller)
		b.scan.mu.Lock()
		if cur, ok := b.scan.cancels[key]; ok && cur.runID == runID {
			delete(b.scan.cancels, key)
		}
		b.scan.mu.Unlock()
	}()
	if strings.HasPrefix(regURL, "http://127.0.0.1") || strings.HasPrefix(regURL, "http://localhost") {
		interval = 40 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			b.updateQRScanStatus(context.Background(), caller, runID, "expired", "", "", "二维码已过期，请重新生成")
			return
		case <-ticker.C:
			if !b.qrScanPendingForRun(ctx, caller, runID) {
				return
			}
			pollForm := url.Values{
				"action":      {"poll"},
				"device_code": {deviceCode},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, regURL, strings.NewReader(pollForm.Encode()))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := b.httpClient.Do(req)
			if err != nil {
				continue
			}
			var pr struct {
				Status      string `json:"status"` // pending | connected | denied | expired
				ClientID    string `json:"client_id"`
				AppID       string `json:"app_id"`
				AppSecret   string `json:"client_secret"`
				SecretAlt   string `json:"app_secret"`
				OpenID      string `json:"open_id"`
				APIBaseURL  string `json:"api_base_url"`
				TenantBrand string `json:"tenant_brand"`
				UserInfo    *struct {
					OpenID      string `json:"open_id"`
					TenantBrand string `json:"tenant_brand"`
				} `json:"user_info"`
				Error     string `json:"error"`
				ErrorDesc string `json:"error_description"`
			}
			_ = json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&pr)
			resp.Body.Close()

			appID := strings.TrimSpace(pr.AppID)
			if appID == "" {
				appID = strings.TrimSpace(pr.ClientID)
			}
			secret := strings.TrimSpace(pr.SecretAlt)
			if secret == "" {
				secret = strings.TrimSpace(pr.AppSecret)
			}
			openID := strings.TrimSpace(pr.OpenID)
			if openID == "" && pr.UserInfo != nil {
				openID = strings.TrimSpace(pr.UserInfo.OpenID)
			}
			apiBase := strings.TrimSpace(pr.APIBaseURL)
			if apiBase == "" {
				brand := strings.ToLower(strings.TrimSpace(pr.TenantBrand))
				if brand == "" && pr.UserInfo != nil {
					brand = strings.ToLower(strings.TrimSpace(pr.UserInfo.TenantBrand))
				}
				if brand == "lark" {
					apiBase = larkAPIBaseURL
				}
			}

			switch {
			case appID != "" && secret != "":
				bg := context.Background()
				if !b.qrScanPendingForRun(bg, caller, runID) {
					return
				}
				_, serr := b.SaveConfig(bg, caller, SaveFeishuConfigInput{
					AppID:      appID,
					AppSecret:  &secret,
					APIBaseURL: apiBase,
				})
				if serr == nil && openID != "" {
					_ = b.gdb.WithContext(bg).
						Model(&controldb.FeishuConfigRecord{}).
						Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
						Updates(map[string]any{
							"bound_open_id": openID,
							"updated_at_ms": time.Now().UnixMilli(),
						}).Error
				}
				if serr != nil {
					b.updateQRScanStatus(bg, caller, runID, "error", "", "", serr.Error())
				} else {
					b.updateQRScanStatus(bg, caller, runID, "connected", appID, openID, "")
				}
				if serr == nil {
					b.scan.mu.Lock()
					cb := b.scan.onConnected
					b.scan.mu.Unlock()
					if cb != nil {
						cb(bg, caller, appID, openID != "")
					}
				}
				return
			case pr.Error == "slow_down":
				interval += 5 * time.Second
				ticker.Reset(interval)
			case pr.Status == "denied" || pr.Error == "access_denied":
				b.updateQRScanStatus(context.Background(), caller, runID, "denied", "", "", "用户在飞书端取消了扫码授权")
				return
			case pr.Status == "expired" || pr.Error == "expired_token":
				b.updateQRScanStatus(context.Background(), caller, runID, "expired", "", "", "二维码已过期")
				return
			case pr.Error != "" && pr.Error != "authorization_pending":
				msg := strings.TrimSpace(pr.ErrorDesc)
				if msg == "" {
					msg = pr.Error
				}
				b.updateQRScanStatus(context.Background(), caller, runID, "error", "", "", msg)
				return
			}
		}
	}
}

func (b *FeishuBridge) GetQRScanStatus(caller tenant.Principal) FeishuQRScanStatus {
	var rec controldb.FeishuQRScanRecord
	err := b.gdb.WithContext(context.Background()).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) || err != nil {
		return FeishuQRScanStatus{Status: "none"}
	}
	rem := int(time.Until(time.UnixMilli(rec.ExpiresAtMs)).Seconds())
	if rem < 0 {
		rem = 0
	}
	st := FeishuQRScanStatus{
		Status:      rec.Status,
		QRURL:       rec.QRURL,
		ExpiresIn:   rem,
		AppID:       rec.AppID,
		BoundOpenID: rec.BoundOpenID,
		Error:       rec.ErrorMsg,
	}
	if st.Status == "pending" && rec.ExpiresAtMs > 0 && time.Now().UnixMilli() > rec.ExpiresAtMs {
		st.Status = "expired"
		st.Error = "二维码已过期，请重新生成"
	}
	return st
}
