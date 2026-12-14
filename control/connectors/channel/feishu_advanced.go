package channel

// Advanced Feishu Private Channel Capabilities (`bot-lite` `feishu_scan.go` + `feishu_tools.go` + `away` mode parity):
// - `away_mode`: auto-exits when user interacts on Desktop (`ClearAwayIfActive`), toggled via UI or `set_away` tool
// - QR-Code One-Click Self-Built App Registration (`StartQRScan` / `GetQRScanStatus`): obtains Feishu onboarding QR URL,
//   polls until user confirms on phone, stores encrypted `AppID`/`AppSecret` + `BoundOpenID` strictly in Control Plane Vault,
//   and invokes `onConnected` so any parked `request_feishu_connect` gate resumes automatically without exposing secrets to LLM.

import (
	"context"
	"crypto/rand"
	"database/sql"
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

	"github.com/curu-labs/vbot-controld/tenant"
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
	res, err := b.db.ExecContext(
		ctx,
		b.rebind(`UPDATE feishu_configs SET away_mode = ?, updated_at_ms = ? WHERE org_id = ? AND user_id = ?`),
		awayInt, nowMs, caller.OrgID, caller.UserID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Create stub row if user toggles away before configuring AppID
		_, err = b.db.ExecContext(
			ctx,
			b.rebind(`INSERT INTO feishu_configs (org_id, user_id, app_id, away_mode, updated_at_ms) VALUES (?, ?, '', ?, ?)`),
			caller.OrgID, caller.UserID, awayInt, nowMs,
		)
	}
	return err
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
	res, err := b.db.ExecContext(
		ctx,
		b.rebind(`UPDATE feishu_configs SET push_enabled = ?, push_delay_sec = ?, updated_at_ms = ? WHERE org_id = ? AND user_id = ?`),
		enabledInt, nextDelay, nowMs, caller.OrgID, caller.UserID,
	)
	if err != nil {
		return FeishuConfig{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		_, err = b.db.ExecContext(
			ctx,
			b.rebind(`INSERT INTO feishu_configs (org_id, user_id, app_id, push_enabled, push_delay_sec, updated_at_ms) VALUES (?, ?, '', ?, ?, ?)`),
			caller.OrgID, caller.UserID, enabledInt, nextDelay, nowMs,
		)
		if err != nil {
			return FeishuConfig{}, err
		}
	}
	return b.GetConfig(ctx, caller)
}

// ListPushEnabledConfigs returns all bound, secret-configured Feishu accounts with push enabled.
func (b *FeishuBridge) ListPushEnabledConfigs(ctx context.Context) ([]FeishuConfig, error) {
	rows, err := b.db.QueryContext(
		ctx,
		`SELECT org_id, user_id, app_id, app_secret_cipher, secret_mask, verification_token, api_base_url, bound_open_id, away_mode, push_enabled, push_delay_sec, updated_at_ms
		 FROM feishu_configs
		 WHERE push_enabled = 1 AND bound_open_id <> '' AND app_secret_cipher <> ''`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeishuConfig
	for rows.Next() {
		var cfg FeishuConfig
		var awayInt, pushEnabledInt int
		if err := rows.Scan(
			&cfg.OrgID, &cfg.UserID, &cfg.AppID, &cfg.appSecretCipher, &cfg.SecretMask,
			&cfg.VerificationToken, &cfg.APIBaseURL, &cfg.BoundOpenID,
			&awayInt, &pushEnabledInt, &cfg.PushDelaySec, &cfg.UpdatedAtMs,
		); err != nil {
			return nil, err
		}
		cfg.HasSecret = cfg.appSecretCipher != ""
		cfg.Away = awayInt != 0
		cfg.PushEnabled = pushEnabledInt != 0
		if cfg.PushDelaySec < 0 {
			cfg.PushDelaySec = 0
		}
		out = append(out, cfg)
	}
	return out, rows.Err()
}

// ClaimActionPush atomically reserves an action ID so only one pod or tick ever pushes it to Feishu.
func (b *FeishuBridge) ClaimActionPush(ctx context.Context, caller tenant.Principal, sessionID, actionID string) bool {
	if b == nil || strings.TrimSpace(actionID) == "" {
		return false
	}
	res, err := b.db.ExecContext(
		ctx,
		b.rebind(`INSERT INTO feishu_approval_cards (approval_id, session_id, org_id, user_id, message_id, status, updated_at_ms)
			VALUES (?, ?, ?, ?, '', 'claiming', ?)
			ON CONFLICT (approval_id) DO NOTHING`),
		strings.TrimSpace(actionID), sessionID, caller.OrgID, caller.UserID, time.Now().UnixMilli(),
	)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n > 0
}

// MarkActionNotified updates a claimed Feishu notification record (e.g. for takeover text notices).
func (b *FeishuBridge) MarkActionNotified(ctx context.Context, actionID, status string) {
	if b == nil || strings.TrimSpace(actionID) == "" {
		return
	}
	_, _ = b.db.ExecContext(
		ctx,
		b.rebind(`UPDATE feishu_approval_cards SET status = ?, updated_at_ms = ? WHERE approval_id = ?`),
		status, time.Now().UnixMilli(), strings.TrimSpace(actionID),
	)
}

// ReleaseActionPush releases an unfinished claim if the outbound Feishu call failed so a future tick can retry.
func (b *FeishuBridge) ReleaseActionPush(ctx context.Context, actionID string) {
	if b == nil || strings.TrimSpace(actionID) == "" {
		return
	}
	_, _ = b.db.ExecContext(
		ctx,
		b.rebind(`DELETE FROM feishu_approval_cards WHERE approval_id = ? AND status = 'claiming'`),
		strings.TrimSpace(actionID),
	)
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
	if _, err := b.db.ExecContext(
		ctx,
		b.rebind(`INSERT INTO feishu_qr_scans (
			org_id, user_id, run_id, status, qr_url, expires_at_ms, app_id, bound_open_id, error_msg, updated_at_ms
		) VALUES (?, ?, ?, 'pending', ?, ?, '', '', '', ?)
		ON CONFLICT (org_id, user_id) DO UPDATE SET
			run_id = EXCLUDED.run_id,
			status = 'pending',
			qr_url = EXCLUDED.qr_url,
			expires_at_ms = EXCLUDED.expires_at_ms,
			app_id = '',
			bound_open_id = '',
			error_msg = '',
			updated_at_ms = EXCLUDED.updated_at_ms`),
		caller.OrgID, caller.UserID, runID, qr, exp.UnixMilli(), nowMs,
	); err != nil {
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
	var curRun, curStatus string
	err := b.db.QueryRowContext(
		ctx,
		b.rebind(`SELECT run_id, status FROM feishu_qr_scans WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(&curRun, &curStatus)
	return err == nil && curRun == runID && curStatus == "pending"
}

func (b *FeishuBridge) updateQRScanStatus(ctx context.Context, caller tenant.Principal, runID, status, appID, openID, errMsg string) {
	_, _ = b.db.ExecContext(
		ctx,
		b.rebind(`UPDATE feishu_qr_scans
			SET status = ?, app_id = ?, bound_open_id = ?, error_msg = ?, updated_at_ms = ?
			WHERE org_id = ? AND user_id = ? AND run_id = ? AND status = 'pending'`),
		status, appID, openID, errMsg, time.Now().UnixMilli(),
		caller.OrgID, caller.UserID, runID,
	)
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
					_, _ = b.db.ExecContext(
						bg,
						b.rebind(`UPDATE feishu_configs SET bound_open_id = ?, updated_at_ms = ? WHERE org_id = ? AND user_id = ?`),
						openID, time.Now().UnixMilli(), caller.OrgID, caller.UserID,
					)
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
	var (
		st        FeishuQRScanStatus
		expiresMs int64
	)
	err := b.db.QueryRowContext(
		context.Background(),
		b.rebind(`SELECT status, qr_url, expires_at_ms, app_id, bound_open_id, error_msg
			FROM feishu_qr_scans WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(&st.Status, &st.QRURL, &expiresMs, &st.AppID, &st.BoundOpenID, &st.Error)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		return FeishuQRScanStatus{Status: "none"}
	}
	rem := int(time.Until(time.UnixMilli(expiresMs)).Seconds())
	if rem < 0 {
		rem = 0
	}
	st.ExpiresIn = rem
	if st.Status == "pending" && expiresMs > 0 && time.Now().UnixMilli() > expiresMs {
		st.Status = "expired"
		st.Error = "二维码已过期，请重新生成"
	}
	return st
}
