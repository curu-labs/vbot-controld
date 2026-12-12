package channel

// Advanced Feishu Private Channel Capabilities (`bot-lite` `feishu_scan.go` + `feishu_tools.go` + `away` mode parity):
// - `away_mode`: auto-exits when user interacts on Desktop (`ClearAwayIfActive`), toggled via UI or `set_away` tool
// - QR-Code One-Click Self-Built App Registration (`StartQRScan` / `GetQRScanStatus`): obtains Feishu onboarding QR URL,
//   polls until user confirms on phone, stores encrypted `AppID`/`AppSecret` + `BoundOpenID` strictly in Control Plane Vault,
//   and invokes `onConnected` so any parked `request_feishu_connect` gate resumes automatically without exposing secrets to LLM.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
)

const defaultFeishuRegistrationURL = "https://open.feishu.cn/oauth/v1/app/registration"

type FeishuQRScanStatus struct {
	Status      string `json:"status"` // none | pending | connected | denied | expired | error
	QRURL       string `json:"qr_url,omitempty"`
	ExpiresIn   int    `json:"expires_in,omitempty"`
	AppID       string `json:"app_id,omitempty"`
	BoundOpenID string `json:"bound_open_id,omitempty"`
	Error       string `json:"error,omitempty"`
}

type feishuScanJob struct {
	mu      sync.Mutex
	status  string
	qrURL   string
	expires time.Time
	appID   string
	openID  string
	errMsg  string
	cancel  context.CancelFunc
}

type feishuScanRuntime struct {
	mu              sync.Mutex
	registrationURL string
	jobs            map[string]*feishuScanJob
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

func (b *FeishuBridge) StartQRScan(ctx context.Context, caller tenant.Principal) (FeishuQRScanStatus, error) {
	b.scan.mu.Lock()
	regURL := b.scan.registrationURL
	b.scan.mu.Unlock()
	if regURL == "" {
		regURL = defaultFeishuRegistrationURL
	}

	beginBody, _ := json.Marshal(map[string]any{"action": "begin"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regURL, bytes.NewReader(beginBody))
	if err != nil {
		return FeishuQRScanStatus{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return FeishuQRScanStatus{}, err
	}
	defer resp.Body.Close()

	var beginResp struct {
		DeviceCode      string `json:"device_code"`
		QRURL           string `json:"qr_url"`
		VerificationURI string `json:"verification_uri_complete"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Error           string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&beginResp); err != nil {
		return FeishuQRScanStatus{}, err
	}
	qr := strings.TrimSpace(beginResp.QRURL)
	if qr == "" {
		qr = strings.TrimSpace(beginResp.VerificationURI)
	}
	if beginResp.DeviceCode == "" || qr == "" {
		if beginResp.Error != "" {
			return FeishuQRScanStatus{}, errors.New(beginResp.Error)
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
	pollCtx, cancel := context.WithDeadline(context.Background(), exp.Add(15*time.Second))
	job := &feishuScanJob{
		status:  "pending",
		qrURL:   qr,
		expires: exp,
		cancel:  cancel,
	}

	key := feishuUserKey(caller)
	b.scan.mu.Lock()
	if b.scan.jobs == nil {
		b.scan.jobs = make(map[string]*feishuScanJob)
	}
	if old := b.scan.jobs[key]; old != nil {
		old.cancel()
	}
	b.scan.jobs[key] = job
	b.scan.mu.Unlock()

	go b.pollQRScan(pollCtx, caller, regURL, beginResp.DeviceCode, time.Duration(beginResp.Interval)*time.Second, job)
	return FeishuQRScanStatus{
		Status:    "pending",
		QRURL:     qr,
		ExpiresIn: beginResp.ExpiresIn,
	}, nil
}

func (b *FeishuBridge) pollQRScan(ctx context.Context, caller tenant.Principal, regURL, deviceCode string, interval time.Duration, job *feishuScanJob) {
	defer job.cancel()
	if strings.HasPrefix(regURL, "http://127.0.0.1") || strings.HasPrefix(regURL, "http://localhost") {
		interval = 40 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			job.mu.Lock()
			if job.status == "pending" {
				job.status = "expired"
				job.errMsg = "二维码已过期，请重新生成"
			}
			job.mu.Unlock()
			return
		case <-ticker.C:
			pollBody, _ := json.Marshal(map[string]any{
				"action":      "poll",
				"device_code": deviceCode,
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, regURL, bytes.NewReader(pollBody))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := b.httpClient.Do(req)
			if err != nil {
				continue
			}
			var pr struct {
				Status     string `json:"status"` // pending | connected | denied | expired
				ClientID   string `json:"client_id"`
				AppID      string `json:"app_id"`
				AppSecret  string `json:"client_secret"`
				SecretAlt  string `json:"app_secret"`
				OpenID     string `json:"open_id"`
				APIBaseURL string `json:"api_base_url"`
				Error      string `json:"error"`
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

			switch {
			case appID != "" && secret != "":
				bg := context.Background()
				_, serr := b.SaveConfig(bg, caller, SaveFeishuConfigInput{
					AppID:      appID,
					AppSecret:  &secret,
					APIBaseURL: pr.APIBaseURL,
				})
				if serr == nil && strings.TrimSpace(pr.OpenID) != "" {
					_, _ = b.db.ExecContext(
						bg,
						b.rebind(`UPDATE feishu_configs SET bound_open_id = ?, updated_at_ms = ? WHERE org_id = ? AND user_id = ?`),
						strings.TrimSpace(pr.OpenID), time.Now().UnixMilli(), caller.OrgID, caller.UserID,
					)
				}
				job.mu.Lock()
				if serr != nil {
					job.status = "error"
					job.errMsg = serr.Error()
				} else {
					job.status = "connected"
					job.appID = appID
					job.openID = strings.TrimSpace(pr.OpenID)
				}
				job.mu.Unlock()
				if serr == nil {
					b.scan.mu.Lock()
					cb := b.scan.onConnected
					b.scan.mu.Unlock()
					if cb != nil {
						cb(bg, caller, appID, strings.TrimSpace(pr.OpenID) != "")
					}
				}
				return
			case pr.Status == "denied" || pr.Error == "access_denied":
				job.mu.Lock()
				job.status = "denied"
				job.errMsg = "用户在飞书端取消了扫码授权"
				job.mu.Unlock()
				return
			case pr.Status == "expired" || pr.Error == "expired_token":
				job.mu.Lock()
				job.status = "expired"
				job.errMsg = "二维码已过期"
				job.mu.Unlock()
				return
			}
		}
	}
}

func (b *FeishuBridge) GetQRScanStatus(caller tenant.Principal) FeishuQRScanStatus {
	b.scan.mu.Lock()
	job := b.scan.jobs[feishuUserKey(caller)]
	b.scan.mu.Unlock()
	if job == nil {
		return FeishuQRScanStatus{Status: "none"}
	}
	job.mu.Lock()
	defer job.mu.Unlock()
	rem := int(time.Until(job.expires).Seconds())
	if rem < 0 {
		rem = 0
	}
	return FeishuQRScanStatus{
		Status:      job.status,
		QRURL:       job.qrURL,
		ExpiresIn:   rem,
		AppID:       job.appID,
		BoundOpenID: job.openID,
		Error:       job.errMsg,
	}
}
