package ecosystem

import (
	"bytes"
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
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// --- OAuth Authorization Code Flow (`apps.oauth.start` + `/auth/mcp/oauth/callback`) ---

func (s *AppStore) BeginOAuthFlow(ctx context.Context, caller auth.Principal, slug, userClientID, userClientSecret, redirectURI, returnOrigin string) (string, error) {
	cat, err := s.GetCatalogApp(ctx, slug)
	if err != nil {
		return "", err
	}
	if cat.AuthType != "oauth" || cat.OAuthAuthorizeURL == "" || cat.OAuthTokenURL == "" {
		return "", fmt.Errorf("应用「%s」未配置 OAuth 登录授权", cat.Title)
	}
	clientID := strings.TrimSpace(userClientID)
	clientSecret := strings.TrimSpace(userClientSecret)
	if clientID == "" {
		clientID = cat.OAuthClientID
		if cat.oauthClientSecretCipher != "" {
			clientSecret, _ = s.vault.Decrypt(cat.oauthClientSecretCipher)
		}
	}
	if clientID == "" || clientSecret == "" {
		return "", errors.New("请提供应用的 OAuth Client ID 与 Client Secret（例如飞书自建应用 App ID / App Secret）")
	}
	var stateBytes [16]byte
	_, _ = rand.Read(stateBytes[:])
	state := hex.EncodeToString(stateBytes[:])

	secretCipher, err := s.vault.Encrypt(clientSecret)
	if err != nil {
		return "", err
	}
	nowMs := time.Now().UnixMilli()
	expiresAtMs := time.Now().Add(15 * time.Minute).UnixMilli()
	_ = s.gdb.WithContext(ctx).
		Where("expires_at_ms <= ?", nowMs).
		Delete(&controldb.OAuthStateTicketRecord{}).Error
	rec := controldb.OAuthStateTicketRecord{
		State:              state,
		UserID:             caller.UserID,
		AppSlug:            cat.Slug,
		ClientID:           clientID,
		ClientSecretCipher: secretCipher,
		RedirectURI:        redirectURI,
		ReturnOrigin:       returnOrigin,
		ExpiresAtMs:        expiresAtMs,
	}
	if err := s.gdb.WithContext(ctx).Create(&rec).Error; err != nil {
		return "", err
	}

	u, err := url.Parse(cat.OAuthAuthorizeURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	if redirectURI != "" {
		q.Set("redirect_uri", redirectURI)
	}
	if cat.OAuthScopes != "" {
		q.Set("scope", cat.OAuthScopes)
	}
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (s *AppStore) CompleteOAuthCallback(ctx context.Context, state, code string) (AppConnection, string, error) {
	cleanState := strings.TrimSpace(state)
	if cleanState == "" {
		return AppConnection{}, "", errors.New("OAuth state invalid or expired")
	}
	var consumed []controldb.OAuthStateTicketRecord
	res := s.gdb.WithContext(ctx).
		Clauses(clause.Returning{}).
		Where("state = ?", cleanState).
		Delete(&consumed)
	if res.Error != nil || len(consumed) == 0 || time.Now().UnixMilli() > consumed[0].ExpiresAtMs {
		return AppConnection{}, "", errors.New("OAuth state invalid or expired")
	}
	tkt := consumed[0]
	caller := auth.Principal{UserID: tkt.UserID}
	returnOrigin := tkt.ReturnOrigin
	if strings.TrimSpace(code) == "" {
		return AppConnection{}, returnOrigin, errors.New("missing authorization code")
	}
	clientSecret, err := s.vault.Decrypt(tkt.ClientSecretCipher)
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}
	app, err := s.GetCatalogApp(ctx, tkt.AppSlug)
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}

	var req *http.Request
	if app.OAuthTokenBody == "json" {
		payload, _ := json.Marshal(map[string]string{
			"grant_type":    "authorization_code",
			"client_id":     tkt.ClientID,
			"client_secret": clientSecret,
			"code":          code,
			"redirect_uri":  tkt.RedirectURI,
		})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, app.OAuthTokenURL, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {tkt.ClientID},
			"client_secret": {clientSecret},
			"code":          {code},
			"redirect_uri":  {tkt.RedirectURI},
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, app.OAuthTokenURL, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}
	defer resp.Body.Close()

	var tokResp struct {
		AccessToken string `json:"access_token"`
		Data        struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
		Error string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&tokResp); err != nil {
		return AppConnection{}, returnOrigin, err
	}
	accessTok := strings.TrimSpace(tokResp.AccessToken)
	if accessTok == "" {
		accessTok = strings.TrimSpace(tokResp.Data.AccessToken)
	}
	if accessTok == "" {
		if tokResp.Error != "" {
			return AppConnection{}, returnOrigin, errors.New(tokResp.Error)
		}
		return AppConnection{}, returnOrigin, fmt.Errorf("OAuth token endpoint did not return access_token (HTTP %d)", resp.StatusCode)
	}
	conn, err := s.saveCatalogConnection(ctx, caller, app, accessTok, "", "")
	return conn, returnOrigin, err
}

// --- OAuth 设备码登录（RFC 8628），由 hub 声明的 connection.device_flow 驱动，不写死任何平台 ---

func deviceUserKey(caller auth.Principal, slug string) string {
	return caller.UserID + "|" + strings.ToLower(slug)
}

// deviceFlowApp 找要做设备码登录的目录条目：指定了 slug 就用它；没指定时，目录里恰好只有一个启用的应用
// 声明了设备码登录就用那个（兼容只传 client_id 的老客户端）。
func (s *AppStore) deviceFlowApp(ctx context.Context, slug string) (CatalogApp, error) {
	if slug = strings.TrimSpace(slug); slug != "" {
		cat, err := s.GetCatalogApp(ctx, slug)
		if err != nil {
			return CatalogApp{}, err
		}
		if !cat.SupportsDeviceFlow {
			return CatalogApp{}, ValidationError{Msg: fmt.Sprintf("应用「%s」不支持设备码登录", cat.Title)}
		}
		return cat, nil
	}
	cat, err := s.ListCatalog(ctx, false)
	if err != nil {
		return CatalogApp{}, err
	}
	var found []CatalogApp
	for _, a := range cat {
		if a.SupportsDeviceFlow {
			found = append(found, a)
		}
	}
	if len(found) != 1 {
		return CatalogApp{}, ValidationError{Msg: "请指定要用设备码登录的应用"}
	}
	return found[0], nil
}

func (s *AppStore) StartDeviceFlow(ctx context.Context, caller auth.Principal, slug, userClientID string) (DeviceFlowStatus, error) {
	cat, err := s.deviceFlowApp(ctx, slug)
	if err != nil {
		return DeviceFlowStatus{}, err
	}
	flow := cat.Connection.DeviceFlow
	clientID := strings.TrimSpace(userClientID)
	if clientID == "" {
		clientID = strings.TrimSpace(cat.OAuthClientID)
	}
	if clientID == "" {
		return DeviceFlowStatus{}, fmt.Errorf("请先配置「%s」的 OAuth App Client ID 后再发起设备码登录（或直接粘贴访问令牌）", cat.Title)
	}

	form := url.Values{"client_id": {clientID}}
	if flow.Scope != "" {
		form.Set("scope", flow.Scope)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, flow.DeviceCodeURL, strings.NewReader(form.Encode()))
	if err != nil {
		return DeviceFlowStatus{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return DeviceFlowStatus{}, err
	}
	defer resp.Body.Close()

	var dc struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Error           string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&dc); err != nil {
		return DeviceFlowStatus{}, err
	}
	if dc.DeviceCode == "" || dc.UserCode == "" {
		if dc.Error != "" {
			return DeviceFlowStatus{}, errors.New(dc.Error)
		}
		return DeviceFlowStatus{}, fmt.Errorf("%s device code request failed (HTTP %d)", cat.Title, resp.StatusCode)
	}
	if dc.ExpiresIn <= 0 {
		dc.ExpiresIn = 600
	}
	if dc.Interval <= 0 {
		dc.Interval = 5
	}
	appSlug := strings.ToLower(cat.Slug)
	exp := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	var runBytes [16]byte
	_, _ = rand.Read(runBytes[:])
	runID := hex.EncodeToString(runBytes[:])
	status := DeviceFlowStatus{
		State:           "pending",
		AppSlug:         appSlug,
		UserCode:        dc.UserCode,
		VerificationURI: dc.VerificationURI,
		ExpiresAtMs:     exp.UnixMilli(),
	}
	nowMs := time.Now().UnixMilli()
	rec := controldb.OAuthDeviceFlowRecord{
		UserID:          caller.UserID,
		AppSlug:         appSlug,
		RunID:           runID,
		State:           "pending",
		UserCode:        status.UserCode,
		VerificationURI: status.VerificationURI,
		ExpiresAtMs:     status.ExpiresAtMs,
		ConnectionID:    "",
		ErrorMsg:        "",
		UpdatedAtMs:     nowMs,
	}
	if err := s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "user_id"}, {Name: "app_slug"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"run_id",
				"state",
				"user_code",
				"verification_uri",
				"expires_at_ms",
				"connection_id",
				"error_msg",
				"updated_at_ms",
			}),
		}).
		Create(&rec).Error; err != nil {
		return DeviceFlowStatus{}, err
	}

	pollCtx, cancel := context.WithDeadline(context.Background(), exp)
	key := deviceUserKey(caller, appSlug)
	s.oauth.mu.Lock()
	if s.oauth.deviceCancels == nil {
		s.oauth.deviceCancels = make(map[string]localFlowCancel)
	}
	if prev, ok := s.oauth.deviceCancels[key]; ok && prev.cancel != nil {
		prev.cancel()
	}
	s.oauth.deviceCancels[key] = localFlowCancel{runID: runID, cancel: cancel}
	s.oauth.mu.Unlock()

	go s.pollDeviceToken(pollCtx, caller, appSlug, flow.TokenURL, clientID, dc.DeviceCode, time.Duration(dc.Interval)*time.Second, runID, cancel)
	return status, nil
}

func (s *AppStore) deviceFlowPendingForRun(ctx context.Context, caller auth.Principal, slug, runID string) bool {
	var rec controldb.OAuthDeviceFlowRecord
	err := s.gdb.WithContext(ctx).
		Select("run_id, state").
		Where("user_id = ? AND app_slug = ?", caller.UserID, strings.ToLower(strings.TrimSpace(slug))).
		First(&rec).Error
	return err == nil && rec.RunID == runID && rec.State == "pending"
}

func (s *AppStore) updateDeviceFlowStatus(ctx context.Context, caller auth.Principal, slug, runID, state, connID, errMsg string) {
	_ = s.gdb.WithContext(ctx).
		Model(&controldb.OAuthDeviceFlowRecord{}).
		Where("user_id = ? AND app_slug = ? AND run_id = ? AND state = 'pending'",
			caller.UserID, strings.ToLower(strings.TrimSpace(slug)), runID).
		Updates(map[string]any{
			"state":         state,
			"connection_id": connID,
			"error_msg":     errMsg,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error
}

// pollDeviceToken 按 RFC 8628 轮询换令牌，拿到后按目录条目建连接。
func (s *AppStore) pollDeviceToken(ctx context.Context, caller auth.Principal, slug, tokenURL, clientID, deviceCode string, interval time.Duration, runID string, cancel context.CancelFunc) {
	defer func() {
		cancel()
		key := deviceUserKey(caller, slug)
		s.oauth.mu.Lock()
		if cur, ok := s.oauth.deviceCancels[key]; ok && cur.runID == runID {
			delete(s.oauth.deviceCancels, key)
		}
		s.oauth.mu.Unlock()
	}()
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	// 测试用的本机模拟服务轮询快一些
	if strings.HasPrefix(tokenURL, "http://127.0.0.1") || strings.HasPrefix(tokenURL, "http://localhost") {
		interval = 40 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.updateDeviceFlowStatus(context.Background(), caller, slug, runID, "error", "", "设备码已过期或已取消")
			return
		case <-ticker.C:
			if !s.deviceFlowPendingForRun(ctx, caller, slug, runID) {
				return
			}
			form := url.Values{
				"client_id":   {clientID},
				"device_code": {deviceCode},
				"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Accept", "application/json")
			resp, err := s.httpClient.Do(req)
			if err != nil {
				continue
			}
			var tr struct {
				AccessToken string `json:"access_token"`
				Error       string `json:"error"`
			}
			_ = json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&tr)
			resp.Body.Close()

			switch {
			case tr.AccessToken != "":
				bg := context.Background()
				if !s.deviceFlowPendingForRun(bg, caller, slug, runID) {
					return
				}
				cat, gerr := s.GetCatalogApp(bg, slug)
				var conn AppConnection
				cerr := gerr
				if gerr == nil {
					conn, cerr = s.saveCatalogConnection(bg, caller, cat, tr.AccessToken, "", "")
				}
				if cerr != nil {
					s.updateDeviceFlowStatus(bg, caller, slug, runID, "error", "", cerr.Error())
				} else {
					s.updateDeviceFlowStatus(bg, caller, slug, runID, "done", conn.ConnectionID, "")
				}
				return
			case tr.Error == "authorization_pending":
				continue
			case tr.Error == "slow_down":
				ticker.Reset(interval + 5*time.Second)
			case tr.Error != "":
				s.updateDeviceFlowStatus(context.Background(), caller, slug, runID, "error", "", tr.Error)
				return
			}
		}
	}
}

// deviceFlowSlug 规范化查询 / 取消时传入的 slug；为空时取唯一声明了设备码登录的应用。
func (s *AppStore) deviceFlowSlug(slug string) string {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug != "" {
		return slug
	}
	if cat, err := s.deviceFlowApp(context.Background(), ""); err == nil {
		return strings.ToLower(cat.Slug)
	}
	return ""
}

func (s *AppStore) GetDeviceFlowStatus(caller auth.Principal, slug string) DeviceFlowStatus {
	slug = s.deviceFlowSlug(slug)
	var rec controldb.OAuthDeviceFlowRecord
	err := s.gdb.WithContext(context.Background()).
		Where("user_id = ? AND app_slug = ?", caller.UserID, slug).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) || err != nil {
		return DeviceFlowStatus{State: "none", AppSlug: slug}
	}
	st := DeviceFlowStatus{
		State:           rec.State,
		AppSlug:         slug,
		UserCode:        rec.UserCode,
		VerificationURI: rec.VerificationURI,
		ExpiresAtMs:     rec.ExpiresAtMs,
		ConnectionID:    rec.ConnectionID,
		Error:           rec.ErrorMsg,
	}
	if st.State == "pending" && st.ExpiresAtMs > 0 && time.Now().UnixMilli() > st.ExpiresAtMs {
		st.State = "error"
		st.Error = "设备码已过期或已取消"
	}
	return st
}

func (s *AppStore) CancelDeviceFlow(caller auth.Principal, slug string) {
	slug = s.deviceFlowSlug(slug)
	_ = s.gdb.WithContext(context.Background()).
		Where("user_id = ? AND app_slug = ?", caller.UserID, slug).
		Delete(&controldb.OAuthDeviceFlowRecord{}).Error
	key := deviceUserKey(caller, slug)
	s.oauth.mu.Lock()
	entry, ok := s.oauth.deviceCancels[key]
	delete(s.oauth.deviceCancels, key)
	s.oauth.mu.Unlock()
	if ok && entry.cancel != nil {
		entry.cancel()
	}
}
