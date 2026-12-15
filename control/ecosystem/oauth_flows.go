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

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/tenant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// --- OAuth Authorization Code Flow (`apps.oauth.start` + `/auth/mcp/oauth/callback`) ---

func (s *AppStore) BeginOAuthFlow(ctx context.Context, caller tenant.Principal, slug, userClientID, userClientSecret, redirectURI, returnOrigin string) (string, error) {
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
		OrgID:              caller.OrgID,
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
	caller := tenant.Principal{OrgID: tkt.OrgID, UserID: tkt.UserID}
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
	conn, err := s.saveCatalogConnection(ctx, caller, app, accessTok, "")
	return conn, returnOrigin, err
}

// --- GitHub OAuth Device Code Flow (`0002-mcp` `device.go` parity) ---

func deviceUserKey(caller tenant.Principal, slug string) string {
	return caller.OrgID + "|" + caller.UserID + "|" + strings.ToLower(slug)
}

func (s *AppStore) StartGitHubDeviceFlow(ctx context.Context, caller tenant.Principal, userClientID string) (DeviceFlowStatus, error) {
	cat, err := s.GetCatalogApp(ctx, "github")
	if err != nil {
		return DeviceFlowStatus{}, err
	}
	clientID := strings.TrimSpace(userClientID)
	if clientID == "" {
		clientID = strings.TrimSpace(cat.OAuthClientID)
	}
	if clientID == "" {
		return DeviceFlowStatus{}, errors.New("请先配置 GitHub OAuth App Client ID 后再发起设备码登录（或直接粘贴 Personal Access Token）")
	}

	s.oauth.mu.Lock()
	ghBase := s.oauth.githubOAuthBaseURL
	s.oauth.mu.Unlock()
	if ghBase == "" {
		ghBase = "https://github.com"
	}

	form := url.Values{
		"client_id": {clientID},
		"scope":     {"repo read:org"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ghBase+"/login/device/code", strings.NewReader(form.Encode()))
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
		return DeviceFlowStatus{}, fmt.Errorf("GitHub device code request failed (HTTP %d)", resp.StatusCode)
	}
	if dc.ExpiresIn <= 0 {
		dc.ExpiresIn = 600
	}
	if dc.Interval <= 0 {
		dc.Interval = 5
	}
	exp := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	var runBytes [16]byte
	_, _ = rand.Read(runBytes[:])
	runID := hex.EncodeToString(runBytes[:])
	status := DeviceFlowStatus{
		State:           "pending",
		AppSlug:         "github",
		UserCode:        dc.UserCode,
		VerificationURI: dc.VerificationURI,
		ExpiresAtMs:     exp.UnixMilli(),
	}
	nowMs := time.Now().UnixMilli()
	rec := controldb.OAuthDeviceFlowRecord{
		OrgID:           caller.OrgID,
		UserID:          caller.UserID,
		AppSlug:         "github",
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
			Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}, {Name: "app_slug"}},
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
	key := deviceUserKey(caller, "github")
	s.oauth.mu.Lock()
	if s.oauth.deviceCancels == nil {
		s.oauth.deviceCancels = make(map[string]localFlowCancel)
	}
	if prev, ok := s.oauth.deviceCancels[key]; ok && prev.cancel != nil {
		prev.cancel()
	}
	s.oauth.deviceCancels[key] = localFlowCancel{runID: runID, cancel: cancel}
	s.oauth.mu.Unlock()

	go s.pollGitHubDeviceToken(pollCtx, caller, ghBase, clientID, dc.DeviceCode, time.Duration(dc.Interval)*time.Second, runID, cancel)
	return status, nil
}

func (s *AppStore) deviceFlowPendingForRun(ctx context.Context, caller tenant.Principal, slug, runID string) bool {
	var rec controldb.OAuthDeviceFlowRecord
	err := s.gdb.WithContext(ctx).
		Select("run_id, state").
		Where("org_id = ? AND user_id = ? AND app_slug = ?", caller.OrgID, caller.UserID, strings.ToLower(strings.TrimSpace(slug))).
		First(&rec).Error
	return err == nil && rec.RunID == runID && rec.State == "pending"
}

func (s *AppStore) updateDeviceFlowStatus(ctx context.Context, caller tenant.Principal, slug, runID, state, connID, errMsg string) {
	_ = s.gdb.WithContext(ctx).
		Model(&controldb.OAuthDeviceFlowRecord{}).
		Where("org_id = ? AND user_id = ? AND app_slug = ? AND run_id = ? AND state = 'pending'",
			caller.OrgID, caller.UserID, strings.ToLower(strings.TrimSpace(slug)), runID).
		Updates(map[string]any{
			"state":         state,
			"connection_id": connID,
			"error_msg":     errMsg,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error
}

func (s *AppStore) pollGitHubDeviceToken(ctx context.Context, caller tenant.Principal, ghBase, clientID, deviceCode string, interval time.Duration, runID string, cancel context.CancelFunc) {
	defer func() {
		cancel()
		key := deviceUserKey(caller, "github")
		s.oauth.mu.Lock()
		if cur, ok := s.oauth.deviceCancels[key]; ok && cur.runID == runID {
			delete(s.oauth.deviceCancels, key)
		}
		s.oauth.mu.Unlock()
	}()
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	// Allow fast polling when testing against loopback mock servers
	if strings.HasPrefix(ghBase, "http://127.0.0.1") || strings.HasPrefix(ghBase, "http://localhost") {
		interval = 40 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.updateDeviceFlowStatus(context.Background(), caller, "github", runID, "error", "", "设备码已过期或已取消")
			return
		case <-ticker.C:
			if !s.deviceFlowPendingForRun(ctx, caller, "github", runID) {
				return
			}
			form := url.Values{
				"client_id":   {clientID},
				"device_code": {deviceCode},
				"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, ghBase+"/login/oauth/access_token", strings.NewReader(form.Encode()))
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
				if !s.deviceFlowPendingForRun(bg, caller, "github", runID) {
					return
				}
				catGH, gerr := s.GetCatalogApp(bg, "github")
				var conn AppConnection
				var cerr error
				if gerr != nil {
					cerr = gerr
				} else {
					conn, cerr = s.saveCatalogConnection(bg, caller, catGH, tr.AccessToken, "")
				}
				if cerr != nil {
					s.updateDeviceFlowStatus(bg, caller, "github", runID, "error", "", cerr.Error())
				} else {
					s.updateDeviceFlowStatus(bg, caller, "github", runID, "done", conn.ConnectionID, "")
				}
				return
			case tr.Error == "authorization_pending":
				continue
			case tr.Error == "slow_down":
				ticker.Reset(interval + 5*time.Second)
			case tr.Error != "":
				s.updateDeviceFlowStatus(context.Background(), caller, "github", runID, "error", "", tr.Error)
				return
			}
		}
	}
}

func (s *AppStore) GetDeviceFlowStatus(caller tenant.Principal, slug string) DeviceFlowStatus {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" {
		slug = "github"
	}
	var rec controldb.OAuthDeviceFlowRecord
	err := s.gdb.WithContext(context.Background()).
		Where("org_id = ? AND user_id = ? AND app_slug = ?", caller.OrgID, caller.UserID, slug).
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

func (s *AppStore) CancelDeviceFlow(caller tenant.Principal, slug string) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" {
		slug = "github"
	}
	_ = s.gdb.WithContext(context.Background()).
		Where("org_id = ? AND user_id = ? AND app_slug = ?", caller.OrgID, caller.UserID, slug).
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
