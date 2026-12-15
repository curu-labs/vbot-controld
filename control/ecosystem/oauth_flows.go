package ecosystem

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/curu-labs/vbot-controld/tenant"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (s *AppStore) catalogCipher(ctx context.Context, cat CatalogApp) (string, error) {
	var cipher string
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT oauth_client_secret_cipher FROM app_catalog WHERE app_id=? AND oauth_token_url=? AND oauth_authorize_url=? AND oauth_client_id=? AND endpoint_url=? AND updated_at_ms=?`), cat.AppID, cat.OAuthTokenURL, cat.OAuthAuthorizeURL, cat.OAuthClientID, cat.EndpointURL, cat.UpdatedAtMs).Scan(&cipher)
	return cipher, err
}

// A state ticket must not carry an old client secret to a destination that
// changed while the user was signing in. The database stores the full state.
func oauthTarget(cat CatalogApp) string {
	raw, _ := json.Marshal([]string{cat.AppID, cat.Slug, cat.Kind, cat.EndpointURL, cat.OAuthAuthorizeURL, cat.OAuthTokenURL, cat.OAuthClientID})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// --- OAuth Authorization Code Flow (`apps.oauth.start` + `/auth/mcp/oauth/callback`) ---

func (s *AppStore) BeginOAuthFlow(ctx context.Context, caller tenant.Principal, slug, userClientID, userClientSecret, redirectURI, returnOrigin string) (string, error) {
	cat, err := s.GetCatalogApp(ctx, slug)
	if err != nil {
		return "", err
	}
	if !cat.Enabled || cat.AuthType != "oauth" || cat.OAuthAuthorizeURL == "" || cat.OAuthTokenURL == "" {
		return "", fmt.Errorf("应用「%s」未配置 OAuth 登录授权", cat.Title)
	}
	clientID := strings.TrimSpace(userClientID)
	clientSecret := strings.TrimSpace(userClientSecret)
	if clientID == "" {
		clientID = cat.OAuthClientID
		if cat.HasClientSecret {
			cipher, err := s.catalogCipher(ctx, cat)
			if err != nil {
				return "", err
			}
			clientSecret, err = s.vault.Decrypt(cipher)
			if err != nil {
				return "", err
			}
		}
	}
	if clientID == "" || clientSecret == "" {
		return "", errors.New("请提供应用的 OAuth Client ID 与 Client Secret（例如飞书自建应用 App ID / App Secret）")
	}
	var stateBytes [16]byte
	_, _ = rand.Read(stateBytes[:])
	state := hex.EncodeToString(stateBytes[:]) + "." + oauthTarget(cat)

	secretCipher, err := s.vault.Encrypt(clientSecret)
	if err != nil {
		return "", err
	}
	nowMs := time.Now().UnixMilli()
	expiresAtMs := time.Now().Add(15 * time.Minute).UnixMilli()
	_, _ = s.db.ExecContext(ctx, s.rebind(`DELETE FROM oauth_state_tickets WHERE expires_at_ms <= ?`), nowMs)
	if _, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO oauth_state_tickets (state, org_id, user_id, app_slug, client_id, client_secret_cipher, redirect_uri, return_origin, expires_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		state, caller.OrgID, caller.UserID, cat.Slug, clientID, secretCipher, redirectURI, returnOrigin, expiresAtMs,
	); err != nil {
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
	var (
		caller       tenant.Principal
		appSlug      string
		clientID     string
		secretCipher string
		redirectURI  string
		returnOrigin string
		expiresAtMs  int64
	)
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`DELETE FROM oauth_state_tickets WHERE state = ?
			RETURNING org_id, user_id, app_slug, client_id, client_secret_cipher, redirect_uri, return_origin, expires_at_ms`),
		cleanState,
	).Scan(&caller.OrgID, &caller.UserID, &appSlug, &clientID, &secretCipher, &redirectURI, &returnOrigin, &expiresAtMs)
	if errors.Is(err, sql.ErrNoRows) || err != nil || time.Now().UnixMilli() > expiresAtMs {
		return AppConnection{}, "", errors.New("OAuth state invalid or expired")
	}
	if strings.TrimSpace(code) == "" {
		return AppConnection{}, returnOrigin, errors.New("missing authorization code")
	}
	clientSecret, err := s.vault.Decrypt(secretCipher)
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}
	app, err := s.GetCatalogApp(ctx, appSlug)
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}

	if !app.Enabled || app.AuthType != "oauth" || !strings.HasSuffix(cleanState, "."+oauthTarget(app)) {
		return AppConnection{}, returnOrigin, errors.New("OAuth 服务已变化，请重新登录")
	}
	var req *http.Request
	if app.OAuthTokenBody == "json" {
		payload, _ := json.Marshal(map[string]string{
			"grant_type":    "authorization_code",
			"client_id":     clientID,
			"client_secret": clientSecret,
			"code":          code,
			"redirect_uri":  redirectURI,
		})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, app.OAuthTokenURL, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {clientID},
			"client_secret": {clientSecret},
			"code":          {code},
			"redirect_uri":  {redirectURI},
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

	resp, err := s.doBoundRequest(req)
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

	resp, err := s.doBoundRequest(req)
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
	if _, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO oauth_device_flows (
			org_id, user_id, app_slug, run_id, state, user_code, verification_uri, expires_at_ms, connection_id, error_msg, updated_at_ms
		) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, '', '', ?)
		ON CONFLICT (org_id, user_id, app_slug) DO UPDATE SET
			run_id = EXCLUDED.run_id,
			state = 'pending',
			user_code = EXCLUDED.user_code,
			verification_uri = EXCLUDED.verification_uri,
			expires_at_ms = EXCLUDED.expires_at_ms,
			connection_id = '',
			error_msg = '',
			updated_at_ms = EXCLUDED.updated_at_ms`),
		caller.OrgID, caller.UserID, "github", runID, status.UserCode, status.VerificationURI, status.ExpiresAtMs, nowMs,
	); err != nil {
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

	go s.pollGitHubDeviceToken(pollCtx, caller, ghBase, clientID, dc.DeviceCode, time.Duration(dc.Interval)*time.Second, runID, oauthTarget(cat), cancel)
	return status, nil
}

func (s *AppStore) deviceFlowPendingForRun(ctx context.Context, caller tenant.Principal, slug, runID string) bool {
	var curRun, curState string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT run_id, state FROM oauth_device_flows WHERE org_id = ? AND user_id = ? AND app_slug = ?`),
		caller.OrgID, caller.UserID, strings.ToLower(strings.TrimSpace(slug)),
	).Scan(&curRun, &curState)
	return err == nil && curRun == runID && curState == "pending"
}

func (s *AppStore) updateDeviceFlowStatus(ctx context.Context, caller tenant.Principal, slug, runID, state, connID, errMsg string) {
	_, _ = s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE oauth_device_flows
			SET state = ?, connection_id = ?, error_msg = ?, updated_at_ms = ?
			WHERE org_id = ? AND user_id = ? AND app_slug = ? AND run_id = ? AND state = 'pending'`),
		state, connID, errMsg, time.Now().UnixMilli(),
		caller.OrgID, caller.UserID, strings.ToLower(strings.TrimSpace(slug)), runID,
	)
}

func (s *AppStore) pollGitHubDeviceToken(ctx context.Context, caller tenant.Principal, ghBase, clientID, deviceCode string, interval time.Duration, runID, target string, cancel context.CancelFunc) {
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
			resp, err := s.doBoundRequest(req)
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
				} else if !catGH.Enabled || oauthTarget(catGH) != target {
					cerr = errors.New("OAuth 服务已变化，请重新登录")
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
	var st DeviceFlowStatus
	st.AppSlug = slug
	err := s.db.QueryRowContext(
		context.Background(),
		s.rebind(`SELECT state, user_code, verification_uri, expires_at_ms, connection_id, error_msg
			FROM oauth_device_flows WHERE org_id = ? AND user_id = ? AND app_slug = ?`),
		caller.OrgID, caller.UserID, slug,
	).Scan(&st.State, &st.UserCode, &st.VerificationURI, &st.ExpiresAtMs, &st.ConnectionID, &st.Error)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		return DeviceFlowStatus{State: "none", AppSlug: slug}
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
	_, _ = s.db.ExecContext(
		context.Background(),
		s.rebind(`DELETE FROM oauth_device_flows WHERE org_id = ? AND user_id = ? AND app_slug = ?`),
		caller.OrgID, caller.UserID, slug,
	)
	key := deviceUserKey(caller, slug)
	s.oauth.mu.Lock()
	entry, ok := s.oauth.deviceCancels[key]
	delete(s.oauth.deviceCancels, key)
	s.oauth.mu.Unlock()
	if ok && entry.cancel != nil {
		entry.cancel()
	}
}
