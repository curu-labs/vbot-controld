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
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// BeginOAuthOptions configures an OAuth 2.0 / MCP OAuth 2.1 authorization code flow.
type BeginOAuthOptions struct {
	Slug             string
	UserClientID     string
	UserClientSecret string
	RedirectURI      string
	ReturnOrigin     string
	EndpointURL      string
	BotID            string
}

// OAuthCallbackResult is returned when an OAuth authorization code callback completes.
type OAuthCallbackResult struct {
	Connection   AppConnection
	Caller       auth.Principal
	ReturnOrigin string
	BotID        string
}

// --- OAuth Authorization Code Flow (`apps.oauth.start` + `/auth/mcp/oauth/callback`) ---

func (s *AppStore) BeginOAuthFlow(ctx context.Context, caller auth.Principal, slug, userClientID, userClientSecret, redirectURI, returnOrigin string) (string, error) {
	return s.BeginOAuthFlowWithOptions(ctx, caller, BeginOAuthOptions{
		Slug:             slug,
		UserClientID:     userClientID,
		UserClientSecret: userClientSecret,
		RedirectURI:      redirectURI,
		ReturnOrigin:     returnOrigin,
	})
}

func (s *AppStore) BeginOAuthFlowWithOptions(ctx context.Context, caller auth.Principal, opts BeginOAuthOptions) (string, error) {
	cat, err := s.GetCatalogApp(ctx, opts.Slug)
	if err != nil {
		return "", err
	}
	if !cat.Enabled {
		return "", ValidationError{Msg: fmt.Sprintf("应用「%s」已下架或未启用", cat.Title)}
	}

	effectiveEndpoint := strings.TrimSpace(opts.EndpointURL)
	if effectiveEndpoint == "" {
		effectiveEndpoint = strings.TrimSpace(cat.EndpointURL)
	}
	if effectiveEndpoint != "" {
		validEp, verr := ssrf.ValidateExternalEndpoint(effectiveEndpoint, s.allowPrivateForEndpoint(cat.Kind, effectiveEndpoint))
		if verr != nil {
			return "", ValidationError{Msg: "应用服务端地址不合法：" + verr.Error()}
		}
		effectiveEndpoint = validEp
	}

	var (
		authURL      string
		tokenURL     string
		tokenBody    = strings.TrimSpace(cat.OAuthTokenBody)
		scopes       = strings.TrimSpace(cat.OAuthScopes)
		clientID     = strings.TrimSpace(opts.UserClientID)
		clientSecret = strings.TrimSpace(opts.UserClientSecret)
		resourceURL  string
		usePKCE      bool
	)
	if tokenBody == "" {
		tokenBody = "form"
	}

	useMCPOAuth := isMCPOAuthDiscovery(cat)
	if !useMCPOAuth && cat.AuthType == "oauth" {
		authURL, tokenURL = resolveCatalogOAuthEndpoints(cat, opts.EndpointURL)
		if (authURL == "" || tokenURL == "") && cat.Kind == ConnKindMCPHTTP && effectiveEndpoint != "" {
			useMCPOAuth = true
		}
	}

	if useMCPOAuth {
		if effectiveEndpoint == "" || isPlaceholderEndpoint(effectiveEndpoint) {
			return "", ValidationError{Msg: fmt.Sprintf("请先填写「%s」的实际服务地址后再发起授权", cat.Title)}
		}
		disc, derr := s.DiscoverMCPOAuth(ctx, effectiveEndpoint)
		if derr != nil {
			return "", derr
		}
		authURL = disc.AuthorizationEndpoint
		tokenURL = disc.TokenEndpoint
		resourceURL = disc.ResourceURL
		tokenBody = "form"
		usePKCE = true
		if scopes == "" {
			scopes = disc.Scopes
		}
		if clientID == "" && cat.OAuthClientID != "" {
			clientID = cat.OAuthClientID
			if cat.oauthClientSecretCipher != "" {
				clientSecret, _ = s.vault.Decrypt(cat.oauthClientSecretCipher)
			}
		}
		if clientID == "" {
			regID, regSecret, rerr := s.resolveMCPOAuthClient(ctx, effectiveEndpoint, opts.RedirectURI, disc)
			if rerr != nil {
				return "", rerr
			}
			clientID = regID
			clientSecret = regSecret
		}
	} else {
		if cat.AuthType != "oauth" || authURL == "" || tokenURL == "" {
			return "", ValidationError{Msg: fmt.Sprintf("应用「%s」未配置 OAuth 登录授权", cat.Title)}
		}
		allowPriv := s.allowPrivateForEndpoint(cat.Kind, effectiveEndpoint)
		var verr error
		if authURL, verr = ssrf.ValidateExternalEndpoint(authURL, allowPriv); verr != nil {
			return "", ValidationError{Msg: "OAuth 授权地址不合法：" + verr.Error()}
		}
		if tokenURL, verr = ssrf.ValidateExternalEndpoint(tokenURL, allowPriv); verr != nil {
			return "", ValidationError{Msg: "OAuth Token 地址不合法：" + verr.Error()}
		}
		if clientID == "" {
			clientID = cat.OAuthClientID
			if cat.oauthClientSecretCipher != "" {
				clientSecret, _ = s.vault.Decrypt(cat.oauthClientSecretCipher)
			}
		}
		if clientID == "" {
			return "", ValidationError{Msg: "请提供应用的 OAuth Client ID 与 Client Secret（例如飞书自建应用 App ID / App Secret）"}
		}
		if clientSecret == "" && strings.EqualFold(tokenBody, "json") {
			return "", ValidationError{Msg: "请提供应用的 OAuth Client ID 与 Client Secret（例如飞书自建应用 App ID / App Secret）"}
		}
		// Enable PKCE S256 for public OAuth clients (no client_secret) and standard form-based OAuth2 flows.
		if clientSecret == "" || !strings.EqualFold(tokenBody, "json") {
			usePKCE = true
		}
	}

	var stateBytes [16]byte
	_, _ = rand.Read(stateBytes[:])
	state := hex.EncodeToString(stateBytes[:])

	secretCipher := ""
	if clientSecret != "" {
		enc, err := s.vault.Encrypt(clientSecret)
		if err != nil {
			return "", err
		}
		secretCipher = enc
	}

	var codeChallenge, verifierCipher string
	if usePKCE {
		verifier, challenge, perr := generatePKCE()
		if perr != nil {
			return "", perr
		}
		encVer, eerr := s.vault.Encrypt(verifier)
		if eerr != nil {
			return "", eerr
		}
		codeChallenge = challenge
		verifierCipher = encVer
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
		CodeVerifierCipher: verifierCipher,
		TokenURL:           tokenURL,
		TokenBody:          tokenBody,
		EndpointURL:        strings.TrimSpace(opts.EndpointURL),
		ResourceURL:        resourceURL,
		BotID:              strings.TrimSpace(opts.BotID),
		RedirectURI:        strings.TrimSpace(opts.RedirectURI),
		ReturnOrigin:       strings.TrimSpace(opts.ReturnOrigin),
		ExpiresAtMs:        expiresAtMs,
	}
	if err := s.gdb.WithContext(ctx).Create(&rec).Error; err != nil {
		return "", err
	}

	u, err := url.Parse(authURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	if rec.RedirectURI != "" {
		q.Set("redirect_uri", rec.RedirectURI)
	}
	if scopes != "" {
		q.Set("scope", scopes)
	}
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	if resourceURL != "" {
		q.Set("resource", resourceURL)
	}
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (s *AppStore) CompleteOAuthCallback(ctx context.Context, state, code string) (AppConnection, string, error) {
	res, err := s.CompleteOAuthCallbackResult(ctx, state, code)
	return res.Connection, res.ReturnOrigin, err
}

func (s *AppStore) CompleteOAuthCallbackResult(ctx context.Context, state, code string) (OAuthCallbackResult, error) {
	cleanState := strings.TrimSpace(state)
	if cleanState == "" {
		return OAuthCallbackResult{}, errors.New("OAuth state invalid or expired")
	}
	var consumed []controldb.OAuthStateTicketRecord
	res := s.gdb.WithContext(ctx).
		Clauses(clause.Returning{}).
		Where("state = ?", cleanState).
		Delete(&consumed)
	if res.Error != nil || len(consumed) == 0 || time.Now().UnixMilli() > consumed[0].ExpiresAtMs {
		return OAuthCallbackResult{}, errors.New("OAuth state invalid or expired")
	}
	tkt := consumed[0]
	caller := auth.Principal{UserID: tkt.UserID}
	out := OAuthCallbackResult{
		Caller:       caller,
		ReturnOrigin: tkt.ReturnOrigin,
		BotID:        tkt.BotID,
	}
	if strings.TrimSpace(code) == "" {
		return out, errors.New("missing authorization code")
	}
	clientSecret := ""
	if tkt.ClientSecretCipher != "" {
		sec, err := s.vault.Decrypt(tkt.ClientSecretCipher)
		if err != nil {
			return out, err
		}
		clientSecret = sec
	}
	codeVerifier := ""
	if tkt.CodeVerifierCipher != "" {
		ver, err := s.vault.Decrypt(tkt.CodeVerifierCipher)
		if err != nil {
			return out, err
		}
		codeVerifier = ver
	}
	app, err := s.GetCatalogApp(ctx, tkt.AppSlug)
	if err != nil {
		return out, err
	}

	tokenURL := strings.TrimSpace(tkt.TokenURL)
	if tokenURL == "" {
		_, tokenURL = resolveCatalogOAuthEndpoints(app, tkt.EndpointURL)
	}
	if tokenURL == "" {
		return out, errors.New("missing OAuth token endpoint")
	}
	validTokenURL, err := ssrf.ValidateExternalEndpoint(tokenURL, s.allowPrivateForEndpoint(app.Kind, tokenURL))
	if err != nil {
		return out, err
	}
	tokenBody := strings.TrimSpace(tkt.TokenBody)
	if tokenBody == "" {
		tokenBody = strings.TrimSpace(app.OAuthTokenBody)
	}
	if tokenBody == "" {
		tokenBody = "form"
	}

	var req *http.Request
	if strings.EqualFold(tokenBody, "json") {
		payload := map[string]string{
			"grant_type":   "authorization_code",
			"client_id":    tkt.ClientID,
			"code":         code,
			"redirect_uri": tkt.RedirectURI,
		}
		if clientSecret != "" {
			payload["client_secret"] = clientSecret
		}
		if codeVerifier != "" {
			payload["code_verifier"] = codeVerifier
		}
		if tkt.ResourceURL != "" {
			payload["resource"] = tkt.ResourceURL
		}
		raw, _ := json.Marshal(payload)
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, validTokenURL, bytes.NewReader(raw))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{
			"grant_type":   {"authorization_code"},
			"client_id":    {tkt.ClientID},
			"code":         {code},
			"redirect_uri": {tkt.RedirectURI},
		}
		if clientSecret != "" {
			form.Set("client_secret", clientSecret)
		}
		if codeVerifier != "" {
			form.Set("code_verifier", codeVerifier)
		}
		if tkt.ResourceURL != "" {
			form.Set("resource", tkt.ResourceURL)
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, validTokenURL, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return out, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()

	tok, perr := parseOAuthTokenResponse(resp)
	if perr != nil {
		return out, perr
	}
	if tok.AccessToken == "" {
		if tok.ErrorMsg != "" {
			return out, errors.New(tok.ErrorMsg)
		}
		return out, fmt.Errorf("OAuth token endpoint did not return access_token (HTTP %d)", resp.StatusCode)
	}

	var expiresAtMs int64
	if tok.ExpiresInSec > 0 {
		expiresAtMs = time.Now().UnixMilli() + tok.ExpiresInSec*1000
	}
	conn, err := s.saveCatalogConnectionWithOAuth(ctx, caller, app, oauthTokenBundle{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		ExpiresAtMs:  expiresAtMs,
		TokenURL:     validTokenURL,
		TokenBody:    tokenBody,
		ClientID:     tkt.ClientID,
		ClientSecret: clientSecret,
	}, tkt.EndpointURL)
	if err != nil {
		return out, err
	}
	out.Connection = conn
	return out, nil
}

// --- Generic RFC 8628 OAuth 2.0 Device Authorization Flow (driven by catalog `device_flow`) ---

func deviceUserKey(caller auth.Principal, slug string) string {
	return caller.UserID + "|" + strings.ToLower(slug)
}

func applyDeviceFlowBaseOverride(rawURL, baseOverride string) string {
	baseOverride = strings.TrimRight(strings.TrimSpace(baseOverride), "/")
	if baseOverride == "" {
		return strings.TrimSpace(rawURL)
	}
	orig, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return strings.TrimSpace(rawURL)
	}
	base, err := url.Parse(baseOverride)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return strings.TrimSpace(rawURL)
	}
	orig.Scheme = base.Scheme
	orig.Host = base.Host
	if base.Path != "" && base.Path != "/" {
		orig.Path = strings.TrimRight(base.Path, "/") + orig.Path
	}
	return orig.String()
}

// StartDeviceFlow starts an RFC 8628 OAuth 2.0 Device Authorization Grant for any catalog app
// that declares `device_flow` (`device_code_url` and `token_url`).
func (s *AppStore) StartDeviceFlow(ctx context.Context, caller auth.Principal, slug, userClientID string) (DeviceFlowStatus, error) {
	targetSlug := strings.ToLower(strings.TrimSpace(slug))
	if targetSlug == "" {
		return DeviceFlowStatus{}, ValidationError{Msg: "请指定要使用设备码登录的应用标识（slug）"}
	}
	cat, err := s.GetCatalogApp(ctx, targetSlug)
	if err != nil {
		return DeviceFlowStatus{}, err
	}
	if !hasDeviceFlow(cat) {
		return DeviceFlowStatus{}, ValidationError{Msg: fmt.Sprintf("应用「%s」未配置设备码登录（device_flow）", cat.Title)}
	}
	clientID := strings.TrimSpace(userClientID)
	if clientID == "" {
		clientID = strings.TrimSpace(cat.OAuthClientID)
	}
	if clientID == "" {
		clientID = s.lookupSharedDeviceClientID(ctx, cat.DeviceFlow.DeviceCodeURL)
	}
	if clientID == "" {
		return DeviceFlowStatus{}, ValidationError{Msg: fmt.Sprintf("请先在管理后台为「%s」配置 OAuth Client ID 后再发起设备码登录（或直接粘贴个人访问令牌）", cat.Title)}
	}

	s.oauth.mu.Lock()
	baseOverride := s.oauth.deviceFlowBaseURL
	s.oauth.mu.Unlock()
	deviceCodeURL := applyDeviceFlowBaseOverride(cat.DeviceFlow.DeviceCodeURL, baseOverride)
	tokenURL := applyDeviceFlowBaseOverride(cat.DeviceFlow.TokenURL, baseOverride)
	allowPrivate := s.allowPrivate || baseOverride != ""
	if _, verr := ssrf.ValidateExternalEndpoint(deviceCodeURL, allowPrivate); verr != nil {
		return DeviceFlowStatus{}, ValidationError{Msg: "设备码接口地址不合法：" + verr.Error()}
	}
	if _, verr := ssrf.ValidateExternalEndpoint(tokenURL, allowPrivate); verr != nil {
		return DeviceFlowStatus{}, ValidationError{Msg: "设备码令牌接口地址不合法：" + verr.Error()}
	}

	scopes := strings.TrimSpace(cat.OAuthScopes)
	if scopes == "" {
		scopes = strings.TrimSpace(cat.DeviceFlow.Scope)
	}
	form := url.Values{
		"client_id": {clientID},
	}
	if scopes != "" {
		form.Set("scope", scopes)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, deviceCodeURL, strings.NewReader(form.Encode()))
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
		return DeviceFlowStatus{}, fmt.Errorf("device code request failed (HTTP %d)", resp.StatusCode)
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
	appSlug := strings.ToLower(cat.Slug)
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

	go s.pollDeviceToken(pollCtx, caller, appSlug, tokenURL, clientID, dc.DeviceCode, time.Duration(dc.Interval)*time.Second, runID, cancel)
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

func (s *AppStore) pollDeviceToken(ctx context.Context, caller auth.Principal, appSlug, tokenURL, clientID, deviceCode string, interval time.Duration, runID string, cancel context.CancelFunc) {
	defer func() {
		cancel()
		key := deviceUserKey(caller, appSlug)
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
	if strings.HasPrefix(tokenURL, "http://127.0.0.1") || strings.HasPrefix(tokenURL, "http://localhost") {
		interval = 40 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.updateDeviceFlowStatus(context.Background(), caller, appSlug, runID, "error", "", "设备码已过期或已取消")
			return
		case <-ticker.C:
			if !s.deviceFlowPendingForRun(ctx, caller, appSlug, runID) {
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
				AccessToken  string          `json:"access_token"`
				RefreshToken string          `json:"refresh_token"`
				ExpiresIn    json.RawMessage `json:"expires_in"`
				Error        string          `json:"error"`
			}
			_ = json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&tr)
			resp.Body.Close()

			switch {
			case tr.AccessToken != "":
				bg := context.Background()
				if !s.deviceFlowPendingForRun(bg, caller, appSlug, runID) {
					return
				}
				catApp, gerr := s.GetCatalogApp(bg, appSlug)
				var conn AppConnection
				var cerr error
				if gerr != nil {
					cerr = gerr
				} else {
					var expiresAtMs int64
					if sec := parseFlexibleInt64(tr.ExpiresIn); sec > 0 {
						expiresAtMs = time.Now().UnixMilli() + sec*1000
					}
					conn, cerr = s.saveCatalogConnectionWithOAuth(bg, caller, catApp, oauthTokenBundle{
						AccessToken:  tr.AccessToken,
						RefreshToken: tr.RefreshToken,
						ExpiresAtMs:  expiresAtMs,
						TokenURL:     tokenURL,
						TokenBody:    "form",
						ClientID:     clientID,
					}, "")
				}
				if cerr != nil {
					s.updateDeviceFlowStatus(bg, caller, appSlug, runID, "error", "", cerr.Error())
				} else {
					s.updateDeviceFlowStatus(bg, caller, appSlug, runID, "done", conn.ConnectionID, "")
				}
				return
			case tr.Error == "authorization_pending":
				continue
			case tr.Error == "slow_down":
				ticker.Reset(interval + 5*time.Second)
			case tr.Error != "":
				s.updateDeviceFlowStatus(context.Background(), caller, appSlug, runID, "error", "", tr.Error)
				return
			}
		}
	}
}

func (s *AppStore) GetDeviceFlowStatus(caller auth.Principal, slug string) DeviceFlowStatus {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" {
		return DeviceFlowStatus{State: "none"}
	}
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
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" {
		return
	}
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
