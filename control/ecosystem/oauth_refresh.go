package ecosystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
)

const oauthRefreshSkew = 5 * time.Minute

var errNoRefreshToken = errors.New("connection has no stored oauth refresh token")

type parsedOAuthToken struct {
	AccessToken  string
	RefreshToken string
	ExpiresInSec int64
	TokenType    string
	ErrorMsg     string
}

type oauthTokenBundle struct {
	AccessToken  string
	RefreshToken string
	ExpiresAtMs  int64
	TokenURL     string
	TokenBody    string
	ClientID     string
	ClientSecret string
}

func parseFlexibleInt64(raw json.RawMessage) int64 {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0
	}
	if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return n
	}
	if f, err := strconv.ParseFloat(trimmed, 64); err == nil {
		return int64(f)
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			return n
		}
	}
	return 0
}

// parseOAuthTokenResponse parses OAuth 2.0 / 2.1 JSON responses, Feishu nested `data` envelopes,
// and urlencoded fallback responses (e.g. classic GitHub OAuth).
func parseOAuthTokenResponse(resp *http.Response) (parsedOAuthToken, error) {
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthMetaBodyBytes))
	if err != nil {
		return parsedOAuthToken{}, err
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		vals, perr := url.ParseQuery(string(bodyBytes))
		if perr != nil {
			return parsedOAuthToken{}, perr
		}
		var exp int64
		if rawExp := strings.TrimSpace(vals.Get("expires_in")); rawExp != "" {
			exp, _ = strconv.ParseInt(rawExp, 10, 64)
		}
		errMsg := strings.TrimSpace(vals.Get("error_description"))
		if errMsg == "" {
			errMsg = strings.TrimSpace(vals.Get("error"))
		}
		return parsedOAuthToken{
			AccessToken:  strings.TrimSpace(vals.Get("access_token")),
			RefreshToken: strings.TrimSpace(vals.Get("refresh_token")),
			ExpiresInSec: exp,
			TokenType:    strings.TrimSpace(vals.Get("token_type")),
			ErrorMsg:     errMsg,
		}, nil
	}

	var payload struct {
		AccessToken      string          `json:"access_token"`
		RefreshToken     string          `json:"refresh_token"`
		ExpiresIn        json.RawMessage `json:"expires_in"`
		TokenType        string          `json:"token_type"`
		Error            string          `json:"error"`
		ErrorDescription string          `json:"error_description"`
		Msg              string          `json:"msg"`
		Data             struct {
			AccessToken  string          `json:"access_token"`
			RefreshToken string          `json:"refresh_token"`
			ExpiresIn    json.RawMessage `json:"expires_in"`
			TokenType    string          `json:"token_type"`
		} `json:"data"`
	}
	if err := json.Unmarshal(bodyBytes, &payload); err != nil {
		return parsedOAuthToken{}, err
	}
	out := parsedOAuthToken{
		AccessToken:  strings.TrimSpace(payload.AccessToken),
		RefreshToken: strings.TrimSpace(payload.RefreshToken),
		ExpiresInSec: parseFlexibleInt64(payload.ExpiresIn),
		TokenType:    strings.TrimSpace(payload.TokenType),
	}
	if out.AccessToken == "" {
		out.AccessToken = strings.TrimSpace(payload.Data.AccessToken)
	}
	if out.RefreshToken == "" {
		out.RefreshToken = strings.TrimSpace(payload.Data.RefreshToken)
	}
	if out.ExpiresInSec <= 0 {
		out.ExpiresInSec = parseFlexibleInt64(payload.Data.ExpiresIn)
	}
	if out.TokenType == "" {
		out.TokenType = strings.TrimSpace(payload.Data.TokenType)
	}
	for _, cand := range []string{payload.ErrorDescription, payload.Error, payload.Msg} {
		if strings.TrimSpace(cand) != "" {
			out.ErrorMsg = strings.TrimSpace(cand)
			break
		}
	}
	return out, nil
}

func canRefreshOAuth(c AppConnection) bool {
	return c.refreshTokenCipher != "" && strings.TrimSpace(c.oauthTokenURL) != ""
}

func shouldProactivelyRefresh(c AppConnection, nowMs int64) bool {
	if !canRefreshOAuth(c) || c.tokenExpiresAtMs <= 0 {
		return false
	}
	return nowMs >= c.tokenExpiresAtMs-int64(oauthRefreshSkew/time.Millisecond)
}

func (s *AppStore) refreshLockFor(connID string) *sync.Mutex {
	s.oauth.mu.Lock()
	defer s.oauth.mu.Unlock()
	if s.oauth.refreshLocks == nil {
		s.oauth.refreshLocks = make(map[string]*sync.Mutex)
	}
	mu, ok := s.oauth.refreshLocks[connID]
	if !ok {
		mu = &sync.Mutex{}
		s.oauth.refreshLocks[connID] = mu
	}
	return mu
}

func (s *AppStore) markConnectionExpired(ctx context.Context, connID string) {
	if strings.TrimSpace(connID) == "" {
		return
	}
	_ = s.gdb.WithContext(ctx).
		Model(&controldb.AppConnectionRecord{}).
		Where("connection_id = ?", connID).
		Updates(map[string]any{
			"status":        "expired",
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error
}

// refreshConnectionToken exchanges the persisted encrypted refresh_token for a new access_token
// using per-connection single-flight locking plus SQL optimistic re-check (safe across replicas).
func (s *AppStore) refreshConnectionToken(ctx context.Context, caller auth.Principal, stale AppConnection, force bool) (AppConnection, string, error) {
	if !canRefreshOAuth(stale) {
		return AppConnection{}, "", errNoRefreshToken
	}
	lock := s.refreshLockFor(stale.ConnectionID)
	lock.Lock()
	defer lock.Unlock()

	latest, err := s.GetConnection(ctx, caller, stale.ConnectionID)
	if err != nil {
		return AppConnection{}, "", err
	}
	// If another goroutine or another replica already rotated the access token, reuse it directly.
	if latest.secretCipher != "" && latest.secretCipher != stale.secretCipher {
		plain, derr := s.vault.Decrypt(latest.secretCipher)
		if derr == nil {
			return latest, plain, nil
		}
	}
	if !force && !shouldProactivelyRefresh(latest, time.Now().UnixMilli()) && latest.secretCipher != "" {
		plain, derr := s.vault.Decrypt(latest.secretCipher)
		if derr == nil {
			return latest, plain, nil
		}
	}
	if !canRefreshOAuth(latest) {
		return AppConnection{}, "", errNoRefreshToken
	}

	refreshToken, err := s.vault.Decrypt(latest.refreshTokenCipher)
	if err != nil {
		return AppConnection{}, "", err
	}
	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" {
		return AppConnection{}, "", errNoRefreshToken
	}
	clientSecret := ""
	if latest.oauthClientSecretCipher != "" {
		sec, derr := s.vault.Decrypt(latest.oauthClientSecretCipher)
		if derr != nil {
			return AppConnection{}, "", derr
		}
		clientSecret = strings.TrimSpace(sec)
	}

	tokenURL, err := ssrf.ValidateExternalEndpoint(latest.oauthTokenURL, s.allowPrivateForEndpoint(latest.Kind, latest.oauthTokenURL))
	if err != nil {
		return AppConnection{}, "", err
	}

	var req *http.Request
	if strings.EqualFold(strings.TrimSpace(latest.oauthTokenBody), "json") {
		payload := map[string]string{
			"grant_type":    "refresh_token",
			"refresh_token": refreshToken,
		}
		if latest.oauthClientID != "" {
			payload["client_id"] = latest.oauthClientID
		}
		if clientSecret != "" {
			payload["client_secret"] = clientSecret
		}
		raw, _ := json.Marshal(payload)
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(raw))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {refreshToken},
		}
		if latest.oauthClientID != "" {
			form.Set("client_id", latest.oauthClientID)
		}
		if clientSecret != "" {
			form.Set("client_secret", clientSecret)
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return AppConnection{}, "", err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return AppConnection{}, "", err
	}
	defer resp.Body.Close()

	tok, perr := parseOAuthTokenResponse(resp)
	if perr != nil {
		return AppConnection{}, "", perr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tok.AccessToken == "" {
		msg := tok.ErrorMsg
		if msg == "" {
			msg = fmt.Sprintf("OAuth token refresh failed (HTTP %d)", resp.StatusCode)
		}
		return AppConnection{}, "", errors.New(msg)
	}

	accessCipher, err := s.vault.Encrypt(tok.AccessToken)
	if err != nil {
		return AppConnection{}, "", err
	}
	refreshCipher := latest.refreshTokenCipher
	if tok.RefreshToken != "" {
		encRefresh, eerr := s.vault.Encrypt(tok.RefreshToken)
		if eerr != nil {
			return AppConnection{}, "", eerr
		}
		refreshCipher = encRefresh
	}
	nowMs := time.Now().UnixMilli()
	expiresAtMs := int64(0)
	if tok.ExpiresInSec > 0 {
		expiresAtMs = nowMs + tok.ExpiresInSec*1000
	}
	mask := vault.MaskSecret(tok.AccessToken)

	if err := s.gdb.WithContext(ctx).
		Model(&controldb.AppConnectionRecord{}).
		Where("connection_id = ? AND user_id = ?", latest.ConnectionID, caller.UserID).
		Updates(map[string]any{
			"secret_cipher":        accessCipher,
			"secret_mask":          mask,
			"refresh_token_cipher": refreshCipher,
			"token_expires_at_ms":  expiresAtMs,
			"status":               "ok",
			"updated_at_ms":        nowMs,
		}).Error; err != nil {
		return AppConnection{}, "", err
	}
	s.invalidateSession(latest.ConnectionID)

	latest.secretCipher = accessCipher
	latest.HasSecret = true
	latest.SecretMask = mask
	latest.refreshTokenCipher = refreshCipher
	latest.tokenExpiresAtMs = expiresAtMs
	latest.Status = "ok"
	latest.UpdatedAtMs = nowMs

	slog.InfoContext(ctx, "oauth connection token refreshed",
		"connection_id", latest.ConnectionID,
		"server_slug", latest.Slug,
		"expires_at_ms", expiresAtMs,
	)
	return latest, tok.AccessToken, nil
}
