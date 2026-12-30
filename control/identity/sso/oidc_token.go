package sso

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
)

type tokenEndpointResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
}

func (p *OIDCProvider) exchangeCode(ctx context.Context, doc oidcDiscoveryDoc, code, redirectURI, codeVerifier string) (tokenEndpointResponse, error) {
	style := p.resolveTokenAuthStyle(doc)
	resp, statusCode, rawBody, err := p.doTokenExchangeRequest(ctx, doc.TokenEndpoint, code, redirectURI, codeVerifier, style)
	if err == nil {
		return resp, nil
	}
	// In auto mode with a non-empty ClientSecret, if Basic Auth fails with 400/401 client auth error,
	// transparently retry once with `client_secret_post` and cache the working style.
	if p.isAutoTokenAuth() && p.cfg.ClientSecret != "" && style == "basic" && (statusCode == http.StatusUnauthorized || statusCode == http.StatusBadRequest) && looksLikeClientAuthError(rawBody) {
		resp2, _, _, err2 := p.doTokenExchangeRequest(ctx, doc.TokenEndpoint, code, redirectURI, codeVerifier, "post")
		if err2 == nil {
			p.mu.Lock()
			p.detectedPostAuth = true
			p.mu.Unlock()
			return resp2, nil
		}
	}
	return tokenEndpointResponse{}, err
}

func (p *OIDCProvider) isAutoTokenAuth() bool {
	m := strings.ToLower(strings.TrimSpace(p.cfg.TokenAuthMethod))
	return m == "" || m == "auto"
}

func (p *OIDCProvider) resolveTokenAuthStyle(doc oidcDiscoveryDoc) string {
	if p.cfg.ClientSecret == "" {
		return "none"
	}
	switch strings.ToLower(strings.TrimSpace(p.cfg.TokenAuthMethod)) {
	case "basic", "client_secret_basic":
		return "basic"
	case "post", "client_secret_post":
		return "post"
	case "none":
		return "none"
	}
	p.mu.Lock()
	preferPost := p.detectedPostAuth
	p.mu.Unlock()
	if preferPost {
		return "post"
	}
	if len(doc.TokenEndpointAuthMethodsSupported) > 0 {
		supportsBasic := false
		supportsPost := false
		for _, m := range doc.TokenEndpointAuthMethodsSupported {
			switch strings.ToLower(strings.TrimSpace(m)) {
			case "client_secret_basic":
				supportsBasic = true
			case "client_secret_post":
				supportsPost = true
			}
		}
		if supportsPost && !supportsBasic {
			return "post"
		}
	}
	return "basic"
}

func looksLikeClientAuthError(rawBody string) bool {
	lower := strings.ToLower(rawBody)
	if strings.TrimSpace(lower) == "" {
		return true
	}
	return strings.Contains(lower, "invalid_client") ||
		strings.Contains(lower, "unauthorized_client") ||
		strings.Contains(lower, "client_secret") ||
		strings.Contains(lower, "client authentication")
}

func (p *OIDCProvider) tokenExchangeFields(code, redirectURI, codeVerifier, authStyle string) map[string]string {
	fields := map[string]string{
		"grant_type": "authorization_code",
		"code":       code,
	}
	if redirectURI != "" {
		fields["redirect_uri"] = redirectURI
	}
	if codeVerifier != "" {
		fields["code_verifier"] = codeVerifier
	}
	switch authStyle {
	case "basic":
		// Per RFC 6749 §2.3.1, send credentials via HTTP Basic header and do not duplicate client_secret in body.
	case "post":
		fields["client_id"] = p.cfg.ClientID
		if p.cfg.ClientSecret != "" {
			fields["client_secret"] = p.cfg.ClientSecret
		}
	default:
		fields["client_id"] = p.cfg.ClientID
	}
	return fields
}

func (p *OIDCProvider) doTokenExchangeRequest(ctx context.Context, tokenEndpoint, code, redirectURI, codeVerifier, authStyle string) (tokenEndpointResponse, int, string, error) {
	fields := p.tokenExchangeFields(code, redirectURI, codeVerifier, authStyle)
	var bodyReader io.Reader
	contentType := "application/x-www-form-urlencoded"
	if strings.EqualFold(strings.TrimSpace(p.cfg.TokenBodyFormat), "json") {
		rawJSON, err := json.Marshal(fields)
		if err != nil {
			return tokenEndpointResponse{}, 0, "", err
		}
		bodyReader = strings.NewReader(string(rawJSON))
		contentType = "application/json"
	} else {
		form := url.Values{}
		for k, v := range fields {
			form.Set(k, v)
		}
		bodyReader = strings.NewReader(form.Encode())
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, bodyReader)
	if err != nil {
		return tokenEndpointResponse{}, 0, "", err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	if authStyle == "basic" {
		req.SetBasicAuth(p.cfg.ClientID, p.cfg.ClientSecret)
	}

	resp, err := p.hc.Do(req)
	if err != nil {
		return tokenEndpointResponse{}, 0, "", fmt.Errorf("oidc token exchange failed: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return tokenEndpointResponse{}, resp.StatusCode, "", fmt.Errorf("read oidc token response: %w", err)
	}
	rawBody := strings.TrimSpace(string(bodyBytes))
	if resp.StatusCode != http.StatusOK {
		return tokenEndpointResponse{}, resp.StatusCode, rawBody, fmt.Errorf("%w: token endpoint returned %d", auth.ErrUnauthorized, resp.StatusCode)
	}

	tokResp, parsed := parseTokenEndpointBody(bodyBytes, rawBody)
	if !parsed {
		return tokenEndpointResponse{}, resp.StatusCode, rawBody, fmt.Errorf("%w: malformed OIDC token response", auth.ErrUnauthorized)
	}
	return tokResp, resp.StatusCode, rawBody, nil
}

// parseTokenEndpointBody parses standard RFC 6749 JSON, form-encoded responses,
// and enterprise envelope wrappers (`{"code":0,"data":{"access_token":...}}` or camelCase).
func parseTokenEndpointBody(bodyBytes []byte, rawBody string) (tokenEndpointResponse, bool) {
	var tokResp tokenEndpointResponse
	jsonErr := json.Unmarshal(bodyBytes, &tokResp)
	if jsonErr == nil && (tokResp.IDToken != "" || tokResp.AccessToken != "") {
		return tokResp, true
	}
	// Try nested enterprise JSON envelope (`data` / `result`) or camelCase keys.
	var rawMap map[string]any
	if err := json.Unmarshal(bodyBytes, &rawMap); err == nil && rawMap != nil {
		extractFrom := func(m map[string]any) (tokenEndpointResponse, bool) {
			out := tokenEndpointResponse{
				AccessToken: firstStringClaim(m, "access_token", "accessToken", "token"),
				IDToken:     firstStringClaim(m, "id_token", "idToken"),
				TokenType:   firstStringClaim(m, "token_type", "tokenType"),
			}
			return out, out.AccessToken != "" || out.IDToken != ""
		}
		if out, ok := extractFrom(rawMap); ok {
			return out, true
		}
		for _, wrapper := range []string{"data", "result"} {
			if sub, ok := rawMap[wrapper].(map[string]any); ok {
				if out, found := extractFrom(sub); found {
					return out, true
				}
			}
		}
		if jsonErr == nil {
			return tokResp, true
		}
	}
	if vals, qErr := url.ParseQuery(rawBody); qErr == nil && (vals.Get("access_token") != "" || vals.Get("id_token") != "") {
		tokResp.AccessToken = vals.Get("access_token")
		tokResp.IDToken = vals.Get("id_token")
		tokResp.TokenType = vals.Get("token_type")
		return tokResp, true
	}
	return tokenEndpointResponse{}, false
}

func (p *OIDCProvider) needsUserinfoEnrichment(claims map[string]any) bool {
	if p.cfg.UserClaim != "" && firstStringClaim(claims, p.cfg.UserClaim) == "" {
		return true
	}
	if firstStringClaim(claims, "preferred_username", "email") == "" {
		return true
	}
	if firstStringClaim(claims, "email") == "" || firstStringClaim(claims, "name") == "" {
		return true
	}
	return false
}

func (p *OIDCProvider) fetchUserInfo(ctx context.Context, userinfoURL, accessToken string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(accessToken))
	req.Header.Set("Accept", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc userinfo request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: userinfo endpoint returned %d", auth.ErrUnauthorized, resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return nil, fmt.Errorf("%w: invalid userinfo response", auth.ErrUnauthorized)
	}
	return unwrapEnterpriseClaims(claims), nil
}

// unwrapEnterpriseClaims promotes fields from a common enterprise API wrapper
// (`{"code":0,"data":{...}}` or `{"result":{...}}`) while keeping original keys
// intact so dotted paths like `data.empNo` continue to work.
func unwrapEnterpriseClaims(claims map[string]any) map[string]any {
	if claims == nil {
		return nil
	}
	for _, key := range []string{"data", "result", "user"} {
		if sub, ok := claims[key].(map[string]any); ok {
			for k, v := range sub {
				if _, exists := claims[k]; !exists {
					claims[k] = v
				}
			}
		}
	}
	return claims
}
