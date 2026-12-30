package ecosystem

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	mcpOAuthDiscoveryTimeout = 12 * time.Second
	maxOAuthMetaBodyBytes    = 256 << 10
)

// MCPOAuthDiscovery holds the RFC 9728 + RFC 8414 endpoints discovered for a Streamable HTTP MCP server.
type MCPOAuthDiscovery struct {
	ResourceURL             string
	AuthorizationEndpoint   string
	TokenEndpoint           string
	RegistrationEndpoint    string
	Scopes                  string
	TokenEndpointAuthMethod string
}

type protectedResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

type authServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint"`
	ScopesSupported                   []string `json:"scopes_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

// generatePKCE produces a cryptographically random RFC 7636 S256 verifier/challenge pair.
func generatePKCE() (verifier, challenge string, err error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

// parseWWWAuthenticateParams extracts key=value parameters (such as resource_metadata and scope)
// from an HTTP WWW-Authenticate header (RFC 9728 §5.1 / RFC 6750).
func parseWWWAuthenticateParams(header string) map[string]string {
	out := make(map[string]string)
	s := strings.TrimSpace(header)
	if s == "" {
		return out
	}
	// Strip leading scheme token (e.g. "Bearer ") if present before key=value pairs.
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			break
		}
		keyStart := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' && s[i] != '\t' && s[i] != ',' {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			// Auth scheme word like "Bearer"; advance past it.
			continue
		}
		key := strings.ToLower(strings.TrimSpace(s[keyStart:i]))
		i++ // skip '='
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		var val string
		if i < len(s) && s[i] == '"' {
			i++ // skip opening quote
			var sb strings.Builder
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				sb.WriteByte(s[i])
				i++
			}
			if i < len(s) && s[i] == '"' {
				i++
			}
			val = sb.String()
		} else {
			valStart := i
			for i < len(s) && s[i] != ',' && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			val = strings.TrimSpace(s[valStart:i])
		}
		if key != "" && val != "" {
			if _, exists := out[key]; !exists {
				out[key] = val
			}
		}
	}
	return out
}

func wellKnownCandidates(rawURL, wellKnownName string, includeSuffix bool) []string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}
	origin := u.Scheme + "://" + u.Host
	cleanPath := strings.TrimRight(u.Path, "/")
	var candidates []string
	add := func(cand string) {
		for _, prev := range candidates {
			if prev == cand {
				return
			}
		}
		candidates = append(candidates, cand)
	}
	if cleanPath != "" && cleanPath != "/" {
		add(origin + "/.well-known/" + wellKnownName + cleanPath)
	}
	add(origin + "/.well-known/" + wellKnownName)
	if includeSuffix && cleanPath != "" && cleanPath != "/" {
		add(origin + cleanPath + "/.well-known/" + wellKnownName)
	}
	return candidates
}

func (s *AppStore) fetchOAuthMetadataJSON(ctx context.Context, targetURL string, allowPrivate bool, dst any) error {
	validURL, err := ssrf.ValidateExternalEndpoint(targetURL, allowPrivate)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, validURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxOAuthMetaBodyBytes)).Decode(dst)
}

func (s *AppStore) probeMCPWWWAuthenticate(ctx context.Context, validEndpoint string) (resourceMetaURL, scopeHint string) {
	body := []byte(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"` + mcpProtocolVersion + `","capabilities":{},"clientInfo":{"name":"vbot-controld","version":"0.4.0"}}}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, validEndpoint, bytes.NewReader(body))
	if err != nil {
		return "", ""
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	for _, hdr := range resp.Header.Values("Www-Authenticate") {
		params := parseWWWAuthenticateParams(hdr)
		if resourceMetaURL == "" && params["resource_metadata"] != "" {
			resourceMetaURL = params["resource_metadata"]
		}
		if scopeHint == "" && params["scope"] != "" {
			scopeHint = params["scope"]
		}
	}
	return resourceMetaURL, scopeHint
}

// DiscoverMCPOAuth runs MCP Authorization Spec discovery (RFC 9728 Protected Resource Metadata
// followed by RFC 8414 / OIDC Authorization Server Metadata) against a remote MCP endpoint.
func (s *AppStore) DiscoverMCPOAuth(ctx context.Context, endpointURL string) (MCPOAuthDiscovery, error) {
	allowPrivate := s.allowPrivateForEndpoint(ConnKindMCPHTTP, endpointURL)
	validEndpoint, err := ssrf.ValidateExternalEndpoint(endpointURL, allowPrivate)
	if err != nil {
		return MCPOAuthDiscovery{}, ValidationError{Msg: "MCP 服务地址不合法：" + err.Error()}
	}

	discCtx, cancel := context.WithTimeout(ctx, mcpOAuthDiscoveryTimeout)
	defer cancel()

	// Step 1: Probe endpoint for 401 WWW-Authenticate resource_metadata & scope hints.
	hintMetaURL, scopeHint := s.probeMCPWWWAuthenticate(discCtx, validEndpoint)

	// Step 2: Fetch RFC 9728 Protected Resource Metadata.
	var prmCandidates []string
	if hintMetaURL != "" {
		prmCandidates = append(prmCandidates, hintMetaURL)
	}
	prmCandidates = append(prmCandidates, wellKnownCandidates(validEndpoint, "oauth-protected-resource", false)...)

	var prm protectedResourceMetadata
	foundPRM := false
	for _, cand := range prmCandidates {
		var tmp protectedResourceMetadata
		if ferr := s.fetchOAuthMetadataJSON(discCtx, cand, allowPrivate, &tmp); ferr == nil &&
			(len(tmp.AuthorizationServers) > 0 || strings.TrimSpace(tmp.Resource) != "") {
			prm = tmp
			foundPRM = true
			break
		}
	}

	resourceURL := strings.TrimSpace(prm.Resource)
	if resourceURL == "" {
		resourceURL = validEndpoint
	}

	authServerURL := ""
	if foundPRM && len(prm.AuthorizationServers) > 0 {
		for _, cand := range prm.AuthorizationServers {
			if strings.TrimSpace(cand) != "" {
				authServerURL = strings.TrimSpace(cand)
				break
			}
		}
	}
	if authServerURL == "" {
		if parsed, perr := url.Parse(validEndpoint); perr == nil && parsed.Scheme != "" && parsed.Host != "" {
			authServerURL = parsed.Scheme + "://" + parsed.Host
		}
	}

	// Step 3: Fetch RFC 8414 Authorization Server Metadata (with OIDC discovery fallback).
	var asCandidates []string
	asCandidates = append(asCandidates, wellKnownCandidates(authServerURL, "oauth-authorization-server", false)...)
	asCandidates = append(asCandidates, wellKnownCandidates(authServerURL, "openid-configuration", true)...)

	var asMeta authServerMetadata
	foundAS := false
	for _, cand := range asCandidates {
		var tmp authServerMetadata
		if ferr := s.fetchOAuthMetadataJSON(discCtx, cand, allowPrivate, &tmp); ferr == nil &&
			strings.TrimSpace(tmp.AuthorizationEndpoint) != "" &&
			strings.TrimSpace(tmp.TokenEndpoint) != "" {
			asMeta = tmp
			foundAS = true
			break
		}
	}
	if !foundAS {
		return MCPOAuthDiscovery{}, ValidationError{Msg: "远端 MCP 服务未提供标准 OAuth 2.1 元数据（/.well-known/oauth-authorization-server），请展开高级选项使用访问令牌连接"}
	}

	authEndpoint, err := ssrf.ValidateExternalEndpoint(asMeta.AuthorizationEndpoint, allowPrivate)
	if err != nil {
		return MCPOAuthDiscovery{}, ValidationError{Msg: "发现的 OAuth 授权地址不合法：" + err.Error()}
	}
	tokenEndpoint, err := ssrf.ValidateExternalEndpoint(asMeta.TokenEndpoint, allowPrivate)
	if err != nil {
		return MCPOAuthDiscovery{}, ValidationError{Msg: "发现的 OAuth Token 地址不合法：" + err.Error()}
	}
	regEndpoint := ""
	if strings.TrimSpace(asMeta.RegistrationEndpoint) != "" {
		validReg, rerr := ssrf.ValidateExternalEndpoint(asMeta.RegistrationEndpoint, allowPrivate)
		if rerr != nil {
			return MCPOAuthDiscovery{}, ValidationError{Msg: "发现的 OAuth 动态注册地址不合法：" + rerr.Error()}
		}
		regEndpoint = validReg
	}

	scopes := strings.TrimSpace(scopeHint)
	if scopes == "" && len(prm.ScopesSupported) > 0 && len(prm.ScopesSupported) <= 12 {
		scopes = strings.Join(prm.ScopesSupported, " ")
	}

	tokenAuthMethod := "none"
	if len(asMeta.TokenEndpointAuthMethodsSupported) > 0 {
		supportsNone := false
		supportsPost := false
		for _, m := range asMeta.TokenEndpointAuthMethodsSupported {
			switch strings.ToLower(strings.TrimSpace(m)) {
			case "none":
				supportsNone = true
			case "client_secret_post":
				supportsPost = true
			}
		}
		if !supportsNone && supportsPost {
			tokenAuthMethod = "client_secret_post"
		}
	}

	return MCPOAuthDiscovery{
		ResourceURL:             resourceURL,
		AuthorizationEndpoint:   authEndpoint,
		TokenEndpoint:           tokenEndpoint,
		RegistrationEndpoint:    regEndpoint,
		Scopes:                  scopes,
		TokenEndpointAuthMethod: tokenAuthMethod,
	}, nil
}

// resolveMCPOAuthClient returns a cached or freshly dynamically registered (RFC 7591 DCR)
// OAuth client for (endpointURL, redirectURI), persisted in SQL across control-plane replicas.
func (s *AppStore) resolveMCPOAuthClient(ctx context.Context, endpointURL, redirectURI string, disc MCPOAuthDiscovery) (clientID, clientSecret string, err error) {
	normEndpoint := strings.TrimRight(strings.TrimSpace(endpointURL), "/")
	normRedirect := strings.TrimSpace(redirectURI)

	var cached controldb.OAuthDynamicClientRecord
	qerr := s.gdb.WithContext(ctx).
		Where("endpoint_url = ? AND redirect_uri = ?", normEndpoint, normRedirect).
		First(&cached).Error
	if qerr == nil &&
		cached.ClientID != "" &&
		cached.AuthorizationEndpoint == disc.AuthorizationEndpoint &&
		cached.TokenEndpoint == disc.TokenEndpoint {
		var sec string
		if cached.ClientSecretCipher != "" {
			plain, derr := s.vault.Decrypt(cached.ClientSecretCipher)
			if derr != nil {
				// Re-register if Vault key rotated and cached secret can no longer be decrypted.
				cached.ClientID = ""
			} else {
				sec = plain
			}
		}
		if cached.ClientID != "" {
			return cached.ClientID, sec, nil
		}
	} else if qerr != nil && !errors.Is(qerr, gorm.ErrRecordNotFound) {
		return "", "", qerr
	}

	if disc.RegistrationEndpoint == "" {
		return "", "", ValidationError{Msg: "远端 MCP 服务不支持动态客户端注册（DCR），请由管理员在后台配置 OAuth Client ID，或在高级选项中手动填写"}
	}
	if normRedirect == "" {
		return "", "", ValidationError{Msg: "无法确定 OAuth 回调地址（redirect_uri），请检查服务访问地址配置"}
	}

	regBody := map[string]any{
		"client_name":                "VBot",
		"redirect_uris":              []string{normRedirect},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": disc.TokenEndpointAuthMethod,
	}
	rawReq, err := json.Marshal(regBody)
	if err != nil {
		return "", "", err
	}
	regCtx, cancel := context.WithTimeout(ctx, mcpOAuthDiscoveryTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(regCtx, http.MethodPost, disc.RegistrationEndpoint, bytes.NewReader(rawReq))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("MCP OAuth 动态客户端注册失败：%w", err)
	}
	defer resp.Body.Close()

	var regResp struct {
		ClientID                string `json:"client_id"`
		ClientSecret            string `json:"client_secret"`
		TokenEndpointAuthMethod string `json:"token_endpoint_auth_method"`
		Error                   string `json:"error"`
		ErrorDescription        string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthMetaBodyBytes)).Decode(&regResp); err != nil {
		return "", "", fmt.Errorf("解析 MCP OAuth 动态注册响应失败：%w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || strings.TrimSpace(regResp.ClientID) == "" {
		msg := strings.TrimSpace(regResp.ErrorDescription)
		if msg == "" {
			msg = strings.TrimSpace(regResp.Error)
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return "", "", fmt.Errorf("MCP OAuth 动态客户端注册被拒绝：%s", msg)
	}

	clientID = strings.TrimSpace(regResp.ClientID)
	clientSecret = strings.TrimSpace(regResp.ClientSecret)
	secretCipher := ""
	if clientSecret != "" {
		enc, eerr := s.vault.Encrypt(clientSecret)
		if eerr != nil {
			return "", "", eerr
		}
		secretCipher = enc
	}
	authMethod := strings.TrimSpace(regResp.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = disc.TokenEndpointAuthMethod
	}

	rec := controldb.OAuthDynamicClientRecord{
		EndpointURL:             normEndpoint,
		RedirectURI:             normRedirect,
		ResourceURL:             disc.ResourceURL,
		AuthorizationEndpoint:   disc.AuthorizationEndpoint,
		TokenEndpoint:           disc.TokenEndpoint,
		RegistrationEndpoint:    disc.RegistrationEndpoint,
		ClientID:                clientID,
		ClientSecretCipher:      secretCipher,
		Scopes:                  disc.Scopes,
		TokenEndpointAuthMethod: authMethod,
		UpdatedAtMs:             time.Now().UnixMilli(),
	}
	if err := s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "endpoint_url"}, {Name: "redirect_uri"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"resource_url",
				"authorization_endpoint",
				"token_endpoint",
				"registration_endpoint",
				"client_id",
				"client_secret_cipher",
				"scopes",
				"token_endpoint_auth_method",
				"updated_at_ms",
			}),
		}).
		Create(&rec).Error; err != nil {
		return "", "", err
	}
	return clientID, clientSecret, nil
}
