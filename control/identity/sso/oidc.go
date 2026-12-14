package sso

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/curu-labs/vbot-controld/tenant"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type OIDCConfig struct {
	ProviderName       string
	IssuerURL          string
	ClientID           string
	ClientSecret       string
	RedirectURL        string
	AuthEndpoint       string
	TokenEndpoint      string
	UserinfoEndpoint   string
	JWKSURL            string
	TokenAuthMethod    string // ""/"auto" | "client_secret_basic"/"basic" | "client_secret_post"/"post" | "none"
	DefaultOrgID       string
	UserClaim          string // optional priority claim for UserID (e.g. "emp_id", "uid", "email", "sub")
	OrgClaim           string // optional priority claim for OrgID (e.g. "dept_id", "tenant_id")
	Scopes             []string
	AllowedOrigins     []string
	DisablePKCE        bool
	SkipIssuerCheck    bool
	CACertPath         string
	InsecureSkipVerify bool
	// StateSecret seeds the HMAC key for stateless cross-pod OIDC state. Callers
	// should pass the cluster-shared JWT secret so every pod derives the same key;
	// when empty it falls back to ClientSecret, then to a per-process random key.
	StateSecret string
	SessionTTL  time.Duration
	HTTPClient  *http.Client
}

// SSOProvider abstracts external browser/token SSO providers mounted on ControlPlane.
type SSOProvider interface {
	Enabled() bool
	ProviderName() string
	BeginAuthFlow(ctx context.Context, returnOrigin string) (redirectURL string, state string, err error)
	HandleCallback(ctx context.Context, state, code string) (prin tenant.Principal, signedJWT string, returnOrigin string, err error)
	VerifyExternalIDToken(ctx context.Context, rawIDToken string) (prin tenant.Principal, signedJWT string, err error)
}

type oidcDiscoveryDoc struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

type pendingAuthState struct {
	Nonce        string `json:"n"`
	CodeVerifier string `json:"v,omitempty"`
	ReturnOrigin string `json:"o"`
	RedirectURI  string `json:"r,omitempty"`
	ExpiresAtMs  int64  `json:"e"`
}

type jwkKey struct {
	Kty string   `json:"kty"`
	Kid string   `json:"kid"`
	Use string   `json:"use"`
	Alg string   `json:"alg"`
	Crv string   `json:"crv"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	X   string   `json:"x"`
	Y   string   `json:"y"`
	X5c []string `json:"x5c"`
}

type jwksDoc struct {
	Keys []jwkKey `json:"keys"`
}

type parsedJWKSet struct {
	rsaByKid map[string]*rsa.PublicKey
	ecByKid  map[string]*ecdsa.PublicKey
	firstRSA *rsa.PublicKey
	firstEC  *ecdsa.PublicKey
	total    int
}

// OIDCProvider implements OpenID Connect 1.0 & enterprise OAuth2/UserInfo login:
//   - Authorization Code flow with optional PKCE (S256)
//   - Stateless AES-256-GCM encrypted CSRF/PKCE state tickets safe across multi-Pod replicas,
//     paired with single-use nonce replay rejection (in-memory + SQLite/PostgreSQL store when attached)
//   - `client_secret_basic` (HTTP Basic) and `client_secret_post` token endpoint authentication with auto-detection
//   - RS256/384/512, PS256/384/512, ES256/384/512 (JWKS + x5c), and HS256/384/512 ID token verification
//   - Automatic `/userinfo` enrichment when ID tokens only carry `sub` or when OAuth2-style IdPs omit `id_token`
type OIDCProvider struct {
	cfg      OIDCConfig
	authn    *tenant.Authenticator
	hc       *http.Client
	stateKey [32]byte

	mu               sync.Mutex
	discovered       *oidcDiscoveryDoc
	consumed         map[string]time.Time
	jwks             parsedJWKSet
	jwksFetchedAt    time.Time
	detectedPostAuth bool

	dbMu       sync.RWMutex
	db         *sql.DB
	dbPostgres bool
}

func NewOIDCProvider(cfg OIDCConfig, authn *tenant.Authenticator) *OIDCProvider {
	if cfg.ProviderName == "" {
		cfg.ProviderName = "Enterprise SSO"
	}
	if cfg.DefaultOrgID == "" {
		cfg.DefaultOrgID = "org_enterprise"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 24 * time.Hour
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = buildOIDCHTTPClient(cfg.CACertPath, cfg.InsecureSkipVerify)
	}
	stateKey := deriveOIDCStateKey(cfg.StateSecret, cfg.ClientSecret)
	return &OIDCProvider{
		cfg:      cfg,
		authn:    authn,
		hc:       hc,
		stateKey: stateKey,
		consumed: make(map[string]time.Time),
	}
}

func buildOIDCHTTPClient(caCertPath string, insecureSkipVerify bool) *http.Client {
	if strings.TrimSpace(caCertPath) == "" && !insecureSkipVerify {
		return &http.Client{Timeout: 15 * time.Second}
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify,
	}
	if trimmed := strings.TrimSpace(caCertPath); trimmed != "" {
		if caPEM, err := os.ReadFile(trimmed); err == nil && len(caPEM) > 0 {
			pool, perr := x509.SystemCertPool()
			if perr != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(caPEM) {
				tlsCfg.RootCAs = pool
			}
		}
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}
}

func deriveOIDCStateKey(explicitSecret, clientSecret string) [32]byte {
	var seed []byte
	switch {
	case strings.TrimSpace(explicitSecret) != "":
		seed = []byte(strings.TrimSpace(explicitSecret))
	case strings.TrimSpace(clientSecret) != "":
		seed = []byte(strings.TrimSpace(clientSecret))
	default:
		var rnd [32]byte
		_, _ = rand.Read(rnd[:])
		seed = rnd[:]
	}
	h := sha256.New()
	h.Write([]byte("vbot-oidc-state-v1:"))
	h.Write(seed)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// AttachSQLStore wires cluster-wide single-use OIDC state nonce replay protection backed by PostgreSQL or SQLite.
func (p *OIDCProvider) AttachSQLStore(db *sql.DB, postgres bool) {
	if p == nil || db == nil {
		return
	}
	p.dbMu.Lock()
	p.db = db
	p.dbPostgres = postgres
	p.dbMu.Unlock()
}

func (p *OIDCProvider) Enabled() bool {
	if p == nil || strings.TrimSpace(p.cfg.ClientID) == "" {
		return false
	}
	if strings.TrimSpace(p.cfg.IssuerURL) != "" {
		return true
	}
	return strings.TrimSpace(p.cfg.AuthEndpoint) != "" && strings.TrimSpace(p.cfg.TokenEndpoint) != ""
}

func (p *OIDCProvider) ProviderName() string {
	if p == nil {
		return ""
	}
	return p.cfg.ProviderName
}

// RedirectCallbackPath returns the URL path component of the configured RedirectURL (if any),
// allowing ControlPlane to automatically mount legacy callback paths (such as `/api/auth/oidc/callback`).
func (p *OIDCProvider) RedirectCallbackPath() string {
	if p == nil || strings.TrimSpace(p.cfg.RedirectURL) == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(p.cfg.RedirectURL))
	if err != nil || u.Path == "" || !strings.HasPrefix(u.Path, "/") {
		return ""
	}
	return u.Path
}

func (p *OIDCProvider) ensureDiscovery(ctx context.Context) (oidcDiscoveryDoc, error) {
	p.mu.Lock()
	if p.discovered != nil {
		doc := p.mergeConfiguredEndpoints(*p.discovered)
		p.mu.Unlock()
		return doc, nil
	}
	p.mu.Unlock()

	// Skip `.well-known` network discovery when explicit Auth + Token endpoints are provided
	// and either JWKS/Userinfo are already configured or IssuerURL is empty.
	hasAuthAndToken := strings.TrimSpace(p.cfg.AuthEndpoint) != "" && strings.TrimSpace(p.cfg.TokenEndpoint) != ""
	hasVerifySource := strings.TrimSpace(p.cfg.JWKSURL) != "" || strings.TrimSpace(p.cfg.UserinfoEndpoint) != ""
	if hasAuthAndToken && (hasVerifySource || strings.TrimSpace(p.cfg.IssuerURL) == "") {
		doc := p.mergeConfiguredEndpoints(oidcDiscoveryDoc{})
		p.mu.Lock()
		p.discovered = &doc
		p.mu.Unlock()
		return doc, nil
	}

	if strings.TrimSpace(p.cfg.IssuerURL) == "" {
		return oidcDiscoveryDoc{}, errors.New("oidc issuer URL is required when explicit endpoints are incomplete")
	}

	discURL := strings.TrimRight(strings.TrimSpace(p.cfg.IssuerURL), "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return oidcDiscoveryDoc{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		if hasAuthAndToken {
			doc := p.mergeConfiguredEndpoints(oidcDiscoveryDoc{})
			p.mu.Lock()
			p.discovered = &doc
			p.mu.Unlock()
			return doc, nil
		}
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if hasAuthAndToken {
			doc := p.mergeConfiguredEndpoints(oidcDiscoveryDoc{})
			p.mu.Lock()
			p.discovered = &doc
			p.mu.Unlock()
			return doc, nil
		}
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery returned %d", resp.StatusCode)
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return oidcDiscoveryDoc{}, err
	}
	doc = p.mergeConfiguredEndpoints(doc)
	p.mu.Lock()
	p.discovered = &doc
	p.mu.Unlock()
	return doc, nil
}

func (p *OIDCProvider) mergeConfiguredEndpoints(doc oidcDiscoveryDoc) oidcDiscoveryDoc {
	if doc.Issuer == "" && strings.TrimSpace(p.cfg.IssuerURL) != "" {
		doc.Issuer = strings.TrimRight(strings.TrimSpace(p.cfg.IssuerURL), "/")
	}
	if v := strings.TrimSpace(p.cfg.AuthEndpoint); v != "" {
		doc.AuthorizationEndpoint = v
	}
	if v := strings.TrimSpace(p.cfg.TokenEndpoint); v != "" {
		doc.TokenEndpoint = v
	}
	if v := strings.TrimSpace(p.cfg.UserinfoEndpoint); v != "" {
		doc.UserinfoEndpoint = v
	}
	if v := strings.TrimSpace(p.cfg.JWKSURL); v != "" {
		doc.JWKSURI = v
	}
	return doc
}

// BeginAuthFlow generates a stateless encrypted CSRF state (+ PKCE S256 challenge unless disabled)
// and returns the IdP authorization redirect URL.
func (p *OIDCProvider) BeginAuthFlow(ctx context.Context, returnOrigin string) (string, string, error) {
	return p.BeginAuthFlowForRequest(ctx, returnOrigin, "", "")
}

// BeginAuthFlowForRequest behaves like BeginAuthFlow while allowing HTTP handlers to supply
// an auto-derived callback URL (when RedirectURL is unset) and same-host request origin fallback.
func (p *OIDCProvider) BeginAuthFlowForRequest(ctx context.Context, returnOrigin, fallbackRedirectURI, requestOrigin string) (string, string, error) {
	if !p.Enabled() {
		return "", "", errors.New("OIDC SSO is not configured")
	}
	doc, err := p.ensureDiscovery(ctx)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(doc.AuthorizationEndpoint) == "" {
		return "", "", errors.New("oidc authorization_endpoint is empty")
	}

	nonce, err := randomBase64URL(18)
	if err != nil {
		return "", "", err
	}
	var verifier, challenge string
	if !p.cfg.DisablePKCE {
		verifier, err = randomBase64URL(32)
		if err != nil {
			return "", "", err
		}
		sum := sha256.Sum256([]byte(verifier))
		challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	}

	safeReturnOrigin, err := p.validateReturnOriginWithFallback(returnOrigin, requestOrigin)
	if err != nil {
		return "", "", err
	}
	redirectURI := strings.TrimSpace(p.cfg.RedirectURL)
	if redirectURI == "" {
		redirectURI = strings.TrimSpace(fallbackRedirectURI)
	}

	ticket := pendingAuthState{
		Nonce:        nonce,
		CodeVerifier: verifier,
		ReturnOrigin: safeReturnOrigin,
		RedirectURI:  redirectURI,
		ExpiresAtMs:  time.Now().Add(10 * time.Minute).UnixMilli(),
	}
	state, err := p.sealStateTicket(ticket)
	if err != nil {
		return "", "", err
	}

	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	if redirectURI != "" {
		q.Set("redirect_uri", redirectURI)
	}
	q.Set("scope", strings.Join(p.cfg.Scopes, " "))
	q.Set("state", state)
	if !p.cfg.DisablePKCE && challenge != "" {
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
	}
	u.RawQuery = q.Encode()

	return u.String(), state, nil
}

func (p *OIDCProvider) sealStateTicket(st pendingAuthState) (string, error) {
	raw, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(p.stateKey[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(iv, iv, raw, []byte("vbot-oidc-state-v1"))
	return "v1." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (p *OIDCProvider) openAndConsumeStateTicket(ctx context.Context, rawState string) (pendingAuthState, error) {
	trimmed := strings.TrimSpace(rawState)
	if !strings.HasPrefix(trimmed, "v1.") {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", tenant.ErrUnauthorized)
	}
	blob, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(trimmed, "v1."))
	if err != nil {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", tenant.ErrUnauthorized)
	}
	block, err := aes.NewCipher(p.stateKey[:])
	if err != nil {
		return pendingAuthState{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return pendingAuthState{}, err
	}
	ns := gcm.NonceSize()
	if len(blob) <= ns {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", tenant.ErrUnauthorized)
	}
	plain, err := gcm.Open(nil, blob[:ns], blob[ns:], []byte("vbot-oidc-state-v1"))
	if err != nil {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", tenant.ErrUnauthorized)
	}
	var st pendingAuthState
	if err := json.Unmarshal(plain, &st); err != nil || st.Nonce == "" {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", tenant.ErrUnauthorized)
	}
	now := time.Now()
	if now.UnixMilli() > st.ExpiresAtMs {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", tenant.ErrUnauthorized)
	}

	if err := p.markStateConsumed(ctx, st.Nonce, time.UnixMilli(st.ExpiresAtMs)); err != nil {
		return pendingAuthState{}, err
	}
	return st, nil
}

func (p *OIDCProvider) markStateConsumed(ctx context.Context, nonce string, expiresAt time.Time) error {
	now := time.Now()

	p.dbMu.RLock()
	db := p.db
	pg := p.dbPostgres
	p.dbMu.RUnlock()

	if db != nil {
		if pg {
			_, _ = db.ExecContext(ctx, `DELETE FROM oidc_consumed_states WHERE expires_at_ms < $1`, now.UnixMilli())
			if _, err := db.ExecContext(ctx, `INSERT INTO oidc_consumed_states (nonce, expires_at_ms) VALUES ($1, $2)`, nonce, expiresAt.UnixMilli()); err != nil {
				return fmt.Errorf("%w: invalid or expired OIDC state", tenant.ErrUnauthorized)
			}
		} else {
			_, _ = db.ExecContext(ctx, `DELETE FROM oidc_consumed_states WHERE expires_at_ms < ?`, now.UnixMilli())
			if _, err := db.ExecContext(ctx, `INSERT INTO oidc_consumed_states (nonce, expires_at_ms) VALUES (?, ?)`, nonce, expiresAt.UnixMilli()); err != nil {
				return fmt.Errorf("%w: invalid or expired OIDC state", tenant.ErrUnauthorized)
			}
		}
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for k, exp := range p.consumed {
		if now.After(exp) {
			delete(p.consumed, k)
		}
	}
	if _, used := p.consumed[nonce]; used {
		return fmt.Errorf("%w: invalid or expired OIDC state", tenant.ErrUnauthorized)
	}
	p.consumed[nonce] = expiresAt
	return nil
}

type tokenEndpointResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
}

// HandleCallback exchanges the OAuth authorization code, verifies the OIDC ID token
// (and/or queries `/userinfo` when needed), and mints a signed VBot session JWT.
func (p *OIDCProvider) HandleCallback(ctx context.Context, state, code string) (tenant.Principal, string, string, error) {
	if state == "" || code == "" {
		return tenant.Principal{}, "", "", fmt.Errorf("%w: missing state or code", tenant.ErrUnauthorized)
	}

	st, err := p.openAndConsumeStateTicket(ctx, state)
	if err != nil {
		return tenant.Principal{}, "", "", err
	}

	doc, err := p.ensureDiscovery(ctx)
	if err != nil {
		return tenant.Principal{}, "", "", err
	}
	if strings.TrimSpace(doc.TokenEndpoint) == "" {
		return tenant.Principal{}, "", "", errors.New("oidc token_endpoint is empty")
	}

	redirectURI := strings.TrimSpace(st.RedirectURI)
	if redirectURI == "" {
		redirectURI = strings.TrimSpace(p.cfg.RedirectURL)
	}

	tokResp, err := p.exchangeCode(ctx, doc, code, redirectURI, st.CodeVerifier)
	if err != nil {
		return tenant.Principal{}, "", "", err
	}

	var claims map[string]any
	if strings.TrimSpace(tokResp.IDToken) != "" {
		claims, err = p.verifyIDTokenClaims(ctx, doc, tokResp.IDToken)
		if err != nil {
			return tenant.Principal{}, "", "", err
		}
		if p.needsUserinfoEnrichment(claims) && strings.TrimSpace(tokResp.AccessToken) != "" && strings.TrimSpace(doc.UserinfoEndpoint) != "" {
			if uiClaims, uiErr := p.fetchUserInfo(ctx, doc.UserinfoEndpoint, tokResp.AccessToken); uiErr == nil {
				idSub := firstStringClaim(claims, "sub")
				uiSub := firstStringClaim(uiClaims, "sub")
				if idSub != "" && uiSub != "" && idSub != uiSub {
					return tenant.Principal{}, "", "", fmt.Errorf("%w: userinfo sub mismatch", tenant.ErrUnauthorized)
				}
				for k, v := range uiClaims {
					if k == "iss" || k == "aud" || k == "exp" || k == "sub" {
						continue
					}
					if _, exists := claims[k]; !exists || firstStringClaim(claims, k) == "" {
						claims[k] = v
					}
				}
			}
		}
	} else if strings.TrimSpace(tokResp.AccessToken) != "" && strings.TrimSpace(doc.UserinfoEndpoint) != "" {
		claims, err = p.fetchUserInfo(ctx, doc.UserinfoEndpoint, tokResp.AccessToken)
		if err != nil {
			return tenant.Principal{}, "", "", err
		}
	} else {
		return tenant.Principal{}, "", "", fmt.Errorf("%w: missing id_token in OIDC response", tenant.ErrUnauthorized)
	}

	prin, vcoderJWT, err := p.mintPrincipalAndToken(claims)
	if err != nil {
		return tenant.Principal{}, "", "", err
	}
	return prin, vcoderJWT, st.ReturnOrigin, nil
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

func (p *OIDCProvider) doTokenExchangeRequest(ctx context.Context, tokenEndpoint, code, redirectURI, codeVerifier, authStyle string) (tokenEndpointResponse, int, string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	if redirectURI != "" {
		form.Set("redirect_uri", redirectURI)
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	switch authStyle {
	case "basic":
		// Per RFC 6749 §2.3.1, send credentials via HTTP Basic header and do not duplicate client_secret in body.
	case "post":
		form.Set("client_id", p.cfg.ClientID)
		if p.cfg.ClientSecret != "" {
			form.Set("client_secret", p.cfg.ClientSecret)
		}
	default:
		form.Set("client_id", p.cfg.ClientID)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenEndpointResponse{}, 0, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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
		return tokenEndpointResponse{}, resp.StatusCode, rawBody, fmt.Errorf("%w: token endpoint returned %d", tenant.ErrUnauthorized, resp.StatusCode)
	}

	var tokResp tokenEndpointResponse
	if err := json.Unmarshal(bodyBytes, &tokResp); err != nil || (tokResp.IDToken == "" && tokResp.AccessToken == "") {
		if vals, qErr := url.ParseQuery(rawBody); qErr == nil && (vals.Get("access_token") != "" || vals.Get("id_token") != "") {
			tokResp.AccessToken = vals.Get("access_token")
			tokResp.IDToken = vals.Get("id_token")
			tokResp.TokenType = vals.Get("token_type")
		} else if err != nil {
			return tokenEndpointResponse{}, resp.StatusCode, rawBody, fmt.Errorf("%w: malformed OIDC token response", tenant.ErrUnauthorized)
		}
	}
	return tokResp, resp.StatusCode, rawBody, nil
}

func (p *OIDCProvider) needsUserinfoEnrichment(claims map[string]any) bool {
	if p.cfg.UserClaim != "" && firstStringClaim(claims, p.cfg.UserClaim) == "" {
		return true
	}
	if p.cfg.OrgClaim != "" && firstStringClaim(claims, p.cfg.OrgClaim) == "" {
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
		return nil, fmt.Errorf("%w: userinfo endpoint returned %d", tenant.ErrUnauthorized, resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return nil, fmt.Errorf("%w: invalid userinfo response", tenant.ErrUnauthorized)
	}
	return claims, nil
}
