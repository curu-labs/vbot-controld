package sso

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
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

// VerifyExternalIDToken validates an OIDC ID token (RS*/PS*/ES* against JWKS, or HS* with ClientSecret)
// and issues a signed VBot session JWT.
func (p *OIDCProvider) VerifyExternalIDToken(ctx context.Context, rawIDToken string) (tenant.Principal, string, error) {
	if !p.Enabled() {
		return tenant.Principal{}, "", errors.New("OIDC SSO is not configured")
	}
	doc, err := p.ensureDiscovery(ctx)
	if err != nil {
		return tenant.Principal{}, "", err
	}
	claims, err := p.verifyIDTokenClaims(ctx, doc, rawIDToken)
	if err != nil {
		return tenant.Principal{}, "", err
	}
	return p.mintPrincipalAndToken(claims)
}

func (p *OIDCProvider) verifyIDTokenClaims(ctx context.Context, doc oidcDiscoveryDoc, rawIDToken string) (map[string]any, error) {
	segs := strings.Split(strings.TrimSpace(rawIDToken), ".")
	if len(segs) != 3 {
		return nil, fmt.Errorf("%w: malformed id_token", tenant.ErrUnauthorized)
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(segs[0])
	if err != nil {
		return nil, tenant.ErrUnauthorized
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || strings.TrimSpace(hdr.Alg) == "" {
		return nil, fmt.Errorf("%w: malformed id_token header", tenant.ErrUnauthorized)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(segs[2])
	if err != nil {
		return nil, tenant.ErrUnauthorized
	}
	signingInput := []byte(segs[0] + "." + segs[1])
	if err := p.verifyJWSSignature(ctx, doc.JWKSURI, hdr.Alg, hdr.Kid, signingInput, sigBytes); err != nil {
		return nil, err
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(segs[1])
	if err != nil {
		return nil, tenant.ErrUnauthorized
	}
	dec := json.NewDecoder(strings.NewReader(string(payloadBytes)))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return nil, tenant.ErrUnauthorized
	}

	if !p.cfg.SkipIssuerCheck {
		iss := firstStringClaim(claims, "iss")
		expectedIss := strings.TrimRight(doc.Issuer, "/")
		if expectedIss == "" {
			expectedIss = strings.TrimRight(p.cfg.IssuerURL, "/")
		}
		if expectedIss != "" && strings.TrimRight(iss, "/") != expectedIss {
			// Also permit matching the configured IssuerURL directly when split-horizon discovery returned an internal URL.
			cfgIss := strings.TrimRight(strings.TrimSpace(p.cfg.IssuerURL), "/")
			if cfgIss == "" || strings.TrimRight(iss, "/") != cfgIss {
				return nil, fmt.Errorf("%w: issuer mismatch (%q != %q)", tenant.ErrUnauthorized, iss, expectedIss)
			}
		}
	}
	if !audienceMatches(claims["aud"], p.cfg.ClientID) {
		return nil, fmt.Errorf("%w: audience mismatch", tenant.ErrUnauthorized)
	}
	expUnix, hasExp := extractUnixTimestamp(claims["exp"])
	if !hasExp {
		return nil, fmt.Errorf("%w: id_token missing exp claim", tenant.ErrUnauthorized)
	}
	if time.Now().Unix() > expUnix+30 {
		return nil, fmt.Errorf("%w: id_token expired", tenant.ErrUnauthorized)
	}
	return claims, nil
}

func (p *OIDCProvider) verifyJWSSignature(ctx context.Context, jwksURI, alg, kid string, signingInput, sigBytes []byte) error {
	hashOpt, family, ecKeySize, err := classifyJWSAlgorithm(alg)
	if err != nil {
		return err
	}

	switch family {
	case "hmac":
		if p.cfg.ClientSecret == "" {
			return fmt.Errorf("%w: %s id_token requires client_secret", tenant.ErrUnauthorized, alg)
		}
		mac := hmac.New(func() hash.Hash { return hashOpt.New() }, []byte(p.cfg.ClientSecret))
		mac.Write(signingInput)
		if !hmac.Equal(sigBytes, mac.Sum(nil)) {
			return fmt.Errorf("%w: invalid id_token signature", tenant.ErrUnauthorized)
		}
		return nil

	case "rsa_pkcs1", "rsa_pss":
		pubKey, err := p.lookupRSAPublicKey(ctx, jwksURI, kid)
		if err != nil {
			return err
		}
		h := hashOpt.New()
		h.Write(signingInput)
		digest := h.Sum(nil)
		if family == "rsa_pss" {
			if err := rsa.VerifyPSS(pubKey, hashOpt, digest, sigBytes, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
				// Retry with auto salt length for IdPs using non-hash-length PSS salt.
				if err2 := rsa.VerifyPSS(pubKey, hashOpt, digest, sigBytes, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}); err2 != nil {
					return fmt.Errorf("%w: invalid id_token signature", tenant.ErrUnauthorized)
				}
			}
			return nil
		}
		if err := rsa.VerifyPKCS1v15(pubKey, hashOpt, digest, sigBytes); err != nil {
			return fmt.Errorf("%w: invalid id_token signature", tenant.ErrUnauthorized)
		}
		return nil

	case "ecdsa":
		if len(sigBytes) != 2*ecKeySize {
			return fmt.Errorf("%w: invalid %s signature length %d", tenant.ErrUnauthorized, alg, len(sigBytes))
		}
		pubKey, err := p.lookupECPublicKey(ctx, jwksURI, kid)
		if err != nil {
			return err
		}
		h := hashOpt.New()
		h.Write(signingInput)
		digest := h.Sum(nil)
		rInt := new(big.Int).SetBytes(sigBytes[:ecKeySize])
		sInt := new(big.Int).SetBytes(sigBytes[ecKeySize:])
		if !ecdsa.Verify(pubKey, digest, rInt, sInt) {
			return fmt.Errorf("%w: invalid id_token signature", tenant.ErrUnauthorized)
		}
		return nil
	}
	return fmt.Errorf("%w: unsupported id_token alg %q", tenant.ErrUnauthorized, alg)
}

func classifyJWSAlgorithm(alg string) (crypto.Hash, string, int, error) {
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "RS256":
		return crypto.SHA256, "rsa_pkcs1", 0, nil
	case "RS384":
		return crypto.SHA384, "rsa_pkcs1", 0, nil
	case "RS512":
		return crypto.SHA512, "rsa_pkcs1", 0, nil
	case "PS256":
		return crypto.SHA256, "rsa_pss", 0, nil
	case "PS384":
		return crypto.SHA384, "rsa_pss", 0, nil
	case "PS512":
		return crypto.SHA512, "rsa_pss", 0, nil
	case "ES256":
		return crypto.SHA256, "ecdsa", 32, nil
	case "ES384":
		return crypto.SHA384, "ecdsa", 48, nil
	case "ES512":
		return crypto.SHA512, "ecdsa", 66, nil
	case "HS256":
		return crypto.SHA256, "hmac", 0, nil
	case "HS384":
		return crypto.SHA384, "hmac", 0, nil
	case "HS512":
		return crypto.SHA512, "hmac", 0, nil
	default:
		// Ensure sha512 package hashes are linked into crypto.Hash table.
		_ = sha512.New
		return 0, "", 0, fmt.Errorf("%w: unsupported id_token alg %q", tenant.ErrUnauthorized, alg)
	}
}

func (p *OIDCProvider) mintPrincipalAndToken(claims map[string]any) (tenant.Principal, string, error) {
	orgKeys := []string{"org_id", "tenant_id", "hd"}
	if customOrg := strings.TrimSpace(p.cfg.OrgClaim); customOrg != "" {
		orgKeys = append([]string{customOrg}, orgKeys...)
	}
	orgID := firstStringClaim(claims, orgKeys...)
	if orgID == "" {
		orgID = p.cfg.DefaultOrgID
	}

	userKeys := []string{"preferred_username", "email", "sub", "username", "login", "id", "uid"}
	if customUser := strings.TrimSpace(p.cfg.UserClaim); customUser != "" {
		userKeys = append([]string{customUser}, userKeys...)
	}
	userID := firstStringClaim(claims, userKeys...)
	if userID == "" {
		return tenant.Principal{}, "", fmt.Errorf("%w: OIDC claims contain no user identifier", tenant.ErrUnauthorized)
	}

	prin := tenant.Principal{
		OrgID:       sanitizeSlug(orgID),
		UserID:      userID,
		Email:       firstStringClaim(claims, "email"),
		DisplayName: firstStringClaim(claims, "name", "display_name", "nickname", "preferred_username"),
		ExpUnix:     time.Now().Add(p.cfg.SessionTTL).Unix(),
	}

	var signed string
	var err error
	if p.authn != nil && p.authn.Enabled() {
		signed, err = p.authn.SignToken(prin)
		if err != nil {
			return tenant.Principal{}, "", err
		}
	} else {
		signed = prin.OrgID + ":" + prin.UserID
	}
	return prin, signed, nil
}

func (p *OIDCProvider) lookupRSAPublicKey(ctx context.Context, jwksURI, kid string) (*rsa.PublicKey, error) {
	set, err := p.loadJWKSet(ctx, jwksURI, func(s parsedJWKSet) bool {
		if kid != "" {
			return s.rsaByKid[kid] != nil
		}
		return s.firstRSA != nil
	})
	if err != nil {
		return nil, err
	}
	if pub := set.rsaByKid[kid]; pub != nil {
		return pub, nil
	}
	if (kid == "" || len(set.rsaByKid) == 1) && set.firstRSA != nil {
		return set.firstRSA, nil
	}
	return nil, fmt.Errorf("%w: RSA signing key %q not found in JWKS", tenant.ErrUnauthorized, kid)
}

func (p *OIDCProvider) lookupECPublicKey(ctx context.Context, jwksURI, kid string) (*ecdsa.PublicKey, error) {
	set, err := p.loadJWKSet(ctx, jwksURI, func(s parsedJWKSet) bool {
		if kid != "" {
			return s.ecByKid[kid] != nil
		}
		return s.firstEC != nil
	})
	if err != nil {
		return nil, err
	}
	if pub := set.ecByKid[kid]; pub != nil {
		return pub, nil
	}
	if (kid == "" || len(set.ecByKid) == 1) && set.firstEC != nil {
		return set.firstEC, nil
	}
	return nil, fmt.Errorf("%w: EC signing key %q not found in JWKS", tenant.ErrUnauthorized, kid)
}

func (p *OIDCProvider) loadJWKSet(ctx context.Context, jwksURI string, match func(parsedJWKSet) bool) (parsedJWKSet, error) {
	if strings.TrimSpace(jwksURI) == "" {
		return parsedJWKSet{}, fmt.Errorf("%w: jwks_uri is not configured", tenant.ErrUnauthorized)
	}
	p.mu.Lock()
	cached := p.jwks
	age := time.Since(p.jwksFetchedAt)
	fresh := age < 10*time.Minute && cached.total > 0
	recentlyRefreshed := age < 2*time.Second && cached.total > 0
	p.mu.Unlock()

	if fresh && match(cached) {
		return cached, nil
	}
	if recentlyRefreshed {
		return cached, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return parsedJWKSet{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return parsedJWKSet{}, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return parsedJWKSet{}, fmt.Errorf("jwks returned %d", resp.StatusCode)
	}

	var doc jwksDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return parsedJWKSet{}, err
	}

	parsed := parseJWKSKeys(doc.Keys)
	p.mu.Lock()
	p.jwks = parsed
	p.jwksFetchedAt = time.Now()
	p.mu.Unlock()
	return parsed, nil
}

func parseJWKSKeys(keys []jwkKey) parsedJWKSet {
	out := parsedJWKSet{
		rsaByKid: make(map[string]*rsa.PublicKey),
		ecByKid:  make(map[string]*ecdsa.PublicKey),
	}
	for _, k := range keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(k.Kty)) {
		case "RSA":
			if pub := parseRSAJWK(k); pub != nil {
				out.rsaByKid[k.Kid] = pub
				if out.firstRSA == nil {
					out.firstRSA = pub
				}
				out.total++
			}
		case "EC":
			if pub := parseECJWK(k); pub != nil {
				out.ecByKid[k.Kid] = pub
				if out.firstEC == nil {
					out.firstEC = pub
				}
				out.total++
			}
		}
	}
	return out
}

func parseRSAJWK(k jwkKey) *rsa.PublicKey {
	if k.N != "" && k.E != "" {
		nBytes, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eBytes, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 == nil && err2 == nil {
			eInt := 0
			for _, b := range eBytes {
				eInt = (eInt << 8) | int(b)
			}
			if eInt > 1 && len(nBytes) > 0 {
				return &rsa.PublicKey{
					N: new(big.Int).SetBytes(nBytes),
					E: eInt,
				}
			}
		}
	}
	if len(k.X5c) > 0 {
		if der, err := base64.StdEncoding.DecodeString(k.X5c[0]); err == nil {
			if cert, err := x509.ParseCertificate(der); err == nil {
				if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
					return pub
				}
			}
		}
	}
	return nil
}

func parseECJWK(k jwkKey) *ecdsa.PublicKey {
	var curve elliptic.Curve
	switch strings.TrimSpace(k.Crv) {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	}
	if curve != nil && k.X != "" && k.Y != "" {
		xBytes, err1 := base64.RawURLEncoding.DecodeString(k.X)
		yBytes, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 == nil && err2 == nil && len(xBytes) > 0 && len(yBytes) > 0 {
			pub := &ecdsa.PublicKey{
				Curve: curve,
				X:     new(big.Int).SetBytes(xBytes),
				Y:     new(big.Int).SetBytes(yBytes),
			}
			if _, err := pub.ECDH(); err == nil {
				return pub
			}
		}
	}
	if len(k.X5c) > 0 {
		if der, err := base64.StdEncoding.DecodeString(k.X5c[0]); err == nil {
			if cert, err := x509.ParseCertificate(der); err == nil {
				if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
					return pub
				}
			}
		}
	}
	return nil
}

func audienceMatches(audClaim any, clientID string) bool {
	switch v := audClaim.(type) {
	case string:
		return v == clientID
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

func extractUnixTimestamp(raw any) (int64, bool) {
	switch v := raw.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i, true
		}
		if f, err := v.Float64(); err == nil {
			return int64(f), true
		}
	case float64:
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	}
	return 0, false
}

func firstStringClaim(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		raw, exists := claims[k]
		if !exists || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case string:
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		case json.Number:
			if trimmed := strings.TrimSpace(v.String()); trimmed != "" {
				return trimmed
			}
		case float64:
			if v == float64(int64(v)) {
				return strconv.FormatInt(int64(v), 10)
			}
		case int64:
			return strconv.FormatInt(v, 10)
		case int:
			return strconv.Itoa(v)
		}
	}
	return ""
}

func sanitizeSlug(raw string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, raw)
}

// ValidateReturnOrigin enforces strict redirect origin hygiene and allowlist checks
// so minted `#vcoder_jwt=...` fragments can never be redirected to untrusted domains.
func (p *OIDCProvider) ValidateReturnOrigin(origin string) (string, error) {
	return p.validateReturnOriginWithFallback(origin, "")
}

func (p *OIDCProvider) validateReturnOriginWithFallback(origin, requestOrigin string) (string, error) {
	var allowed []string
	if p != nil {
		allowed = append(allowed, p.cfg.AllowedOrigins...)
		if p.cfg.RedirectURL != "" {
			if ru, err := url.Parse(strings.TrimSpace(p.cfg.RedirectURL)); err == nil && ru.Scheme != "" && ru.Host != "" {
				allowed = append(allowed, ru.Scheme+"://"+ru.Host)
			}
		} else if len(p.cfg.AllowedOrigins) == 0 && strings.TrimSpace(requestOrigin) != "" {
			allowed = append(allowed, strings.TrimSpace(requestOrigin))
		}
	}
	return SanitizeAllowedReturnOrigin(origin, allowed, true)
}

func SanitizeAllowedReturnOrigin(origin string, allowedOrigins []string, enforceAllowlist bool) (string, error) {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		return "/", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\t\\") {
		return "", fmt.Errorf("%w: invalid return origin", tenant.ErrForbidden)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: malformed return origin", tenant.ErrForbidden)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: userinfo not allowed in return origin", tenant.ErrForbidden)
	}
	if u.Scheme == "" {
		if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
			return trimmed, nil
		}
		return "", fmt.Errorf("%w: invalid relative return origin", tenant.ErrForbidden)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%w: unsupported return origin scheme %q", tenant.ErrForbidden, u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("%w: missing return origin host", tenant.ErrForbidden)
	}

	normalizedOrigin := strings.ToLower(u.Scheme + "://" + u.Host)
	cleanTarget := u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/")
	if isLoopbackHost(u.Hostname()) {
		return cleanTarget, nil
	}

	if enforceAllowlist || len(allowedOrigins) > 0 {
		matched := false
		for _, candidate := range allowedOrigins {
			candTrimmed := strings.TrimSpace(candidate)
			if candTrimmed == "" {
				continue
			}
			if cu, cErr := url.Parse(candTrimmed); cErr == nil && cu.Scheme != "" && cu.Host != "" {
				if strings.ToLower(cu.Scheme+"://"+cu.Host) == normalizedOrigin {
					matched = true
					break
				}
			}
		}
		if !matched {
			return "", fmt.Errorf("%w: return origin %q is not in allowed origins", tenant.ErrForbidden, normalizedOrigin)
		}
	}
	return cleanTarget, nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func randomBase64URL(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
