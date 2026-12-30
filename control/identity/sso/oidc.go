package sso

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/telemetry"
	"gorm.io/gorm"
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
	TokenBodyFormat    string // ""/"form" (RFC 6749 default) | "json" (enterprise JSON token endpoints)
	UserClaim          string // optional priority claim for the immutable subject (supports dotted paths e.g. "emp_id", "data.empNo")
	Scopes             []string
	AllowedOrigins     []string
	DisablePKCE        bool
	SkipIssuerCheck    bool
	SkipAudienceCheck  bool // allow internal IAM id_tokens whose aud omits or differs from client_id
	CACertPath         string
	InsecureSkipVerify bool
	// StateSecret seeds the HMAC key for stateless cross-pod OIDC state fallback
	// when no database is attached. With AttachStore, short DB-backed state
	// tickets (`st_...`, 35 chars) are used automatically so enterprise IAMs with
	// strict state length limits never reject or truncate login requests.
	StateSecret string
	HTTPClient  *http.Client
}

// ExternalIdentity captures the identity verified by an external IdP, before it is
// bound to a permanent internal `user_id` by the local identity store.
type ExternalIdentity struct {
	Issuer       string // normalized OIDC `iss` (or the configured issuer when no id_token is returned)
	Subject      string // immutable IdP subject
	ProviderName string // display name of the IdP
	Username     string
	Email        string
	DisplayName  string
}

// SSOProvider abstracts external browser SSO providers mounted on ControlPlane.
// ControlPlane uses it to bind external subjects to internal users (rejecting disabled accounts) before minting sessions.
type SSOProvider interface {
	Enabled() bool
	ProviderName() string
	BeginAuthFlow(ctx context.Context, returnOrigin string) (redirectURL string, state string, err error)
	AuthenticateCallback(ctx context.Context, state, code string) (id ExternalIdentity, returnOrigin string, err error)
	AuthenticateExternalIDToken(ctx context.Context, rawIDToken string) (id ExternalIdentity, err error)
}

type oidcDiscoveryDoc struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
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
	hc       *http.Client
	stateKey [32]byte

	mu               sync.Mutex
	discovered       *oidcDiscoveryDoc
	consumed         map[string]time.Time
	jwks             parsedJWKSet
	jwksFetchedAt    time.Time
	detectedPostAuth bool

	dbMu sync.RWMutex
	gdb  *gorm.DB
}

func NewOIDCProvider(cfg OIDCConfig) *OIDCProvider {
	if cfg.ProviderName == "" {
		cfg.ProviderName = "Enterprise SSO"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = buildOIDCHTTPClient(cfg.CACertPath, cfg.InsecureSkipVerify)
	}
	stateKey := deriveOIDCStateKey(cfg.StateSecret, cfg.ClientSecret)
	return &OIDCProvider{
		cfg:      cfg,
		hc:       hc,
		stateKey: stateKey,
		consumed: make(map[string]time.Time),
	}
}

func buildOIDCHTTPClient(caCertPath string, insecureSkipVerify bool) *http.Client {
	if strings.TrimSpace(caCertPath) == "" && !insecureSkipVerify {
		return &http.Client{
			Timeout:   15 * time.Second,
			Transport: telemetry.NewHTTPTransport(nil),
		}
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
		Transport: telemetry.NewHTTPTransport(&http.Transport{
			TLSClientConfig: tlsCfg,
		}),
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

// AttachStore wires cluster-wide single-use OIDC state nonce replay protection backed by GORM.
func (p *OIDCProvider) AttachStore(gdb *gorm.DB) {
	if p == nil || gdb == nil {
		return
	}
	p.dbMu.Lock()
	p.gdb = gdb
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
		OIDCNonce:    nonce,
		CodeVerifier: verifier,
		ReturnOrigin: safeReturnOrigin,
		RedirectURI:  redirectURI,
		ExpiresAtMs:  time.Now().Add(10 * time.Minute).UnixMilli(),
	}
	state, err := p.issueAuthState(ctx, ticket)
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
	q.Set("nonce", nonce)
	if !p.cfg.DisablePKCE && challenge != "" {
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
	}
	u.RawQuery = q.Encode()

	return u.String(), state, nil
}

// AuthenticateCallback exchanges the OAuth authorization code, verifies the
// OIDC ID token (and/or queries `/userinfo`), and returns the normalized
// ExternalIdentity + returnOrigin without minting a session token yet.
func (p *OIDCProvider) AuthenticateCallback(ctx context.Context, state, code string) (ExternalIdentity, string, error) {
	if state == "" || code == "" {
		return ExternalIdentity{}, "", fmt.Errorf("%w: missing state or code", auth.ErrUnauthorized)
	}

	st, err := p.openAndConsumeStateTicket(ctx, state)
	if err != nil {
		slog.WarnContext(ctx, "oidc callback state rejected", "error", err)
		return ExternalIdentity{}, "", err
	}

	doc, err := p.ensureDiscovery(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "oidc discovery failed during callback", "error", err)
		return ExternalIdentity{}, "", err
	}
	if strings.TrimSpace(doc.TokenEndpoint) == "" {
		return ExternalIdentity{}, "", errors.New("oidc token_endpoint is empty")
	}

	redirectURI := strings.TrimSpace(st.RedirectURI)
	if redirectURI == "" {
		redirectURI = strings.TrimSpace(p.cfg.RedirectURL)
	}

	tokResp, err := p.exchangeCode(ctx, doc, code, redirectURI, st.CodeVerifier)
	if err != nil {
		slog.WarnContext(ctx, "oidc code exchange failed", "token_endpoint", doc.TokenEndpoint, "error", err)
		return ExternalIdentity{}, "", err
	}

	var claims map[string]any
	if strings.TrimSpace(tokResp.IDToken) != "" {
		claims, err = p.verifyIDTokenClaims(ctx, doc, tokResp.IDToken, st.OIDCNonce)
		if err != nil {
			slog.WarnContext(ctx, "oidc id_token verification failed", "error", err)
			return ExternalIdentity{}, "", err
		}
		if p.needsUserinfoEnrichment(claims) && strings.TrimSpace(tokResp.AccessToken) != "" && strings.TrimSpace(doc.UserinfoEndpoint) != "" {
			if uiClaims, uiErr := p.fetchUserInfo(ctx, doc.UserinfoEndpoint, tokResp.AccessToken); uiErr == nil {
				idSub := firstStringClaim(claims, "sub")
				uiSub := firstStringClaim(uiClaims, "sub")
				if idSub != "" && uiSub != "" && idSub != uiSub {
					return ExternalIdentity{}, "", fmt.Errorf("%w: userinfo sub mismatch", auth.ErrUnauthorized)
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
			return ExternalIdentity{}, "", err
		}
	} else {
		return ExternalIdentity{}, "", fmt.Errorf("%w: missing id_token in OIDC response", auth.ErrUnauthorized)
	}

	id, err := p.extractExternalIdentity(claims)
	if err != nil {
		slog.WarnContext(ctx, "oidc identity claim extraction failed", "error", err)
		return ExternalIdentity{}, "", err
	}
	slog.InfoContext(ctx, "oidc callback authenticated", "provider", p.cfg.ProviderName, "subject", id.Subject)
	return id, st.ReturnOrigin, nil
}
