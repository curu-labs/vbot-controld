package sso

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": kid,
	})
	bodyBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(bodyBytes)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCAuthorizationCodePKCEAndJWKSValidation(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://sso.example.com"
	const clientID = "vcoder-web-bot"
	const kid = "key-2026-01"

	var capturedChallenge, capturedNonce string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/authorize",
			"token_endpoint":         issuer + "/oauth/token",
			"jwks_uri":               issuer + "/.well-known/jwks.json",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{
					"kty": "RSA",
					"kid": kid,
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
			},
		})
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(raw))
		if vals.Get("code") != "auth_code_123" {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		// Verify PKCE S256 verifier matches challenge!
		verifier := vals.Get("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if gotChallenge != capturedChallenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}

		idTok := signTestRS256JWT(t, rsaKey, kid, map[string]any{
			"iss":                issuer,
			"aud":                clientID,
			"sub":                "emp_00891",
			"nonce":              capturedNonce,
			"preferred_username": "alice.wang",
			"email":              "alice.wang@example.com",
			"name":               "Alice Wang",
			"exp":                time.Now().Add(time.Hour).Unix(),
		})
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "opaque_access",
			"id_token":     idTok,
			"token_type":   "Bearer",
		})
	})

	oidc := NewOIDCProvider(OIDCConfig{
		ProviderName: "Enterprise SSO",
		IssuerURL:    issuer,
		ClientID:     clientID,
		RedirectURL:  "https://bot.example.com/auth/callback",
		HTTPClient:   &http.Client{Transport: handlerRoundTripper{handler: mux}},
	})

	redirectURL, state, err := oidc.BeginAuthFlow(context.Background(), "https://bot.example.com")
	if err != nil {
		t.Fatalf("BeginAuthFlow: %v", err)
	}
	parsedRedirect, _ := url.Parse(redirectURL)
	capturedChallenge = parsedRedirect.Query().Get("code_challenge")
	capturedNonce = parsedRedirect.Query().Get("nonce")
	if capturedChallenge == "" || parsedRedirect.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("expected PKCE S256 challenge in %s", redirectURL)
	}

	id, returnOrigin, err := oidc.AuthenticateCallback(context.Background(), state, "auth_code_123")
	if err != nil {
		t.Fatalf("AuthenticateCallback: %v", err)
	}
	if id.Username != "alice.wang" || id.Email != "alice.wang@example.com" {
		t.Fatalf("unexpected external identity: %+v", id)
	}
	if returnOrigin != "https://bot.example.com" {
		t.Fatalf("unexpected return origin: %q", returnOrigin)
	}

	// Replay of the same state MUST fail
	if _, _, err := oidc.AuthenticateCallback(context.Background(), state, "auth_code_123"); err == nil || !strings.Contains(err.Error(), "state") {
		t.Fatalf("expected state replay rejection, got %v", err)
	}

	// Nonce mismatch: a forged nonce in the id_token MUST be rejected.
	redirect3, st3, err := oidc.BeginAuthFlow(context.Background(), "https://bot.example.com")
	if err != nil {
		t.Fatal(err)
	}
	parsed3, _ := url.Parse(redirect3)
	capturedChallenge = parsed3.Query().Get("code_challenge")
	capturedNonce = "forged-nonce"
	if _, _, err := oidc.AuthenticateCallback(context.Background(), st3, "auth_code_123"); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("expected nonce mismatch rejection, got %v", err)
	}

	// Untrusted foreign return origin MUST be rejected to prevent JWT fragment exfiltration
	if _, _, err := oidc.BeginAuthFlow(context.Background(), "https://evil.attacker.example"); err == nil {
		t.Fatalf("expected untrusted foreign returnOrigin to be rejected")
	}

	// Loopback desktop origin (`http://127.0.0.1:<port>`) MUST be allowed
	if _, _, err := oidc.BeginAuthFlow(context.Background(), "http://127.0.0.1:19527"); err != nil {
		t.Fatalf("expected loopback desktop returnOrigin to be allowed, got %v", err)
	}

	// ID token missing `exp` claim MUST be rejected
	noExpTok := signTestRS256JWT(t, rsaKey, kid, map[string]any{
		"iss": issuer,
		"aud": clientID,
		"sub": "emp_00891",
	})
	if _, err := oidc.AuthenticateExternalIDToken(context.Background(), noExpTok); err == nil || !strings.Contains(err.Error(), "exp") {
		t.Fatalf("expected missing exp claim rejection, got %v", err)
	}
}

func signTestES256JWT(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{
		"alg": "ES256",
		"typ": "JWT",
		"kid": kid,
	})
	bodyBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(bodyBytes)
	sum := sha256.Sum256([]byte(input))
	rInt, sInt, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	rInt.FillBytes(sig[:32])
	sInt.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signTestHS256JWT(t *testing.T, secret string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{
		"alg": "HS256",
		"typ": "JWT",
	})
	bodyBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(bodyBytes)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestOIDCEnterpriseES256BasicAuthAndUserinfoEnrichment(t *testing.T) {
	var capturedNonce string
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		issuer       = "https://idp.internal.corp"
		clientID     = "bot-lite-prod"
		clientSecret = "s3cr3t-basic-only"
		kid          = "ec-2026"
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                issuer + "/oauth2/auth",
			"token_endpoint":                        issuer + "/oauth2/token",
			"userinfo_endpoint":                     issuer + "/oauth2/userinfo",
			"jwks_uri":                              issuer + "/oauth2/jwks",
			"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		})
	})
	mux.HandleFunc("/oauth2/jwks", func(w http.ResponseWriter, r *http.Request) {
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		ecKey.PublicKey.X.FillBytes(xBytes)
		ecKey.PublicKey.Y.FillBytes(yBytes)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{
					"kty": "EC",
					"crv": "P-256",
					"kid": kid,
					"use": "sig",
					"alg": "ES256",
					"x":   base64.RawURLEncoding.EncodeToString(xBytes),
					"y":   base64.RawURLEncoding.EncodeToString(yBytes),
				},
			},
		})
	})
	mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		// Strict RFC 6749 `client_secret_basic` IdP: rejects form-body client_secret and requires Basic Auth header.
		gotID, gotSecret, hasBasic := r.BasicAuth()
		if !hasBasic || gotID != clientID || gotSecret != clientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"client_secret_basic required"}`))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(raw))
		if vals.Get("client_secret") != "" {
			http.Error(w, "must not duplicate client_secret in form body", http.StatusBadRequest)
			return
		}
		// Sparse ID token: only contains opaque `sub` — real profile lives at `/oauth2/userinfo`!
		idTok := signTestES256JWT(t, ecKey, kid, map[string]any{
			"iss":   issuer,
			"aud":   clientID,
			"nonce": capturedNonce,
			"sub":   "uuid-9981-opaque",
			"exp":   time.Now().Add(time.Hour).Unix(),
		})
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "at_userinfo_lookup",
			"id_token":     idTok,
			"token_type":   "Bearer",
		})
	})
	mux.HandleFunc("/oauth2/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at_userinfo_lookup" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":     "uuid-9981-opaque",
			"emp_id":  10482,
			"dept_id": "dept_platform",
			"email":   "zhangsan@corp.internal",
			"name":    "张三",
		})
	})

	hc := &http.Client{Transport: handlerRoundTripper{handler: mux}}
	cfg := OIDCConfig{
		ProviderName: "Corp IAM",
		IssuerURL:    issuer,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  "https://vbot.corp.internal/api/auth/oidc/callback",
		UserClaim:    "emp_id",
		Scopes:       []string{"openid", "profile", "email", "emp_info"},
		HTTPClient:   hc,
		StateSecret:  "shared-cluster-jwt-secret",
	}

	// Simulate stateless cross-Pod login: Pod A starts auth flow, Pod B handles callback without shared memory.
	podA := NewOIDCProvider(cfg)
	podB := NewOIDCProvider(cfg)

	loginURL, state, err := podA.BeginAuthFlow(context.Background(), "http://127.0.0.1:28991/auth/desktop-callback/n1")
	if pu, perr := url.Parse(loginURL); perr == nil {
		capturedNonce = pu.Query().Get("nonce")
	}
	if err != nil {
		t.Fatalf("podA.BeginAuthFlow: %v", err)
	}
	parsedLogin, _ := url.Parse(loginURL)
	if !strings.Contains(parsedLogin.Query().Get("scope"), "emp_info") {
		t.Fatalf("expected custom scope in authorization URL, got %q", parsedLogin.Query().Get("scope"))
	}

	id, retOrigin, err := podB.AuthenticateCallback(context.Background(), state, "code_es256")
	if err != nil {
		t.Fatalf("podB.AuthenticateCallback failed: %v", err)
	}
	if id.Subject != "10482" || id.Email != "zhangsan@corp.internal" || id.DisplayName != "张三" {
		t.Fatalf("unexpected enriched identity: %+v", id)
	}
	if retOrigin != "http://127.0.0.1:28991/auth/desktop-callback/n1" {
		t.Fatalf("unexpected return origin: %q", retOrigin)
	}
}

func TestOIDCHS256PostFallbackAndDiscoveryLessOAuth2Mode(t *testing.T) {
	var capturedNonce string
	const (
		issuer       = "https://legacy-sso.internal"
		clientID     = "legacy-bot"
		clientSecret = "hs256-shared-client-secret"
	)

	var basicAttempts, postAttempts int
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if _, _, hasBasic := r.BasicAuth(); hasBasic {
			basicAttempts++
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"only client_secret_post supported"}`))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(raw))
		if vals.Get("client_id") != clientID || vals.Get("client_secret") != clientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if vals.Get("code_verifier") != "" {
			http.Error(w, "legacy IdP rejects unexpected PKCE code_verifier", http.StatusBadRequest)
			return
		}
		postAttempts++

		if vals.Get("code") == "oauth2_only_code" {
			// Pure OAuth2 response without `id_token` (form-encoded body)
			w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
			_, _ = w.Write([]byte("access_token=oauth2_at_99&token_type=bearer"))
			return
		}

		idTok := signTestHS256JWT(t, clientSecret, map[string]any{
			"iss":   "https://external-sso-alias.internal",
			"aud":   clientID,
			"nonce": capturedNonce,
			"sub":   "lisi",
			"email": "lisi@corp.internal",
			"name":  "李四",
			"exp":   time.Now().Add(time.Hour).Unix(),
		})
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "hs256_at",
			"id_token":     idTok,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer oauth2_at_99" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"login": "wangwu",
			"email": "wangwu@corp.internal",
			"name":  "王五",
		})
	})

	oidc := NewOIDCProvider(OIDCConfig{
		IssuerURL:        issuer,
		ClientID:         clientID,
		ClientSecret:     clientSecret,
		RedirectURL:      "https://bot.corp.internal/auth/callback",
		AuthEndpoint:     issuer + "/authorize",
		TokenEndpoint:    issuer + "/token",
		UserinfoEndpoint: issuer + "/userinfo",
		DisablePKCE:      true,
		SkipIssuerCheck:  true,
		HTTPClient:       &http.Client{Transport: handlerRoundTripper{handler: mux}},
	})

	// 1. HS256 ID token + auto fallback from `client_secret_basic` -> `client_secret_post` + DisablePKCE + SkipIssuerCheck
	authURL1, state1, err := oidc.BeginAuthFlow(context.Background(), "/")
	if err != nil {
		t.Fatalf("BeginAuthFlow 1: %v", err)
	}
	if strings.Contains(authURL1, "code_challenge=") {
		t.Fatalf("expected PKCE disabled in %s", authURL1)
	}
	parsedAuth1, _ := url.Parse(authURL1)
	capturedNonce = parsedAuth1.Query().Get("nonce")
	id1, _, err := oidc.AuthenticateCallback(context.Background(), state1, "hs256_code")
	if err != nil {
		t.Fatalf("AuthenticateCallback HS256: %v", err)
	}
	if id1.Username != "lisi@corp.internal" || basicAttempts != 1 || postAttempts != 1 {
		t.Fatalf("unexpected HS256 result: id=%+v basic=%d post=%d", id1, basicAttempts, postAttempts)
	}

	// 2. Subsequent login remembers `client_secret_post` directly and handles OAuth2-only (`access_token` + `/userinfo`)
	_, state2, err := oidc.BeginAuthFlow(context.Background(), "/")
	if err != nil {
		t.Fatalf("BeginAuthFlow 2: %v", err)
	}
	id2, _, err := oidc.AuthenticateCallback(context.Background(), state2, "oauth2_only_code")
	if err != nil {
		t.Fatalf("AuthenticateCallback OAuth2 userinfo fallback: %v", err)
	}
	if basicAttempts != 1 || postAttempts != 2 || id2.Subject != "wangwu@corp.internal" || id2.DisplayName != "王五" {
		t.Fatalf("unexpected OAuth2 fallback result: id=%+v basic=%d post=%d", id2, basicAttempts, postAttempts)
	}
}
