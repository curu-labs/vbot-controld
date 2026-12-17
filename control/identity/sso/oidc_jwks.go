package sso

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/curu-labs/vbot-controld/tenant"
	"hash"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// AuthenticateExternalIDToken validates an external OIDC ID token and returns
// its normalized ExternalIdentity without minting a session token yet.
func (p *OIDCProvider) AuthenticateExternalIDToken(ctx context.Context, rawIDToken string) (ExternalIdentity, error) {
	if !p.Enabled() {
		return ExternalIdentity{}, errors.New("OIDC SSO is not configured")
	}
	doc, err := p.ensureDiscovery(ctx)
	if err != nil {
		return ExternalIdentity{}, err
	}
	claims, err := p.verifyIDTokenClaims(ctx, doc, rawIDToken)
	if err != nil {
		return ExternalIdentity{}, err
	}
	return p.extractExternalIdentity(claims)
}

// VerifyExternalIDToken validates an OIDC ID token (RS*/PS*/ES* against JWKS, or HS* with ClientSecret)
// and issues a signed VBot session JWT.
func (p *OIDCProvider) VerifyExternalIDToken(ctx context.Context, rawIDToken string) (tenant.Principal, string, error) {
	id, err := p.AuthenticateExternalIDToken(ctx, rawIDToken)
	if err != nil {
		return tenant.Principal{}, "", err
	}
	return p.mintPrincipalFromIdentity(id)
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
	if !p.cfg.SkipAudienceCheck && !audienceMatches(claims["aud"], p.cfg.ClientID) {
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

func (p *OIDCProvider) providerKey() string {
	if iss := strings.TrimRight(strings.TrimSpace(p.cfg.IssuerURL), "/"); iss != "" {
		return "oidc:" + strings.ToLower(iss)
	}
	if auth := strings.TrimRight(strings.TrimSpace(p.cfg.AuthEndpoint), "/"); auth != "" {
		return "oidc:" + strings.ToLower(auth)
	}
	return "oidc"
}

func (p *OIDCProvider) extractExternalIdentity(claims map[string]any) (ExternalIdentity, error) {
	var orgID string
	deptKeys := []string{"department", "dept_name", "dept", "dept_id"}
	if customDept := strings.TrimSpace(p.cfg.DeptClaim); customDept != "" {
		deptKeys = append([]string{customDept}, deptKeys...)
	}

	if fixed := strings.TrimSpace(p.cfg.FixedOrgID); fixed != "" {
		// Enterprise single-org deployment: OrgID is locked to the enterprise
		// constant; any OrgClaim/DeptClaim is recorded as Department attribute.
		orgID = fixed
		if customOrg := strings.TrimSpace(p.cfg.OrgClaim); customOrg != "" {
			deptKeys = append([]string{customOrg}, deptKeys...)
		}
	} else {
		orgKeys := []string{"org_id", "tenant_id", "hd"}
		if customOrg := strings.TrimSpace(p.cfg.OrgClaim); customOrg != "" {
			orgKeys = append([]string{customOrg}, orgKeys...)
		}
		orgID = firstStringClaim(claims, orgKeys...)
		if orgID == "" {
			orgID = p.cfg.DefaultOrgID
		}
	}

	userKeys := []string{"preferred_username", "email", "sub", "username", "login", "id", "uid", "userId", "user_id"}
	if customUser := strings.TrimSpace(p.cfg.UserClaim); customUser != "" {
		userKeys = append([]string{customUser}, userKeys...)
	}
	preferredUserID := firstStringClaim(claims, userKeys...)
	if preferredUserID == "" {
		return ExternalIdentity{}, fmt.Errorf("%w: OIDC claims contain no user identifier", tenant.ErrUnauthorized)
	}

	// Immutable subject prioritizes explicit UserClaim (e.g. emp_id) or standard
	// OIDC `sub` so changing email/display_name never splits user identity.
	subKeys := []string{"sub", "uid", "id", "userId", "user_id", "preferred_username", "email"}
	if customUser := strings.TrimSpace(p.cfg.UserClaim); customUser != "" {
		subKeys = append([]string{customUser}, subKeys...)
	}
	subject := firstStringClaim(claims, subKeys...)
	if subject == "" {
		subject = preferredUserID
	}

	return ExternalIdentity{
		Provider:        p.providerKey(),
		Subject:         subject,
		OrgID:           sanitizeSlug(orgID),
		PreferredUserID: preferredUserID,
		Username:        firstStringClaim(claims, "preferred_username", "username", "login", "emp_id", "email", "sub"),
		Email:           firstStringClaim(claims, "email", "mail"),
		DisplayName:     firstStringClaim(claims, "name", "display_name", "displayName", "nickname", "preferred_username"),
		Department:      firstStringClaim(claims, deptKeys...),
	}, nil
}

func (p *OIDCProvider) mintPrincipalFromIdentity(id ExternalIdentity) (tenant.Principal, string, error) {
	prin := tenant.Principal{
		OrgID:       id.OrgID,
		UserID:      id.PreferredUserID,
		Username:    id.Username,
		Email:       id.Email,
		DisplayName: id.DisplayName,
		Department:  id.Department,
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

func lookupClaimValue(claims map[string]any, key string) (any, bool) {
	if raw, ok := claims[key]; ok && raw != nil {
		return raw, true
	}
	if !strings.Contains(key, ".") {
		return nil, false
	}
	var cur any = claims
	for _, seg := range strings.Split(key, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists || next == nil {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func firstStringClaim(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		raw, exists := lookupClaimValue(claims, k)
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
