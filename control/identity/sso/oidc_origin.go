package sso

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/curu-labs/vbot-controld/tenant"
	"net/url"
	"strings"
)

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
