package ecosystem

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var outboundSecretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"api_key", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`)},
	{"aws_access_key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
	{"bearer_token", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}`)},
	{"private_key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
}

// CheckOutboundToolArgs inspects outbound external tool JSON arguments for accidental secret
// or credential exfiltration (API keys, cloud access keys, GitHub PATs, Bearer tokens, PEM
// private keys, JWTs) before dispatching requests outside the control plane.
func CheckOutboundToolArgs(rawArgs json.RawMessage) error {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return scanOutboundString(string(trimmed))
	}
	return walkOutboundValue(parsed)
}

func walkOutboundValue(v any) error {
	switch t := v.(type) {
	case string:
		return scanOutboundString(t)
	case []any:
		for _, item := range t {
			if err := walkOutboundValue(item); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, val := range t {
			if err := walkOutboundValue(val); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanOutboundString(s string) error {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	for _, p := range outboundSecretPatterns {
		if p.re.MatchString(s) {
			return fmt.Errorf("外发工具参数疑似包含敏感密钥（%s），已由出站 DLP 拦截", p.name)
		}
	}
	return nil
}
