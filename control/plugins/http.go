package plugins

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	maxResponseBytes = 8 << 20 // 8 MiB, same cap as connectors/gitforge
	requestTimeout   = 45 * time.Second
)

// Doer performs HTTP requests. It is an interface so tests can inject a
// mock transport and so the executor never dials outside the SSRF-guarded
// client supplied by the caller.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// ConnectionInfo is the per-call connection context handed to the executor.
type ConnectionInfo struct {
	Slug        string // plugin slug, selects the declaration
	EndpointURL string // real platform base URL
	AuthHeader  string
	AuthPrefix  string
	Token       string
	Headers     map[string]string
}

// httpCall renders one RequestDecl and performs the HTTP call.
// It returns the decoded JSON body (or nil for an empty 2xx body).
func httpCall(ctx context.Context, client Doer, conn ConnectionInfo, req RequestDecl, vars VarSource, resolver SecretResolver, refs SecretRefSet) (any, error) {
	path, err := renderPath(req.Path, vars)
	if err != nil {
		return nil, err
	}
	query, err := renderQuery(req.Query, vars)
	if err != nil {
		return nil, err
	}
	bodyVal, err := renderValue(req.Body, vars)
	if err != nil {
		return nil, err
	}
	bodyMap, ok := bodyVal.(map[string]any)
	if !ok && bodyVal != nil {
		return nil, validationErrf("request body must be an object")
	}

	// Resolve ${secret:...} refs in body values and declared headers. Refs are
	// only ever allowed in these two places; validateRequest already rejected
	// them in path/query.
	if bodyMap != nil {
		if err := resolveSecretsIn(bodyMap, resolver, refs); err != nil {
			return nil, err
		}
	}
	hdrs := map[string]string{}
	for k, v := range req.Headers {
		rv, err := renderTemplate(v, vars)
		if err != nil {
			return nil, err
		}
		if strings.Contains(rv, secretPrefix) {
			rv, err = resolveSecretString(rv, resolver, refs)
			if err != nil {
				return nil, err
			}
		}
		hdrs[k] = rv
	}

	target := strings.TrimRight(conn.EndpointURL, "/") + path
	if query != "" {
		target += "?" + query
	}
	var reader io.Reader
	if bodyMap != nil {
		raw, err := json.Marshal(bodyMap)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, target, reader)
	if err != nil {
		return nil, validationErrf("build request: %v", err)
	}
	httpReq.Header.Set("Accept", "application/json")
	if bodyMap != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	for k, v := range conn.Headers {
		httpReq.Header.Set(k, v)
	}
	for k, v := range hdrs {
		httpReq.Header.Set(k, v)
	}
	if conn.Token != "" && conn.AuthHeader != "" {
		httpReq.Header.Set(conn.AuthHeader, conn.AuthPrefix+conn.Token)
	}

	if client == nil {
		return nil, validationErrf("no HTTP client configured")
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("plugin request %s %s failed: %w", req.Method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read plugin response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(string(raw))
		if len(snippet) > 512 {
			snippet = snippet[:512]
		}
		// Never echo the token: the snippet is response body, not request headers.
		return nil, fmt.Errorf("plugin endpoint %s %s returned HTTP %d: %s", req.Method, path, resp.StatusCode, snippet)
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, validationErrf("plugin response is not valid JSON: %v", err)
	}
	return decoded, nil
}

// resolveSecretsIn walks a rendered body and substitutes ${secret:...} tokens.
// User-supplied argument values are already plain strings at this point and
// never contain unexpanded secret tokens, so this only touches declaration
// templates — a model cannot smuggle a secret ref through tool arguments.
func resolveSecretsIn(body map[string]any, resolver SecretResolver, refs SecretRefSet) error {
	for k, v := range body {
		switch t := v.(type) {
		case string:
			if strings.Contains(t, secretPrefix) {
				rv, err := resolveSecretString(t, resolver, refs)
				if err != nil {
					return fmt.Errorf("body.%s: %w", k, err)
				}
				body[k] = rv
			}
		case map[string]any:
			if err := resolveSecretsIn(t, resolver, refs); err != nil {
				return fmt.Errorf("body.%s: %w", k, err)
			}
		}
	}
	return nil
}

// resolveSecretString substitutes every ${secret:...} token in s.
func resolveSecretString(s string, resolver SecretResolver, refs SecretRefSet) (string, error) {
	var sb strings.Builder
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], secretPrefix) {
			end := strings.IndexByte(s[i:], '}')
			if end < 0 {
				return "", validationErrf("unterminated secret ref in %q", s)
			}
			ref, err := ParseSecretRef(s[i+len(secretPrefix) : i+end])
			if err != nil {
				return "", err
			}
			val, err := refs.Resolve(ref, resolver)
			if err != nil {
				return "", err
			}
			sb.WriteString(val)
			i += end + 1
			continue
		}
		sb.WriteByte(s[i])
		i++
	}
	return sb.String(), nil
}
