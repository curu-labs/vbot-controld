package ecosystem

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
)

// ProbeConnection validates connection fields and executes a live handshake against the remote MCP / Forge / Coder endpoint.
func (s *AppStore) ProbeConnection(ctx context.Context, in SaveConnectionInput, existingSecret string) (ProbeResult, error) {
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if !isSupportedConnKind(kind) {
		return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("不支持的连接类型 %q", in.Kind)}
	}

	endpoint := strings.TrimSpace(in.EndpointURL)
	if endpoint == "" {
		return ProbeResult{}, ValidationError{Msg: "请填写连接服务地址"}
	}
	if isPlaceholderEndpoint(endpoint) {
		return ProbeResult{}, ValidationError{Msg: "请填写实际可用的服务地址（当前为示例占位地址）"}
	}
	validURL, err := ssrf.ValidateExternalEndpoint(endpoint, s.allowPrivateForEndpoint(kind, endpoint))
	if err != nil {
		return ProbeResult{}, ValidationError{Msg: "服务地址不合法：" + err.Error()}
	}
	validURL = strings.TrimRight(validURL, "/")

	authHeader, authPrefix := resolveAuthHeaderAndPrefix(kind, in.AuthHeader, in.AuthPrefix)
	if IsReservedHeader(authHeader) {
		return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("请求头 %q 为系统保留头，不可覆盖", authHeader)}
	}

	secret := strings.TrimSpace(existingSecret)
	if in.Secret != nil && strings.TrimSpace(*in.Secret) != "" {
		secret = strings.TrimSpace(*in.Secret)
	}
	if (kind == ConnKindGitHub || kind == ConnKindGitea || kind == ConnKindCoder) && secret == "" {
		return ProbeResult{}, ValidationError{Msg: "请填写访问令牌 / API Key"}
	}

	cleanHeaders := make(map[string]string, len(in.Headers))
	for k, v := range in.Headers {
		tk := strings.TrimSpace(k)
		if tk == "" {
			continue
		}
		if IsReservedHeader(tk) {
			return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("请求头 %q 为系统保留头，不可设置", tk)}
		}
		if strings.ContainsAny(tk, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return ProbeResult{}, ValidationError{Msg: "请求头不能包含换行符"}
		}
		cleanHeaders[tk] = strings.TrimSpace(v)
	}

	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	tempConn := AppConnection{
		Name:        strings.TrimSpace(in.Name),
		Slug:        normalizeSlug(in.Slug, in.Name),
		Kind:        kind,
		EndpointURL: validURL,
		AuthHeader:  authHeader,
		AuthPrefix:  authPrefix,
		Headers:     cleanHeaders,
	}
	headers := buildConnectionHeaders(tempConn, secret)

	if kind == ConnKindMCPHTTP {
		return s.probeMCPConnection(probeCtx, validURL, tempConn.Slug, secret, headers)
	}
	probePath := strings.TrimSpace(in.ProbePath)
	if probePath == "" && tempConn.Slug != "" {
		if cat, cerr := s.GetCatalogApp(ctx, tempConn.Slug); cerr == nil && strings.TrimSpace(cat.ProbePath) != "" {
			probePath = strings.TrimSpace(cat.ProbePath)
		}
	}
	return s.probeHTTPAPI(probeCtx, kind, validURL, probePath, headers)
}

func (s *AppStore) probeMCPConnection(ctx context.Context, validURL, slug, secret string, headers map[string]string) (ProbeResult, error) {
	sess := &streamableMcpSession{url: validURL}
	tools, err := s.fetchAllTools(ctx, sess, headers, slug)
	if err != nil {
		if errors.Is(err, errMcpUnauthorized) {
			if secret == "" {
				return ProbeResult{}, ValidationError{Msg: "该 MCP 服务需要认证凭据（对方返回 401/403），请填写访问令牌"}
			}
			return ProbeResult{}, ValidationError{Msg: "访问令牌无效或无权限（对方返回 401/403）"}
		}
		return ProbeResult{}, ValidationError{Msg: "MCP 服务连通性校验失败：" + err.Error()}
	}
	writes := 0
	for _, t := range tools {
		if !t.ReadOnlyHint {
			writes++
		}
	}
	return ProbeResult{
		OK:      true,
		Tools:   len(tools),
		Writes:  writes,
		Message: fmt.Sprintf("连接成功，发现 %d 个 MCP 工具", len(tools)),
	}, nil
}

func (s *AppStore) probeHTTPAPI(ctx context.Context, kind, validURL, probePath string, headers map[string]string) (ProbeResult, error) {
	probePath = strings.TrimSpace(probePath)
	var probeURL string
	if probePath != "" {
		base := validURL
		if kind == ConnKindGitea && !strings.HasSuffix(base, "/api/v1") && !strings.HasPrefix(probePath, "/api/v1") {
			base += "/api/v1"
		}
		if !strings.HasPrefix(probePath, "/") {
			probePath = "/" + probePath
		}
		probeURL = base + probePath
	} else {
		switch kind {
		case ConnKindGitHub:
			probeURL = validURL + "/user"
		case ConnKindGitea:
			base := validURL
			if !strings.HasSuffix(base, "/api/v1") {
				base += "/api/v1"
			}
			probeURL = base + "/user"
		case ConnKindCoder:
			probeURL = validURL + "/api/v2/users/me"
		default:
			return ProbeResult{}, ValidationError{Msg: "缺少探活路径（probe_path），无法校验服务连通性"}
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return ProbeResult{}, ValidationError{Msg: "构建校验请求失败：" + err.Error()}
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		if !IsReservedHeader(k) {
			req.Header.Set(k, v)
		}
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return ProbeResult{}, ValidationError{Msg: "服务连通性校验失败：" + err.Error()}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("访问令牌无效或无权限（HTTP %d）", resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("服务连接校验失败（HTTP %d）", resp.StatusCode)}
	}
	return ProbeResult{OK: true, Message: "凭据与服务连通性校验通过"}, nil
}

// SaveAndVerifyConnection validates required fields, probes the remote endpoint, and then encrypts & persists the connection.
func (s *AppStore) SaveAndVerifyConnection(ctx context.Context, caller auth.Principal, in SaveConnectionInput) (AppConnection, ProbeResult, error) {
	if strings.TrimSpace(in.Name) == "" {
		return AppConnection{}, ProbeResult{}, ValidationError{Msg: "请填写连接名称"}
	}
	if strings.TrimSpace(in.EndpointURL) == "" {
		return AppConnection{}, ProbeResult{}, ValidationError{Msg: "请填写连接服务地址"}
	}
	var existingSecret string
	if strings.TrimSpace(in.ConnectionID) != "" {
		_, plain, err := s.DecryptConnectionSecret(ctx, caller, in.ConnectionID)
		if err != nil {
			return AppConnection{}, ProbeResult{}, err
		}
		existingSecret = plain
		if in.Secret != nil && strings.TrimSpace(*in.Secret) == "" {
			in.Secret = nil
		}
	}
	probeRes, err := s.ProbeConnection(ctx, in, existingSecret)
	if err != nil {
		return AppConnection{}, ProbeResult{}, err
	}
	conn, err := s.SaveConnection(ctx, caller, in)
	if err != nil {
		return AppConnection{}, ProbeResult{}, err
	}
	return conn, probeRes, nil
}
