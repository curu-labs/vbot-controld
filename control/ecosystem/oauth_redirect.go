package ecosystem

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// OAuthCallbackPath 是 controld 接收第三方 OAuth 授权回调的路径。
const OAuthCallbackPath = "/auth/mcp/oauth/callback"

// NormalizePublicURL 校验并规整 VBOT_PUBLIC_URL：必须是带主机的 http(s) 地址，
// 去掉末尾斜杠；不允许带查询串或片段。空字符串表示未配置，原样返回。
func NormalizePublicURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("public url %q 不合法: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("public url %q 必须是 http:// 或 https:// 开头并包含主机", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("public url %q 不能带查询参数或片段", raw)
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

// ResolveOAuthRedirectURI 决定发给第三方的 redirect_uri，优先级：
//  1. 调用方显式传入的地址；
//  2. 配置的对外公开地址（VBOT_PUBLIC_URL），上线时应配置它，白名单只需填一个固定地址；
//  3. 客户端连接控制面所用的来源（开发环境兜底，经代理时可能与公网地址不一致）。
//
// 三者都为空时返回空串，此时授权链接不带 redirect_uri。
func ResolveOAuthRedirectURI(explicit, publicURL, requestOrigin string) string {
	if v := strings.TrimSpace(explicit); v != "" {
		return v
	}
	if v := strings.TrimRight(strings.TrimSpace(publicURL), "/"); v != "" {
		return v + OAuthCallbackPath
	}
	if v := strings.TrimRight(strings.TrimSpace(requestOrigin), "/"); v != "" {
		return v + OAuthCallbackPath
	}
	return ""
}

// IsLoopbackOrigin 判断 origin 的主机是否为 localhost / 回环 IP。
func IsLoopbackOrigin(origin string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
