package ecosystem

import "testing"

func TestForgeEndpointDerivation(t *testing.T) {
	cases := []struct {
		kind, endpoint string
		mcp            bool
		forge, apiBase string
	}{
		// 新格式：填 MCP 地址，REST 地址由它推出。
		{ConnKindGitHub, "https://api.githubcopilot.com/mcp", true, "https://api.github.com", "https://api.github.com"},
		{ConnKindGitHub, "https://api.githubcopilot.com/mcp/readonly", true, "https://api.github.com", "https://api.github.com"},
		{ConnKindGitea, "https://gitea.example.com/mcp", true, "https://gitea.example.com", "https://gitea.example.com/api/v1"},
		{ConnKindGitea, "https://x.example.com/gitea/mcp/", true, "https://x.example.com/gitea", "https://x.example.com/gitea/api/v1"},
		// 老格式：填 REST 地址，没有 MCP 工具。
		{ConnKindGitHub, "https://api.github.com", false, "https://api.github.com", "https://api.github.com"},
		{ConnKindGitHub, "", false, "https://api.github.com", "https://api.github.com"},
		{ConnKindGitea, "https://gitea.example.com", false, "https://gitea.example.com", "https://gitea.example.com/api/v1"},
		{ConnKindGitea, "https://gitea.example.com/api/v1", false, "https://gitea.example.com/api/v1", "https://gitea.example.com/api/v1"},
		{ConnKindGitea, "https://mcphost.example.com/mcpx", false, "https://mcphost.example.com/mcpx", "https://mcphost.example.com/mcpx/api/v1"},
		// mcp_http 总是 MCP；coder 从不是。
		{ConnKindMCPHTTP, "https://tracker.example.com/rpc", true, "", ""},
		{ConnKindCoder, "https://coder.example.com/mcp", false, "", ""},
	}
	for _, c := range cases {
		conn := AppConnection{Kind: c.kind, EndpointURL: c.endpoint}
		if got := conn.HasMCP(); got != c.mcp {
			t.Errorf("%s %q HasMCP = %v, want %v", c.kind, c.endpoint, got, c.mcp)
		}
		if c.kind != ConnKindGitHub && c.kind != ConnKindGitea {
			continue
		}
		if got := conn.ForgeEndpoint(); got != c.forge {
			t.Errorf("%s %q ForgeEndpoint = %q, want %q", c.kind, c.endpoint, got, c.forge)
		}
		if got := conn.ForgeAPIBase(); got != c.apiBase {
			t.Errorf("%s %q ForgeAPIBase = %q, want %q", c.kind, c.endpoint, got, c.apiBase)
		}
	}
}
