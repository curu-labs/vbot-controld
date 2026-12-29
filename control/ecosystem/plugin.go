package ecosystem

// 插件 = 一个 MCP 工具服务 + 用户的令牌 + 选给 Bot 的工具。
//
// 平台相关的配置（默认地址、令牌前缀、连通性检查地址、设备码登录、工具别名、必须确认的工具……）
// 全部写在 hub 目录条目里，controld 只读声明办事，代码里不出现任何具体平台的判断。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
)

// 调用插件工具服务时，用这三个请求头转交"平台类型 + 平台地址 + 令牌"。名字和含义固定不变（兼容规则 5）。
const (
	HeaderUpstreamKind     = "X-Upstream-Kind"
	HeaderUpstreamEndpoint = "X-Upstream-Endpoint"
	HeaderUpstreamToken    = "X-Upstream-Token"
)

// pluginSpecVersion 是本版本 controld 认识的 plugin 块版本。
const pluginSpecVersion = 1

// ProvidesCodeHost 表示这个应用能当"代码托管连接"用（vcoder 派单时据此找连接）。
const ProvidesCodeHost = "code_host"

// PermModeSelected 表示"选中了这个工具，按默认规则处理"（只读工具自动放行，写工具要确认）。
// 配合通配 "*": "deny" 使用，就是"只开放选中的工具"。
const PermModeSelected = "default"

// permWildcard 是工具权限里的通配键：没单独设置的工具都按它处理。
const permWildcard = "*"

var toolNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// PluginSpec 是 hub 声明里的 plugin 块。
type PluginSpec struct {
	Version int `json:"version"`
	// ToolServiceURL 是默认的 MCP 工具服务地址（如 http://forge-mcp/mcp），用户可在连接上改。
	ToolServiceURL string `json:"tool_service_url"`
	// ToolAliases：工具服务里的工具名 → 给模型看的名字。有别名的工具不再带 mcp__ 前缀，
	// 多个连接提供同一别名时合并成一个工具，用 connection_id 参数区分。
	ToolAliases map[string]string `json:"tool_aliases,omitempty"`
	// AlwaysConfirm 里列出的工具（写工具服务里的工具名或别名均可）每次调用都必须由用户确认。
	AlwaysConfirm []string `json:"always_confirm,omitempty"`
}

// ConnectionSpec 是 hub 声明里的 connection 块：建连接、测连通性、设备码登录怎么做。
type ConnectionSpec struct {
	// APIPath 是平台接口相对站点地址的路径（如 Gitea 的 /api/v1）；用户填站点地址或已带该路径的地址都行。
	APIPath string `json:"api_path,omitempty"`
	// ProbePath 是测连通性时 GET 的路径（拼在 APIPath 之后），为空则不做在线检查。
	ProbePath string `json:"probe_path,omitempty"`
	// DeviceFlow 声明了就支持设备码登录（RFC 8628）。
	DeviceFlow *DeviceFlowSpec `json:"device_flow,omitempty"`
}

// DeviceFlowSpec 是设备码登录的两个地址和申请的权限范围。
type DeviceFlowSpec struct {
	DeviceCodeURL string `json:"device_code_url"`
	TokenURL      string `json:"token_url"`
	Scope         string `json:"scope,omitempty"`
}

// catalogProfile 是 app_catalog.connection_json 列的内容。
type catalogProfile struct {
	Connection *ConnectionSpec `json:"connection,omitempty"`
	Provides   []string        `json:"provides,omitempty"`
	Provider   string          `json:"provider,omitempty"`
	Family     string          `json:"family,omitempty"`
}

// decodeStrict 严格解析：不认识的字段直接报错，避免漏掉 hub 新加的安全字段（兼容规则 1）。
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func isEmptyJSON(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || string(t) == "null"
}

func validHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// parsePluginSpec 严格解析并校验 plugin 块；raw 为空返回 nil。
func parsePluginSpec(raw json.RawMessage) (*PluginSpec, error) {
	if isEmptyJSON(raw) {
		return nil, nil
	}
	var p PluginSpec
	if err := decodeStrict(raw, &p); err != nil {
		return nil, fmt.Errorf("plugin: %w", err)
	}
	if p.Version != pluginSpecVersion {
		return nil, fmt.Errorf("plugin: 不支持的 version %d（本版本只认 %d）", p.Version, pluginSpecVersion)
	}
	p.ToolServiceURL = strings.TrimSpace(p.ToolServiceURL)
	if !validHTTPURL(p.ToolServiceURL) {
		return nil, fmt.Errorf("plugin: tool_service_url %q 不是合法的 http(s) 地址", p.ToolServiceURL)
	}
	seen := map[string]bool{}
	for tool, alias := range p.ToolAliases {
		if !toolNameRE.MatchString(tool) || !toolNameRE.MatchString(alias) || strings.HasPrefix(alias, "mcp__") {
			return nil, fmt.Errorf("plugin: 工具别名 %q → %q 不合法", tool, alias)
		}
		if seen[alias] {
			return nil, fmt.Errorf("plugin: 别名 %q 重复", alias)
		}
		seen[alias] = true
	}
	return &p, nil
}

// parseConnectionSpec 严格解析并校验 connection 块；raw 为空返回 nil。
func parseConnectionSpec(raw json.RawMessage) (*ConnectionSpec, error) {
	if isEmptyJSON(raw) {
		return nil, nil
	}
	var c ConnectionSpec
	if err := decodeStrict(raw, &c); err != nil {
		return nil, fmt.Errorf("connection: %w", err)
	}
	for name, p := range map[string]*string{"api_path": &c.APIPath, "probe_path": &c.ProbePath} {
		*p = strings.TrimRight(strings.TrimSpace(*p), "/")
		if *p != "" && !strings.HasPrefix(*p, "/") {
			return nil, fmt.Errorf("connection: %s 必须以 / 开头", name)
		}
	}
	if df := c.DeviceFlow; df != nil {
		if !validHTTPURL(df.DeviceCodeURL) || !validHTTPURL(df.TokenURL) {
			return nil, errors.New("connection: device_flow 的 device_code_url / token_url 必须是合法地址")
		}
	}
	return &c, nil
}

// encodeCatalogDeclarations 把解析好的声明编码成存库用的两列。
func encodeCatalogDeclarations(plugin *PluginSpec, prof catalogProfile) (pluginJSON, connectionJSON string) {
	if plugin != nil {
		b, _ := json.Marshal(plugin)
		pluginJSON = string(b)
	}
	if prof.Connection != nil || len(prof.Provides) > 0 || prof.Provider != "" || prof.Family != "" {
		b, _ := json.Marshal(prof)
		connectionJSON = string(b)
	}
	return pluginJSON, connectionJSON
}

// catalogDeclarations 从 SaveCatalogAppInput 里取出并校验插件相关声明。
func catalogDeclarations(in SaveCatalogAppInput) (pluginJSON, connectionJSON string, err error) {
	plugin, err := parsePluginSpec(in.Plugin)
	if err != nil {
		return "", "", err
	}
	conn, err := parseConnectionSpec(in.Connection)
	if err != nil {
		return "", "", err
	}
	prof := catalogProfile{Connection: conn, Provider: strings.TrimSpace(in.Provider), Family: strings.TrimSpace(in.Family)}
	for _, p := range in.Provides {
		if p = strings.TrimSpace(p); p != "" && !slices.Contains(prof.Provides, p) {
			prof.Provides = append(prof.Provides, p)
		}
	}
	pluginJSON, connectionJSON = encodeCatalogDeclarations(plugin, prof)
	return pluginJSON, connectionJSON, nil
}

// hubCatalogDeclarations 是 hub 条目的完整校验（同步入库时用）：类型名合法、声明严格解析，
// 且非内置类型必须带 plugin 块——否则这种连接建好了也没法调用。
func hubCatalogDeclarations(in SaveCatalogAppInput) (pluginJSON, connectionJSON string, err error) {
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = ConnKindMCPHTTP
	}
	if !catalogKindRE.MatchString(kind) {
		return "", "", fmt.Errorf("不支持的 kind %q", in.Kind)
	}
	if pluginJSON, connectionJSON, err = catalogDeclarations(in); err != nil {
		return "", "", err
	}
	if !isBuiltinKind(kind) && pluginJSON == "" {
		return "", "", fmt.Errorf("kind %q 不是内置类型（mcp_http / coder），必须声明 plugin", kind)
	}
	return pluginJSON, connectionJSON, nil
}

// ValidateHubCatalogApp 供 hub 仓库校验使用，规则与同步入库完全一致。
func ValidateHubCatalogApp(in SaveCatalogAppInput) error {
	_, _, err := hubCatalogDeclarations(in)
	return err
}

// isBuiltinKind 是 controld 自己认识的两种连接类型：通用 MCP 直连和 Coder。其余类型都必须由 hub 声明。
func isBuiltinKind(kind string) bool {
	return kind == ConnKindMCPHTTP || kind == ConnKindCoder
}

// Provides 判断目录条目是否声明了某种用途。
func (a CatalogApp) ProvidesCapability(capability string) bool {
	return slices.Contains(a.Provides, capability)
}

// declarationForKind 找声明了某个连接类型的目录条目：优先按 slug 精确匹配，其次取第一个同类型条目
// （兼容用户手工建、slug 不是标准名的连接）。只用于非内置类型。
func (s *AppStore) declarationForKind(ctx context.Context, slug, kind string) (CatalogApp, bool) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" || isBuiltinKind(kind) {
		return CatalogApp{}, false
	}
	if slug = strings.TrimSpace(slug); slug != "" {
		var rec controldb.AppCatalogRecord
		if err := s.gdb.WithContext(ctx).Where("LOWER(slug) = LOWER(?) AND kind = ?", slug, kind).First(&rec).Error; err == nil {
			return fromDBAppCatalog(rec), true
		}
	}
	var rec controldb.AppCatalogRecord
	if err := s.gdb.WithContext(ctx).Where("kind = ?", kind).Order("app_id ASC").First(&rec).Error; err != nil {
		return CatalogApp{}, false
	}
	return fromDBAppCatalog(rec), true
}

// connectionDeclaration 返回连接对应的 hub 声明。
func (s *AppStore) connectionDeclaration(ctx context.Context, conn AppConnection) (CatalogApp, bool) {
	return s.declarationForKind(ctx, conn.Slug, conn.Kind)
}

// PluginToolServiceURL 返回连接所属插件声明的通用 MCP 工具服务地址（如 http://forge-mcp/mcp）。
// 不是插件连接或没有声明时返回空字符串。controld 派单给 vcoder-cloud 时会把它随任务带上。
func (s *AppStore) PluginToolServiceURL(ctx context.Context, conn AppConnection) string {
	plugin, ok := s.pluginOf(ctx, conn)
	if !ok || plugin == nil {
		return ""
	}
	return strings.TrimSpace(plugin.ToolServiceURL)
}

// pluginOf 返回连接所属插件的声明；不是插件连接时 ok 为 false。
func (s *AppStore) pluginOf(ctx context.Context, conn AppConnection) (*PluginSpec, bool) {
	decl, ok := s.connectionDeclaration(ctx, conn)
	if !ok || decl.Plugin == nil {
		return nil, false
	}
	return decl.Plugin, true
}

// mcpTarget 描述一次 MCP 调用发往哪里、带什么请求头。
type mcpTarget struct {
	sess    *streamableMcpSession
	headers map[string]string
	plugin  *PluginSpec // 非 nil 表示插件连接
}

// resolveMcpTarget 给连接算出 MCP 调用目标：
//   - mcp_http：直连用户填的地址，带用户配置的认证头；
//   - 插件连接：发往工具服务地址，只带三个约定请求头转交平台信息，令牌不加任何前缀；
//   - 其他：不是 MCP 连接，ok 为 false。
func (s *AppStore) resolveMcpTarget(ctx context.Context, conn AppConnection, secret string) (mcpTarget, bool) {
	if conn.Kind == ConnKindMCPHTTP {
		return mcpTarget{sess: s.getOrCreateSession(conn, conn.EndpointURL, nil), headers: buildConnectionHeaders(conn, secret)}, true
	}
	plugin, ok := s.pluginOf(ctx, conn)
	if !ok {
		return mcpTarget{}, false
	}
	serviceURL := strings.TrimRight(plugin.ToolServiceURL, "/")
	var client *http.Client
	if custom := strings.TrimRight(conn.ToolServiceURL, "/"); custom != "" && custom != serviceURL {
		// 用户自己改的地址走带 SSRF 防护的客户端（保存时也校验过）。
		serviceURL = custom
	} else {
		// hub / 管理员声明的工具服务通常部署在集群内网，属于平台配置，用不带内网拦截的客户端。
		client = s.trustedToolClient
	}
	headers := map[string]string{
		HeaderUpstreamKind:     conn.Kind,
		HeaderUpstreamEndpoint: conn.EndpointURL,
		HeaderUpstreamToken:    secret,
	}
	return mcpTarget{sess: s.getOrCreateSession(conn, serviceURL, client), headers: headers, plugin: plugin}, true
}

// newTrustedToolClient 是访问平台声明的工具服务用的客户端（提 PR 之类的调用可能较慢，给足时间）。
func newTrustedToolClient() *http.Client {
	return &http.Client{Timeout: 2 * time.Minute}
}

// annotatePluginTools 按插件声明给工具补上别名和"必须确认"标记。
func annotatePluginTools(tools []RemoteMcpTool, plugin *PluginSpec) []RemoteMcpTool {
	if plugin == nil {
		return tools
	}
	out := make([]RemoteMcpTool, len(tools))
	for i, t := range tools {
		if alias, ok := plugin.ToolAliases[t.Name]; ok {
			t.ExposedName = alias
		}
		t.AlwaysConfirm = t.Destructive || slices.Contains(plugin.AlwaysConfirm, t.Name) ||
			(t.ExposedName != "" && slices.Contains(plugin.AlwaysConfirm, t.ExposedName))
		out[i] = t
	}
	return out
}

// ToolPermFor 取某个工具的权限设置：先看工具自己的，没有再看通配 "*"。
func ToolPermFor(perms map[string]string, tool string) string {
	if v, ok := perms[tool]; ok {
		return v
	}
	return perms[permWildcard]
}

// Targets 返回路由背后所有可选的连接；普通工具就是它自己，别名工具是合并进来的所有连接。
func (r ResolvedMcpRoute) Targets() []ResolvedMcpRoute {
	if len(r.Choices) > 0 {
		return r.Choices
	}
	return []ResolvedMcpRoute{r}
}

// Pick 按调用参数里的 connection_id 选出实际要调用的连接，并把 connection_id 从参数里摘掉
// （工具服务不认识这个参数）。普通工具原样返回。
func (r ResolvedMcpRoute) Pick(rawArgs json.RawMessage) (ResolvedMcpRoute, json.RawMessage, error) {
	if len(r.Choices) == 0 {
		return r, rawArgs, nil
	}
	var fields map[string]json.RawMessage
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &fields); err != nil {
			return ResolvedMcpRoute{}, nil, fmt.Errorf("invalid %s arguments: %w", r.ExposedName, err)
		}
	}
	var connID string
	if raw, ok := fields["connection_id"]; ok {
		_ = json.Unmarshal(raw, &connID)
		delete(fields, "connection_id")
	}
	if fields == nil {
		fields = map[string]json.RawMessage{}
	}
	stripped, _ := json.Marshal(fields)
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return r.Choices[0], stripped, nil
	}
	for _, c := range r.Choices {
		if c.ConnectionID == connID {
			return c, stripped, nil
		}
	}
	names := make([]string, 0, len(r.Choices))
	for _, c := range r.Choices {
		names = append(names, c.ConnectionID+"（"+c.ServerName+"）")
	}
	return ResolvedMcpRoute{}, nil, fmt.Errorf("connection_id %q 没有授权给本 Bot，可选：%s", connID, strings.Join(names, "、"))
}

// withConnectionIDParam 给别名工具的参数说明加上可选的 connection_id，告诉模型有哪些连接可选。
func withConnectionIDParam(schema json.RawMessage, choices []ResolvedMcpRoute) json.RawMessage {
	var obj map[string]any
	if json.Unmarshal(schema, &obj) != nil || obj == nil {
		obj = map[string]any{"type": "object"}
	}
	props, _ := obj["properties"].(map[string]any)
	if props == nil {
		props = map[string]any{}
	}
	opts := make([]string, 0, len(choices))
	for _, c := range choices {
		opts = append(opts, c.ConnectionID+"="+c.ServerName)
	}
	props["connection_id"] = map[string]any{
		"type":        "string",
		"description": fmt.Sprintf("可选，指定使用哪个连接（%s），不填默认用 %s", strings.Join(opts, "，"), choices[0].ConnectionID),
	}
	obj["properties"] = props
	out, err := json.Marshal(obj)
	if err != nil {
		return schema
	}
	return out
}
