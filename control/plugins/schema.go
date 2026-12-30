// Package plugins implements the declarative plugin engine for vbot-controld.
//
// A plugin declaration is a JSON document (format "vbot.plugin/1") shipped by
// vbot-hub under plugins/<slug>.json. It describes a set of tools for one
// platform: which HTTP endpoint each tool calls, how to fill the request from
// user parameters, and how to map the response back into a structured result.
// The engine in this package interprets such declarations; declarations carry
// data only and can never express arbitrary logic (no conditionals, no loops
// beyond the restricted body_list primitive).
package plugins

import "encoding/json"

// FormatVersion is the declaration format understood by this engine.
// Adding a new primitive bumps this value; older declarations stay executable.
const FormatVersion = "vbot.plugin/1"

// PluginDecl is the top-level structure of plugins/<slug>.json.
type PluginDecl struct {
	Format      string   `json:"format"`
	Slug        string   `json:"slug"`
	Family      string   `json:"family,omitempty"`
	Title       string   `json:"title"`
	Icon        string   `json:"icon,omitempty"`
	Description string   `json:"description"`
	Provider    string   `json:"provider,omitempty"` // "vbot" | "official"
	Auth        AuthDecl `json:"auth"`
	// HostApp 非空时该插件不是独立应用：工具挂在宿主应用（如 github-mcp）的连接上，
	// 共享宿主连接的凭据与授权，不再单独连接。
	HostApp string `json:"host_app,omitempty"`
	// EndpointFromHost 非空时 REST 基址 = 宿主连接端点 origin + 该路径（如 Gitea 的 /api/v1）；
	// 为空时用 Auth.DefaultEndpoint。
	EndpointFromHost string            `json:"endpoint_from_host,omitempty"`
	Dispatch         *DispatchDecl     `json:"dispatch,omitempty"`
	SecretBindings   map[string]string `json:"secret_bindings,omitempty"` // alias -> connection slug
	Probe            *RequestDecl      `json:"probe,omitempty"`
	Tools            []ToolDecl        `json:"tools"`
}

// AuthDecl renders the connection form and drives token injection.
type AuthDecl struct {
	Type            string `json:"type"` // "token" | "oauth" | "none"
	DefaultEndpoint string `json:"default_endpoint"`
	TokenHeader     string `json:"token_header,omitempty"`
	TokenPrefix     string `json:"token_prefix,omitempty"`
	TokenHint       string `json:"token_hint,omitempty"`
}

// DispatchDecl marks the plugin as usable by the vcoder dispatch pipeline.
type DispatchDecl struct {
	Capable   bool   `json:"capable"`
	ForgeKind string `json:"forge_kind"` // literal sent to vcoder-cloud ("github"/"gitea")
}

// ToolDecl is one tool entry inside PluginDecl.Tools.
type ToolDecl struct {
	Name          string                `json:"name"`
	Description   string                `json:"description,omitempty"`
	Write         bool                  `json:"write,omitempty"`
	AlwaysConfirm bool                  `json:"always_confirm,omitempty"`
	Taint         bool                  `json:"taint,omitempty"`
	InputSchema   json.RawMessage       `json:"input_schema,omitempty"`
	Derivations   map[string]Derivation `json:"derivations,omitempty"`
	PreRequests   []PreRequest          `json:"pre_requests,omitempty"`
	Request       RequestDecl           `json:"request"`
	Pagination    *PaginationDecl       `json:"pagination,omitempty"`
	Filter        []FilterRule          `json:"filter,omitempty"`
	ResponseMap   *ResponseMapDecl      `json:"response_map,omitempty"`
	BodyList      *BodyListDecl         `json:"body_list,omitempty"`
	Preview       *PreviewDecl          `json:"preview,omitempty"`
	SuccessText   string                `json:"success_text,omitempty"`
	Effects       *EffectsDecl          `json:"effects,omitempty"`
}

// Derivation derives a variable from a user parameter with a fixed op.
type Derivation struct {
	From string `json:"from"`
	Op   string `json:"op"` // split_prefix | split_suffix | trim | lower | upper
	Sep  string `json:"sep,omitempty"`
}

// PreRequest runs before the main request; extracted values feed the variable table.
type PreRequest struct {
	ID      string            `json:"id"`
	Request RequestDecl       `json:"request"`
	Extract map[string]string `json:"extract,omitempty"` // var name -> JSONPath into response
}

// RequestDecl is the restricted HTTP request template (primitive 1).
type RequestDecl struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Query   map[string]string `json:"query,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    map[string]any    `json:"body,omitempty"`
}

// PaginationDecl loops the main request until a named stop policy fires.
type PaginationDecl struct {
	PageParam    string   `json:"page_param"`
	PerPageParam string   `json:"per_page_param,omitempty"`
	PageSize     int      `json:"page_size"`
	MaxFetch     int      `json:"max_fetch,omitempty"`
	ItemsPath    string   `json:"items_path,omitempty"`
	StopWhen     []string `json:"stop_when,omitempty"` // page_shorter_than_page_size | limit_reached | empty_page
}

// FilterRule discards aggregated items with a named predicate (no expression evaluation).
type FilterRule struct {
	Field    string `json:"field"` // JSONPath into the item
	Op       string `json:"op"`    // eq | eq_ignore_case | contains | prefix | suffix | in | neq
	Arg      string `json:"arg,omitempty"`
	Optional bool   `json:"optional,omitempty"`
}

// ResponseMapDecl reshapes the response into the tool output.
type ResponseMapDecl struct {
	Type      string            `json:"type,omitempty"` // "list" | "object"
	ItemsPath string            `json:"items_path,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"` // out name -> JSONPath
	Fallbacks map[string]string `json:"fallbacks,omitempty"`
	Coerce    map[string]string `json:"coerce,omitempty"` // out name -> int | bool | string
	// Extras merges named values from the variable table (pre-request extracts,
	// derivations, arguments) into the mapped output. Only valid for type=object.
	Extras map[string]string `json:"extras,omitempty"`
}

// BodyListDecl is the restricted foreach: map a user array parameter into the
// request body one item at a time. It is the only list-processing primitive.
type BodyListDecl struct {
	From         string         `json:"from"` // array-typed parameter name
	Item         map[string]any `json:"item"`
	ItemRequired []string       `json:"item_required,omitempty"`
	SkipInvalid  bool           `json:"skip_invalid,omitempty"`
}

// PreviewDecl renders the approval card for write tools.
type PreviewDecl struct {
	Title  string            `json:"title,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
}

// EffectsDecl declares post-call side effects (deliverable / task tracking).
type EffectsDecl struct {
	OnSuccess []EffectDecl `json:"on_success,omitempty"`
}

// EffectDecl is one side effect; Type is a closed enum.
type EffectDecl struct {
	Type      string `json:"type"` // deliverable | track_task
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name,omitempty"`
	TargetRef string `json:"target_ref,omitempty"`
	RemoteID  string `json:"remote_id,omitempty"`
	Title     string `json:"title,omitempty"`
	Timeout   string `json:"timeout,omitempty"`
	Poll      string `json:"poll,omitempty"`
	OnFail    string `json:"on_fail,omitempty"` // best_effort | fail_call
}

// PollDecl is the plugin-level remote state translation table.
type PollDecl struct {
	Request RequestDecl          `json:"request"`
	States  map[string]PollState `json:"states"`
}

// PollState expresses one remote status: summary text, terminal flag, gate flag.
type PollState struct {
	Summary     string      `json:"summary"`
	Terminal    bool        `json:"terminal,omitempty"`
	Gate        bool        `json:"gate,omitempty"`
	Deliverable *EffectDecl `json:"deliverable,omitempty"`
}
