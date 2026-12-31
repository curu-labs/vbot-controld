package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/channel"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/remotetask"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humagin"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

func init() {
	// Keep OpenAPI array schemas non-nullable (`type: array`, not `type: [array, null]`)
	// to match VBot C2 client types. Handlers always initialize slices to non-nil empty slices.
	huma.DefaultArrayNullable = false
	huma.NewError = newVBotHumaError
	huma.NewErrorWithContext = newVBotHumaErrorWithContext
}

// vbotHumaError implements huma.StatusError and marshals directly to VBot C2's
// uniform response.ErrorBody JSON (`{"code", "message", "request_id"}`).
type vbotHumaError struct {
	status    int
	Code      string `json:"code" enum:"invalid_argument,unauthorized,forbidden,not_found,conflict,quota_exceeded,internal_error"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

func (e *vbotHumaError) Error() string  { return e.Message }
func (e *vbotHumaError) GetStatus() int { return e.status }

// MarshalJSON ensures vbotHumaError always encodes identically to response.ErrorBody.
func (e *vbotHumaError) MarshalJSON() ([]byte, error) {
	return json.Marshal(response.ErrorBody{
		Code:      e.Code,
		Message:   e.Message,
		RequestID: e.RequestID,
	})
}

func newVBotHumaError(status int, msg string, errs ...error) huma.StatusError {
	return newVBotHumaErrorWithContext(nil, status, msg, errs...)
}

func newVBotHumaErrorWithContext(hctx huma.Context, status int, msg string, errs ...error) huma.StatusError {
	// Map Huma's default 422 validation status to HTTP 400 invalid_argument to preserve C2 contract parity.
	if status == http.StatusUnprocessableEntity {
		status = http.StatusBadRequest
	}
	return &vbotHumaError{
		status:    status,
		Code:      response.CodeForStatus(status),
		Message:   formatVBotErrorMessage(status, msg, errs),
		RequestID: humaRequestID(hctx),
	}
}

func formatVBotErrorMessage(status int, msg string, errs []error) string {
	var details []string
	for _, err := range errs {
		if err == nil {
			continue
		}
		if s := strings.TrimSpace(err.Error()); s != "" {
			details = append(details, s)
		}
	}
	msg = strings.TrimSpace(msg)
	if len(details) == 0 {
		if msg != "" {
			return msg
		}
		return http.StatusText(status)
	}
	if msg == "" {
		return strings.Join(details, "; ")
	}
	return msg + ": " + strings.Join(details, "; ")
}

func humaRequestID(hctx huma.Context) string {
	if hctx == nil {
		return ""
	}
	if id := telemetry.RequestIDFromContext(hctx.Context()); id != "" {
		return id
	}
	return strings.TrimSpace(hctx.Header(response.HeaderRequestID))
}

func humaCaller(ctx context.Context) auth.Principal {
	caller, _ := auth.LookupContext(ctx)
	return caller
}

func humaHTTPError(ctx context.Context, he *httpError) error {
	if he == nil {
		return nil
	}
	code := he.Code
	if code == "" {
		code = response.CodeForStatus(he.Status)
	}
	return &vbotHumaError{
		status:    he.Status,
		Code:      code,
		Message:   he.Message,
		RequestID: telemetry.RequestIDFromContext(ctx),
	}
}

func humaDomainError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var se huma.StatusError
	if errors.As(err, &se) {
		return err
	}
	return humaHTTPError(ctx, domainHTTPError(err))
}

// --- Reusable C2 OpenAPI Schema Types ---

// JSONObject represents a free-form JSON object (`type: object, additionalProperties: true`).
type JSONObject struct {
	_    struct{} `additionalProperties:"true"`
	data map[string]any
}

func newJSONObject(m map[string]any) JSONObject {
	return JSONObject{data: m}
}

func (j JSONObject) Map() map[string]any {
	if j.data == nil {
		return map[string]any{}
	}
	return j.data
}

func (j JSONObject) MarshalJSON() ([]byte, error) {
	if j.data == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(j.data)
}

func (j *JSONObject) UnmarshalJSON(b []byte) error {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" || trimmed == "null" {
		j.data = map[string]any{}
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	if m == nil {
		m = map[string]any{}
	}
	j.data = m
	return nil
}

type jsonObjectOutput struct {
	Body JSONObject
}

// OkResponse is the standard response body `{ok: true}`.
type OkResponse struct {
	OK bool `json:"ok"`
}

type okOutput struct {
	Body OkResponse
}

// StatusOkResponse is the standard response body `{status: "ok"}`.
type StatusOkResponse struct {
	Status string `json:"status" const:"ok"`
}

type statusOkOutput struct {
	Body StatusOkResponse
}

// CancelledResponse is the standard response body `{cancelled: true}`.
type CancelledResponse struct {
	Cancelled bool `json:"cancelled"`
}

type cancelledOutput struct {
	Body CancelledResponse
}

// RevokeSessionsResponse is returned when revoking all sessions for a user.
type RevokeSessionsResponse struct {
	OK              bool  `json:"ok"`
	RevokedSessions int64 `json:"revoked_sessions"`
}

type revokeSessionsOutput struct {
	Body RevokeSessionsResponse
}

// DeletedResponse is the standard response body for DELETE endpoints.
type DeletedResponse struct {
	Deleted bool `json:"deleted"`
}

type deletedOutput struct {
	Body DeletedResponse
}

// ToggleEnabledRequest is the standard request body for admin `/toggle` endpoints.
type ToggleEnabledRequest struct {
	Enabled bool `json:"enabled,omitempty"`
}

// --- Custom Huma Schema Registry & Naming ---

var schemaNameOverrides = map[reflect.Type]string{
	reflect.TypeFor[vbotHumaError]():              "ErrorBody",
	reflect.TypeFor[channel.Adapter]():            "ChannelAdapter",
	reflect.TypeFor[channel.SaveAdapterInput]():   "SaveChannelAdapterInput",
	reflect.TypeFor[remotetask.Engine]():          "RemoteTaskEngine",
	reflect.TypeFor[remotetask.SaveEngineInput](): "SaveRemoteTaskEngineInput",
	reflect.TypeFor[remotetask.Workspace]():       "RemoteWorkspaceSummary",
	reflect.TypeFor[remotetask.Task]():            "RemoteTask",
	reflect.TypeFor[remotetask.PendingGate]():     "RemoteTaskPendingGate",
	reflect.TypeFor[remotetask.TaskDetail]():      "RemoteTaskDetail",
	reflect.TypeFor[runner.AdminRunnerSummary]():  "AdminRunnerItem",
}

func vbotSchemaNamer(t reflect.Type, hint string) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if name, ok := schemaNameOverrides[t]; ok {
		return name
	}
	return huma.DefaultSchemaNamer(t, hint)
}

type deviceGrantSchema struct{}

func (deviceGrantSchema) Schema(r huma.Registry) *huma.Schema {
	if _, ok := r.Map()["DeviceGrant"]; !ok {
		s := &huma.Schema{
			Type: huma.TypeString,
			Enum: []any{string(api.GrantNever), string(api.GrantAsk), string(api.GrantEdit), string(api.GrantAll)},
		}
		s.PrecomputeMessages()
		r.Map()["DeviceGrant"] = s
	}
	return &huma.Schema{Ref: "#/components/schemas/DeviceGrant"}
}

type activityPhaseSchema struct{}

func (activityPhaseSchema) Schema(r huma.Registry) *huma.Schema {
	if _, ok := r.Map()["ActivityPhase"]; !ok {
		s := &huma.Schema{
			Type: huma.TypeString,
			Enum: []any{
				string(api.PhaseWorking),
				string(api.PhaseWaitingApproval),
				string(api.PhaseWaitingQuestion),
				string(api.PhaseWaitingTakeover),
				string(api.PhaseIdle),
			},
		}
		s.PrecomputeMessages()
		r.Map()["ActivityPhase"] = s
	}
	return &huma.Schema{Ref: "#/components/schemas/ActivityPhase"}
}

type plainIntSchema struct{}

func (plainIntSchema) Schema(_ huma.Registry) *huma.Schema {
	return &huma.Schema{Type: huma.TypeInteger}
}

// vbotSchemaRegistry wraps Huma's default map registry to keep object schemas
// forward-compatible (omitting `additionalProperties: false` unless explicitly
// opted in, while preserving explicit `additionalProperties: true`).
type vbotSchemaRegistry struct {
	huma.Registry
}

func newVBotSchemaRegistry() *vbotSchemaRegistry {
	base := huma.NewMapRegistry("#/components/schemas/", vbotSchemaNamer)
	base.RegisterTypeAlias(reflect.TypeFor[int](), reflect.TypeFor[plainIntSchema]())
	base.RegisterTypeAlias(reflect.TypeFor[api.DeviceGrant](), reflect.TypeFor[deviceGrantSchema]())
	base.RegisterTypeAlias(reflect.TypeFor[api.ActivityPhase](), reflect.TypeFor[activityPhaseSchema]())
	base.RegisterTypeAlias(reflect.TypeFor[json.RawMessage](), reflect.TypeFor[JSONObject]())
	return &vbotSchemaRegistry{Registry: base}
}

func (r *vbotSchemaRegistry) Schema(t reflect.Type, allowRef bool, hint string) *huma.Schema {
	s := r.Registry.Schema(t, allowRef, hint)
	seen := make(map[*huma.Schema]bool)
	stripFalseAdditionalProps(s, seen)
	for _, registered := range r.Registry.Map() {
		stripFalseAdditionalProps(registered, seen)
	}
	return s
}

func (r *vbotSchemaRegistry) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.Registry.Map())
}

func (r *vbotSchemaRegistry) MarshalYAML() (any, error) {
	return r.Registry.Map(), nil
}

func stripFalseAdditionalProps(s *huma.Schema, seen map[*huma.Schema]bool) {
	if s == nil || seen[s] {
		return
	}
	seen[s] = true
	if b, ok := s.AdditionalProperties.(bool); ok && !b {
		s.AdditionalProperties = nil
	}
	for _, p := range s.Properties {
		stripFalseAdditionalProps(p, seen)
	}
	stripFalseAdditionalProps(s.Items, seen)
	if ap, ok := s.AdditionalProperties.(*huma.Schema); ok {
		stripFalseAdditionalProps(ap, seen)
	}
	for _, sub := range s.OneOf {
		stripFalseAdditionalProps(sub, seen)
	}
	for _, sub := range s.AnyOf {
		stripFalseAdditionalProps(sub, seen)
	}
	for _, sub := range s.AllOf {
		stripFalseAdditionalProps(sub, seen)
	}
}

// --- Huma API Initialization & Auth Middlewares ---

var vbotOpenAPITags = []*huma.Tag{
	{Name: "Health", Description: "服务健康检查"},
	{Name: "Auth", Description: "身份认证、OIDC/SSO、本地登录与令牌管理"},
	{Name: "User", Description: "用户画像、个人 LLM 网关、平台模型目录与用量统计"},
	{Name: "Sessions", Description: "常驻会话、SSE 事件流、轮次提交、排队管理、后台任务与三态门禁"},
	{Name: "Bots", Description: "员工花名册、规格导入导出、授权、例行任务、交付物、分享与集市"},
	{Name: "Memory", Description: "员工记忆、团队共享记忆与可撤销变更日志"},
	{Name: "Infrastructure", Description: "云端办公电脑、沙箱实例、Runner、工作区文件、远程桌面接管与本机设备授权"},
	{Name: "Ecosystem", Description: "连接器、应用目录、技能、通用消息通道网关与远程任务引擎集成"},
	{Name: "Admin", Description: "平台管理后台（需管理员权限）"},
}

func (cp *Server) newHumaAPI(engine *gin.Engine) huma.API {
	registry := newVBotSchemaRegistry()
	cfg := huma.Config{
		OpenAPI: &huma.OpenAPI{
			OpenAPI: "3.1.0",
			Info: &huma.Info{
				Title:   "VBot Control Plane Client API (C2)",
				Version: api.Version,
				Description: "VBot 控制面客户端契约（C2 v3.5.0），覆盖 `/api/v1/*` REST API、`/api/v1/sessions/{id}/events` SSE 实时事件流、\n" +
					"`/auth/*` 认证与 OIDC 端点以及 `/healthz` 健康探针。\n\n" +
					"- 所有 2xx 响应直接返回业务 JSON（无外层 Envelope）。\n" +
					"- 所有 4xx / 5xx 错误响应统一返回 `ErrorBody`（`{code, message, request_id}`）。\n" +
					"- 不包含内部节点通道（`/ws/runner`、`/internal/runner-rpc`）及第三方回调（`/webhooks/*`）。\n",
			},
			Servers: []*huma.Server{
				{URL: "http://127.0.0.1:8080", Description: "Local development server"},
			},
			Security: []map[string][]string{
				{"bearerAuth": {}},
			},
			Tags: vbotOpenAPITags,
			Components: &huma.Components{
				Schemas: registry,
				SecuritySchemes: map[string]*huma.SecurityScheme{
					"bearerAuth": {
						Type:         "http",
						Scheme:       "bearer",
						BearerFormat: "JWT",
					},
				},
			},
		},
		Formats:       huma.DefaultFormats,
		DefaultFormat: "application/json",
		Transformers: []huma.Transformer{
			func(hctx huma.Context, _ string, v any) (any, error) {
				if e, ok := v.(*vbotHumaError); ok && e.RequestID == "" {
					e.RequestID = humaRequestID(hctx)
				}
				return v, nil
			},
		},
	}
	cfg.OnAddOperation = append(cfg.OnAddOperation, func(_ *huma.OpenAPI, op *huma.Operation) {
		for _, p := range op.Parameters {
			if p.In == "query" && p.Schema != nil && p.Schema.Type != huma.TypeArray && p.Schema.Type != huma.TypeObject {
				p.Explode = nil
			}
		}
	})
	humaAPI := humagin.New(engine, cfg)
	humaAPI.UseMiddleware(func(hctx huma.Context, next func(huma.Context)) {
		c := humagin.Unwrap(hctx)
		next(huma.WithValue(hctx, humaGinCtxKey{}, c))
	})
	return humaAPI
}

type humaGinCtxKey struct{}

func humaGinContext(ctx context.Context) *gin.Context {
	if c, ok := ctx.Value(humaGinCtxKey{}).(*gin.Context); ok {
		return c
	}
	return nil
}

func attachHumaCallerContext(hctx huma.Context, caller auth.Principal) (huma.Context, context.Context) {
	ctx := auth.WithPrincipal(hctx.Context(), caller)
	ctx = telemetry.WithAttrs(ctx, telemetry.UserID(caller.UserID))
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.SetAttributes(attribute.String("user_id", caller.UserID))
	}
	return huma.WithContext(hctx, ctx), ctx
}

// humaRequireAuth enforces Bearer authentication without rejecting disabled accounts
// (used by GET /api/v1/auth/me and POST /auth/logout-all).
func (cp *Server) humaRequireAuth(api huma.API) func(huma.Context, func(huma.Context)) {
	return func(hctx huma.Context, next func(huma.Context)) {
		c := humagin.Unwrap(hctx)
		caller, err := cp.AuthenticateRequest(c.Request)
		if err != nil {
			slog.WarnContext(c.Request.Context(), "http auth rejected", "path", c.Request.URL.Path, "error", err)
			_ = huma.WriteErr(api, hctx, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		hctx, _ = attachHumaCallerContext(hctx, caller)
		cp.BindSandboxStore()
		next(hctx)
	}
}

// humaRequireActiveUser enforces Bearer authentication and rejects disabled accounts.
func (cp *Server) humaRequireActiveUser(api huma.API) func(huma.Context, func(huma.Context)) {
	return func(hctx huma.Context, next func(huma.Context)) {
		c := humagin.Unwrap(hctx)
		caller, err := cp.AuthenticateRequest(c.Request)
		if err != nil {
			slog.WarnContext(c.Request.Context(), "http auth rejected", "path", c.Request.URL.Path, "error", err)
			_ = huma.WriteErr(api, hctx, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		hctx, ctx := attachHumaCallerContext(hctx, caller)
		cp.BindSandboxStore()
		if local := cp.LocalAuth; local != nil && local.IsUserDisabled(ctx, caller) {
			_ = huma.WriteErr(api, hctx, http.StatusForbidden, "账号已被管理员禁用")
			return
		}
		next(hctx)
	}
}

// humaRequireAdmin enforces Bearer authentication and verifies active platform admin privileges.
func (cp *Server) humaRequireAdmin(api huma.API) func(huma.Context, func(huma.Context)) {
	return func(hctx huma.Context, next func(huma.Context)) {
		c := humagin.Unwrap(hctx)
		caller, err := cp.AuthenticateRequest(c.Request)
		if err != nil {
			slog.WarnContext(c.Request.Context(), "http admin auth rejected", "path", c.Request.URL.Path, "error", err)
			_ = huma.WriteErr(api, hctx, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		if status, msg := cp.verifyHTTPAdmin(c.Request, caller); status != 0 {
			slog.WarnContext(c.Request.Context(), "http admin permission denied",
				"path", c.Request.URL.Path,
				"user_id", caller.UserID,
				"status", status,
			)
			_ = huma.WriteErr(api, hctx, status, msg)
			return
		}
		hctx, _ = attachHumaCallerContext(hctx, caller)
		cp.BindSandboxStore()
		next(hctx)
	}
}

func humaBearerSecurityModifier(op *huma.Operation) {
	if op.Security == nil {
		op.Security = []map[string][]string{{"bearerAuth": {}}}
	}
}
