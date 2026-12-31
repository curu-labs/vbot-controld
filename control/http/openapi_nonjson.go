package controlhttp

import (
	"net/http"
	"reflect"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/danielgtaylor/huma/v2"
)

// Non-JSON / streaming / binary / redirect schemas documented directly in Go
// for plain-Gin endpoints that cannot use standard JSON Huma handlers.

type SessionEvent struct {
	SessionID   string     `json:"session_id"`
	TurnID      string     `json:"turn_id,omitempty"`
	Seq         int64      `json:"seq"`
	TimestampMs int64      `json:"timestamp_ms"`
	Kind        string     `json:"kind"`
	Payload     JSONObject `json:"payload,omitempty"`
}

type SessionExportJSON struct {
	Filename string `json:"filename"`
	Markdown string `json:"markdown"`
}

type DeliverableContentJSON struct {
	DeliverableID string `json:"deliverable_id"`
	Name          string `json:"name"`
	ContentType   string `json:"content_type"`
	Size          int    `json:"size"`
	InlineSafe    bool   `json:"inline_safe"`
	ContentBase64 string `json:"content_base64"`
	Text          string `json:"text,omitempty"`
}

type UploadFileBase64Request struct {
	FileName      string `json:"file_name"`
	ContentBase64 string `json:"content_base64"`
}

type UploadFileResponse struct {
	Path string `json:"path"`
	Size int    `json:"size"`
}

var sessionEventKinds = []any{
	api.EventMessageDelta,
	api.EventMessage,
	api.EventActivity,
	api.EventTurnStarted,
	api.EventTurnCompleted,
	api.EventTurnCancelled,
	api.EventTurnFailed,
	api.EventApprovalRequested,
	api.EventApprovalResolved,
	api.EventQuestionRequested,
	api.EventQuestionAnswered,
	api.EventTakeoverRequested,
	api.EventTakeoverResolved,
	api.EventDesktopTaken,
	api.EventDesktopReleased,
	api.EventInboxUpdated,
	api.EventMessagesCancelled,
	api.EventReminderSet,
	api.EventNotesUpdated,
	api.EventTaskStarted,
	api.EventTaskFinished,
	api.EventDeliverableAdded,
	api.EventMachineWoken,
	api.EventMemoryChanged,
	api.EventThinkingDelta,
	api.EventThought,
	api.EventToolStarted,
	api.EventToolStream,
	api.EventToolFinished,
	api.EventModelRetry,
}

// registerNonJSONOpenAPIOperations adds OpenAPI 3.1 declarations onto oapi for
// the 10 non-JSON / SSE / binary / browser-redirect routes that remain on plain Gin.
func registerNonJSONOpenAPIOperations(oapi *huma.OpenAPI) {
	reg := oapi.Components.Schemas
	schemas := reg.Map()

	errResp := func() *huma.Response {
		return &huma.Response{
			Description: "Error",
			Content: map[string]*huma.MediaType{
				"application/json": {Schema: &huma.Schema{Ref: "#/components/schemas/ErrorBody"}},
			},
		}
	}

	// Register SessionTurnStatus and bind SessionView.turn_status / Bot.turn_status to it.
	schemas["SessionTurnStatus"] = &huma.Schema{
		Type: huma.TypeString,
		Enum: []any{api.TurnIdle, api.TurnRunning, api.TurnAwaitingAction},
	}
	for _, owner := range []string{"SessionView", "Bot"} {
		if sch := schemas[owner]; sch != nil && sch.Properties != nil {
			if _, ok := sch.Properties["turn_status"]; ok {
				sch.Properties["turn_status"] = &huma.Schema{Ref: "#/components/schemas/SessionTurnStatus"}
			}
		}
	}

	// Register SessionEventKind + SessionEvent referencing SessionEventKind.
	schemas["SessionEventKind"] = &huma.Schema{
		Type: huma.TypeString,
		Enum: sessionEventKinds,
	}
	reg.Schema(reflect.TypeFor[SessionEvent](), true, "SessionEvent")
	if evSchema := schemas["SessionEvent"]; evSchema != nil && evSchema.Properties != nil {
		evSchema.Properties["kind"] = &huma.Schema{Ref: "#/components/schemas/SessionEventKind"}
	}
	// Ensure JSONObject exists for SessionEvent.payload.
	reg.Schema(reflect.TypeFor[JSONObject](), true, "JSONObject")

	// Register SessionExportJSON, DeliverableContentJSON, UploadFileBase64Request, UploadFileResponse.
	exportJSONRef := reg.Schema(reflect.TypeFor[SessionExportJSON](), true, "SessionExportJSON")
	delivJSONRef := reg.Schema(reflect.TypeFor[DeliverableContentJSON](), true, "DeliverableContentJSON")
	uploadB64Ref := reg.Schema(reflect.TypeFor[UploadFileBase64Request](), true, "UploadFileBase64Request")
	uploadRespRef := reg.Schema(reflect.TypeFor[UploadFileResponse](), true, "UploadFileResponse")

	noAuth := []map[string][]string{}
	bearerAuth := []map[string][]string{{"bearerAuth": {}}}

	strSchema := func(enum ...any) *huma.Schema {
		return &huma.Schema{Type: huma.TypeString, Enum: enum}
	}
	boolSchema := func() *huma.Schema { return &huma.Schema{Type: huma.TypeBoolean} }
	pathParam := func(name, desc string) *huma.Param {
		return &huma.Param{Name: name, In: "path", Required: true, Description: desc, Schema: strSchema()}
	}
	queryParam := func(name, desc string, required bool, s *huma.Schema) *huma.Param {
		return &huma.Param{Name: name, In: "query", Required: required, Description: desc, Schema: s}
	}

	// 1. GET /api/v1/sessions/{id}/events (SSE)
	oapi.AddOperation(&huma.Operation{
		OperationID: "streamSessionEvents",
		Method:      http.MethodGet,
		Path:        "/api/v1/sessions/{id}/events",
		Tags:        []string{"Sessions"},
		Summary:     "订阅会话 SSE 实时事件流",
		Description: "按标准 Server-Sent Events（`text/event-stream`）格式推送 `event: session.event`。\n" +
			"- 持久事件附带 `id: <seq>`，瞬态事件（如 `message_delta`、`activity`）不写 `id:`。\n" +
			"- 每 18 秒发送 `: ping\\n\\n` 保活心跳。\n" +
			"- 断线重连优先读取 `Last-Event-ID` 请求头，其次读取 `?after_seq=`；传 `?mode=live` 或 `?after_seq=latest` 仅订阅实时流。",
		Security: bearerAuth,
		Parameters: []*huma.Param{
			pathParam("id", "常驻会话 ID"),
			{Name: "Last-Event-ID", In: "header", Required: false, Description: "断线重连游标（优先级高于 after_seq）", Schema: strSchema()},
			queryParam("after_seq", "回放起点序号或 `latest`", false, strSchema()),
			queryParam("mode", "设为 `live` 时跳过历史回放，仅订阅实时事件", false, strSchema("live")),
		},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "SSE 事件流（每条 `data:` 为 `SessionEvent` JSON）",
				Content: map[string]*huma.MediaType{
					"text/event-stream": {Schema: &huma.Schema{Ref: "#/components/schemas/SessionEvent"}},
				},
			},
			"default": errResp(),
		},
	})

	// 2. GET /api/v1/sessions/{id}/export (Markdown download or JSON)
	oapi.AddOperation(&huma.Operation{
		OperationID: "exportSession",
		Method:      http.MethodGet,
		Path:        "/api/v1/sessions/{id}/export",
		Tags:        []string{"Sessions"},
		Summary:     "导出会话聊天记录（Markdown 下载或 JSON）",
		Security:    bearerAuth,
		Parameters: []*huma.Param{
			pathParam("id", "常驻会话 ID"),
			queryParam("format", "", false, strSchema("json", "markdown")),
		},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "Markdown 文件或 JSON 导出结果",
				Content: map[string]*huma.MediaType{
					"text/markdown":    {Schema: strSchema()},
					"application/json": {Schema: exportJSONRef},
				},
			},
			"default": errResp(),
		},
	})

	// 3. POST /api/v1/bots/{botID}/upload (JSON base64 / multipart / binary)
	oapi.AddOperation(&huma.Operation{
		OperationID: "uploadBotWorkspaceFilePost",
		Method:      http.MethodPost,
		Path:        "/api/v1/bots/{botID}/upload",
		Tags:        []string{"Infrastructure"},
		Summary:     "上传文件至员工工作区（支持 raw、multipart 或 JSON base64，≤10MB）",
		Security:    bearerAuth,
		Parameters: []*huma.Param{
			pathParam("botID", "员工 ID"),
			queryParam("name", "", false, strSchema()),
		},
		RequestBody: &huma.RequestBody{
			Required: true,
			Content: map[string]*huma.MediaType{
				"application/json": {Schema: uploadB64Ref},
				"multipart/form-data": {
					Schema: &huma.Schema{
						Type: huma.TypeObject,
						Properties: map[string]*huma.Schema{
							"file": {Type: huma.TypeString, Format: "binary"},
						},
					},
				},
				"application/octet-stream": {
					Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"},
				},
			},
		},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "上传成功",
				Content: map[string]*huma.MediaType{
					"application/json": {Schema: uploadRespRef},
				},
			},
			"default": errResp(),
		},
	})

	// 4. GET /api/v1/deliverables/{id}/content (binary or JSON)
	oapi.AddOperation(&huma.Operation{
		OperationID: "getDeliverableContent",
		Method:      http.MethodGet,
		Path:        "/api/v1/deliverables/{id}/content",
		Tags:        []string{"Bots"},
		Summary:     "预览或下载交付物内容（支持 `?format=json` 或二进制流）",
		Security:    bearerAuth,
		Parameters: []*huma.Param{
			pathParam("id", ""),
			queryParam("format", "", false, strSchema("json")),
			queryParam("download", "", false, boolSchema()),
		},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "交付物原始内容或 JSON 包装",
				Content: map[string]*huma.MediaType{
					"application/octet-stream": {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
					"application/json":         {Schema: delivJSONRef},
				},
			},
			"default": errResp(),
		},
	})

	// 5. GET /api/v1/machine/desktop/launch (302 cookie + redirect)
	oapi.AddOperation(&huma.Operation{
		OperationID: "launchMachineDesktop",
		Method:      http.MethodGet,
		Path:        "/api/v1/machine/desktop/launch",
		Tags:        []string{"Infrastructure"},
		Summary:     "校验桌面启动票据、下发会话 Cookie 并重定向至 noVNC 页面",
		Security:    noAuth,
		Parameters: []*huma.Param{
			queryParam("ticket", "由 POST /api/v1/machine/desktop/session 签发的短时效桌面票据", true, strSchema()),
		},
		Responses: map[string]*huma.Response{
			"302":     {Description: "下发 HttpOnly 会话 Cookie 并重定向至代理后的 noVNC 页面"},
			"default": errResp(),
		},
	})

	// 6 & 7. GET /auth/login & GET /auth/oidc/login (302 OIDC redirect)
	oapi.AddOperation(&huma.Operation{
		OperationID: "startAuthLogin",
		Method:      http.MethodGet,
		Path:        "/auth/login",
		Tags:        []string{"Auth"},
		Summary:     "发起 OIDC / SSO 登录重定向",
		Security:    noAuth,
		Parameters: []*huma.Param{
			queryParam("origin", "登录完成后回跳的前端来源（默认 `/`）", false, strSchema()),
		},
		Responses: map[string]*huma.Response{
			"302":     {Description: "重定向至身份提供商登录页"},
			"default": errResp(),
		},
	})
	oapi.AddOperation(&huma.Operation{
		OperationID: "startOidcLogin",
		Method:      http.MethodGet,
		Path:        "/auth/oidc/login",
		Tags:        []string{"Auth"},
		Summary:     "发起 OIDC 登录重定向（别名）",
		Security:    noAuth,
		Parameters: []*huma.Param{
			queryParam("origin", "", false, strSchema()),
		},
		Responses: map[string]*huma.Response{
			"302":     {Description: "重定向至 OIDC 登录页"},
			"default": errResp(),
		},
	})

	// 8 & 9. GET /auth/callback & GET /auth/oidc/callback (302 OIDC callback redirect)
	callbackParams := func() []*huma.Param {
		return []*huma.Param{
			queryParam("state", "", false, strSchema()),
			queryParam("code", "", false, strSchema()),
			queryParam("error", "", false, strSchema()),
		}
	}
	oapi.AddOperation(&huma.Operation{
		OperationID: "authCallback",
		Method:      http.MethodGet,
		Path:        "/auth/callback",
		Tags:        []string{"Auth"},
		Summary:     "OIDC 登录回调",
		Security:    noAuth,
		Parameters:  callbackParams(),
		Responses: map[string]*huma.Response{
			"302":     {Description: "重定向回客户端并在 fragment 中携带令牌"},
			"default": errResp(),
		},
	})
	oapi.AddOperation(&huma.Operation{
		OperationID: "oidcCallback",
		Method:      http.MethodGet,
		Path:        "/auth/oidc/callback",
		Tags:        []string{"Auth"},
		Summary:     "OIDC 登录回调（别名）",
		Security:    noAuth,
		Parameters:  callbackParams(),
		Responses: map[string]*huma.Response{
			"302":     {Description: "重定向回客户端并在 fragment 中携带令牌"},
			"default": errResp(),
		},
	})

	// 10. GET /auth/mcp/oauth/callback (HTML or 302 redirect)
	oapi.AddOperation(&huma.Operation{
		OperationID: "mcpOAuthCallback",
		Method:      http.MethodGet,
		Path:        "/auth/mcp/oauth/callback",
		Tags:        []string{"Auth"},
		Summary:     "MCP 应用 OAuth 授权回调",
		Security:    noAuth,
		Parameters: []*huma.Param{
			queryParam("state", "", false, strSchema()),
			queryParam("code", "", false, strSchema()),
		},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "授权完成 HTML 页面",
				Content: map[string]*huma.MediaType{
					"text/html": {Schema: strSchema()},
				},
			},
			"302":     {Description: "重定向回前端来源"},
			"default": errResp(),
		},
	})
}
