package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/transport/middleware"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

// ssePingInterval keeps SSE connections alive through reverse proxies and NATs.
const ssePingInterval = 18 * time.Second

// httpErrorFromRPC maps an internal *protocol.RpcError into an HTTP status code
// and uniform C2 v3 ErrorBody code.
func httpErrorFromRPC(rpcErr *protocol.RpcError) (int, string, string) {
	if rpcErr == nil {
		return http.StatusOK, "", ""
	}
	switch rpcErr.Code {
	case protocol.CodeParseError, protocol.CodeInvalidRequest, protocol.CodeInvalidParams:
		return http.StatusBadRequest, response.CodeInvalidArgument, rpcErr.Message
	case CodeUnauthorized:
		return http.StatusUnauthorized, response.CodeUnauthorized, rpcErr.Message
	case CodeForbidden:
		return http.StatusForbidden, response.CodeForbidden, rpcErr.Message
	case CodeNotFound, protocol.CodeMethodNotFound:
		return http.StatusNotFound, response.CodeNotFound, rpcErr.Message
	case CodeConflict:
		return http.StatusConflict, response.CodeConflict, rpcErr.Message
	case CodeQuotaExceeded:
		return http.StatusTooManyRequests, response.CodeQuotaExceeded, rpcErr.Message
	default:
		return http.StatusInternalServerError, response.CodeInternalError, rpcErr.Message
	}
}

func mapDomainError(err error) *protocol.RpcError {
	switch {
	case errors.Is(err, tenant.ErrUnauthorized):
		return &protocol.RpcError{Code: CodeUnauthorized, Message: err.Error()}
	case errors.Is(err, tenant.ErrForbidden):
		return &protocol.RpcError{Code: CodeForbidden, Message: err.Error()}
	case errors.Is(err, tenant.ErrQuotaExceeded), errors.Is(err, bot.ErrBotDailyBudgetExceeded):
		return &protocol.RpcError{Code: CodeQuotaExceeded, Message: err.Error()}
	case errors.Is(err, agent.ErrSessionNotFound), errors.Is(err, agent.ErrActionNotFound), errors.Is(err, agent.ErrTaskNotFound),
		errors.Is(err, bot.ErrBotNotFound), errors.Is(err, bot.ErrMemoryNotFound), errors.Is(err, bot.ErrDeliverableInvalid):
		return &protocol.RpcError{Code: CodeNotFound, Message: err.Error()}
	case errors.Is(err, agent.ErrActionDecided), errors.Is(err, devices.ErrChanged),
		errors.Is(err, bot.ErrMemoryAlreadyUndone), errors.Is(err, bot.ErrMemoryUndoNotUndoable),
		errors.Is(err, localauth.ErrLocalUserExists):
		return &protocol.RpcError{Code: CodeConflict, Message: err.Error()}
	case ecosystem.IsValidationError(err), localauth.IsValidationError(err),
		errors.Is(err, bot.ErrMemorySecretBlocked), errors.Is(err, bot.ErrTeamMemoryForbidden),
		errors.Is(err, bot.ErrGroupMemoryUnavailable), errors.Is(err, bot.ErrMemoryTooLong),
		errors.Is(err, bot.ErrInvalidUsageRange):
		return &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}
	default:
		return &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}
	}
}

// requireActiveUser ensures authenticated requests come from non-disabled accounts
// (except GET /api/v1/auth/me which disabled users may still call to inspect status).
func (cp *ControlPlane) requireActiveUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := middleware.Principal(c)
		if !ok {
			response.AbortCodeJSON(c, http.StatusUnauthorized, response.CodeUnauthorized, "未登录或登录已过期")
			return
		}
		ctx := tenant.WithPrincipal(c.Request.Context(), caller)
		cp.bindSandboxStore()
		cp.ensureHubSyncedOnce(ctx)
		if local := cp.LocalAuth; local != nil && local.IsUserDisabled(ctx, caller) {
			response.AbortCodeJSON(c, http.StatusForbidden, response.CodeForbidden, "账号已被管理员禁用")
			return
		}
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

// invokeDomain executes a domain handler and writes direct JSON on 2xx or uniform ErrorBody on failure.
func (cp *ControlPlane) invokeDomain(
	c *gin.Context,
	statusOK int,
	params json.RawMessage,
	fn func(ctx context.Context, caller tenant.Principal, params json.RawMessage) (any, *protocol.RpcError),
) {
	caller, _ := middleware.Principal(c)
	ctx := tenant.WithPrincipal(c.Request.Context(), caller)
	res, rpcErr := fn(ctx, caller, params)
	if rpcErr != nil {
		status, code, msg := httpErrorFromRPC(rpcErr)
		response.AbortCodeJSON(c, status, code, msg)
		return
	}
	if statusOK == 0 {
		statusOK = http.StatusOK
	}
	c.JSON(statusOK, res)
}

// readBodyObject reads an optional JSON object body into a map so path/query params can be merged in.
func readBodyObject(c *gin.Context) (map[string]any, error) {
	if c.Request.Body == nil {
		return map[string]any{}, nil
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return map[string]any{}, nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		obj = map[string]any{}
	}
	return obj, nil
}

// readBodyRaw reads raw JSON body bytes (defaulting to `{}` when empty).
func readBodyRaw(c *gin.Context) (json.RawMessage, error) {
	if c.Request.Body == nil {
		return json.RawMessage("{}"), nil
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return json.RawMessage("{}"), nil
	}
	if !json.Valid([]byte(trimmed)) {
		return nil, errors.New("invalid JSON request body")
	}
	return json.RawMessage(trimmed), nil
}

func marshalParams(m map[string]any) json.RawMessage {
	if len(m) == 0 {
		return json.RawMessage("{}")
	}
	raw, _ := json.Marshal(m)
	return raw
}

func queryInt(c *gin.Context, key string) (int, bool, error) {
	raw := strings.TrimSpace(c.Query(key))
	if raw == "" {
		return 0, false, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false, fmt.Errorf("invalid %s: %w", key, err)
	}
	return v, true, nil
}

func queryInt64(c *gin.Context, key string) (int64, bool, error) {
	raw := strings.TrimSpace(c.Query(key))
	if raw == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("invalid %s: %w", key, err)
	}
	return v, true, nil
}

func queryBool(c *gin.Context, key string) bool {
	v := strings.ToLower(strings.TrimSpace(c.Query(key)))
	return v == "1" || v == "true" || v == "yes"
}

func (cp *ControlPlane) restSet(
	method string,
	fn func(context.Context, tenant.Principal, string, json.RawMessage) (any, *protocol.RpcError, bool),
	buildParams func(c *gin.Context) (json.RawMessage, error),
) gin.HandlerFunc {
	return func(c *gin.Context) {
		var params json.RawMessage
		if buildParams != nil {
			var err error
			params, err = buildParams(c)
			if err != nil {
				response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, err.Error())
				return
			}
		} else {
			params = json.RawMessage("{}")
		}
		cp.invokeDomain(c, http.StatusOK, params, func(ctx context.Context, caller tenant.Principal, p json.RawMessage) (any, *protocol.RpcError) {
			res, rpcErr, handled := fn(ctx, caller, method, p)
			if !handled {
				return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}
			}
			return res, rpcErr
		})
	}
}

func (cp *ControlPlane) restSession(
	method string,
	buildParams func(c *gin.Context) (json.RawMessage, error),
) gin.HandlerFunc {
	return func(c *gin.Context) {
		var params json.RawMessage
		if buildParams != nil {
			var err error
			params, err = buildParams(c)
			if err != nil {
				response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, err.Error())
				return
			}
		} else {
			params = json.RawMessage("{}")
		}
		cp.invokeDomain(c, http.StatusOK, params, func(ctx context.Context, caller tenant.Principal, p json.RawMessage) (any, *protocol.RpcError) {
			return cp.handleSessionRPC(ctx, caller, method, p)
		})
	}
}

func bodyWithParam(field, paramKey string) func(*gin.Context) (json.RawMessage, error) {
	return func(c *gin.Context) (json.RawMessage, error) {
		obj, err := readBodyObject(c)
		if err != nil {
			return nil, err
		}
		if v := strings.TrimSpace(c.Param(paramKey)); v != "" {
			obj[field] = v
		}
		return marshalParams(obj), nil
	}
}

func bodyWithTwoParams(f1, k1, f2, k2 string) func(*gin.Context) (json.RawMessage, error) {
	return func(c *gin.Context) (json.RawMessage, error) {
		obj, err := readBodyObject(c)
		if err != nil {
			return nil, err
		}
		if v := strings.TrimSpace(c.Param(k1)); v != "" {
			obj[f1] = v
		}
		if v := strings.TrimSpace(c.Param(k2)); v != "" {
			obj[f2] = v
		}
		return marshalParams(obj), nil
	}
}

func onlyParam(field, paramKey string) func(*gin.Context) (json.RawMessage, error) {
	return func(c *gin.Context) (json.RawMessage, error) {
		return marshalParams(map[string]any{field: strings.TrimSpace(c.Param(paramKey))}), nil
	}
}

func twoParams(f1, k1, f2, k2 string) func(*gin.Context) (json.RawMessage, error) {
	return func(c *gin.Context) (json.RawMessage, error) {
		return marshalParams(map[string]any{
			f1: strings.TrimSpace(c.Param(k1)),
			f2: strings.TrimSpace(c.Param(k2)),
		}), nil
	}
}

// --- Core Auth, Sandbox, Runner, Workspace Handlers ---

func (cp *ControlPlane) restAuthWhoami(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	ctx := tenant.WithPrincipal(c.Request.Context(), caller)
	cp.bindSandboxStore()
	cp.ensureHubSyncedOnce(ctx)

	hasLocalPass := false
	email := caller.Email
	name := caller.DisplayName
	dept := caller.Department
	authSource := ""
	if local := cp.LocalAuth; local != nil {
		hasLocalPass = local.HasLocalPassword(ctx, caller)
		if rec, ok, err := local.GetUser(ctx, caller.OrgID, caller.UserID); err == nil && ok {
			if rec.Email != "" {
				email = rec.Email
			}
			if rec.DisplayName != "" {
				name = rec.DisplayName
			}
			if rec.Department != "" {
				dept = rec.Department
			}
			authSource = rec.AuthSource
		}
	}
	res := map[string]any{
		"org_id":             caller.OrgID,
		"user_id":            caller.UserID,
		"email":              email,
		"name":               name,
		"is_admin":           cp.isAdminPrincipal(ctx, caller),
		"has_local_password": hasLocalPass,
		"auth_enabled":       cp.Authn != nil && cp.Authn.Enabled(),
		"sandbox_pool_ready": cp.Sandboxes != nil,
	}
	if dept != "" {
		res["department"] = dept
	}
	if authSource != "" {
		res["auth_source"] = authSource
	}
	c.JSON(http.StatusOK, res)
}

func (cp *ControlPlane) restSandboxProvision(c *gin.Context) {
	if cp.Sandboxes == nil {
		response.AbortCodeJSON(c, http.StatusInternalServerError, response.CodeInternalError, "cloud sandbox pool is not enabled")
		return
	}
	raw, err := readBodyRaw(c)
	if err != nil {
		response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, err.Error())
		return
	}
	var req providermodel.ProvisionRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, err.Error())
			return
		}
	}
	caller, _ := middleware.Principal(c)
	ctx := tenant.WithPrincipal(c.Request.Context(), caller)
	inst, err := cp.Sandboxes.Provision(ctx, caller, req)
	if err != nil {
		status, code, msg := httpErrorFromRPC(mapDomainError(err))
		response.AbortCodeJSON(c, status, code, msg)
		return
	}
	c.JSON(http.StatusOK, inst)
}

func (cp *ControlPlane) restSandboxList(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	var list []providermodel.SandboxInstance
	if cp.Sandboxes != nil {
		list = cp.Sandboxes.ListForUser(caller)
	}
	if list == nil {
		list = []providermodel.SandboxInstance{}
	}
	c.JSON(http.StatusOK, gin.H{"sandboxes": list})
}

func (cp *ControlPlane) restSandboxRelease(c *gin.Context) {
	if cp.Sandboxes == nil {
		response.AbortCodeJSON(c, http.StatusInternalServerError, response.CodeInternalError, "cloud sandbox pool is not enabled")
		return
	}
	sandboxID := strings.TrimSpace(c.Param("sandboxID"))
	if sandboxID == "" {
		response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, "missing sandbox_id")
		return
	}
	caller, _ := middleware.Principal(c)
	ctx := tenant.WithPrincipal(c.Request.Context(), caller)
	if err := cp.Sandboxes.Release(ctx, caller, sandboxID); err != nil {
		status, code, msg := httpErrorFromRPC(mapDomainError(err))
		response.AbortCodeJSON(c, status, code, msg)
		return
	}
	c.JSON(http.StatusOK, gin.H{"released": true})
}

func (cp *ControlPlane) restRunnerList(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	ctx := tenant.WithPrincipal(c.Request.Context(), caller)
	runners := cp.Runners.ListRunners(ctx, caller)
	c.JSON(http.StatusOK, gin.H{"runners": runners})
}

func (cp *ControlPlane) restWorkspaceFiles(c *gin.Context) {
	runnerID := strings.TrimSpace(c.Query("runner_id"))
	if runnerID == "" {
		response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, "missing runner_id")
		return
	}
	maxFiles := 300
	if v, ok, err := queryInt(c, "max_files"); err != nil {
		response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, err.Error())
		return
	} else if ok && v > 0 && v <= 1000 {
		maxFiles = v
	}
	caller, _ := middleware.Principal(c)
	ctx := tenant.WithPrincipal(c.Request.Context(), caller)
	if err := cp.authorizeRunner(ctx, caller, runnerID); err != nil {
		status, code, msg := httpErrorFromRPC(mapDomainError(err))
		response.AbortCodeJSON(c, status, code, msg)
		return
	}
	snap, err := cp.Runners.WorkspaceSnapshot(ctx, runnerID, protocol.WorkspaceSnapshotParams{
		MaxFiles:      maxFiles,
		IncludeGit:    true,
		IncludeSkills: true,
	})
	if err != nil {
		status, code, msg := httpErrorFromRPC(mapDomainError(err))
		response.AbortCodeJSON(c, status, code, msg)
		return
	}
	c.JSON(http.StatusOK, snap)
}

func (cp *ControlPlane) restWorkspaceReadFile(c *gin.Context) {
	runnerID := strings.TrimSpace(c.Query("runner_id"))
	filePath := strings.TrimSpace(c.Query("path"))
	if runnerID == "" || filePath == "" {
		response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, "missing runner_id or path")
		return
	}
	caller, _ := middleware.Principal(c)
	ctx := tenant.WithPrincipal(c.Request.Context(), caller)
	if err := cp.authorizeRunner(ctx, caller, runnerID); err != nil {
		status, code, msg := httpErrorFromRPC(mapDomainError(err))
		response.AbortCodeJSON(c, status, code, msg)
		return
	}
	rawArgs, _ := json.Marshal(map[string]any{"file_path": filePath})
	res, err := cp.Runners.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
		ToolName:  "fs.read",
		Arguments: rawArgs,
		TimeoutMs: 15_000,
	}, nil)
	if err != nil {
		status, code, msg := httpErrorFromRPC(mapDomainError(err))
		response.AbortCodeJSON(c, status, code, msg)
		return
	}
	if res.Status != protocol.ToolStatusOk {
		response.AbortCodeJSON(c, http.StatusInternalServerError, response.CodeInternalError, res.Output)
		return
	}
	c.JSON(http.StatusOK, gin.H{"path": filePath, "content": res.Output})
}

// --- Session Export & Deliverable Content (supports both JSON and binary/markdown) ---

func (cp *ControlPlane) restSessionExport(c *gin.Context) {
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	accept := strings.ToLower(c.GetHeader("Accept"))
	wantsJSON := format == "json" || (format == "" && strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/markdown"))
	if wantsJSON {
		caller, _ := middleware.Principal(c)
		sid, _ := url.PathUnescape(strings.TrimSpace(c.Param("id")))
		filename, md, err := cp.BuildSessionMarkdownExport(c.Request.Context(), caller, sid, time.Now())
		if err != nil {
			if errors.Is(err, ErrSessionExportNotFound) {
				response.AbortCodeJSON(c, http.StatusNotFound, response.CodeNotFound, err.Error())
				return
			}
			response.AbortCodeJSON(c, http.StatusInternalServerError, response.CodeInternalError, err.Error())
			return
		}
		c.JSON(http.StatusOK, gin.H{"filename": filename, "markdown": md})
		return
	}
	cp.serveSessionExportHTTP(c)
}

func (cp *ControlPlane) restBotUpload(c *gin.Context) {
	ct := strings.ToLower(strings.TrimSpace(c.GetHeader("Content-Type")))
	if strings.HasPrefix(ct, "application/json") && c.Query("name") == "" {
		cp.restSet("workspace.upload_file", cp.handleWorkspaceFilesRPC, bodyWithParam("bot_id", "botID"))(c)
		return
	}
	cp.serveBotUploadHTTP(c)
}

func (cp *ControlPlane) restDeliverableContent(c *gin.Context) {
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	accept := strings.ToLower(c.GetHeader("Accept"))
	if format == "json" || (format == "" && strings.Contains(accept, "application/json")) {
		cp.restSet("bot.deliverables.content", cp.handleWorkspaceFilesRPC, func(c *gin.Context) (json.RawMessage, error) {
			return marshalParams(map[string]any{
				"deliverable_id": strings.TrimSpace(c.Param("id")),
				"download":       queryBool(c, "download"),
			}), nil
		})(c)
		return
	}
	cp.serveDeliverableContentHTTP(c)
}

// --- SSE Real-Time Session Events Stream (`GET /api/v1/sessions/:id/events`) ---

func writeSSEEvent(w io.Writer, flusher http.Flusher, evt protocol.SessionEventParams) error {
	raw, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	var sb strings.Builder
	// Only persistent events carry `id: <seq>` so transient events do not advance Last-Event-ID.
	if evt.Seq > 0 && !api.Transient(evt.Kind) {
		fmt.Fprintf(&sb, "id: %d\n", evt.Seq)
	}
	fmt.Fprintf(&sb, "event: session.event\n")
	fmt.Fprintf(&sb, "data: %s\n\n", raw)
	if _, err := io.WriteString(w, sb.String()); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

func (cp *ControlPlane) serveSessionEventsSSE(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	ctx := tenant.WithPrincipal(c.Request.Context(), caller)

	sessionID := strings.TrimSpace(c.Param("id"))
	if sessionID == "" {
		response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, "missing session id")
		return
	}
	if cp.Agent == nil {
		response.AbortCodeJSON(c, http.StatusInternalServerError, response.CodeInternalError, "agent runtime unavailable")
		return
	}
	if _, err := cp.authorizedSession(ctx, caller, sessionID); err != nil {
		status, code, msg := httpErrorFromRPC(mapDomainError(err))
		response.AbortCodeJSON(c, status, code, msg)
		return
	}

	events := cp.Agent.Store()
	mode := strings.ToLower(strings.TrimSpace(c.Query("mode")))
	afterSeqRaw := strings.TrimSpace(c.GetHeader("Last-Event-ID"))
	if afterSeqRaw == "" {
		afterSeqRaw = strings.TrimSpace(c.Query("after_seq"))
	}

	var afterSeq uint64
	if mode == "live" || strings.EqualFold(afterSeqRaw, "latest") || afterSeqRaw == "9007199254740991" {
		tail, err := events.LatestEventSeq(ctx, sessionID)
		if err != nil {
			response.AbortCodeJSON(c, http.StatusInternalServerError, response.CodeInternalError, err.Error())
			return
		}
		afterSeq = tail
	} else if afterSeqRaw != "" {
		v, err := strconv.ParseUint(afterSeqRaw, 10, 64)
		if err != nil {
			response.AbortCodeJSON(c, http.StatusBadRequest, response.CodeInvalidArgument, "invalid after_seq / Last-Event-ID")
			return
		}
		afterSeq = v
	}

	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		response.AbortCodeJSON(c, http.StatusInternalServerError, response.CodeInternalError, "streaming unsupported")
		return
	}

	// Subscribe BEFORE listing replay history so no event in the gap is missed.
	liveCh, unsub := events.SubscribeEvents(sessionID)
	defer unsub()

	history, err := events.ListEventsSince(ctx, sessionID, afterSeq)
	if err != nil {
		response.AbortCodeJSON(c, http.StatusInternalServerError, response.CodeInternalError, err.Error())
		return
	}

	h := c.Writer.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	c.Writer.WriteHeader(http.StatusOK)
	flusher.Flush()

	minSeq := afterSeq
	for _, evt := range history {
		if evt.Seq > minSeq {
			minSeq = evt.Seq
		}
		if err := writeSSEEvent(c.Writer, flusher, evt); err != nil {
			return
		}
	}

	pingTicker := time.NewTicker(ssePingInterval)
	defer pingTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pingTicker.C:
			if _, err := io.WriteString(c.Writer, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case evt, ok := <-liveCh:
			if !ok {
				return
			}
			if evt.Seq > minSeq {
				minSeq = evt.Seq
				if err := writeSSEEvent(c.Writer, flusher, evt); err != nil {
					return
				}
			}
		}
	}
}

// registerV1Routes mounts all C2 v3 `/api/v1/...` REST and SSE endpoints on the Gin engine.
func (cp *ControlPlane) registerV1Routes(engine *gin.Engine, reqAuthJSON, reqAdminJSON gin.HandlerFunc) {
	v1 := engine.Group("/api/v1")

	// 3.1 Auth whoami (accessible even when account is disabled)
	v1.GET("/auth/me", reqAuthJSON, cp.restAuthWhoami)

	// Authenticated active-user routes
	authed := v1.Group("", reqAuthJSON, cp.requireActiveUser())
	{
		// 3.1 Auth, user profile, LLM & usage
		authed.POST("/auth/password", cp.restSet("auth.password.change", cp.handleLocalAuthAndGrokRPC, readBodyRaw))
		authed.GET("/user/facts", cp.restSet("user.facts.list", cp.handleBotRPC, nil))
		authed.PUT("/user/facts", cp.restSet("user.facts.set", cp.handleBotRPC, readBodyRaw))
		authed.GET("/user/usage", cp.serveUserUsageHTTP)
		authed.GET("/user/llm", cp.restSet("user.llm.get", cp.handleUserLLMRPC, nil))
		authed.PUT("/user/llm", cp.restSet("user.llm.save", cp.handleUserLLMRPC, readBodyRaw))
		authed.POST("/user/llm/probe", cp.restSet("user.llm.probe_models", cp.handleUserLLMRPC, readBodyRaw))
		authed.GET("/llm/models", cp.restSet("llm.models", cp.handleUserLLMRPC, nil))
		authed.GET("/pending", cp.restSet("pending.list", cp.handleBotRPC, nil))

		// 3.2 Sessions, SSE events, turns, queue, tasks & gates
		authed.GET("/sessions", cp.restSession("session.list", func(c *gin.Context) (json.RawMessage, error) {
			m := map[string]any{}
			if v, ok, err := queryInt(c, "limit"); err != nil {
				return nil, err
			} else if ok {
				m["limit"] = v
			}
			return marshalParams(m), nil
		}))
		authed.GET("/sessions/:id", cp.restSession("session.get", onlyParam("session_id", "id")))
		authed.GET("/sessions/:id/events", cp.serveSessionEventsSSE)
		authed.GET("/sessions/:id/history", cp.restSession("session.history", onlyParam("session_id", "id")))
		authed.GET("/sessions/:id/notes", cp.restSession("session.notes", onlyParam("session_id", "id")))
		authed.GET("/sessions/:id/stream", cp.restSession("session.stream", func(c *gin.Context) (json.RawMessage, error) {
			m := map[string]any{"session_id": strings.TrimSpace(c.Param("id"))}
			if v, ok, err := queryInt64(c, "before_seq"); err != nil {
				return nil, err
			} else if ok {
				m["before_seq"] = v
			}
			if runID := strings.TrimSpace(c.Query("run_id")); runID != "" {
				m["run_id"] = runID
			}
			if v, ok, err := queryInt(c, "limit"); err != nil {
				return nil, err
			} else if ok {
				m["limit"] = v
			}
			return marshalParams(m), nil
		}))
		authed.GET("/sessions/:id/export", cp.restSessionExport)
		authed.POST("/sessions/:id/turns", cp.restSession("turn.submit", bodyWithParam("session_id", "id")))
		authed.POST("/sessions/:id/turns/cancel", cp.restSession("turn.cancel", onlyParam("session_id", "id")))
		authed.PATCH("/sessions/:id/queue/:inboxID", cp.restSession("queue.update", bodyWithTwoParams("session_id", "id", "inbox_id", "inboxID")))
		authed.DELETE("/sessions/:id/queue/:inboxID", cp.restSession("queue.remove", twoParams("session_id", "id", "inbox_id", "inboxID")))
		authed.DELETE("/sessions/:id/queue", cp.restSession("queue.clear", onlyParam("session_id", "id")))
		authed.GET("/sessions/:id/tasks", cp.restSession("tasks.list", onlyParam("session_id", "id")))
		authed.POST("/sessions/:id/tasks/:handle/cancel", cp.restSession("tasks.cancel", twoParams("session_id", "id", "handle", "handle")))
		authed.POST("/actions/:actionID/approve", cp.restSession("approval.respond", bodyWithParam("action_id", "actionID")))
		authed.POST("/actions/:actionID/answer", cp.restSession("question.respond", bodyWithParam("action_id", "actionID")))

		// 3.3 Bots, schedules, deliverables, authorizations, grants, sharing & market
		authed.GET("/bots/templates", cp.restSet("bot.templates", cp.handleBotRPC, nil))
		authed.POST("/bots/import-spec", cp.restSet("bot.spec.import", cp.handleBotRPC, readBodyRaw))
		authed.GET("/bots", cp.restSet("bot.list", cp.handleBotRPC, func(c *gin.Context) (json.RawMessage, error) {
			return marshalParams(map[string]any{
				"auto_bootstrap": queryBool(c, "auto_bootstrap"),
			}), nil
		}))
		authed.POST("/bots", cp.restSet("bot.create", cp.handleBotRPC, readBodyRaw))
		authed.PATCH("/bots/:botID", cp.restSet("bot.update", cp.handleBotRPC, bodyWithParam("bot_id", "botID")))
		authed.DELETE("/bots/:botID", cp.restSet("bot.delete", cp.handleBotRPC, func(c *gin.Context) (json.RawMessage, error) {
			return marshalParams(map[string]any{
				"bot_id": strings.TrimSpace(c.Param("botID")),
				"force":  queryBool(c, "force"),
			}), nil
		}))
		authed.POST("/bots/:botID/onboarding", cp.restSet("bot.onboarding.start", cp.handleBotRPC, bodyWithParam("bot_id", "botID")))
		authed.GET("/bots/:botID/chats", cp.restSet("bot.chats.list", cp.handleExportChatRPC, onlyParam("bot_id", "botID")))
		authed.GET("/bots/:botID/spec", cp.restSet("bot.spec.export", cp.handleBotRPC, func(c *gin.Context) (json.RawMessage, error) {
			m := map[string]any{
				"bot_id":           strings.TrimSpace(c.Param("botID")),
				"include_memories": queryBool(c, "include_memories"),
				"include_chats":    queryBool(c, "include_chats"),
			}
			if rawIDs := strings.TrimSpace(c.Query("message_ids")); rawIDs != "" {
				m["message_ids"] = strings.Split(rawIDs, ",")
			}
			return marshalParams(m), nil
		}))
		authed.GET("/bots/:botID/authorizations", cp.restSet("bot.authorizations.list", cp.handleAuthorizationsRPC, onlyParam("bot_id", "botID")))
		authed.PUT("/bots/:botID/authorizations", cp.restSet("bot.authorizations.save", cp.handleAuthorizationsRPC, bodyWithParam("bot_id", "botID")))
		authed.GET("/bots/:botID/grants", cp.restSet("bot.grants.list", cp.handleEcosystemRPC, onlyParam("bot_id", "botID")))
		authed.PUT("/bots/:botID/grants", cp.restSet("bot.grants.save", cp.handleEcosystemRPC, bodyWithParam("bot_id", "botID")))
		authed.GET("/bots/:botID/usage", cp.restSet("bot.usage.get", cp.handleBotRPC, onlyParam("bot_id", "botID")))
		authed.PUT("/bots/:botID/usage/limit", cp.restSet("bot.usage.set_limit", cp.handleBotRPC, bodyWithParam("bot_id", "botID")))
		authed.GET("/bots/:botID/schedules", cp.restSet("bot.schedules.list", cp.handleBotRPC, onlyParam("bot_id", "botID")))
		authed.PUT("/bots/:botID/schedules", cp.restSet("bot.schedules.save", cp.handleBotRPC, bodyWithParam("bot_id", "botID")))
		authed.DELETE("/bots/:botID/schedules/:scheduleID", cp.restSet("bot.schedules.delete", cp.handleBotRPC, twoParams("bot_id", "botID", "schedule_id", "scheduleID")))
		authed.POST("/bots/:botID/schedules/:scheduleID/run", cp.restSet("bot.schedules.run_now", cp.handleBotRPC, twoParams("bot_id", "botID", "schedule_id", "scheduleID")))
		authed.GET("/bots/:botID/deliverables", cp.restSet("bot.deliverables.list", cp.handleBotRPC, onlyParam("bot_id", "botID")))
		authed.GET("/deliverables/:id/content", cp.restDeliverableContent)
		authed.DELETE("/deliverables/:id", cp.restSet("bot.deliverables.delete", cp.handleBotRPC, func(c *gin.Context) (json.RawMessage, error) {
			return marshalParams(map[string]any{
				"bot_id":         strings.TrimSpace(c.Query("bot_id")),
				"deliverable_id": strings.TrimSpace(c.Param("id")),
			}), nil
		}))
		authed.DELETE("/bots/:botID/deliverables/:id", cp.restSet("bot.deliverables.delete", cp.handleBotRPC, twoParams("bot_id", "botID", "deliverable_id", "id")))
		authed.POST("/bots/:botID/export-draft", cp.restSet("bot.export_draft", cp.handleMarketShareRPC, bodyWithParam("bot_id", "botID")))
		authed.GET("/bots/:botID/export-draft", cp.restSet("bot.export_draft.get", cp.handleMarketShareRPC, func(c *gin.Context) (json.RawMessage, error) {
			return marshalParams(map[string]any{
				"bot_id":   strings.TrimSpace(c.Param("botID")),
				"draft_id": strings.TrimSpace(c.Query("draft_id")),
			}), nil
		}))
		authed.GET("/bots/:botID/share", cp.restSet("bot.share.get", cp.handleMarketShareRPC, onlyParam("bot_id", "botID")))
		authed.POST("/bots/:botID/share", cp.restSet("bot.share.publish", cp.handleMarketShareRPC, bodyWithParam("bot_id", "botID")))
		authed.DELETE("/bots/:botID/share", cp.restSet("bot.share.revoke", cp.handleMarketShareRPC, onlyParam("bot_id", "botID")))
		authed.GET("/shares/:token", cp.restSet("bot.share.preview", cp.handleMarketShareRPC, onlyParam("code", "token")))
		authed.POST("/shares/:token/import", cp.restSet("bot.share.import", cp.handleMarketShareRPC, bodyWithParam("code", "token")))
		authed.GET("/market/templates", cp.restSet("market.templates.list", cp.handleMarketShareRPC, nil))
		authed.POST("/market/templates/:id/import", cp.restSet("market.templates.import", cp.handleMarketShareRPC, bodyWithParam("template_id", "id")))

		// 3.4 Memory governance (bot + team)
		authed.GET("/bots/:botID/memories", cp.serveListBotMemoriesHTTP)
		authed.POST("/bots/:botID/memories", cp.serveCreateBotMemoryHTTP)
		authed.GET("/bots/:botID/memories/journal", cp.serveListBotMemoryJournalHTTP)
		authed.POST("/bots/:botID/memories/tidy", cp.serveTidyBotMemoriesHTTP)
		authed.PATCH("/bots/:botID/memories/:memoryID", cp.servePatchBotMemoryHTTP)
		authed.DELETE("/bots/:botID/memories/:memoryID", cp.serveDeleteBotMemoryHTTP)

		authed.GET("/team-memories", cp.serveListTeamMemoriesHTTP)
		authed.POST("/team-memories", cp.serveCreateTeamMemoryHTTP)
		authed.GET("/team-memories/journal", cp.serveListTeamMemoryJournalHTTP)
		authed.PATCH("/team-memories/:memoryID", cp.servePatchTeamMemoryHTTP)
		authed.DELETE("/team-memories/:memoryID", cp.serveDeleteTeamMemoryHTTP)
		authed.POST("/memory-journal/:id/undo", cp.serveMemoryJournalHTTP)

		// 3.5 Cloud machine, sandboxes, runners, workspaces, takeover & devices
		authed.GET("/machine", cp.restSet("machine.status", cp.handleBotRPC, nil))
		authed.POST("/machine/wake", cp.restSet("machine.wake", cp.handleBotRPC, nil))
		authed.POST("/sandboxes", cp.restSandboxProvision)
		authed.GET("/sandboxes", cp.restSandboxList)
		authed.DELETE("/sandboxes/:sandboxID", cp.restSandboxRelease)
		authed.GET("/runners", cp.restRunnerList)
		authed.GET("/workspaces/files", cp.restWorkspaceFiles)
		authed.GET("/workspaces/file", cp.restWorkspaceReadFile)
		authed.POST("/bots/:botID/upload", cp.restBotUpload)
		authed.PUT("/bots/:botID/upload", cp.restBotUpload)
		authed.GET("/bots/:botID/takeover", cp.restSet("takeover.status", cp.handleTakeoverRPC, onlyParam("bot_id", "botID")))
		authed.POST("/bots/:botID/takeover/acquire", cp.restSet("takeover.acquire", cp.handleTakeoverRPC, bodyWithParam("bot_id", "botID")))
		authed.POST("/bots/:botID/takeover/touch", cp.restSet("takeover.touch", cp.handleTakeoverRPC, bodyWithParam("bot_id", "botID")))
		authed.POST("/bots/:botID/takeover/release", cp.restSet("takeover.release", cp.handleTakeoverRPC, bodyWithParam("bot_id", "botID")))
		authed.GET("/devices", cp.restSet("device.list", cp.handleDeviceRPC, nil))
		authed.PUT("/devices/:runnerID/grant", cp.restSet("device.set_grant", cp.handleDeviceRPC, bodyWithParam("runner_id", "runnerID")))
		authed.DELETE("/devices/:runnerID", cp.restSet("device.delete", cp.handleDeviceRPC, onlyParam("runner_id", "runnerID")))
		authed.DELETE("/devices/:runnerID/rules", cp.restSet("device.rules.delete", cp.handleDeviceRPC, func(c *gin.Context) (json.RawMessage, error) {
			return marshalParams(map[string]any{
				"runner_id": strings.TrimSpace(c.Param("runnerID")),
				"rule":      strings.TrimSpace(c.Query("rule")),
			}), nil
		}))

		// 3.6 Ecosystem connections, apps catalog, skills, Feishu, Cursor/Grok & VCoder/Coder
		authed.GET("/ecosystem/connections", cp.restSet("ecosystem.connections.list", cp.handleEcosystemRPC, nil))
		authed.PUT("/ecosystem/connections", cp.restSet("ecosystem.connections.save", cp.handleEcosystemRPC, readBodyRaw))
		authed.POST("/ecosystem/connections/:id/test", cp.restSet("ecosystem.connections.test", cp.handleEcosystemRPC, bodyWithParam("connection_id", "id")))
		authed.POST("/ecosystem/connections/test", cp.restSet("ecosystem.connections.test", cp.handleEcosystemRPC, readBodyRaw))
		authed.DELETE("/ecosystem/connections/:id", cp.restSet("ecosystem.connections.delete", cp.handleEcosystemRPC, onlyParam("connection_id", "id")))
		authed.GET("/ecosystem/connections/:id/tools", cp.restSet("ecosystem.connections.tools", cp.handleEcosystemRPC, func(c *gin.Context) (json.RawMessage, error) {
			return marshalParams(map[string]any{
				"connection_id": strings.TrimSpace(c.Param("id")),
				"refresh":       queryBool(c, "refresh"),
			}), nil
		}))

		authed.GET("/apps/catalog", cp.restSet("apps.catalog.list", cp.handleAppCatalogRPC, nil))
		authed.POST("/apps/catalog/:appID/connect", cp.restSet("apps.catalog.connect", cp.handleAppCatalogRPC, bodyWithParam("slug", "appID")))
		authed.POST("/apps/oauth/start", cp.restSet("apps.oauth.start", cp.handleAppCatalogRPC, readBodyRaw))
		authed.POST("/apps/device/start", cp.restSet("apps.device.start", cp.handleAppCatalogRPC, readBodyRaw))
		authed.GET("/apps/device/:flowID", cp.restSet("apps.device.status", cp.handleAppCatalogRPC, onlyParam("slug", "flowID")))
		authed.POST("/apps/device/:flowID/cancel", cp.restSet("apps.device.cancel", cp.handleAppCatalogRPC, onlyParam("slug", "flowID")))

		authed.GET("/skills", cp.restSet("skills.list", cp.handleSkillsRPC, func(c *gin.Context) (json.RawMessage, error) {
			return marshalParams(map[string]any{
				"bot_id":       strings.TrimSpace(c.Query("bot_id")),
				"include_body": queryBool(c, "include_body"),
			}), nil
		}))
		authed.GET("/skills/by-name/:name", cp.restSet("skills.get", cp.handleSkillsRPC, onlyParam("name", "name")))
		authed.GET("/skills/:id", cp.restSet("skills.get", cp.handleSkillsRPC, onlyParam("skill_id", "id")))
		authed.PUT("/skills", cp.restSet("skills.save", cp.handleSkillsRPC, readBodyRaw))
		authed.POST("/skills/:id/undo", cp.restSet("skills.undo", cp.handleSkillsRPC, bodyWithParam("skill_id", "id")))
		authed.DELETE("/skills/:id", cp.restSet("skills.delete", cp.handleSkillsRPC, onlyParam("skill_id", "id")))

		authed.GET("/channels/feishu", cp.restSet("channel.feishu.status", cp.handleFeishuRPC, nil))
		authed.PUT("/channels/feishu", cp.restSet("channel.feishu.configure", cp.handleFeishuRPC, readBodyRaw))
		authed.POST("/channels/feishu/bind-code", cp.restSet("channel.feishu.bind_code", cp.handleFeishuRPC, nil))
		authed.PUT("/channels/feishu/away", cp.restSet("channel.feishu.set_away", cp.handleFeishuRPC, readBodyRaw))
		authed.PUT("/channels/feishu/push-policy", cp.restSet("channel.feishu.push_policy", cp.handleFeishuRPC, readBodyRaw))
		authed.POST("/channels/feishu/scan", cp.restSet("channel.feishu.scan.start", cp.handleFeishuRPC, nil))
		authed.GET("/channels/feishu/scan/:flowID", cp.restSet("channel.feishu.scan.status", cp.handleFeishuRPC, nil))

		authed.GET("/integrations/cursor", cp.restSet("cursor.status", cp.handleLocalAuthAndGrokRPC, nil))
		authed.POST("/integrations/cursor/signin", cp.restSet("cursor.signin", cp.handleLocalAuthAndGrokRPC, nil))
		authed.POST("/integrations/cursor/signout", cp.restSet("cursor.signout", cp.handleLocalAuthAndGrokRPC, nil))
		authed.POST("/imports/grok/preview", cp.restSet("grok.preview", cp.handleLocalAuthAndGrokRPC, readBodyRaw))
		authed.POST("/imports/grok/import", cp.restSet("grok.import", cp.handleLocalAuthAndGrokRPC, readBodyRaw))

		authed.GET("/coder/workspaces", cp.restSet("coder.workspaces.list", cp.handleVCoderCloudRPC, func(c *gin.Context) (json.RawMessage, error) {
			return marshalParams(map[string]any{"bot_id": strings.TrimSpace(c.Query("bot_id"))}), nil
		}))
		authed.POST("/coder/workspaces/:id/wake", cp.restSet("coder.workspaces.wake", cp.handleVCoderCloudRPC, bodyWithParam("workspace_name", "id")))
		authed.GET("/vcoder/tasks", cp.restSet("vcoder.tasks.list", cp.handleVCoderCloudRPC, nil))
		authed.GET("/vcoder/tasks/:id", cp.restSet("vcoder.tasks.get", cp.handleVCoderCloudRPC, onlyParam("task_id", "id")))
		authed.POST("/vcoder/tasks", cp.restSet("vcoder.tasks.dispatch", cp.handleVCoderCloudRPC, readBodyRaw))
		authed.POST("/vcoder/tasks/:id/steer", cp.restSet("vcoder.tasks.steer", cp.handleVCoderCloudRPC, bodyWithParam("task_id", "id")))
		authed.POST("/vcoder/tasks/:id/approve", cp.restSet("vcoder.tasks.approve", cp.handleVCoderCloudRPC, bodyWithParam("task_id", "id")))
		authed.POST("/vcoder/tasks/:id/cancel", cp.restSet("vcoder.tasks.cancel", cp.handleVCoderCloudRPC, onlyParam("task_id", "id")))
	}

	// 3.7 Platform Admin [Admin]
	admin := v1.Group("/admin", reqAdminJSON, cp.requireActiveUser())
	{
		admin.GET("/overview", cp.restSet("admin.overview", cp.handleAdminRPC, nil))
		admin.GET("/hub", cp.restSet("admin.hub.status", cp.handleAdminRPC, nil))
		admin.POST("/hub/sync", cp.restSet("admin.hub.sync", cp.handleAdminRPC, nil))
		admin.POST("/users", cp.serveAdminUsersHTTP)
		admin.PATCH("/users/:userID", cp.restSet("admin.users.update", cp.handleAdminRPC, bodyWithParam("user_id", "userID")))
		admin.DELETE("/users/:userID", cp.restSet("admin.users.delete", cp.handleAdminRPC, onlyParam("user_id", "userID")))
		admin.POST("/users/:userID/revoke-sessions", cp.restSet("admin.users.revoke_sessions", cp.handleAdminRPC, onlyParam("user_id", "userID")))
		admin.POST("/machines/:id/control", cp.restSet("admin.machines.control", cp.handleAdminRPC, bodyWithParam("machine_id", "id")))
		admin.GET("/skills", cp.restSet("admin.skills.list", cp.handleAdminRPC, nil))
		admin.PUT("/skills", cp.restSet("admin.skills.save", cp.handleAdminRPC, readBodyRaw))
		admin.POST("/skills/:id/toggle", cp.restSet("admin.skills.toggle", cp.handleAdminRPC, bodyWithParam("skill_id", "id")))
		admin.DELETE("/skills/:id", cp.restSet("admin.skills.delete", cp.handleAdminRPC, onlyParam("skill_id", "id")))
		admin.GET("/mcp-catalog", cp.restSet("admin.mcp.catalog.list", cp.handleAdminRPC, nil))
		admin.PUT("/mcp-catalog", cp.restSet("admin.mcp.catalog.save", cp.handleAdminRPC, readBodyRaw))
		admin.POST("/mcp-catalog/:id/toggle", cp.restSet("admin.mcp.catalog.toggle", cp.handleAdminRPC, bodyWithParam("app_id", "id")))
		admin.DELETE("/mcp-catalog/:id", cp.restSet("admin.mcp.catalog.delete", cp.handleAdminRPC, onlyParam("app_id", "id")))
		admin.GET("/market", cp.restSet("admin.market.list", cp.handleAdminRPC, nil))
		admin.PUT("/market", cp.restSet("admin.market.save", cp.handleAdminRPC, readBodyRaw))
		admin.POST("/market/:id/toggle", cp.restSet("admin.market.toggle", cp.handleAdminRPC, bodyWithParam("template_id", "id")))
		admin.POST("/market/import-batch", cp.restSet("admin.market.import_batch", cp.handleAdminRPC, readBodyRaw))
		admin.DELETE("/market/:id", cp.restSet("admin.market.delete", cp.handleAdminRPC, onlyParam("template_id", "id")))
	}
}
