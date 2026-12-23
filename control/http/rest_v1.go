package controlhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/http/middleware"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

// ssePingInterval keeps SSE connections alive through reverse proxies and NATs.
const ssePingInterval = 18 * time.Second

// requireActiveUser ensures authenticated requests come from non-disabled accounts
// (except GET /api/v1/auth/me which disabled users may still call to inspect status).
func (cp *Server) requireActiveUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := middleware.Principal(c)
		if !ok {
			response.AbortCodeJSON(c, http.StatusUnauthorized, response.CodeUnauthorized, "未登录或登录已过期")
			return
		}
		ctx := tenant.WithPrincipal(c.Request.Context(), caller)
		cp.BindSandboxStore()
		cp.EnsureHubSyncedOnce(ctx)
		if local := cp.LocalAuth; local != nil && local.IsUserDisabled(ctx, caller) {
			response.AbortCodeJSON(c, http.StatusForbidden, response.CodeForbidden, "账号已被管理员禁用")
			return
		}
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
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

// --- Core Auth, Sandbox, Runner, Workspace Handlers ---

func (cp *Server) restAuthWhoami(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	ctx := tenant.WithPrincipal(c.Request.Context(), caller)
	cp.BindSandboxStore()
	cp.EnsureHubSyncedOnce(ctx)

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
		"is_admin":           cp.IsAdminPrincipal(ctx, caller),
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

func (cp *Server) restSandboxProvision(c *gin.Context) {
	if cp.Sandboxes == nil {
		abortHTTPError(c, internalErr("cloud sandbox pool is not enabled"))
		return
	}
	var req providermodel.ProvisionRequest
	if err := bindJSON(c, &req); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	ctx, caller := requestContext(c)
	inst, err := cp.Sandboxes.Provision(ctx, caller, req)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, inst)
}

func (cp *Server) restSandboxList(c *gin.Context) {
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

func (cp *Server) restSandboxRelease(c *gin.Context) {
	if cp.Sandboxes == nil {
		abortHTTPError(c, internalErr("cloud sandbox pool is not enabled"))
		return
	}
	sandboxID := strings.TrimSpace(c.Param("sandboxID"))
	if sandboxID == "" {
		abortHTTPError(c, badRequestErr("missing sandbox_id"))
		return
	}
	ctx, caller := requestContext(c)
	if err := cp.Sandboxes.Release(ctx, caller, sandboxID); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"released": true})
}

func (cp *Server) restRunnerList(c *gin.Context) {
	ctx, caller := requestContext(c)
	runners := cp.Runners.ListRunners(ctx, caller)
	c.JSON(http.StatusOK, gin.H{"runners": runners})
}

func (cp *Server) restWorkspaceFiles(c *gin.Context) {
	runnerID := strings.TrimSpace(c.Query("runner_id"))
	if runnerID == "" {
		abortHTTPError(c, badRequestErr("missing runner_id"))
		return
	}
	maxFiles := 300
	if v, ok, err := queryInt(c, "max_files"); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	} else if ok && v > 0 && v <= 1000 {
		maxFiles = v
	}
	ctx, caller := requestContext(c)
	if err := cp.AuthorizeRunner(ctx, caller, runnerID); err != nil {
		abortDomainError(c, err)
		return
	}
	snap, err := cp.Runners.WorkspaceSnapshot(ctx, runnerID, protocol.WorkspaceSnapshotParams{
		MaxFiles:      maxFiles,
		IncludeGit:    true,
		IncludeSkills: true,
	})
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, snap)
}

func (cp *Server) restWorkspaceReadFile(c *gin.Context) {
	runnerID := strings.TrimSpace(c.Query("runner_id"))
	filePath := strings.TrimSpace(c.Query("path"))
	if runnerID == "" || filePath == "" {
		abortHTTPError(c, badRequestErr("missing runner_id or path"))
		return
	}
	ctx, caller := requestContext(c)
	if err := cp.AuthorizeRunner(ctx, caller, runnerID); err != nil {
		abortDomainError(c, err)
		return
	}
	rawArgs, _ := json.Marshal(map[string]any{"file_path": filePath})
	res, err := cp.Runners.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
		ToolName:  "fs.read",
		Arguments: rawArgs,
		TimeoutMs: 15_000,
	}, nil)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if res.Status != protocol.ToolStatusOk {
		abortHTTPError(c, internalErr(res.Output))
		return
	}
	c.JSON(http.StatusOK, gin.H{"path": filePath, "content": res.Output})
}

// --- Session Export & Deliverable Content (supports both JSON and binary/markdown) ---

func (cp *Server) restSessionExport(c *gin.Context) {
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	accept := strings.ToLower(c.GetHeader("Accept"))
	wantsJSON := format == "json" || (format == "" && strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/markdown"))
	if wantsJSON {
		caller, _ := middleware.Principal(c)
		sid, _ := url.PathUnescape(strings.TrimSpace(c.Param("id")))
		filename, md, err := cp.BuildSessionMarkdownExport(c.Request.Context(), caller, sid, time.Now())
		if err != nil {
			if errors.Is(err, ErrSessionExportNotFound) {
				abortHTTPError(c, notFoundErr(err.Error()))
				return
			}
			abortHTTPError(c, internalErr(err.Error()))
			return
		}
		c.JSON(http.StatusOK, gin.H{"filename": filename, "markdown": md})
		return
	}
	cp.serveSessionExportHTTP(c)
}

func (cp *Server) restBotUpload(c *gin.Context) {
	ct := strings.ToLower(strings.TrimSpace(c.GetHeader("Content-Type")))
	if strings.HasPrefix(ct, "application/json") && c.Query("name") == "" {
		cp.handleBotUploadJSON(c)
		return
	}
	cp.serveBotUploadHTTP(c)
}

func (cp *Server) restDeliverableContent(c *gin.Context) {
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	accept := strings.ToLower(c.GetHeader("Accept"))
	if format == "json" || (format == "" && strings.Contains(accept, "application/json")) {
		cp.handleDeliverableContentJSON(c)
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

func (cp *Server) serveSessionEventsSSE(c *gin.Context) {
	ctx, caller := requestContext(c)

	sessionID := strings.TrimSpace(c.Param("id"))
	if sessionID == "" {
		abortHTTPError(c, badRequestErr("missing session id"))
		return
	}
	if cp.Agent == nil {
		abortHTTPError(c, internalErr("agent runtime unavailable"))
		return
	}
	if _, err := cp.AuthorizedSession(ctx, caller, sessionID); err != nil {
		abortDomainError(c, err)
		return
	}

	events := cp.Agent.Store()
	mode := strings.ToLower(strings.TrimSpace(c.Query("mode")))
	afterSeqRaw := strings.TrimSpace(c.GetHeader("Last-Event-ID"))
	if afterSeqRaw == "" {
		afterSeqRaw = strings.TrimSpace(c.Query("after_seq"))
	}

	var afterSeq uint64
	if mode == "live" || strings.EqualFold(afterSeqRaw, "latest") {
		tail, err := events.LatestEventSeq(ctx, sessionID)
		if err != nil {
			abortHTTPError(c, internalErr(err.Error()))
			return
		}
		afterSeq = tail
	} else if afterSeqRaw != "" {
		v, err := strconv.ParseUint(afterSeqRaw, 10, 64)
		if err != nil {
			abortHTTPError(c, badRequestErr("invalid after_seq / Last-Event-ID"))
			return
		}
		afterSeq = v
	}

	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		abortHTTPError(c, internalErr("streaming unsupported"))
		return
	}

	// Subscribe BEFORE listing replay history so no event in the gap is missed.
	liveCh, unsub := events.SubscribeEvents(sessionID)
	defer unsub()

	history, err := events.ListEventsSince(ctx, sessionID, afterSeq)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}

	ctx = telemetry.WithAttrs(ctx, telemetry.SessionID(sessionID))
	sseStart := time.Now()
	eventsSent := 0
	disconnectReason := "completed"
	slog.InfoContext(ctx, "sse connected", "after_seq", afterSeq)
	defer func() {
		slog.InfoContext(ctx, "sse disconnected",
			"duration_ms", time.Since(sseStart).Milliseconds(),
			"events_sent", eventsSent,
			"reason", disconnectReason,
		)
	}()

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
			disconnectReason = "write_error"
			return
		}
		eventsSent++
	}

	pingTicker := time.NewTicker(ssePingInterval)
	defer pingTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			disconnectReason = "client_closed"
			return
		case <-pingTicker.C:
			if _, err := io.WriteString(c.Writer, ": ping\n\n"); err != nil {
				disconnectReason = "ping_error"
				return
			}
			flusher.Flush()
		case evt, ok := <-liveCh:
			if !ok {
				disconnectReason = "channel_closed"
				return
			}
			if evt.Seq > minSeq {
				minSeq = evt.Seq
				if err := writeSSEEvent(c.Writer, flusher, evt); err != nil {
					disconnectReason = "write_error"
					return
				}
				eventsSent++
			}
		}
	}
}

// registerV1Routes mounts all C2 v3 `/api/v1/...` REST and SSE endpoints on the Gin engine.
func (cp *Server) registerV1Routes(engine *gin.Engine, reqAuthJSON, reqAdminJSON gin.HandlerFunc) {
	v1 := engine.Group("/api/v1")

	// 3.1 Auth whoami (accessible even when account is disabled)
	v1.GET("/auth/me", reqAuthJSON, cp.restAuthWhoami)

	// 3.5 Cloud desktop noVNC iframe launch & authenticated reverse proxy
	v1.GET("/machine/desktop/launch", cp.handleMachineDesktopLaunch)
	v1.GET("/machine/desktop/proxy/*filepath", cp.handleMachineDesktopProxy)
	v1.HEAD("/machine/desktop/proxy/*filepath", cp.handleMachineDesktopProxy)

	// Authenticated active-user routes
	authed := v1.Group("", reqAuthJSON, cp.requireActiveUser())
	{
		// 3.1 Auth, user profile, LLM & usage
		authed.POST("/auth/password", cp.handleAuthPasswordChange)
		authed.GET("/user/facts", cp.handleUserFactsList)
		authed.PUT("/user/facts", cp.handleUserFactsSet)
		authed.GET("/user/usage", cp.serveUserUsageHTTP)
		authed.GET("/user/llm", cp.handleUserLLMGet)
		authed.PUT("/user/llm", cp.handleUserLLMSave)
		authed.POST("/user/llm/probe", cp.handleUserLLMProbe)
		authed.GET("/llm/models", cp.handleLLMModels)
		authed.GET("/pending", cp.handlePendingList)

		// 3.2 Sessions, SSE events, turns, queue, tasks & gates
		authed.GET("/sessions", cp.handleSessionList)
		authed.GET("/sessions/:id", cp.handleSessionGet)
		authed.GET("/sessions/:id/events", cp.serveSessionEventsSSE)
		authed.GET("/sessions/:id/history", cp.handleSessionHistory)
		authed.GET("/sessions/:id/notes", cp.handleSessionNotes)
		authed.GET("/sessions/:id/stream", cp.handleSessionStream)
		authed.GET("/sessions/:id/export", cp.restSessionExport)
		authed.POST("/sessions/:id/turns", cp.handleTurnSubmit)
		authed.POST("/sessions/:id/turns/cancel", cp.handleTurnCancel)
		authed.PATCH("/sessions/:id/queue/:inboxID", cp.handleQueueUpdate)
		authed.DELETE("/sessions/:id/queue/:inboxID", cp.handleQueueRemove)
		authed.DELETE("/sessions/:id/queue", cp.handleQueueClear)
		authed.GET("/sessions/:id/tasks", cp.handleTasksList)
		authed.POST("/sessions/:id/tasks/:handle/cancel", cp.handleTasksCancel)
		authed.POST("/actions/:actionID/approve", cp.handleApprovalRespond)
		authed.POST("/actions/:actionID/answer", cp.handleQuestionRespond)

		// 3.3 Bots, schedules, deliverables, authorizations, grants, sharing & market
		authed.GET("/bots/templates", cp.handleBotTemplates)
		authed.POST("/bots/import-spec", cp.handleBotSpecImport)
		authed.GET("/bots", cp.handleBotList)
		authed.POST("/bots", cp.handleBotCreate)
		authed.PATCH("/bots/:botID", cp.handleBotUpdate)
		authed.DELETE("/bots/:botID", cp.handleBotDelete)
		authed.POST("/bots/:botID/onboarding", cp.handleBotOnboardingStart)
		authed.GET("/bots/:botID/chats", cp.handleBotChatsList)
		authed.GET("/bots/:botID/spec", cp.handleBotSpecExport)
		authed.GET("/bots/:botID/authorizations", cp.handleBotAuthorizationsList)
		authed.PUT("/bots/:botID/authorizations", cp.handleBotAuthorizationsSave)
		authed.GET("/bots/:botID/grants", cp.handleBotGrantsList)
		authed.PUT("/bots/:botID/grants", cp.handleBotGrantsSave)
		authed.GET("/bots/:botID/usage", cp.handleBotUsageGet)
		authed.PUT("/bots/:botID/usage/limit", cp.handleBotUsageSetLimit)
		authed.GET("/bots/:botID/schedules", cp.handleBotSchedulesList)
		authed.PUT("/bots/:botID/schedules", cp.handleBotSchedulesSave)
		authed.DELETE("/bots/:botID/schedules/:scheduleID", cp.handleBotSchedulesDelete)
		authed.POST("/bots/:botID/schedules/:scheduleID/run", cp.handleBotSchedulesRunNow)
		authed.GET("/bots/:botID/deliverables", cp.handleBotDeliverablesList)
		authed.GET("/deliverables/:id/content", cp.restDeliverableContent)
		authed.DELETE("/deliverables/:id", cp.handleBotDeliverablesDelete)
		authed.POST("/bots/:botID/export-draft", cp.handleBotExportDraftCreate)
		authed.GET("/bots/:botID/export-draft", cp.handleBotExportDraftGet)
		authed.GET("/bots/:botID/share", cp.handleBotShareGet)
		authed.POST("/bots/:botID/share", cp.handleBotSharePublish)
		authed.DELETE("/bots/:botID/share", cp.handleBotShareRevoke)
		authed.GET("/shares/:token", cp.handleBotSharePreview)
		authed.POST("/shares/:token/import", cp.handleBotShareImport)
		authed.GET("/market/templates", cp.handleMarketTemplatesList)
		authed.POST("/market/templates/:id/import", cp.handleMarketTemplatesImport)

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
		authed.GET("/machine", cp.handleMachineStatus)
		authed.POST("/machine/wake", cp.handleMachineWake)
		authed.POST("/machine/desktop/session", cp.handleMachineDesktopSession)
		authed.POST("/sandboxes", cp.restSandboxProvision)
		authed.GET("/sandboxes", cp.restSandboxList)
		authed.DELETE("/sandboxes/:sandboxID", cp.restSandboxRelease)
		authed.GET("/runners", cp.restRunnerList)
		authed.GET("/workspaces/files", cp.restWorkspaceFiles)
		authed.GET("/workspaces/file", cp.restWorkspaceReadFile)
		authed.POST("/bots/:botID/upload", cp.restBotUpload)
		authed.GET("/bots/:botID/takeover", cp.handleTakeoverStatus)
		authed.POST("/bots/:botID/takeover/acquire", cp.handleTakeoverAcquire)
		authed.POST("/bots/:botID/takeover/touch", cp.handleTakeoverTouch)
		authed.POST("/bots/:botID/takeover/release", cp.handleTakeoverRelease)
		authed.GET("/devices", cp.handleDeviceList)
		authed.PUT("/devices/:runnerID/grant", cp.handleDeviceSetGrant)
		authed.DELETE("/devices/:runnerID", cp.handleDeviceDelete)
		authed.DELETE("/devices/:runnerID/rules", cp.handleDeviceRulesDelete)

		// 3.6 Ecosystem connections, apps catalog, skills, Feishu, Cursor/Grok & VCoder/Coder
		authed.GET("/ecosystem/connections", cp.handleEcosystemConnectionsList)
		authed.PUT("/ecosystem/connections", cp.handleEcosystemConnectionsSave)
		authed.POST("/ecosystem/connections/:id/test", cp.handleEcosystemConnectionsTest)
		authed.POST("/ecosystem/connections/test", cp.handleEcosystemConnectionsTest)
		authed.DELETE("/ecosystem/connections/:id", cp.handleEcosystemConnectionsDelete)
		authed.GET("/ecosystem/connections/:id/tools", cp.handleEcosystemConnectionsTools)

		authed.GET("/apps/catalog", cp.handleAppsCatalogList)
		authed.POST("/apps/catalog/:appID/connect", cp.handleAppsCatalogConnect)
		authed.POST("/apps/oauth/start", cp.handleAppsOAuthStart)
		authed.POST("/apps/device/start", cp.handleAppsDeviceStart)
		authed.GET("/apps/device/:flowID", cp.handleAppsDeviceStatus)
		authed.POST("/apps/device/:flowID/cancel", cp.handleAppsDeviceCancel)

		authed.GET("/skills", cp.handleSkillsList)
		authed.GET("/skills/by-name/:name", cp.handleSkillsGetByName)
		authed.GET("/skills/:id", cp.handleSkillsGetByID)
		authed.PUT("/skills", cp.handleSkillsSave)
		authed.POST("/skills/:id/undo", cp.handleSkillsUndo)
		authed.DELETE("/skills/:id", cp.handleSkillsDelete)

		authed.GET("/channels/feishu", cp.handleFeishuStatus)
		authed.PUT("/channels/feishu", cp.handleFeishuConfigure)
		authed.POST("/channels/feishu/bind-code", cp.handleFeishuBindCode)
		authed.PUT("/channels/feishu/away", cp.handleFeishuSetAway)
		authed.PUT("/channels/feishu/push-policy", cp.handleFeishuPushPolicy)
		authed.POST("/channels/feishu/scan", cp.handleFeishuScanStart)
		authed.GET("/channels/feishu/scan/:flowID", cp.handleFeishuScanStatus)

		authed.GET("/integrations/cursor", cp.handleCursorStatus)
		authed.POST("/integrations/cursor/signin", cp.handleCursorSignIn)
		authed.POST("/integrations/cursor/signout", cp.handleCursorSignOut)
		authed.POST("/imports/grok/preview", cp.handleGrokPreview)
		authed.POST("/imports/grok/import", cp.handleGrokImport)

		authed.GET("/coder/workspaces", cp.handleCoderWorkspacesList)
		authed.POST("/coder/workspaces/:id/wake", cp.handleCoderWorkspacesWake)
		authed.GET("/vcoder/tasks", cp.handleVCoderTasksList)
		authed.GET("/vcoder/tasks/:id", cp.handleVCoderTasksGet)
		authed.POST("/vcoder/tasks", cp.handleVCoderTasksDispatch)
		authed.POST("/vcoder/tasks/:id/steer", cp.handleVCoderTasksSteer)
		authed.POST("/vcoder/tasks/:id/approve", cp.handleVCoderTasksApprove)
		authed.POST("/vcoder/tasks/:id/cancel", cp.handleVCoderTasksCancel)
	}

	// 3.7 Platform Admin [Admin]
	admin := v1.Group("/admin", reqAdminJSON, cp.requireActiveUser())
	{
		admin.GET("/overview", cp.handleAdminOverview)
		admin.GET("/system/status", cp.handleAdminSystemStatus)
		admin.GET("/machines", cp.handleAdminMachinesList)
		admin.GET("/settings", cp.handleAdminSettingsGet)
		admin.PUT("/settings", cp.handleAdminSettingsSave)
		admin.GET("/operations", cp.handleAdminOperationsList)
		admin.GET("/audit-logs", cp.handleAdminAuditLogsList)
		admin.GET("/hub", cp.handleAdminHubStatus)
		admin.POST("/hub/sync", cp.handleAdminHubSync)
		admin.GET("/hub/settings", cp.handleAdminHubSettingsGet)
		admin.PUT("/hub/settings", cp.handleAdminHubSettingsSave)
		admin.POST("/users", cp.serveAdminUsersHTTP)
		admin.PATCH("/users/:userID", cp.handleAdminUsersUpdate)
		admin.DELETE("/users/:userID", cp.handleAdminUsersDelete)
		admin.POST("/users/:userID/revoke-sessions", cp.handleAdminUsersRevokeSessions)
		admin.POST("/machines/:id/control", cp.handleAdminMachinesControl)
		admin.GET("/skills", cp.handleAdminSkillsList)
		admin.PUT("/skills", cp.handleAdminSkillsSave)
		admin.POST("/skills/:id/toggle", cp.handleAdminSkillsToggle)
		admin.DELETE("/skills/:id", cp.handleAdminSkillsDelete)
		admin.GET("/mcp-catalog", cp.handleAdminMCPCatalogList)
		admin.PUT("/mcp-catalog", cp.handleAdminMCPCatalogSave)
		admin.POST("/mcp-catalog/:id/toggle", cp.handleAdminMCPCatalogToggle)
		admin.DELETE("/mcp-catalog/:id", cp.handleAdminMCPCatalogDelete)
		admin.GET("/market", cp.handleAdminMarketList)
		admin.PUT("/market", cp.handleAdminMarketSave)
		admin.POST("/market/:id/toggle", cp.handleAdminMarketToggle)
		admin.POST("/market/import-batch", cp.handleAdminMarketImportBatch)
		admin.DELETE("/market/:id", cp.handleAdminMarketDelete)
	}
}
