package controlhttp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/remotetask"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/gin-gonic/gin"
)

func (cp *Server) resolveRemoteClientHTTP(c *gin.Context, engineSlug string) (*remotetask.Client, remotetask.Engine, bool) {
	cli, eng, err := cp.ResolveRemoteTaskClient(c.Request.Context(), strings.TrimSpace(engineSlug))
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return nil, remotetask.Engine{}, false
	}
	return cli, eng, true
}

func (cp *Server) handleRemoteWorkspacesList(c *gin.Context) {
	cli, eng, ok := cp.resolveRemoteClientHTTP(c, c.Query("engine"))
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	wsURL, wsTok, err := cp.ResolveWorkspaceHostCredentials(ctx, caller, strings.TrimSpace(c.Query("bot_id")), eng.WorkspaceCapability)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	list, err := cli.ListWorkspaces(ctx, caller, wsURL, wsTok)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, gin.H{"workspaces": list, "engine_ready": cli.Enabled()})
}

func (cp *Server) handleRemoteWorkspacesWake(c *gin.Context) {
	var p struct {
		Engine         string `json:"engine"`
		BotID          string `json:"bot_id"`
		WorkspaceOwner string `json:"workspace_owner"`
		WorkspaceName  string `json:"workspace_name"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("workspace_name is required"))
		return
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" {
		p.WorkspaceName = id
	}
	if strings.TrimSpace(p.WorkspaceName) == "" {
		abortHTTPError(c, badRequestErr("workspace_name is required"))
		return
	}
	cli, eng, ok := cp.resolveRemoteClientHTTP(c, p.Engine)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	wsURL, wsTok, err := cp.ResolveWorkspaceHostCredentials(ctx, caller, p.BotID, eng.WorkspaceCapability)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	res, err := cli.WakeWorkspace(ctx, caller, wsURL, wsTok, p.WorkspaceOwner, p.WorkspaceName)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *Server) handleRemoteTasksList(c *gin.Context) {
	ctx, caller := requestContext(c)
	cli, _, err := cp.ResolveRemoteTaskClient(ctx, strings.TrimSpace(c.Query("engine")))
	if errors.Is(err, remotetask.ErrNotConfigured) {
		c.JSON(http.StatusOK, gin.H{"tasks": []remotetask.Task{}, "engine_ready": false})
		return
	}
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	list, err := cli.ListTasks(ctx, caller)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, gin.H{"tasks": list, "engine_ready": cli.Enabled()})
}

func (cp *Server) requireTaskIDAndClient(c *gin.Context) (string, *remotetask.Client, bool) {
	taskID := strings.TrimSpace(c.Param("id"))
	if taskID == "" {
		abortHTTPError(c, badRequestErr("task_id is required"))
		return "", nil, false
	}
	cli, _, ok := cp.resolveRemoteClientHTTP(c, c.Query("engine"))
	return taskID, cli, ok
}

func (cp *Server) handleRemoteTasksGet(c *gin.Context) {
	taskID, cli, ok := cp.requireTaskIDAndClient(c)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	detail, err := cli.GetTask(ctx, caller, taskID)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, detail)
}

func (cp *Server) handleRemoteTasksDispatch(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p struct {
		BotID string `json:"bot_id"`
		remotetask.DispatchTaskRequest
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	var sessionID string
	if p.BotID != "" {
		b, err := cp.Bots.GetBot(ctx, caller, p.BotID)
		if err != nil {
			abortDomainError(c, err)
			return
		}
		sessionID = b.SessionID
	}
	cli, _, req, err := cp.BuildDispatchRequestWithVaultSecrets(ctx, caller, p.BotID, p.DispatchTaskRequest)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	detail, err := cli.DispatchTask(ctx, caller, req)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	if sessionID != "" {
		if err := cp.TrackRemoteTask(ctx, sessionID, detail.Task); err != nil {
			abortHTTPError(c, internalErr(err.Error()))
			return
		}
	}
	c.JSON(http.StatusOK, detail)
}

func (cp *Server) handleRemoteTasksSteer(c *gin.Context) {
	var p struct {
		Engine   string `json:"engine"`
		TaskID   string `json:"task_id"`
		Prompt   string `json:"prompt"`
		Priority string `json:"priority"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("task_id and prompt are required"))
		return
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" {
		p.TaskID = id
	}
	if strings.TrimSpace(p.TaskID) == "" {
		abortHTTPError(c, badRequestErr("task_id and prompt are required"))
		return
	}
	cli, _, ok := cp.resolveRemoteClientHTTP(c, p.Engine)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	res, err := cli.SteerTask(ctx, caller, p.TaskID, p.Prompt, p.Priority)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *Server) handleRemoteTasksApprove(c *gin.Context) {
	var p map[string]any
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if p == nil {
		p = map[string]any{}
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" {
		p["task_id"] = id
	}
	taskID, _ := p["task_id"].(string)
	if strings.TrimSpace(taskID) == "" {
		abortHTTPError(c, badRequestErr("task_id is required"))
		return
	}
	engineSlug, _ := p["engine"].(string)
	cli, _, ok := cp.resolveRemoteClientHTTP(c, engineSlug)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	res, err := cli.ApproveTaskGate(ctx, caller, taskID, p)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *Server) handleRemoteTasksCancel(c *gin.Context) {
	taskID, cli, ok := cp.requireTaskIDAndClient(c)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	res, err := cli.CancelTask(ctx, caller, taskID)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}

// --- Remote Task Signed Webhook ---

func (cp *Server) serveRemoteTaskWebhook(c *gin.Context) {
	r := c.Request
	if cp.RemoteTasks == nil || cp.Agent == nil {
		response.AbortPlainError(c, http.StatusNotFound, "404 page not found")
		return
	}
	engineSlug := strings.TrimSpace(c.Param("engine"))
	cli, _, err := cp.RemoteTasks.ResolveClient(r.Context(), engineSlug)
	if err != nil || cli == nil {
		response.AbortPlainError(c, http.StatusNotFound, "404 page not found")
		return
	}
	if _, whSec := cli.WebhookConfig(); strings.TrimSpace(whSec) == "" {
		response.AbortPlainError(c, http.StatusNotFound, "404 page not found")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, r.Body, 1<<20))
	if err != nil {
		c.Status(http.StatusRequestEntityTooLarge)
		return
	}
	var e remotetask.WebhookPayload
	if json.Unmarshal(body, &e) != nil || (e.Event != "task.updated" && e.Event != "task.gate") || e.Task.TaskID == "" || e.Task.UserID == "" {
		c.Status(http.StatusBadRequest)
		return
	}
	if evHdr := strings.TrimSpace(c.GetHeader("X-VBot-Event")); evHdr != "" && evHdr != e.Event {
		c.Status(http.StatusBadRequest)
		return
	}
	if _, ok := cp.RemoteTasks.VerifyWebhookRequest(r.Context(), engineSlug, r.Header, body, e.TimestampMs, time.Now()); !ok {
		c.Status(http.StatusUnauthorized)
		return
	}
	if err := cp.Agent.RefreshRemoteTask(r.Context(), service.TaskKindRemote, e.Task.TaskID, e.Task.UserID); err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	c.Status(http.StatusNoContent)
}

// --- Admin Remote Task Engine CRUD ---

func (cp *Server) requireRemoteTaskStore(c *gin.Context) (*remotetask.Store, bool) {
	if cp.RemoteTasks == nil {
		abortHTTPError(c, internalErr("remote task store unavailable"))
		return nil, false
	}
	return cp.RemoteTasks, true
}

func (cp *Server) handleAdminRemoteTaskEnginesList(c *gin.Context) {
	if cp.RemoteTasks == nil {
		c.JSON(http.StatusOK, gin.H{"engines": []remotetask.Engine{}})
		return
	}
	list, err := cp.RemoteTasks.ListEngines(c.Request.Context(), true)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"engines": list})
}

func (cp *Server) handleAdminRemoteTaskEnginesSave(c *gin.Context) {
	st, ok := cp.requireRemoteTaskStore(c)
	if !ok {
		return
	}
	var in remotetask.SaveEngineInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	ctx, caller := requestContext(c)
	saved, err := st.SaveEngineAdmin(ctx, in)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "remote_task_engine.save", "remote_task_engine", saved.EngineID, map[string]any{
		"slug": saved.Slug, "base_url": saved.BaseURL, "enabled": saved.Enabled, "is_default": saved.IsDefault,
	})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminRemoteTaskEnginesToggle(c *gin.Context) {
	st, ok := cp.requireRemoteTaskStore(c)
	if !ok {
		return
	}
	var p struct {
		Enabled bool `json:"enabled"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	ctx, caller := requestContext(c)
	saved, err := st.ToggleEngineAdmin(ctx, strings.TrimSpace(c.Param("engine")), p.Enabled)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "remote_task_engine.toggle", "remote_task_engine", saved.EngineID, map[string]any{"enabled": saved.Enabled})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminRemoteTaskEnginesDelete(c *gin.Context) {
	st, ok := cp.requireRemoteTaskStore(c)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	id := strings.TrimSpace(c.Param("engine"))
	if err := st.DeleteEngineAdmin(ctx, id); err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "remote_task_engine.delete", "remote_task_engine", id, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}
