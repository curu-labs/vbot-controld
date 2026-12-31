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

func (cp *Server) handleRemoteWorkspacesList(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Query("bot_id"))
	engineSlug := strings.TrimSpace(c.Query("engine"))
	cli, eng, err := cp.ResolveRemoteTaskClient(ctx, engineSlug)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	wsURL, wsTok, err := cp.ResolveWorkspaceHostCredentials(ctx, caller, botID, eng.WorkspaceCapability)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	list, err := cli.ListWorkspaces(ctx, caller, wsURL, wsTok)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	ready := cli.Enabled()
	c.JSON(http.StatusOK, gin.H{
		"workspaces":         list,
		"engine_ready":       ready,
		"vcoder_cloud_ready": ready,
	})
}

func (cp *Server) handleRemoteWorkspacesWake(c *gin.Context) {
	ctx, caller := requestContext(c)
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
	cli, eng, err := cp.ResolveRemoteTaskClient(ctx, p.Engine)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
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
	engineSlug := strings.TrimSpace(c.Query("engine"))
	cli, _, err := cp.ResolveRemoteTaskClient(ctx, engineSlug)
	if errors.Is(err, remotetask.ErrNotConfigured) {
		c.JSON(http.StatusOK, gin.H{
			"tasks":              []remotetask.Task{},
			"engine_ready":       false,
			"vcoder_cloud_ready": false,
		})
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
	ready := cli.Enabled()
	c.JSON(http.StatusOK, gin.H{
		"tasks":              list,
		"engine_ready":       ready,
		"vcoder_cloud_ready": ready,
	})
}

func (cp *Server) handleRemoteTasksGet(c *gin.Context) {
	ctx, caller := requestContext(c)
	taskID := strings.TrimSpace(c.Param("id"))
	if taskID == "" {
		abortHTTPError(c, badRequestErr("task_id is required"))
		return
	}
	cli, _, err := cp.ResolveRemoteTaskClient(ctx, strings.TrimSpace(c.Query("engine")))
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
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
		taskKind := service.TaskKindRemote
		if strings.HasPrefix(c.FullPath(), "/api/v1/vcoder/") {
			taskKind = service.TaskKindVCoder
		}
		if err := cp.TrackRemoteTask(ctx, sessionID, taskKind, detail.Task); err != nil {
			abortHTTPError(c, internalErr(err.Error()))
			return
		}
	}
	c.JSON(http.StatusOK, detail)
}

func (cp *Server) handleRemoteTasksSteer(c *gin.Context) {
	ctx, caller := requestContext(c)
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
	cli, _, err := cp.ResolveRemoteTaskClient(ctx, p.Engine)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	res, err := cli.SteerTask(ctx, caller, p.TaskID, p.Prompt, p.Priority)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *Server) handleRemoteTasksApprove(c *gin.Context) {
	ctx, caller := requestContext(c)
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
	cli, _, err := cp.ResolveRemoteTaskClient(ctx, engineSlug)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	res, err := cli.ApproveTaskGate(ctx, caller, taskID, p)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *Server) handleRemoteTasksCancel(c *gin.Context) {
	ctx, caller := requestContext(c)
	taskID := strings.TrimSpace(c.Param("id"))
	if taskID == "" {
		abortHTTPError(c, badRequestErr("task_id is required"))
		return
	}
	cli, _, err := cp.ResolveRemoteTaskClient(ctx, strings.TrimSpace(c.Query("engine")))
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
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
	if r.Method != http.MethodPost {
		c.Status(http.StatusMethodNotAllowed)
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
	if evHdr := strings.TrimSpace(c.GetHeader("X-VCoder-Event")); evHdr != "" && evHdr != e.Event {
		c.Status(http.StatusBadRequest)
		return
	}
	if _, ok := cp.RemoteTasks.VerifyWebhookRequest(r.Context(), engineSlug, r.Header, body, e.TimestampMs, time.Now()); !ok {
		c.Status(http.StatusUnauthorized)
		return
	}
	for _, kind := range []string{service.TaskKindRemote, service.TaskKindVCoder} {
		if err := cp.Agent.RefreshRemoteTask(r.Context(), kind, e.Task.TaskID, e.Task.UserID); err != nil {
			c.Status(http.StatusServiceUnavailable)
			return
		}
	}
	c.Status(http.StatusNoContent)
}

// --- Admin Remote Task Engine CRUD ---

func (cp *Server) handleAdminRemoteTaskEnginesList(c *gin.Context) {
	ctx, _ := requestContext(c)
	st := cp.RemoteTasks
	if st == nil {
		c.JSON(http.StatusOK, gin.H{"engines": []remotetask.Engine{}})
		return
	}
	list, err := st.ListEngines(ctx, true)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"engines": list})
}

func (cp *Server) handleAdminRemoteTaskEnginesSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.RemoteTasks
	if st == nil {
		abortHTTPError(c, internalErr("remote task store unavailable"))
		return
	}
	var in remotetask.SaveEngineInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	saved, err := st.SaveEngineAdmin(ctx, in)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "remote_task_engine.save", "remote_task_engine", saved.EngineID, map[string]any{
		"slug":       saved.Slug,
		"base_url":   saved.BaseURL,
		"enabled":    saved.Enabled,
		"is_default": saved.IsDefault,
	})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminRemoteTaskEnginesToggle(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.RemoteTasks
	if st == nil {
		abortHTTPError(c, internalErr("remote task store unavailable"))
		return
	}
	id := strings.TrimSpace(c.Param("engine"))
	var p struct {
		Enabled bool `json:"enabled"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	saved, err := st.ToggleEngineAdmin(ctx, id, p.Enabled)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "remote_task_engine.toggle", "remote_task_engine", saved.EngineID, map[string]any{"enabled": saved.Enabled})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminRemoteTaskEnginesDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.RemoteTasks
	if st == nil {
		abortHTTPError(c, internalErr("remote task store unavailable"))
		return
	}
	id := strings.TrimSpace(c.Param("engine"))
	if err := st.DeleteEngineAdmin(ctx, id); err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "remote_task_engine.delete", "remote_task_engine", id, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}
