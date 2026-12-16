package controlhttp

import (
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/vcoder"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleCoderWorkspacesList(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Query("bot_id"))
	coderURL, coderTok, err := cp.ResolveCoderCredentials(ctx, caller, botID)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	list, err := cp.VCoderCloud.ListCoderWorkspaces(ctx, caller, coderURL, coderTok)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"workspaces":         list,
		"vcoder_cloud_ready": cp.VCoderCloud.Enabled(),
	})
}

func (cp *Server) handleCoderWorkspacesWake(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p struct {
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
	coderURL, coderTok, err := cp.ResolveCoderCredentials(ctx, caller, p.BotID)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	res, err := cp.VCoderCloud.WakeCoderWorkspace(ctx, caller, coderURL, coderTok, p.WorkspaceOwner, p.WorkspaceName)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *Server) handleVCoderTasksList(c *gin.Context) {
	ctx, caller := requestContext(c)
	list, err := cp.VCoderCloud.ListTasks(ctx, caller)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"tasks":              list,
		"vcoder_cloud_ready": cp.VCoderCloud.Enabled(),
	})
}

func (cp *Server) handleVCoderTasksGet(c *gin.Context) {
	ctx, caller := requestContext(c)
	taskID := strings.TrimSpace(c.Param("id"))
	if taskID == "" {
		abortHTTPError(c, badRequestErr("task_id is required"))
		return
	}
	detail, err := cp.VCoderCloud.GetTask(ctx, caller, taskID)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, detail)
}

func (cp *Server) handleVCoderTasksDispatch(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p struct {
		BotID string `json:"bot_id"`
		vcoder.DispatchTaskRequest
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
	req, err := cp.BuildDispatchRequestWithVaultSecrets(ctx, caller, p.BotID, p.DispatchTaskRequest)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	detail, err := cp.VCoderCloud.DispatchTask(ctx, caller, req)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	if sessionID != "" {
		if err := cp.TrackCodingTask(ctx, sessionID, detail.Task); err != nil {
			abortHTTPError(c, internalErr(err.Error()))
			return
		}
	}
	c.JSON(http.StatusOK, detail)
}

func (cp *Server) handleVCoderTasksSteer(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p struct {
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
	res, err := cp.VCoderCloud.SteerTask(ctx, caller, p.TaskID, p.Prompt, p.Priority)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *Server) handleVCoderTasksApprove(c *gin.Context) {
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
	res, err := cp.VCoderCloud.ApproveTaskGate(ctx, caller, taskID, p)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *Server) handleVCoderTasksCancel(c *gin.Context) {
	ctx, caller := requestContext(c)
	taskID := strings.TrimSpace(c.Param("id"))
	if taskID == "" {
		abortHTTPError(c, badRequestErr("task_id is required"))
		return
	}
	res, err := cp.VCoderCloud.CancelTask(ctx, caller, taskID)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, res)
}
