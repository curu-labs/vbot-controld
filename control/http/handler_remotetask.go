package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/remotetask"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
)

// --- Huma Typed Request / Response Contracts for Remote Tasks ---

type listRemoteWorkspacesInput struct {
	BotID  string `query:"bot_id"`
	Engine string `query:"engine" doc:"可选：指定远程任务引擎标识（默认使用平台默认引擎）"`
}

type RemoteWorkspaceListBody struct {
	Workspaces  []remotetask.Workspace `json:"workspaces"`
	EngineReady bool                   `json:"engine_ready"`
}

type listRemoteWorkspacesOutput struct {
	Body RemoteWorkspaceListBody
}

type WakeRemoteWorkspaceRequest struct {
	Engine         string `json:"engine,omitempty"`
	BotID          string `json:"bot_id,omitempty"`
	WorkspaceOwner string `json:"workspace_owner,omitempty"`
}

type wakeRemoteWorkspaceInput struct {
	ID   string `path:"id"`
	Body *WakeRemoteWorkspaceRequest
}

type wakeRemoteWorkspaceOutput struct {
	Body remotetask.WakeWorkspaceResponse
}

type listRemoteTasksInput struct {
	Engine string `query:"engine" doc:"可选：指定远程任务引擎标识（默认使用平台默认引擎）"`
}

type RemoteTaskListBody struct {
	Tasks       []remotetask.Task `json:"tasks"`
	EngineReady bool              `json:"engine_ready"`
}

type listRemoteTasksOutput struct {
	Body RemoteTaskListBody
}

type DispatchRemoteTaskRequest struct {
	Engine         string `json:"engine,omitempty"`
	BotID          string `json:"bot_id,omitempty"`
	WorkspaceID    string `json:"workspace_id,omitempty"`
	WorkspaceOwner string `json:"workspace_owner,omitempty"`
	WorkspaceName  string `json:"workspace_name"`
	RepoPath       string `json:"repo_path,omitempty"`
	BaseBranch     string `json:"base_branch,omitempty"`
	Title          string `json:"title,omitempty"`
	Prompt         string `json:"prompt"`
	Model          string `json:"model,omitempty"`
	ForgeRepo      string `json:"forge_repo,omitempty"`
}

type dispatchRemoteTaskInput struct {
	Body DispatchRemoteTaskRequest
}

type remoteTaskDetailOutput struct {
	Body remotetask.TaskDetail
}

type remoteTaskIDInput struct {
	ID     string `path:"id"`
	Engine string `query:"engine" doc:"可选：指定远程任务引擎标识（默认使用平台默认引擎）"`
}

type SteerRemoteTaskRequest struct {
	Engine   string `json:"engine,omitempty"`
	Prompt   string `json:"prompt"`
	Priority string `json:"priority,omitempty"`
}

type steerRemoteTaskInput struct {
	ID   string `path:"id"`
	Body SteerRemoteTaskRequest
}

type approveRemoteTaskInput struct {
	ID   string `path:"id"`
	Body JSONObject
}

type AdminRemoteTaskEngineListBody struct {
	Engines []remotetask.Engine `json:"engines"`
}

type listAdminRemoteTaskEnginesOutput struct {
	Body AdminRemoteTaskEngineListBody
}

type saveAdminRemoteTaskEngineInput struct {
	Body remotetask.SaveEngineInput
}

type remoteTaskEngineOutput struct {
	Body remotetask.Engine
}

type toggleAdminRemoteTaskEngineInput struct {
	Engine string `path:"engine"`
	Body   ToggleEnabledRequest
}

type adminRemoteTaskEnginePathInput struct {
	Engine string `path:"engine"`
}

func (cp *Server) registerRemoteTaskHumaRoutes(authed, admin huma.API) {
	// User Remote Workspace & Task routes (`/api/v1/remote-*`)
	huma.Register(authed, huma.Operation{
		OperationID: "listRemoteWorkspaces",
		Method:      http.MethodGet,
		Path:        "/remote-workspaces",
		Summary:     "列出远程开发工作区",
		Tags:        []string{"Ecosystem"},
	}, cp.humaRemoteWorkspacesList)

	huma.Register(authed, huma.Operation{
		OperationID: "wakeRemoteWorkspace",
		Method:      http.MethodPost,
		Path:        "/remote-workspaces/{id}/wake",
		Summary:     "唤醒远程开发工作区",
		Tags:        []string{"Ecosystem"},
	}, cp.humaRemoteWorkspacesWake)

	huma.Register(authed, huma.Operation{
		OperationID: "listRemoteTasks",
		Method:      http.MethodGet,
		Path:        "/remote-tasks",
		Summary:     "列出远程异步任务",
		Tags:        []string{"Ecosystem"},
	}, cp.humaRemoteTasksList)

	huma.Register(authed, huma.Operation{
		OperationID: "dispatchRemoteTask",
		Method:      http.MethodPost,
		Path:        "/remote-tasks",
		Summary:     "派发新的远程异步任务",
		Tags:        []string{"Ecosystem"},
	}, cp.humaRemoteTasksDispatch)

	huma.Register(authed, huma.Operation{
		OperationID: "getRemoteTask",
		Method:      http.MethodGet,
		Path:        "/remote-tasks/{id}",
		Summary:     "查询单个远程异步任务详情",
		Tags:        []string{"Ecosystem"},
	}, cp.humaRemoteTasksGet)

	huma.Register(authed, huma.Operation{
		OperationID: "steerRemoteTask",
		Method:      http.MethodPost,
		Path:        "/remote-tasks/{id}/steer",
		Summary:     "向运行中的远程任务追加引导指令",
		Tags:        []string{"Ecosystem"},
	}, cp.humaRemoteTasksSteer)

	huma.Register(authed, huma.Operation{
		OperationID: "approveRemoteTask",
		Method:      http.MethodPost,
		Path:        "/remote-tasks/{id}/approve",
		Summary:     "审批远程任务等待中的操作",
		Tags:        []string{"Ecosystem"},
	}, cp.humaRemoteTasksApprove)

	huma.Register(authed, huma.Operation{
		OperationID: "cancelRemoteTask",
		Method:      http.MethodPost,
		Path:        "/remote-tasks/{id}/cancel",
		Summary:     "取消远程任务",
		Tags:        []string{"Ecosystem"},
	}, cp.humaRemoteTasksCancel)

	// Admin Remote Task Engine CRUD routes (`/api/v1/admin/remote-task-engines*`)
	huma.Register(admin, huma.Operation{
		OperationID: "listAdminRemoteTaskEngines",
		Method:      http.MethodGet,
		Path:        "/remote-task-engines",
		Summary:     "列出已注册的远程任务引擎",
		Tags:        []string{"Admin"},
	}, cp.humaAdminRemoteTaskEnginesList)

	huma.Register(admin, huma.Operation{
		OperationID: "saveAdminRemoteTaskEngine",
		Method:      http.MethodPut,
		Path:        "/remote-task-engines",
		Summary:     "注册或更新远程任务引擎（热更新，无需重启 controld）",
		Tags:        []string{"Admin"},
	}, cp.humaAdminRemoteTaskEnginesSave)

	huma.Register(admin, huma.Operation{
		OperationID: "toggleAdminRemoteTaskEngine",
		Method:      http.MethodPost,
		Path:        "/remote-task-engines/{engine}/toggle",
		Summary:     "启用或停用远程任务引擎",
		Tags:        []string{"Admin"},
	}, cp.humaAdminRemoteTaskEnginesToggle)

	huma.Register(admin, huma.Operation{
		OperationID: "deleteAdminRemoteTaskEngine",
		Method:      http.MethodDelete,
		Path:        "/remote-task-engines/{engine}",
		Summary:     "删除远程任务引擎",
		Tags:        []string{"Admin"},
	}, cp.humaAdminRemoteTaskEnginesDelete)
}

func (cp *Server) resolveRemoteClientHuma(ctx context.Context, engineSlug string) (*remotetask.Client, remotetask.Engine, error) {
	cli, eng, err := cp.ResolveRemoteTaskClient(ctx, strings.TrimSpace(engineSlug))
	if err != nil {
		return nil, remotetask.Engine{}, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	return cli, eng, nil
}

func (cp *Server) humaRemoteWorkspacesList(ctx context.Context, in *listRemoteWorkspacesInput) (*listRemoteWorkspacesOutput, error) {
	cli, eng, err := cp.resolveRemoteClientHuma(ctx, in.Engine)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	wsURL, wsTok, err := cp.ResolveWorkspaceHostCredentials(ctx, caller, strings.TrimSpace(in.BotID), eng.WorkspaceCapability)
	if err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	list, err := cli.ListWorkspaces(ctx, caller, wsURL, wsTok)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	if list == nil {
		list = []remotetask.Workspace{}
	}
	return &listRemoteWorkspacesOutput{
		Body: RemoteWorkspaceListBody{Workspaces: list, EngineReady: cli.Enabled()},
	}, nil
}

func (cp *Server) humaRemoteWorkspacesWake(ctx context.Context, in *wakeRemoteWorkspaceInput) (*wakeRemoteWorkspaceOutput, error) {
	wsName := strings.TrimSpace(in.ID)
	if wsName == "" {
		return nil, humaHTTPError(ctx, badRequestErr("workspace_name is required"))
	}
	var engineSlug, botID, wsOwner string
	if in.Body != nil {
		engineSlug = in.Body.Engine
		botID = in.Body.BotID
		wsOwner = in.Body.WorkspaceOwner
	}
	cli, eng, err := cp.resolveRemoteClientHuma(ctx, engineSlug)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	wsURL, wsTok, err := cp.ResolveWorkspaceHostCredentials(ctx, caller, botID, eng.WorkspaceCapability)
	if err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	res, err := cli.WakeWorkspace(ctx, caller, wsURL, wsTok, wsOwner, wsName)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	return &wakeRemoteWorkspaceOutput{Body: res}, nil
}

func (cp *Server) humaRemoteTasksList(ctx context.Context, in *listRemoteTasksInput) (*listRemoteTasksOutput, error) {
	caller := humaCaller(ctx)
	cli, _, err := cp.ResolveRemoteTaskClient(ctx, strings.TrimSpace(in.Engine))
	if errors.Is(err, remotetask.ErrNotConfigured) {
		return &listRemoteTasksOutput{
			Body: RemoteTaskListBody{Tasks: []remotetask.Task{}, EngineReady: false},
		}, nil
	}
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	list, err := cli.ListTasks(ctx, caller)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	if list == nil {
		list = []remotetask.Task{}
	}
	return &listRemoteTasksOutput{
		Body: RemoteTaskListBody{Tasks: list, EngineReady: cli.Enabled()},
	}, nil
}

func (cp *Server) requireTaskIDAndClientHuma(ctx context.Context, rawID, engineSlug string) (string, *remotetask.Client, error) {
	taskID := strings.TrimSpace(rawID)
	if taskID == "" {
		return "", nil, humaHTTPError(ctx, badRequestErr("task_id is required"))
	}
	cli, _, err := cp.resolveRemoteClientHuma(ctx, engineSlug)
	return taskID, cli, err
}

func (cp *Server) humaRemoteTasksGet(ctx context.Context, in *remoteTaskIDInput) (*remoteTaskDetailOutput, error) {
	taskID, cli, err := cp.requireTaskIDAndClientHuma(ctx, in.ID, in.Engine)
	if err != nil {
		return nil, err
	}
	detail, err := cli.GetTask(ctx, humaCaller(ctx), taskID)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	return &remoteTaskDetailOutput{Body: detail}, nil
}

func (cp *Server) humaRemoteTasksDispatch(ctx context.Context, in *dispatchRemoteTaskInput) (*remoteTaskDetailOutput, error) {
	caller := humaCaller(ctx)
	p := in.Body
	var sessionID string
	if p.BotID != "" {
		b, err := cp.Bots.GetBot(ctx, caller, p.BotID)
		if err != nil {
			return nil, humaDomainError(ctx, err)
		}
		sessionID = b.SessionID
	}
	rawReq := remotetask.DispatchTaskRequest{
		EngineSlug:     p.Engine,
		WorkspaceID:    p.WorkspaceID,
		WorkspaceOwner: p.WorkspaceOwner,
		WorkspaceName:  p.WorkspaceName,
		RepoPath:       p.RepoPath,
		BaseBranch:     p.BaseBranch,
		Title:          p.Title,
		Prompt:         p.Prompt,
		Model:          p.Model,
		CodeHostRepo:   p.ForgeRepo,
	}
	cli, _, req, err := cp.BuildDispatchRequestWithVaultSecrets(ctx, caller, p.BotID, rawReq)
	if err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	detail, err := cli.DispatchTask(ctx, caller, req)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	if sessionID != "" {
		if err := cp.TrackRemoteTask(ctx, sessionID, detail.Task); err != nil {
			return nil, humaHTTPError(ctx, internalErr(err.Error()))
		}
	}
	return &remoteTaskDetailOutput{Body: detail}, nil
}

func (cp *Server) humaRemoteTasksSteer(ctx context.Context, in *steerRemoteTaskInput) (*jsonObjectOutput, error) {
	taskID := strings.TrimSpace(in.ID)
	if taskID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("task_id and prompt are required"))
	}
	cli, _, err := cp.resolveRemoteClientHuma(ctx, in.Body.Engine)
	if err != nil {
		return nil, err
	}
	res, err := cli.SteerTask(ctx, humaCaller(ctx), taskID, in.Body.Prompt, in.Body.Priority)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	return &jsonObjectOutput{Body: newJSONObject(res)}, nil
}

func (cp *Server) humaRemoteTasksApprove(ctx context.Context, in *approveRemoteTaskInput) (*jsonObjectOutput, error) {
	taskID := strings.TrimSpace(in.ID)
	if taskID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("task_id is required"))
	}
	p := make(map[string]any, len(in.Body.Map())+1)
	for k, v := range in.Body.Map() {
		p[k] = v
	}
	p["task_id"] = taskID
	engineSlug, _ := p["engine"].(string)
	cli, _, err := cp.resolveRemoteClientHuma(ctx, engineSlug)
	if err != nil {
		return nil, err
	}
	res, err := cli.ApproveTaskGate(ctx, humaCaller(ctx), taskID, p)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	return &jsonObjectOutput{Body: newJSONObject(res)}, nil
}

func (cp *Server) humaRemoteTasksCancel(ctx context.Context, in *remoteTaskIDInput) (*jsonObjectOutput, error) {
	taskID, cli, err := cp.requireTaskIDAndClientHuma(ctx, in.ID, in.Engine)
	if err != nil {
		return nil, err
	}
	res, err := cli.CancelTask(ctx, humaCaller(ctx), taskID)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	return &jsonObjectOutput{Body: newJSONObject(res)}, nil
}

// --- Admin Remote Task Engine CRUD ---

func (cp *Server) requireRemoteTaskStoreHuma(ctx context.Context) (*remotetask.Store, error) {
	if cp.RemoteTasks == nil {
		return nil, humaHTTPError(ctx, internalErr("remote task store unavailable"))
	}
	return cp.RemoteTasks, nil
}

func (cp *Server) humaAdminRemoteTaskEnginesList(ctx context.Context, _ *struct{}) (*listAdminRemoteTaskEnginesOutput, error) {
	if cp.RemoteTasks == nil {
		return &listAdminRemoteTaskEnginesOutput{Body: AdminRemoteTaskEngineListBody{Engines: []remotetask.Engine{}}}, nil
	}
	list, err := cp.RemoteTasks.ListEngines(ctx, true)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []remotetask.Engine{}
	}
	return &listAdminRemoteTaskEnginesOutput{Body: AdminRemoteTaskEngineListBody{Engines: list}}, nil
}

func (cp *Server) humaAdminRemoteTaskEnginesSave(ctx context.Context, in *saveAdminRemoteTaskEngineInput) (*remoteTaskEngineOutput, error) {
	st, err := cp.requireRemoteTaskStoreHuma(ctx)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	saved, err := st.SaveEngineAdmin(ctx, in.Body)
	if err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "remote_task_engine.save", "remote_task_engine", saved.EngineID, map[string]any{
		"slug": saved.Slug, "base_url": saved.BaseURL, "enabled": saved.Enabled, "is_default": saved.IsDefault,
	})
	return &remoteTaskEngineOutput{Body: saved}, nil
}

func (cp *Server) humaAdminRemoteTaskEnginesToggle(ctx context.Context, in *toggleAdminRemoteTaskEngineInput) (*remoteTaskEngineOutput, error) {
	st, err := cp.requireRemoteTaskStoreHuma(ctx)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	saved, err := st.ToggleEngineAdmin(ctx, strings.TrimSpace(in.Engine), in.Body.Enabled)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "remote_task_engine.toggle", "remote_task_engine", saved.EngineID, map[string]any{"enabled": saved.Enabled})
	return &remoteTaskEngineOutput{Body: saved}, nil
}

func (cp *Server) humaAdminRemoteTaskEnginesDelete(ctx context.Context, in *adminRemoteTaskEnginePathInput) (*deletedOutput, error) {
	st, err := cp.requireRemoteTaskStoreHuma(ctx)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	id := strings.TrimSpace(in.Engine)
	if err := st.DeleteEngineAdmin(ctx, id); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "remote_task_engine.delete", "remote_task_engine", id, nil)
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}

// --- Remote Task Signed Webhook (plain Gin, outside OpenAPI) ---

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
