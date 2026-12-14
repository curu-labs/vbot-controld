package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vcoder"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) ensureVCoderCloudClient() *vcoder.Client {
	cp.appsMu.Lock()
	defer cp.appsMu.Unlock()
	if cp.VCoderCloud != nil {
		return cp.VCoderCloud
	}
	cp.VCoderCloud = vcoder.NewClient(vcoder.ClientConfig{
		BaseURL:         cp.VCoderCloudURL,
		ServiceToken:    cp.VCoderServiceToken,
		TrustedCoderURL: cp.TrustedCoderURL,
		AllowPrivate:    cp.AllowPrivateEndpoints,
		Authn:           cp.Authn,
	})
	return cp.VCoderCloud
}

func (cp *ControlPlane) withCoderCredentials(
	ctx context.Context,
	caller tenant.Principal,
	botID string,
	fn func(endpoint, token string) error,
) error {
	apps := cp.ensureAppStore()
	if apps == nil {
		return errors.New("app store unavailable")
	}
	return apps.WithGrantedCoderSecret(ctx, caller, botID, "", func(conn ecosystem.AppConnection, secret string) error {
		endpoint := strings.TrimSpace(conn.EndpointURL)
		if endpoint == "" {
			endpoint = cp.TrustedCoderURL
		}
		return fn(endpoint, secret)
	})
}

func (cp *ControlPlane) resolveCoderCredentials(ctx context.Context, caller tenant.Principal, botID string) (string, string, error) {
	var endpoint, secret string
	err := cp.withCoderCredentials(ctx, caller, botID, func(ep, tok string) error {
		endpoint = ep
		secret = tok
		return nil
	})
	return endpoint, secret, err
}

// taskKindVCoder marks background tasks that are VCoder Cloud coding tasks.
const taskKindVCoder = "vcoder"

// vcoderTaskTimeout bounds how long a dispatched coding task is followed.
const vcoderTaskTimeout = 24 * time.Hour

// PollTask always reads the authenticated service, including after a cancel
// request. Acceptance of a request alone does not confirm execution stopped.
func (cp *ControlPlane) PollTask(ctx context.Context, s agent.Session, job agent.Task) (agent.RemoteSnapshot, error) {
	var snap agent.RemoteSnapshot
	if job.Kind != taskKindVCoder {
		return snap, errors.New("unsupported remote task")
	}
	cli := cp.ensureVCoderCloudClient()
	if cli == nil || !cli.Enabled() {
		return snap, vcoder.ErrNotConfigured
	}
	if job.CancelRequested {
		_, _ = cli.CancelTask(ctx, s.Principal(), job.RemoteID)
	}
	d, err := cli.GetTask(ctx, s.Principal(), job.RemoteID)
	if err != nil {
		return snap, err
	}
	t := d.Task
	snap.Status = t.Status
	switch t.Status {
	case "completed":
		snap.Summary = fmt.Sprintf("编程任务 %s 已完成。%s", t.TaskID, t.Summary)
		if t.PRURL != "" {
			snap.Summary += "\nPR：" + t.PRURL
			if bots := cp.ensureBotStore(); bots != nil {
				_, err = bots.UpsertDeliverable(ctx, s.Principal(), bot.UpsertDeliverableInput{BotID: s.BotID, SessionID: s.SessionID, Kind: "pr", Name: t.Title, TargetRef: t.PRURL, Note: "VCoder Cloud " + t.TaskID})
				if err != nil {
					return snap, err
				}
			}
		}
	case "awaiting_approval", "awaiting_question":
		g := d.PendingGate
		if g == nil || g.GateID == "" {
			return snap, errors.New("missing active coding gate")
		}
		action := "审批"
		if t.Status == "awaiting_question" {
			action = "回答"
		}
		snap.GateID = g.GateID
		snap.Summary = fmt.Sprintf("编程任务 %s（%s）等待用户%s。请在编程任务列表处理。%s", t.TaskID, t.Title, action, g.Reason)
	case "failed":
		snap.Summary = "编程任务 " + t.TaskID + " 失败。" + t.LastError
	case "cancelled":
		snap.Summary = "编程任务 " + t.TaskID + " 已取消。"
	case "running", "preparing_worktree", "waking_workspace":
	default:
		return snap, errors.New("unrecognized coding task state")
	}
	return snap, nil
}

func (cp *ControlPlane) prepareVCoderCloudTool(
	ctx context.Context,
	caller tenant.Principal,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (handled bool, verdict policy.Verdict, reason string, outboundPreview any, err error) {
	if !office.IsVCoderCloudTool(toolName) {
		return false, "", "", nil, nil
	}
	switch toolName {
	case office.ToolCoderWorkspacesList, office.ToolCoderWorkspaceWake:
		if _, cerr := cp.ensureAppStore().LookupGrantedCoderConnection(ctx, caller, prof.BotID, ""); cerr != nil {
			return true, "", "", nil, cerr
		}
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolVCoderTaskStatus, office.ToolVCoderTaskSteer, office.ToolVCoderTaskCancel:
		cli := cp.ensureVCoderCloudClient()
		if cli == nil || !cli.Enabled() {
			return true, "", "", nil, vcoder.ErrNotConfigured
		}
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolVCoderTaskDispatch:
		cli := cp.ensureVCoderCloudClient()
		if cli == nil || !cli.Enabled() {
			return true, "", "", nil, vcoder.ErrNotConfigured
		}
		if _, cerr := cp.ensureAppStore().LookupGrantedCoderConnection(ctx, caller, prof.BotID, ""); cerr != nil {
			return true, "", "", nil, cerr
		}
		var p struct {
			WorkspaceName string `json:"workspace_name"`
			RepoPath      string `json:"repo_path"`
			Prompt        string `json:"prompt"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid vcoder_task_dispatch arguments: %w", jerr)
		}
		if strings.TrimSpace(p.WorkspaceName) == "" || strings.TrimSpace(p.Prompt) == "" {
			return true, "", "", nil, errors.New("workspace_name and prompt are required for vcoder_task_dispatch")
		}
		return true, policy.VerdictAllow, "", nil, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) buildDispatchRequestWithVaultSecrets(
	ctx context.Context,
	caller tenant.Principal,
	botID string,
	in vcoder.DispatchTaskRequest,
) (vcoder.DispatchTaskRequest, error) {
	coderURL, coderTok, err := cp.resolveCoderCredentials(ctx, caller, botID)
	if err != nil {
		return in, err
	}
	// User and model input may select work, never the callback or credentials.
	in.WebhookURL, in.WebhookSecret = cp.vcoderWebhookURL, cp.vcoderWebhookSecret
	in.LLMProvider, in.LLMBaseURL, in.LLMAPIKey = "", "", ""
	in.ForgeKind, in.ForgeURL, in.ForgeToken = "", "", ""
	in.CoderURL = coderURL
	in.CoderToken = coderTok

	if ms := cp.ensureModelStore(); ms != nil {
		// Delegate optional per-user BYOK model config securely over internal service link
		if cfg, apiKey, found, lerr := ms.ResolveUserLLMSecret(ctx, caller); lerr == nil && found && cfg.Enabled && apiKey != "" {
			in.LLMProvider = cfg.ProviderKind
			in.LLMBaseURL = cfg.BaseURL
			in.LLMAPIKey = apiKey
			if strings.TrimSpace(in.Model) == "" {
				in.Model = cfg.DefaultModel
			}
		}
	}
	if apps := cp.ensureAppStore(); apps != nil {
		_ = apps.WithGrantedForgeSecret(ctx, caller, botID, "", func(fConn ecosystem.AppConnection, fSec string) error {
			if fSec != "" {
				in.ForgeKind = fConn.Kind
				in.ForgeURL = fConn.EndpointURL
				in.ForgeToken = fSec
			}
			return nil
		})
	}
	return in, nil
}

func (cp *ControlPlane) trackCodingTask(ctx context.Context, sessionID string, t vcoder.CloudTask) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if cp.Agent != nil {
		if _, err := cp.Agent.TrackRemoteTask(ctx, sessionID, taskKindVCoder, t.TaskID, "VCoder: "+t.Title, vcoderTaskTimeout); err == nil {
			return nil
		}
	}
	return fmt.Errorf("编程任务 %s 已创建，自动跟踪失败，请在编程任务列表查询，勿重复派单", t.TaskID)
}

func (cp *ControlPlane) executeVCoderCloudTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (handled bool, output string, isError bool, taintTurn bool, err error) {
	if !office.IsVCoderCloudTool(toolName) {
		return false, "", false, false, nil
	}
	cli := cp.ensureVCoderCloudClient()

	switch toolName {
	case office.ToolCoderWorkspacesList:
		coderURL, coderTok, cerr := cp.resolveCoderCredentials(ctx, caller, prof.BotID)
		if cerr != nil {
			return true, "", true, false, cerr
		}
		list, lerr := cli.ListCoderWorkspaces(ctx, caller, coderURL, coderTok)
		if lerr != nil {
			return true, "", true, false, lerr
		}
		raw, _ := json.MarshalIndent(list, "", "  ")
		return true, string(raw), false, false, nil

	case office.ToolCoderWorkspaceWake:
		var p struct {
			WorkspaceOwner string `json:"workspace_owner"`
			WorkspaceName  string `json:"workspace_name"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		coderURL, coderTok, cerr := cp.resolveCoderCredentials(ctx, caller, prof.BotID)
		if cerr != nil {
			return true, "", true, false, cerr
		}
		res, werr := cli.WakeCoderWorkspace(ctx, caller, coderURL, coderTok, p.WorkspaceOwner, p.WorkspaceName)
		if werr != nil {
			return true, "", true, false, werr
		}
		raw, _ := json.MarshalIndent(res, "", "  ")
		return true, string(raw), false, false, nil

	case office.ToolVCoderTaskDispatch:
		var p vcoder.DispatchTaskRequest
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		req, berr := cp.buildDispatchRequestWithVaultSecrets(ctx, caller, prof.BotID, p)
		if berr != nil {
			return true, "", true, false, berr
		}
		detail, derr := cli.DispatchTask(ctx, caller, req)
		if derr != nil {
			return true, "", true, false, derr
		}
		if detail.Task.CoderWebIDEURL != "" {
			if bots := cp.ensureBotStore(); bots != nil {
				_, _ = bots.UpsertDeliverable(ctx, caller, bot.UpsertDeliverableInput{
					BotID:     prof.BotID,
					SessionID: sessionID,
					Kind:      "link",
					Name:      "Coder Worktree: " + detail.Task.Title,
					TargetRef: detail.Task.CoderWebIDEURL,
					Note:      fmt.Sprintf("VCoder Cloud 任务 %s 独立工作树 (%s)", detail.Task.TaskID, detail.Task.BranchName),
				})
			}
		}
		if err := cp.trackCodingTask(ctx, sessionID, detail.Task); err != nil {
			return true, "", true, false, err
		}
		raw, _ := json.MarshalIndent(detail, "", "  ")
		return true, string(raw) + "\n\n任务在后台执行，完成、失败或需要用户审批时会有消息进你的收件箱。", false, false, nil

	case office.ToolVCoderTaskStatus:
		var p struct {
			TaskID string `json:"task_id"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		detail, gerr := cli.GetTask(ctx, caller, p.TaskID)
		if gerr != nil {
			return true, "", true, false, gerr
		}
		if detail.Task.PRURL != "" {
			if bots := cp.ensureBotStore(); bots != nil {
				_, _ = bots.UpsertDeliverable(ctx, caller, bot.UpsertDeliverableInput{
					BotID:     prof.BotID,
					SessionID: sessionID,
					Kind:      "pr",
					Name:      detail.Task.Title,
					TargetRef: detail.Task.PRURL,
					Note:      "由 VCoder Cloud 在 Coder 独立 Worktree 完成并提交 PR",
				})
			}
		}
		raw, _ := json.MarshalIndent(detail, "", "  ")
		return true, string(raw), false, false, nil

	case office.ToolVCoderTaskSteer:
		var p struct {
			TaskID   string `json:"task_id"`
			Prompt   string `json:"prompt"`
			Priority string `json:"priority"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		res, serr := cli.SteerTask(ctx, caller, p.TaskID, p.Prompt, p.Priority)
		if serr != nil {
			return true, "", true, false, serr
		}
		raw, _ := json.Marshal(res)
		return true, string(raw), false, false, nil

	case office.ToolVCoderTaskCancel:
		var p struct {
			TaskID string `json:"task_id"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		res, cerr := cli.CancelTask(ctx, caller, p.TaskID)
		if cerr != nil {
			return true, "", true, false, cerr
		}
		raw, _ := json.Marshal(res)
		return true, string(raw), false, false, nil
	}
	return false, "", false, false, nil
}

func (cp *ControlPlane) handleVCoderCloudRPC(
	ctx context.Context,
	caller tenant.Principal,
	method string,
	params json.RawMessage,
) (any, *protocol.RpcError, bool) {
	switch method {
	case "coder.workspaces.list":
		var p struct {
			BotID string `json:"bot_id"`
		}
		_ = json.Unmarshal(params, &p)
		coderURL, coderTok, err := cp.resolveCoderCredentials(ctx, caller, p.BotID)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		list, err := cp.ensureVCoderCloudClient().ListCoderWorkspaces(ctx, caller, coderURL, coderTok)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}, true
		}
		return map[string]any{
			"workspaces":         list,
			"vcoder_cloud_ready": cp.ensureVCoderCloudClient().Enabled(),
		}, nil, true

	case "coder.workspaces.wake":
		var p struct {
			BotID          string `json:"bot_id"`
			WorkspaceOwner string `json:"workspace_owner"`
			WorkspaceName  string `json:"workspace_name"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.WorkspaceName) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "workspace_name is required"}, true
		}
		coderURL, coderTok, err := cp.resolveCoderCredentials(ctx, caller, p.BotID)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		res, err := cp.ensureVCoderCloudClient().WakeCoderWorkspace(ctx, caller, coderURL, coderTok, p.WorkspaceOwner, p.WorkspaceName)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}, true
		}
		return res, nil, true

	case "vcoder.tasks.list":
		list, err := cp.ensureVCoderCloudClient().ListTasks(ctx, caller)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}, true
		}
		return map[string]any{
			"tasks":              list,
			"vcoder_cloud_ready": cp.ensureVCoderCloudClient().Enabled(),
		}, nil, true

	case "vcoder.tasks.get":
		var p struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.TaskID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "task_id is required"}, true
		}
		detail, err := cp.ensureVCoderCloudClient().GetTask(ctx, caller, p.TaskID)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}, true
		}
		return detail, nil, true

	case "vcoder.tasks.dispatch":
		var p struct {
			BotID string `json:"bot_id"`
			vcoder.DispatchTaskRequest
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		var sessionID string
		if p.BotID != "" {
			b, err := cp.ensureBotStore().GetBot(ctx, caller, p.BotID)
			if err != nil {
				return nil, mapDomainError(err), true
			}
			sessionID = b.SessionID
		}
		req, err := cp.buildDispatchRequestWithVaultSecrets(ctx, caller, p.BotID, p.DispatchTaskRequest)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		detail, err := cp.ensureVCoderCloudClient().DispatchTask(ctx, caller, req)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}, true
		}
		if sessionID != "" {
			if err := cp.trackCodingTask(ctx, sessionID, detail.Task); err != nil {
				return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}, true
			}
		}
		return detail, nil, true

	case "vcoder.tasks.steer":
		var p struct {
			TaskID   string `json:"task_id"`
			Prompt   string `json:"prompt"`
			Priority string `json:"priority"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.TaskID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "task_id and prompt are required"}, true
		}
		res, err := cp.ensureVCoderCloudClient().SteerTask(ctx, caller, p.TaskID, p.Prompt, p.Priority)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}, true
		}
		return res, nil, true

	case "vcoder.tasks.approve":
		var p map[string]any
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		taskID, _ := p["task_id"].(string)
		if strings.TrimSpace(taskID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "task_id is required"}, true
		}
		res, err := cp.ensureVCoderCloudClient().ApproveTaskGate(ctx, caller, taskID, p)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}, true
		}
		return res, nil, true

	case "vcoder.tasks.cancel":
		var p struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.TaskID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "task_id is required"}, true
		}
		res, err := cp.ensureVCoderCloudClient().CancelTask(ctx, caller, p.TaskID)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}, true
		}
		return res, nil, true
	}
	return nil, nil, false
}
