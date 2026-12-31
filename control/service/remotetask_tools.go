package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/remotetask"
)

const (
	TaskKindRemote    = api.TaskRemote
	remoteTaskTimeout = 24 * time.Hour
)

func (cp *ControlPlane) ResolveRemoteTaskClient(ctx context.Context, engineSlug string) (*remotetask.Client, remotetask.Engine, error) {
	if cp.RemoteTasks == nil {
		return nil, remotetask.Engine{}, remotetask.ErrNotConfigured
	}
	return cp.RemoteTasks.ResolveClient(ctx, engineSlug)
}

func (cp *ControlPlane) ResolveWorkspaceHostCredentials(ctx context.Context, caller auth.Principal, botID, capability string) (string, string, error) {
	if cp.Apps == nil {
		return "", "", errors.New("app store unavailable")
	}
	var endpoint, secret string
	err := cp.Apps.WithGrantedWorkspaceSecret(ctx, caller, botID, capability, "", func(conn ecosystem.AppConnection, tok string) error {
		endpoint, secret = strings.TrimSpace(conn.EndpointURL), tok
		return nil
	})
	return endpoint, secret, err
}

// PollTask reads the authenticated remote task engine, including after a cancel
// request. Acceptance of a request alone does not confirm execution stopped.
func (cp *ControlPlane) PollTask(ctx context.Context, s agent.Session, job agent.Task) (agent.RemoteSnapshot, error) {
	var snap agent.RemoteSnapshot
	if job.Kind != TaskKindRemote {
		return snap, errors.New("unsupported remote task")
	}
	cli, eng, err := cp.ResolveRemoteTaskClient(ctx, "")
	if err != nil {
		return snap, err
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
	engineLabel := strings.TrimSpace(eng.Title)
	if engineLabel == "" {
		engineLabel = "Remote Task Engine"
	}
	switch t.Status {
	case "completed":
		snap.Summary = fmt.Sprintf("编程任务 %s 已完成。%s", t.TaskID, t.Summary)
		if t.PRURL != "" {
			snap.Summary += "\nPR：" + t.PRURL
			if cp.Bots != nil {
				if _, err := cp.Bots.UpsertDeliverable(ctx, s.Principal(), bot.UpsertDeliverableInput{
					BotID: s.BotID, SessionID: s.SessionID, Kind: "pr", Name: t.Title, TargetRef: t.PRURL, Note: engineLabel + " " + t.TaskID,
				}); err != nil {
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
		snap.Summary = "编程任务 " + t.TaskID + " 失败。" + t.EffectiveError()
	case "cancelled":
		snap.Summary = "编程任务 " + t.TaskID + " 已取消。"
	case "queued", "running", "preparing_worktree", "waking_workspace":
	default:
		return snap, errors.New("unrecognized remote task state")
	}
	return snap, nil
}

func (cp *ControlPlane) prepareRemoteTaskTool(
	ctx context.Context,
	caller auth.Principal,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	if !office.IsRemoteTaskTool(toolName) {
		return false, "", "", nil, nil
	}
	var req struct {
		Engine        string `json:"engine"`
		WorkspaceName string `json:"workspace_name"`
		Prompt        string `json:"prompt"`
	}
	_ = json.Unmarshal(rawArgs, &req)
	cli, eng, err := cp.ResolveRemoteTaskClient(ctx, req.Engine)
	if err != nil || cli == nil || !cli.Enabled() {
		if err == nil {
			err = remotetask.ErrNotConfigured
		}
		return true, "", "", nil, err
	}
	switch toolName {
	case office.ToolRemoteWorkspacesList, office.ToolRemoteWorkspaceWake, office.ToolRemoteTaskDispatch:
		if _, err := cp.Apps.LookupGrantedWorkspaceConnection(ctx, caller, prof.BotID, eng.WorkspaceCapability, ""); err != nil {
			return true, "", "", nil, err
		}
		if toolName == office.ToolRemoteTaskDispatch && (strings.TrimSpace(req.WorkspaceName) == "" || strings.TrimSpace(req.Prompt) == "") {
			return true, "", "", nil, errors.New("workspace_name and prompt are required for remote_task_dispatch")
		}
		return true, policy.VerdictAllow, "", nil, nil
	case office.ToolRemoteTaskStatus, office.ToolRemoteTaskSteer, office.ToolRemoteTaskCancel:
		return true, policy.VerdictAllow, "", nil, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) BuildDispatchRequestWithVaultSecrets(
	ctx context.Context,
	caller auth.Principal,
	botID string,
	in remotetask.DispatchTaskRequest,
) (*remotetask.Client, remotetask.Engine, remotetask.DispatchTaskRequest, error) {
	cli, eng, err := cp.ResolveRemoteTaskClient(ctx, in.EngineSlug)
	if err != nil {
		return nil, eng, in, err
	}
	wsURL, wsTok, err := cp.ResolveWorkspaceHostCredentials(ctx, caller, botID, eng.WorkspaceCapability)
	if err != nil {
		return nil, eng, in, err
	}
	in.WebhookURL, in.WebhookSecret = cli.WebhookConfig()
	in.LLMProvider, in.LLMBaseURL, in.LLMAPIKey = "", "", ""
	in.CodeHostKind, in.CodeHostURL, in.CodeHostToken = "", "", ""
	in.WorkspaceHostURL, in.WorkspaceHostToken = wsURL, wsTok
	in.LegacyWorkspaceURL, in.LegacyWorkspaceToken = wsURL, wsTok

	if cp.Models != nil {
		if cfg, apiKey, found, err := cp.Models.ResolveUserLLMSecret(ctx, caller); err == nil && found && cfg.Enabled && apiKey != "" {
			in.LLMProvider, in.LLMBaseURL, in.LLMAPIKey = cfg.ProviderKind, cfg.BaseURL, apiKey
			if strings.TrimSpace(in.Model) == "" {
				in.Model = cfg.DefaultModel
			}
		}
	}
	if cp.Apps != nil {
		capTag := strings.TrimSpace(eng.CodeHostCapability)
		if capTag == "" {
			capTag = ecosystem.CapabilityCodeHost
		}
		_ = cp.Apps.WithGrantedCapabilitySecret(ctx, caller, botID, capTag, "", func(fConn ecosystem.AppConnection, fSec string) error {
			if fSec != "" {
				in.CodeHostKind, in.CodeHostURL = cp.Apps.ResolveCapabilityProviderAndURL(ctx, fConn, capTag)
				in.CodeHostToken = fSec
			}
			return nil
		})
	}
	return cli, eng, in, nil
}

func (cp *ControlPlane) TrackRemoteTask(ctx context.Context, sessionID string, t remotetask.Task) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if cp.Agent != nil {
		title := strings.TrimSpace(t.Title)
		if title == "" {
			title = t.TaskID
		}
		if _, err := cp.Agent.TrackRemoteTask(ctx, sessionID, TaskKindRemote, t.TaskID, title, remoteTaskTimeout); err == nil {
			return nil
		}
	}
	return fmt.Errorf("远程任务 %s 已创建，自动跟踪失败，请在任务列表查询，勿重复派单", t.TaskID)
}

func (cp *ControlPlane) executeRemoteTaskTool(
	ctx context.Context,
	caller auth.Principal,
	sessionID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, string, bool, bool, error) {
	if !office.IsRemoteTaskTool(toolName) {
		return false, "", false, false, nil
	}
	var engHint struct {
		Engine string `json:"engine"`
	}
	_ = json.Unmarshal(rawArgs, &engHint)
	cli, eng, err := cp.ResolveRemoteTaskClient(ctx, engHint.Engine)
	if err != nil {
		return true, "", true, false, err
	}
	marshalJSON := func(v any, suffix string) (bool, string, bool, bool, error) {
		raw, _ := json.MarshalIndent(v, "", "  ")
		return true, string(raw) + suffix, false, false, nil
	}

	switch toolName {
	case office.ToolRemoteWorkspacesList:
		wsURL, wsTok, err := cp.ResolveWorkspaceHostCredentials(ctx, caller, prof.BotID, eng.WorkspaceCapability)
		if err != nil {
			return true, "", true, false, err
		}
		list, err := cli.ListWorkspaces(ctx, caller, wsURL, wsTok)
		if err != nil {
			return true, "", true, false, err
		}
		return marshalJSON(list, "")

	case office.ToolRemoteWorkspaceWake:
		var p struct {
			WorkspaceOwner string `json:"workspace_owner"`
			WorkspaceName  string `json:"workspace_name"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", true, false, err
		}
		wsURL, wsTok, err := cp.ResolveWorkspaceHostCredentials(ctx, caller, prof.BotID, eng.WorkspaceCapability)
		if err != nil {
			return true, "", true, false, err
		}
		res, err := cli.WakeWorkspace(ctx, caller, wsURL, wsTok, p.WorkspaceOwner, p.WorkspaceName)
		if err != nil {
			return true, "", true, false, err
		}
		return marshalJSON(res, "")

	case office.ToolRemoteTaskDispatch:
		var p remotetask.DispatchTaskRequest
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", true, false, err
		}
		dcli, deng, req, err := cp.BuildDispatchRequestWithVaultSecrets(ctx, caller, prof.BotID, p)
		if err != nil {
			return true, "", true, false, err
		}
		detail, err := dcli.DispatchTask(ctx, caller, req)
		if err != nil {
			return true, "", true, false, err
		}
		if ideURL := detail.Task.EffectiveWebIDEURL(); ideURL != "" && cp.Bots != nil {
			_, _ = cp.Bots.UpsertDeliverable(ctx, caller, bot.UpsertDeliverableInput{
				BotID: prof.BotID, SessionID: sessionID, Kind: "link",
				Name:      "Worktree: " + detail.Task.Title,
				TargetRef: ideURL,
				Note:      fmt.Sprintf("%s 任务 %s 独立工作树 (%s)", deng.Title, detail.Task.TaskID, detail.Task.BranchName),
			})
		}
		if err := cp.TrackRemoteTask(ctx, sessionID, detail.Task); err != nil {
			return true, "", true, false, err
		}
		return marshalJSON(detail, "\n\n任务在后台执行，完成、失败或需要用户审批时会有消息进你的收件箱。")

	case office.ToolRemoteTaskStatus:
		var p struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", true, false, err
		}
		detail, err := cli.GetTask(ctx, caller, p.TaskID)
		if err != nil {
			return true, "", true, false, err
		}
		if detail.Task.PRURL != "" && cp.Bots != nil {
			_, _ = cp.Bots.UpsertDeliverable(ctx, caller, bot.UpsertDeliverableInput{
				BotID: prof.BotID, SessionID: sessionID, Kind: "pr",
				Name: detail.Task.Title, TargetRef: detail.Task.PRURL,
				Note: "由远程任务引擎在独立 Worktree 完成并提交 PR",
			})
		}
		return marshalJSON(detail, "")

	case office.ToolRemoteTaskSteer:
		var p struct {
			TaskID   string `json:"task_id"`
			Prompt   string `json:"prompt"`
			Priority string `json:"priority"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", true, false, err
		}
		res, err := cli.SteerTask(ctx, caller, p.TaskID, p.Prompt, p.Priority)
		if err != nil {
			return true, "", true, false, err
		}
		raw, _ := json.Marshal(res)
		return true, string(raw), false, false, nil

	case office.ToolRemoteTaskCancel:
		var p struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", true, false, err
		}
		res, err := cli.CancelTask(ctx, caller, p.TaskID)
		if err != nil {
			return true, "", true, false, err
		}
		raw, _ := json.Marshal(res)
		return true, string(raw), false, false, nil
	}
	return false, "", false, false, nil
}
