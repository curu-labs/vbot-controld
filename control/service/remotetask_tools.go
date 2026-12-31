package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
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
	TaskKindRemote = api.TaskRemote
	// TaskKindVCoder is retained as a legacy alias for rolling upgrades of in-flight tasks.
	TaskKindVCoder = api.TaskVCoder

	remoteTaskTimeout = 24 * time.Hour
)

// ConfigureLegacyRemoteTaskWebhook validates and applies optional boot-flag webhook settings
// onto the fallback remote task engine config (DB-backed engines configured in /admin take precedence).
func (cp *ControlPlane) ConfigureLegacyRemoteTaskWebhook(endpoint, secret string) error {
	endpoint, secret = strings.TrimSpace(endpoint), strings.TrimSpace(secret)
	if endpoint != "" || secret != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Path == "" || u.RawQuery != "" || u.Fragment != "" || len(secret) < 32 || (cp.DefaultRemoteTaskToken != "" && secret == cp.DefaultRemoteTaskToken) {
			return errors.New("configure remote task webhook URL with absolute http/https URL and separate webhook secret of at least 32 bytes")
		}
	}
	cp.defaultRemoteWebhookURL = endpoint
	cp.defaultRemoteWebhookSecret = secret
	cp.syncRemoteTaskFallback()
	return nil
}

func (cp *ControlPlane) syncRemoteTaskFallback() {
	if cp.RemoteTasks == nil {
		return
	}
	baseURL := strings.TrimSpace(cp.DefaultRemoteTaskURL)
	if baseURL == "" {
		cp.RemoteTasks.SetFallback(remotetask.FallbackConfig{})
		return
	}
	hdr := strings.TrimSpace(cp.DefaultRemoteTaskTokenHeader)
	if hdr == "" {
		hdr = remotetask.DefaultServiceTokenHeader
	}
	wsPath := strings.TrimSpace(cp.DefaultRemoteTaskWorkspacesPath)
	if wsPath == "" {
		wsPath = remotetask.DefaultWorkspacesPath
	}
	sigHdr := strings.TrimSpace(cp.DefaultRemoteTaskWebhookSigHeader)
	if sigHdr == "" {
		sigHdr = remotetask.DefaultWebhookSigHeader
	}
	cp.RemoteTasks.SetFallback(remotetask.FallbackConfig{
		Slug:               "default",
		Title:              "Remote Task Engine",
		BaseURL:            baseURL,
		ServiceTokenHeader: hdr,
		ServiceToken:       cp.DefaultRemoteTaskToken,
		WorkspacesPath:     wsPath,
		WebhookURL:         cp.defaultRemoteWebhookURL,
		WebhookSecret:      cp.defaultRemoteWebhookSecret,
		WebhookSigHeader:   sigHdr,
	})
}

func (cp *ControlPlane) ResolveRemoteTaskClient(ctx context.Context, engineSlug string) (*remotetask.Client, remotetask.Engine, error) {
	if cp.RemoteTasks == nil {
		return nil, remotetask.Engine{}, remotetask.ErrNotConfigured
	}
	return cp.RemoteTasks.ResolveClient(ctx, engineSlug)
}

func (cp *ControlPlane) withWorkspaceHostCredentials(
	ctx context.Context,
	caller auth.Principal,
	botID, capability string,
	fn func(endpoint, token string) error,
) error {
	apps := cp.Apps
	if apps == nil {
		return errors.New("app store unavailable")
	}
	return apps.WithGrantedWorkspaceSecret(ctx, caller, botID, capability, "", func(conn ecosystem.AppConnection, secret string) error {
		return fn(strings.TrimSpace(conn.EndpointURL), secret)
	})
}

func (cp *ControlPlane) ResolveWorkspaceHostCredentials(ctx context.Context, caller auth.Principal, botID, capability string) (string, string, error) {
	var endpoint, secret string
	err := cp.withWorkspaceHostCredentials(ctx, caller, botID, capability, func(ep, tok string) error {
		endpoint = ep
		secret = tok
		return nil
	})
	return endpoint, secret, err
}

// PollTask reads the authenticated remote task engine, including after a cancel
// request. Acceptance of a request alone does not confirm execution stopped.
func (cp *ControlPlane) PollTask(ctx context.Context, s agent.Session, job agent.Task) (agent.RemoteSnapshot, error) {
	var snap agent.RemoteSnapshot
	if job.Kind != TaskKindRemote && job.Kind != TaskKindVCoder {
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
	engineLabel := eng.Title
	if strings.TrimSpace(engineLabel) == "" {
		engineLabel = "Remote Task Engine"
	}
	switch t.Status {
	case "completed":
		snap.Summary = fmt.Sprintf("编程任务 %s 已完成。%s", t.TaskID, t.Summary)
		if t.PRURL != "" {
			snap.Summary += "\nPR：" + t.PRURL
			if bots := cp.Bots; bots != nil {
				_, err = bots.UpsertDeliverable(ctx, s.Principal(), bot.UpsertDeliverableInput{
					BotID: s.BotID, SessionID: s.SessionID, Kind: "pr", Name: t.Title, TargetRef: t.PRURL, Note: engineLabel + " " + t.TaskID,
				})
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
) (handled bool, verdict policy.Verdict, reason string, outboundPreview any, err error) {
	if !office.IsRemoteTaskTool(toolName) {
		return false, "", "", nil, nil
	}
	canon := office.CanonicalToolName(toolName)
	var engReq struct {
		Engine        string `json:"engine"`
		WorkspaceName string `json:"workspace_name"`
		RepoPath      string `json:"repo_path"`
		Prompt        string `json:"prompt"`
	}
	_ = json.Unmarshal(rawArgs, &engReq)
	cli, eng, rerr := cp.ResolveRemoteTaskClient(ctx, engReq.Engine)
	if rerr != nil || cli == nil || !cli.Enabled() {
		if rerr == nil {
			rerr = remotetask.ErrNotConfigured
		}
		return true, "", "", nil, rerr
	}

	switch canon {
	case office.ToolRemoteWorkspacesList, office.ToolRemoteWorkspaceWake:
		if _, cerr := cp.Apps.LookupGrantedWorkspaceConnection(ctx, caller, prof.BotID, eng.WorkspaceCapability, ""); cerr != nil {
			return true, "", "", nil, cerr
		}
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolRemoteTaskStatus, office.ToolRemoteTaskSteer, office.ToolRemoteTaskCancel:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolRemoteTaskDispatch:
		if _, cerr := cp.Apps.LookupGrantedWorkspaceConnection(ctx, caller, prof.BotID, eng.WorkspaceCapability, ""); cerr != nil {
			return true, "", "", nil, cerr
		}
		if strings.TrimSpace(engReq.WorkspaceName) == "" || strings.TrimSpace(engReq.Prompt) == "" {
			return true, "", "", nil, errors.New("workspace_name and prompt are required for remote_task_dispatch")
		}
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
	whURL, whSecret := cli.WebhookConfig()
	in.WebhookURL, in.WebhookSecret = whURL, whSecret
	in.LLMProvider, in.LLMBaseURL, in.LLMAPIKey = "", "", ""
	in.CodeHostKind, in.CodeHostURL, in.CodeHostToken = "", "", ""
	in.WorkspaceHostURL = wsURL
	in.WorkspaceHostToken = wsTok
	in.LegacyWorkspaceURL = wsURL
	in.LegacyWorkspaceToken = wsTok

	if ms := cp.Models; ms != nil {
		if cfg, apiKey, found, lerr := ms.ResolveUserLLMSecret(ctx, caller); lerr == nil && found && cfg.Enabled && apiKey != "" {
			in.LLMProvider = cfg.ProviderKind
			in.LLMBaseURL = cfg.BaseURL
			in.LLMAPIKey = apiKey
			if strings.TrimSpace(in.Model) == "" {
				in.Model = cfg.DefaultModel
			}
		}
	}
	if apps := cp.Apps; apps != nil {
		capTag := eng.CodeHostCapability
		if strings.TrimSpace(capTag) == "" {
			capTag = ecosystem.CapabilityCodeHost
		}
		_ = apps.WithGrantedCapabilitySecret(ctx, caller, botID, capTag, "", func(fConn ecosystem.AppConnection, fSec string) error {
			if fSec != "" {
				provider, serviceURL := apps.ResolveCapabilityProviderAndURL(ctx, fConn, capTag)
				in.CodeHostKind = provider
				in.CodeHostURL = serviceURL
				in.CodeHostToken = fSec
			}
			return nil
		})
	}
	return cli, eng, in, nil
}

func (cp *ControlPlane) TrackRemoteTask(ctx context.Context, sessionID, kind string, t remotetask.Task) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if strings.TrimSpace(kind) == "" {
		kind = TaskKindRemote
	}
	if cp.Agent != nil {
		title := strings.TrimSpace(t.Title)
		if title == "" {
			title = t.TaskID
		}
		if _, err := cp.Agent.TrackRemoteTask(ctx, sessionID, kind, t.TaskID, title, remoteTaskTimeout); err == nil {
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
) (handled bool, output string, isError bool, taintTurn bool, err error) {
	if !office.IsRemoteTaskTool(toolName) {
		return false, "", false, false, nil
	}
	canon := office.CanonicalToolName(toolName)
	var engHint struct {
		Engine string `json:"engine"`
	}
	_ = json.Unmarshal(rawArgs, &engHint)
	cli, eng, rerr := cp.ResolveRemoteTaskClient(ctx, engHint.Engine)
	if rerr != nil {
		return true, "", true, false, rerr
	}

	switch canon {
	case office.ToolRemoteWorkspacesList:
		wsURL, wsTok, cerr := cp.ResolveWorkspaceHostCredentials(ctx, caller, prof.BotID, eng.WorkspaceCapability)
		if cerr != nil {
			return true, "", true, false, cerr
		}
		list, lerr := cli.ListWorkspaces(ctx, caller, wsURL, wsTok)
		if lerr != nil {
			return true, "", true, false, lerr
		}
		raw, _ := json.MarshalIndent(list, "", "  ")
		return true, string(raw), false, false, nil

	case office.ToolRemoteWorkspaceWake:
		var p struct {
			WorkspaceOwner string `json:"workspace_owner"`
			WorkspaceName  string `json:"workspace_name"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		wsURL, wsTok, cerr := cp.ResolveWorkspaceHostCredentials(ctx, caller, prof.BotID, eng.WorkspaceCapability)
		if cerr != nil {
			return true, "", true, false, cerr
		}
		res, werr := cli.WakeWorkspace(ctx, caller, wsURL, wsTok, p.WorkspaceOwner, p.WorkspaceName)
		if werr != nil {
			return true, "", true, false, werr
		}
		raw, _ := json.MarshalIndent(res, "", "  ")
		return true, string(raw), false, false, nil

	case office.ToolRemoteTaskDispatch:
		var p remotetask.DispatchTaskRequest
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		dcli, deng, req, berr := cp.BuildDispatchRequestWithVaultSecrets(ctx, caller, prof.BotID, p)
		if berr != nil {
			return true, "", true, false, berr
		}
		detail, derr := dcli.DispatchTask(ctx, caller, req)
		if derr != nil {
			return true, "", true, false, derr
		}
		if ideURL := detail.Task.EffectiveWebIDEURL(); ideURL != "" {
			if bots := cp.Bots; bots != nil {
				_, _ = bots.UpsertDeliverable(ctx, caller, bot.UpsertDeliverableInput{
					BotID:     prof.BotID,
					SessionID: sessionID,
					Kind:      "link",
					Name:      "Worktree: " + detail.Task.Title,
					TargetRef: ideURL,
					Note:      fmt.Sprintf("%s 任务 %s 独立工作树 (%s)", deng.Title, detail.Task.TaskID, detail.Task.BranchName),
				})
			}
		}
		taskKind := TaskKindRemote
		if toolName == office.ToolVCoderTaskDispatch {
			taskKind = TaskKindVCoder
		}
		if err := cp.TrackRemoteTask(ctx, sessionID, taskKind, detail.Task); err != nil {
			return true, "", true, false, err
		}
		raw, _ := json.MarshalIndent(detail, "", "  ")
		return true, string(raw) + "\n\n任务在后台执行，完成、失败或需要用户审批时会有消息进你的收件箱。", false, false, nil

	case office.ToolRemoteTaskStatus:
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
			if bots := cp.Bots; bots != nil {
				_, _ = bots.UpsertDeliverable(ctx, caller, bot.UpsertDeliverableInput{
					BotID:     prof.BotID,
					SessionID: sessionID,
					Kind:      "pr",
					Name:      detail.Task.Title,
					TargetRef: detail.Task.PRURL,
					Note:      "由远程任务引擎在独立 Worktree 完成并提交 PR",
				})
			}
		}
		raw, _ := json.MarshalIndent(detail, "", "  ")
		return true, string(raw), false, false, nil

	case office.ToolRemoteTaskSteer:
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

	case office.ToolRemoteTaskCancel:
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
