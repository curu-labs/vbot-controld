package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/gitforge"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
)

type RunnerToolExecutor interface {
	ExecuteTool(ctx context.Context, runnerID string, params protocol.ToolExecuteParams, onStream func(protocol.ToolStreamParams)) (protocol.ToolExecuteResult, error)
}

func (cp *ControlPlane) ResolveRunnerExecutor() RunnerToolExecutor {
	if cp.RunnerExec != nil {
		return cp.RunnerExec
	}
	if cp.Runners != nil {
		return cp.Runners
	}
	return nil
}

func (cp *ControlPlane) ResolveBotCloudTools(ctx context.Context, caller auth.Principal, runnerID string, prof office.BotRuntimeProfile) []llm.ToolSpec {
	var out []llm.ToolSpec
	if apps := cp.Apps; apps != nil {
		mcpSpecs, _ := apps.ResolveBotMcpTools(ctx, caller, prof.BotID)
		out = append(out, mcpSpecs...)
		if _, err := apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, ""); err == nil {
			out = append(out, office.BotForgeToolSpecs()...)
		}
		if _, err := apps.LookupGrantedCoderConnection(ctx, caller, prof.BotID, ""); err == nil {
			out = append(out, office.BotVCoderCloudToolSpecs()...)
		}
	}
	if providermodel.IsCloudSandboxID(runnerID) || cp.BrowserExecutor != nil {
		out = append(out, office.BotBrowserToolSpecs()...)
	}
	if prof.Role == "feishu" || prof.Role == "chief" {
		out = append(out, office.BotFeishuOnboardingToolSpecs()...)
	}
	return out
}

func (cp *ControlPlane) PrepareBotCloudTool(
	ctx context.Context,
	caller auth.Principal,
	sessionID, runnerID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (handled bool, verdict policy.Verdict, reason string, outboundPreview any, err error) {
	for _, prep := range []func(context.Context, auth.Principal, office.BotRuntimeProfile, string, json.RawMessage) (bool, policy.Verdict, string, any, error){
		cp.prepareSkillsTool,
		cp.prepareMarketShareTool,
		cp.prepareAppCatalogTool,
		cp.prepareFeishuTool,
		cp.prepareVCoderCloudTool,
	} {
		if handled, verdict, reason, outboundPreview, err = prep(ctx, caller, prof, toolName, rawArgs); handled {
			return handled, verdict, reason, outboundPreview, err
		}
	}
	if handled, verdict, reason, outboundPreview, err = cp.prepareScheduleTool(ctx, caller, sessionID, prof, toolName, rawArgs); handled {
		return handled, verdict, reason, outboundPreview, err
	}
	if handled, verdict, reason, outboundPreview, err = cp.prepareOfficeCloudTool(ctx, prof, toolName, rawArgs); handled {
		return handled, verdict, reason, outboundPreview, err
	}
	if cp.Apps == nil {
		return false, "", "", nil, nil
	}
	if handled, verdict, reason, outboundPreview, err = cp.prepareForgeTool(ctx, caller, prof, toolName, rawArgs); handled {
		return handled, verdict, reason, outboundPreview, err
	}
	return cp.prepareMcpTool(ctx, caller, prof, toolName, rawArgs)
}

func (cp *ControlPlane) prepareOfficeCloudTool(
	ctx context.Context,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	switch toolName {
	case office.ToolNotifyFeishu, office.ToolDeliverFile:
		return true, policy.VerdictAllow, "", nil, nil
	case office.ToolRequestTakeover:
		var p struct {
			Reason string `json:"reason"`
			URL    string `json:"url"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid request_takeover arguments: %w", jerr)
		}
		if strings.TrimSpace(p.Reason) == "" {
			p.Reason = "需要你临时接管云电脑桌面完成登录或验证操作"
		}
		preview := map[string]any{
			"kind":        "takeover",
			"bot_id":      prof.BotID,
			"description": p.Reason,
			"target_url":  p.URL,
		}
		return true, policy.VerdictAsk, p.Reason, preview, nil
	}
	if office.IsBrowserTool(toolName) {
		if tk := cp.Takeovers; tk != nil && tk.IsTakenOver(ctx, prof.BotID, time.Now()) {
			return true, "", "", nil, errors.New("用户正在亲自操作电脑屏幕（桌面接管中），请勿执行 browser_* 操作；你可以先处理非屏幕工作或稍后再试")
		}
		return true, policy.VerdictAllow, "", nil, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) prepareForgeTool(
	ctx context.Context,
	caller auth.Principal,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	switch toolName {
	case office.ToolRepoList:
		var p struct {
			ConnectionID string `json:"connection_id"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		if _, err := cp.Apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID); err != nil {
			return true, "", "", nil, err
		}
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolPRList:
		var p struct {
			ConnectionID string `json:"connection_id"`
			gitforge.ListPullRequestsInput
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", "", nil, fmt.Errorf("invalid pr_list arguments: %w", err)
		}
		if _, _, err := gitforge.ValidateRepoSlug(p.Repo); err != nil {
			return true, "", "", nil, err
		}
		if _, err := cp.Apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID); err != nil {
			return true, "", "", nil, err
		}
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolPRFetch:
		var p struct {
			Repo         string `json:"repo"`
			PRNumber     int    `json:"pr_number"`
			ConnectionID string `json:"connection_id"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", "", nil, fmt.Errorf("invalid pr_fetch arguments: %w", err)
		}
		if _, _, err := gitforge.ValidateRepoSlug(p.Repo); err != nil {
			return true, "", "", nil, err
		}
		if p.PRNumber <= 0 {
			return true, "", "", nil, errors.New("pr_number must be > 0")
		}
		if _, err := cp.Apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID); err != nil {
			return true, "", "", nil, err
		}
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolPRComment:
		var p struct {
			ConnectionID string `json:"connection_id"`
			gitforge.CreateReviewInput
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", "", nil, fmt.Errorf("invalid pr_comment arguments: %w", err)
		}
		if _, _, err := gitforge.ValidateRepoSlug(p.Repo); err != nil {
			return true, "", "", nil, err
		}
		if p.PRNumber <= 0 || strings.TrimSpace(p.Body) == "" {
			return true, "", "", nil, errors.New("repo, pr_number, and body are required for pr_comment")
		}
		conn, err := cp.Apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID)
		if err != nil {
			return true, "", "", nil, err
		}
		event := strings.ToUpper(strings.TrimSpace(p.Event))
		if event == "" {
			event = "COMMENT"
		}
		preview := map[string]any{
			"kind":            "pr_comment",
			"connection_name": conn.Name,
			"forge_kind":      conn.Kind,
			"repo":            p.Repo,
			"pr_number":       p.PRNumber,
			"event":           event,
			"inline_count":    len(p.Comments),
		}
		return true, policy.VerdictAsk, fmt.Sprintf("向 %s#%d 发布代码评审结论（%s）", p.Repo, p.PRNumber, event), preview, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) prepareMcpTool(
	ctx context.Context,
	caller auth.Principal,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	if !strings.HasPrefix(toolName, "mcp__") {
		return false, "", "", nil, nil
	}
	_, routes := cp.Apps.ResolveBotMcpTools(ctx, caller, prof.BotID)
	rt, ok := routes[toolName]
	if !ok {
		return false, "", "", nil, nil
	}
	if err := ecosystem.CheckOutboundToolArgs(rawArgs); err != nil {
		return true, policy.VerdictDeny, err.Error(), nil, nil
	}
	preview := map[string]any{
		"kind":            "mcp_call",
		"connection_id":   rt.ConnectionID,
		"bot_id":          prof.BotID,
		"server_name":     rt.ServerName,
		"tool_name":       rt.RemoteTool,
		"description":     rt.Description,
		"write":           rt.Write,
		"always_confirm":  rt.AlwaysConfirm,
		"platform_shared": rt.PlatformShared,
	}
	if !rt.AlwaysConfirm && (rt.Mode == ecosystem.PermModeAllow || cp.botAuthorized(ctx, caller, prof.BotID, McpScope(rt))) {
		return true, policy.VerdictAllow, "", preview, nil
	}
	return true, policy.VerdictAsk, fmt.Sprintf("调用外部应用 [%s] 写操作工具 %s", rt.ServerName, rt.RemoteTool), preview, nil
}

func (cp *ControlPlane) ExecuteBotCloudTool(
	ctx context.Context,
	caller auth.Principal,
	sessionID, turnID, runnerID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (output string, isError bool, taint bool, err error) {
	for _, exec := range []func(context.Context, auth.Principal, string, string, office.BotRuntimeProfile, string, json.RawMessage) (bool, string, bool, bool, error){
		cp.executeSkillsTool,
		cp.executeMarketShareTool,
		cp.executeAppCatalogTool,
		cp.executeFeishuTool,
	} {
		if handled, out, isErr, taint, derr := exec(ctx, caller, sessionID, turnID, prof, toolName, rawArgs); handled {
			return out, isErr, taint, derr
		}
	}
	if handled, out, isErr, taint, err := cp.executeVCoderCloudTool(ctx, caller, sessionID, prof, toolName, rawArgs); handled {
		return out, isErr, taint, err
	}
	if handled, out, isErr, taint, err := cp.executeScheduleTool(ctx, caller, sessionID, prof, toolName, rawArgs); handled {
		return out, isErr, taint, err
	}
	if handled, out, isErr, taint, err := cp.executeOfficeCloudTool(ctx, caller, sessionID, turnID, runnerID, prof, toolName, rawArgs); handled {
		return out, isErr, taint, err
	}
	if cp.Apps == nil || cp.Forge == nil {
		return "", true, false, errors.New("ecosystem store unavailable")
	}
	if handled, out, isErr, taint, err := cp.executeForgeTool(ctx, caller, prof, toolName, rawArgs); handled {
		return out, isErr, taint, err
	}
	if strings.HasPrefix(toolName, "mcp__") {
		_, routes := cp.Apps.ResolveBotMcpTools(ctx, caller, prof.BotID)
		rt, ok := routes[toolName]
		if !ok {
			return "", true, false, fmt.Errorf("MCP tool %q is not granted to this Bot", toolName)
		}
		out, isErr, err := cp.Apps.CallGrantedMcpTool(ctx, caller, prof.BotID, rt, rawArgs)
		return out, isErr, true, err
	}
	return "", true, false, fmt.Errorf("unknown cloud tool %q", toolName)
}

func (cp *ControlPlane) executeOfficeCloudTool(
	ctx context.Context,
	caller auth.Principal,
	sessionID, turnID, runnerID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, string, bool, bool, error) {
	switch toolName {
	case office.ToolDeliverFile:
		out, err := cp.executeDeliverFile(ctx, caller, sessionID, turnID, runnerID, prof, rawArgs)
		return true, out, err != nil, false, err
	case office.ToolNotifyFeishu:
		out, err := cp.executeNotifyFeishu(ctx, caller, prof, rawArgs)
		return true, out, err != nil, false, err
	}
	if office.IsBrowserTool(toolName) {
		if tk := cp.Takeovers; tk != nil && tk.IsTakenOver(ctx, prof.BotID, time.Now()) {
			return true, "用户正在亲自操作电脑屏幕，请等待用户交还桌面后再试。", true, false, nil
		}
		out, err := cp.executeBrowserToolOnRunner(ctx, sessionID, prof.BotID, runnerID, toolName, rawArgs)
		if err != nil {
			return true, "", true, false, err
		}
		return true, out, false, true, nil
	}
	return false, "", false, false, nil
}

func (cp *ControlPlane) executeDeliverFile(
	ctx context.Context,
	caller auth.Principal,
	sessionID, turnID, runnerID string,
	prof office.BotRuntimeProfile,
	rawArgs json.RawMessage,
) (string, error) {
	if cp.Bots == nil {
		return "", errors.New("bot store unavailable")
	}
	var p struct {
		Path string `json:"path"`
		Note string `json:"note"`
	}
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return "", fmt.Errorf("invalid deliver_file arguments: %w", err)
	}
	wsRoot := "/workspace"
	if runnerID != "" && cp.Runners != nil {
		if snap, serr := cp.Runners.WorkspaceSnapshot(ctx, runnerID, protocol.WorkspaceSnapshotParams{MaxFiles: 1}); serr == nil && strings.TrimSpace(snap.WorkspaceRoot) != "" {
			wsRoot = snap.WorkspaceRoot
		}
	}
	normPath := bot.NormalizeDeliverPath(wsRoot, p.Path)
	if normPath == "" {
		return "", fmt.Errorf("只能交付工作区 (%s) 下的文件，路径不合法: %s", wsRoot, p.Path)
	}
	deliv, err := cp.Bots.UpsertDeliverable(ctx, caller, bot.UpsertDeliverableInput{
		BotID:     prof.BotID,
		SessionID: sessionID,
		Kind:      "file",
		TargetRef: normPath,
		Note:      p.Note,
	})
	if err != nil {
		return "", err
	}
	cp.EmitEvent(ctx, sessionID, turnID, api.EventDeliverableAdded, api.DeliverableAdded{
		DeliverableID: deliv.DeliverableID, Kind: "file", Name: deliv.Name, TargetRef: deliv.TargetRef, Note: deliv.Note,
	})
	return fmt.Sprintf("已登记交付物 %s（ID: %s），用户可在抽屉「交付物」面板查看，无需在正文中重复粘贴全文。", deliv.TargetRef, deliv.DeliverableID), nil
}

func (cp *ControlPlane) executeNotifyFeishu(
	ctx context.Context,
	caller auth.Principal,
	prof office.BotRuntimeProfile,
	rawArgs json.RawMessage,
) (string, error) {
	var p struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(rawArgs, &p); err != nil || strings.TrimSpace(p.Message) == "" {
		return "", errors.New("notify_feishu requires non-empty message")
	}
	if cp.Feishu == nil {
		return "", errors.New("feishu bridge unavailable")
	}
	if err := cp.Feishu.SendPrivateText(ctx, caller, prof.Name, p.Message); err != nil {
		return "", err
	}
	return "已将通知发送至用户的飞书私聊。", nil
}

func (cp *ControlPlane) executeForgeTool(
	ctx context.Context,
	caller auth.Principal,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, string, bool, bool, error) {
	switch toolName {
	case office.ToolRepoList:
		var p struct {
			ConnectionID string `json:"connection_id"`
			Limit        int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		var out string
		err := cp.Apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			repos, lerr := cp.Forge.ListRepos(ctx, conn, secret, p.Limit)
			if lerr != nil {
				return lerr
			}
			out = gitforge.FormatRepoList(conn.Name, repos)
			return nil
		})
		return true, out, err != nil, false, err

	case office.ToolPRList:
		var p struct {
			ConnectionID string `json:"connection_id"`
			gitforge.ListPullRequestsInput
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", true, false, err
		}
		var formatted string
		err := cp.Apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			var lerr error
			_, formatted, lerr = cp.Forge.ListPullRequests(ctx, conn, secret, p.ListPullRequestsInput)
			return lerr
		})
		return true, formatted, err != nil, false, err

	case office.ToolPRFetch:
		var p struct {
			Repo         string `json:"repo"`
			PRNumber     int    `json:"pr_number"`
			ConnectionID string `json:"connection_id"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", true, false, err
		}
		var view gitforge.PullRequestView
		err := cp.Apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			var ferr error
			view, ferr = cp.Forge.FetchPullRequest(ctx, conn, secret, p.Repo, p.PRNumber)
			return ferr
		})
		if err != nil {
			return true, "", true, false, err
		}
		formatted, _ := json.MarshalIndent(view, "", "  ")
		// PR bodies and diffs come from external repository contributors -> mark turn tainted.
		return true, string(formatted), false, true, nil

	case office.ToolPRComment:
		var p struct {
			ConnectionID string `json:"connection_id"`
			gitforge.CreateReviewInput
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return true, "", true, false, err
		}
		var reviewURL string
		err := cp.Apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			var serr error
			reviewURL, serr = cp.Forge.SubmitReview(ctx, conn, secret, p.CreateReviewInput)
			return serr
		})
		if err != nil {
			return true, "", true, false, err
		}
		return true, fmt.Sprintf("Published PR review to %s#%d: %s", p.Repo, p.PRNumber, reviewURL), false, false, nil
	}
	return false, "", false, false, nil
}
