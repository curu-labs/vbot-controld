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

// --- M3 + M4 `office.BotHooks` Cloud Tools & MCP Methods ---

func (cp *ControlPlane) ResolveBotCloudTools(ctx context.Context, caller auth.Principal, runnerID string, prof office.BotRuntimeProfile) []llm.ToolSpec {
	apps := cp.Apps
	var out []llm.ToolSpec
	if apps != nil {
		mcpSpecs, _ := apps.ResolveBotMcpTools(ctx, caller, prof.BotID)
		out = append(out, mcpSpecs...)
		pluginSpecs, _ := apps.ResolveBotPluginTools(ctx, caller, prof.BotID)
		out = append(out, pluginSpecs...)
		pluginNames := map[string]bool{}
		for _, spec := range pluginSpecs {
			pluginNames[spec.Name] = true
		}
		if _, err := apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, ""); err == nil {
			// During the migration window a tool can be served by both the
			// declaration engine and the native forge switch; expose the
			// declared one and skip the duplicate native spec.
			for _, spec := range office.BotForgeToolSpecs() {
				if !pluginNames[spec.Name] {
					out = append(out, spec)
				}
			}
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
		cp.preparePluginTool,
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
			"target_url":  p.URL, // C2 ActionPreview; takeover_requested.url comes from it
		}
		return true, policy.VerdictAsk, p.Reason, preview, nil
	}

	if office.IsBrowserTool(toolName) {
		if tk := cp.Takeovers; tk != nil && tk.IsTakenOver(ctx, prof.BotID, time.Now()) {
			return true, "", "", nil, errors.New("用户正在亲自操作电脑屏幕（桌面接管中），请勿执行 browser_* 操作；你可以先处理非屏幕工作或稍后再试")
		}
		return true, policy.VerdictAllow, "", nil, nil
	}

	apps := cp.Apps
	if apps == nil {
		return false, "", "", nil, nil
	}

	switch toolName {
	case office.ToolRepoList:
		var p struct {
			ConnectionID string `json:"connection_id"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		if _, ferr := apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID); ferr != nil {
			return true, "", "", nil, ferr
		}
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolPRList:
		var p struct {
			ConnectionID string `json:"connection_id"`
			gitforge.ListPullRequestsInput
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid pr_list arguments: %w", jerr)
		}
		if _, _, rerr := gitforge.ValidateRepoSlug(p.Repo); rerr != nil {
			return true, "", "", nil, rerr
		}
		if _, ferr := apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID); ferr != nil {
			return true, "", "", nil, ferr
		}
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolPRFetch:
		var p struct {
			Repo         string `json:"repo"`
			PRNumber     int    `json:"pr_number"`
			ConnectionID string `json:"connection_id"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid pr_fetch arguments: %w", jerr)
		}
		if _, _, rerr := gitforge.ValidateRepoSlug(p.Repo); rerr != nil {
			return true, "", "", nil, rerr
		}
		if p.PRNumber <= 0 {
			return true, "", "", nil, errors.New("pr_number must be > 0")
		}
		if _, ferr := apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID); ferr != nil {
			return true, "", "", nil, ferr
		}
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolPRComment:
		var p struct {
			ConnectionID string `json:"connection_id"`
			gitforge.CreateReviewInput
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid pr_comment arguments: %w", jerr)
		}
		if _, _, rerr := gitforge.ValidateRepoSlug(p.Repo); rerr != nil {
			return true, "", "", nil, rerr
		}
		if p.PRNumber <= 0 || strings.TrimSpace(p.Body) == "" {
			return true, "", "", nil, errors.New("repo, pr_number, and body are required for pr_comment")
		}
		conn, ferr := apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID)
		if ferr != nil {
			return true, "", "", nil, ferr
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

	if strings.HasPrefix(toolName, "mcp__") {
		_, routes := apps.ResolveBotMcpTools(ctx, caller, prof.BotID)
		if rt, ok := routes[toolName]; ok {
			preview := map[string]any{
				"kind":          "mcp_call",
				"connection_id": rt.ConnectionID,
				"bot_id":        prof.BotID,
				"server_name":   rt.ServerName,
				"tool_name":     rt.RemoteTool,
				"description":   rt.Description,
				"write":         rt.Write,
			}
			if rt.Mode == ecosystem.PermModeAllow || cp.botAuthorized(ctx, caller, prof.BotID, McpScope(rt)) {
				return true, policy.VerdictAllow, "", preview, nil
			}
			return true, policy.VerdictAsk, fmt.Sprintf("调用外部应用 [%s] 写操作工具 %s", rt.ServerName, rt.RemoteTool), preview, nil
		}
	}

	return false, "", "", nil, nil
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
	if vcHandled, vcOut, vcIsErr, vcTaint, vcErr := cp.executeVCoderCloudTool(ctx, caller, sessionID, prof, toolName, rawArgs); vcHandled {
		return vcOut, vcIsErr, vcTaint, vcErr
	}
	if pHandled, pOut, pIsErr, pTaint, pErr := cp.executePluginTool(ctx, caller, prof, toolName, rawArgs); pHandled {
		return pOut, pIsErr, pTaint, pErr
	}
	if sHandled, sOut, sIsErr, sTaint, sErr := cp.executeScheduleTool(ctx, caller, sessionID, prof, toolName, rawArgs); sHandled {
		return sOut, sIsErr, sTaint, sErr
	}

	switch toolName {
	case office.ToolDeliverFile:
		bots := cp.Bots
		if bots == nil {
			return "", true, false, errors.New("bot store unavailable")
		}
		var p struct {
			Path string `json:"path"`
			Note string `json:"note"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return "", true, false, fmt.Errorf("invalid deliver_file arguments: %w", err)
		}
		wsRoot := "/workspace"
		if runnerID != "" && cp.Runners != nil {
			if snap, serr := cp.Runners.WorkspaceSnapshot(ctx, runnerID, protocol.WorkspaceSnapshotParams{MaxFiles: 1}); serr == nil && strings.TrimSpace(snap.WorkspaceRoot) != "" {
				wsRoot = snap.WorkspaceRoot
			}
		}
		normPath := bot.NormalizeDeliverPath(wsRoot, p.Path)
		if normPath == "" {
			return "", true, false, fmt.Errorf("只能交付工作区 (%s) 下的文件，路径不合法: %s", wsRoot, p.Path)
		}
		deliv, derr := bots.UpsertDeliverable(ctx, caller, bot.UpsertDeliverableInput{
			BotID:     prof.BotID,
			SessionID: sessionID,
			Kind:      "file",
			TargetRef: normPath,
			Note:      p.Note,
		})
		if derr != nil {
			return "", true, false, derr
		}
		cp.EmitEvent(ctx, sessionID, turnID, api.EventDeliverableAdded, api.DeliverableAdded{
			DeliverableID: deliv.DeliverableID, Kind: "file", Name: deliv.Name, TargetRef: deliv.TargetRef, Note: deliv.Note,
		})
		return fmt.Sprintf("已登记交付物 %s（ID: %s），用户可在抽屉「交付物」面板查看，无需在正文中重复粘贴全文。", deliv.TargetRef, deliv.DeliverableID), false, false, nil

	case office.ToolNotifyFeishu:
		var p struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil || strings.TrimSpace(p.Message) == "" {
			return "", true, false, errors.New("notify_feishu requires non-empty message")
		}
		fb := cp.Feishu
		if fb == nil {
			return "", true, false, errors.New("feishu bridge unavailable")
		}
		if err := fb.SendPrivateText(ctx, caller, prof.Name, p.Message); err != nil {
			return "", true, false, err
		}
		return "已将通知发送至用户的飞书私聊。", false, false, nil
	}

	if office.IsBrowserTool(toolName) {
		if tk := cp.Takeovers; tk != nil && tk.IsTakenOver(ctx, prof.BotID, time.Now()) {
			return "用户正在亲自操作电脑屏幕，请等待用户交还桌面后再试。", true, false, nil
		}
		out, berr := cp.executeBrowserToolOnRunner(ctx, sessionID, prof.BotID, runnerID, toolName, rawArgs)
		if berr != nil {
			return "", true, false, berr
		}
		// External web pages are untrusted input -> mark turn tainted!
		return out, false, true, nil
	}

	apps := cp.Apps
	forge := cp.Forge
	if apps == nil || forge == nil {
		return "", true, false, errors.New("ecosystem store unavailable")
	}

	switch toolName {
	case office.ToolRepoList:
		var p struct {
			ConnectionID string `json:"connection_id"`
			Limit        int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		var out string
		err := apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			repos, lerr := forge.ListRepos(ctx, conn, secret, p.Limit)
			if lerr != nil {
				return lerr
			}
			out = gitforge.FormatRepoList(conn.Name, repos)
			return nil
		})
		if err != nil {
			return "", true, false, err
		}
		return out, false, false, nil

	case office.ToolPRList:
		var p struct {
			ConnectionID string `json:"connection_id"`
			gitforge.ListPullRequestsInput
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return "", true, false, err
		}
		var formatted string
		err := apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			var lerr error
			_, formatted, lerr = forge.ListPullRequests(ctx, conn, secret, p.ListPullRequestsInput)
			return lerr
		})
		if err != nil {
			return "", true, false, err
		}
		return formatted, false, false, nil

	case office.ToolPRFetch:
		var p struct {
			Repo         string `json:"repo"`
			PRNumber     int    `json:"pr_number"`
			ConnectionID string `json:"connection_id"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return "", true, false, err
		}
		var view gitforge.PullRequestView
		err := apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			var ferr error
			view, ferr = forge.FetchPullRequest(ctx, conn, secret, p.Repo, p.PRNumber)
			return ferr
		})
		if err != nil {
			return "", true, false, err
		}
		formatted, _ := json.MarshalIndent(view, "", "  ")
		// PR bodies and diffs come from external repository contributors -> mark turn tainted!
		return string(formatted), false, true, nil

	case office.ToolPRComment:
		var p struct {
			ConnectionID string `json:"connection_id"`
			gitforge.CreateReviewInput
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return "", true, false, err
		}
		var reviewURL string
		err := apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			var serr error
			reviewURL, serr = forge.SubmitReview(ctx, conn, secret, p.CreateReviewInput)
			return serr
		})
		if err != nil {
			return "", true, false, err
		}
		return fmt.Sprintf("Published PR review to %s#%d: %s", p.Repo, p.PRNumber, reviewURL), false, false, nil
	}

	if strings.HasPrefix(toolName, "mcp__") {
		_, routes := apps.ResolveBotMcpTools(ctx, caller, prof.BotID)
		rt, ok := routes[toolName]
		if !ok {
			return "", true, false, fmt.Errorf("MCP tool %q is not granted to this Bot", toolName)
		}
		out, isErr, err := apps.CallGrantedMcpTool(ctx, caller, prof.BotID, rt, rawArgs)
		return out, isErr, true, err
	}

	return "", true, false, fmt.Errorf("unknown cloud tool %q", toolName)
}
