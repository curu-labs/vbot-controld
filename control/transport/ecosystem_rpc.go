package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"

	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/gitforge"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) ensureAppStore() *ecosystem.AppStore {
	cp.appsMu.Lock()
	if cp.Apps != nil {
		s := cp.Apps
		cp.appsMu.Unlock()
		return s
	}
	cp.appsMu.Unlock()

	db, pg, ok := cp.sqlDatabase()
	if !ok {
		return nil
	}
	s, err := ecosystem.NewAppStore(db, pg, cp.credentialVault(), cp.AllowPrivateEndpoints)
	if err != nil {
		return nil
	}
	s.SetTrustedCoderURL(cp.TrustedCoderURL)

	cp.appsMu.Lock()
	if cp.Apps == nil {
		s.SetOnAppConnected(func(ctx context.Context, caller tenant.Principal, slug, _ string) {
			cp.autoResolvePendingToolGate(ctx, caller, office.ToolAppConnect, slug)
		})
		cp.Apps = s
	} else {
		s = cp.Apps
	}
	if cp.Forge == nil {
		cp.Forge = gitforge.NewClient(cp.AllowPrivateEndpoints)
	}
	cp.appsMu.Unlock()
	return s
}

func (cp *ControlPlane) ensureForgeClient() *gitforge.Client {
	_ = cp.ensureAppStore()
	cp.appsMu.Lock()
	defer cp.appsMu.Unlock()
	if cp.Forge == nil {
		cp.Forge = gitforge.NewClient(cp.AllowPrivateEndpoints)
	}
	return cp.Forge
}

func (cp *ControlPlane) resolveRunnerExecutor() gitforge.RunnerToolExecutor {
	if cp.RunnerExec != nil {
		return cp.RunnerExec
	}
	if cp.Runners != nil {
		return cp.Runners
	}
	return nil
}

// --- M3 + M4 `office.BotHooks` Cloud Tools & MCP Methods ---

func (cp *ControlPlane) ResolveBotCloudTools(ctx context.Context, caller tenant.Principal, runnerID string, prof office.BotRuntimeProfile) []llm.ToolSpec {
	apps := cp.ensureAppStore()
	var out []llm.ToolSpec
	if apps != nil {
		mcpSpecs, _ := apps.ResolveBotMcpTools(ctx, caller, prof.BotID)
		out = append(out, mcpSpecs...)
		if _, err := apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, ""); err == nil {
			out = append(out, office.BotForgeToolSpecs()...)
		}
		if _, err := apps.LookupGrantedCoderConnection(ctx, caller, prof.BotID, ""); err == nil {
			out = append(out, office.BotVCoderCloudToolSpecs()...)
		}
	}
	if strings.HasPrefix(runnerID, "vm-") || cp.BrowserExecutor != nil {
		out = append(out, office.BotBrowserToolSpecs()...)
	}
	if prof.Role == "feishu" || prof.Role == "chief" {
		out = append(out, office.BotFeishuOnboardingToolSpecs()...)
	}
	return out
}

func (cp *ControlPlane) PrepareBotCloudTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID, runnerID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (handled bool, verdict policy.Verdict, reason string, outboundPreview any, err error) {
	for _, prep := range []func(context.Context, tenant.Principal, office.BotRuntimeProfile, string, json.RawMessage) (bool, policy.Verdict, string, any, error){
		cp.prepareSkillsTool,
		cp.prepareMarketShareTool,
		cp.prepareAppCatalogTool,
		cp.prepareFeishuTool,
	} {
		if handled, verdict, reason, outboundPreview, err = prep(ctx, caller, prof, toolName, rawArgs); handled {
			return handled, verdict, reason, outboundPreview, err
		}
	}
	if handled, verdict, reason, outboundPreview, err = cp.prepareVCoderCloudTool(ctx, caller, prof, toolName, rawArgs); handled {
		return handled, verdict, reason, outboundPreview, err
	}
	switch toolName {
	case office.ToolNotifyFeishu, office.ToolDeliverFile:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolScheduleCreate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", "", nil, errors.New("bot store unavailable")
		}
		var p struct {
			Name     string `json:"name"`
			CronExpr string `json:"cron_expr"`
			Prompt   string `json:"prompt"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid schedule_create arguments: %w", jerr)
		}
		cronExpr := strings.TrimSpace(p.CronExpr)
		promptText := strings.TrimSpace(p.Prompt)
		if cronExpr == "" || promptText == "" {
			return true, "", "", nil, errors.New("cron_expr and prompt are required for schedule_create")
		}
		if _, cerr := bot.ValidateCronMinGap(cronExpr, time.Now()); cerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid cron_expr: %w", cerr)
		}
		existing, _ := bots.ListSchedules(ctx, caller, prof.BotID)
		if len(existing) >= bot.MaxSchedulesPerBot {
			return true, "", "", nil, fmt.Errorf("已有 %d 个例行任务（上限 %d 个），请先在抽屉删除旧任务", len(existing), bot.MaxSchedulesPerBot)
		}
		name := strings.TrimSpace(p.Name)
		if name == "" {
			name = "例行任务"
		}
		preview := map[string]any{
			"kind":      "schedule_create",
			"name":      name,
			"cron_expr": cronExpr,
			"prompt":    promptText,
		}
		return true, policy.VerdictAsk, fmt.Sprintf("创建无人值守例行任务「%s」（Cron: %s）", name, cronExpr), preview, nil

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
		if tk := cp.ensureTakeoverCoordinator(); tk != nil && tk.IsTakenOver(ctx, prof.BotID, time.Now()) {
			return true, "", "", nil, errors.New("用户正在亲自操作电脑屏幕（桌面接管中），请勿执行 browser_* 操作；你可以先处理非屏幕工作或稍后再试")
		}
		return true, policy.VerdictAllow, "", nil, nil
	}

	apps := cp.ensureAppStore()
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

	case office.ToolSWEProposePR:
		var p struct {
			ConnectionID  string `json:"connection_id"`
			Repo          string `json:"repo"`
			BaseBranch    string `json:"base_branch"`
			BranchName    string `json:"branch_name"`
			CommitMessage string `json:"commit_message"`
			Title         string `json:"title"`
			Body          string `json:"body"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid swe_propose_pr arguments: %w", jerr)
		}
		if _, _, rerr := gitforge.ValidateRepoSlug(p.Repo); rerr != nil {
			return true, "", "", nil, rerr
		}
		if strings.TrimSpace(p.Title) == "" {
			return true, "", "", nil, errors.New("PR title is required")
		}
		normBranch, berr := gitforge.NormalizeSWEBranch(p.BranchName, prof.BotID)
		if berr != nil {
			return true, "", "", nil, berr
		}
		conn, ferr := apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID)
		if ferr != nil {
			return true, "", "", nil, ferr
		}
		summary, cerr := gitforge.CollectWorkspaceChanges(ctx, cp.resolveRunnerExecutor(), runnerID, sessionID, false)
		if cerr != nil {
			return true, "", "", nil, cerr
		}
		baseBranch := strings.TrimSpace(p.BaseBranch)
		if baseBranch == "" {
			baseBranch = "main"
		}
		preview := map[string]any{
			"kind":            "swe_propose_pr",
			"connection_name": conn.Name,
			"forge_kind":      conn.Kind,
			"repo":            p.Repo,
			"base_branch":     baseBranch,
			"branch_name":     normBranch,
			"title":           p.Title,
			"changed_files":   summary.ChangedFiles,
			"deleted_files":   summary.DeletedFiles,
			"sensitive_files": summary.SensitiveFiles,
			"diff_preview":    summary.DiffPreview,
		}
		askReason := fmt.Sprintf("确认改动 Diff 后由控制面盲注凭据推送分支 %s 并向 %s 发起 PR", normBranch, p.Repo)
		if len(summary.SensitiveFiles) > 0 {
			askReason = fmt.Sprintf("⚠️ 检测到敏感路径变更 (%s)；请仔细核对后决定是否推送 %s 并创建 PR", strings.Join(summary.SensitiveFiles, ", "), normBranch)
		}
		return true, policy.VerdictAsk, askReason, preview, nil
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
			if rt.Mode == ecosystem.PermModeAllow || cp.botAuthorized(ctx, caller, prof.BotID, mcpScope(rt)) {
				return true, policy.VerdictAllow, "", preview, nil
			}
			return true, policy.VerdictAsk, fmt.Sprintf("调用外部应用 [%s] 写操作工具 %s", rt.ServerName, rt.RemoteTool), preview, nil
		}
	}

	return false, "", "", nil, nil
}

func (cp *ControlPlane) ExecuteBotCloudTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID, turnID, runnerID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (output string, isError bool, taint bool, err error) {
	for _, exec := range []func(context.Context, tenant.Principal, string, string, office.BotRuntimeProfile, string, json.RawMessage) (bool, string, bool, bool, error){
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
	switch toolName {
	case office.ToolDeliverFile:
		bots := cp.ensureBotStore()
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
		cp.emitEvent(ctx, sessionID, turnID, api.EventDeliverableAdded, api.DeliverableAdded{
			DeliverableID: deliv.DeliverableID, Kind: "file", Name: deliv.Name, TargetRef: deliv.TargetRef, Note: deliv.Note,
		})
		return fmt.Sprintf("已登记交付物 %s（ID: %s），用户可在抽屉「交付物」面板查看，无需在正文中重复粘贴全文。", deliv.TargetRef, deliv.DeliverableID), false, false, nil

	case office.ToolScheduleCreate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return "", true, false, errors.New("bot store unavailable")
		}
		var p struct {
			Name     string `json:"name"`
			CronExpr string `json:"cron_expr"`
			Prompt   string `json:"prompt"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return "", true, false, fmt.Errorf("invalid schedule_create arguments: %w", err)
		}
		sc, serr := bots.SaveSchedule(ctx, caller, bot.SaveScheduleInput{
			BotID:    prof.BotID,
			Name:     p.Name,
			CronExpr: p.CronExpr,
			Prompt:   p.Prompt,
		}, time.Now())
		if serr != nil {
			return "", true, false, serr
		}
		nextStr := time.UnixMilli(sc.NextRunMs).In(time.FixedZone("CST", 8*3600)).Format("2006-01-02 15:04")
		return fmt.Sprintf("已创建例行任务「%s」（ID: %s），下次执行时间：%s。", sc.Name, sc.ScheduleID, nextStr), false, false, nil

	case office.ToolNotifyFeishu:
		var p struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil || strings.TrimSpace(p.Message) == "" {
			return "", true, false, errors.New("notify_feishu requires non-empty message")
		}
		fb := cp.ensureFeishuBridge()
		if fb == nil {
			return "", true, false, errors.New("feishu bridge unavailable")
		}
		if err := fb.SendPrivateText(ctx, caller, prof.Name, p.Message); err != nil {
			return "", true, false, err
		}
		return "已将通知发送至用户的飞书私聊。", false, false, nil
	}

	if office.IsBrowserTool(toolName) {
		if tk := cp.ensureTakeoverCoordinator(); tk != nil && tk.IsTakenOver(ctx, prof.BotID, time.Now()) {
			return "用户正在亲自操作电脑屏幕，请等待用户交还桌面后再试。", true, false, nil
		}
		out, berr := cp.executeBrowserToolOnRunner(ctx, sessionID, prof.BotID, runnerID, toolName, rawArgs)
		if berr != nil {
			return "", true, false, berr
		}
		// External web pages are untrusted input -> mark turn tainted!
		return out, false, true, nil
	}

	apps := cp.ensureAppStore()
	forge := cp.ensureForgeClient()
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

	case office.ToolSWEProposePR:
		var p struct {
			ConnectionID  string `json:"connection_id"`
			Repo          string `json:"repo"`
			BaseBranch    string `json:"base_branch"`
			BranchName    string `json:"branch_name"`
			CommitMessage string `json:"commit_message"`
			Title         string `json:"title"`
			Body          string `json:"body"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return "", true, false, err
		}
		normBranch, err := gitforge.NormalizeSWEBranch(p.BranchName, prof.BotID)
		if err != nil {
			return "", true, false, err
		}
		summary, err := gitforge.CollectWorkspaceChanges(ctx, cp.resolveRunnerExecutor(), runnerID, sessionID, true)
		if err != nil {
			return "", true, false, err
		}
		var pubRes gitforge.PublishPRResult
		err = apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			var perr error
			pubRes, perr = forge.PublishBranchAndCreatePR(ctx, conn, secret, gitforge.PublishPRInput{
				Repo:          p.Repo,
				BaseBranch:    p.BaseBranch,
				BranchName:    normBranch,
				CommitMessage: p.CommitMessage,
				Title:         p.Title,
				Body:          p.Body,
				Files:         summary.Mutations,
			})
			return perr
		})
		if err != nil {
			return "", true, false, err
		}
		if bots := cp.ensureBotStore(); bots != nil && pubRes.HTMLURL != "" {
			_, _ = bots.UpsertDeliverable(ctx, caller, bot.UpsertDeliverableInput{
				BotID:     prof.BotID,
				SessionID: sessionID,
				Kind:      "pr",
				Name:      fmt.Sprintf("%s#%d %s", p.Repo, pubRes.PRNumber, p.Title),
				TargetRef: pubRes.HTMLURL,
				Note:      fmt.Sprintf("分支 %s (%s)", pubRes.BranchName, pubRes.CommitSHA),
			})
		}
		resJSON, _ := json.MarshalIndent(pubRes, "", "  ")
		return fmt.Sprintf("Successfully pushed branch %s (commit %s) and opened PR #%d: %s\n%s",
			pubRes.BranchName, pubRes.CommitSHA, pubRes.PRNumber, pubRes.HTMLURL, string(resJSON)), false, false, nil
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

// --- JSON-RPC Handlers for Multi-User Connections & Per-Bot Grants ---

type BotGrantView struct {
	Connection ecosystem.AppConnection `json:"connection"`
	Enabled    bool                    `json:"enabled"`
	ToolPerms  map[string]string       `json:"tool_perms,omitempty"`
}

func (cp *ControlPlane) handleEcosystemRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	apps := cp.ensureAppStore()
	switch method {
	case "ecosystem.connections.list":
		if apps == nil {
			return map[string]any{"connections": []ecosystem.AppConnection{}}, nil, true
		}
		list, err := apps.ListConnections(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"connections": list}, nil, true

	case "ecosystem.connections.save":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var in ecosystem.SaveConnectionInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		saved, _, err := apps.SaveAndVerifyConnection(ctx, caller, in)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return saved, nil, true

	case "ecosystem.connections.test":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var in ecosystem.SaveConnectionInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		var existingSecret string
		if strings.TrimSpace(in.ConnectionID) != "" {
			if cur, plain, derr := apps.DecryptConnectionSecret(ctx, caller, in.ConnectionID); derr == nil {
				existingSecret = plain
				if strings.TrimSpace(in.Kind) == "" {
					in.Kind = cur.Kind
				}
				if strings.TrimSpace(in.EndpointURL) == "" {
					in.EndpointURL = cur.EndpointURL
				}
				if strings.TrimSpace(in.AuthHeader) == "" {
					in.AuthHeader = cur.AuthHeader
				}
				if in.AuthPrefix == nil {
					p := cur.AuthPrefix
					in.AuthPrefix = &p
				}
				if len(in.Headers) == 0 && len(cur.Headers) > 0 {
					in.Headers = cur.Headers
				}
			}
		}
		res, err := apps.ProbeConnection(ctx, in, existingSecret)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return res, nil, true

	case "ecosystem.connections.delete":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			ConnectionID string `json:"connection_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.ConnectionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing connection_id"}, true
		}
		if err := apps.DeleteConnection(ctx, caller, p.ConnectionID); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"deleted": true}, nil, true

	case "ecosystem.connections.tools":
		if apps == nil {
			return map[string]any{"tools": []ecosystem.RemoteMcpTool{}}, nil, true
		}
		var p struct {
			ConnectionID string `json:"connection_id"`
			Refresh      bool   `json:"refresh"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.ConnectionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing connection_id"}, true
		}
		tools, err := apps.DiscoverTools(ctx, caller, p.ConnectionID, p.Refresh)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"tools": tools}, nil, true

	case "bot.grants.list":
		if apps == nil {
			return map[string]any{"grants": []BotGrantView{}}, nil, true
		}
		var p struct {
			BotID string `json:"bot_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		if st := cp.ensureBotStore(); st != nil {
			if _, err := st.GetBot(ctx, caller, p.BotID); err != nil {
				return nil, mapDomainError(err), true
			}
		}
		conns, err := apps.ListConnections(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		grants, err := apps.ListBotGrants(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		byConn := make(map[string]ecosystem.BotConnectionGrant, len(grants))
		for _, g := range grants {
			byConn[g.ConnectionID] = g
		}
		views := make([]BotGrantView, 0, len(conns))
		for _, c := range conns {
			g := byConn[c.ConnectionID]
			views = append(views, BotGrantView{
				Connection: c,
				Enabled:    g.Enabled,
				ToolPerms:  g.ToolPerms,
			})
		}
		return map[string]any{"grants": views}, nil, true

	case "bot.grants.save":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var in ecosystem.BotConnectionGrant
		if err := json.Unmarshal(params, &in); err != nil || in.BotID == "" || in.ConnectionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.grants.save"}, true
		}
		if st := cp.ensureBotStore(); st != nil {
			if _, err := st.GetBot(ctx, caller, in.BotID); err != nil {
				return nil, mapDomainError(err), true
			}
		}
		if err := apps.SaveBotGrant(ctx, caller, in); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"ok": true}, nil, true
	}

	return nil, nil, false
}
