package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/gitforge"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/models"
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
		s.SetOnAppConnected(func(ctx context.Context, caller tenant.Principal, slug, connectionID string) {
			cp.autoResolvePendingToolGate(ctx, caller, office.ToolAppConnect, slug, connectionID)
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

func (cp *ControlPlane) ensureModelStore() *models.Store {
	cp.appsMu.Lock()
	if cp.Models != nil {
		s := cp.Models
		cp.appsMu.Unlock()
		return s
	}
	cp.appsMu.Unlock()

	db, pg, ok := cp.sqlDatabase()
	if !ok {
		return nil
	}
	s, err := models.NewStoreWithProxy(db, pg, cp.credentialVault(), cp.AllowPrivateEndpoints, cp.ModelProxy)
	if err != nil {
		return nil
	}
	cp.appsMu.Lock()
	if cp.Models == nil {
		cp.Models = s
	} else {
		s = cp.Models
	}
	cp.appsMu.Unlock()
	return s
}

func (cp *ControlPlane) ensureLocalAuthStore() *localauth.Store {
	cp.appsMu.Lock()
	if cp.LocalAuth != nil {
		s := cp.LocalAuth
		cp.appsMu.Unlock()
		return s
	}
	cp.appsMu.Unlock()

	db, pg, ok := cp.sqlDatabase()
	if !ok {
		return nil
	}
	s, err := localauth.NewStore(db, pg)
	if err != nil {
		return nil
	}
	cp.appsMu.Lock()
	if cp.LocalAuth == nil {
		cp.LocalAuth = s
	} else {
		s = cp.LocalAuth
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

type RunnerToolExecutor interface {
	ExecuteTool(ctx context.Context, runnerID string, params protocol.ToolExecuteParams, onStream func(protocol.ToolStreamParams)) (protocol.ToolExecuteResult, error)
}

func (cp *ControlPlane) resolveRunnerExecutor() RunnerToolExecutor {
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
	case office.ToolNotifyFeishu, office.ToolDeliverFile, office.ToolScheduleList:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolScheduleCreate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", "", nil, errors.New("bot store unavailable")
		}
		parsed, perr := parseScheduleCreateArgs(prof.BotID, rawArgs, time.Now())
		if perr != nil {
			return true, "", "", nil, perr
		}
		existing, _ := bots.ListSchedules(ctx, caller, prof.BotID)
		if len(existing) >= bot.MaxSchedulesPerBot {
			return true, "", "", nil, fmt.Errorf("已有 %d 个定时任务（上限 %d 个），请先删除不需要的旧任务", len(existing), bot.MaxSchedulesPerBot)
		}
		preview := map[string]any{
			"kind":        "schedule_create",
			"title":       parsed.input.Name,
			"description": parsed.cadenceText,
			"bot_id":      prof.BotID,
		}
		return true, policy.VerdictAsk, parsed.reason, preview, nil

	case office.ToolScheduleUpdate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", "", nil, errors.New("bot store unavailable")
		}
		schedID, err := parseScheduleTargetID(rawArgs)
		if err != nil {
			return true, "", "", nil, err
		}
		existing, err := bots.GetSchedule(ctx, caller, prof.BotID, schedID)
		if err != nil {
			return true, "", "", nil, fmt.Errorf("未找到定时任务 %s，请先用 schedule_list 查询", schedID)
		}
		parsed, perr := parseScheduleUpdateArgs(existing, rawArgs, time.Now())
		if perr != nil {
			return true, "", "", nil, perr
		}
		preview := map[string]any{
			"kind":        "schedule_update",
			"title":       parsed.input.Name,
			"description": parsed.cadenceText,
			"bot_id":      prof.BotID,
		}
		return true, policy.VerdictAsk, parsed.reason, preview, nil

	case office.ToolScheduleDelete:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", "", nil, errors.New("bot store unavailable")
		}
		schedID, remID, err := parseScheduleDeleteArgs(rawArgs)
		if err != nil {
			return true, "", "", nil, err
		}
		if remID != "" {
			if cp.Agent == nil {
				return true, "", "", nil, errors.New("reminder store unavailable")
			}
			items, ierr := cp.Agent.Store().PendingInbox(ctx, sessionID)
			if ierr != nil {
				return true, "", "", nil, ierr
			}
			for _, it := range items {
				if it.Kind == agent.KindReminder && it.ID == remID {
					atStr := time.UnixMilli(it.DeliverAtMs).In(time.Local).Format("2006-01-02 15:04")
					note := strings.TrimSpace(it.Text)
					if note == "" {
						note = remID
					}
					preview := map[string]any{
						"kind":        "schedule_delete",
						"title":       note,
						"description": "一次性提醒 · " + atStr,
						"bot_id":      prof.BotID,
					}
					return true, policy.VerdictAsk, fmt.Sprintf("取消一次性提醒「%s」（%s）", note, atStr), preview, nil
				}
			}
			return true, "", "", nil, fmt.Errorf("未找到待触发提醒 %s，可能已触发或已取消", remID)
		}
		existing, err := bots.GetSchedule(ctx, caller, prof.BotID, schedID)
		if err != nil {
			return true, "", "", nil, fmt.Errorf("未找到定时任务 %s，请先用 schedule_list 查询", schedID)
		}
		cadence := describeScheduleCadence(existing)
		preview := map[string]any{
			"kind":        "schedule_delete",
			"title":       existing.Name,
			"description": cadence,
			"bot_id":      prof.BotID,
		}
		return true, policy.VerdictAsk, fmt.Sprintf("删除定时任务「%s」（%s）", existing.Name, cadence), preview, nil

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

	}

	if strings.HasPrefix(toolName, "mcp__") {
		rt, err := apps.ResolveBotMcpTool(ctx, caller, prof.BotID, toolName)
		if err != nil {
			return true, policy.VerdictDeny, err.Error(), nil, err
		}
		preview := map[string]any{
			"kind":          "mcp_call",
			"revision":      rt.Revision,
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
		return true, policy.VerdictAsk, fmt.Sprintf("调用外部应用 [%s] 的工具 %s", rt.ServerName, rt.RemoteTool), preview, nil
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
	approved ...*agent.Action,
) (output string, isError bool, taint bool, err error) {
	if toolName == office.ToolAppGrant {
		return cp.executeAppGrant(ctx, caller, prof, rawArgs, approved...)
	}
	if toolName == office.ToolAppConnect {
		return cp.executeAppConnect(ctx, caller, prof, rawArgs, approved...)
	}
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

	case office.ToolScheduleList:
		bots := cp.ensureBotStore()
		if bots == nil {
			return "", true, false, errors.New("bot store unavailable")
		}
		scheds, serr := bots.ListSchedules(ctx, caller, prof.BotID)
		if serr != nil {
			return "", true, false, serr
		}
		var reminders []agent.InboxItem
		if cp.Agent != nil && sessionID != "" {
			if items, ierr := cp.Agent.Store().PendingInbox(ctx, sessionID); ierr == nil {
				nowMs := time.Now().UnixMilli()
				for _, it := range items {
					if it.Kind == agent.KindReminder && it.DeliverAtMs > nowMs {
						reminders = append(reminders, it)
					}
				}
			}
		}
		if len(scheds) == 0 && len(reminders) == 0 {
			return "当前没有任何定时任务或待触发提醒。", false, false, nil
		}
		var sb strings.Builder
		if len(scheds) > 0 {
			fmt.Fprintf(&sb, "定时任务 / 例行工作（%d 个）：\n", len(scheds))
			for _, sc := range scheds {
				status := "已启用"
				if !sc.Enabled {
					if sc.OnceAtMs > 0 && sc.LastStatus == "triggered" {
						status = "已完成"
					} else {
						status = "已暂停"
					}
				}
				nextStr := "—"
				if sc.Enabled && sc.NextRunMs > 0 {
					nextStr = time.UnixMilli(sc.NextRunMs).In(time.Local).Format("2006-01-02 15:04")
				}
				fmt.Fprintf(&sb, "- [%s] %s（%s｜%s｜下次执行：%s）\n  指令：%s\n",
					sc.ScheduleID, sc.Name, describeScheduleCadence(sc), status, nextStr, sc.Prompt)
			}
		}
		if len(reminders) > 0 {
			if sb.Len() > 0 {
				sb.WriteString("\n")
			}
			fmt.Fprintf(&sb, "待触发的一次性提醒（%d 条）：\n", len(reminders))
			for _, it := range reminders {
				atStr := time.UnixMilli(it.DeliverAtMs).In(time.Local).Format("2006-01-02 15:04")
				fmt.Fprintf(&sb, "- [%s] %s（触发时间：%s）\n", it.ID, strings.TrimSpace(it.Text), atStr)
			}
		}
		return strings.TrimSpace(sb.String()), false, false, nil

	case office.ToolScheduleCreate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return "", true, false, errors.New("bot store unavailable")
		}
		now := time.Now()
		parsed, err := parseScheduleCreateArgs(prof.BotID, rawArgs, now)
		if err != nil {
			return "", true, false, err
		}
		sc, serr := bots.SaveSchedule(ctx, caller, parsed.input, now)
		if serr != nil {
			return "", true, false, serr
		}
		nextStr := time.UnixMilli(sc.NextRunMs).In(time.Local).Format("2006-01-02 15:04")
		return fmt.Sprintf("已创建定时任务「%s」（ID: %s），下次执行时间：%s。用户可在「例行工作」中查看或管理。", sc.Name, sc.ScheduleID, nextStr), false, false, nil

	case office.ToolScheduleUpdate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return "", true, false, errors.New("bot store unavailable")
		}
		schedID, err := parseScheduleTargetID(rawArgs)
		if err != nil {
			return "", true, false, err
		}
		existing, err := bots.GetSchedule(ctx, caller, prof.BotID, schedID)
		if err != nil {
			return "", true, false, fmt.Errorf("未找到定时任务 %s", schedID)
		}
		now := time.Now()
		parsed, err := parseScheduleUpdateArgs(existing, rawArgs, now)
		if err != nil {
			return "", true, false, err
		}
		sc, serr := bots.SaveSchedule(ctx, caller, parsed.input, now)
		if serr != nil {
			return "", true, false, serr
		}
		if !sc.Enabled {
			return fmt.Sprintf("已更新定时任务「%s」（ID: %s），当前状态：已暂停。", sc.Name, sc.ScheduleID), false, false, nil
		}
		nextStr := time.UnixMilli(sc.NextRunMs).In(time.Local).Format("2006-01-02 15:04")
		return fmt.Sprintf("已更新定时任务「%s」（ID: %s），调度：%s，下次执行时间：%s。", sc.Name, sc.ScheduleID, describeScheduleCadence(sc), nextStr), false, false, nil

	case office.ToolScheduleDelete:
		bots := cp.ensureBotStore()
		if bots == nil {
			return "", true, false, errors.New("bot store unavailable")
		}
		schedID, remID, err := parseScheduleDeleteArgs(rawArgs)
		if err != nil {
			return "", true, false, err
		}
		if remID != "" {
			if cp.Agent == nil {
				return "", true, false, errors.New("reminder store unavailable")
			}
			removed, cerr := cp.Agent.Store().CancelInbox(ctx, sessionID, []string{remID})
			if cerr != nil {
				return "", true, false, cerr
			}
			if len(removed) == 0 {
				return fmt.Sprintf("提醒 %s 已不存在或已触发。", remID), false, false, nil
			}
			cp.emitEvent(ctx, sessionID, "", api.EventMessagesCancelled, api.MessagesCancelled{InboxIDs: removed})
			return fmt.Sprintf("已取消一次性提醒（ID: %s）。", remID), false, false, nil
		}
		existing, gerr := bots.GetSchedule(ctx, caller, prof.BotID, schedID)
		if gerr != nil {
			return "", true, false, fmt.Errorf("未找到定时任务 %s", schedID)
		}
		if derr := bots.DeleteSchedule(ctx, caller, prof.BotID, schedID); derr != nil {
			return "", true, false, derr
		}
		return fmt.Sprintf("已删除定时任务「%s」（ID: %s）。", existing.Name, schedID), false, false, nil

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

	}

	if strings.HasPrefix(toolName, "mcp__") {
		rt, err := apps.ResolveBotMcpTool(ctx, caller, prof.BotID, toolName)
		if err != nil {
			return "", true, false, err
		}
		if len(approved) > 0 && approved[0] != nil {
			var frozen struct {
				Kind         string `json:"kind"`
				ConnectionID string `json:"connection_id"`
				BotID        string `json:"bot_id"`
				RemoteTool   string `json:"tool_name"`
				Revision     string `json:"revision"`
			}
			if json.Unmarshal(approved[0].Preview, &frozen) != nil || frozen.Kind != "mcp_call" || frozen.ConnectionID != rt.ConnectionID || frozen.BotID != prof.BotID || frozen.RemoteTool != rt.RemoteTool || frozen.Revision != rt.Revision {
				return "", true, false, ecosystem.ErrMCPChanged
			}
		} else if rt.Mode != ecosystem.PermModeAllow && !cp.botAuthorized(ctx, caller, prof.BotID, mcpScope(rt)) {
			return "", true, false, ecosystem.ErrMCPNotGranted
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
		res, err := apps.ProbeUserConnection(ctx, caller, in)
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
		if in.Enabled {
			if conns, cerr := apps.ListConnections(ctx, caller); cerr == nil {
				for _, c := range conns {
					if c.ConnectionID == in.ConnectionID {
						cp.autoResolvePendingGrantGate(ctx, caller, in.BotID, c)
						break
					}
				}
			}
		}
		return map[string]any{"ok": true}, nil, true
	}

	return nil, nil, false
}

type scheduleCreateArgs struct {
	Name            string `json:"name"`
	CronExpr        string `json:"cron_expr"`
	IntervalMinutes int    `json:"interval_minutes"`
	OnceAt          string `json:"once_at"`
	AfterMinutes    int    `json:"after_minutes"`
	OnceAtMs        int64  `json:"once_at_ms"`
	Prompt          string `json:"prompt"`
}

type parsedScheduleCreate struct {
	input       bot.SaveScheduleInput
	reason      string
	cadenceText string
}

type scheduleUpdateArgs struct {
	ScheduleID      string `json:"schedule_id"`
	Name            string `json:"name"`
	CronExpr        string `json:"cron_expr"`
	IntervalMinutes int    `json:"interval_minutes"`
	OnceAt          string `json:"once_at"`
	AfterMinutes    int    `json:"after_minutes"`
	OnceAtMs        int64  `json:"once_at_ms"`
	Prompt          string `json:"prompt"`
	Enabled         *bool  `json:"enabled"`
}

func describeScheduleCadence(sc bot.Schedule) string {
	switch {
	case strings.TrimSpace(sc.CronExpr) != "":
		return "Cron " + strings.TrimSpace(sc.CronExpr)
	case sc.IntervalMinutes > 0:
		return fmt.Sprintf("每 %d 分钟", sc.IntervalMinutes)
	case sc.OnceAtMs > 0:
		return "仅一次 · " + time.UnixMilli(sc.OnceAtMs).In(time.Local).Format("2006-01-02 15:04")
	default:
		return "定时任务"
	}
}

func parseScheduleTargetID(rawArgs json.RawMessage) (string, error) {
	var p struct {
		ScheduleID string `json:"schedule_id"`
		ID         string `json:"id"`
	}
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return "", fmt.Errorf("invalid schedule arguments: %w", err)
	}
	id := strings.TrimSpace(p.ScheduleID)
	if id == "" {
		id = strings.TrimSpace(p.ID)
	}
	if id == "" {
		return "", errors.New("schedule_id is required")
	}
	return id, nil
}

func parseScheduleDeleteArgs(rawArgs json.RawMessage) (scheduleID, reminderID string, err error) {
	var p struct {
		ScheduleID string `json:"schedule_id"`
		ReminderID string `json:"reminder_id"`
		InboxID    string `json:"inbox_id"`
		ID         string `json:"id"`
	}
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return "", "", fmt.Errorf("invalid schedule_delete arguments: %w", err)
	}
	remID := strings.TrimSpace(p.ReminderID)
	if remID == "" {
		remID = strings.TrimSpace(p.InboxID)
	}
	schedID := strings.TrimSpace(p.ScheduleID)
	if schedID == "" && remID == "" {
		schedID = strings.TrimSpace(p.ID)
	}
	if remID == "" && strings.HasPrefix(schedID, "in_") {
		remID = schedID
		schedID = ""
	}
	if schedID == "" && remID == "" {
		return "", "", errors.New("schedule_id or reminder_id is required for schedule_delete")
	}
	return schedID, remID, nil
}

func parseScheduleOnceTime(raw string, loc *time.Location) (time.Time, error) {
	if loc == nil {
		loc = time.Local
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.In(loc), nil
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05",
		"2006-01-02 15:04",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
	} {
		if t, err := time.ParseInLocation(layout, raw, loc); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid once_at %q: expected YYYY-MM-DD HH:MM or RFC3339", raw)
}

func parseScheduleCreateArgs(botID string, rawArgs json.RawMessage, now time.Time) (parsedScheduleCreate, error) {
	var p scheduleCreateArgs
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return parsedScheduleCreate{}, fmt.Errorf("invalid schedule_create arguments: %w", err)
	}
	promptText := strings.TrimSpace(p.Prompt)
	if promptText == "" {
		return parsedScheduleCreate{}, errors.New("prompt is required for schedule_create")
	}
	name := strings.TrimSpace(p.Name)
	if name == "" {
		name = "定时任务"
	}

	cronExpr := strings.TrimSpace(p.CronExpr)
	onceAt := strings.TrimSpace(p.OnceAt)
	hasCron := cronExpr != ""
	hasInterval := p.IntervalMinutes != 0
	hasOnce := onceAt != "" || p.AfterMinutes != 0 || p.OnceAtMs != 0

	modes := 0
	if hasCron {
		modes++
	}
	if hasInterval {
		modes++
	}
	if hasOnce {
		modes++
	}
	if modes == 0 {
		return parsedScheduleCreate{}, errors.New("specify cron_expr, interval_minutes, or once_at/after_minutes for schedule_create")
	}
	if modes > 1 {
		return parsedScheduleCreate{}, errors.New("specify only one schedule mode: cron_expr, interval_minutes, or once_at/after_minutes")
	}

	in := bot.SaveScheduleInput{
		BotID:  botID,
		Name:   name,
		Prompt: promptText,
	}

	switch {
	case hasCron:
		if _, err := bot.ValidateCronMinGap(cronExpr, now); err != nil {
			return parsedScheduleCreate{}, fmt.Errorf("invalid cron_expr: %w", err)
		}
		in.CronExpr = cronExpr
		cadence := "Cron " + cronExpr
		return parsedScheduleCreate{
			input:       in,
			reason:      fmt.Sprintf("创建定时任务「%s」（%s）", name, cadence),
			cadenceText: cadence,
		}, nil

	case hasInterval:
		if p.IntervalMinutes < 3 {
			return parsedScheduleCreate{}, errors.New("interval_minutes must be >= 3")
		}
		in.IntervalMinutes = p.IntervalMinutes
		cadence := fmt.Sprintf("每 %d 分钟", p.IntervalMinutes)
		return parsedScheduleCreate{
			input:       in,
			reason:      fmt.Sprintf("创建定时任务「%s」（%s）", name, cadence),
			cadenceText: cadence,
		}, nil

	default:
		var at time.Time
		fromAfterMinutes := false
		switch {
		case onceAt != "":
			parsed, err := parseScheduleOnceTime(onceAt, now.Location())
			if err != nil {
				return parsedScheduleCreate{}, err
			}
			at = parsed
		case p.OnceAtMs != 0:
			if p.OnceAtMs <= 0 {
				return parsedScheduleCreate{}, errors.New("once_at_ms must be positive")
			}
			at = time.UnixMilli(p.OnceAtMs).In(now.Location())
		default:
			if p.AfterMinutes < 1 {
				return parsedScheduleCreate{}, errors.New("after_minutes must be >= 1")
			}
			at = now.Add(time.Duration(p.AfterMinutes) * time.Minute)
			fromAfterMinutes = true
		}
		if !at.After(now) {
			return parsedScheduleCreate{}, fmt.Errorf("scheduled time %s must be in the future", at.Format("2006-01-02 15:04"))
		}
		in.OnceAtMs = at.UnixMilli()
		cadence := "仅一次 · " + at.Format("2006-01-02 15:04")
		reason := fmt.Sprintf("创建一次性定时任务「%s」（%s）", name, at.Format("2006-01-02 15:04"))
		if fromAfterMinutes {
			cadence = fmt.Sprintf("%d 分钟后（约 %s）", p.AfterMinutes, at.Format("15:04"))
			reason = fmt.Sprintf("创建一次性定时任务「%s」（%d 分钟后，约 %s）", name, p.AfterMinutes, at.Format("2006-01-02 15:04"))
		}
		return parsedScheduleCreate{
			input:       in,
			reason:      reason,
			cadenceText: cadence,
		}, nil
	}
}

func parseScheduleUpdateArgs(existing bot.Schedule, rawArgs json.RawMessage, now time.Time) (parsedScheduleCreate, error) {
	var p scheduleUpdateArgs
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return parsedScheduleCreate{}, fmt.Errorf("invalid schedule_update arguments: %w", err)
	}
	name := existing.Name
	if s := strings.TrimSpace(p.Name); s != "" {
		name = s
	}
	promptText := existing.Prompt
	if s := strings.TrimSpace(p.Prompt); s != "" {
		promptText = s
	}
	enabled := existing.Enabled
	if p.Enabled != nil {
		enabled = *p.Enabled
	}

	cronExpr := strings.TrimSpace(p.CronExpr)
	onceAt := strings.TrimSpace(p.OnceAt)
	hasCron := cronExpr != ""
	hasInterval := p.IntervalMinutes != 0
	hasOnce := onceAt != "" || p.AfterMinutes != 0 || p.OnceAtMs != 0

	modes := 0
	if hasCron {
		modes++
	}
	if hasInterval {
		modes++
	}
	if hasOnce {
		modes++
	}
	if modes > 1 {
		return parsedScheduleCreate{}, errors.New("specify only one schedule mode when updating: cron_expr, interval_minutes, or once_at/after_minutes")
	}

	in := bot.SaveScheduleInput{
		ScheduleID: existing.ScheduleID,
		BotID:      existing.BotID,
		Name:       name,
		Prompt:     promptText,
		Enabled:    &enabled,
	}

	var cadence string
	switch {
	case hasCron:
		if _, err := bot.ValidateCronMinGap(cronExpr, now); err != nil {
			return parsedScheduleCreate{}, fmt.Errorf("invalid cron_expr: %w", err)
		}
		in.CronExpr = cronExpr
		cadence = "Cron " + cronExpr
	case hasInterval:
		if p.IntervalMinutes < 3 {
			return parsedScheduleCreate{}, errors.New("interval_minutes must be >= 3")
		}
		in.IntervalMinutes = p.IntervalMinutes
		cadence = fmt.Sprintf("每 %d 分钟", p.IntervalMinutes)
	case hasOnce:
		var at time.Time
		switch {
		case onceAt != "":
			parsed, err := parseScheduleOnceTime(onceAt, now.Location())
			if err != nil {
				return parsedScheduleCreate{}, err
			}
			at = parsed
		case p.OnceAtMs != 0:
			if p.OnceAtMs <= 0 {
				return parsedScheduleCreate{}, errors.New("once_at_ms must be positive")
			}
			at = time.UnixMilli(p.OnceAtMs).In(now.Location())
		default:
			if p.AfterMinutes < 1 {
				return parsedScheduleCreate{}, errors.New("after_minutes must be >= 1")
			}
			at = now.Add(time.Duration(p.AfterMinutes) * time.Minute)
		}
		if !at.After(now) {
			return parsedScheduleCreate{}, fmt.Errorf("scheduled time %s must be in the future", at.Format("2006-01-02 15:04"))
		}
		in.OnceAtMs = at.UnixMilli()
		cadence = "仅一次 · " + at.Format("2006-01-02 15:04")
	default:
		in.CronExpr = existing.CronExpr
		in.IntervalMinutes = existing.IntervalMinutes
		in.OnceAtMs = existing.OnceAtMs
		if in.OnceAtMs > 0 && in.OnceAtMs <= now.UnixMilli() {
			return parsedScheduleCreate{}, errors.New("该一次性任务时间已过，请提供新的 once_at / after_minutes 或改用周期调度")
		}
		cadence = describeScheduleCadence(existing)
	}

	stateLabel := "启用"
	if !enabled {
		stateLabel = "暂停"
	}
	cadenceWithState := cadence
	if p.Enabled != nil {
		cadenceWithState = cadence + " · " + stateLabel
	}
	return parsedScheduleCreate{
		input:       in,
		reason:      fmt.Sprintf("修改定时任务「%s」（%s）", name, cadenceWithState),
		cadenceText: cadenceWithState,
	}, nil
}
