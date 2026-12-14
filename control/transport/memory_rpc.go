package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/jobs"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

const (
	DefaultAutoTidyDelay = 45 * time.Second
	MaxTidyTranscriptLen = 14_000
	MaxTidyMessageClip   = 1_200
	MaxTidyActions       = 8
	MaxTidyContentRunes  = 240
)

const privateTidySystemPrompt = `你是后台记忆整理员，负责在对话空闲时为这位 AI 同事维护「个人长期记忆」。
请阅读【现有记忆】与【新增对话片段】，只输出一个 JSON 对象，不要输出任何 Markdown 代码块或额外解释：
{"actions": [{"op": "add"|"replace"|"remove", "id": "旧记忆id(replace/remove必填)", "content": "单句精炼事实(add/replace必填，不超过160字)"}]}

严格准则：
1. 没有值得长期跨会话保留的新信息时，直接输出 {"actions": []}（绝大多数日常对话都应返回空数组）。
2. 只记跨会话依然有用的长期信息：用户的明确偏好与工作习惯、长期项目约定、架构/技术栈决策、纠错后的经验教训。
3. 严禁记录：一次性临时指令（如"帮我查下日志""修一下这个报错"）、寒暄闲聊、代码大段内容、API 密钥/口令/密码/私钥。
4. 去重与纠偏：若新对话推翻或更新了【现有记忆】中的某条，必须用 "replace" 原位替换旧 id，禁止新旧矛盾并存；已明确作废的旧记忆用 "remove" 删除。`

type tidyAction struct {
	Op      string `json:"op"`
	ID      string `json:"id"`
	Content string `json:"content"`
}

type tidyPayload struct {
	Actions []tidyAction `json:"actions"`
}

func memoryScopeLabel(scope string) string {
	switch scope {
	case bot.MemoryScopeTeam:
		return "团队记忆"
	case bot.MemoryScopeGroup:
		return "群共享记忆"
	default:
		return "个人记忆"
	}
}

func formatMemoryToolLine(m bot.BotMemory, withScope bool) string {
	var tags []string
	if withScope {
		tags = append(tags, memoryScopeLabel(m.Scope))
	}
	if m.Tier == bot.MemoryTierCold {
		tags = append(tags, "归档")
	}
	if len(tags) == 0 {
		return fmt.Sprintf("- [%s] %s\n", m.MemoryID, m.Content)
	}
	return fmt.Sprintf("- [%s · %s] %s\n", m.MemoryID, strings.Join(tags, "/"), m.Content)
}

func resolveBotWriteScope(rawScope string, b bot.Bot) (string, error) {
	switch strings.ToLower(strings.TrimSpace(rawScope)) {
	case "", "own", bot.MemoryScopeBot:
		return bot.MemoryScopeBot, nil
	case bot.MemoryScopeGroup:
		return "", bot.ErrGroupMemoryUnavailable
	case bot.MemoryScopeTeam:
		if !b.IsPrimary {
			return "", bot.ErrTeamMemoryForbidden
		}
		return bot.MemoryScopeTeam, nil
	default:
		return "", fmt.Errorf("未知的记忆范围: %s", rawScope)
	}
}

func (cp *ControlPlane) emitMemoryChanged(ctx context.Context, sessionID, turnID, scope, botID, action, memoryID string, demoted int) {
	cp.emitEvent(ctx, sessionID, turnID, api.EventMemoryChanged, api.MemoryChanged{BotID: botID, Scope: scope})
}

// ExecuteScopedMemoryTool implements `office.ScopedMemoryHooks` (`VBOT-1`, `VBOT-2`, `VBOT-4`, `VBOT-30`).
func (cp *ControlPlane) ExecuteScopedMemoryTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID, turnID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (string, error) {
	st := cp.ensureBotStore()
	if st == nil {
		return "", bot.ErrBotNotFound
	}
	b, err := st.GetBot(ctx, caller, prof.BotID)
	if err != nil {
		return "", err
	}
	actor := "bot:" + b.Name

	switch toolName {
	case office.ToolMemorySave:
		var p struct {
			Content   string `json:"content"`
			Scope     string `json:"scope"`
			ReplaceID string `json:"replace_id"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return "", fmt.Errorf("invalid memory_save arguments: %w", err)
		}
		if bot.LooksLikeSecret(p.Content) {
			return "", bot.ErrMemorySecretBlocked
		}
		scope, err := resolveBotWriteScope(p.Scope, b)
		if err != nil {
			return "", err
		}
		targetBotID := b.BotID
		if scope != bot.MemoryScopeBot {
			targetBotID = ""
		}
		if strings.TrimSpace(p.ReplaceID) != "" {
			updated, demoted, rerr := st.ReplaceScopedMemory(ctx, caller, bot.ReplaceScopedMemoryInput{
				MemoryID: p.ReplaceID,
				Scope:    scope,
				BotID:    targetBotID,
				Content:  p.Content,
				Actor:    actor,
			})
			if rerr != nil {
				return "", fmt.Errorf("更新记忆失败: %w", rerr)
			}
			cp.emitMemoryChanged(ctx, sessionID, turnID, scope, b.BotID, "replace", updated.MemoryID, demoted)
			note := ""
			if demoted > 0 {
				note = fmt.Sprintf("（常驻记忆已满，较早的 %d 条已归档，需要时可用 memory_recall 检索）", demoted)
			}
			return fmt.Sprintf("已更新%s（id %s）：%s%s", memoryScopeLabel(scope), updated.MemoryID, updated.Content, note), nil
		}

		saved, demoted, dup, serr := st.SaveScopedMemory(ctx, caller, bot.SaveScopedMemoryInput{
			Scope:   scope,
			BotID:   targetBotID,
			Content: p.Content,
			Actor:   actor,
		})
		if serr != nil {
			return "", fmt.Errorf("写入记忆失败: %w", serr)
		}
		note := ""
		switch {
		case dup:
			note = "（已有相同内容，未重复记录）"
		case demoted > 0:
			note = fmt.Sprintf("（常驻记忆已满，较早的 %d 条已归档，需要时可用 memory_recall 检索）", demoted)
		}
		if !dup {
			cp.emitMemoryChanged(ctx, sessionID, turnID, scope, b.BotID, "save", saved.MemoryID, demoted)
		}
		return fmt.Sprintf("已记住到%s（id %s）：%s%s", memoryScopeLabel(scope), saved.MemoryID, saved.Content, note), nil

	case office.ToolMemoryForget:
		var p struct {
			MemoryID string `json:"memory_id"`
			ID       string `json:"id"`
			Scope    string `json:"scope"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return "", fmt.Errorf("invalid memory_forget arguments: %w", err)
		}
		mid := strings.TrimSpace(p.MemoryID)
		if mid == "" {
			mid = strings.TrimSpace(p.ID)
		}
		if mid == "" {
			return "", errors.New("memory_id is required")
		}
		candidates := []string{p.Scope}
		if strings.TrimSpace(p.Scope) == "" {
			candidates = []string{bot.MemoryScopeBot, bot.MemoryScopeTeam}
		}
		lastErr := bot.ErrMemoryNotFound
		for _, raw := range candidates {
			scope, serr := resolveBotWriteScope(raw, b)
			if serr != nil {
				if strings.TrimSpace(p.Scope) != "" {
					return "", serr
				}
				continue
			}
			targetBotID := b.BotID
			if scope != bot.MemoryScopeBot {
				targetBotID = ""
			}
			if rerr := st.RemoveScopedMemory(ctx, caller, scope, targetBotID, "", mid, actor); rerr == nil {
				cp.emitMemoryChanged(ctx, sessionID, turnID, scope, b.BotID, "forget", mid, 0)
				return fmt.Sprintf("已从%s删除记忆 %s", memoryScopeLabel(scope), mid), nil
			} else if !errors.Is(rerr, bot.ErrMemoryNotFound) {
				lastErr = rerr
				break
			}
		}
		return "", fmt.Errorf("删除记忆失败: %w", lastErr)

	case office.ToolMemoryList, office.ToolMemoryRecall:
		var p struct {
			Scope string `json:"scope"`
			Query string `json:"query"`
		}
		if len(rawArgs) > 0 {
			_ = json.Unmarshal(rawArgs, &p)
		}
		want := strings.ToLower(strings.TrimSpace(p.Scope))
		if want == "group" {
			return "", bot.ErrGroupMemoryUnavailable
		}
		if want == "" {
			if toolName == office.ToolMemoryList {
				want = bot.MemoryScopeBot
			} else {
				want = "all"
			}
		}
		if want == "own" {
			want = bot.MemoryScopeBot
		}
		var scopes []struct {
			scope string
			botID string
		}
		if want == "all" || want == bot.MemoryScopeTeam {
			scopes = append(scopes, struct {
				scope string
				botID string
			}{bot.MemoryScopeTeam, ""})
		}
		if want == "all" || want == bot.MemoryScopeBot {
			scopes = append(scopes, struct {
				scope string
				botID string
			}{bot.MemoryScopeBot, b.BotID})
		}
		if len(scopes) == 0 {
			return "", fmt.Errorf("未知的记忆范围: %s", p.Scope)
		}

		var combined []bot.BotMemory
		for _, sc := range scopes {
			list, lerr := st.ListScopedMemories(ctx, caller, sc.scope, sc.botID, "", "", bot.MaxExportMemories)
			if lerr != nil {
				return "", fmt.Errorf("读取记忆失败: %w", lerr)
			}
			combined = append(combined, list...)
		}
		if toolName == office.ToolMemoryRecall {
			if strings.TrimSpace(p.Query) == "" {
				return "", errors.New("query is required for memory_recall")
			}
			combined = bot.RankMemories(combined, p.Query)
			if len(combined) > bot.MaxRecallResults {
				combined = combined[:bot.MaxRecallResults]
			}
		}
		if len(combined) == 0 {
			return "没有找到匹配的记忆", nil
		}
		var sb strings.Builder
		showScope := want == "all"
		for _, m := range combined {
			sb.WriteString(formatMemoryToolLine(m, showScope))
		}
		return sb.String(), nil
	}
	return "", fmt.Errorf("unsupported memory tool: %s", toolName)
}

// --- Background 45s Debounced Auto-Tidy (`VBOT-3`) ---

// SetAutoTidy enables or disables post-chat automatic memory consolidation and sets the debounce delay
// (defaults to enabled with 45s delay in production; tests can set e.g. 20ms).
func (cp *ControlPlane) SetAutoTidy(enabled bool, delay time.Duration) {
	cp.tidyMu.Lock()
	defer cp.tidyMu.Unlock()
	cp.autoTidySet = true
	cp.autoTidyOn = enabled
	if delay > 0 {
		cp.tidyDelay = delay
	}
}

func (cp *ControlPlane) autoTidyConfig() (bool, time.Duration) {
	cp.tidyMu.Lock()
	defer cp.tidyMu.Unlock()
	delay := cp.tidyDelay
	if delay <= 0 {
		delay = DefaultAutoTidyDelay
	}
	if cp.autoTidySet {
		return cp.autoTidyOn, delay
	}
	return true, delay
}

func (cp *ControlPlane) jobQueue() jobs.Queue {
	db, _ := cp.Agent.Store().DB()
	return jobs.Queue{DB: db}
}

func (cp *ControlPlane) schedulePrivateAutoTidy(ctx context.Context, sessionID string) {
	on, delay := cp.autoTidyConfig()
	if !on || cp.Agent == nil || sessionID == "" {
		return
	}
	if err := cp.jobQueue().Schedule(ctx, jobs.Memory, sessionID, uuid.NewString(), time.Now().Add(delay), false); err != nil {
		log.Printf("[memory-tidy] enqueue: %v", err)
	}
}

// Keep slow memory calls off the scheduling loop. The pool limits local work,
// while SQL leases also cover manual requests, other pods and restarts.
func (cp *ControlPlane) runMemoryJobs(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if on, _ := cp.autoTidyConfig(); on {
			targets, err := cp.jobQueue().Due(ctx, jobs.Memory, time.Now(), 16)
			if err != nil && ctx.Err() == nil {
				log.Printf("[memory-tidy] find jobs: %v", err)
			}
			var workers sync.WaitGroup
			for i := 0; i < min(4, len(targets)); i++ {
				workers.Go(func() {
					for k := i; k < len(targets) && ctx.Err() == nil; k += 4 {
						if _, err := cp.runTidy(ctx, targets[k]); err != nil && ctx.Err() == nil {
							log.Printf("[memory-tidy] %v", err)
						}
					}
				})
			}
			workers.Wait()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (cp *ControlPlane) runTidy(ctx context.Context, sid string) (int, error) {
	q := cp.jobQueue()
	j, ok, err := q.Claim(ctx, jobs.Memory, sid, time.Now())
	if !ok || err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, jobs.Timeout)
	defer cancel()
	n, err := cp.tidySession(ctx, sid)
	finishCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	release := q.Finish(finishCtx, j, time.Now(), "", err != nil)
	return n, errors.Join(err, release)
}

func isSyntheticSystemPrompt(txt string) bool {
	trimmed := strings.TrimSpace(txt)
	for _, prefix := range []string{
		"[系统引导",
		"[系统定时",
		"[系统自唤醒",
		"[定时任务",
		"[自唤醒",
		"[同事问询",
		"[同事任务移交",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func clipTidyMessage(s string) string {
	if len(s) <= MaxTidyMessageClip {
		return s
	}
	return strings.ToValidUTF8(s[:MaxTidyMessageClip], "") + "…（截断）"
}

func joinTidyTailLines(lines []string, maxBytes int) string {
	total := 0
	start := len(lines)
	for i := len(lines) - 1; i >= 0; i-- {
		need := len(lines[i]) + 1
		if total+need > maxBytes && start < len(lines) {
			break
		}
		total += need
		start = i
	}
	return strings.Join(lines[start:], "\n")
}

func parseTidyActions(raw string) ([]tidyAction, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start >= 0 && end > start {
		s = s[start : end+1]
	}
	var p tidyPayload
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		return nil, err
	}
	return p.Actions, nil
}

// TidySessionMemories incrementally scans new conversation messages on `sessionID` and consolidates
// durable personal memories for its Bot (`VBOT-3`).
func (cp *ControlPlane) TidySessionMemories(ctx context.Context, sessionID string) (int, error) {
	if cp.Agent == nil {
		return 0, nil
	}
	if err := cp.jobQueue().Schedule(ctx, jobs.Memory, sessionID, uuid.NewString(), time.Now(), true); err != nil {
		return 0, err
	}
	return cp.runTidy(ctx, sessionID)
}

func (cp *ControlPlane) tidySession(ctx context.Context, sessionID string) (int, error) {
	st := cp.ensureBotStore()
	if st == nil {
		return 0, nil
	}
	b, ok, err := st.GetBotBySession(ctx, sessionID)
	if err != nil || !ok {
		return 0, err
	}
	meta, err := cp.Agent.Store().GetSession(ctx, sessionID)
	if err != nil {
		return 0, err
	}
	if meta.Status == agent.SessionRunning {
		cp.schedulePrivateAutoTidy(ctx, sessionID)
		return 0, nil
	}

	caller := tenant.Principal{OrgID: b.OrgID, UserID: b.UserID}
	cursorKey := "session:" + sessionID
	// The cursor is the creation time and id of the last reviewed chat message.
	lastMs, lastID, err := st.GetMemoryReviewCursor(ctx, cursorKey)
	if err != nil {
		return 0, err
	}
	msgs, err := cp.Agent.Store().ListMessages(ctx, sessionID, agent.SenderUser, "", 0, 300)
	if err != nil || len(msgs) == 0 {
		return 0, err
	}

	var lines []string
	maxMs, newLastID := lastMs, lastID
	userTurns := 0
	for _, m := range msgs {
		if m.CreatedAtMs < lastMs || (m.CreatedAtMs == lastMs && m.ID <= lastID) {
			continue
		}
		maxMs, newLastID = m.CreatedAtMs, m.ID
		txt := strings.TrimSpace(m.Text)
		if txt == "" {
			continue
		}
		if m.Direction == "in" {
			if isSyntheticSystemPrompt(txt) {
				continue
			}
			userTurns++
			lines = append(lines, "用户："+clipTidyMessage(txt))
		} else {
			lines = append(lines, fmt.Sprintf("%s：%s", b.Name, clipTidyMessage(txt)))
		}
	}
	if newLastID == lastID && maxMs == lastMs {
		return 0, nil
	}
	if userTurns == 0 || len(lines) < 2 {
		return 0, st.SetMemoryReviewCursor(ctx, cursorKey, maxMs, newLastID)
	}

	prov, err := cp.gateway(ctx, meta)
	if err != nil {
		return 0, err
	}
	existing, err := st.ListScopedMemories(ctx, caller, bot.MemoryScopeBot, b.BotID, "", "", 120)
	if err != nil {
		return 0, err
	}

	var userMsg strings.Builder
	userMsg.WriteString("【现有记忆】\n")
	if len(existing) == 0 {
		userMsg.WriteString("（暂无）\n")
	} else {
		for _, m := range existing {
			userMsg.WriteString(formatMemoryToolLine(m, false))
		}
	}
	userMsg.WriteString("\n【新增对话片段】\n")
	userMsg.WriteString(joinTidyTailLines(lines, MaxTidyTranscriptLen))

	var replyBuf strings.Builder
	streamRes, err := prov.StreamTurn(ctx, llm.StreamRequest{
		Purpose:      llm.PurposeMemory,
		SystemPrompt: privateTidySystemPrompt,
		Messages: []llm.Message{{
			Role: llm.RoleUser,
			Blocks: []llm.ContentBlock{{
				Type: "text",
				Text: userMsg.String(),
			}},
		}},
	}, llm.StreamCallbacks{
		OnTextDelta: func(delta string) {
			replyBuf.WriteString(delta)
		},
	})
	if err != nil {
		return 0, err
	}

	rawReply := strings.TrimSpace(replyBuf.String())
	if rawReply == "" {
		rawReply = strings.TrimSpace(streamRes.Text)
	}

	actions, err := parseTidyActions(rawReply)
	if err != nil {
		return 0, err
	}
	if len(actions) > MaxTidyActions {
		actions = actions[:MaxTidyActions]
	}

	applied := 0
	for _, act := range actions {
		content := strings.TrimSpace(act.Content)
		if runes := []rune(content); len(runes) > MaxTidyContentRunes {
			content = string(runes[:MaxTidyContentRunes])
		}
		mid := strings.TrimSpace(act.ID)

		switch strings.ToLower(strings.TrimSpace(act.Op)) {
		case bot.MemoryOpAdd, "save":
			if content == "" || bot.LooksLikeSecret(content) {
				continue
			}
			saved, demoted, dup, serr := st.SaveScopedMemory(ctx, caller, bot.SaveScopedMemoryInput{
				Scope:        bot.MemoryScopeBot,
				BotID:        b.BotID,
				Content:      content,
				Actor:        "auto-tidy",
				MaxItemBytes: MaxTidyContentRunes * 4,
			})
			if serr != nil {
				return applied, serr
			}
			if !dup {
				applied++
				cp.emitMemoryChanged(ctx, sessionID, "", bot.MemoryScopeBot, b.BotID, "tidy", saved.MemoryID, demoted)
			}

		case bot.MemoryOpReplace, "update":
			if mid == "" || content == "" || bot.LooksLikeSecret(content) {
				continue
			}
			updated, demoted, rerr := st.ReplaceScopedMemory(ctx, caller, bot.ReplaceScopedMemoryInput{
				MemoryID:     mid,
				Scope:        bot.MemoryScopeBot,
				BotID:        b.BotID,
				Content:      content,
				Actor:        "auto-tidy",
				MaxItemBytes: MaxTidyContentRunes * 4,
			})
			if rerr != nil && !errors.Is(rerr, bot.ErrMemoryNotFound) {
				return applied, rerr
			}
			if rerr == nil {
				applied++
				cp.emitMemoryChanged(ctx, sessionID, "", bot.MemoryScopeBot, b.BotID, "tidy", updated.MemoryID, demoted)
			}

		case bot.MemoryOpRemove, "delete", "forget":
			if mid == "" {
				continue
			}
			if rerr := st.RemoveScopedMemory(ctx, caller, bot.MemoryScopeBot, b.BotID, "", mid, "auto-tidy"); rerr == nil {
				applied++
				cp.emitMemoryChanged(ctx, sessionID, "", bot.MemoryScopeBot, b.BotID, "tidy", mid, 0)
			} else if !errors.Is(rerr, bot.ErrMemoryNotFound) {
				return applied, rerr
			}
		}
	}

	return applied, st.SetMemoryReviewCursor(ctx, cursorKey, maxMs, newLastID)
}

// --- JSON-RPC & HTTP REST Handlers for Scoped Memories, Journal, Undo, and Tidy ---

func mapMemoryError(err error) *protocol.RpcError {
	switch {
	case errors.Is(err, bot.ErrMemoryNotFound),
		errors.Is(err, bot.ErrMemoryAlreadyUndone),
		errors.Is(err, bot.ErrMemoryUndoNotUndoable),
		errors.Is(err, bot.ErrMemorySecretBlocked),
		errors.Is(err, bot.ErrTeamMemoryForbidden),
		errors.Is(err, bot.ErrGroupMemoryUnavailable),
		errors.Is(err, bot.ErrMemoryTooLong):
		return &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}
	default:
		return mapDomainError(err)
	}
}

func (cp *ControlPlane) handleMemoryGovRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	st := cp.ensureBotStore()

	switch method {
	case "bot.memories.list":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID           string `json:"bot_id"`
			Scope           string `json:"scope"`
			IncludeArchived bool   `json:"include_archived"`
			Tier            string `json:"tier"`
		}
		_ = json.Unmarshal(params, &p)
		scope := strings.ToLower(strings.TrimSpace(p.Scope))
		if scope == "" || scope == "own" {
			scope = bot.MemoryScopeBot
		}
		if scope == bot.MemoryScopeBot && strings.TrimSpace(p.BotID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		hot, archivedCount, err := st.InjectedScopedMemories(ctx, caller, scope, p.BotID, "")
		if err != nil {
			return nil, mapMemoryError(err), true
		}
		out := map[string]any{
			"scope":          scope,
			"memories":       hot,
			"items":          hot,
			"archived_count": archivedCount,
			"hidden":         archivedCount,
			"quota":          st.QuotaForScope(scope),
		}
		if p.IncludeArchived || strings.EqualFold(p.Tier, "all") {
			cold, cerr := st.ListScopedMemories(ctx, caller, scope, p.BotID, "", bot.MemoryTierCold, 0)
			if cerr != nil {
				return nil, mapMemoryError(cerr), true
			}
			out["archived"] = cold
			out["cold"] = cold
		}
		return out, nil, true

	case "bot.memories.save":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID     string `json:"bot_id"`
			Scope     string `json:"scope"`
			Content   string `json:"content"`
			ReplaceID string `json:"replace_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.memories.save"}, true
		}
		scope := strings.ToLower(strings.TrimSpace(p.Scope))
		if scope == "" || scope == "own" {
			scope = bot.MemoryScopeBot
		}
		if scope == bot.MemoryScopeBot && strings.TrimSpace(p.BotID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		if strings.TrimSpace(p.ReplaceID) != "" {
			updated, demoted, err := st.ReplaceScopedMemory(ctx, caller, bot.ReplaceScopedMemoryInput{
				MemoryID: p.ReplaceID,
				Scope:    scope,
				BotID:    p.BotID,
				Content:  p.Content,
				Actor:    "user",
			})
			if err != nil {
				return nil, mapMemoryError(err), true
			}
			return map[string]any{
				"memory_id":     updated.MemoryID,
				"bot_id":        updated.BotID,
				"scope":         updated.Scope,
				"content":       updated.Content,
				"tier":          updated.Tier,
				"created_at_ms": updated.CreatedAtMs,
				"demoted":       demoted,
			}, nil, true
		}
		saved, demoted, dup, err := st.SaveScopedMemory(ctx, caller, bot.SaveScopedMemoryInput{
			Scope:   scope,
			BotID:   p.BotID,
			Content: p.Content,
			Actor:   "user",
		})
		if err != nil {
			return nil, mapMemoryError(err), true
		}
		return map[string]any{
			"memory_id":     saved.MemoryID,
			"bot_id":        saved.BotID,
			"scope":         saved.Scope,
			"content":       saved.Content,
			"tier":          saved.Tier,
			"created_at_ms": saved.CreatedAtMs,
			"demoted":       demoted,
			"duplicate":     dup,
		}, nil, true

	case "bot.memories.replace":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID    string `json:"bot_id"`
			Scope    string `json:"scope"`
			MemoryID string `json:"memory_id"`
			Content  string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.MemoryID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.memories.replace"}, true
		}
		scope := strings.ToLower(strings.TrimSpace(p.Scope))
		if scope == "" || scope == "own" {
			scope = bot.MemoryScopeBot
		}
		updated, demoted, err := st.ReplaceScopedMemory(ctx, caller, bot.ReplaceScopedMemoryInput{
			MemoryID: p.MemoryID,
			Scope:    scope,
			BotID:    p.BotID,
			Content:  p.Content,
			Actor:    "user",
		})
		if err != nil {
			return nil, mapMemoryError(err), true
		}
		return map[string]any{
			"memory":  updated,
			"demoted": demoted,
		}, nil, true

	case "bot.memories.delete":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID    string `json:"bot_id"`
			Scope    string `json:"scope"`
			MemoryID string `json:"memory_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.MemoryID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.memories.delete"}, true
		}
		scope := strings.ToLower(strings.TrimSpace(p.Scope))
		if scope == "" || scope == "own" {
			scope = bot.MemoryScopeBot
		}
		if scope == bot.MemoryScopeBot && strings.TrimSpace(p.BotID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		if err := st.RemoveScopedMemory(ctx, caller, scope, p.BotID, "", p.MemoryID, "user"); err != nil {
			return nil, mapMemoryError(err), true
		}
		return map[string]any{"deleted": true}, nil, true

	case "bot.memories.journal":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID string `json:"bot_id"`
			Scope string `json:"scope"`
			Limit int    `json:"limit"`
		}
		_ = json.Unmarshal(params, &p)
		scope := strings.ToLower(strings.TrimSpace(p.Scope))
		if scope == "" || scope == "own" {
			scope = bot.MemoryScopeBot
		}
		if scope == bot.MemoryScopeBot && strings.TrimSpace(p.BotID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		list, err := st.ListMemoryJournal(ctx, caller, scope, p.BotID, "", p.Limit)
		if err != nil {
			return nil, mapMemoryError(err), true
		}
		return map[string]any{"journal": list}, nil, true

	case "bot.memories.undo":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			JournalID string `json:"journal_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.JournalID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing journal_id"}, true
		}
		undoRec, err := st.UndoMemoryJournal(ctx, caller, p.JournalID, "user")
		if err != nil {
			return nil, mapMemoryError(err), true
		}
		return map[string]any{"ok": true, "undo_entry": undoRec}, nil, true

	case "bot.memories.tidy":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID string `json:"bot_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.BotID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		b, err := st.GetBot(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		applied, err := cp.TidySessionMemories(ctx, b.SessionID)
		if err != nil {
			return nil, mapMemoryError(err), true
		}
		return map[string]any{"applied": applied}, nil, true
	}

	return nil, nil, false
}

// --- HTTP REST Endpoints (`/api/bots/{id}/memories*`, `/api/team-memories*`, `/api/memory-journal/{id}/undo`) ---

func writeMemoryHTTPErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, bot.ErrBotNotFound), errors.Is(err, bot.ErrMemoryNotFound):
		writeHTTPErrorJSON(w, http.StatusNotFound, err.Error())
	case errors.Is(err, bot.ErrMemoryAlreadyUndone), errors.Is(err, bot.ErrMemoryUndoNotUndoable):
		writeHTTPErrorJSON(w, http.StatusConflict, err.Error())
	case errors.Is(err, bot.ErrMemorySecretBlocked),
		errors.Is(err, bot.ErrTeamMemoryForbidden),
		errors.Is(err, bot.ErrGroupMemoryUnavailable),
		errors.Is(err, bot.ErrMemoryTooLong):
		writeHTTPErrorJSON(w, http.StatusBadRequest, err.Error())
	default:
		writeHTTPErrorJSON(w, http.StatusInternalServerError, err.Error())
	}
}

func (cp *ControlPlane) serveScopedMemoriesHTTP(w http.ResponseWriter, r *http.Request, caller tenant.Principal, scope, botID, subPath string) {
	st := cp.ensureBotStore()
	if st == nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	sub := strings.Trim(subPath, "/")
	switch {
	case sub == "" && r.Method == http.MethodGet:
		hot, archivedCount, err := st.InjectedScopedMemories(r.Context(), caller, scope, botID, "")
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		resp := map[string]any{
			"items":          hot,
			"memories":       hot,
			"hidden":         archivedCount,
			"archived_count": archivedCount,
			"quota":          st.QuotaForScope(scope),
		}
		if r.URL.Query().Get("tier") == "all" {
			cold, cerr := st.ListScopedMemories(r.Context(), caller, scope, botID, "", bot.MemoryTierCold, 0)
			if cerr != nil {
				writeMemoryHTTPErr(w, cerr)
				return
			}
			resp["cold"] = cold
			resp["archived"] = cold
		}
		writeJSON(w, resp)

	case sub == "" && r.Method == http.MethodPost:
		var body struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Content) == "" {
			writeHTTPErrorJSON(w, http.StatusBadRequest, "记忆内容不能为空")
			return
		}
		saved, demoted, dup, err := st.SaveScopedMemory(r.Context(), caller, bot.SaveScopedMemoryInput{
			Scope:   scope,
			BotID:   botID,
			Content: body.Content,
			Actor:   "user",
		})
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"memory":    saved,
			"memory_id": saved.MemoryID,
			"content":   saved.Content,
			"demoted":   demoted,
			"duplicate": dup,
		})

	case sub == "journal" && r.Method == http.MethodGet:
		list, err := st.ListMemoryJournal(r.Context(), caller, scope, botID, "", 40)
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		writeJSON(w, list)

	case sub == "tidy" && r.Method == http.MethodPost && scope == bot.MemoryScopeBot:
		b, err := st.GetBot(r.Context(), caller, botID)
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		applied, err := cp.TidySessionMemories(r.Context(), b.SessionID)
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"applied": applied})

	case sub != "" && !strings.Contains(sub, "/") && r.Method == http.MethodPatch:
		var body struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Content) == "" {
			writeHTTPErrorJSON(w, http.StatusBadRequest, "记忆内容不能为空")
			return
		}
		updated, demoted, err := st.ReplaceScopedMemory(r.Context(), caller, bot.ReplaceScopedMemoryInput{
			MemoryID: sub,
			Scope:    scope,
			BotID:    botID,
			Content:  body.Content,
			Actor:    "user",
		})
		if err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"memory": updated, "demoted": demoted})

	case sub != "" && !strings.Contains(sub, "/") && r.Method == http.MethodDelete:
		if err := st.RemoveScopedMemory(r.Context(), caller, scope, botID, "", sub, "user"); err != nil {
			writeMemoryHTTPErr(w, err)
			return
		}
		writeJSON(w, map[string]string{"status": "ok"})

	default:
		writeHTTPErrorJSON(w, http.StatusMethodNotAllowed, "unsupported memory endpoint")
	}
}

func (cp *ControlPlane) serveBotMemoriesHTTP(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	caller, err := cp.authenticateRequest(r)
	if err != nil {
		writeHTTPErrorJSON(w, http.StatusUnauthorized, err.Error())
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/bots/")
	parts := strings.SplitN(trimmed, "/memories", 2)
	if len(parts) != 2 || strings.Trim(parts[0], "/") == "" {
		writeHTTPErrorJSON(w, http.StatusNotFound, "invalid bot memories path")
		return
	}
	cp.serveScopedMemoriesHTTP(w, r, caller, bot.MemoryScopeBot, strings.Trim(parts[0], "/"), parts[1])
}

func (cp *ControlPlane) serveTeamMemoriesHTTP(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	caller, err := cp.authenticateRequest(r)
	if err != nil {
		writeHTTPErrorJSON(w, http.StatusUnauthorized, err.Error())
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, "/api/team-memories")
	cp.serveScopedMemoriesHTTP(w, r, caller, bot.MemoryScopeTeam, "", sub)
}

func (cp *ControlPlane) serveMemoryJournalHTTP(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		writeHTTPErrorJSON(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	caller, err := cp.authenticateRequest(r)
	if err != nil {
		writeHTTPErrorJSON(w, http.StatusUnauthorized, err.Error())
		return
	}
	st := cp.ensureBotStore()
	if st == nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/memory-journal/"), "/")
	if !strings.HasSuffix(trimmed, "/undo") {
		writeHTTPErrorJSON(w, http.StatusNotFound, "not found")
		return
	}
	jid := strings.TrimSuffix(trimmed, "/undo")
	if strings.TrimSpace(jid) == "" {
		writeHTTPErrorJSON(w, http.StatusBadRequest, "missing journal id")
		return
	}
	undoRec, err := st.UndoMemoryJournal(r.Context(), caller, jid, "user")
	if err != nil {
		writeMemoryHTTPErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"status": "ok", "undo_entry": undoRec})
}
