package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/tenant"
)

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

// ExecuteScopedMemoryTool implements office.ScopedMemoryHooks.
func (cp *ControlPlane) ExecuteScopedMemoryTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID, turnID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (string, error) {
	st := cp.Bots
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
