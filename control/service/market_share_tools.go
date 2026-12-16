package service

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
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) ImportBotPackage(
	ctx context.Context,
	caller tenant.Principal,
	pkg bot.BotSpecPackage,
	runnerOverride string,
	includeChats bool,
) (bot.Bot, error) {
	st := cp.Bots
	if st == nil {
		return bot.Bot{}, bot.ErrBotNotFound
	}
	created, err := cp.CreateBotWithPrimarySession(ctx, caller, bot.CreateBotInput{
		Name:           pkg.Name,
		Avatar:         pkg.Avatar,
		Role:           pkg.Role,
		Instructions:   pkg.Instructions,
		RunnerID:       strings.TrimSpace(runnerOverride),
		ToolsAllowlist: pkg.ToolsAllowlist,
		RequireRules:   pkg.RequireRules,
		AllowRules:     pkg.AllowRules,
	})
	if err != nil {
		return bot.Bot{}, err
	}
	for _, mem := range pkg.Memories {
		if strings.TrimSpace(mem) != "" {
			_, _ = st.SaveBotMemory(ctx, caller, created.BotID, mem)
		}
	}
	for _, sk := range pkg.Skills {
		if savedSk, serr := st.SaveUserSkill(ctx, caller, bot.SaveSkillInput{
			Name:        sk.Name,
			Description: sk.Description,
			Body:        sk.Body,
			Source:      "import:" + created.BotID,
		}); serr == nil {
			st.RecordSkillUse(ctx, created.BotID, savedSk.SkillID)
		}
	}
	disabled := false
	for _, r := range pkg.Routines {
		if strings.TrimSpace(r.Prompt) == "" {
			continue
		}
		_, _ = st.SaveSchedule(ctx, caller, bot.SaveScheduleInput{
			BotID:           created.BotID,
			Name:            r.Name,
			CronExpr:        r.CronExpr,
			IntervalMinutes: r.IntervalMinutes,
			Prompt:          r.Prompt,
			Enabled:         &disabled,
		}, time.Now())
	}

	var importedChatMsgs int
	if includeChats && cp.Agent != nil {
		st := cp.Agent.Store()
		var transcript strings.Builder
		for _, cs := range bot.CleanSharedChats(pkg.Chats) {
			for _, m := range cs.Messages {
				dir, who := "in", "用户"
				if m.Role == "assistant" {
					dir, who = "out", created.Name
				}
				if _, aerr := st.AppendMessage(ctx, agent.ChatMessage{
					SessionID: created.SessionID, Direction: dir, Peer: agent.SenderUser, Text: m.Content,
				}); aerr == nil {
					importedChatMsgs++
					fmt.Fprintf(&transcript, "%s：%s\n", who, m.Content)
				}
			}
		}
		if importedChatMsgs > 0 {
			notes := []rune("导入的历史对话：\n" + transcript.String())
			if len(notes) > 4000 {
				notes = append(notes[:4000], []rune("…")...)
			}
			_, _ = st.SaveNotes(ctx, created.SessionID, string(notes))
		}
	}

	if importedChatMsgs == 0 {
		if gs := strings.TrimSpace(pkg.GettingStarted); gs != "" {
			if savedGS, _ := st.SetFirstSkill(ctx, caller, created.BotID, gs); savedGS != "" {
				created.FirstSkill = savedGS
			}
		}
		_, _, _ = cp.StartBotOnboarding(ctx, caller, &created, true, false)
	}
	return created, nil
}

func (cp *ControlPlane) prepareMarketShareTool(
	ctx context.Context,
	_ tenant.Principal,
	_ office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	switch toolName {
	case office.ToolBotExport, office.ToolBotUpdateProfile:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolCreateBot:
		var p struct {
			Name         string `json:"name"`
			Instructions string `json:"instructions"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid create_bot arguments: %w", jerr)
		}
		if verr := bot.ValidateBotName(p.Name); verr != nil {
			return true, "", "", nil, verr
		}
		return true, policy.VerdictAllow, "", nil, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) executeMarketShareTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID, turnID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, string, bool, bool, error) {
	bots := cp.Bots

	switch toolName {
	case office.ToolBotExport:
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		var p struct {
			Memories       []string `json:"memories"`
			Skills         []string `json:"skills"`
			GettingStarted string   `json:"getting_started"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		draft, derr := bots.CreateExportDraft(ctx, caller, prof.BotID, p.Memories, p.Skills, p.GettingStarted)
		if derr != nil {
			return true, "", true, false, derr
		}
		return true, fmt.Sprintf("已生成岗位导出草稿（Draft ID: %s），用户可在抽屉一键下载 JSON 或生成 XXXX-XXXX 分享码。", draft.DraftID), false, false, nil

	case office.ToolBotUpdateProfile:
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		var p struct {
			Name         *string `json:"name"`
			Avatar       *string `json:"avatar"`
			Instructions *string `json:"instructions"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		updated, uerr := bots.UpdateBot(ctx, caller, bot.UpdateBotInput{
			BotID:        prof.BotID,
			Name:         p.Name,
			Avatar:       p.Avatar,
			Instructions: p.Instructions,
		})
		if uerr != nil {
			return true, "", true, false, uerr
		}
		return true, fmt.Sprintf("已更新你的岗位资料（%s %s）。", updated.Avatar, updated.Name), false, false, nil

	case office.ToolCreateBot:
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		creator, gerr := bots.GetBot(ctx, caller, prof.BotID)
		if gerr != nil {
			return true, "", true, false, gerr
		}
		var p struct {
			Name           string   `json:"name"`
			Avatar         string   `json:"avatar"`
			Role           string   `json:"role"`
			Instructions   string   `json:"instructions"`
			ToolsAllowlist []string `json:"tools_allowlist"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		existing, _ := bots.ListBots(ctx, caller)
		for _, b := range existing {
			if strings.EqualFold(b.Name, strings.TrimSpace(p.Name)) {
				return true, "", true, false, fmt.Errorf("花名册中已有同名同事「%s」，请换一个名字", strings.TrimSpace(p.Name))
			}
		}
		avatar := strings.TrimSpace(p.Avatar)
		if avatar == "" {
			avatar = "🤖"
		}
		role := strings.TrimSpace(p.Role)
		if role == "" {
			role = "general"
		}
		childAllow := append([]string(nil), creator.ToolsAllowlist...)
		if len(p.ToolsAllowlist) > 0 {
			if len(creator.ToolsAllowlist) == 0 {
				childAllow = append([]string(nil), p.ToolsAllowlist...)
			} else {
				parentSet := make(map[string]bool, len(creator.ToolsAllowlist))
				for _, t := range creator.ToolsAllowlist {
					parentSet[strings.TrimSpace(t)] = true
				}
				childAllow = childAllow[:0]
				for _, reqTool := range p.ToolsAllowlist {
					rt := strings.TrimSpace(reqTool)
					if parentSet[rt] {
						childAllow = append(childAllow, rt)
					}
				}
			}
		}
		created, cerr := cp.CreateBotWithPrimarySession(ctx, caller, bot.CreateBotInput{
			Name:           strings.TrimSpace(p.Name),
			Avatar:         avatar,
			Role:           role,
			Instructions:   strings.TrimSpace(p.Instructions),
			RunnerID:       creator.RunnerID,
			ToolsAllowlist: childAllow,
			RequireRules:   append([]string(nil), creator.RequireRules...),
			AllowRules:     append([]string(nil), creator.AllowRules...),
			IsPrimary:      false,
		})
		if cerr != nil {
			return true, "", true, false, cerr
		}
		_, _, _ = cp.StartBotOnboarding(ctx, caller, &created, true, false)
		return true, fmt.Sprintf("已新建专职同事「%s %s」（ID: %s），已出现在左侧同事花名册中。", created.Avatar, created.Name, created.BotID), false, false, nil
	}
	return false, "", false, false, nil
}
