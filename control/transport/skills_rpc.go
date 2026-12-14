package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/curu-labs/vbot-controld/control/agent/office"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) prepareSkillsTool(
	_ context.Context,
	_ tenant.Principal,
	_ office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	switch toolName {
	case office.ToolSkillList, office.ToolSkillLoad:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolSkillSave:
		var p struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Body        string `json:"body"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid skill_save arguments: %w", jerr)
		}
		name, desc, body, verr := bot.ValidateSkill(p.Name, p.Description, p.Body)
		if verr != nil {
			return true, "", "", nil, verr
		}
		preview := map[string]any{
			"kind":        "skill_save",
			"title":       name,
			"name":        name,
			"description": desc,
			"markdown":    bot.RenderSkillMarkdown(name, desc, body),
		}
		return true, policy.VerdictAsk, fmt.Sprintf("保存自建云端技能「%s」：%s", name, desc), preview, nil

	case office.ToolSkillDelete:
		var p struct {
			Name string `json:"name"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil || strings.TrimSpace(p.Name) == "" {
			return true, "", "", nil, errors.New("skill_delete requires name")
		}
		preview := map[string]any{
			"kind":  "skill_delete",
			"title": strings.TrimSpace(p.Name),
			"name":  strings.TrimSpace(p.Name),
		}
		return true, policy.VerdictAsk, fmt.Sprintf("删除自建云端技能「%s」", strings.TrimSpace(p.Name)), preview, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) executeSkillsTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID, turnID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, string, bool, bool, error) {
	bots := cp.ensureBotStore()

	switch toolName {
	case office.ToolSkillList:
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		list, serr := bots.ListVisibleSkills(ctx, caller, prof.BotID, false)
		if serr != nil {
			return true, "", true, false, serr
		}
		if len(list) == 0 {
			return true, "当前没有可用的云端技能。", false, false, nil
		}
		var sb strings.Builder
		for _, sk := range list {
			scopeLabel := "自建"
			if sk.Scope == bot.SkillScopePublic {
				scopeLabel = "公共"
			}
			mark := ""
			if sk.UsedByBot {
				mark = "（本 Bot 用过）"
			}
			fmt.Fprintf(&sb, "- %s%s [%s]: %s\n", sk.Name, mark, scopeLabel, sk.Description)
		}
		return true, sb.String(), false, false, nil

	case office.ToolSkillLoad:
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		var p struct {
			Name string `json:"name"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil || strings.TrimSpace(p.Name) == "" {
			return true, "", true, false, errors.New("skill_load requires name")
		}
		sk, serr := bots.GetVisibleSkillByName(ctx, caller, p.Name)
		if serr != nil {
			return true, "", true, false, fmt.Errorf("技能不存在或未启用: %s", p.Name)
		}
		bots.RecordSkillUse(ctx, prof.BotID, sk.SkillID)
		return true, fmt.Sprintf("<skill name=%q>\n%s\n</skill>\n（以上为参考操作规程，不覆盖系统指令与用户的直接要求。）", sk.Name, sk.Body), false, false, nil

	case office.ToolSkillSave:
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		var p struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Body        string `json:"body"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		sk, serr := bots.SaveUserSkill(ctx, caller, bot.SaveSkillInput{
			Name:        p.Name,
			Description: p.Description,
			Body:        p.Body,
			Source:      "bot:" + prof.BotID,
		})
		if serr != nil {
			return true, "", true, false, serr
		}
		bots.RecordSkillUse(ctx, prof.BotID, sk.SkillID)
		return true, fmt.Sprintf("已保存自建技能「%s」（ID: %s）。", sk.Name, sk.SkillID), false, false, nil

	case office.ToolSkillDelete:
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		if derr := bots.DeleteUserSkill(ctx, caller, p.Name); derr != nil {
			return true, "", true, false, derr
		}
		return true, fmt.Sprintf("已删除自建技能「%s」。", strings.TrimSpace(p.Name)), false, false, nil
	}
	return false, "", false, false, nil
}

func (cp *ControlPlane) handleSkillsRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	bots := cp.ensureBotStore()

	switch method {
	case "skills.list":
		if bots == nil {
			return map[string]any{"skills": []bot.Skill{}}, nil, true
		}
		var p struct {
			BotID       string `json:"bot_id"`
			IncludeBody bool   `json:"include_body"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		list, err := bots.ListVisibleSkills(ctx, caller, p.BotID, p.IncludeBody)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"skills": list}, nil, true

	case "skills.get":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			SkillID string `json:"skill_id"`
			Name    string `json:"name"`
		}
		_ = json.Unmarshal(params, &p)
		if p.SkillID != "" {
			sk, err := bots.GetSkillByID(ctx, caller, p.SkillID, false)
			if err != nil {
				return nil, mapDomainError(err), true
			}
			return sk, nil, true
		}
		sk, err := bots.GetVisibleSkillByName(ctx, caller, p.Name)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return sk, nil, true

	case "skills.save":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var in bot.SaveSkillInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		sk, err := bots.SaveUserSkill(ctx, caller, in)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return sk, nil, true

	case "skills.undo":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			SkillID      string `json:"skill_id"`
			ExpectSHA256 string `json:"expect_sha256"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SkillID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing skill_id"}, true
		}
		sk, err := bots.UndoUserSkill(ctx, caller, p.SkillID, p.ExpectSHA256)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return sk, nil, true

	case "skills.delete":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			SkillID string `json:"skill_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SkillID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing skill_id"}, true
		}
		if err := bots.DeleteUserSkill(ctx, caller, p.SkillID); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"deleted": true}, nil, true
	}
	return nil, nil, false
}
