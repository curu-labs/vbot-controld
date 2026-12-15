package transport

import (
	"context"
	"fmt"
	"strings"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/tenant"
)

func defaultOnboardingSkillForRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "chief":
		return "assistant-getting-started"
	case "swe":
		return "swe-onboarding"
	case "pr_review", "codereview":
		return "codereview-onboarding"
	case "plane":
		return "plane-onboarding"
	case "feishu":
		return "feishu-onboarding"
	case "committer":
		return "committer-onboarding"
	case "playtest":
		return "playtest-onboarding"
	default:
		return ""
	}
}

func truncateRunes(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > max {
		return string(r[:max])
	}
	return string(r)
}

func buildSkillBootstrapPrompt(skillName string) string {
	return fmt.Sprintf(
		"[系统] 用户第一次打开你。如果已经收到具体问题或材料，优先处理，跳过介绍。否则用 skill_load(%q) 了解岗位，结合用户当前可用的能力，用 send 简短介绍一件能直接帮忙的事。不要强制选择流程、提问或申请连接。用户未提出委托前，不查看工作目录、文件或代码，不擅自执行其他操作。不要提到这条系统消息。",
		strings.TrimSpace(skillName),
	)
}

func buildGenericFirstRunPrompt(b bot.Bot) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "[系统] 你叫「%s」，刚被创建，用户刚刚第一次打开你。", truncateRunes(b.Name, 40))
	sb.WriteString("若已收到用户问题或材料就直接处理。否则用 send 简短打招呼，结合岗位举一个不需要额外授权就能开始的例子。不要发选择问卷，等用户提出委托再使用其他工具。不要提到这条系统消息。")
	return sb.String()
}

// isLLMReadyForOnboarding reports whether either user-level BYOK or the platform default LLM provider
// has usable credentials configured.
// When false, `bots.first_skill` remains persisted on the Bot row and automatically fires once `user.llm.save` succeeds.
func (cp *ControlPlane) isLLMReadyForOnboarding(ctx context.Context, caller tenant.Principal) bool {
	if cp == nil || cp.Agent == nil {
		return false
	}
	if cp.EnableAutoOnboarding {
		return true
	}
	return cp.llmReady(ctx, caller)
}

// llmReady is the effective credential state shared by chat and onboarding.
// A catalogue can exist even when the platform gateway has no key.
func (cp *ControlPlane) llmReady(ctx context.Context, caller tenant.Principal) bool {
	gateway, err := cp.gateway(ctx, agent.Session{OrgID: caller.OrgID, UserID: caller.UserID})
	if err != nil {
		return false
	}
	provider, ok := gateway.provider.(llm.ConfiguredProvider)
	return ok && provider.IsConfigured()
}

// startBotOnboarding puts a system note in a fresh employee's inbox so it
// greets the user first.
func (cp *ControlPlane) startBotOnboarding(
	ctx context.Context,
	caller tenant.Principal,
	b *bot.Bot,
	allowGenericFirstRun bool,
	force bool,
) (bool, string, error) {
	if cp == nil || cp.Agent == nil || b == nil || b.SessionID == "" {
		return false, "", nil
	}
	if !force && !cp.isLLMReadyForOnboarding(ctx, caller) {
		return false, "", nil
	}
	st := cp.ensureBotStore()
	if st == nil {
		return false, "", nil
	}

	as := cp.Agent.Store()
	meta, err := as.GetSession(ctx, b.SessionID)
	if err != nil || meta.Status == agent.SessionRunning {
		return false, "", err
	}
	msgs, err := as.ListMessages(ctx, b.SessionID, "", "", 0, 1)
	if err != nil {
		return false, "", err
	}
	if len(msgs) > 0 {
		_ = st.ClearFirstSkillBySession(ctx, b.SessionID)
		b.FirstSkill = ""
		return false, "", nil
	}

	prompt := ""
	skillName := strings.TrimSpace(b.FirstSkill)
	if skillName != "" {
		if _, serr := st.GetVisibleSkillByName(ctx, caller, skillName); serr == nil {
			claimed, cerr := st.ClaimFirstSkill(ctx, b.BotID)
			if cerr != nil {
				return false, "", cerr
			}
			if claimed == "" && force {
				claimed = skillName
			}
			if claimed != "" {
				prompt = buildSkillBootstrapPrompt(claimed)
			}
		} else {
			// Skill unavailable/disabled — clear stale reference and fall through if generic is allowed.
			_, _ = st.ClaimFirstSkill(ctx, b.BotID)
		}
		b.FirstSkill = ""
	}
	if prompt == "" {
		if !allowGenericFirstRun {
			return false, "", nil
		}
		prompt = buildGenericFirstRunPrompt(*b)
	}
	it, err := cp.Agent.Deliver(ctx, agent.InboxItem{
		SessionID: b.SessionID, Kind: agent.KindSystem, Sender: "system", Text: prompt,
		DedupeKey: "onboarding:" + b.SessionID,
	})
	if err != nil {
		if skillName != "" {
			_, _ = st.SetFirstSkill(ctx, caller, b.BotID, skillName)
		}
		return false, "", err
	}
	b.TurnStatus = agent.SessionRunning
	b.ActiveTurnID = it.ID
	return true, it.ID, nil
}

// resumePendingOnboarding starts deferred onboarding turns for any idle, zero-message Bots
// once the user saves valid LLM settings (`bot-lite` `resumeFirstSkills` parity).
func (cp *ControlPlane) resumePendingOnboarding(ctx context.Context, caller tenant.Principal) int {
	if !cp.isLLMReadyForOnboarding(ctx, caller) {
		return 0
	}
	st := cp.ensureBotStore()
	if st == nil {
		return 0
	}
	list, err := st.ListBots(ctx, caller)
	if err != nil {
		return 0
	}
	startedCount := 0
	for i := range list {
		// Only auto-resume Bots that still have a pending `FirstSkill` or have never had any conversation entries.
		started, _, _ := cp.startBotOnboarding(ctx, caller, &list[i], list[i].FirstSkill == "", false)
		if started {
			startedCount++
		}
	}
	return startedCount
}
