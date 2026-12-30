package bot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/curu-labs/vbot-controld/auth"
)

const (
	MaxBotSpecBytes       = 2 << 20  // 2 MB cap for core BotSpec package
	MaxSharedChatsBytes   = 14 << 20 // 14 MB cap for attached `vcoder_chats`
	MaxSharedChatMsgRunes = 100_000  // single shared chat message rune cap
	BotSpecFormatGrok1    = "vcoderbot.grok/1"
)

var ErrBotSpecTooLarge = errors.New("bot spec package exceeds 2MB limit")

type BotSpecSkill struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Body        string `json:"body"`
}

type BotSpecRoutine struct {
	Name            string `json:"name"`
	CronExpr        string `json:"cron_expr,omitempty"`
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
	Prompt          string `json:"prompt"`
}

func (r *BotSpecRoutine) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		r.Name = strings.TrimSpace(s)
		r.Prompt = strings.TrimSpace(s)
		return nil
	}
	var raw struct {
		Name            string `json:"name"`
		Title           string `json:"title"`
		CronExpr        string `json:"cron_expr"`
		Cron            string `json:"cron"`
		Schedule        string `json:"schedule"`
		IntervalMinutes int    `json:"interval_minutes"`
		Prompt          string `json:"prompt"`
		Instructions    string `json:"instructions"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		// Ignore unrecognized non-object routine entries rather than failing whole package import.
		return nil
	}
	r.Name = strings.TrimSpace(raw.Name)
	if r.Name == "" {
		r.Name = strings.TrimSpace(raw.Title)
	}
	r.CronExpr = strings.TrimSpace(raw.CronExpr)
	if r.CronExpr == "" {
		r.CronExpr = strings.TrimSpace(raw.Cron)
	}
	if r.CronExpr == "" {
		r.CronExpr = strings.TrimSpace(raw.Schedule)
	}
	r.IntervalMinutes = raw.IntervalMinutes
	r.Prompt = strings.TrimSpace(raw.Prompt)
	if r.Prompt == "" {
		r.Prompt = strings.TrimSpace(raw.Instructions)
	}
	return nil
}

type BotSharedChatMsg struct {
	ID      string `json:"id,omitempty"`
	Role    string `json:"role"`
	Content string `json:"content"`
}

type BotSharedChatSession struct {
	ID          string             `json:"id,omitempty"`
	Title       string             `json:"title"`
	CreatedAtMs int64              `json:"created_at_ms,omitempty"`
	Messages    []BotSharedChatMsg `json:"messages"`
}

// CleanSharedChats validates untrusted shared chat transcripts: keeps only non-empty `user`/`assistant`
// messages, strips message/session IDs, and bounds individual message rune lengths.
func CleanSharedChats(in []BotSharedChatSession) []BotSharedChatSession {
	var out []BotSharedChatSession
	for _, sess := range in {
		var msgs []BotSharedChatMsg
		for _, m := range sess.Messages {
			role := strings.ToLower(strings.TrimSpace(m.Role))
			if role != "user" && role != "assistant" {
				continue
			}
			content := strings.TrimSpace(m.Content)
			if content == "" {
				continue
			}
			if utf8.RuneCountInString(content) > MaxSharedChatMsgRunes {
				content = string([]rune(content)[:MaxSharedChatMsgRunes])
			}
			msgs = append(msgs, BotSharedChatMsg{
				Role:    role,
				Content: content,
			})
		}
		if len(msgs) > 0 {
			title := strings.TrimSpace(sess.Title)
			if title == "" {
				title = "分享对话"
			}
			out = append(out, BotSharedChatSession{
				Title:       title,
				CreatedAtMs: sess.CreatedAtMs,
				Messages:    msgs,
			})
		}
	}
	return out
}

// BotSpecPackage is wire-compatible with `vcoderbot.grok/1` while preserving `vbot`'s
// declarative allowlist, approval rules, and optional `vcoder_chats` transcripts.
type BotSpecPackage struct {
	Format         string                 `json:"format"`
	Name           string                 `json:"name"`
	Avatar         string                 `json:"avatar,omitempty"`
	Role           string                 `json:"role,omitempty"`
	DefaultPrimary bool                   `json:"default_primary,omitempty"`
	Description    string                 `json:"description"`
	Instructions   string                 `json:"instructions"`
	GettingStarted string                 `json:"getting_started,omitempty"`
	ToolsAllowlist []string               `json:"tools_allowlist,omitempty"`
	RequireRules   []string               `json:"require_rules,omitempty"`
	AllowRules     []string               `json:"allow_rules,omitempty"`
	Skills         []BotSpecSkill         `json:"skills"`
	Routines       []BotSpecRoutine       `json:"routines"`
	Plugins        []any                  `json:"plugins"`
	Memories       []string               `json:"memories"`
	Chats          []BotSharedChatSession `json:"vcoder_chats,omitempty"`
}

func (s *SQLStore) ExportBotSpec(ctx context.Context, caller auth.Principal, botID string, includeMemories bool) (BotSpecPackage, error) {
	b, err := s.GetBot(ctx, caller, botID)
	if err != nil {
		return BotSpecPackage{}, err
	}
	desc := strings.Split(strings.TrimSpace(b.Instructions), "\n")[0]
	if len(desc) > 160 {
		desc = desc[:160]
	}
	pkg := BotSpecPackage{
		Format:         BotSpecFormatGrok1,
		Name:           b.Name,
		Avatar:         b.Avatar,
		Role:           b.Role,
		Description:    desc,
		Instructions:   b.Instructions,
		GettingStarted: strings.TrimSpace(b.FirstSkill),
		ToolsAllowlist: nonNilStrings(b.ToolsAllowlist),
		RequireRules:   nonNilStrings(b.RequireRules),
		AllowRules:     nonNilStrings(b.AllowRules),
		Skills:         []BotSpecSkill{},
		Routines:       []BotSpecRoutine{},
		Plugins:        []any{},
		Memories:       []string{},
	}

	if scheds, serr := s.ListSchedules(ctx, caller, botID); serr == nil {
		for _, sc := range scheds {
			if sc.CronExpr == "" && sc.IntervalMinutes <= 0 {
				continue // skip ephemeral one-shot timestamps
			}
			pkg.Routines = append(pkg.Routines, BotSpecRoutine{
				Name:            sc.Name,
				CronExpr:        sc.CronExpr,
				IntervalMinutes: sc.IntervalMinutes,
				Prompt:          sc.Prompt,
			})
		}
	}

	if visSkills, kerr := s.ListVisibleSkills(ctx, caller, botID, true); kerr == nil {
		for _, sk := range visSkills {
			if sk.Scope == SkillScopeUser && sk.UsedByBot {
				pkg.Skills = append(pkg.Skills, BotSpecSkill{
					Name:        sk.Name,
					Description: sk.Description,
					Body:        sk.Body,
				})
			}
		}
	}

	if includeMemories {
		if mems, merr := s.ListBotMemories(ctx, caller, botID); merr == nil {
			for _, m := range mems {
				pkg.Memories = append(pkg.Memories, m.Content)
			}
		}
	}
	return pkg, nil
}

func ParseBotSpecPackage(raw []byte) (BotSpecPackage, error) {
	if len(raw) > MaxBotSpecBytes+MaxSharedChatsBytes {
		return BotSpecPackage{}, ErrBotSpecTooLarge
	}
	var pkg BotSpecPackage
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return BotSpecPackage{}, fmt.Errorf("invalid BotSpec JSON: %w", err)
	}
	if len(pkg.Chats) > 0 {
		pkg.Chats = CleanSharedChats(pkg.Chats)
		chatsRaw, _ := json.Marshal(pkg.Chats)
		if len(chatsRaw) > MaxSharedChatsBytes {
			return BotSpecPackage{}, fmt.Errorf("shared chat transcript exceeds %dMB limit", MaxSharedChatsBytes>>20)
		}
		noChats := pkg
		noChats.Chats = nil
		if coreRaw, merr := json.Marshal(noChats); merr == nil && len(coreRaw) > MaxBotSpecBytes {
			return BotSpecPackage{}, ErrBotSpecTooLarge
		}
	} else if len(raw) > MaxBotSpecBytes {
		return BotSpecPackage{}, ErrBotSpecTooLarge
	}
	if strings.TrimSpace(pkg.GettingStarted) == "" {
		var alias struct {
			FirstSkill string `json:"first_skill"`
		}
		if json.Unmarshal(raw, &alias) == nil && strings.TrimSpace(alias.FirstSkill) != "" {
			pkg.GettingStarted = strings.TrimSpace(alias.FirstSkill)
		}
	}
	pkg.GettingStarted = strings.TrimSpace(pkg.GettingStarted)
	pkg.Name = strings.TrimSpace(pkg.Name)
	if err := ValidateBotName(pkg.Name); err != nil {
		return BotSpecPackage{}, err
	}
	if pkg.Format == "" {
		pkg.Format = BotSpecFormatGrok1
	}
	if pkg.Avatar == "" {
		pkg.Avatar = "🤖"
	}
	if pkg.Role == "" {
		pkg.Role = "general"
	}
	return pkg, nil
}
