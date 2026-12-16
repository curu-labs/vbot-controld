package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/transport/middleware"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

const (
	exportToolMaxRunes = 4000
	exportArgsMaxRunes = 2000
)

var (
	ErrSessionExportNotFound = errors.New("会话不存在")
	exportTZ                 = time.FixedZone("CST", 8*3600)
	highEntropyTokenRedactRe = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{14,}|xox[baprs]-[A-Za-z0-9-]{14,})\b`)
)

// BuildSessionMarkdownExport renders a session's transcript into Markdown.
// Strictly enforces (OrgID, UserID) session ownership: attempting to export another user's session returns ErrSessionExportNotFound (HTTP 404).
func (cp *ControlPlane) BuildSessionMarkdownExport(ctx context.Context, caller tenant.Principal, sessionID string, now time.Time) (string, string, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" || cp.Agent == nil {
		return "", "", ErrSessionExportNotFound
	}
	if _, err := cp.authorizedSession(ctx, caller, sid); err != nil {
		return "", "", ErrSessionExportNotFound
	}

	botName := "对话"
	if bots := cp.Bots; bots != nil {
		if b, ok, berr := bots.GetBotBySession(ctx, sid); berr == nil && ok && strings.TrimSpace(b.Name) != "" {
			botName = strings.TrimSpace(b.Name)
		}
	}
	msgs, err := cp.Agent.Store().ListMessages(ctx, sid, agent.SenderUser, "", 0, 5000)
	if err != nil {
		return "", "", err
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "# 与 %s 的聊天记录\n\n", botName)
	fmt.Fprintf(&sb, "- 会话 ID：`%s`\n- 导出时间：%s\n\n---\n\n", sid, now.In(exportTZ).Format("2006-01-02 15:04:05"))
	for _, m := range msgs {
		who := "用户"
		if m.Direction == "out" {
			who = botName
		}
		fmt.Fprintf(&sb, "## %s · %s\n\n%s\n\n", who, time.UnixMilli(m.CreatedAtMs).In(exportTZ).Format("01-02 15:04"), strings.TrimSpace(m.Text))
	}

	filename := fmt.Sprintf("%s-%s.md", safeExportFileName(botName), now.In(exportTZ).Format("20060102-1504"))
	return filename, sb.String(), nil
}

func (cp *ControlPlane) serveSessionExportHTTP(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	sid, _ := url.PathUnescape(strings.TrimSpace(c.Param("id")))
	if sid == "" {
		response.AbortPlainError(c, http.StatusNotFound, "404 page not found")
		return
	}
	filename, md, err := cp.BuildSessionMarkdownExport(c.Request.Context(), caller, sid, time.Now())
	if err != nil {
		if errors.Is(err, ErrSessionExportNotFound) {
			response.AbortPlainError(c, http.StatusNotFound, "会话不存在")
			return
		}
		response.AbortPlainError(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.Header("Content-Disposition", "attachment; filename=\"chat.md\"; filename*=UTF-8''"+url.PathEscape(filename))
	c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(md))
}

func (cp *ControlPlane) collectRedactedBotChats(ctx context.Context, caller tenant.Principal, botID string, selectedIDs []string) ([]bot.BotSharedChatSession, error) {
	bots := cp.Bots
	if bots == nil || cp.Agent == nil {
		return nil, bot.ErrBotNotFound
	}
	b, err := bots.GetBot(ctx, caller, botID)
	if err != nil {
		return nil, err
	}
	meta, err := cp.authorizedSession(ctx, caller, b.SessionID)
	if err != nil {
		return []bot.BotSharedChatSession{}, nil
	}
	chat, err := cp.Agent.Store().ListMessages(ctx, b.SessionID, agent.SenderUser, "", 0, 5000)
	if err != nil {
		return nil, err
	}

	var userAPIKey string
	if ms := cp.Models; ms != nil {
		if _, plainKey, hasKey, kerr := ms.ResolveUserLLMSecret(ctx, caller); kerr == nil && hasKey {
			userAPIKey = strings.TrimSpace(plainKey)
		}
	}
	redactText := func(raw string) string {
		s := raw
		if userAPIKey != "" && len(userAPIKey) >= 6 {
			s = strings.ReplaceAll(s, userAPIKey, "[REDACTED]")
		}
		return highEntropyTokenRedactRe.ReplaceAllString(s, "[REDACTED]")
	}

	var filterSet map[string]bool
	if len(selectedIDs) > 0 {
		filterSet = make(map[string]bool, len(selectedIDs))
		for _, id := range selectedIDs {
			if trimmed := strings.TrimSpace(id); trimmed != "" {
				filterSet[trimmed] = true
			}
		}
	}

	var msgs []bot.BotSharedChatMsg
	for _, m := range chat {
		if filterSet != nil && !filterSet[m.ID] {
			continue
		}
		text := strings.TrimSpace(m.Text)
		if text == "" {
			continue
		}
		role := "user"
		if m.Direction == "out" {
			role = "assistant"
		}
		msgs = append(msgs, bot.BotSharedChatMsg{ID: m.ID, Role: role, Content: redactText(text)})
	}
	if len(msgs) == 0 {
		return []bot.BotSharedChatSession{}, nil
	}
	return []bot.BotSharedChatSession{{
		ID:          b.SessionID,
		Title:       fmt.Sprintf("与 %s 的对话", b.Name),
		CreatedAtMs: meta.CreatedAtMs,
		Messages:    msgs,
	}}, nil
}

func (cp *ControlPlane) handleBotChatsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	sessions, err := cp.collectRedactedBotChats(ctx, caller, botID, nil)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

func prettyExportJSON(s string) string {
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		return escapeExportFence(s)
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return escapeExportFence(s)
	}
	return escapeExportFence(string(out))
}

func escapeExportFence(s string) string {
	return strings.ReplaceAll(s, "```", "ˋˋˋ")
}

func clipExportRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + fmt.Sprintf("\n…（已截断，原长 %d 字）", len(r))
	}
	return s
}

func safeExportFileName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "chat"
	}
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(`\/:*?"<>|`, r) || r < 32 {
			return '_'
		}
		return r
	}, s)
}
