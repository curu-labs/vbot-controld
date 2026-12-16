package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/storage/jobs"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const (
	DefaultAutoTidyDelay = 45 * time.Second
	MaxTidyTranscriptLen = 14_000
	MaxTidyMessageClip   = 1_200
	MaxTidyActions       = 8
	MaxTidyContentRunes  = 240
)

const PrivateTidySystemPrompt = `你是后台记忆整理员，负责在对话空闲时为这位 AI 同事维护「个人长期记忆」。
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

// --- Background 45s Debounced Auto-Tidy (`VBOT-3`) ---

// SetAutoTidy enables or disables post-chat automatic memory consolidation and sets the debounce delay
// (defaults to enabled with 45s delay in production; tests can set e.g. 20ms).
func (cp *ControlPlane) SetAutoTidy(enabled bool, delay time.Duration) {
	if delay <= 0 {
		if prev := cp.autoTidy.Load(); prev != nil && prev.delay > 0 {
			delay = prev.delay
		}
	}
	cp.autoTidy.Store(&autoTidySetting{
		enabled: enabled,
		delay:   delay,
	})
}

func (cp *ControlPlane) autoTidyConfig() (bool, time.Duration) {
	cfg := cp.autoTidy.Load()
	if cfg == nil {
		return true, DefaultAutoTidyDelay
	}
	delay := cfg.delay
	if delay <= 0 {
		delay = DefaultAutoTidyDelay
	}
	return cfg.enabled, delay
}

func (cp *ControlPlane) jobQueue() jobs.Queue {
	gdb, _ := cp.GORMDatabase()
	return jobs.Queue{GDB: gdb}
}

func (cp *ControlPlane) schedulePrivateAutoTidy(ctx context.Context, sessionID string) {
	on, delay := cp.autoTidyConfig()
	if !on || cp.Agent == nil || sessionID == "" {
		return
	}
	if err := cp.jobQueue().Schedule(ctx, jobs.Memory, sessionID, uuid.NewString(), time.Now().Add(delay), false); err != nil {
		slog.ErrorContext(ctx, "memory-tidy enqueue failed", "session_id", sessionID, "error", err)
	}
}

// Keep slow memory calls off the scheduling loop. The pool limits local work,
// while SQL leases also cover manual requests, other pods and restarts.
func (cp *ControlPlane) RunMemoryJobs(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if on, _ := cp.autoTidyConfig(); on {
			targets, err := cp.jobQueue().Due(ctx, jobs.Memory, time.Now(), 16)
			if err != nil && ctx.Err() == nil {
				slog.ErrorContext(ctx, "memory-tidy find jobs failed", "error", err)
			}
			var workers sync.WaitGroup
			for i := 0; i < min(4, len(targets)); i++ {
				workers.Go(func() {
					for k := i; k < len(targets) && ctx.Err() == nil; k += 4 {
						if _, err := cp.runTidy(ctx, targets[k]); err != nil && ctx.Err() == nil {
							slog.ErrorContext(ctx, "memory-tidy run failed", "session_id", targets[k], "error", err)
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

func (cp *ControlPlane) runTidy(ctx context.Context, sid string) (_ int, retErr error) {
	ctx = telemetry.WithAttrs(ctx, telemetry.SessionID(sid))
	ctx, span := telemetry.Tracer("control/service").Start(ctx, "job.memory_tidy",
		trace.WithNewRoot(),
		trace.WithAttributes(attribute.String("session_id", sid)),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	q := cp.jobQueue()
	j, ok, err := q.Claim(ctx, jobs.Memory, sid, time.Now())
	if !ok || err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, jobs.Timeout)
	defer cancel()
	n, err := cp.tidySession(ctx, sid)
	span.SetAttributes(attribute.Int("actions_applied", n))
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
	st := cp.Bots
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
		SystemPrompt: PrivateTidySystemPrompt,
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
