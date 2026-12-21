package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/storage/quota"
	"github.com/curu-labs/vbot-controld/tenant"
	"gorm.io/gorm"
)

// One provider and one immutable routing decision per employee step. A BYOK
// failure must never send the user's prompt to a different gateway.
type ModelGateway struct {
	provider  llm.Provider
	models    map[llm.Purpose]llm.Model
	usage     *bot.SQLStore
	sessionID string
	gdb       *gorm.DB
	limits    quota.Limits
	owner     tenant.Principal
}

func (g *ModelGateway) ModelFor(purpose llm.Purpose) llm.Model {
	return g.models[purpose]
}

func (cp *ControlPlane) Gateway(ctx context.Context, s agent.Session) (*ModelGateway, error) {
	return cp.gateway(ctx, s)
}

func (cp *ControlPlane) gateway(ctx context.Context, s agent.Session) (*ModelGateway, error) {
	store := cp.Bots
	if store == nil {
		return nil, errors.New("usage ledger unavailable")
	}
	gdb, _ := cp.GORMDatabase()
	g := &ModelGateway{provider: cp.Provider, models: map[llm.Purpose]llm.Model{}, usage: store, sessionID: s.SessionID, gdb: gdb, limits: cp.EffectiveTokenLimits(), owner: s.Principal()}
	catalog, main := cp.effectiveCatalog()
	if ms := cp.Models; ms != nil {
		provider, cfg, err := ms.BuildUserLLMProvider(ctx, s.Principal())
		if err != nil {
			return nil, fmt.Errorf("read gateway configuration: %w", err)
		}
		id := strings.TrimSpace(cfg.DefaultModel)
		if cfg.Enabled && provider == nil {
			return nil, errors.New("请配置个人网关密钥")
		}
		if provider != nil {
			if id == "" {
				return nil, errors.New("请在个人网关设置中指定模型")
			}
			g.provider = provider
			for _, p := range []llm.Purpose{llm.PurposeMain, llm.PurposeCompact, llm.PurposeMemory} {
				g.models[p] = llm.Model{ID: id, ContextWindow: cfg.ContextWindow}
			}
			return g, nil
		}
		// Preserve a valid account-level platform preference on older accounts.
		if m, ok := catalog.Lookup(id); ok {
			main = m.ID
		}
	}
	if g.provider == nil {
		return nil, errors.New("no model provider configured")
	}
	for purpose, id := range map[llm.Purpose]string{llm.PurposeMain: main, llm.PurposeCompact: cp.CompactModel, llm.PurposeMemory: cp.MemoryModel} {
		if id == "" {
			id = main
		}
		m, ok := catalog.Lookup(id)
		if !ok {
			if id != main {
				return nil, fmt.Errorf("unknown %s model %q", purpose, id)
			}
			m = llm.Model{ID: main}
		}
		g.models[purpose] = m
	}
	return g, nil
}

// budgetRequest uses the same bytes/3 estimate as the sliding window. Leave
// room for system text, tool schemas and messages before allocating output.
func budgetRequest(req *llm.StreamRequest, m llm.Model) error {
	req.Model = m.ID
	if req.MaxTokens <= 0 {
		req.MaxTokens = llm.DefaultMaxTokens
		if req.Purpose == llm.PurposeMain && m.MaxOutputTokens > 0 {
			req.MaxTokens = m.MaxOutputTokens
		}
	}
	if m.MaxOutputTokens > 0 {
		req.MaxTokens = min(req.MaxTokens, m.MaxOutputTokens)
	}
	if m.ContextWindow > 0 {
		payload, err := json.Marshal([]any{req.SystemPrompt, req.Tools, req.Messages})
		if err != nil {
			return err
		}
		remaining := m.ContextWindow - (len(payload)+2)/3
		if remaining <= 0 {
			return fmt.Errorf("%s 请求超过模型上下文上限 %d", req.Purpose, m.ContextWindow)
		}
		req.MaxTokens = min(req.MaxTokens, remaining)
	}
	return nil
}

func (g *ModelGateway) StreamTurn(ctx context.Context, req llm.StreamRequest, cb llm.StreamCallbacks) (llm.StreamResult, error) {
	m, ok := g.models[req.Purpose]
	if !ok {
		return llm.StreamResult{}, fmt.Errorf("unknown model purpose %q", req.Purpose)
	}
	if err := budgetRequest(&req, m); err != nil {
		slog.WarnContext(ctx, "model request rejected by context budget", "purpose", req.Purpose, "model", m.ID, "error", err)
		return llm.StreamResult{}, err
	}
	if err := g.usage.CheckSessionDailyBudget(ctx, g.sessionID, time.Now()); err != nil {
		slog.WarnContext(ctx, "model request rejected by daily budget", "purpose", req.Purpose, "model", req.Model, "error", err)
		return llm.StreamResult{}, err
	}
	var reservation quota.Reservation
	if g.limits != (quota.Limits{}) {
		payload, err := json.Marshal([]any{req.SystemPrompt, req.Tools, req.Messages})
		if err != nil {
			return llm.StreamResult{}, err
		}
		reservation, req.MaxTokens, err = g.limits.Reserve(ctx, g.gdb, g.owner, time.Now(), (len(payload)+2)/3, req.MaxTokens)
		if err != nil {
			slog.WarnContext(ctx, "model request rejected by tpm quota", "purpose", req.Purpose, "model", req.Model, "error", err)
			return llm.StreamResult{}, err
		}
	}
	res, err := g.provider.StreamTurn(ctx, req, cb)
	// A cancelled stream may already have consumed billable tokens.
	logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	u := res.Usage
	if e := reservation.Settle(logCtx, u.InputTokens+u.OutputTokens); e != nil {
		slog.ErrorContext(logCtx, "model quota settlement failed", "error", e)
	}
	if err != nil && u == (llm.Usage{}) {
		return res, err
	}
	if e := g.usage.RecordSessionCallUsage(logCtx, bot.RecordUsageCallInput{
		SessionID: g.sessionID, Purpose: req.Purpose, Model: req.Model, InputTokens: u.InputTokens, CacheReadTokens: u.CacheReadTokens, OutputTokens: u.OutputTokens,
	}); e != nil {
		return res, fmt.Errorf("record model usage: %v", e)
	}
	return res, err
}
