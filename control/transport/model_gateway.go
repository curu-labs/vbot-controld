package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
)

// One provider and one immutable routing decision per employee step. A BYOK
// failure must never send the user's prompt to a different gateway.
type modelGateway struct {
	provider  llm.Provider
	models    map[llm.Purpose]llm.Model
	usage     *bot.SQLStore
	sessionID string
}

func (cp *ControlPlane) gateway(ctx context.Context, s agent.Session) (*modelGateway, error) {
	store := cp.ensureBotStore()
	if store == nil {
		return nil, errors.New("usage ledger unavailable")
	}
	g := &modelGateway{provider: cp.Provider, models: map[llm.Purpose]llm.Model{}, usage: store, sessionID: s.SessionID}
	catalog, main := cp.effectiveCatalog()
	if apps := cp.ensureAppStore(); apps != nil {
		provider, cfg, err := apps.BuildUserLLMProvider(ctx, s.Principal())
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

func (g *modelGateway) StreamTurn(ctx context.Context, req llm.StreamRequest, cb llm.StreamCallbacks) (llm.StreamResult, error) {
	m, ok := g.models[req.Purpose]
	if !ok {
		return llm.StreamResult{}, fmt.Errorf("unknown model purpose %q", req.Purpose)
	}
	if err := budgetRequest(&req, m); err != nil {
		return llm.StreamResult{}, err
	}
	res, err := g.provider.StreamTurn(ctx, req, cb)
	if err != nil && res.Usage == (llm.Usage{}) {
		return res, err
	}
	// A cancelled stream may already have consumed billable tokens. Do not
	// replay a completed provider call when recording the ledger fails.
	logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	u := res.Usage
	if e := g.usage.RecordSessionCallUsage(logCtx, bot.RecordUsageCallInput{
		SessionID: g.sessionID, Purpose: req.Purpose, Model: req.Model, InputTokens: u.InputTokens, CacheReadTokens: u.CacheReadTokens, OutputTokens: u.OutputTokens,
	}); e != nil {
		return res, fmt.Errorf("record model usage: %v", e)
	}
	return res, err
}
