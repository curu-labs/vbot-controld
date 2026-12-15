// Package models manages per-user BYOK LLM gateway configurations, Vault-encrypted API keys,
// model endpoint probing, and per-turn llm.Provider construction.
package models

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type UserLLMConfig struct {
	ContextWindow int    `json:"context_window"`
	OrgID         string `json:"org_id"`
	UserID        string `json:"user_id"`
	ProviderKind  string `json:"provider_kind"` // "anthropic" | "openai"
	BaseURL       string `json:"base_url"`
	HasAPIKey     bool   `json:"has_api_key"`
	KeyMask       string `json:"key_mask,omitempty"`
	DefaultModel  string `json:"default_model"`
	Enabled       bool   `json:"enabled"`
	UpdatedAtMs   int64  `json:"updated_at_ms"`
	apiKeyCipher  string
}

type SaveUserLLMInput struct {
	ContextWindow *int    `json:"context_window,omitempty"`
	ProviderKind  string  `json:"provider_kind"`
	BaseURL       string  `json:"base_url"`
	APIKey        *string `json:"api_key,omitempty"`
	DefaultModel  string  `json:"default_model"`
	Enabled       *bool   `json:"enabled,omitempty"`
}

// Store persists per-user encrypted BYOK LLM configurations via GORM and constructs SSRF-safe providers.
type Store struct {
	gdb          *gorm.DB
	vault        *vault.Vault
	allowPrivate bool
	httpClient   *http.Client
}

func NewStore(gdb *gorm.DB, v *vault.Vault, allowPrivate bool) (*Store, error) {
	if gdb == nil {
		return nil, errors.New("models store requires non-nil *gorm.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	return &Store{
		gdb:          gdb,
		vault:        v,
		allowPrivate: allowPrivate,
		httpClient:   ssrf.NewSafeHTTPClient(45*time.Second, allowPrivate),
	}, nil
}

func (s *Store) GetUserLLMConfig(ctx context.Context, caller tenant.Principal) (UserLLMConfig, error) {
	var rec controldb.UserLLMConfigRecord
	err := s.gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return UserLLMConfig{
			OrgID:        caller.OrgID,
			UserID:       caller.UserID,
			ProviderKind: "anthropic",
			Enabled:      false,
		}, nil
	}
	if err != nil {
		return UserLLMConfig{}, err
	}
	return UserLLMConfig{
		ContextWindow: rec.ContextWindow,
		OrgID:         rec.OrgID,
		UserID:        rec.UserID,
		ProviderKind:  rec.ProviderKind,
		BaseURL:       rec.BaseURL,
		HasAPIKey:     rec.APIKeyCipher != "",
		KeyMask:       rec.KeyMask,
		DefaultModel:  rec.DefaultModel,
		Enabled:       rec.Enabled != 0,
		UpdatedAtMs:   rec.UpdatedAtMs,
		apiKeyCipher:  rec.APIKeyCipher,
	}, nil
}

func (s *Store) SaveUserLLMConfig(ctx context.Context, caller tenant.Principal, in SaveUserLLMInput) (UserLLMConfig, error) {
	cur, err := s.GetUserLLMConfig(ctx, caller)
	if err != nil {
		return UserLLMConfig{}, err
	}
	if in.ContextWindow != nil {
		if *in.ContextWindow < 0 || *in.ContextWindow > 2147483647 {
			return UserLLMConfig{}, errors.New("invalid context_window")
		}
		cur.ContextWindow = *in.ContextWindow
	}
	kind := strings.ToLower(strings.TrimSpace(in.ProviderKind))
	if kind != "openai" && kind != "anthropic" {
		kind = "anthropic"
	}
	baseURL := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if baseURL != "" {
		if _, err := ssrf.ValidateExternalEndpoint(baseURL, s.allowPrivate); err != nil {
			return UserLLMConfig{}, err
		}
	}
	cipher := cur.apiKeyCipher
	mask := cur.KeyMask
	if in.APIKey != nil {
		rawKey := strings.TrimSpace(*in.APIKey)
		if rawKey == "" {
			cipher = ""
			mask = ""
		} else {
			enc, err := s.vault.Encrypt(rawKey)
			if err != nil {
				return UserLLMConfig{}, err
			}
			cipher = enc
			mask = vault.MaskSecret(rawKey)
		}
	}
	enabled := cur.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	} else if in.APIKey != nil && cipher != "" {
		enabled = true
	}
	enInt := 0
	if enabled {
		enInt = 1
	}
	rec := controldb.UserLLMConfigRecord{
		OrgID:         caller.OrgID,
		UserID:        caller.UserID,
		ProviderKind:  kind,
		BaseURL:       baseURL,
		APIKeyCipher:  cipher,
		KeyMask:       mask,
		DefaultModel:  strings.TrimSpace(in.DefaultModel),
		Enabled:       enInt,
		ContextWindow: cur.ContextWindow,
		UpdatedAtMs:   time.Now().UnixMilli(),
	}
	err = s.gdb.WithContext(ctx).
		Select("*").
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
			DoUpdates: clause.Assignments(map[string]any{
				"provider_kind":  kind,
				"base_url":       baseURL,
				"api_key_cipher": cipher,
				"key_mask":       mask,
				"default_model":  strings.TrimSpace(in.DefaultModel),
				"context_window": cur.ContextWindow,
				"enabled":        enInt,
				"updated_at_ms":  rec.UpdatedAtMs,
			}),
		}).
		Create(&rec).Error
	if err != nil {
		return UserLLMConfig{}, err
	}
	return s.GetUserLLMConfig(ctx, caller)
}

func (s *Store) BuildUserLLMProvider(ctx context.Context, caller tenant.Principal) (llm.Provider, UserLLMConfig, error) {
	cfg, apiKey, ok, err := s.ResolveUserLLMSecret(ctx, caller)
	if err != nil || !ok {
		return nil, cfg, err
	}
	if cfg.ProviderKind == "openai" {
		base := cfg.BaseURL
		if base == "" {
			base = "https://api.openai.com"
		}
		p := llm.NewOpenAI(base, apiKey)
		p.Client = s.httpClient
		return p, cfg, nil
	}
	base := cfg.BaseURL
	if base == "" {
		base = "https://api.anthropic.com"
	}
	p := llm.NewAnthropic(base, apiKey)
	p.Client = s.httpClient
	return p, cfg, nil
}

func (s *Store) ResolveUserLLMSecret(ctx context.Context, caller tenant.Principal) (UserLLMConfig, string, bool, error) {
	cfg, err := s.GetUserLLMConfig(ctx, caller)
	if err != nil {
		return UserLLMConfig{}, "", false, err
	}
	if !cfg.Enabled || cfg.apiKeyCipher == "" {
		return cfg, "", false, nil
	}
	apiKey, err := s.vault.Decrypt(cfg.apiKeyCipher)
	if err != nil {
		return cfg, "", false, err
	}
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return cfg, "", false, nil
	}
	return cfg, apiKey, true, nil
}

func (s *Store) ProbeLLMModels(ctx context.Context, caller tenant.Principal, providerKind, baseURL, rawAPIKey string) ([]string, error) {
	kind := strings.ToLower(strings.TrimSpace(providerKind))
	if kind == "" {
		kind = "openai"
	}
	apiKey := strings.TrimSpace(rawAPIKey)
	if apiKey == "" {
		if cur, err := s.GetUserLLMConfig(ctx, caller); err == nil && cur.apiKeyCipher != "" {
			apiKey, _ = s.vault.Decrypt(cur.apiKeyCipher)
			if baseURL == "" {
				baseURL = cur.BaseURL
			}
		}
	}
	if apiKey == "" {
		return nil, errors.New("请先填写或保存 API Key 后再探测模型列表")
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		if kind == "anthropic" {
			base = "https://api.anthropic.com"
		} else {
			base = "https://api.openai.com"
		}
	}
	if _, err := ssrf.ValidateExternalEndpoint(base, s.allowPrivate); err != nil {
		return nil, err
	}
	modelsURL := base
	if !strings.HasSuffix(modelsURL, "/v1/models") && !strings.HasSuffix(modelsURL, "/models") {
		if strings.HasSuffix(modelsURL, "/v1") {
			modelsURL += "/models"
		} else {
			modelsURL += "/v1/models"
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, modelsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if kind == "anthropic" {
		req.Header.Set("x-api-key", apiKey)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("模型列表探测失败 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var parsed struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(parsed.Data))
	for _, m := range parsed.Data {
		if strings.TrimSpace(m.ID) != "" {
			out = append(out, strings.TrimSpace(m.ID))
		}
	}
	return out, nil
}
