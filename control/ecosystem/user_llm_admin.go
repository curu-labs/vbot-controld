package ecosystem

// User-level BYOK Custom LLM Configuration + Model Probing + Tenant Admin Controls (`bot-lite` `users.go` & `0004-admin` parity):
// - Encrypts user's personal LLM API key at rest via AES-256-GCM `Vault`
// - Probes `/v1/models` (OpenAI-compatible or Anthropic) to validate connectivity & list models
// - Constructs an isolated `llm.Provider` per Turn when BYOK is enabled for `(org_id, user_id)`
// - Tracks platform admin user controls (`disabled`, `is_admin`)

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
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

type AdminUserSummary struct {
	OrgID            string `json:"org_id"`
	UserID           string `json:"user_id"`
	BotCount         int    `json:"bot_count"`
	SessionCount     int    `json:"session_count"`
	Disabled         bool   `json:"disabled"`
	IsAdmin          bool   `json:"is_admin"`
	HasBYOK          bool   `json:"has_byok"`
	HasLocalPassword bool   `json:"has_local_password,omitempty"`
	DefaultModel     string `json:"default_model,omitempty"`
	UpdatedAtMs      int64  `json:"updated_at_ms"`
}

func (s *AppStore) GetUserLLMConfig(ctx context.Context, caller tenant.Principal) (UserLLMConfig, error) {
	var cfg UserLLMConfig
	var enInt int
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT org_id, user_id, provider_kind, base_url, api_key_cipher, key_mask, default_model, enabled, updated_at_ms,context_window
			FROM user_llm_configs WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(
		&cfg.OrgID, &cfg.UserID, &cfg.ProviderKind, &cfg.BaseURL,
		&cfg.apiKeyCipher, &cfg.KeyMask, &cfg.DefaultModel, &enInt, &cfg.UpdatedAtMs, &cfg.ContextWindow,
	)
	if errors.Is(err, sql.ErrNoRows) {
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
	cfg.HasAPIKey = cfg.apiKeyCipher != ""
	cfg.Enabled = enInt != 0
	return cfg, nil
}

func (s *AppStore) SaveUserLLMConfig(ctx context.Context, caller tenant.Principal, in SaveUserLLMInput) (UserLLMConfig, error) {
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
	nowMs := time.Now().UnixMilli()
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO user_llm_configs (org_id, user_id, provider_kind, base_url, api_key_cipher, key_mask, default_model, enabled, updated_at_ms,context_window)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,?)
			ON CONFLICT (org_id, user_id) DO UPDATE SET
				provider_kind = EXCLUDED.provider_kind,
				base_url = EXCLUDED.base_url,
				api_key_cipher = EXCLUDED.api_key_cipher,
				key_mask = EXCLUDED.key_mask,
				default_model = EXCLUDED.default_model,
 context_window=EXCLUDED.context_window,
				enabled = EXCLUDED.enabled,
				updated_at_ms = EXCLUDED.updated_at_ms`),
		caller.OrgID, caller.UserID, kind, baseURL, cipher, mask, strings.TrimSpace(in.DefaultModel), enInt, nowMs, cur.ContextWindow,
	)
	if err != nil {
		return UserLLMConfig{}, err
	}
	return s.GetUserLLMConfig(ctx, caller)
}

func (s *AppStore) BuildUserLLMProvider(ctx context.Context, caller tenant.Principal) (llm.Provider, UserLLMConfig, error) {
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

func (s *AppStore) ResolveUserLLMSecret(ctx context.Context, caller tenant.Principal) (UserLLMConfig, string, bool, error) {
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

func (s *AppStore) ProbeLLMModels(ctx context.Context, caller tenant.Principal, providerKind, baseURL, rawAPIKey string) ([]string, error) {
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
	models := make([]string, 0, len(parsed.Data))
	for _, m := range parsed.Data {
		if strings.TrimSpace(m.ID) != "" {
			models = append(models, strings.TrimSpace(m.ID))
		}
	}
	return models, nil
}

// --- Platform Admin User Controls (`0004-admin` parity) ---

func (s *AppStore) IsUserDisabled(ctx context.Context, caller tenant.Principal) bool {
	var dis int
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT disabled FROM user_admin_controls WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(&dis)
	return err == nil && dis != 0
}

func (s *AppStore) IsUserAdmin(ctx context.Context, caller tenant.Principal) bool {
	var adm int
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT is_admin FROM user_admin_controls WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(&adm)
	return err == nil && adm != 0
}

func (s *AppStore) SetUserAdminControl(ctx context.Context, orgID, userID string, disabled, isAdmin *bool) error {
	var curDis, curAdm int
	_ = s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT disabled, is_admin FROM user_admin_controls WHERE org_id = ? AND user_id = ?`),
		orgID, userID,
	).Scan(&curDis, &curAdm)
	if disabled != nil {
		if *disabled {
			curDis = 1
		} else {
			curDis = 0
		}
	}
	if isAdmin != nil {
		if *isAdmin {
			curAdm = 1
		} else {
			curAdm = 0
		}
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO user_admin_controls (org_id, user_id, disabled, is_admin, updated_at_ms)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (org_id, user_id) DO UPDATE SET
				disabled = EXCLUDED.disabled,
				is_admin = EXCLUDED.is_admin,
				updated_at_ms = EXCLUDED.updated_at_ms`),
		orgID, userID, curDis, curAdm, time.Now().UnixMilli(),
	)
	return err
}

func (s *AppStore) ListTenantUsersAdmin(ctx context.Context) ([]AdminUserSummary, error) {
	// Union all known tenant users across bots, sessions, BYOK configs, admin controls, and local accounts
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT u.org_id, u.user_id,
			COALESCE((SELECT COUNT(*) FROM bots b WHERE b.org_id = u.org_id AND b.user_id = u.user_id), 0) AS bot_count,
			COALESCE((SELECT COUNT(*) FROM agent_sessions se WHERE se.org_id = u.org_id AND se.user_id = u.user_id), 0) AS session_count,
			COALESCE(ac.disabled, 0),
			COALESCE(ac.is_admin, 0),
			CASE WHEN lc.api_key_cipher IS NOT NULL AND lc.api_key_cipher <> '' AND lc.enabled <> 0 THEN 1 ELSE 0 END,
			CASE WHEN la.pass_hash IS NOT NULL AND la.pass_hash <> '' THEN 1 ELSE 0 END,
			COALESCE(lc.default_model, ''),
			GREATEST_TS
		FROM (
			SELECT org_id, user_id, MAX(updated_at_ms) AS GREATEST_TS FROM (
				SELECT org_id, user_id, updated_at_ms FROM bots
				UNION ALL
				SELECT org_id, user_id, updated_at_ms FROM agent_sessions
				UNION ALL
				SELECT org_id, user_id, updated_at_ms FROM user_llm_configs
				UNION ALL
				SELECT org_id, user_id, updated_at_ms FROM user_admin_controls
				UNION ALL
				SELECT org_id, username AS user_id, updated_at_ms FROM local_accounts
			) combined GROUP BY org_id, user_id
		) u
		LEFT JOIN user_admin_controls ac ON ac.org_id = u.org_id AND ac.user_id = u.user_id
		LEFT JOIN user_llm_configs lc ON lc.org_id = u.org_id AND lc.user_id = u.user_id
		LEFT JOIN local_accounts la ON la.org_id = u.org_id AND la.username_lower = LOWER(u.user_id)
		ORDER BY u.GREATEST_TS DESC`),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []AdminUserSummary{}
	for rows.Next() {
		var item AdminUserSummary
		var disInt, admInt, byokInt, localPassInt int
		if err := rows.Scan(
			&item.OrgID, &item.UserID, &item.BotCount, &item.SessionCount,
			&disInt, &admInt, &byokInt, &localPassInt, &item.DefaultModel, &item.UpdatedAtMs,
		); err != nil {
			return nil, err
		}
		item.Disabled = disInt != 0
		item.IsAdmin = admInt != 0
		item.HasBYOK = byokInt != 0
		item.HasLocalPassword = localPassInt != 0
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *AppStore) DeleteTenantUserData(ctx context.Context, orgID, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		`DELETE FROM bot_app_grants WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM app_connections WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM user_llm_configs WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM user_admin_controls WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM cursor_sessions WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM cursor_pending_logins WHERE org_id = ? AND user_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, s.rebind(q), orgID, userID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM local_accounts WHERE org_id = ? AND username_lower = LOWER(?)`), orgID, userID); err != nil {
		return err
	}
	return tx.Commit()
}
