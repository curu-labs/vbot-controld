package remotetask

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var engineSlugRE = regexp.MustCompile(`^[a-z0-9]+([_-][a-z0-9]+)*$`)

// FallbackConfig supplies optional boot-flag defaults for rolling upgrades when
// no engine has been explicitly registered in the database yet.
type FallbackConfig struct {
	Slug               string
	Title              string
	BaseURL            string
	ServiceTokenHeader string
	ServiceUserHeader  string
	ServiceToken       string
	WorkspacesPath     string
	WebhookURL         string
	WebhookSecret      string
	WebhookSigHeader   string
}

// Store manages DB-backed remote task engines with Vault-encrypted secrets and live hot-reload.
type Store struct {
	gdb          *gorm.DB
	vault        *vault.Vault
	authn        *auth.Authenticator
	allowPrivate bool

	mu         sync.RWMutex
	httpClient *http.Client
	fallback   FallbackConfig
	override   *Client // optional direct client injection for unit tests
}

func NewStore(gdb *gorm.DB, v *vault.Vault, authn *auth.Authenticator, allowPrivate bool) (*Store, error) {
	if gdb == nil {
		return nil, errors.New("remotetask store requires non-nil *gorm.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	return &Store{
		gdb:          gdb,
		vault:        v,
		authn:        authn,
		allowPrivate: allowPrivate,
		httpClient:   ssrf.NewSafeHTTPClient(30*time.Second, true),
	}, nil
}

func (s *Store) SetFallback(cfg FallbackConfig) {
	s.mu.Lock()
	s.fallback = cfg
	s.mu.Unlock()
}

func (s *Store) SetHTTPClient(hc *http.Client) {
	if s == nil || hc == nil {
		return
	}
	s.mu.Lock()
	s.httpClient = hc
	s.mu.Unlock()
}

func (s *Store) SetOverrideClient(cli *Client) {
	s.mu.Lock()
	s.override = cli
	s.mu.Unlock()
}

func (s *Store) SetAllowPrivate(allow bool) {
	s.mu.Lock()
	s.allowPrivate = allow
	s.mu.Unlock()
}

func normalizeSlug(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func fromDBEngine(r controldb.RemoteTaskEngineRecord) Engine {
	hdr := strings.TrimSpace(r.ServiceTokenHeader)
	if hdr == "" {
		hdr = DefaultServiceTokenHeader
	}
	wsPath := strings.TrimSpace(r.WorkspacesPath)
	if wsPath == "" {
		wsPath = DefaultWorkspacesPath
	}
	sigHdr := strings.TrimSpace(r.WebhookSigHeader)
	if sigHdr == "" {
		sigHdr = DefaultWebhookSigHeader
	}
	wsCap := strings.TrimSpace(r.WorkspaceCapability)
	if wsCap == "" {
		wsCap = DefaultWorkspaceCapability
	}
	chCap := strings.TrimSpace(r.CodeHostCapability)
	if chCap == "" {
		chCap = DefaultCodeHostCapability
	}
	return Engine{
		EngineID:            r.EngineID,
		Slug:                r.Slug,
		Title:               r.Title,
		BaseURL:             r.BaseURL,
		ServiceTokenHeader:  hdr,
		HasServiceToken:     r.ServiceTokenCipher != "",
		ServiceTokenMask:    r.ServiceTokenMask,
		WorkspacesPath:      wsPath,
		WebhookURL:          r.WebhookURL,
		HasWebhookSecret:    r.WebhookSecretCipher != "",
		WebhookSecretMask:   r.WebhookSecretMask,
		WebhookSigHeader:    sigHdr,
		WorkspaceCapability: wsCap,
		CodeHostCapability:  chCap,
		Enabled:             r.Enabled != 0,
		IsDefault:           r.IsDefault != 0,
		UpdatedAtMs:         r.UpdatedAtMs,
		serviceTokenCipher:  r.ServiceTokenCipher,
		webhookSecretCipher: r.WebhookSecretCipher,
	}
}

func (s *Store) ListEngines(ctx context.Context, includeDisabled bool) ([]Engine, error) {
	q := s.gdb.WithContext(ctx).Model(&controldb.RemoteTaskEngineRecord{})
	if !includeDisabled {
		q = q.Where("enabled = 1")
	}
	var rows []controldb.RemoteTaskEngineRecord
	if err := q.Order("is_default DESC, slug ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]Engine, len(rows))
	for i, r := range rows {
		out[i] = fromDBEngine(r)
	}
	return out, nil
}

func (s *Store) GetEngine(ctx context.Context, idOrSlug string) (Engine, error) {
	clean := normalizeSlug(idOrSlug)
	if clean == "" {
		return Engine{}, ErrEngineNotFound
	}
	var rec controldb.RemoteTaskEngineRecord
	err := s.gdb.WithContext(ctx).
		Where("LOWER(engine_id) = ? OR LOWER(slug) = ?", clean, clean).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Engine{}, ErrEngineNotFound
	}
	if err != nil {
		return Engine{}, err
	}
	return fromDBEngine(rec), nil
}

func (s *Store) SaveEngineAdmin(ctx context.Context, in SaveEngineInput) (Engine, error) {
	slug := normalizeSlug(in.Slug)
	if slug == "" || !engineSlugRE.MatchString(slug) {
		return Engine{}, errors.New("slug 必须是小写字母、数字、连字符或下划线")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if baseURL == "" {
		return Engine{}, errors.New("base_url 不能为空")
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Engine{}, errors.New("base_url 必须是合法的 http/https 地址")
	}

	var cur *Engine
	if existing, gerr := s.GetEngine(ctx, slug); gerr == nil {
		cur = &existing
	} else if strings.TrimSpace(in.EngineID) != "" {
		if existing, gerr := s.GetEngine(ctx, in.EngineID); gerr == nil {
			cur = &existing
		}
	}

	engineID := strings.TrimSpace(in.EngineID)
	if engineID == "" && cur != nil {
		engineID = cur.EngineID
	}
	if engineID == "" {
		engineID = "eng_" + slug
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		if cur != nil && cur.Title != "" {
			title = cur.Title
		} else {
			title = slug
		}
	}

	svcHeader := strings.TrimSpace(in.ServiceTokenHeader)
	if svcHeader == "" {
		if cur != nil && cur.ServiceTokenHeader != "" {
			svcHeader = cur.ServiceTokenHeader
		} else {
			svcHeader = DefaultServiceTokenHeader
		}
	}
	wsPath := strings.TrimSpace(in.WorkspacesPath)
	if wsPath == "" {
		if cur != nil && cur.WorkspacesPath != "" {
			wsPath = cur.WorkspacesPath
		} else {
			wsPath = DefaultWorkspacesPath
		}
	}
	if !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}

	sigHeader := strings.TrimSpace(in.WebhookSigHeader)
	if sigHeader == "" {
		if cur != nil && cur.WebhookSigHeader != "" {
			sigHeader = cur.WebhookSigHeader
		} else {
			sigHeader = DefaultWebhookSigHeader
		}
	}

	wsCap := strings.TrimSpace(in.WorkspaceCapability)
	if wsCap == "" {
		if cur != nil && cur.WorkspaceCapability != "" {
			wsCap = cur.WorkspaceCapability
		} else {
			wsCap = DefaultWorkspaceCapability
		}
	}
	chCap := strings.TrimSpace(in.CodeHostCapability)
	if chCap == "" {
		if cur != nil && cur.CodeHostCapability != "" {
			chCap = cur.CodeHostCapability
		} else {
			chCap = DefaultCodeHostCapability
		}
	}

	svcCipher, svcMask := "", ""
	if cur != nil {
		svcCipher = cur.serviceTokenCipher
		svcMask = cur.ServiceTokenMask
	}
	var rawSvcPlain string
	if in.ServiceToken != nil {
		rawSvcPlain = strings.TrimSpace(*in.ServiceToken)
		if rawSvcPlain == "" {
			svcCipher, svcMask = "", ""
		} else {
			enc, eerr := s.vault.Encrypt(rawSvcPlain)
			if eerr != nil {
				return Engine{}, eerr
			}
			svcCipher = enc
			svcMask = vault.MaskSecret(rawSvcPlain)
		}
	}

	webhookURL := strings.TrimSpace(in.WebhookURL)
	if webhookURL != "" {
		wu, werr := url.Parse(webhookURL)
		if werr != nil || wu.Hostname() == "" || wu.User != nil || (wu.Scheme != "http" && wu.Scheme != "https") || wu.RawQuery != "" || wu.Fragment != "" {
			return Engine{}, errors.New("webhook_url 必须是合法的绝对 http/https 地址（不含查询参数）")
		}
	}

	whCipher, whMask := "", ""
	if cur != nil {
		whCipher = cur.webhookSecretCipher
		whMask = cur.WebhookSecretMask
	}
	if in.WebhookSecret != nil {
		rawWH := strings.TrimSpace(*in.WebhookSecret)
		if rawWH == "" {
			whCipher, whMask = "", ""
		} else {
			if len(rawWH) < 32 {
				return Engine{}, errors.New("webhook_secret 长度不能少于 32 字节")
			}
			if rawSvcPlain != "" && rawWH == rawSvcPlain {
				return Engine{}, errors.New("webhook_secret 不能与 service_token 相同")
			}
			enc, eerr := s.vault.Encrypt(rawWH)
			if eerr != nil {
				return Engine{}, eerr
			}
			whCipher = enc
			whMask = vault.MaskSecret(rawWH)
		}
	}
	if (webhookURL != "" && whCipher == "") || (webhookURL == "" && whCipher != "") {
		return Engine{}, errors.New("webhook_url 与 webhook_secret 必须同时配置或同时留空")
	}

	enabled := 1
	if in.Enabled != nil && !*in.Enabled {
		enabled = 0
	} else if in.Enabled == nil && cur != nil && !cur.Enabled {
		enabled = 0
	}
	isDefault := 0
	if in.IsDefault != nil {
		if *in.IsDefault {
			isDefault = 1
		}
	} else if cur != nil && cur.IsDefault {
		isDefault = 1
	} else {
		var count int64
		_ = s.gdb.WithContext(ctx).Model(&controldb.RemoteTaskEngineRecord{}).Count(&count).Error
		if count == 0 {
			isDefault = 1
		}
	}

	nowMs := time.Now().UnixMilli()
	err = s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if isDefault == 1 {
			if err := tx.Model(&controldb.RemoteTaskEngineRecord{}).Where("slug <> ?", slug).Update("is_default", 0).Error; err != nil {
				return err
			}
		}
		row := map[string]any{
			"engine_id":             engineID,
			"slug":                  slug,
			"title":                 title,
			"base_url":              baseURL,
			"service_token_header":  svcHeader,
			"service_token_cipher":  svcCipher,
			"service_token_mask":    svcMask,
			"workspaces_path":       wsPath,
			"webhook_url":           webhookURL,
			"webhook_secret_cipher": whCipher,
			"webhook_secret_mask":   whMask,
			"webhook_sig_header":    sigHeader,
			"workspace_capability":  wsCap,
			"code_host_capability":  chCap,
			"enabled":               enabled,
			"is_default":            isDefault,
			"updated_at_ms":         nowMs,
		}
		return tx.Model(&controldb.RemoteTaskEngineRecord{}).Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "slug"}},
			DoUpdates: clause.Assignments(map[string]any{
				"title":                 row["title"],
				"base_url":              row["base_url"],
				"service_token_header":  row["service_token_header"],
				"service_token_cipher":  row["service_token_cipher"],
				"service_token_mask":    row["service_token_mask"],
				"workspaces_path":       row["workspaces_path"],
				"webhook_url":           row["webhook_url"],
				"webhook_secret_cipher": row["webhook_secret_cipher"],
				"webhook_secret_mask":   row["webhook_secret_mask"],
				"webhook_sig_header":    row["webhook_sig_header"],
				"workspace_capability":  row["workspace_capability"],
				"code_host_capability":  row["code_host_capability"],
				"enabled":               row["enabled"],
				"is_default":            row["is_default"],
				"updated_at_ms":         row["updated_at_ms"],
			}),
		}).Create(row).Error
	})
	if err != nil {
		return Engine{}, err
	}
	return s.GetEngine(ctx, slug)
}

func (s *Store) ToggleEngineAdmin(ctx context.Context, idOrSlug string, enabled bool) (Engine, error) {
	cur, err := s.GetEngine(ctx, idOrSlug)
	if err != nil {
		return Engine{}, err
	}
	en := 0
	if enabled {
		en = 1
	}
	if err := s.gdb.WithContext(ctx).
		Model(&controldb.RemoteTaskEngineRecord{}).
		Where("engine_id = ?", cur.EngineID).
		Updates(map[string]any{"enabled": en, "updated_at_ms": time.Now().UnixMilli()}).Error; err != nil {
		return Engine{}, err
	}
	return s.GetEngine(ctx, cur.Slug)
}

func (s *Store) DeleteEngineAdmin(ctx context.Context, idOrSlug string) error {
	clean := normalizeSlug(idOrSlug)
	return s.gdb.WithContext(ctx).
		Where("LOWER(engine_id) = ? OR LOWER(slug) = ?", clean, clean).
		Delete(&controldb.RemoteTaskEngineRecord{}).Error
}

// ResolveClient returns a live HTTP client for the requested engine slug (or the default enabled
// engine when slug == ""), reading DB configuration dynamically without restart and falling back
// to startup flags when no DB engine is configured.
func (s *Store) ResolveClient(ctx context.Context, slug string) (*Client, Engine, error) {
	s.mu.RLock()
	override := s.override
	hc := s.httpClient
	fb := s.fallback
	s.mu.RUnlock()

	if override != nil && (slug == "" || normalizeSlug(slug) == normalizeSlug(override.cfg.Slug)) {
		return override, Engine{
			Slug:                override.cfg.Slug,
			Title:               override.cfg.Title,
			BaseURL:             override.cfg.BaseURL,
			ServiceTokenHeader:  override.cfg.ServiceTokenHeader,
			WorkspacesPath:      override.cfg.WorkspacesPath,
			WebhookURL:          override.cfg.WebhookURL,
			WebhookSigHeader:    override.cfg.WebhookSigHeader,
			WorkspaceCapability: DefaultWorkspaceCapability,
			CodeHostCapability:  DefaultCodeHostCapability,
			Enabled:             true,
			IsDefault:           true,
		}, nil
	}

	var rec controldb.RemoteTaskEngineRecord
	var err error
	clean := normalizeSlug(slug)
	if clean != "" {
		err = s.gdb.WithContext(ctx).Where("LOWER(slug) = ? OR LOWER(engine_id) = ?", clean, clean).First(&rec).Error
	} else {
		err = s.gdb.WithContext(ctx).Where("enabled = 1").Order("is_default DESC, updated_at_ms DESC").First(&rec).Error
	}
	if err == nil {
		eng := fromDBEngine(rec)
		if !eng.Enabled {
			return nil, eng, ErrEngineDisabled
		}
		svcTok := ""
		if eng.serviceTokenCipher != "" {
			svcTok, err = s.vault.Decrypt(eng.serviceTokenCipher)
			if err != nil {
				return nil, eng, fmt.Errorf("decrypt engine service token: %w", err)
			}
		}
		whSec := ""
		if eng.webhookSecretCipher != "" {
			whSec, err = s.vault.Decrypt(eng.webhookSecretCipher)
			if err != nil {
				return nil, eng, fmt.Errorf("decrypt engine webhook secret: %w", err)
			}
		}
		cli := NewClient(ClientConfig{
			Slug:               eng.Slug,
			Title:              eng.Title,
			BaseURL:            eng.BaseURL,
			ServiceTokenHeader: eng.ServiceTokenHeader,
			ServiceToken:       svcTok,
			WorkspacesPath:     eng.WorkspacesPath,
			WebhookURL:         eng.WebhookURL,
			WebhookSecret:      whSec,
			WebhookSigHeader:   eng.WebhookSigHeader,
			Authn:              s.authn,
			HTTPClient:         hc,
		})
		return cli, eng, nil
	}

	if errors.Is(err, gorm.ErrRecordNotFound) && strings.TrimSpace(fb.BaseURL) != "" {
		if clean == "" || clean == normalizeSlug(fb.Slug) || fb.Slug == "" {
			eng := Engine{
				Slug:                fb.Slug,
				Title:               fb.Title,
				BaseURL:             fb.BaseURL,
				ServiceTokenHeader:  fb.ServiceTokenHeader,
				WorkspacesPath:      fb.WorkspacesPath,
				WebhookURL:          fb.WebhookURL,
				WebhookSigHeader:    fb.WebhookSigHeader,
				WorkspaceCapability: DefaultWorkspaceCapability,
				CodeHostCapability:  DefaultCodeHostCapability,
				Enabled:             true,
				IsDefault:           true,
			}
			cli := NewClient(ClientConfig{
				Slug:               fb.Slug,
				Title:              fb.Title,
				BaseURL:            fb.BaseURL,
				ServiceTokenHeader: fb.ServiceTokenHeader,
				ServiceUserHeader:  fb.ServiceUserHeader,
				ServiceToken:       fb.ServiceToken,
				WorkspacesPath:     fb.WorkspacesPath,
				WebhookURL:         fb.WebhookURL,
				WebhookSecret:      fb.WebhookSecret,
				WebhookSigHeader:   fb.WebhookSigHeader,
				Authn:              s.authn,
				HTTPClient:         hc,
			})
			return cli, eng, nil
		}
	}

	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, Engine{}, ErrNotConfigured
	}
	return nil, Engine{}, err
}

// VerifyWebhookRequest verifies an inbound signed callback from a remote task engine.
// Accepts the engine's configured signature header or standard `X-VBot-Signature`.
func (s *Store) VerifyWebhookRequest(ctx context.Context, engineSlug string, hdr http.Header, body []byte, tsMs int64, now time.Time) (Engine, bool) {
	cli, eng, err := s.ResolveClient(ctx, engineSlug)
	if err != nil || cli == nil || strings.TrimSpace(cli.cfg.WebhookSecret) == "" {
		return Engine{}, false
	}
	sig := strings.TrimSpace(hdr.Get(cli.cfg.WebhookSigHeader))
	if sig == "" {
		sig = strings.TrimSpace(hdr.Get(DefaultWebhookSigHeader))
	}
	if sig == "" {
		return Engine{}, false
	}
	hexSig, ok := strings.CutPrefix(sig, "sha256=")
	if !ok {
		return Engine{}, false
	}
	rawSig, err := hex.DecodeString(hexSig)
	if err != nil {
		return Engine{}, false
	}
	mac := hmac.New(sha256.New, []byte(cli.cfg.WebhookSecret))
	_, _ = mac.Write(body)
	if !hmac.Equal(rawSig, mac.Sum(nil)) {
		return Engine{}, false
	}
	skew := now.Sub(time.UnixMilli(tsMs))
	if skew < 0 {
		skew = -skew
	}
	if tsMs <= 0 || skew > 5*time.Minute {
		return Engine{}, false
	}
	return eng, true
}
