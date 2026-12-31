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

// Store manages DB-backed remote task engines with Vault-encrypted secrets and live hot-reload.
type Store struct {
	gdb   *gorm.DB
	vault *vault.Vault
	authn *auth.Authenticator

	mu         sync.RWMutex
	httpClient *http.Client
}

func NewStore(gdb *gorm.DB, v *vault.Vault, authn *auth.Authenticator) (*Store, error) {
	if gdb == nil {
		return nil, errors.New("remotetask store requires non-nil *gorm.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	return &Store{
		gdb: gdb, vault: v, authn: authn,
		httpClient: ssrf.NewSafeHTTPClient(30*time.Second, true),
	}, nil
}

func (s *Store) SetHTTPClient(hc *http.Client) {
	if s != nil && hc != nil {
		s.mu.Lock()
		s.httpClient = hc
		s.mu.Unlock()
	}
}

func normalizeSlug(raw string) string { return strings.ToLower(strings.TrimSpace(raw)) }

func fromDBEngine(r controldb.RemoteTaskEngineRecord) Engine {
	return Engine{
		EngineID: r.EngineID, Slug: r.Slug, Title: r.Title, BaseURL: r.BaseURL,
		ServiceTokenHeader:  firstNonEmpty(r.ServiceTokenHeader, DefaultServiceTokenHeader),
		HasServiceToken:     r.ServiceTokenCipher != "",
		ServiceTokenMask:    r.ServiceTokenMask,
		WorkspacesPath:      firstNonEmpty(r.WorkspacesPath, DefaultWorkspacesPath),
		WebhookURL:          r.WebhookURL,
		HasWebhookSecret:    r.WebhookSecretCipher != "",
		WebhookSecretMask:   r.WebhookSecretMask,
		WebhookSigHeader:    firstNonEmpty(r.WebhookSigHeader, DefaultWebhookSigHeader),
		WorkspaceCapability: firstNonEmpty(r.WorkspaceCapability, DefaultWorkspaceCapability),
		CodeHostCapability:  firstNonEmpty(r.CodeHostCapability, DefaultCodeHostCapability),
		Enabled:             r.Enabled != 0, IsDefault: r.IsDefault != 0, UpdatedAtMs: r.UpdatedAtMs,
		serviceTokenCipher: r.ServiceTokenCipher, webhookSecretCipher: r.WebhookSecretCipher,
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
	err := s.gdb.WithContext(ctx).Where("LOWER(engine_id) = ? OR LOWER(slug) = ?", clean, clean).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Engine{}, ErrEngineNotFound
	}
	if err != nil {
		return Engine{}, err
	}
	return fromDBEngine(rec), nil
}

func (s *Store) encryptOptionalSecret(in *string, curCipher, curMask string, minLen int, minErr string) (cipher, mask, plain string, err error) {
	if in == nil {
		return curCipher, curMask, "", nil
	}
	plain = strings.TrimSpace(*in)
	if plain == "" {
		return "", "", "", nil
	}
	if minLen > 0 && len(plain) < minLen {
		return "", "", "", errors.New(minErr)
	}
	cipher, err = s.vault.Encrypt(plain)
	return cipher, vault.MaskSecret(plain), plain, err
}

func (s *Store) SaveEngineAdmin(ctx context.Context, in SaveEngineInput) (Engine, error) {
	slug := normalizeSlug(in.Slug)
	if slug == "" || !engineSlugRE.MatchString(slug) {
		return Engine{}, errors.New("slug 必须是小写字母、数字、连字符或下划线")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if u, err := url.Parse(baseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Engine{}, errors.New("base_url 必须是合法的 http/https 地址")
	}

	var cur Engine
	hasCur := false
	if existing, err := s.GetEngine(ctx, slug); err == nil {
		cur, hasCur = existing, true
	} else if strings.TrimSpace(in.EngineID) != "" {
		if existing, err := s.GetEngine(ctx, in.EngineID); err == nil {
			cur, hasCur = existing, true
		}
	}

	engineID := firstNonEmpty(in.EngineID, cur.EngineID, "eng_"+slug)
	wsPath := firstNonEmpty(in.WorkspacesPath, cur.WorkspacesPath, DefaultWorkspacesPath)
	if !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}

	svcCipher, svcMask, rawSvc, err := s.encryptOptionalSecret(in.ServiceToken, cur.serviceTokenCipher, cur.ServiceTokenMask, 0, "")
	if err != nil {
		return Engine{}, err
	}
	webhookURL := strings.TrimSpace(in.WebhookURL)
	if webhookURL != "" {
		if wu, err := url.Parse(webhookURL); err != nil || wu.Hostname() == "" || wu.User != nil || (wu.Scheme != "http" && wu.Scheme != "https") || wu.RawQuery != "" || wu.Fragment != "" {
			return Engine{}, errors.New("webhook_url 必须是合法的绝对 http/https 地址（不含查询参数）")
		}
	}
	whCipher, whMask, rawWH, err := s.encryptOptionalSecret(in.WebhookSecret, cur.webhookSecretCipher, cur.WebhookSecretMask, 32, "webhook_secret 长度不能少于 32 字节")
	if err != nil {
		return Engine{}, err
	}
	if rawSvc != "" && rawWH != "" && rawWH == rawSvc {
		return Engine{}, errors.New("webhook_secret 不能与 service_token 相同")
	}
	if (webhookURL != "") != (whCipher != "") {
		return Engine{}, errors.New("webhook_url 与 webhook_secret 必须同时配置或同时留空")
	}

	enabled := 1
	if (in.Enabled != nil && !*in.Enabled) || (in.Enabled == nil && hasCur && !cur.Enabled) {
		enabled = 0
	}
	isDefault := 0
	if in.IsDefault != nil {
		if *in.IsDefault {
			isDefault = 1
		}
	} else if hasCur && cur.IsDefault {
		isDefault = 1
	} else {
		var count int64
		if _ = s.gdb.WithContext(ctx).Model(&controldb.RemoteTaskEngineRecord{}).Count(&count).Error; count == 0 {
			isDefault = 1
		}
	}

	row := map[string]any{
		"engine_id": engineID, "slug": slug, "title": firstNonEmpty(in.Title, cur.Title, slug),
		"base_url": baseURL, "service_token_header": firstNonEmpty(in.ServiceTokenHeader, cur.ServiceTokenHeader, DefaultServiceTokenHeader),
		"service_token_cipher": svcCipher, "service_token_mask": svcMask, "workspaces_path": wsPath,
		"webhook_url": webhookURL, "webhook_secret_cipher": whCipher, "webhook_secret_mask": whMask,
		"webhook_sig_header":   firstNonEmpty(in.WebhookSigHeader, cur.WebhookSigHeader, DefaultWebhookSigHeader),
		"workspace_capability": firstNonEmpty(in.WorkspaceCapability, cur.WorkspaceCapability, DefaultWorkspaceCapability),
		"code_host_capability": firstNonEmpty(in.CodeHostCapability, cur.CodeHostCapability, DefaultCodeHostCapability),
		"enabled":              enabled, "is_default": isDefault, "updated_at_ms": time.Now().UnixMilli(),
	}
	upd := map[string]any{}
	for k, v := range row {
		if k != "engine_id" && k != "slug" {
			upd[k] = v
		}
	}
	err = s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if isDefault == 1 {
			if err := tx.Model(&controldb.RemoteTaskEngineRecord{}).Where("slug <> ?", slug).Update("is_default", 0).Error; err != nil {
				return err
			}
		}
		return tx.Model(&controldb.RemoteTaskEngineRecord{}).Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "slug"}}, DoUpdates: clause.Assignments(upd),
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
	if err := s.gdb.WithContext(ctx).Model(&controldb.RemoteTaskEngineRecord{}).Where("engine_id = ?", cur.EngineID).
		Updates(map[string]any{"enabled": en, "updated_at_ms": time.Now().UnixMilli()}).Error; err != nil {
		return Engine{}, err
	}
	return s.GetEngine(ctx, cur.Slug)
}

func (s *Store) DeleteEngineAdmin(ctx context.Context, idOrSlug string) error {
	clean := normalizeSlug(idOrSlug)
	return s.gdb.WithContext(ctx).Where("LOWER(engine_id) = ? OR LOWER(slug) = ?", clean, clean).Delete(&controldb.RemoteTaskEngineRecord{}).Error
}

func (s *Store) ResolveClient(ctx context.Context, slug string) (*Client, Engine, error) {
	var rec controldb.RemoteTaskEngineRecord
	var err error
	if clean := normalizeSlug(slug); clean != "" {
		err = s.gdb.WithContext(ctx).Where("LOWER(slug) = ? OR LOWER(engine_id) = ?", clean, clean).First(&rec).Error
	} else {
		err = s.gdb.WithContext(ctx).Where("enabled = 1").Order("is_default DESC, updated_at_ms DESC").First(&rec).Error
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, Engine{}, ErrNotConfigured
	}
	if err != nil {
		return nil, Engine{}, err
	}
	eng := fromDBEngine(rec)
	if !eng.Enabled {
		return nil, eng, ErrEngineDisabled
	}
	var svcTok, whSec string
	if eng.serviceTokenCipher != "" {
		if svcTok, err = s.vault.Decrypt(eng.serviceTokenCipher); err != nil {
			return nil, eng, fmt.Errorf("decrypt engine service token: %w", err)
		}
	}
	if eng.webhookSecretCipher != "" {
		if whSec, err = s.vault.Decrypt(eng.webhookSecretCipher); err != nil {
			return nil, eng, fmt.Errorf("decrypt engine webhook secret: %w", err)
		}
	}
	s.mu.RLock()
	hc := s.httpClient
	s.mu.RUnlock()
	return NewClient(ClientConfig{
		Slug: eng.Slug, Title: eng.Title, BaseURL: eng.BaseURL,
		ServiceTokenHeader: eng.ServiceTokenHeader, ServiceToken: svcTok, WorkspacesPath: eng.WorkspacesPath,
		WebhookURL: eng.WebhookURL, WebhookSecret: whSec, WebhookSigHeader: eng.WebhookSigHeader,
		Authn: s.authn, HTTPClient: hc,
	}), eng, nil
}

func (s *Store) VerifyWebhookRequest(ctx context.Context, engineSlug string, hdr http.Header, body []byte, tsMs int64, now time.Time) (Engine, bool) {
	cli, eng, err := s.ResolveClient(ctx, engineSlug)
	if err != nil || cli == nil || strings.TrimSpace(cli.cfg.WebhookSecret) == "" {
		return Engine{}, false
	}
	sig := firstNonEmpty(hdr.Get(cli.cfg.WebhookSigHeader), hdr.Get(DefaultWebhookSigHeader))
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
	skew := now.Sub(time.UnixMilli(tsMs))
	if !hmac.Equal(rawSig, mac.Sum(nil)) || tsMs <= 0 || skew > 5*time.Minute || skew < -5*time.Minute {
		return Engine{}, false
	}
	return eng, true
}
