package channel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var channelSlugRE = regexp.MustCompile(`^[a-z0-9]+([_-][a-z0-9]+)*$`)

// Adapter represents an administrator-registered external channel adapter service.
type Adapter struct {
	ChannelID    string   `json:"channel_id"`
	Title        string   `json:"title"`
	Description  string   `json:"description,omitempty"`
	EndpointURL  string   `json:"endpoint_url"`
	HasSecret    bool     `json:"has_secret"`
	SecretMask   string   `json:"secret_mask,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	Enabled      bool     `json:"enabled"`
	UpdatedAtMs  int64    `json:"updated_at_ms"`

	authSecretCipher string
}

// SaveAdapterInput is the admin payload for registering or updating a channel adapter.
type SaveAdapterInput struct {
	ChannelID    string   `json:"channel_id"`
	Title        string   `json:"title"`
	Description  string   `json:"description,omitempty"`
	EndpointURL  string   `json:"endpoint_url"`
	AuthSecret   *string  `json:"auth_secret,omitempty"` // nil = preserve existing secret on update
	Capabilities []string `json:"capabilities,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
}

// UserBinding represents one user's channel state stored in controld.
type UserBinding struct {
	UserID          string         `json:"user_id"`
	ChannelID       string         `json:"channel_id"`
	InstallID       string         `json:"install_id,omitempty"`
	ExternalUserID  string         `json:"external_user_id,omitempty"`
	Configured      bool           `json:"configured"`
	Away            bool           `json:"away"`
	PushEnabled     bool           `json:"push_enabled"`
	PushDelaySec    int            `json:"push_delay_sec"`
	LastInboundAtMs int64          `json:"last_inbound_at_ms,omitempty"`
	LastDesktopAtMs int64          `json:"last_desktop_at_ms,omitempty"`
	Meta            map[string]any `json:"meta,omitempty"`
	UpdatedAtMs     int64          `json:"updated_at_ms"`
}

// StatusView returns the combined channel status for a user (including flattened opaque
// adapter metadata for transparent client compatibility without vendor hardcoding).
func (b UserBinding) StatusView(adapter *Adapter) map[string]any {
	out := make(map[string]any, len(b.Meta)+12)
	for k, v := range b.Meta {
		out[k] = v
	}
	out["channel_id"] = b.ChannelID
	out["adapter_ready"] = adapter != nil && adapter.Enabled && strings.TrimSpace(adapter.EndpointURL) != ""
	if adapter != nil {
		out["title"] = adapter.Title
		out["description"] = adapter.Description
		out["capabilities"] = adapter.Capabilities
	}
	out["configured"] = b.Configured
	if b.InstallID != "" {
		out["install_id"] = b.InstallID
	}
	out["external_user_id"] = b.ExternalUserID
	if b.ExternalUserID != "" {
		if _, has := out["bound_open_id"]; !has {
			// Adapter-provided meta may also expose bound_open_id; keep synced when empty.
			out["bound_open_id"] = b.ExternalUserID
		}
	}
	out["away"] = b.Away
	out["push_enabled"] = b.PushEnabled
	out["push_delay_sec"] = b.PushDelaySec
	out["updated_at_ms"] = b.UpdatedAtMs
	if len(b.Meta) > 0 {
		out["meta"] = b.Meta
	}
	return out
}

// ActionDelivery tracks an action pushed to one channel.
type ActionDelivery struct {
	ActionID          string
	ChannelID         string
	UserID            string
	SessionID         string
	ExternalMessageID string
	Status            string
}

// Gateway manages external channel adapters, per-user bindings, transactional event dedup,
// bind codes, action delivery tracking, and HMAC-signed HTTP calls to adapters.
type Gateway struct {
	gdb        *gorm.DB
	vault      *vault.Vault
	httpClient *http.Client

	mu           sync.Mutex
	onConfigured func(ctx context.Context, caller auth.Principal, channelID string, configured bool, externalUserID string)
}

// NewGateway builds a Channel Gateway backed by GORM and Vault.
func NewGateway(gdb *gorm.DB, v *vault.Vault, hc *http.Client) (*Gateway, error) {
	if gdb == nil {
		return nil, errors.New("channel gateway requires non-nil *gorm.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	if hc == nil {
		// Adapters typically run as sibling cluster services (e.g. http://vbot-channel-adapter:8796).
		hc = ssrf.NewSafeHTTPClient(15*time.Second, true)
	}
	return &Gateway{gdb: gdb, vault: v, httpClient: hc}, nil
}

// SetHTTPClient replaces the outbound HTTP client (primarily for tests).
func (g *Gateway) SetHTTPClient(hc *http.Client) {
	if g == nil || hc == nil {
		return
	}
	g.mu.Lock()
	g.httpClient = hc
	g.mu.Unlock()
}

func (g *Gateway) client() *http.Client {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.httpClient
}

// SetOnConfigured registers a hook invoked whenever a user finishes configuring or binding a channel.
func (g *Gateway) SetOnConfigured(fn func(ctx context.Context, caller auth.Principal, channelID string, configured bool, externalUserID string)) {
	g.mu.Lock()
	g.onConfigured = fn
	g.mu.Unlock()
}

func (g *Gateway) notifyConfigured(ctx context.Context, caller auth.Principal, channelID string, configured bool, externalUserID string) {
	g.mu.Lock()
	fn := g.onConfigured
	g.mu.Unlock()
	if fn != nil {
		fn(ctx, caller, channelID, configured, externalUserID)
	}
}

// --- Adapter Registry (Admin DB-backed, live hot-reload) ---

func normalizeChannelID(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func fromDBAdapter(r controldb.ChannelAdapterRecord) Adapter {
	a := Adapter{
		ChannelID:        r.ChannelID,
		Title:            r.Title,
		Description:      r.Description,
		EndpointURL:      r.EndpointURL,
		HasSecret:        r.AuthSecretCipher != "",
		SecretMask:       r.SecretMask,
		Enabled:          r.Enabled != 0,
		UpdatedAtMs:      r.UpdatedAtMs,
		authSecretCipher: r.AuthSecretCipher,
	}
	if strings.TrimSpace(r.CapabilitiesJSON) != "" {
		_ = json.Unmarshal([]byte(r.CapabilitiesJSON), &a.Capabilities)
	}
	return a
}

func (g *Gateway) ListAdapters(ctx context.Context, includeDisabled bool) ([]Adapter, error) {
	q := g.gdb.WithContext(ctx).Model(&controldb.ChannelAdapterRecord{})
	if !includeDisabled {
		q = q.Where("enabled = 1")
	}
	var rows []controldb.ChannelAdapterRecord
	if err := q.Order("channel_id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]Adapter, len(rows))
	for i, r := range rows {
		out[i] = fromDBAdapter(r)
	}
	return out, nil
}

func (g *Gateway) GetAdapter(ctx context.Context, channelID string) (Adapter, error) {
	cid := normalizeChannelID(channelID)
	if cid == "" {
		return Adapter{}, ErrAdapterNotFound
	}
	var rec controldb.ChannelAdapterRecord
	err := g.gdb.WithContext(ctx).Where("channel_id = ?", cid).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Adapter{}, ErrAdapterNotFound
	}
	if err != nil {
		return Adapter{}, err
	}
	return fromDBAdapter(rec), nil
}

func (g *Gateway) AdapterSecret(ctx context.Context, channelID string) (Adapter, string, error) {
	a, err := g.GetAdapter(ctx, channelID)
	if err != nil {
		return Adapter{}, "", err
	}
	if !a.Enabled {
		return a, "", ErrAdapterDisabled
	}
	if a.authSecretCipher == "" {
		return a, "", nil
	}
	plain, err := g.vault.Decrypt(a.authSecretCipher)
	if err != nil {
		return Adapter{}, "", err
	}
	return a, plain, nil
}

func (g *Gateway) SaveAdapterAdmin(ctx context.Context, in SaveAdapterInput) (Adapter, error) {
	cid := normalizeChannelID(in.ChannelID)
	if cid == "" || !channelSlugRE.MatchString(cid) {
		return Adapter{}, errors.New("channel_id 必须是小写字母、数字、连字符或下划线")
	}
	endpoint := strings.TrimRight(strings.TrimSpace(in.EndpointURL), "/")
	if endpoint == "" {
		return Adapter{}, errors.New("endpoint_url 不能为空")
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Adapter{}, errors.New("endpoint_url 必须是合法的 http/https 地址")
	}

	var cur *Adapter
	if existing, gerr := g.GetAdapter(ctx, cid); gerr == nil {
		cur = &existing
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		if cur != nil && cur.Title != "" {
			title = cur.Title
		} else {
			title = cid
		}
	}
	secretCipher := ""
	secretMask := ""
	if cur != nil {
		secretCipher = cur.authSecretCipher
		secretMask = cur.SecretMask
	}
	if in.AuthSecret != nil {
		rawSec := strings.TrimSpace(*in.AuthSecret)
		if rawSec == "" {
			secretCipher = ""
			secretMask = ""
		} else {
			if len(rawSec) < 16 {
				return Adapter{}, errors.New("通道共享密钥长度不能少于 16 位")
			}
			enc, eerr := g.vault.Encrypt(rawSec)
			if eerr != nil {
				return Adapter{}, eerr
			}
			secretCipher = enc
			secretMask = vault.MaskSecret(rawSec)
		}
	}
	if secretCipher == "" {
		return Adapter{}, errors.New("必须为通道适配器配置至少 16 位的共享签名密钥（auth_secret）")
	}

	caps := in.Capabilities
	if caps == nil && cur != nil {
		caps = cur.Capabilities
	}
	capsBytes, _ := json.Marshal(caps)
	if len(capsBytes) == 0 || string(capsBytes) == "null" {
		capsBytes = []byte("[]")
	}
	enabled := 1
	if in.Enabled != nil && !*in.Enabled {
		enabled = 0
	} else if in.Enabled == nil && cur != nil && !cur.Enabled {
		enabled = 0
	}
	nowMs := time.Now().UnixMilli()
	row := map[string]any{
		"channel_id":         cid,
		"title":              title,
		"description":        strings.TrimSpace(in.Description),
		"endpoint_url":       endpoint,
		"auth_secret_cipher": secretCipher,
		"secret_mask":        secretMask,
		"capabilities_json":  string(capsBytes),
		"enabled":            enabled,
		"updated_at_ms":      nowMs,
	}
	if err := g.gdb.WithContext(ctx).Model(&controldb.ChannelAdapterRecord{}).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "channel_id"}},
		DoUpdates: clause.Assignments(map[string]any{
			"title":              row["title"],
			"description":        row["description"],
			"endpoint_url":       row["endpoint_url"],
			"auth_secret_cipher": row["auth_secret_cipher"],
			"secret_mask":        row["secret_mask"],
			"capabilities_json":  row["capabilities_json"],
			"enabled":            row["enabled"],
			"updated_at_ms":      row["updated_at_ms"],
		}),
	}).Create(row).Error; err != nil {
		return Adapter{}, err
	}
	return g.GetAdapter(ctx, cid)
}

func (g *Gateway) ToggleAdapterAdmin(ctx context.Context, channelID string, enabled bool) (Adapter, error) {
	cid := normalizeChannelID(channelID)
	if _, err := g.GetAdapter(ctx, cid); err != nil {
		return Adapter{}, err
	}
	en := 0
	if enabled {
		en = 1
	}
	if err := g.gdb.WithContext(ctx).
		Model(&controldb.ChannelAdapterRecord{}).
		Where("channel_id = ?", cid).
		Updates(map[string]any{"enabled": en, "updated_at_ms": time.Now().UnixMilli()}).Error; err != nil {
		return Adapter{}, err
	}
	return g.GetAdapter(ctx, cid)
}

func (g *Gateway) DeleteAdapterAdmin(ctx context.Context, channelID string) error {
	cid := normalizeChannelID(channelID)
	return g.gdb.WithContext(ctx).Where("channel_id = ?", cid).Delete(&controldb.ChannelAdapterRecord{}).Error
}

// VerifyInboundRequest validates the HMAC signature of an adapter -> controld HTTP request.
func (g *Gateway) VerifyInboundRequest(ctx context.Context, channelID string, req *http.Request, body []byte) (Adapter, error) {
	a, secret, err := g.AdapterSecret(ctx, channelID)
	if err != nil {
		return Adapter{}, err
	}
	if hdrCh := normalizeChannelID(req.Header.Get(HeaderChannelID)); hdrCh != "" && hdrCh != a.ChannelID {
		return Adapter{}, ErrInvalidSignature
	}
	if err := VerifySignature(secret, req.Header.Get(HeaderTimestamp), req.Header.Get(HeaderSignature), req.Method, req.URL.Path, body, time.Now()); err != nil {
		return Adapter{}, err
	}
	return a, nil
}

// --- User Bindings, Away Mode, Push Policy & Structured Activity ---

func fromDBBinding(r controldb.ChannelBindingRecord) UserBinding {
	delay := r.PushDelaySec
	if delay < MinPushDelaySec {
		delay = DefaultPushDelaySec
	}
	b := UserBinding{
		UserID:          r.UserID,
		ChannelID:       r.ChannelID,
		InstallID:       r.InstallID,
		ExternalUserID:  r.ExternalUserID,
		Configured:      r.Configured != 0,
		Away:            r.AwayMode != 0,
		PushEnabled:     r.PushEnabled != 0,
		PushDelaySec:    delay,
		LastInboundAtMs: r.LastInboundAtMs,
		LastDesktopAtMs: r.LastDesktopAtMs,
		UpdatedAtMs:     r.UpdatedAtMs,
	}
	if strings.TrimSpace(r.ConfigMetaJSON) != "" {
		_ = json.Unmarshal([]byte(r.ConfigMetaJSON), &b.Meta)
	}
	return b
}

func defaultBinding(userID, channelID string) UserBinding {
	return UserBinding{
		UserID:       userID,
		ChannelID:    normalizeChannelID(channelID),
		PushEnabled:  true,
		PushDelaySec: DefaultPushDelaySec,
	}
}

func (g *Gateway) GetBinding(ctx context.Context, caller auth.Principal, channelID string) (UserBinding, error) {
	cid := normalizeChannelID(channelID)
	var rec controldb.ChannelBindingRecord
	err := g.gdb.WithContext(ctx).
		Where("user_id = ? AND channel_id = ?", caller.UserID, cid).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return defaultBinding(caller.UserID, cid), nil
	}
	if err != nil {
		return UserBinding{}, err
	}
	return fromDBBinding(rec), nil
}

func (g *Gateway) ListUserBindings(ctx context.Context, caller auth.Principal) ([]UserBinding, error) {
	var rows []controldb.ChannelBindingRecord
	if err := g.gdb.WithContext(ctx).
		Where("user_id = ?", caller.UserID).
		Order("channel_id ASC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]UserBinding, len(rows))
	for i, r := range rows {
		out[i] = fromDBBinding(r)
	}
	return out, nil
}

// ListBoundChannels returns all configured+bound channels for a user (for outbound push/notifications).
func (g *Gateway) ListBoundChannels(ctx context.Context, caller auth.Principal) ([]UserBinding, error) {
	var rows []controldb.ChannelBindingRecord
	if err := g.gdb.WithContext(ctx).
		Where("user_id = ? AND configured = 1 AND external_user_id <> ''", caller.UserID).
		Order("channel_id ASC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]UserBinding, len(rows))
	for i, r := range rows {
		out[i] = fromDBBinding(r)
	}
	return out, nil
}

// ListPushEligibleBindings returns all user bindings across users where delayed push is enabled.
func (g *Gateway) ListPushEligibleBindings(ctx context.Context) ([]UserBinding, error) {
	var rows []controldb.ChannelBindingRecord
	if err := g.gdb.WithContext(ctx).
		Where("configured = 1 AND external_user_id <> '' AND push_enabled = 1").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]UserBinding, len(rows))
	for i, r := range rows {
		out[i] = fromDBBinding(r)
	}
	return out, nil
}

// FindBindingByExternalUser resolves the VBot user bound to (channel_id, install_id, external_user_id).
func (g *Gateway) FindBindingByExternalUser(ctx context.Context, channelID, installID, externalUserID string) (UserBinding, bool) {
	cid := normalizeChannelID(channelID)
	ext := strings.TrimSpace(externalUserID)
	inst := strings.TrimSpace(installID)
	if cid == "" || ext == "" {
		return UserBinding{}, false
	}
	q := g.gdb.WithContext(ctx).Where("channel_id = ? AND external_user_id = ?", cid, ext)
	if inst != "" {
		var exact controldb.ChannelBindingRecord
		if err := q.Where("install_id = ?", inst).First(&exact).Error; err == nil {
			return fromDBBinding(exact), true
		}
	}
	var rec controldb.ChannelBindingRecord
	if err := g.gdb.WithContext(ctx).
		Where("channel_id = ? AND external_user_id = ?", cid, ext).
		Order("updated_at_ms DESC").
		First(&rec).Error; err != nil {
		return UserBinding{}, false
	}
	return fromDBBinding(rec), true
}

func (g *Gateway) upsertBinding(ctx context.Context, b UserBinding) (UserBinding, error) {
	b.ChannelID = normalizeChannelID(b.ChannelID)
	if b.PushDelaySec < MinPushDelaySec {
		b.PushDelaySec = DefaultPushDelaySec
	}
	if b.PushDelaySec > MaxPushDelaySec {
		b.PushDelaySec = MaxPushDelaySec
	}
	metaJSON := "{}"
	if len(b.Meta) > 0 {
		if raw, err := json.Marshal(b.Meta); err == nil {
			metaJSON = string(raw)
		}
	}
	b.UpdatedAtMs = time.Now().UnixMilli()
	row := map[string]any{
		"user_id":            b.UserID,
		"channel_id":         b.ChannelID,
		"install_id":         strings.TrimSpace(b.InstallID),
		"external_user_id":   strings.TrimSpace(b.ExternalUserID),
		"configured":         boolToInt(b.Configured),
		"away_mode":          boolToInt(b.Away),
		"push_enabled":       boolToInt(b.PushEnabled),
		"push_delay_sec":     b.PushDelaySec,
		"last_inbound_at_ms": b.LastInboundAtMs,
		"last_desktop_at_ms": b.LastDesktopAtMs,
		"config_meta_json":   metaJSON,
		"updated_at_ms":      b.UpdatedAtMs,
	}
	if err := g.gdb.WithContext(ctx).Model(&controldb.ChannelBindingRecord{}).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "user_id"}, {Name: "channel_id"}},
		DoUpdates: clause.Assignments(map[string]any{
			"install_id":         row["install_id"],
			"external_user_id":   row["external_user_id"],
			"configured":         row["configured"],
			"away_mode":          row["away_mode"],
			"push_enabled":       row["push_enabled"],
			"push_delay_sec":     row["push_delay_sec"],
			"last_inbound_at_ms": row["last_inbound_at_ms"],
			"last_desktop_at_ms": row["last_desktop_at_ms"],
			"config_meta_json":   row["config_meta_json"],
			"updated_at_ms":      row["updated_at_ms"],
		}),
	}).Create(row).Error; err != nil {
		return UserBinding{}, err
	}
	return g.GetBinding(ctx, auth.Principal{UserID: b.UserID}, b.ChannelID)
}

// SaveBindingFromAdapter updates a user's channel binding state after adapter config or onboarding completes.
func (g *Gateway) SaveBindingFromAdapter(
	ctx context.Context,
	caller auth.Principal,
	channelID string,
	configured bool,
	installID, externalUserID string,
	meta map[string]any,
) (UserBinding, error) {
	cur, err := g.GetBinding(ctx, caller, channelID)
	if err != nil {
		return UserBinding{}, err
	}
	cur.Configured = configured
	if strings.TrimSpace(installID) != "" {
		cur.InstallID = strings.TrimSpace(installID)
	}
	if strings.TrimSpace(externalUserID) != "" {
		cur.ExternalUserID = strings.TrimSpace(externalUserID)
	}
	if len(meta) > 0 {
		if cur.Meta == nil {
			cur.Meta = make(map[string]any, len(meta))
		}
		for k, v := range meta {
			cur.Meta[k] = v
		}
	}
	saved, err := g.upsertBinding(ctx, cur)
	if err != nil {
		return UserBinding{}, err
	}
	g.notifyConfigured(ctx, caller, saved.ChannelID, saved.Configured, saved.ExternalUserID)
	return saved, nil
}

func (g *Gateway) SetAway(ctx context.Context, caller auth.Principal, channelID string, away bool) (UserBinding, error) {
	cur, err := g.GetBinding(ctx, caller, channelID)
	if err != nil {
		return UserBinding{}, err
	}
	cur.Away = away
	return g.upsertBinding(ctx, cur)
}

// SetAwayAll updates away mode on all bound channels (or a specific channel when channelID != "").
func (g *Gateway) SetAwayAll(ctx context.Context, caller auth.Principal, channelID string, away bool) error {
	cid := normalizeChannelID(channelID)
	if cid != "" {
		_, err := g.SetAway(ctx, caller, cid, away)
		return err
	}
	bindings, err := g.ListUserBindings(ctx, caller)
	if err != nil {
		return err
	}
	if len(bindings) == 0 {
		// Also seed default enabled adapter if exactly one exists so set_away works before binding.
		adapters, _ := g.ListAdapters(ctx, false)
		if len(adapters) == 1 {
			_, err = g.SetAway(ctx, caller, adapters[0].ChannelID, away)
			return err
		}
		return nil
	}
	for _, b := range bindings {
		if _, err := g.SetAway(ctx, caller, b.ChannelID, away); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) SetPushPolicy(ctx context.Context, caller auth.Principal, channelID string, pushEnabled *bool, pushDelaySec *int) (UserBinding, error) {
	cur, err := g.GetBinding(ctx, caller, channelID)
	if err != nil {
		return UserBinding{}, err
	}
	if pushEnabled != nil {
		cur.PushEnabled = *pushEnabled
	}
	if pushDelaySec != nil {
		d := *pushDelaySec
		if d < MinPushDelaySec {
			d = MinPushDelaySec
		}
		if d > MaxPushDelaySec {
			d = MaxPushDelaySec
		}
		cur.PushDelaySec = d
	}
	return g.upsertBinding(ctx, cur)
}

// RecordDesktopActivity clears away mode and marks desktop as the user's most recent active surface.
func (g *Gateway) RecordDesktopActivity(ctx context.Context, caller auth.Principal) {
	nowMs := time.Now().UnixMilli()
	_ = g.gdb.WithContext(ctx).
		Model(&controldb.ChannelBindingRecord{}).
		Where("user_id = ?", caller.UserID).
		Updates(map[string]any{
			"away_mode":          0,
			"last_desktop_at_ms": nowMs,
			"updated_at_ms":      nowMs,
		}).Error
}

// RecordInboundActivity records structured activity on a channel (replaces text-prefix sniffing).
func (g *Gateway) RecordInboundActivity(ctx context.Context, userID, channelID string) {
	cid := normalizeChannelID(channelID)
	nowMs := time.Now().UnixMilli()
	_ = g.gdb.WithContext(ctx).
		Model(&controldb.ChannelBindingRecord{}).
		Where("user_id = ? AND channel_id = ?", userID, cid).
		Updates(map[string]any{
			"last_inbound_at_ms": nowMs,
			"updated_at_ms":      nowMs,
		}).Error
}

// IsUserActiveOnChannel reports whether the user's latest interaction occurred on this channel
// rather than the desktop app.
func (g *Gateway) IsUserActiveOnChannel(ctx context.Context, caller auth.Principal, channelID string) bool {
	b, err := g.GetBinding(ctx, caller, channelID)
	if err != nil {
		return false
	}
	return b.LastInboundAtMs > 0 && b.LastInboundAtMs > b.LastDesktopAtMs
}

// --- Bind Codes (atomic multi-pod single-use) ---

func (g *Gateway) GenerateBindCode(ctx context.Context, caller auth.Principal, channelID string) string {
	cid := normalizeChannelID(channelID)
	raw := make([]byte, 3)
	_, _ = rand.Read(raw)
	code := strings.ToUpper(hex.EncodeToString(raw))
	nowMs := time.Now().UnixMilli()
	_ = g.gdb.WithContext(ctx).Where("expires_at_ms <= ?", nowMs).Delete(&controldb.ChannelBindCodeRecord{}).Error
	rec := controldb.ChannelBindCodeRecord{
		Code:        code,
		ChannelID:   cid,
		UserID:      caller.UserID,
		ExpiresAtMs: nowMs + (10 * time.Minute).Milliseconds(),
	}
	_ = g.gdb.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "code"}},
		DoUpdates: clause.AssignmentColumns([]string{"channel_id", "user_id", "expires_at_ms"}),
	}).Create(&rec).Error
	return code
}

// RedeemBindCode atomically consumes a single-use bind code and binds the external user ID.
func (g *Gateway) RedeemBindCode(ctx context.Context, channelID, code, installID, externalUserID string) (auth.Principal, bool) {
	cid := normalizeChannelID(channelID)
	cleanCode := strings.ToUpper(strings.TrimSpace(code))
	ext := strings.TrimSpace(externalUserID)
	if cid == "" || cleanCode == "" || ext == "" {
		return auth.Principal{}, false
	}
	nowMs := time.Now().UnixMilli()
	var userID string
	err := g.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rec controldb.ChannelBindCodeRecord
		if err := tx.Where("code = ? AND channel_id = ? AND expires_at_ms > ?", cleanCode, cid, nowMs).First(&rec).Error; err != nil {
			return err
		}
		del := tx.Where("code = ? AND channel_id = ?", cleanCode, cid).Delete(&controldb.ChannelBindCodeRecord{})
		if del.Error != nil || del.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		userID = rec.UserID
		return nil
	})
	if err != nil || userID == "" {
		return auth.Principal{}, false
	}
	caller := auth.Principal{UserID: userID}
	cur, _ := g.GetBinding(ctx, caller, cid)
	cur.ExternalUserID = ext
	if strings.TrimSpace(installID) != "" {
		cur.InstallID = strings.TrimSpace(installID)
	}
	if cur.Meta == nil {
		cur.Meta = map[string]any{}
	}
	cur.Meta["bound_open_id"] = ext
	if saved, serr := g.upsertBinding(ctx, cur); serr == nil {
		g.notifyConfigured(ctx, caller, cid, saved.Configured, saved.ExternalUserID)
	}
	return caller, true
}

// --- Transactional Inbound Event Dedup ---

// BeginInboundEvent claims (channel_id, install_id, external_event_id) for processing.
// Returns (true, nil) ONLY if the event was already marked delivered.
// Empty event IDs are rejected (fail closed).
func (g *Gateway) BeginInboundEvent(ctx context.Context, channelID, installID, externalEventID string) (alreadyDelivered bool, err error) {
	cid := normalizeChannelID(channelID)
	evID := strings.TrimSpace(externalEventID)
	if cid == "" || evID == "" {
		return false, ErrMissingEventID
	}
	inst := strings.TrimSpace(installID)
	if inst == "" {
		inst = "default"
	}
	nowMs := time.Now().UnixMilli()
	_ = g.gdb.WithContext(ctx).
		Where("created_at_ms < ?", nowMs-(24*time.Hour).Milliseconds()).
		Delete(&controldb.ChannelInboundEventRecord{}).Error

	rec := controldb.ChannelInboundEventRecord{
		ChannelID:       cid,
		InstallID:       inst,
		ExternalEventID: evID,
		Status:          InboundEventStatusReceived,
		CreatedAtMs:     nowMs,
	}
	res := g.gdb.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&rec)
	if res.Error != nil {
		return false, res.Error
	}
	if res.RowsAffected == 1 {
		return false, nil
	}
	var existing controldb.ChannelInboundEventRecord
	if err := g.gdb.WithContext(ctx).
		Where("channel_id = ? AND install_id = ? AND external_event_id = ?", cid, inst, evID).
		First(&existing).Error; err != nil {
		return false, err
	}
	return existing.Status == InboundEventStatusDelivered, nil
}

// MarkInboundEventDelivered marks the composite event as durably delivered after inbox enqueue succeeds.
func (g *Gateway) MarkInboundEventDelivered(ctx context.Context, channelID, installID, externalEventID, userID, sessionID string) error {
	cid := normalizeChannelID(channelID)
	inst := strings.TrimSpace(installID)
	if inst == "" {
		inst = "default"
	}
	return g.gdb.WithContext(ctx).
		Model(&controldb.ChannelInboundEventRecord{}).
		Where("channel_id = ? AND install_id = ? AND external_event_id = ?", cid, inst, strings.TrimSpace(externalEventID)).
		Updates(map[string]any{
			"status":     InboundEventStatusDelivered,
			"user_id":    userID,
			"session_id": sessionID,
		}).Error
}

// --- Action Delivery Claiming & Resolution Tracking ---

// ClaimActionDelivery atomically claims push ownership of (action_id, channel_id) across pods.
func (g *Gateway) ClaimActionDelivery(ctx context.Context, actionID, channelID, userID, sessionID string) bool {
	cid := normalizeChannelID(channelID)
	nowMs := time.Now().UnixMilli()
	rec := controldb.ChannelActionDeliveryRecord{
		ActionID:    actionID,
		ChannelID:   cid,
		UserID:      userID,
		SessionID:   sessionID,
		Status:      DeliveryStatusClaiming,
		CreatedAtMs: nowMs,
		UpdatedAtMs: nowMs,
	}
	res := g.gdb.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&rec)
	return res.Error == nil && res.RowsAffected == 1
}

func (g *Gateway) ReleaseActionClaim(ctx context.Context, actionID, channelID string) {
	_ = g.gdb.WithContext(ctx).
		Where("action_id = ? AND channel_id = ? AND status = ?", actionID, normalizeChannelID(channelID), DeliveryStatusClaiming).
		Delete(&controldb.ChannelActionDeliveryRecord{}).Error
}

func (g *Gateway) SaveActionDelivery(ctx context.Context, d ActionDelivery) {
	nowMs := time.Now().UnixMilli()
	rec := controldb.ChannelActionDeliveryRecord{
		ActionID:          d.ActionID,
		ChannelID:         normalizeChannelID(d.ChannelID),
		UserID:            d.UserID,
		SessionID:         d.SessionID,
		ExternalMessageID: d.ExternalMessageID,
		Status:            d.Status,
		CreatedAtMs:       nowMs,
		UpdatedAtMs:       nowMs,
	}
	_ = g.gdb.WithContext(ctx).Select("*").Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "action_id"}, {Name: "channel_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"external_message_id", "status", "updated_at_ms"}),
	}).Create(&rec).Error
}

func (g *Gateway) ListPendingActionDeliveries(ctx context.Context, actionID string) []ActionDelivery {
	var rows []controldb.ChannelActionDeliveryRecord
	if err := g.gdb.WithContext(ctx).
		Where("action_id = ? AND status = ?", actionID, DeliveryStatusPending).
		Find(&rows).Error; err != nil {
		return nil
	}
	out := make([]ActionDelivery, len(rows))
	for i, r := range rows {
		out[i] = ActionDelivery{
			ActionID:          r.ActionID,
			ChannelID:         r.ChannelID,
			UserID:            r.UserID,
			SessionID:         r.SessionID,
			ExternalMessageID: r.ExternalMessageID,
			Status:            r.Status,
		}
	}
	return out
}

func (g *Gateway) MarkActionDeliveryResolved(ctx context.Context, actionID, channelID, decision string) {
	_ = g.gdb.WithContext(ctx).
		Model(&controldb.ChannelActionDeliveryRecord{}).
		Where("action_id = ? AND channel_id = ?", actionID, normalizeChannelID(channelID)).
		Updates(map[string]any{"status": "resolved_" + decision, "updated_at_ms": time.Now().UnixMilli()}).Error
}

// --- Outbound HTTP RPC to External Channel Adapters ---

func (g *Gateway) doAdapterJSON(ctx context.Context, channelID, method, path string, reqBody any, dst any) (Adapter, error) {
	a, secret, err := g.AdapterSecret(ctx, channelID)
	if err != nil {
		return Adapter{}, err
	}
	var rawBody []byte
	if reqBody != nil {
		switch v := reqBody.(type) {
		case []byte:
			rawBody = v
		case json.RawMessage:
			rawBody = v
		default:
			rawBody, err = json.Marshal(reqBody)
			if err != nil {
				return a, err
			}
		}
	}
	targetURL := strings.TrimRight(a.EndpointURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(rawBody))
	if err != nil {
		return a, err
	}
	if len(rawBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	SignRequest(req, a.ChannelID, secret, rawBody, time.Now())

	resp, err := g.client().Do(req)
	if err != nil {
		return a, fmt.Errorf("channel adapter %q unreachable: %w", a.ChannelID, err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBytes))
		var errEnv struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(respBytes, &errEnv) == nil {
			if errEnv.Message != "" {
				msg = errEnv.Message
			} else if errEnv.Error != "" {
				msg = errEnv.Error
			}
		}
		if msg == "" {
			msg = resp.Status
		}
		return a, fmt.Errorf("channel adapter %q returned HTTP %d: %s", a.ChannelID, resp.StatusCode, msg)
	}
	if dst != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, dst); err != nil {
			return a, fmt.Errorf("decode channel adapter %q response: %w", a.ChannelID, err)
		}
	}
	return a, nil
}

// ConfigureUser forwards user channel configuration payload transparently to the external adapter
// and persists the returned non-secret binding metadata.
func (g *Gateway) ConfigureUser(ctx context.Context, caller auth.Principal, channelID string, rawPayload json.RawMessage) (UserBinding, error) {
	var resp AdapterUserConfigResponse
	if _, err := g.doAdapterJSON(ctx, channelID, http.MethodPut, "/v1/users/"+url.PathEscape(caller.UserID)+"/config", rawPayload, &resp); err != nil {
		return UserBinding{}, err
	}
	return g.SaveBindingFromAdapter(ctx, caller, channelID, resp.Configured, resp.InstallID, resp.ExternalUserID, resp.Meta)
}

// StartOnboarding starts an adapter-managed onboarding flow (e.g. QR code registration).
func (g *Gateway) StartOnboarding(ctx context.Context, caller auth.Principal, channelID string) (AdapterOnboardingResponse, error) {
	var resp AdapterOnboardingResponse
	if _, err := g.doAdapterJSON(ctx, channelID, http.MethodPost, "/v1/users/"+url.PathEscape(caller.UserID)+"/onboarding/start", []byte(`{}`), &resp); err != nil {
		return AdapterOnboardingResponse{}, err
	}
	if resp.Status == "connected" {
		_, _ = g.SaveBindingFromAdapter(ctx, caller, channelID, true, resp.InstallID, resp.ExternalUserID, resp.Meta)
	}
	return resp, nil
}

// GetOnboardingStatus polls an adapter-managed onboarding flow and syncs binding state once connected.
func (g *Gateway) GetOnboardingStatus(ctx context.Context, caller auth.Principal, channelID, flowID string) (AdapterOnboardingResponse, error) {
	if strings.TrimSpace(flowID) == "" {
		flowID = "current"
	}
	var resp AdapterOnboardingResponse
	if _, err := g.doAdapterJSON(ctx, channelID, http.MethodGet, "/v1/users/"+url.PathEscape(caller.UserID)+"/onboarding/"+url.PathEscape(flowID), nil, &resp); err != nil {
		return AdapterOnboardingResponse{}, err
	}
	if resp.Status == "connected" {
		_, _ = g.SaveBindingFromAdapter(ctx, caller, channelID, true, resp.InstallID, resp.ExternalUserID, resp.Meta)
	}
	return resp, nil
}

// SendText delivers a text notification to a user on a bound channel.
func (g *Gateway) SendText(ctx context.Context, caller auth.Principal, channelID, text string) error {
	b, err := g.GetBinding(ctx, caller, channelID)
	if err != nil {
		return err
	}
	if !b.Configured || strings.TrimSpace(b.ExternalUserID) == "" {
		return fmt.Errorf("通道 %q 尚未配置或未绑定账号", b.ChannelID)
	}
	_, err = g.doAdapterJSON(ctx, b.ChannelID, http.MethodPost, "/v1/outbound/send_text", OutboundSendTextRequest{
		UserID:         caller.UserID,
		InstallID:      b.InstallID,
		ExternalUserID: b.ExternalUserID,
		Text:           text,
	}, nil)
	return err
}

// PushApproval pushes an approval card to the external channel adapter.
func (g *Gateway) PushApproval(ctx context.Context, b UserBinding, req OutboundPushApprovalRequest) (string, error) {
	req.UserID = b.UserID
	req.InstallID = b.InstallID
	req.ExternalUserID = b.ExternalUserID
	var resp OutboundPushResponse
	if _, err := g.doAdapterJSON(ctx, b.ChannelID, http.MethodPost, "/v1/outbound/push_approval", req, &resp); err != nil {
		return "", err
	}
	return resp.ExternalMessageID, nil
}

// PushQuestion pushes an interactive question form card to the external channel adapter.
func (g *Gateway) PushQuestion(ctx context.Context, b UserBinding, req OutboundPushQuestionRequest) (string, error) {
	req.UserID = b.UserID
	req.InstallID = b.InstallID
	req.ExternalUserID = b.ExternalUserID
	var resp OutboundPushResponse
	if _, err := g.doAdapterJSON(ctx, b.ChannelID, http.MethodPost, "/v1/outbound/push_question", req, &resp); err != nil {
		return "", err
	}
	return resp.ExternalMessageID, nil
}

// ResolveActionCards closes any pending channel cards associated with actionID.
func (g *Gateway) ResolveActionCards(ctx context.Context, actionID, via, decision string) {
	deliveries := g.ListPendingActionDeliveries(ctx, actionID)
	for _, d := range deliveries {
		g.MarkActionDeliveryResolved(ctx, d.ActionID, d.ChannelID, decision)
		if strings.TrimSpace(d.ExternalMessageID) == "" {
			continue
		}
		adapter, err := g.GetAdapter(ctx, d.ChannelID)
		if err != nil || !adapter.Enabled {
			continue
		}
		b, err := g.GetBinding(ctx, auth.Principal{UserID: d.UserID}, d.ChannelID)
		if err != nil || !b.Configured || b.ExternalUserID == "" {
			continue
		}
		note := FormatResolvedNote(adapter.Title, via, decision)
		_, _ = g.doAdapterJSON(ctx, d.ChannelID, http.MethodPost, "/v1/outbound/resolve_card", OutboundResolveCardRequest{
			UserID:            d.UserID,
			InstallID:         b.InstallID,
			ExternalUserID:    b.ExternalUserID,
			ActionID:          d.ActionID,
			ExternalMessageID: d.ExternalMessageID,
			Via:               via,
			Decision:          decision,
			Note:              note,
		}, nil)
	}
}

// ProxyWebhook transparently forwards a raw vendor webhook HTTP request to the registered
// external channel adapter without controld parsing any vendor-specific payload.
func (g *Gateway) ProxyWebhook(ctx context.Context, channelID, subpath string, srcReq *http.Request, body []byte) (int, http.Header, []byte, error) {
	a, secret, err := g.AdapterSecret(ctx, channelID)
	if err != nil {
		return 0, nil, nil, err
	}
	cleanSub := "/" + strings.TrimLeft(strings.TrimSpace(subpath), "/")
	targetPath := "/webhooks" + cleanSub
	targetURL := strings.TrimRight(a.EndpointURL, "/") + targetPath
	if srcReq.URL.RawQuery != "" {
		targetURL += "?" + srcReq.URL.RawQuery
	}
	req, err := http.NewRequestWithContext(ctx, srcReq.Method, targetURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	if ct := srcReq.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, vals := range srcReq.Header {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "content-length" || lk == "authorization" || strings.HasPrefix(lk, "x-vbot-") {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	SignRequest(req, a.ChannelID, secret, body, time.Now())

	resp, err := g.client().Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, resp.Header.Clone(), respBody, nil
}

// ListChannelQuestionsHelper exposes a small helper for tests checking api.QuestionSpec usage.
func BuildOutboundQuestion(b UserBinding, sessionID, actionID, botName string, qs []api.QuestionSpec) OutboundPushQuestionRequest {
	return OutboundPushQuestionRequest{
		UserID:         b.UserID,
		InstallID:      b.InstallID,
		ExternalUserID: b.ExternalUserID,
		SessionID:      sessionID,
		ActionID:       actionID,
		BotName:        botName,
		Questions:      qs,
	}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
