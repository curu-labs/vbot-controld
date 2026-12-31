package channel

import (
	"context"
	"encoding/json"
	"errors"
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

var channelSlugRE = regexp.MustCompile(`^[a-z0-9]+([_-][a-z0-9]+)*$`)

type Adapter struct {
	ChannelID        string   `json:"channel_id"`
	Title            string   `json:"title"`
	Description      string   `json:"description,omitempty"`
	EndpointURL      string   `json:"endpoint_url"`
	HasSecret        bool     `json:"has_secret"`
	SecretMask       string   `json:"secret_mask,omitempty"`
	Capabilities     []string `json:"capabilities,omitempty"`
	Enabled          bool     `json:"enabled"`
	UpdatedAtMs      int64    `json:"updated_at_ms"`
	authSecretCipher string
}

type SaveAdapterInput struct {
	ChannelID    string   `json:"channel_id"`
	Title        string   `json:"title,omitempty"`
	Description  string   `json:"description,omitempty"`
	EndpointURL  string   `json:"endpoint_url"`
	AuthSecret   *string  `json:"auth_secret,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
}

// Gateway manages external channel adapters, user bindings, dedup, bind codes, and signed RPC.
type Gateway struct {
	gdb        *gorm.DB
	vault      *vault.Vault
	httpClient *http.Client

	mu           sync.Mutex
	onConfigured func(ctx context.Context, caller auth.Principal, channelID string, configured bool, externalUserID string)
}

func NewGateway(gdb *gorm.DB, v *vault.Vault, hc *http.Client) (*Gateway, error) {
	if gdb == nil {
		return nil, errors.New("channel gateway requires non-nil *gorm.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	if hc == nil {
		hc = ssrf.NewSafeHTTPClient(15*time.Second, true)
	}
	return &Gateway{gdb: gdb, vault: v, httpClient: hc}, nil
}

func (g *Gateway) SetHTTPClient(hc *http.Client) {
	if g != nil && hc != nil {
		g.mu.Lock()
		g.httpClient = hc
		g.mu.Unlock()
	}
}

func (g *Gateway) client() *http.Client {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.httpClient
}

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

func normalizeChannelID(raw string) string { return strings.ToLower(strings.TrimSpace(raw)) }

func fromDBAdapter(r controldb.ChannelAdapterRecord) Adapter {
	a := Adapter{
		ChannelID: r.ChannelID, Title: r.Title, Description: r.Description, EndpointURL: r.EndpointURL,
		HasSecret: r.AuthSecretCipher != "", SecretMask: r.SecretMask,
		Enabled: r.Enabled != 0, UpdatedAtMs: r.UpdatedAtMs, authSecretCipher: r.AuthSecretCipher,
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
	return a, plain, err
}

func (g *Gateway) SaveAdapterAdmin(ctx context.Context, in SaveAdapterInput) (Adapter, error) {
	cid := normalizeChannelID(in.ChannelID)
	if cid == "" || !channelSlugRE.MatchString(cid) {
		return Adapter{}, errors.New("channel_id 必须是小写字母、数字、连字符或下划线")
	}
	endpoint := strings.TrimRight(strings.TrimSpace(in.EndpointURL), "/")
	if u, err := url.Parse(endpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Adapter{}, errors.New("endpoint_url 必须是合法的 http/https 地址")
	}

	var cur *Adapter
	if existing, err := g.GetAdapter(ctx, cid); err == nil {
		cur = &existing
	}
	title := strings.TrimSpace(in.Title)
	if title == "" && cur != nil {
		title = cur.Title
	}
	if title == "" {
		title = cid
	}
	secretCipher, secretMask := "", ""
	if cur != nil {
		secretCipher, secretMask = cur.authSecretCipher, cur.SecretMask
	}
	if in.AuthSecret != nil {
		raw := strings.TrimSpace(*in.AuthSecret)
		if raw == "" {
			secretCipher, secretMask = "", ""
		} else if len(raw) < 16 {
			return Adapter{}, errors.New("通道共享密钥长度不能少于 16 位")
		} else {
			enc, err := g.vault.Encrypt(raw)
			if err != nil {
				return Adapter{}, err
			}
			secretCipher, secretMask = enc, vault.MaskSecret(raw)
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
	if (in.Enabled != nil && !*in.Enabled) || (in.Enabled == nil && cur != nil && !cur.Enabled) {
		enabled = 0
	}
	row := map[string]any{
		"channel_id": cid, "title": title, "description": strings.TrimSpace(in.Description),
		"endpoint_url": endpoint, "auth_secret_cipher": secretCipher, "secret_mask": secretMask,
		"capabilities_json": string(capsBytes), "enabled": enabled, "updated_at_ms": time.Now().UnixMilli(),
	}
	if err := g.gdb.WithContext(ctx).Model(&controldb.ChannelAdapterRecord{}).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "channel_id"}}, DoUpdates: clause.Assignments(withoutKeys(row, "channel_id")),
	}).Create(row).Error; err != nil {
		return Adapter{}, err
	}
	return g.GetAdapter(ctx, cid)
}

func withoutKeys(src map[string]any, skip ...string) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	for _, k := range skip {
		delete(out, k)
	}
	return out
}

func (g *Gateway) ToggleAdapterAdmin(ctx context.Context, channelID string, enabled bool) (Adapter, error) {
	cid := normalizeChannelID(channelID)
	if _, err := g.GetAdapter(ctx, cid); err != nil {
		return Adapter{}, err
	}
	if err := g.gdb.WithContext(ctx).Model(&controldb.ChannelAdapterRecord{}).Where("channel_id = ?", cid).
		Updates(map[string]any{"enabled": boolToInt(enabled), "updated_at_ms": time.Now().UnixMilli()}).Error; err != nil {
		return Adapter{}, err
	}
	return g.GetAdapter(ctx, cid)
}

func (g *Gateway) DeleteAdapterAdmin(ctx context.Context, channelID string) error {
	return g.gdb.WithContext(ctx).Where("channel_id = ?", normalizeChannelID(channelID)).Delete(&controldb.ChannelAdapterRecord{}).Error
}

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
