package ecosystem

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/tenant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Cursor PKCE Login & Grok Bot Link Importer (`VBOT-8` parity with `bot-lite/control/internal/cursor` + `api/{cursor,grok}.go`):
// Includes all 3 mandatory VBot architectural upgrades over `bot-lite`:
// 1. Cursor access_token / refresh_token / PKCE verifier are AES-256-GCM Vault-encrypted at rest (`access_cipher`, `refresh_cipher`, `verifier_cipher`).
// 2. Pending sign-in state lives in SQL (`cursor_pending_logins`), surviving pod restarts and multi-replica load balancing.
// 3. Strictly isolated by `(org_id, user_id)` so users never see or share each other's Cursor sessions.

const (
	DefaultCursorAPIBase     = "https://api2.cursor.sh"
	DefaultCursorLoginPage   = "https://cursor.com/loginDeepControl"
	DefaultCursorCLIClientID = "KbZUR41cY7W6zRSdpSUJ7I7mLYBKOCmB"
	DefaultXAIBase           = "https://x.ai"
	cursorImportDetailsPath  = "/aiserver.v1.GrokBotService/GetGrokBotTemplateImportDetails"
	CursorSignInWindow       = 10 * time.Minute
	cursorMaxResponseBytes   = 4 << 20
)

var (
	ErrCursorNotConnected = errors.New("请先在「个人设置 → 账号与连接」中连接你的 Cursor 账号后再导入 Grok 岗位链接")
	ErrCursorUnauthorized = errors.New("Cursor 登录已过期或失效，请重新连接 Cursor 账号")
	ErrCursorPlanRequired = errors.New("该 Cursor 账号没有 Grok Bot 权限（需要 Ultra 或 Premium 团队席位）")
	ErrGrokNotShared      = errors.New("该 Grok 岗位没有公开分享配置")
	ErrGrokBadLink        = errors.New("无法识别的 Grok 岗位链接（支持 x.ai/bot/、grokbot:// 及市场岗位地址）")
	ErrGrokCardMissing    = errors.New("没有在 x.ai 上找到这个岗位")
	ErrGrokBadAnswer      = errors.New("Cursor / x.ai 返回内容无法识别，可能是外部接口已变化")

	grokShareIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{21}$`)
	grokSlugRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,79}$`)
	grokHexColor  = regexp.MustCompile(`(?i)^#[0-9a-f]{3,8}$`)
	grokAddHrefRe = regexp.MustCompile(`"addHref"\s*:\s*"/bot/([A-Za-z0-9_-]{21})"`)
	grokBotPathRe = regexp.MustCompile(`/bot/([A-Za-z0-9_-]{21})`)
	grokCtrlRe    = regexp.MustCompile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
	cursorPlanRe  = regexp.MustCompile(`(?i)requires an ultra|premium .*seat|ERROR_UNAUTHORIZED`)
	cursorUnauth  = regexp.MustCompile(`ERROR_NOT_LOGGED_IN`)
	grokSlugSanRe = regexp.MustCompile(`[^a-z0-9]+`)
)

type CursorEndpoints struct {
	APIBase           string
	LoginPage         string
	ClientID          string
	XAIBase           string
	AllowInsecureBlob bool
	HTTPClient        *http.Client
}

type CursorStatus struct {
	SignedIn bool   `json:"signed_in"`
	Waiting  bool   `json:"waiting"`
	LoginURL string `json:"login_url,omitempty"`
	Error    string `json:"error,omitempty"`
}

type GrokCard struct {
	ShareID     string `json:"share_id"`
	Name        string `json:"name"`
	Creator     string `json:"creator,omitempty"`
	Description string `json:"description,omitempty"`
	Color       string `json:"color,omitempty"`
	URL         string `json:"url"`
	Slug        string `json:"slug,omitempty"`
}

type GrokExportSkill struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Body        string `json:"body"`
}

type GrokExportPkg struct {
	Format         string            `json:"format"`
	Name           string            `json:"name"`
	Description    string            `json:"description"`
	Instructions   string            `json:"instructions"`
	GettingStarted string            `json:"getting_started,omitempty"`
	Skills         []GrokExportSkill `json:"skills"`
	Routines       []json.RawMessage `json:"routines"`
	Plugins        []json.RawMessage `json:"plugins"`
	Memories       []string          `json:"memories"`
}

func (s *AppStore) SetCursorEndpoints(ep CursorEndpoints) {
	s.mu.Lock()
	s.cursorEndpoints = ep
	s.mu.Unlock()
}

func (s *AppStore) resolveCursorEndpoints() CursorEndpoints {
	s.mu.Lock()
	ep := s.cursorEndpoints
	s.mu.Unlock()
	if strings.TrimSpace(ep.APIBase) == "" {
		ep.APIBase = DefaultCursorAPIBase
	}
	ep.APIBase = strings.TrimRight(strings.TrimSpace(ep.APIBase), "/")
	if strings.TrimSpace(ep.LoginPage) == "" {
		ep.LoginPage = DefaultCursorLoginPage
	}
	if strings.TrimSpace(ep.ClientID) == "" {
		ep.ClientID = DefaultCursorCLIClientID
	}
	if strings.TrimSpace(ep.XAIBase) == "" {
		ep.XAIBase = DefaultXAIBase
	}
	ep.XAIBase = strings.TrimRight(strings.TrimSpace(ep.XAIBase), "/")
	if ep.HTTPClient == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = http.ProxyFromEnvironment
		tr.TLSHandshakeTimeout = 15 * time.Second
		ep.HTTPClient = &http.Client{
			Timeout:   30 * time.Second,
			Transport: telemetry.NewHTTPTransport(tr),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return ep
}

// ParseGrokLink recognizes `https://x.ai/bot/<id>`, `grokbot://...?id=<id>`,
// `https://x.ai/bot/marketplace/bots/<slug>`, and bare 21-char share IDs.
func ParseGrokLink(raw string) (shareID, slug string, err error) {
	trimmed := strings.TrimSpace(raw)
	if grokShareIDRe.MatchString(trimmed) {
		return trimmed, "", nil
	}
	u, perr := url.Parse(trimmed)
	if perr != nil {
		return "", "", ErrGrokBadLink
	}
	switch strings.ToLower(u.Scheme) {
	case "grokbot":
		if id := u.Query().Get("id"); grokShareIDRe.MatchString(id) {
			return id, "", nil
		}
	case "https", "http":
		h := strings.ToLower(u.Hostname())
		if u.Scheme == "http" && h != "127.0.0.1" && h != "localhost" {
			break
		}
		if u.Scheme == "https" && h != "x.ai" && h != "www.x.ai" {
			break
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) == 4 && parts[0] == "bot" && parts[1] == "marketplace" && parts[2] == "bots" && grokSlugRe.MatchString(parts[3]) {
			return "", parts[3], nil
		}
		if len(parts) == 2 && parts[0] == "bot" && grokShareIDRe.MatchString(parts[1]) {
			return parts[1], "", nil
		}
	}
	return "", "", ErrGrokBadLink
}

func (s *AppStore) StartCursorSignIn(ctx context.Context, caller tenant.Principal) (string, error) {
	ep := s.resolveCursorEndpoints()
	var rawVerifier [32]byte
	if _, err := rand.Read(rawVerifier[:]); err != nil {
		return "", err
	}
	verifier := base64.RawURLEncoding.EncodeToString(rawVerifier[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	var id [16]byte
	_, _ = rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	loginUUID := fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:])

	q := url.Values{
		"challenge":      {challenge},
		"uuid":           {loginUUID},
		"mode":           {"login"},
		"redirectTarget": {"cli"},
	}
	loginURL := ep.LoginPage + "?" + q.Encode()

	verifierCipher, err := s.vault.Encrypt(verifier)
	if err != nil {
		return "", err
	}
	nowMs := time.Now().UnixMilli()
	// Opportunistically reap expired pending rows (> 10m)
	_ = s.gdb.WithContext(ctx).
		Where("started_at_ms < ? AND last_error = ''", time.Now().Add(-CursorSignInWindow).UnixMilli()).
		Delete(&controldb.CursorPendingLoginRecord{}).Error
	rec := controldb.CursorPendingLoginRecord{
		OrgID:          caller.OrgID,
		UserID:         caller.UserID,
		LoginUUID:      loginUUID,
		VerifierCipher: verifierCipher,
		LoginURL:       loginURL,
		StartedAtMs:    nowMs,
		LastError:      "",
	}
	if err := s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"login_uuid",
				"verifier_cipher",
				"login_url",
				"started_at_ms",
				"last_error",
			}),
		}).
		Create(&rec).Error; err != nil {
		return "", err
	}
	return loginURL, nil
}

func (s *AppStore) GetCursorStatus(ctx context.Context, caller tenant.Principal) (CursorStatus, error) {
	var pending controldb.CursorPendingLoginRecord
	perr := s.gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		First(&pending).Error
	lastErr := pending.LastError

	waiting := false
	if perr == nil && pending.LoginUUID != "" && pending.VerifierCipher != "" && lastErr == "" {
		if time.Since(time.UnixMilli(pending.StartedAtMs)) > CursorSignInWindow {
			lastErr = "Cursor 登录超时，请重新发起连接"
			_ = s.gdb.WithContext(ctx).
				Model(&controldb.CursorPendingLoginRecord{}).
				Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
				Updates(map[string]any{
					"login_uuid":      "",
					"verifier_cipher": "",
					"last_error":      lastErr,
				}).Error
		} else if verifier, derr := s.vault.Decrypt(pending.VerifierCipher); derr == nil && verifier != "" {
			access, refresh, stillWaiting, pollErr := s.pollCursorAuth(ctx, pending.LoginUUID, verifier)
			if stillWaiting {
				waiting = true
			} else if pollErr != nil {
				lastErr = pollErr.Error()
				_ = s.gdb.WithContext(ctx).
					Model(&controldb.CursorPendingLoginRecord{}).
					Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
					Updates(map[string]any{
						"login_uuid":      "",
						"verifier_cipher": "",
						"last_error":      lastErr,
					}).Error
			} else if serr := s.saveEncryptedCursorSession(ctx, caller, access, refresh); serr != nil {
				lastErr = "保存加密登录态失败"
			} else {
				_ = s.gdb.WithContext(ctx).
					Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
					Delete(&controldb.CursorPendingLoginRecord{}).Error
			}
		}
	}

	signedIn := s.hasCursorSession(ctx, caller)
	out := CursorStatus{
		SignedIn: signedIn,
		Waiting:  waiting,
	}
	if waiting {
		out.LoginURL = pending.LoginURL
	}
	if !signedIn && !waiting && lastErr != "" {
		out.Error = lastErr
	}
	return out, nil
}

func (s *AppStore) SignOutCursor(ctx context.Context, caller tenant.Principal) error {
	_ = s.gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		Delete(&controldb.CursorPendingLoginRecord{}).Error
	return s.gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		Delete(&controldb.CursorSessionRecord{}).Error
}

func (s *AppStore) hasCursorSession(ctx context.Context, caller tenant.Principal) bool {
	var rec controldb.CursorSessionRecord
	err := s.gdb.WithContext(ctx).
		Select("access_cipher").
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		First(&rec).Error
	return err == nil && rec.AccessCipher != ""
}

func (s *AppStore) saveEncryptedCursorSession(ctx context.Context, caller tenant.Principal, access, refresh string) error {
	accCipher, err := s.vault.Encrypt(strings.TrimSpace(access))
	if err != nil {
		return err
	}
	refCipher := ""
	if strings.TrimSpace(refresh) != "" {
		refCipher, err = s.vault.Encrypt(strings.TrimSpace(refresh))
		if err != nil {
			return err
		}
	}
	rec := controldb.CursorSessionRecord{
		OrgID:         caller.OrgID,
		UserID:        caller.UserID,
		AccessCipher:  accCipher,
		RefreshCipher: refCipher,
		UpdatedAtMs:   time.Now().UnixMilli(),
	}
	return s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"access_cipher", "refresh_cipher", "updated_at_ms"}),
		}).
		Create(&rec).Error
}

func (s *AppStore) getDecryptedCursorSession(ctx context.Context, caller tenant.Principal) (string, string, error) {
	var rec controldb.CursorSessionRecord
	err := s.gdb.WithContext(ctx).
		Select("access_cipher, refresh_cipher").
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) || rec.AccessCipher == "" {
		return "", "", ErrCursorNotConnected
	}
	if err != nil {
		return "", "", err
	}
	access, err := s.vault.Decrypt(rec.AccessCipher)
	if err != nil {
		return "", "", ErrCursorUnauthorized
	}
	var refresh string
	if rec.RefreshCipher != "" {
		refresh, _ = s.vault.Decrypt(rec.RefreshCipher)
	}
	return access, refresh, nil
}

func (s *AppStore) withCursorToken(ctx context.Context, caller tenant.Principal, fn func(accessToken string) error) error {
	access, refresh, err := s.getDecryptedCursorSession(ctx, caller)
	if err != nil {
		return err
	}
	renew := func() bool {
		newAcc, newRef, rerr := s.renewCursorToken(ctx, refresh)
		if rerr != nil {
			return false
		}
		access, refresh = newAcc, newRef
		_ = s.saveEncryptedCursorSession(ctx, caller, newAcc, newRef)
		return true
	}
	if cursorJWTExpired(access, time.Now()) && !renew() {
		_ = s.SignOutCursor(ctx, caller)
		return ErrCursorUnauthorized
	}
	err = fn(access)
	if errors.Is(err, ErrCursorUnauthorized) {
		if renew() {
			err = fn(access)
		}
		if errors.Is(err, ErrCursorUnauthorized) {
			_ = s.SignOutCursor(ctx, caller)
		}
	}
	return err
}

func cursorJWTExpired(token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var p struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(raw, &p) != nil || p.Exp == 0 {
		return false
	}
	return int64(p.Exp) <= now.Unix()
}

func parseCursorTokenPair(data []byte) (string, string) {
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return "", ""
	}
	pick := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	return pick("accessToken", "access_token"), pick("refreshToken", "refresh_token")
}

func (s *AppStore) cursorSend(ctx context.Context, method, fullURL string, body any, bearer string, extra map[string]string) (int, []byte, error) {
	ep := s.resolveCursorEndpoints()
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := ep.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, cursorMaxResponseBytes+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if len(data) > cursorMaxResponseBytes {
		return resp.StatusCode, nil, errors.New("响应体超过 4MB 上限")
	}
	return resp.StatusCode, data, nil
}

func (s *AppStore) pollCursorAuth(ctx context.Context, loginUUID, verifier string) (string, string, bool, error) {
	ep := s.resolveCursorEndpoints()
	cliHdr := map[string]string{"x-cursor-client-type": "cli"}
	code, data, err := s.cursorSend(ctx, http.MethodPost, ep.APIBase+"/auth/poll", map[string]string{
		"uuid":     loginUUID,
		"verifier": verifier,
	}, "", cliHdr)
	if err != nil {
		return "", "", true, err
	}
	if code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
		q := url.Values{"uuid": {loginUUID}, "verifier": {verifier}}
		code, data, err = s.cursorSend(ctx, http.MethodGet, ep.APIBase+"/auth/poll?"+q.Encode(), nil, "", cliHdr)
		if err != nil {
			return "", "", true, err
		}
	}
	if code == http.StatusNotFound {
		return "", "", true, nil
	}
	if code != http.StatusOK {
		return "", "", false, fmt.Errorf("Cursor 拒绝了本次登录（HTTP %d）", code)
	}
	acc, ref := parseCursorTokenPair(data)
	if acc == "" {
		return "", "", false, ErrGrokBadAnswer
	}
	return acc, ref, false, nil
}

func (s *AppStore) renewCursorToken(ctx context.Context, refresh string) (string, string, error) {
	if strings.TrimSpace(refresh) == "" {
		return "", "", ErrCursorUnauthorized
	}
	ep := s.resolveCursorEndpoints()
	code, data, err := s.cursorSend(ctx, http.MethodPost, ep.APIBase+"/oauth/token", map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     ep.ClientID,
		"refresh_token": refresh,
	}, "", map[string]string{"x-cursor-client-type": "cli"})
	if err != nil || code != http.StatusOK {
		return "", "", ErrCursorUnauthorized
	}
	acc, ref := parseCursorTokenPair(data)
	if acc == "" {
		return "", "", ErrCursorUnauthorized
	}
	if ref == "" {
		ref = refresh
	}
	return acc, ref, nil
}
