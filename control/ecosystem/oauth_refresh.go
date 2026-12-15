package ecosystem

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/vault"
)

// OAuth 连接的 access_token 自动续期。
//
// 设计要点（多实例安全）：
//   - 续期所需数据（refresh_token、过期时间、client 凭据）都存在 app_connections 表里，凭据类字段经 vault 加密；
//   - 刷新前先在数据库里抢「租约」（refresh_lease_*），同一时刻只有一个实例会去换证；
//     抢不到的实例等待并重新读库，直接使用别人刷新出来的新 token；
//   - 飞书等的 refresh_token 只能用一次，所以换证成功后用「旧 refresh_token 比对」的方式回写（CAS），
//     并且换证和回写不受调用方取消的影响，避免 token 已被消耗却没存下来；
//   - 只有明确的「凭据已失效」才把连接标为 expired；网络抖动等临时错误不改状态，下次再试。
const (
	oauthRefreshSkew      = 3 * time.Minute  // 距离过期不足这么久就提前刷新
	oauthRefreshLeaseTTL  = 30 * time.Second // 租约有效期，需大于单次刷新的最长耗时
	oauthRefreshTimeout   = 20 * time.Second // 单次刷新（HTTP + 回写）的最长耗时
	oauthRefreshWaitStep  = 300 * time.Millisecond
	oauthRefreshWaitLimit = 5 * time.Second
)

// oauthTokenSet 是授权码换证 / 刷新 返回的令牌信息。
type oauthTokenSet struct {
	AccessToken        string
	RefreshToken       string
	ExpiresAtMs        int64 // 0 表示服务端没给有效期（视为长期有效，不做续期）
	RefreshExpiresAtMs int64
}

// oauthTokenReply 是 token 接口的原始应答（已解析）。AccessToken 为空表示接口层面失败。
type oauthTokenReply struct {
	Set        oauthTokenSet
	HTTPStatus int
	Code       int    // 飞书风格的 code，非 0 表示失败
	ErrCode    string // OAuth 标准 error 字段
	Message    string
}

// permanent 判断失败是否意味着 refresh_token / 客户端凭据已经不可用，只能让用户重新授权。
// 未知错误一律按临时错误处理，宁可多试几次也不误杀连接。
func (r oauthTokenReply) permanent() bool {
	switch r.Code {
	case 20024, // refresh_token 与 client_id 不匹配
		20026, // refresh_token 无效
		20037, // refresh_token 已过期
		20064, // refresh_token 已被撤销
		20073, // refresh_token 已被使用
		20074: // 应用未开启刷新 user_access_token
		return true
	}
	switch strings.ToLower(r.ErrCode) {
	case "invalid_grant", "invalid_client", "unauthorized_client":
		return true
	}
	return false
}

// postOAuthToken 向应用配置的 token 地址发请求（授权码换证和刷新共用）。
// 返回 error 仅表示网络 / 解析层面的失败；接口层面的失败体现在 reply.Set.AccessToken 为空。
func (s *AppStore) postOAuthToken(ctx context.Context, app CatalogApp, params map[string]string) (oauthTokenReply, error) {
	var req *http.Request
	var err error
	if app.OAuthTokenBody == "json" {
		payload, _ := json.Marshal(params)
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, app.OAuthTokenURL, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{}
		for k, v := range params {
			form.Set(k, v)
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, app.OAuthTokenURL, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return oauthTokenReply{}, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return oauthTokenReply{}, err
	}
	defer resp.Body.Close()

	type tokenFields struct {
		AccessToken           string `json:"access_token"`
		RefreshToken          string `json:"refresh_token"`
		ExpiresIn             int64  `json:"expires_in"`
		RefreshTokenExpiresIn int64  `json:"refresh_token_expires_in"`
	}
	var body struct {
		tokenFields
		Data             tokenFields `json:"data"`
		Code             int         `json:"code"`
		Error            string      `json:"error"`
		ErrorDescription string      `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&body); err != nil {
		return oauthTokenReply{}, err
	}
	tf := body.tokenFields
	if strings.TrimSpace(tf.AccessToken) == "" {
		tf = body.Data
	}
	reply := oauthTokenReply{
		HTTPStatus: resp.StatusCode,
		Code:       body.Code,
		ErrCode:    strings.TrimSpace(body.Error),
		Message:    strings.TrimSpace(body.ErrorDescription),
	}
	if reply.Message == "" {
		reply.Message = reply.ErrCode
	}
	reply.Set.AccessToken = strings.TrimSpace(tf.AccessToken)
	reply.Set.RefreshToken = strings.TrimSpace(tf.RefreshToken)
	nowMs := time.Now().UnixMilli()
	if tf.ExpiresIn > 0 {
		reply.Set.ExpiresAtMs = nowMs + tf.ExpiresIn*1000
	}
	if tf.RefreshTokenExpiresIn > 0 {
		reply.Set.RefreshExpiresAtMs = nowMs + tf.RefreshTokenExpiresIn*1000
	}
	return reply, nil
}

// oauthRefreshState 是 app_connections 中与续期相关的列。
type oauthRefreshState struct {
	RefreshCipher      string
	ExpiresAtMs        int64
	RefreshExpiresAtMs int64
	ClientID           string
	ClientSecretCipher string
}

func (st oauthRefreshState) enabled() bool {
	return st.RefreshCipher != "" && st.ExpiresAtMs > 0
}

func (s *AppStore) loadOAuthRefreshState(ctx context.Context, connID string) (oauthRefreshState, error) {
	var st oauthRefreshState
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT refresh_cipher, expires_at_ms, refresh_expires_at_ms, oauth_client_id, oauth_client_secret_cipher FROM app_connections WHERE connection_id = ?`),
		connID,
	).Scan(&st.RefreshCipher, &st.ExpiresAtMs, &st.RefreshExpiresAtMs, &st.ClientID, &st.ClientSecretCipher)
	return st, err
}

// storeOAuthRefreshState 在授权成功后保存续期所需的数据。服务端没返回 refresh_token 或有效期时什么都不做
// （此时连接和以前一样，过期后需要重新授权）。
func (s *AppStore) storeOAuthRefreshState(ctx context.Context, connID string, set oauthTokenSet, clientID, clientSecret string) error {
	if set.RefreshToken == "" || set.ExpiresAtMs == 0 {
		return nil
	}
	refreshCipher, err := s.vault.Encrypt(set.RefreshToken)
	if err != nil {
		return err
	}
	secretCipher, err := s.vault.Encrypt(clientSecret)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE app_connections SET refresh_cipher = ?, expires_at_ms = ?, refresh_expires_at_ms = ?, oauth_client_id = ?, oauth_client_secret_cipher = ?, refresh_lease_id = '', refresh_lease_until_ms = 0 WHERE connection_id = ?`),
		refreshCipher, set.ExpiresAtMs, set.RefreshExpiresAtMs, clientID, secretCipher, connID,
	)
	return err
}

// clearOAuthRefreshState 清除续期数据。用户手动改了密钥时调用，避免旧的 refresh_token 之后把手填的密钥覆盖掉。
func (s *AppStore) clearOAuthRefreshState(ctx context.Context, connID string) {
	_, _ = s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE app_connections SET refresh_cipher = '', expires_at_ms = 0, refresh_expires_at_ms = 0, oauth_client_id = '', oauth_client_secret_cipher = '', refresh_lease_id = '', refresh_lease_until_ms = 0 WHERE connection_id = ?`),
		connID,
	)
}

// refreshOAuthIfNeeded 在 access_token 临近过期时刷新它。返回 true 表示库里的 token 已经是新的（调用方应重新读取）。
// 它从不返回错误：刷新失败时调用方继续用旧 token，由下游的 401 处理逻辑兜底。
func (s *AppStore) refreshOAuthIfNeeded(ctx context.Context, connID string) bool {
	st, err := s.loadOAuthRefreshState(ctx, connID)
	if err != nil || !st.enabled() {
		return false
	}
	nowMs := time.Now().UnixMilli()
	if st.ExpiresAtMs-oauthRefreshSkew.Milliseconds() > nowMs {
		return false
	}
	if st.RefreshExpiresAtMs > 0 && st.RefreshExpiresAtMs <= nowMs {
		s.markOAuthRefreshDead(ctx, connID, st.RefreshCipher)
		return false
	}

	var leaseBytes [12]byte
	_, _ = rand.Read(leaseBytes[:])
	leaseID := hex.EncodeToString(leaseBytes[:])
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE app_connections SET refresh_lease_id = ?, refresh_lease_until_ms = ? WHERE connection_id = ? AND refresh_cipher <> '' AND refresh_lease_until_ms < ?`),
		leaseID, nowMs+oauthRefreshLeaseTTL.Milliseconds(), connID, nowMs,
	)
	if err != nil {
		log.Printf("[ecosystem] oauth refresh lease %s: %v", connID, err)
		return false
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// 别的实例（或本实例的另一个请求）正在刷新，等它写回新 token。
		return s.waitForOAuthRefresh(ctx, connID)
	}

	// 换证和回写不跟随调用方取消：refresh_token 一旦被飞书消耗，新 token 必须落库。
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), oauthRefreshTimeout)
	defer cancel()
	return s.doOAuthRefresh(rctx, connID, leaseID)
}

func (s *AppStore) releaseOAuthRefreshLease(ctx context.Context, connID, leaseID string) {
	_, _ = s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE app_connections SET refresh_lease_id = '', refresh_lease_until_ms = 0 WHERE connection_id = ? AND refresh_lease_id = ?`),
		connID, leaseID,
	)
}

func (s *AppStore) doOAuthRefresh(ctx context.Context, connID, leaseID string) bool {
	// 拿到租约后重新读一次：可能刚好有别的实例刚刷完。
	st, err := s.loadOAuthRefreshState(ctx, connID)
	if err != nil || !st.enabled() {
		s.releaseOAuthRefreshLease(ctx, connID, leaseID)
		return false
	}
	if st.ExpiresAtMs-oauthRefreshSkew.Milliseconds() > time.Now().UnixMilli() {
		s.releaseOAuthRefreshLease(ctx, connID, leaseID)
		return true
	}

	var slug string
	if err := s.db.QueryRowContext(ctx, s.rebind(`SELECT slug FROM app_connections WHERE connection_id = ?`), connID).Scan(&slug); err != nil {
		s.releaseOAuthRefreshLease(ctx, connID, leaseID)
		return false
	}
	app, err := s.GetCatalogApp(ctx, slug)
	if err != nil || app.OAuthTokenURL == "" {
		log.Printf("[ecosystem] oauth refresh %s: catalog app %q unavailable: %v", connID, slug, err)
		s.releaseOAuthRefreshLease(ctx, connID, leaseID)
		return false
	}
	refreshToken, err1 := s.vault.Decrypt(st.RefreshCipher)
	clientSecret, err2 := s.vault.Decrypt(st.ClientSecretCipher)
	if err1 != nil || err2 != nil || refreshToken == "" {
		log.Printf("[ecosystem] oauth refresh %s: cannot decrypt stored credentials", connID)
		s.releaseOAuthRefreshLease(ctx, connID, leaseID)
		return false
	}

	reply, err := s.postOAuthToken(ctx, app, map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     st.ClientID,
		"client_secret": clientSecret,
		"refresh_token": refreshToken,
	})
	if err != nil {
		log.Printf("[ecosystem] oauth refresh %s: request failed: %v", connID, err)
		s.releaseOAuthRefreshLease(ctx, connID, leaseID)
		return false
	}
	if reply.Set.AccessToken == "" {
		if reply.permanent() {
			log.Printf("[ecosystem] oauth refresh %s: credential no longer valid (code=%d error=%q), re-authorization required", connID, reply.Code, reply.ErrCode)
			s.markOAuthRefreshDead(ctx, connID, st.RefreshCipher)
		} else {
			log.Printf("[ecosystem] oauth refresh %s: temporary failure (HTTP %d code=%d error=%q)", connID, reply.HTTPStatus, reply.Code, reply.ErrCode)
			s.releaseOAuthRefreshLease(ctx, connID, leaseID)
		}
		return false
	}

	// 有些服务端刷新时不返回新的 refresh_token，沿用旧的。
	newRefresh := reply.Set.RefreshToken
	if newRefresh == "" {
		newRefresh = refreshToken
	}
	accessCipher, err := s.vault.Encrypt(reply.Set.AccessToken)
	if err != nil {
		s.releaseOAuthRefreshLease(ctx, connID, leaseID)
		return false
	}
	refreshCipher, err := s.vault.Encrypt(newRefresh)
	if err != nil {
		s.releaseOAuthRefreshLease(ctx, connID, leaseID)
		return false
	}
	// 以「旧 refresh_token 仍是库里那个」为条件回写；用户期间重新授权过的话，这次结果应当丢弃。
	// 失败时重试几次：此时旧 refresh_token 已被消耗，丢了就只能让用户重新授权。
	var wrote bool
	for attempt := 0; attempt < 3; attempt++ {
		res, werr := s.db.ExecContext(
			ctx,
			s.rebind(`UPDATE app_connections SET secret_cipher = ?, secret_mask = ?, status = 'ok', updated_at_ms = ?, refresh_cipher = ?, expires_at_ms = ?, refresh_expires_at_ms = ?, refresh_lease_id = '', refresh_lease_until_ms = 0 WHERE connection_id = ? AND refresh_cipher = ?`),
			accessCipher, vault.MaskSecret(reply.Set.AccessToken), time.Now().UnixMilli(), refreshCipher, reply.Set.ExpiresAtMs, reply.Set.RefreshExpiresAtMs, connID, st.RefreshCipher,
		)
		if werr == nil {
			n, _ := res.RowsAffected()
			wrote = n > 0
			err = nil
			break
		}
		err = werr
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		log.Printf("[ecosystem] oauth refresh %s: refreshed but failed to persist, re-authorization will be needed: %v", connID, err)
		return false
	}
	if !wrote {
		log.Printf("[ecosystem] oauth refresh %s: connection changed during refresh, discarding result", connID)
		return false
	}
	s.invalidateSession(connID)
	return true
}

// markOAuthRefreshDead 把连接标为 expired 并停止自动续期。以旧 refresh_token 为条件，
// 避免把别的实例已经刷新成功的连接误杀。
func (s *AppStore) markOAuthRefreshDead(ctx context.Context, connID, oldRefreshCipher string) {
	_, _ = s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE app_connections SET status = 'expired', refresh_cipher = '', expires_at_ms = 0, refresh_expires_at_ms = 0, oauth_client_secret_cipher = '', refresh_lease_id = '', refresh_lease_until_ms = 0 WHERE connection_id = ? AND refresh_cipher = ?`),
		connID, oldRefreshCipher,
	)
}

// waitForOAuthRefresh 等待别处正在进行的刷新完成。返回 true 表示库里已有新 token。
func (s *AppStore) waitForOAuthRefresh(ctx context.Context, connID string) bool {
	deadline := time.Now().Add(oauthRefreshWaitLimit)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(oauthRefreshWaitStep):
		}
		st, err := s.loadOAuthRefreshState(ctx, connID)
		if err != nil {
			if err == sql.ErrNoRows {
				return false
			}
			continue
		}
		if !st.enabled() {
			return false // 已被标为失效或清除，不用再等
		}
		if st.ExpiresAtMs-oauthRefreshSkew.Milliseconds() > time.Now().UnixMilli() {
			return true
		}
	}
	return false
}
