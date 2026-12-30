package sso

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
)

type pendingAuthState struct {
	OIDCNonce    string `json:"n"`           // OIDC `nonce` sent to the IdP and checked against id_token
	TicketID     string `json:"t,omitempty"` // stateless ticket ID used for single-use replay rejection
	CodeVerifier string `json:"v,omitempty"`
	ReturnOrigin string `json:"o"`
	RedirectURI  string `json:"r,omitempty"`
	ExpiresAtMs  int64  `json:"e"`
}

// issueAuthState stores the ticket in `oidc_auth_states` when a database is attached. The
// stateless `v1.` ticket is only used when no database is attached; a failed database write is
// returned as an error rather than falling back, so replay protection always lives in one table.
func (p *OIDCProvider) issueAuthState(ctx context.Context, st pendingAuthState) (string, error) {
	p.dbMu.RLock()
	gdb := p.gdb
	p.dbMu.RUnlock()

	if gdb == nil {
		return p.sealStateTicket(st)
	}
	randID, err := randomBase64URL(24)
	if err != nil {
		return "", err
	}
	stateID := "st_" + randID // 35 chars, strictly [A-Za-z0-9_-]
	nowMs := time.Now().UnixMilli()
	rec := controldb.OIDCAuthStateRecord{
		StateID:      stateID,
		Nonce:        st.OIDCNonce,
		CodeVerifier: st.CodeVerifier,
		ReturnOrigin: st.ReturnOrigin,
		RedirectURI:  st.RedirectURI,
		CreatedAtMs:  nowMs,
		ExpiresAtMs:  st.ExpiresAtMs,
		ConsumedAtMs: 0,
	}
	if err := gdb.WithContext(ctx).Create(&rec).Error; err != nil {
		return "", fmt.Errorf("oidc auth state write failed: %w", err)
	}
	return stateID, nil
}

func (p *OIDCProvider) sealStateTicket(st pendingAuthState) (string, error) {
	if st.TicketID == "" {
		id, err := randomBase64URL(18)
		if err != nil {
			return "", err
		}
		st.TicketID = id
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(p.stateKey[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(iv, iv, raw, []byte("vbot-oidc-state-v1"))
	return "v1." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (p *OIDCProvider) consumeDBState(ctx context.Context, stateID string) (pendingAuthState, error) {
	p.dbMu.RLock()
	gdb := p.gdb
	p.dbMu.RUnlock()
	if gdb == nil {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	}
	nowMs := time.Now().UnixMilli()
	invalidErr := fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	var st pendingAuthState
	err := gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rec controldb.OIDCAuthStateRecord
		if err := tx.Where("state_id = ?", stateID).First(&rec).Error; err != nil {
			return invalidErr
		}
		if rec.ConsumedAtMs != 0 || nowMs > rec.ExpiresAtMs {
			return invalidErr
		}
		res := tx.Model(&controldb.OIDCAuthStateRecord{}).
			Where("state_id = ? AND consumed_at_ms = 0 AND expires_at_ms >= ?", stateID, nowMs).
			Update("consumed_at_ms", nowMs)
		if res.Error != nil || res.RowsAffected != 1 {
			return invalidErr
		}
		st = pendingAuthState{
			OIDCNonce:    rec.Nonce,
			CodeVerifier: rec.CodeVerifier,
			ReturnOrigin: rec.ReturnOrigin,
			RedirectURI:  rec.RedirectURI,
			ExpiresAtMs:  rec.ExpiresAtMs,
		}
		return nil
	})
	if err != nil {
		return pendingAuthState{}, err
	}
	return st, nil
}

func (p *OIDCProvider) openAndConsumeStateTicket(ctx context.Context, rawState string) (pendingAuthState, error) {
	trimmed := strings.TrimSpace(rawState)
	if strings.HasPrefix(trimmed, "st_") {
		return p.consumeDBState(ctx, trimmed)
	}
	if !strings.HasPrefix(trimmed, "v1.") {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	}
	p.dbMu.RLock()
	attached := p.gdb != nil
	p.dbMu.RUnlock()
	if attached {
		// With a database attached, only `oidc_auth_states` tickets are accepted.
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	}
	blob, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(trimmed, "v1."))
	if err != nil {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	}
	block, err := aes.NewCipher(p.stateKey[:])
	if err != nil {
		return pendingAuthState{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return pendingAuthState{}, err
	}
	ns := gcm.NonceSize()
	if len(blob) <= ns {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	}
	plain, err := gcm.Open(nil, blob[:ns], blob[ns:], []byte("vbot-oidc-state-v1"))
	if err != nil {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	}
	var st pendingAuthState
	if err := json.Unmarshal(plain, &st); err != nil || st.TicketID == "" {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	}
	now := time.Now()
	if now.UnixMilli() > st.ExpiresAtMs {
		return pendingAuthState{}, fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	}

	if err := p.markTicketConsumed(st.TicketID, time.UnixMilli(st.ExpiresAtMs)); err != nil {
		return pendingAuthState{}, err
	}
	return st, nil
}

// markTicketConsumed records a stateless ticket as used in process memory. It is only used
// when no database is attached; per-pod memory is acceptable for that single-instance mode.
func (p *OIDCProvider) markTicketConsumed(ticketID string, expiresAt time.Time) error {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, exp := range p.consumed {
		if now.After(exp) {
			delete(p.consumed, k)
		}
	}
	if _, used := p.consumed[ticketID]; used {
		return fmt.Errorf("%w: invalid or expired OIDC state", auth.ErrUnauthorized)
	}
	p.consumed[ticketID] = expiresAt
	return nil
}
