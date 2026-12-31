package channel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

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

func (b UserBinding) StatusView(adapter *Adapter) map[string]any {
	out := make(map[string]any, len(b.Meta)+12)
	for k, v := range b.Meta {
		out[k] = v
	}
	out["channel_id"] = b.ChannelID
	out["adapter_ready"] = adapter != nil && adapter.Enabled && strings.TrimSpace(adapter.EndpointURL) != ""
	if adapter != nil {
		out["title"], out["description"], out["capabilities"] = adapter.Title, adapter.Description, adapter.Capabilities
	}
	out["configured"] = b.Configured
	if b.InstallID != "" {
		out["install_id"] = b.InstallID
	}
	out["external_user_id"] = b.ExternalUserID
	out["away"], out["push_enabled"], out["push_delay_sec"], out["updated_at_ms"] = b.Away, b.PushEnabled, b.PushDelaySec, b.UpdatedAtMs
	if len(b.Meta) > 0 {
		out["meta"] = b.Meta
	}
	return out
}

type ActionDelivery struct {
	ActionID, ChannelID, UserID, SessionID, ExternalMessageID, Status string
}

func fromDBBinding(r controldb.ChannelBindingRecord) UserBinding {
	delay := r.PushDelaySec
	if delay < MinPushDelaySec {
		delay = DefaultPushDelaySec
	}
	b := UserBinding{
		UserID: r.UserID, ChannelID: r.ChannelID, InstallID: r.InstallID, ExternalUserID: r.ExternalUserID,
		Configured: r.Configured != 0, Away: r.AwayMode != 0, PushEnabled: r.PushEnabled != 0, PushDelaySec: delay,
		LastInboundAtMs: r.LastInboundAtMs, LastDesktopAtMs: r.LastDesktopAtMs, UpdatedAtMs: r.UpdatedAtMs,
	}
	if strings.TrimSpace(r.ConfigMetaJSON) != "" {
		_ = json.Unmarshal([]byte(r.ConfigMetaJSON), &b.Meta)
	}
	return b
}

func (g *Gateway) listBindingsWhere(ctx context.Context, query string, args ...any) ([]UserBinding, error) {
	var rows []controldb.ChannelBindingRecord
	if err := g.gdb.WithContext(ctx).Where(query, args...).Order("channel_id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]UserBinding, len(rows))
	for i, r := range rows {
		out[i] = fromDBBinding(r)
	}
	return out, nil
}

func (g *Gateway) GetBinding(ctx context.Context, caller auth.Principal, channelID string) (UserBinding, error) {
	cid := normalizeChannelID(channelID)
	var rec controldb.ChannelBindingRecord
	err := g.gdb.WithContext(ctx).Where("user_id = ? AND channel_id = ?", caller.UserID, cid).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return UserBinding{UserID: caller.UserID, ChannelID: cid, PushEnabled: true, PushDelaySec: DefaultPushDelaySec}, nil
	}
	if err != nil {
		return UserBinding{}, err
	}
	return fromDBBinding(rec), nil
}

func (g *Gateway) ListUserBindings(ctx context.Context, caller auth.Principal) ([]UserBinding, error) {
	return g.listBindingsWhere(ctx, "user_id = ?", caller.UserID)
}

func (g *Gateway) ListBoundChannels(ctx context.Context, caller auth.Principal) ([]UserBinding, error) {
	return g.listBindingsWhere(ctx, "user_id = ? AND configured = 1 AND external_user_id <> ''", caller.UserID)
}

func (g *Gateway) ListPushEligibleBindings(ctx context.Context) ([]UserBinding, error) {
	return g.listBindingsWhere(ctx, "configured = 1 AND external_user_id <> '' AND push_enabled = 1")
}

func (g *Gateway) FindBindingByExternalUser(ctx context.Context, channelID, installID, externalUserID string) (UserBinding, bool) {
	cid, ext, inst := normalizeChannelID(channelID), strings.TrimSpace(externalUserID), strings.TrimSpace(installID)
	if cid == "" || ext == "" {
		return UserBinding{}, false
	}
	var rec controldb.ChannelBindingRecord
	if inst != "" && g.gdb.WithContext(ctx).Where("channel_id = ? AND external_user_id = ? AND install_id = ?", cid, ext, inst).First(&rec).Error == nil {
		return fromDBBinding(rec), true
	}
	if g.gdb.WithContext(ctx).Where("channel_id = ? AND external_user_id = ?", cid, ext).Order("updated_at_ms DESC").First(&rec).Error != nil {
		return UserBinding{}, false
	}
	return fromDBBinding(rec), true
}

func (g *Gateway) upsertBinding(ctx context.Context, b UserBinding) (UserBinding, error) {
	b.ChannelID = normalizeChannelID(b.ChannelID)
	b.PushDelaySec = min(max(b.PushDelaySec, MinPushDelaySec), MaxPushDelaySec)
	metaJSON := "{}"
	if len(b.Meta) > 0 {
		if raw, err := json.Marshal(b.Meta); err == nil {
			metaJSON = string(raw)
		}
	}
	row := map[string]any{
		"user_id": b.UserID, "channel_id": b.ChannelID,
		"install_id": strings.TrimSpace(b.InstallID), "external_user_id": strings.TrimSpace(b.ExternalUserID),
		"configured": boolToInt(b.Configured), "away_mode": boolToInt(b.Away),
		"push_enabled": boolToInt(b.PushEnabled), "push_delay_sec": b.PushDelaySec,
		"last_inbound_at_ms": b.LastInboundAtMs, "last_desktop_at_ms": b.LastDesktopAtMs,
		"config_meta_json": metaJSON, "updated_at_ms": time.Now().UnixMilli(),
	}
	if err := g.gdb.WithContext(ctx).Model(&controldb.ChannelBindingRecord{}).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "user_id"}, {Name: "channel_id"}}, DoUpdates: clause.Assignments(withoutKeys(row, "user_id", "channel_id")),
	}).Create(row).Error; err != nil {
		return UserBinding{}, err
	}
	return g.GetBinding(ctx, auth.Principal{UserID: b.UserID}, b.ChannelID)
}

func (g *Gateway) mutateBinding(ctx context.Context, caller auth.Principal, channelID string, fn func(*UserBinding)) (UserBinding, error) {
	cur, err := g.GetBinding(ctx, caller, channelID)
	if err != nil {
		return UserBinding{}, err
	}
	fn(&cur)
	return g.upsertBinding(ctx, cur)
}

func (g *Gateway) SaveBindingFromAdapter(ctx context.Context, caller auth.Principal, channelID string, configured bool, installID, externalUserID string, meta map[string]any) (UserBinding, error) {
	saved, err := g.mutateBinding(ctx, caller, channelID, func(cur *UserBinding) {
		cur.Configured = configured
		if s := strings.TrimSpace(installID); s != "" {
			cur.InstallID = s
		}
		if s := strings.TrimSpace(externalUserID); s != "" {
			cur.ExternalUserID = s
		}
		if len(meta) > 0 {
			if cur.Meta == nil {
				cur.Meta = make(map[string]any, len(meta))
			}
			for k, v := range meta {
				cur.Meta[k] = v
			}
		}
	})
	if err == nil {
		g.notifyConfigured(ctx, caller, saved.ChannelID, saved.Configured, saved.ExternalUserID)
	}
	return saved, err
}

func (g *Gateway) SetAway(ctx context.Context, caller auth.Principal, channelID string, away bool) (UserBinding, error) {
	return g.mutateBinding(ctx, caller, channelID, func(cur *UserBinding) { cur.Away = away })
}

func (g *Gateway) SetAwayAll(ctx context.Context, caller auth.Principal, channelID string, away bool) error {
	if cid := normalizeChannelID(channelID); cid != "" {
		_, err := g.SetAway(ctx, caller, cid, away)
		return err
	}
	bindings, err := g.ListUserBindings(ctx, caller)
	if err != nil {
		return err
	}
	if len(bindings) == 0 {
		if adapters, _ := g.ListAdapters(ctx, false); len(adapters) == 1 {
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
	return g.mutateBinding(ctx, caller, channelID, func(cur *UserBinding) {
		if pushEnabled != nil {
			cur.PushEnabled = *pushEnabled
		}
		if pushDelaySec != nil {
			cur.PushDelaySec = min(max(*pushDelaySec, MinPushDelaySec), MaxPushDelaySec)
		}
	})
}

func (g *Gateway) RecordDesktopActivity(ctx context.Context, caller auth.Principal) {
	nowMs := time.Now().UnixMilli()
	_ = g.gdb.WithContext(ctx).Model(&controldb.ChannelBindingRecord{}).Where("user_id = ?", caller.UserID).
		Updates(map[string]any{"away_mode": 0, "last_desktop_at_ms": nowMs, "updated_at_ms": nowMs}).Error
}

func (g *Gateway) RecordInboundActivity(ctx context.Context, userID, channelID string) {
	nowMs := time.Now().UnixMilli()
	_ = g.gdb.WithContext(ctx).Model(&controldb.ChannelBindingRecord{}).Where("user_id = ? AND channel_id = ?", userID, normalizeChannelID(channelID)).
		Updates(map[string]any{"last_inbound_at_ms": nowMs, "updated_at_ms": nowMs}).Error
}

func (g *Gateway) IsUserActiveOnChannel(ctx context.Context, caller auth.Principal, channelID string) bool {
	b, err := g.GetBinding(ctx, caller, channelID)
	return err == nil && b.LastInboundAtMs > 0 && b.LastInboundAtMs > b.LastDesktopAtMs
}

func (g *Gateway) GenerateBindCode(ctx context.Context, caller auth.Principal, channelID string) string {
	raw := make([]byte, 3)
	_, _ = rand.Read(raw)
	code := strings.ToUpper(hex.EncodeToString(raw))
	nowMs := time.Now().UnixMilli()
	_ = g.gdb.WithContext(ctx).Where("expires_at_ms <= ?", nowMs).Delete(&controldb.ChannelBindCodeRecord{}).Error
	_ = g.gdb.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "code"}},
		DoUpdates: clause.AssignmentColumns([]string{"channel_id", "user_id", "expires_at_ms"}),
	}).Create(&controldb.ChannelBindCodeRecord{
		Code: code, ChannelID: normalizeChannelID(channelID), UserID: caller.UserID,
		ExpiresAtMs: nowMs + (10 * time.Minute).Milliseconds(),
	}).Error
	return code
}

func (g *Gateway) RedeemBindCode(ctx context.Context, channelID, code, installID, externalUserID string) (auth.Principal, bool) {
	cid, cleanCode, ext := normalizeChannelID(channelID), strings.ToUpper(strings.TrimSpace(code)), strings.TrimSpace(externalUserID)
	if cid == "" || cleanCode == "" || ext == "" {
		return auth.Principal{}, false
	}
	var userID string
	err := g.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rec controldb.ChannelBindCodeRecord
		if err := tx.Where("code = ? AND channel_id = ? AND expires_at_ms > ?", cleanCode, cid, time.Now().UnixMilli()).First(&rec).Error; err != nil {
			return err
		}
		if del := tx.Where("code = ? AND channel_id = ?", cleanCode, cid).Delete(&controldb.ChannelBindCodeRecord{}); del.Error != nil || del.RowsAffected != 1 {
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
	if s := strings.TrimSpace(installID); s != "" {
		cur.InstallID = s
	}
	if saved, err := g.upsertBinding(ctx, cur); err == nil {
		g.notifyConfigured(ctx, caller, cid, saved.Configured, saved.ExternalUserID)
	}
	return caller, true
}

func normInstallID(installID string) string {
	if s := strings.TrimSpace(installID); s != "" {
		return s
	}
	return "default"
}

func (g *Gateway) BeginInboundEvent(ctx context.Context, channelID, installID, externalEventID string) (bool, error) {
	cid, evID := normalizeChannelID(channelID), strings.TrimSpace(externalEventID)
	if cid == "" || evID == "" {
		return false, ErrMissingEventID
	}
	inst, nowMs := normInstallID(installID), time.Now().UnixMilli()
	_ = g.gdb.WithContext(ctx).Where("created_at_ms < ?", nowMs-(24*time.Hour).Milliseconds()).Delete(&controldb.ChannelInboundEventRecord{}).Error
	res := g.gdb.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&controldb.ChannelInboundEventRecord{
		ChannelID: cid, InstallID: inst, ExternalEventID: evID, Status: InboundEventStatusReceived, CreatedAtMs: nowMs,
	})
	if res.Error != nil || res.RowsAffected == 1 {
		return false, res.Error
	}
	var existing controldb.ChannelInboundEventRecord
	if err := g.gdb.WithContext(ctx).Where("channel_id = ? AND install_id = ? AND external_event_id = ?", cid, inst, evID).First(&existing).Error; err != nil {
		return false, err
	}
	return existing.Status == InboundEventStatusDelivered, nil
}

func (g *Gateway) MarkInboundEventDelivered(ctx context.Context, channelID, installID, externalEventID, userID, sessionID string) error {
	return g.gdb.WithContext(ctx).Model(&controldb.ChannelInboundEventRecord{}).
		Where("channel_id = ? AND install_id = ? AND external_event_id = ?", normalizeChannelID(channelID), normInstallID(installID), strings.TrimSpace(externalEventID)).
		Updates(map[string]any{"status": InboundEventStatusDelivered, "user_id": userID, "session_id": sessionID}).Error
}

func (g *Gateway) ClaimActionDelivery(ctx context.Context, actionID, channelID, userID, sessionID string) bool {
	nowMs := time.Now().UnixMilli()
	res := g.gdb.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&controldb.ChannelActionDeliveryRecord{
		ActionID: actionID, ChannelID: normalizeChannelID(channelID), UserID: userID, SessionID: sessionID,
		Status: DeliveryStatusClaiming, CreatedAtMs: nowMs, UpdatedAtMs: nowMs,
	})
	return res.Error == nil && res.RowsAffected == 1
}

func (g *Gateway) ReleaseActionClaim(ctx context.Context, actionID, channelID string) {
	_ = g.gdb.WithContext(ctx).Where("action_id = ? AND channel_id = ? AND status = ?", actionID, normalizeChannelID(channelID), DeliveryStatusClaiming).
		Delete(&controldb.ChannelActionDeliveryRecord{}).Error
}

func (g *Gateway) SaveActionDelivery(ctx context.Context, d ActionDelivery) {
	nowMs := time.Now().UnixMilli()
	_ = g.gdb.WithContext(ctx).Select("*").Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "action_id"}, {Name: "channel_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"external_message_id", "status", "updated_at_ms"}),
	}).Create(&controldb.ChannelActionDeliveryRecord{
		ActionID: d.ActionID, ChannelID: normalizeChannelID(d.ChannelID), UserID: d.UserID, SessionID: d.SessionID,
		ExternalMessageID: d.ExternalMessageID, Status: d.Status, CreatedAtMs: nowMs, UpdatedAtMs: nowMs,
	}).Error
}

func (g *Gateway) ListPendingActionDeliveries(ctx context.Context, actionID string) []ActionDelivery {
	var rows []controldb.ChannelActionDeliveryRecord
	if g.gdb.WithContext(ctx).Where("action_id = ? AND status = ?", actionID, DeliveryStatusPending).Find(&rows).Error != nil {
		return nil
	}
	out := make([]ActionDelivery, len(rows))
	for i, r := range rows {
		out[i] = ActionDelivery{ActionID: r.ActionID, ChannelID: r.ChannelID, UserID: r.UserID, SessionID: r.SessionID, ExternalMessageID: r.ExternalMessageID, Status: r.Status}
	}
	return out
}

func (g *Gateway) MarkActionDeliveryResolved(ctx context.Context, actionID, channelID, decision string) {
	_ = g.gdb.WithContext(ctx).Model(&controldb.ChannelActionDeliveryRecord{}).
		Where("action_id = ? AND channel_id = ?", actionID, normalizeChannelID(channelID)).
		Updates(map[string]any{"status": "resolved_" + decision, "updated_at_ms": time.Now().UnixMilli()}).Error
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
