package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/storage/quota"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AdminQuotasInfo represents the mutable platform quota & policy settings returned to admins.
type AdminQuotasInfo struct {
	MaxTPMPerOrg    int    `json:"max_tpm_per_org"`
	MaxTPMPerUser   int    `json:"max_tpm_per_user"`
	MaxTurnsPerUser int    `json:"max_turns_per_user"`
	AllowPrivateMCP bool   `json:"allow_private_mcp"`
	UpdatedBy       string `json:"updated_by"`
	UpdatedAtMs     int64  `json:"updated_at_ms"`
}

// SaveAdminSettingsInput is the request payload for PUT /api/v1/admin/settings.
type SaveAdminSettingsInput struct {
	MaxTPMPerOrg    int  `json:"max_tpm_per_org"`
	MaxTPMPerUser   int  `json:"max_tpm_per_user"`
	MaxTurnsPerUser int  `json:"max_turns_per_user"`
	AllowPrivateMCP bool `json:"allow_private_mcp"`
}

// AdminRuntimeInfo exposes read-only control plane runtime metadata for admin consoles.
type AdminRuntimeInfo struct {
	StartedAtMs         int64          `json:"started_at_ms"`
	UptimeSec           int64          `json:"uptime_sec"`
	DBDriver            string         `json:"db_driver"`
	RedisEnabled        bool           `json:"redis_enabled"`
	SandboxDriver       string         `json:"sandbox_driver"`
	SandboxIdleTTLSec   int64          `json:"sandbox_idle_ttl_sec"`
	MaxSandboxesPerUser int            `json:"max_sandboxes_per_user"`
	ProviderKind        string         `json:"provider_kind"`
	LLMBaseURL          string         `json:"llm_base_url"`
	DefaultModel        string         `json:"default_model"`
	CompactModel        string         `json:"compact_model"`
	MemoryModel         string         `json:"memory_model"`
	CatalogModels       []string       `json:"catalog_models"`
	OIDCEnabled         bool           `json:"oidc_enabled"`
	OIDCProviderName    string         `json:"oidc_provider_name"`
	DevSSO              bool           `json:"dev_sso"`
	SingleOrgID         string         `json:"single_org_id"`
	WebSearchEnabled    bool           `json:"websearch_enabled"`
	AllowPrivateMCP     bool           `json:"allow_private_mcp"`
	WebHosted           bool           `json:"web_hosted"`
	HubDir              string         `json:"hub_dir"`
	HubStatus           *HubSyncStatus `json:"hub_status,omitempty"`
}

// AdminAuditLogItem represents one administrative audit entry.
type AdminAuditLogItem struct {
	ID          string         `json:"id"`
	OrgID       string         `json:"org_id"`
	ActorUserID string         `json:"actor_user_id"`
	Action      string         `json:"action"`
	TargetType  string         `json:"target_type"`
	TargetID    string         `json:"target_id"`
	Detail      map[string]any `json:"detail"`
	CreatedAtMs int64          `json:"created_at_ms"`
}

// EffectiveTokenLimits returns the active per-org / per-user token limits under lock.
func (cp *ControlPlane) EffectiveTokenLimits() quota.Limits {
	if cp == nil {
		return quota.Limits{}
	}
	cp.settingsMu.RLock()
	defer cp.settingsMu.RUnlock()
	return cp.TokenLimits
}

// EffectiveAllowPrivateMCP returns whether private MCP endpoints are currently permitted.
func (cp *ControlPlane) EffectiveAllowPrivateMCP() bool {
	if cp == nil {
		return false
	}
	cp.settingsMu.RLock()
	defer cp.settingsMu.RUnlock()
	return cp.AllowPrivateEndpoints
}

// EffectiveMaxTurnsPerUser returns the active per-user concurrent turn limit.
func (cp *ControlPlane) EffectiveMaxTurnsPerUser() int {
	if cp == nil || cp.Agent == nil {
		return 0
	}
	return cp.Agent.MaxTurnsPerUser()
}

// GetAdminRuntimeInfo collects read-only runtime metadata for admin status and settings views.
func (cp *ControlPlane) GetAdminRuntimeInfo() AdminRuntimeInfo {
	nowMs := time.Now().UnixMilli()
	startedMs := cp.StartedAtMs
	if startedMs <= 0 {
		startedMs = nowMs
	}
	uptimeSec := (nowMs - startedMs) / 1000
	if uptimeSec < 0 {
		uptimeSec = 0
	}

	dbDriver := ""
	if gdb, ok := cp.GORMDatabase(); ok && gdb.Dialector != nil {
		dbDriver = gdb.Dialector.Name()
	}

	sandboxDriver := ""
	var sandboxIdleTTLSec int64
	maxSandboxesPerUser := 0
	if cp.Sandboxes != nil {
		sandboxDriver = cp.Sandboxes.DriverName()
		sandboxIdleTTLSec = int64(cp.Sandboxes.IdleTTL().Seconds())
		maxSandboxesPerUser = 1
	}

	cat := cp.ModelCatalog()
	catalogModels := make([]string, 0, len(cat.Models))
	for _, m := range cat.Models {
		if strings.TrimSpace(m.ID) != "" {
			catalogModels = append(catalogModels, m.ID)
		}
	}
	defaultModel := strings.TrimSpace(cp.DefaultModel)
	if defaultModel == "" {
		defaultModel = cat.DefaultModel
	}

	oidcEnabled := cp.OIDC != nil && cp.OIDC.Enabled()
	webSearchEnabled := cp.WebSearch != nil && cp.WebSearch.Enabled()
	hubStatus := cp.GetHubSyncStatus()

	return AdminRuntimeInfo{
		StartedAtMs:         startedMs,
		UptimeSec:           uptimeSec,
		DBDriver:            dbDriver,
		RedisEnabled:        cp.RedisEnabled,
		SandboxDriver:       sandboxDriver,
		SandboxIdleTTLSec:   sandboxIdleTTLSec,
		MaxSandboxesPerUser: maxSandboxesPerUser,
		ProviderKind:        cp.ProviderKind,
		LLMBaseURL:          cp.LLMBaseURL,
		DefaultModel:        defaultModel,
		CompactModel:        cp.CompactModel,
		MemoryModel:         cp.MemoryModel,
		CatalogModels:       catalogModels,
		OIDCEnabled:         oidcEnabled,
		OIDCProviderName:    cp.OIDCProviderName,
		DevSSO:              cp.DevSSO,
		SingleOrgID:         cp.SingleOrgID,
		WebSearchEnabled:    webSearchEnabled,
		AllowPrivateMCP:     cp.EffectiveAllowPrivateMCP(),
		WebHosted:           cp.WebHosted,
		HubDir:              cp.HubDir,
		HubStatus:           &hubStatus,
	}
}

// GetAdminQuotas returns the effective platform quotas plus persistence metadata if saved.
func (cp *ControlPlane) GetAdminQuotas(ctx context.Context, orgID string) AdminQuotasInfo {
	limits := cp.EffectiveTokenLimits()
	out := AdminQuotasInfo{
		MaxTPMPerOrg:    limits.PerOrg,
		MaxTPMPerUser:   limits.PerUser,
		MaxTurnsPerUser: cp.EffectiveMaxTurnsPerUser(),
		AllowPrivateMCP: cp.EffectiveAllowPrivateMCP(),
	}
	if gdb, ok := cp.GORMDatabase(); ok {
		var rec controldb.PlatformSettingRecord
		err := gdb.WithContext(ctx).Where("org_id = ?", orgID).First(&rec).Error
		if err == nil && quotasSaved(rec) {
			out.MaxTPMPerOrg = rec.MaxTPMPerOrg
			out.MaxTPMPerUser = rec.MaxTPMPerUser
			out.MaxTurnsPerUser = rec.MaxTurnsPerUser
			out.AllowPrivateMCP = rec.AllowPrivateMCP != 0
			out.UpdatedBy = rec.UpdatedBy
			out.UpdatedAtMs = rec.UpdatedAtMs
		}
	}
	return out
}

// LoadPlatformSettings restores persisted platform quotas from SQL into live memory at startup.
func (cp *ControlPlane) LoadPlatformSettings(ctx context.Context, orgID string) error {
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return nil
	}
	var rec controldb.PlatformSettingRecord
	err := gdb.WithContext(ctx).Where("org_id = ?", orgID).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !quotasSaved(rec) {
		return nil
	}
	cp.applyPlatformSettings(rec.MaxTPMPerOrg, rec.MaxTPMPerUser, rec.MaxTurnsPerUser, rec.AllowPrivateMCP != 0)
	return nil
}

// quotasSaved reports whether an admin ever saved quotas into this row. The row may have been
// created by SaveHubSettings with zero quotas; SaveAdminSettings never stores max_tpm_per_org < 1000.
func quotasSaved(rec controldb.PlatformSettingRecord) bool {
	return rec.MaxTPMPerOrg > 0
}

// SaveAdminSettings validates, persists, and immediately applies platform quota settings.
func (cp *ControlPlane) SaveAdminSettings(ctx context.Context, orgID, actorUserID string, in SaveAdminSettingsInput) (AdminQuotasInfo, error) {
	if in.MaxTPMPerOrg < 1000 {
		return AdminQuotasInfo{}, fmt.Errorf("max_tpm_per_org must be >= 1000")
	}
	if in.MaxTPMPerUser < 1000 {
		return AdminQuotasInfo{}, fmt.Errorf("max_tpm_per_user must be >= 1000")
	}
	if in.MaxTurnsPerUser < 1 || in.MaxTurnsPerUser > 100 {
		return AdminQuotasInfo{}, fmt.Errorf("max_turns_per_user must be between 1 and 100")
	}
	nowMs := time.Now().UnixMilli()
	allowInt := 0
	if in.AllowPrivateMCP {
		allowInt = 1
	}
	if gdb, ok := cp.GORMDatabase(); ok {
		rec := controldb.PlatformSettingRecord{
			OrgID:           orgID,
			MaxTPMPerOrg:    in.MaxTPMPerOrg,
			MaxTPMPerUser:   in.MaxTPMPerUser,
			MaxTurnsPerUser: in.MaxTurnsPerUser,
			AllowPrivateMCP: allowInt,
			UpdatedBy:       actorUserID,
			UpdatedAtMs:     nowMs,
		}
		if err := gdb.WithContext(ctx).Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "org_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"max_tpm_per_org",
				"max_tpm_per_user",
				"max_turns_per_user",
				"allow_private_mcp",
				"updated_by",
				"updated_at_ms",
			}),
		}).Create(&rec).Error; err != nil {
			return AdminQuotasInfo{}, err
		}
	}
	cp.applyPlatformSettings(in.MaxTPMPerOrg, in.MaxTPMPerUser, in.MaxTurnsPerUser, in.AllowPrivateMCP)
	slog.InfoContext(ctx, "admin platform settings updated",
		"org_id", orgID,
		"actor_user_id", actorUserID,
		"max_tpm_per_org", in.MaxTPMPerOrg,
		"max_tpm_per_user", in.MaxTPMPerUser,
		"max_turns_per_user", in.MaxTurnsPerUser,
		"allow_private_mcp", in.AllowPrivateMCP,
	)
	return AdminQuotasInfo{
		MaxTPMPerOrg:    in.MaxTPMPerOrg,
		MaxTPMPerUser:   in.MaxTPMPerUser,
		MaxTurnsPerUser: in.MaxTurnsPerUser,
		AllowPrivateMCP: in.AllowPrivateMCP,
		UpdatedBy:       actorUserID,
		UpdatedAtMs:     nowMs,
	}, nil
}

func (cp *ControlPlane) applyPlatformSettings(maxOrgTPM, maxUserTPM, maxTurns int, allowPrivateMCP bool) {
	cp.settingsMu.Lock()
	cp.TokenLimits.PerOrg = maxOrgTPM
	cp.TokenLimits.PerUser = maxUserTPM
	cp.AllowPrivateEndpoints = allowPrivateMCP
	cp.settingsMu.Unlock()

	if cp.Agent != nil && maxTurns > 0 {
		cp.Agent.SetMaxTurnsPerUser(maxTurns)
	}
	if cp.Apps != nil {
		cp.Apps.SetAllowPrivate(allowPrivateMCP)
	}
}

// RecordAdminAudit appends an administrative audit log entry (best-effort; never blocks mutations).
func (cp *ControlPlane) RecordAdminAudit(ctx context.Context, orgID, actorUserID, action, targetType, targetID string, detail map[string]any) {
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return
	}
	detailJSON := "{}"
	if len(detail) > 0 {
		if b, err := json.Marshal(detail); err == nil {
			detailJSON = string(b)
		}
	}
	rec := controldb.AdminAuditLogRecord{
		ID:          "aud_" + strings.ReplaceAll(uuid.NewString(), "-", ""),
		OrgID:       orgID,
		ActorUserID: actorUserID,
		Action:      action,
		TargetType:  targetType,
		TargetID:    targetID,
		DetailJSON:  detailJSON,
		CreatedAtMs: time.Now().UnixMilli(),
	}
	if err := gdb.WithContext(ctx).Create(&rec).Error; err != nil {
		slog.WarnContext(ctx, "admin audit log write failed",
			"org_id", orgID,
			"actor_user_id", actorUserID,
			"action", action,
			"target_type", targetType,
			"target_id", targetID,
			"error", err,
		)
	}
}

// ListAdminAuditLogs returns recent administrative audit logs ordered by created_at_ms DESC.
func (cp *ControlPlane) ListAdminAuditLogs(ctx context.Context, orgID string, limit int) ([]AdminAuditLogItem, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return []AdminAuditLogItem{}, nil
	}
	var recs []controldb.AdminAuditLogRecord
	q := gdb.WithContext(ctx)
	if orgID != "" {
		q = q.Where("org_id = ?", orgID)
	}
	if err := q.Order("created_at_ms DESC").Limit(limit).Find(&recs).Error; err != nil {
		return nil, err
	}
	out := make([]AdminAuditLogItem, 0, len(recs))
	for _, r := range recs {
		detail := map[string]any{}
		if strings.TrimSpace(r.DetailJSON) != "" {
			_ = json.Unmarshal([]byte(r.DetailJSON), &detail)
			if detail == nil {
				detail = map[string]any{}
			}
		}
		out = append(out, AdminAuditLogItem{
			ID:          r.ID,
			OrgID:       r.OrgID,
			ActorUserID: r.ActorUserID,
			Action:      r.Action,
			TargetType:  r.TargetType,
			TargetID:    r.TargetID,
			Detail:      detail,
			CreatedAtMs: r.CreatedAtMs,
		})
	}
	return out, nil
}
