package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// hub 设置存在 platform_settings 那一行里（docs/design/hub-remote-sync.md §6），每次同步开始时现读。
const (
	defaultHubRef             = "main"
	defaultHubPollIntervalSec = 300
	minHubPollIntervalSec     = 60
	maxHubPollIntervalSec     = 86400
)

var (
	ErrInvalidHubSettings = errors.New("invalid hub settings")

	hubRepoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	hubRefRE  = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)
)

// HubSettingsView is returned by GET/PUT /api/v1/admin/hub/settings. The token is write-only.
type HubSettingsView struct {
	Repo            string `json:"repo"`
	Ref             string `json:"ref"`
	PollIntervalSec int    `json:"poll_interval_sec"`
	TokenConfigured bool   `json:"token_configured"`
}

// SaveHubSettingsInput is the request payload for PUT /api/v1/admin/hub/settings.
type SaveHubSettingsInput struct {
	Repo            string `json:"repo"`              // owner/name；空表示停用
	Ref             string `json:"ref"`               // 分支或版本号；空表示 main
	PollIntervalSec int    `json:"poll_interval_sec"` // 0 表示只能手动同步，否则 60..86400
	Token           string `json:"token,omitempty"`   // 非空表示换新令牌，空表示不变
	ClearToken      bool   `json:"clear_token,omitempty"`
}

// hubSettings is the decrypted configuration used by one sync run.
type hubSettings struct {
	Repo, Ref, Token string
	PollIntervalSec  int
}

func (cp *ControlPlane) hubSettingsRecord(ctx context.Context) (controldb.PlatformSettingRecord, error) {
	var rec controldb.PlatformSettingRecord
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return rec, errors.New("missing database")
	}
	err := gdb.WithContext(ctx).Where("org_id = ?", cp.DefaultLocalOrgID()).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return rec, nil
	}
	return rec, err
}

func (cp *ControlPlane) loadHubSettings(ctx context.Context) (hubSettings, error) {
	rec, err := cp.hubSettingsRecord(ctx)
	if err != nil {
		return hubSettings{}, err
	}
	token, err := cp.vault.Decrypt(rec.HubTokenCipher)
	if err != nil {
		return hubSettings{}, fmt.Errorf("decrypt hub token: %w", err)
	}
	return hubSettings{
		Repo:            rec.HubRepo,
		Ref:             firstNonEmpty(rec.HubRef, defaultHubRef),
		Token:           token,
		PollIntervalSec: rec.HubPollIntervalSec,
	}, nil
}

// GetHubSettings returns the saved hub settings, or suggested defaults if they were never saved.
func (cp *ControlPlane) GetHubSettings(ctx context.Context) (HubSettingsView, error) {
	rec, err := cp.hubSettingsRecord(ctx)
	if err != nil {
		return HubSettingsView{}, err
	}
	if rec.HubRef == "" { // 从没保存过（保存时 ref 一定非空）
		return HubSettingsView{Ref: defaultHubRef, PollIntervalSec: defaultHubPollIntervalSec}, nil
	}
	return HubSettingsView{
		Repo:            rec.HubRepo,
		Ref:             rec.HubRef,
		PollIntervalSec: rec.HubPollIntervalSec,
		TokenConfigured: rec.HubTokenCipher != "",
	}, nil
}

// SaveHubSettings validates and persists hub settings, updating only the hub columns so quota
// settings in the same row are never overwritten. Changing the repo drops the old token unless a
// new one is supplied in the same request.
func (cp *ControlPlane) SaveHubSettings(ctx context.Context, actorUserID string, in SaveHubSettingsInput) (HubSettingsView, error) {
	repo := strings.TrimSpace(in.Repo)
	ref := firstNonEmpty(strings.TrimSpace(in.Ref), defaultHubRef)
	token := strings.TrimSpace(in.Token)
	switch {
	case repo != "" && !hubRepoRE.MatchString(repo):
		return HubSettingsView{}, fmt.Errorf("%w: repo 格式应为 owner/name", ErrInvalidHubSettings)
	case !hubRefRE.MatchString(ref) || strings.Contains(ref, ".."):
		return HubSettingsView{}, fmt.Errorf("%w: ref 只能包含字母、数字和 . _ / -", ErrInvalidHubSettings)
	case in.PollIntervalSec != 0 && (in.PollIntervalSec < minHubPollIntervalSec || in.PollIntervalSec > maxHubPollIntervalSec):
		return HubSettingsView{}, fmt.Errorf("%w: poll_interval_sec 需为 0 或 %d..%d", ErrInvalidHubSettings, minHubPollIntervalSec, maxHubPollIntervalSec)
	case token != "" && in.ClearToken:
		return HubSettingsView{}, fmt.Errorf("%w: token 与 clear_token 不能同时提供", ErrInvalidHubSettings)
	}
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return HubSettingsView{}, errors.New("missing database")
	}
	cur, err := cp.hubSettingsRecord(ctx)
	if err != nil {
		return HubSettingsView{}, err
	}
	cipher := cur.HubTokenCipher
	switch {
	case token != "":
		if cipher, err = cp.vault.Encrypt(token); err != nil {
			return HubSettingsView{}, err
		}
	case in.ClearToken || repo != cur.HubRepo:
		cipher = ""
	}
	// 新建这一行时限流列留 0，LoadPlatformSettings 会把它当成"没保存过限流"（§6.1 第 2 条）。
	rec := controldb.PlatformSettingRecord{
		OrgID:              cp.DefaultLocalOrgID(),
		HubRepo:            repo,
		HubRef:             ref,
		HubPollIntervalSec: in.PollIntervalSec,
		HubTokenCipher:     cipher,
		UpdatedBy:          actorUserID,
		UpdatedAtMs:        time.Now().UnixMilli(),
	}
	if err := gdb.WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "org_id"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"hub_repo", "hub_ref", "hub_poll_interval_sec", "hub_token_cipher", "updated_by", "updated_at_ms",
		}),
	}).Create(&rec).Error; err != nil {
		return HubSettingsView{}, err
	}
	return HubSettingsView{Repo: repo, Ref: ref, PollIntervalSec: in.PollIntervalSec, TokenConfigured: cipher != ""}, nil
}
