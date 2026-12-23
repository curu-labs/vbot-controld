package controlhttp

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func newHubSettingsEnv(t *testing.T) (*ControlPlane, http.Handler, string, string) {
	t.Helper()
	authn := tenant.NewAuthenticator(strings.Repeat("s", 32))
	exp := time.Now().Add(time.Hour).Unix()
	adminTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "admin_root", ExpUnix: exp})
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp})
	cp := newTestCP(t, noopProvider{}, runner.NewClusterHub("", runner.HubOptions{Authenticator: authn}), nil, authn)
	cp.SetVault(vault.New(strings.Repeat("k", 32)))
	cp.DefaultLocalOrg = "org_acme" // 单企业部署：限流设置和 hub 设置共用同一行
	return cp, cp.Handler(), adminTok, aliceTok
}

func hubSettingsRow(t *testing.T, cp *ControlPlane) (rec controldb.PlatformSettingRecord, err error) {
	t.Helper()
	gdb, ok := cp.GORMDatabase()
	if !ok {
		t.Fatal("missing database")
	}
	err = gdb.Where("org_id = ?", cp.DefaultLocalOrgID()).First(&rec).Error
	return rec, err
}

func TestHubSettingsAPI(t *testing.T) {
	cp, h, adminTok, aliceTok := newHubSettingsEnv(t)
	ctx := context.Background()
	limits := cp.EffectiveTokenLimits()
	put := func(body map[string]any) apiResponse {
		return doAPI(t, h, adminTok, http.MethodPut, "/api/v1/admin/hub/settings", body)
	}

	var got service.HubSettingsView
	doAPI(t, h, adminTok, http.MethodGet, "/api/v1/admin/hub/settings", nil).Decode(t, &got)
	if got != (service.HubSettingsView{Ref: "main", PollIntervalSec: 300}) {
		t.Fatalf("unexpected defaults %+v", got)
	}
	if res := doAPI(t, h, aliceTok, http.MethodGet, "/api/v1/admin/hub/settings", nil); res.Status != http.StatusForbidden {
		t.Fatalf("non-admin must be rejected, got %d", res.Status)
	}
	for _, bad := range []map[string]any{
		{"repo": "not a repo"},
		{"repo": "vbot-hub"}, // 只写仓库名不写组织
		{"repo": "../x"},
		{"repo": "a/.."},
		{"repo": "a/b", "ref": "../x"},
		{"repo": "a/b", "poll_interval_sec": 10},
		{"repo": "a/b", "token": "x", "clear_token": true},
	} {
		if res := put(bad); res.Status != http.StatusBadRequest {
			t.Fatalf("expected 400 for %v, got %d %s", bad, res.Status, res.Body)
		}
	}

	const secret = "github_pat_supersecretvalue"
	res := put(map[string]any{"repo": "curu-labs/vbot-hub", "ref": "main", "poll_interval_sec": 600, "token": secret})
	res.Decode(t, &got)
	if !got.TokenConfigured || got.PollIntervalSec != 600 || strings.Contains(string(res.Body), secret) {
		t.Fatalf("unexpected save result %s", res.Body)
	}
	if rec, _ := hubSettingsRow(t, cp); strings.Contains(rec.HubTokenCipher, secret) || rec.HubTokenCipher == "" {
		t.Fatalf("token must be stored encrypted, got %q", rec.HubTokenCipher)
	}
	// 先保存 hub 设置不能把限流冻住：限流继续取启动参数。
	if err := cp.LoadPlatformSettings(ctx, cp.DefaultLocalOrgID()); err != nil || cp.EffectiveTokenLimits() != limits {
		t.Fatalf("hub-only row must not override quotas: %+v %v", cp.EffectiveTokenLimits(), err)
	}
	if q := cp.GetAdminQuotas(ctx, cp.DefaultLocalOrgID()); q.UpdatedBy != "" {
		t.Fatalf("hub save must not appear as the last quota editor: %+v", q)
	}

	// 限流设置和 hub 设置互不覆盖，各自的操作人也分开记录。
	if res := doAPI(t, h, adminTok, http.MethodPut, "/api/v1/admin/settings", map[string]any{
		"max_tpm_per_org": 5000, "max_tpm_per_user": 2000, "max_turns_per_user": 3,
	}); !res.OK() {
		t.Fatalf("save quotas: %d %s", res.Status, res.Body)
	}
	doAPI(t, h, adminTok, http.MethodGet, "/api/v1/admin/hub/settings", nil).Decode(t, &got)
	if got.Repo != "curu-labs/vbot-hub" || !got.TokenConfigured {
		t.Fatalf("quota save clobbered hub settings: %+v", got)
	}

	// 更换仓库会清除旧令牌。
	put(map[string]any{"repo": "other-org/vbot-hub", "ref": "v1.2.0", "poll_interval_sec": 0}).Decode(t, &got)
	if got.TokenConfigured || got.Ref != "v1.2.0" {
		t.Fatalf("repo change must clear the token: %+v", got)
	}
	q := cp.GetAdminQuotas(ctx, cp.DefaultLocalOrgID())
	if q.MaxTPMPerOrg != 5000 || q.MaxTurnsPerUser != 3 || q.UpdatedBy != "admin_root" {
		t.Fatalf("hub save clobbered quotas: %+v", q)
	}
	if rec, _ := hubSettingsRow(t, cp); rec.HubUpdatedBy != "admin_root" || rec.HubUpdatedAtMs == 0 {
		t.Fatalf("hub save must record its own editor: %+v", rec)
	}
}

// 令牌是保留、清除还是替换，按数据库当前的行决定：并发时另一位管理员已清除的令牌，
// 不会被"只改间隔"的请求用先前读到的旧密文恢复。
func TestHubSettingsConcurrentSavesNeverRestoreClearedToken(t *testing.T) {
	cp, _, _, _ := newHubSettingsEnv(t)
	ctx := context.Background()
	base := service.SaveHubSettingsInput{Repo: "curu-labs/vbot-hub", Ref: "main", PollIntervalSec: 60}
	withToken := base
	withToken.Token = "github_pat_x"
	if _, err := cp.SaveHubSettings(ctx, "a", withToken); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in := base
			in.PollIntervalSec = 60 + i
			if i == 20 {
				in.ClearToken = true
			}
			if _, err := cp.SaveHubSettings(ctx, "admin", in); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if v, err := cp.GetHubSettings(ctx); err != nil || v.TokenConfigured {
		t.Fatalf("cleared token must stay cleared, got %+v err=%v", v, err)
	}

	// 只改间隔：保留当前令牌；带新令牌：替换。
	if _, err := cp.SaveHubSettings(ctx, "a", withToken); err != nil {
		t.Fatal(err)
	}
	base.PollIntervalSec = 120
	if v, _ := cp.SaveHubSettings(ctx, "a", base); !v.TokenConfigured || v.PollIntervalSec != 120 {
		t.Fatalf("interval-only save must keep the token: %+v", v)
	}
}
