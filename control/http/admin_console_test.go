package controlhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/runner"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestAdminConsoleEndpoints_Auth_EmptyArrays_SettingsHotReload_AndAudit(t *testing.T) {
	authn := tenant.NewAuthenticator("admin-console-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.AdminUsers = []string{"boss"}
	cp.ProviderKind = "anthropic"
	cp.SingleOrgID = "acme"

	exp := time.Now().Add(time.Hour).Unix()
	adminTok, _ := authn.SignToken(tenant.Principal{OrgID: "acme", UserID: "boss", Username: "boss", ExpUnix: exp})
	userTok, _ := authn.SignToken(tenant.Principal{OrgID: "acme", UserID: "alice", Username: "alice", ExpUnix: exp})
	handler := cp.Handler()

	// 1. Non-admin must receive 403 on all 6 endpoints.
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/admin/system/status", nil},
		{http.MethodGet, "/api/v1/admin/machines", nil},
		{http.MethodGet, "/api/v1/admin/settings", nil},
		{http.MethodPut, "/api/v1/admin/settings", map[string]any{
			"max_tpm_per_org": 10000, "max_tpm_per_user": 5000, "max_turns_per_user": 5, "allow_private_mcp": false,
		}},
		{http.MethodGet, "/api/v1/admin/operations", nil},
		{http.MethodGet, "/api/v1/admin/audit-logs?limit=150", nil},
	} {
		rec := doAPI(t, handler, userTok, tc.method, tc.path, tc.body)
		if rec.Status != http.StatusForbidden {
			t.Fatalf("%s %s as ordinary user: expected 403, got %d (%s)", tc.method, tc.path, rec.Status, string(rec.Body))
		}
	}

	assertArrayField := func(raw []byte, path ...string) {
		t.Helper()
		var cur any
		if err := json.Unmarshal(raw, &cur); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		for _, k := range path {
			m, ok := cur.(map[string]any)
			if !ok {
				t.Fatalf("expected object before %q in %s", k, string(raw))
			}
			v, exists := m[k]
			if !exists {
				t.Fatalf("missing key %q in %s", k, string(raw))
			}
			cur = v
		}
		if _, ok := cur.([]any); !ok {
			t.Fatalf("expected JSON array at %s, got %T (%v) in %s", strings.Join(path, "."), cur, cur, string(raw))
		}
	}

	// 2. Empty-state responses must return [] (never null) for every array field.
	statusRec := doAPI(t, handler, adminTok, http.MethodGet, "/api/v1/admin/system/status", nil)
	if statusRec.Status != http.StatusOK {
		t.Fatalf("GET system/status: %d %s", statusRec.Status, string(statusRec.Body))
	}
	assertArrayField(statusRec.Body, "top_users")
	assertArrayField(statusRec.Body, "runtime", "catalog_models")

	machinesRec := doAPI(t, handler, adminTok, http.MethodGet, "/api/v1/admin/machines", nil)
	if machinesRec.Status != http.StatusOK {
		t.Fatalf("GET machines: %d %s", machinesRec.Status, string(machinesRec.Body))
	}
	assertArrayField(machinesRec.Body, "machines")
	assertArrayField(machinesRec.Body, "runners")

	opsRec := doAPI(t, handler, adminTok, http.MethodGet, "/api/v1/admin/operations", nil)
	if opsRec.Status != http.StatusOK {
		t.Fatalf("GET operations: %d %s", opsRec.Status, string(opsRec.Body))
	}
	assertArrayField(opsRec.Body, "schedules")
	assertArrayField(opsRec.Body, "tasks")
	assertArrayField(opsRec.Body, "pending_actions")

	auditEmptyRec := doAPI(t, handler, adminTok, http.MethodGet, "/api/v1/admin/audit-logs?limit=150", nil)
	if auditEmptyRec.Status != http.StatusOK {
		t.Fatalf("GET audit-logs: %d %s", auditEmptyRec.Status, string(auditEmptyRec.Body))
	}
	assertArrayField(auditEmptyRec.Body, "logs")

	// 3. PUT /api/v1/admin/settings validation bounds.
	for _, bad := range []map[string]any{
		{"max_tpm_per_org": 999, "max_tpm_per_user": 2000, "max_turns_per_user": 5, "allow_private_mcp": false},
		{"max_tpm_per_org": 2000, "max_tpm_per_user": 500, "max_turns_per_user": 5, "allow_private_mcp": false},
		{"max_tpm_per_org": 2000, "max_tpm_per_user": 2000, "max_turns_per_user": 0, "allow_private_mcp": false},
		{"max_tpm_per_org": 2000, "max_tpm_per_user": 2000, "max_turns_per_user": 101, "allow_private_mcp": false},
	} {
		rec := doAPI(t, handler, adminTok, http.MethodPut, "/api/v1/admin/settings", bad)
		if rec.Status != http.StatusBadRequest {
			t.Fatalf("expected 400 for %v, got %d (%s)", bad, rec.Status, string(rec.Body))
		}
	}

	// 4. PUT /api/v1/admin/settings persists and takes effect immediately.
	saveRec := doAPI(t, handler, adminTok, http.MethodPut, "/api/v1/admin/settings", map[string]any{
		"max_tpm_per_org":    500000,
		"max_tpm_per_user":   100000,
		"max_turns_per_user": 12,
		"allow_private_mcp":  true,
	})
	if saveRec.Status != http.StatusOK {
		t.Fatalf("PUT settings: %d %s", saveRec.Status, string(saveRec.Body))
	}
	if lim := cp.EffectiveTokenLimits(); lim.PerOrg != 500000 || lim.PerUser != 100000 {
		t.Fatalf("expected token limits hot-reloaded, got %+v", lim)
	}
	if turns := cp.EffectiveMaxTurnsPerUser(); turns != 12 {
		t.Fatalf("expected max_turns_per_user=12, got %d", turns)
	}
	if !cp.EffectiveAllowPrivateMCP() {
		t.Fatalf("expected allow_private_mcp=true after save")
	}

	var settingsOut adminSettingsResponse
	doAPI(t, handler, adminTok, http.MethodGet, "/api/v1/admin/settings", nil).Decode(t, &settingsOut)
	if settingsOut.Quotas.MaxTPMPerOrg != 500000 || settingsOut.Quotas.MaxTPMPerUser != 100000 ||
		settingsOut.Quotas.MaxTurnsPerUser != 12 || !settingsOut.Quotas.AllowPrivateMCP ||
		settingsOut.Quotas.UpdatedBy != "boss" || settingsOut.Quotas.UpdatedAtMs <= 0 {
		t.Fatalf("unexpected GET settings quotas: %+v", settingsOut.Quotas)
	}

	// 5. Audit log captured the settings.save mutation.
	var auditOut adminAuditLogsResponse
	doAPI(t, handler, adminTok, http.MethodGet, "/api/v1/admin/audit-logs?limit=150", nil).Decode(t, &auditOut)
	if len(auditOut.Logs) == 0 || auditOut.Logs[0].Action != "settings.save" || auditOut.Logs[0].ActorUserID != "boss" {
		t.Fatalf("expected settings.save audit entry, got %+v", auditOut.Logs)
	}
}

func TestAdminMachines_ReportsDesiredImageAndOutdatedStatus(t *testing.T) {
	authn := tenant.NewAuthenticator("admin-machines-image-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.AdminUsers = []string{"boss"}
	cp.SingleOrgID = "acme"

	drv := inMemorySandboxDriver{baseDir: t.TempDir()}
	mgrV1 := providersvc.NewManager(drv, authn, nil, providersvc.ManagerConfig{
		DefaultRunnerImage: "registry.example.com/vbot-sandbox:v1",
		IdleTTL:            30 * time.Minute,
	})
	cp.Sandboxes = mgrV1
	cp.BindSandboxStore()

	alice := tenant.Principal{OrgID: "acme", UserID: "alice", Username: "alice"}
	aliceInst, err := cp.Sandboxes.EnsureUserMachine(context.Background(), alice)
	if err != nil {
		t.Fatalf("EnsureUserMachine(alice): %v", err)
	}

	// Switch control plane to v2 image and provision a fresh machine for bob.
	mgrV2 := providersvc.NewManager(drv, authn, nil, providersvc.ManagerConfig{
		DefaultRunnerImage: "registry.example.com/vbot-sandbox:v2",
		IdleTTL:            30 * time.Minute,
	})
	cp.Sandboxes = mgrV2
	cp.BindSandboxStore()

	bob := tenant.Principal{OrgID: "acme", UserID: "bob", Username: "bob"}
	bobInst, err := cp.Sandboxes.EnsureUserMachine(context.Background(), bob)
	if err != nil {
		t.Fatalf("EnsureUserMachine(bob): %v", err)
	}

	adminTok, _ := authn.SignToken(tenant.Principal{
		OrgID: "acme", UserID: "boss", Username: "boss", ExpUnix: time.Now().Add(time.Hour).Unix(),
	})
	var resp adminMachinesResponse
	rec := doAPI(t, cp.Handler(), adminTok, http.MethodGet, "/api/v1/admin/machines", nil)
	if rec.Status != http.StatusOK {
		t.Fatalf("GET /api/v1/admin/machines: %d %s", rec.Status, string(rec.Body))
	}
	rec.Decode(t, &resp)

	if resp.DesiredImage != "registry.example.com/vbot-sandbox:v2" {
		t.Fatalf("expected desired_image=v2, got %q", resp.DesiredImage)
	}
	byID := make(map[string]adminMachineItem, len(resp.Machines))
	for _, m := range resp.Machines {
		byID[m.SandboxID] = m
	}
	if a, ok := byID[aliceInst.SandboxID]; !ok || a.Image != "registry.example.com/vbot-sandbox:v1" || !a.ImageOutdated {
		t.Fatalf("expected alice outdated on v1, got ok=%v item=%+v", ok, a)
	}
	if b, ok := byID[bobInst.SandboxID]; !ok || b.Image != "registry.example.com/vbot-sandbox:v2" || b.ImageOutdated {
		t.Fatalf("expected bob up-to-date on v2, got ok=%v item=%+v", ok, b)
	}
}

func TestReapOutdated_DoesNotHibernateActiveForegroundSession(t *testing.T) {
	ctx := context.Background()
	authn := tenant.NewAuthenticator("reap-foreground-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.SingleOrgID = "acme"

	drv := inMemorySandboxDriver{baseDir: t.TempDir()}
	cp.Sandboxes = providersvc.NewManager(drv, authn, nil, providersvc.ManagerConfig{
		DefaultRunnerImage: "registry.example.com/vbot-sandbox:v1",
		IdleTTL:            30 * time.Minute,
	})
	cp.BindSandboxStore()

	alice := tenant.Principal{OrgID: "acme", UserID: "alice", Username: "alice"}
	inst, err := cp.Sandboxes.EnsureUserMachine(ctx, alice)
	if err != nil {
		t.Fatalf("EnsureUserMachine: %v", err)
	}

	// Roll out control plane to v2 image and bind the production ActivityGuard.
	cp.Sandboxes = providersvc.NewManager(drv, authn, nil, providersvc.ManagerConfig{
		DefaultRunnerImage: "registry.example.com/vbot-sandbox:v2",
		IdleTTL:            30 * time.Minute,
	})
	cp.BindSandboxStore()

	// Start a foreground session bound to alice's v1 sandbox (no background tasks, no desktop viewers).
	store := cp.Agent.Store()
	sess, err := store.CreateSession(ctx, agent.Session{
		OrgID:    alice.OrgID,
		UserID:   alice.UserID,
		RunnerID: inst.SandboxID,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if ok, err := store.TryAcquire(ctx, sess.SessionID, "pod-a", 60_000); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	// 4 minutes later (past 3m outdated idle grace, 26m left on IdleTTL): active foreground turn must NOT be hibernated.
	after4m := time.Now().Add(4 * time.Minute)
	if reaped := cp.Sandboxes.ReapExpired(ctx, after4m); reaped != 0 {
		t.Fatalf("expected 0 hibernated while foreground session holds lease, got %d", reaped)
	}
	list := cp.Sandboxes.ListForUser(alice)
	if len(list) != 1 || list[0].Status != providermodel.StatusReady {
		t.Fatalf("expected sandbox still ready, got %+v", list)
	}

	// Once the foreground turn finishes and releases its lease, ReapExpired hibernates the outdated sandbox.
	if err := store.Release(ctx, sess.SessionID, "pod-a"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if reaped := cp.Sandboxes.ReapExpired(ctx, after4m); reaped != 1 {
		t.Fatalf("expected 1 outdated sandbox hibernated after session release, got %d", reaped)
	}
	list = cp.Sandboxes.ListForUser(alice)
	if len(list) != 1 || list[0].Status != providermodel.StatusStopped {
		t.Fatalf("expected sandbox stopped after session release, got %+v", list)
	}
}
