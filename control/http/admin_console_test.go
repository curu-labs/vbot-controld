package controlhttp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner"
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
