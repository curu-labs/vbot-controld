package transport

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func TestAppGrantApprovalCannotRestoreRevokedPermissions(t *testing.T) {
	ctx := t.Context()
	cp := NewControlPlane(newTestRuntime(t, nil), nil, nil)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("test-only"))
	apps := cp.ensureAppStore()
	secret := "unused"
	conn, err := apps.SaveConnection(ctx, testPrincipal, ecosystem.SaveConnectionInput{
		Kind: ecosystem.ConnKindGitHub, Name: "forge", EndpointURL: "https://api.github.com", Secret: &secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	prof := office.BotRuntimeProfile{BotID: "bot1", Name: "dev"}
	args := json.RawMessage(`{"app":"forge"}`)
	ask := func() *agent.Action {
		t.Helper()
		_, verdict, _, preview, err := cp.prepareAppCatalogTool(ctx, testPrincipal, prof, office.ToolAppGrant, args)
		if err != nil || verdict != policy.VerdictAsk {
			t.Fatalf("verdict=%v err=%v", verdict, err)
		}
		b, err := json.Marshal(preview)
		if err != nil {
			t.Fatal(err)
		}
		return &agent.Action{ToolName: office.ToolAppGrant, Preview: b}
	}
	check := func(a *agent.Action, wantAllowed bool) {
		t.Helper()
		_, isErr, _, err := cp.ExecuteBotCloudTool(ctx, testPrincipal, "session1", "run1", "", prof, office.ToolAppGrant, args, a)
		var denied *agent.DeniedError
		if wantAllowed && (isErr || err != nil) || !wantAllowed && (!isErr || !errors.As(err, &denied)) {
			t.Fatalf("allowed=%v isErr=%v err=%v", wantAllowed, isErr, err)
		}
	}
	frozen := ask()
	check(nil, false)
	check(frozen, true)
	grant := ecosystem.BotConnectionGrant{
		BotID: prof.BotID, ConnectionID: conn.ConnectionID, Enabled: true,
		ToolPerms: map[string]string{"post": ecosystem.PermModeDeny},
	}
	if err := apps.SaveBotGrant(ctx, testPrincipal, grant); err != nil {
		t.Fatal(err)
	}
	check(frozen, true) // already granted by the user
	check(nil, true)
	grant.Enabled, grant.ToolPerms = false, nil
	if err := apps.SaveBotGrant(ctx, testPrincipal, grant); err != nil {
		t.Fatal(err)
	}
	check(frozen, false)
	check(nil, false)
	check(ask(), true)
	grants, err := apps.ListBotGrants(ctx, testPrincipal, prof.BotID)
	if err != nil || len(grants) != 1 || !grants[0].Enabled || grants[0].ToolPerms["post"] != ecosystem.PermModeDeny {
		t.Fatalf("lost user restrictions: grants=%+v err=%v", grants, err)
	}
}

func TestApprovedMCPTargetMustMatchPrivateSnapshot(t *testing.T) {
	now := map[string]any{"kind": "mcp_call", "connection_id": "c", "bot_id": "b", "tool_name": "post", "revision": "v1"}
	frozen, _ := json.Marshal(now)
	a := &agent.Action{Preview: frozen}
	if !sameApprovalTarget(a, now) {
		t.Fatal("identical target refused")
	}
	for k, v := range now {
		now[k] = "changed"
		if sameApprovalTarget(a, now) {
			t.Errorf("approval accepted with a different %s", k)
		}
		now[k] = v
	}
}
