package transport

import (
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

func TestDeviceManagementRPC(t *testing.T) {
	h := newSessionRPCHarness(t)
	registry := devices.Registry{GDB: h.cp.GDB}
	p := protocol.RunnerRegisterParams{OrgID: "org_acme", OwnerUserID: "user_alice", RunnerID: "desk", Mode: protocol.RunnerModeDesktopLocal, Hostname: "mac", WorkspaceRoot: "/reports"}
	register := func() {
		if err := registry.Register(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	register()
	session, err := h.st.GetSession(t.Context(), h.sid)
	if err != nil {
		t.Fatal(err)
	}
	h.fails(h.bob, api.CodeForbidden, "bot.authorizations.list", map[string]string{"bot_id": session.BotID})
	h.fails(h.alice, api.CodeInvalidParams, "bot.authorizations.save", map[string]any{"bot_id": session.BotID, "authorizations": []authorization{{Kind: "mcp_call", Scope: "unknown:write"}}})
	var list struct {
		Devices []api.DeviceView `json:"devices"`
	}
	h.ok("device.list", nil, &list)
	if len(list.Devices) != 1 || list.Devices[0].Online || list.Devices[0].Grant != api.GrantAsk {
		t.Fatal(list)
	}
	req := api.DeviceSetGrantParams{RunnerID: "desk", Grant: api.GrantAll, Name: "个人电脑"}
	h.fails(h.bob, api.CodeForbidden, "device.set_grant", req)
	h.fails(h.bob, api.CodeForbidden, "device.delete", req)
	h.fails(h.alice, api.CodeInvalidParams, "device.set_grant", map[string]string{"runner_id": "desk", "grant": "other"})
	for _, grant := range []api.DeviceGrant{api.GrantNever, api.GrantAsk, api.GrantEdit, api.GrantAll} {
		req.Grant = grant
		var result api.DeviceSetGrantResult
		h.ok("device.set_grant", req, &result)
		if result.Device.Grant != grant || result.Device.Name != req.Name {
			t.Fatal(result)
		}
		register()
		h.ok("device.list", nil, &list)
		if list.Devices[0].Grant != grant {
			t.Fatal(list)
		}
	}
	p.WorkspaceRoot = "/different"
	register()
	h.ok("device.list", nil, &list)
	if list.Devices[0].Grant != api.GrantAsk {
		t.Fatal(list)
	}
	h.ok("device.delete", req, nil)
	h.ok("device.list", nil, &list)
	if len(list.Devices) != 0 {
		t.Fatal(list)
	}
}
