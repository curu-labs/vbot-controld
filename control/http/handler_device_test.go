package controlhttp

import (
	"net/http"
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/service"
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
	h.fails(h.bob, http.StatusForbidden, http.MethodGet, "/api/v1/bots/"+session.BotID+"/authorizations", nil)
	h.fails(h.alice, http.StatusBadRequest, http.MethodPut, "/api/v1/bots/"+session.BotID+"/authorizations", map[string]any{"authorizations": []service.Authorization{{Kind: "mcp_call", Scope: "unknown:write"}}})
	var list struct {
		Devices []api.DeviceView `json:"devices"`
	}
	h.ok(http.MethodGet, "/api/v1/devices", nil, &list)
	if len(list.Devices) != 1 || list.Devices[0].Online || list.Devices[0].Grant != api.GrantAsk {
		t.Fatal(list)
	}
	req := api.DeviceSetGrantParams{RunnerID: "desk", Grant: api.GrantAll, Name: "个人电脑"}
	h.fails(h.bob, http.StatusForbidden, http.MethodPut, "/api/v1/devices/desk/grant", req)
	h.fails(h.bob, http.StatusForbidden, http.MethodDelete, "/api/v1/devices/desk", nil)
	h.fails(h.alice, http.StatusBadRequest, http.MethodPut, "/api/v1/devices/desk/grant", map[string]string{"grant": "other"})
	for _, grant := range []api.DeviceGrant{api.GrantNever, api.GrantAsk, api.GrantEdit, api.GrantAll} {
		req.Grant = grant
		var result api.DeviceSetGrantResult
		h.ok(http.MethodPut, "/api/v1/devices/desk/grant", req, &result)
		if result.Device.Grant != grant || result.Device.Name != req.Name {
			t.Fatal(result)
		}
		register()
		h.ok(http.MethodGet, "/api/v1/devices", nil, &list)
		if list.Devices[0].Grant != grant {
			t.Fatal(list)
		}
	}
	p.WorkspaceRoot = "/different"
	register()
	h.ok(http.MethodGet, "/api/v1/devices", nil, &list)
	if list.Devices[0].Grant != api.GrantAsk {
		t.Fatal(list)
	}
	h.ok(http.MethodDelete, "/api/v1/devices/desk", nil, nil)
	h.ok(http.MethodGet, "/api/v1/devices", nil, &list)
	if len(list.Devices) != 0 {
		t.Fatal(list)
	}
}
