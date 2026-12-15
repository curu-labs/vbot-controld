package transport

import (
	"testing"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestManagedMCPRoleScopes(t *testing.T) {
	ctx := t.Context()
	h := newM6Harness(t)
	owner := tenant.Principal{OrgID: "org_acme", UserID: "user_alice"}
	for _, tc := range []struct {
		name                         string
		allow                        []string
		discovery, publicGET, remote bool
	}{
		{"普通助理", nil, true, true, true},
		{"离线员工", []string{"Read", "app_discover"}, false, false, false},
		{"只查目录", []string{"mcp_search"}, true, false, false},
		{"只用公开数据", []string{"mcp_http_get"}, false, true, false},
		{"只用远程操作", []string{"mcp_remote_call"}, false, false, true},
	} {
		b, err := h.cp.createBotWithPrimarySession(ctx, owner, bot.CreateBotInput{Name: tc.name, ToolsAllowlist: tc.allow})
		if err != nil {
			t.Fatal(err)
		}
		s, err := h.cp.Agent.Store().GetSession(ctx, b.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		employee, err := h.cp.Employee(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		access := employee.Managed
		if access.Search != tc.discovery || access.HTTP != tc.publicGET || access.Remote != tc.remote || access.Client.HTTP != nil {
			t.Errorf("%s managed access = %+v", tc.name, access)
		}
	}
}
