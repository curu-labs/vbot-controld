package transport

import (
	"encoding/json"
	"fmt"
	"net/url"
	"testing"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestUserLLMRejectsBlockedEndpoint(t *testing.T) {
	cp := newTestCP(t, nil, nil, nil, nil)
	caller := tenant.Principal{OrgID: "org", UserID: "alice"}
	params := json.RawMessage(`{"enabled":true,"api_key":"test-key","base_url":"https://198.18.0.53/private?token=test-token"}`)
	for _, method := range []string{"user.llm.save", "user.llm.probe_models"} {
		_, rpcErr, handled := cp.handleUserLLMRPC(t.Context(), caller, method, params)
		if !handled || rpcErr == nil || rpcErr.Code != protocol.CodeInvalidParams || rpcErr.Message != llm.NetworkBlockedMessage {
			t.Errorf("%s: expected safe network policy message, got %+v", method, rpcErr)
		}
	}
}

func TestModelEndpointErrorHidesBlockedURL(t *testing.T) {
	err := &url.Error{
		Op:  "Get",
		URL: "https://gateway.example/v1/models?token=test-token",
		Err: fmt.Errorf("%w: gateway.example resolved to restricted IP 198.18.0.53", ssrf.ErrSSRFBlocked),
	}
	if got := mapModelEndpointError(err); got.Code != protocol.CodeInvalidParams || got.Message != llm.NetworkBlockedMessage {
		t.Fatalf("expected safe network policy message, got %+v", got)
	}
	if got := mapModelEndpointError(tenant.ErrForbidden); got.Code != CodeForbidden {
		t.Fatalf("unrelated domain error was reclassified: %+v", got)
	}
}
