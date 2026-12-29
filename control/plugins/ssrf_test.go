package plugins

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
)

// The engine must refuse loopback/private targets through the SSRF-guarded
// client, matching the guarantee of connectors/gitforge. Pre-requests and the
// main request go through the same client, so both are covered.
func TestExecute_SSRFBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("loopback request must not reach the handler")
	}))
	defer srv.Close()

	decl := &PluginDecl{
		Format: FormatVersion, Slug: "x", Title: "X",
		Tools: []ToolDecl{
			{Name: "pre", PreRequests: []PreRequest{{ID: "me", Request: RequestDecl{Method: "GET", Path: "/user"},
				Extract: map[string]string{"uid": "$.id"}}}, Request: RequestDecl{Method: "GET", Path: "/x"}},
		},
	}
	tool, _ := decl.LookupTool("pre")
	client := ssrf.NewSafeHTTPClient(0, false)
	_, err := Execute(context.Background(), client, decl, tool, ConnectionInfo{EndpointURL: srv.URL}, map[string]any{}, nil)
	if err == nil {
		t.Fatal("expected SSRF block, got nil")
	}
}

// Endpoint validation rejects obviously-internal literals up front. A
// cluster-internal *hostname* (e.g. *.svc.cluster.local) is not an IP literal,
// so it passes this check and is instead caught at dial time by the guarded
// client's DialContext IP re-verification — the same two-layer arrangement
// connectors/gitforge relies on.
func TestConnectionInfo_RejectsInternalEndpoint(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:8080",
		"http://localhost:3000",
		"http://10.0.0.5",
		"http://169.254.169.254",
	} {
		if _, err := ssrf.ValidateExternalEndpoint(raw, false); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
	if _, err := ssrf.ValidateExternalEndpoint("http://coder.coder.svc.cluster.local", false); err != nil {
		t.Fatalf("cluster hostname should pass literal-IP validation (dial-time check handles it): %v", err)
	}
}
