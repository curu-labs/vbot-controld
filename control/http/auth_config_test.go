package controlhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestAuthConfigClientContractBounds(t *testing.T) {
	cases := []struct {
		name         string
		min, max     string
		wantMin      string
		wantMax      string
		wantMinField bool
		wantMaxField bool
	}{
		{name: "unset omits both"},
		{name: "whitespace-only treated as unset", min: "  \t", max: " "},
		{name: "min only", min: "3.2.0", wantMin: "3.2.0", wantMinField: true},
		{name: "min and max trimmed", min: " 3.1.0 ", max: " 3.4.0\n", wantMin: "3.1.0", wantMax: "3.4.0", wantMinField: true, wantMaxField: true},
		{name: "max only omits min", max: "3.5.1", wantMax: "3.5.1", wantMaxField: true},
		// The handler only echoes config; format/order is rejected at startup (service.CheckClientContractBounds).
		{name: "invalid format passed through", min: "v3", max: "3.O.0", wantMin: "v3", wantMax: "3.O.0", wantMinField: true, wantMaxField: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authn := tenant.NewAuthenticator("auth-config-test-secret")
			hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
			cp := newTestCP(t, noopProvider{}, hub, nil, authn)
			cp.MinClientContract = tc.min
			cp.MaxClientContract = tc.max

			rec := httptest.NewRecorder()
			cp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/config", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			var cfg map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
				t.Fatal(err)
			}
			gotMin, hasMin := cfg["min_client_contract"]
			if hasMin != tc.wantMinField {
				t.Fatalf("min_client_contract present = %v, want %v (cfg=%v)", hasMin, tc.wantMinField, cfg)
			}
			if hasMin && gotMin != tc.wantMin {
				t.Errorf("min_client_contract = %v, want %q", gotMin, tc.wantMin)
			}
			got, present := cfg["max_client_contract"]
			if present != tc.wantMaxField {
				t.Fatalf("max_client_contract present = %v, want %v (cfg=%v)", present, tc.wantMaxField, cfg)
			}
			if present && got != tc.wantMax {
				t.Errorf("max_client_contract = %v, want %q", got, tc.wantMax)
			}
			// Existing fields must be unaffected.
			if cfg["local_login_enabled"] != true || cfg["refresh_enabled"] != true {
				t.Errorf("existing fields changed: %v", cfg)
			}
		})
	}
}
