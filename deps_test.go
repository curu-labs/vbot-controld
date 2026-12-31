package layout_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/curu-labs/vbot-controld/"

// Each rule forbids packages under `from` (directory prefix) importing packages under `to`.
var forbidden = []struct{ from, to, why string }{
	{"sandbox", "control", "sandboxd runs inside the machine image and must not link the control plane"},
	{"sandbox", "sandbox-provider", "sandboxd must not depend on the provisioning side"},
	{"sandbox-provider", "control", "provisionerd and the drivers must not link the control plane"},
	{"sandbox-provider", "sandbox", "the provider must not depend on in-sandbox services"},
	{"auth", "", "auth is a dependency-free leaf shared by control and sandbox-provider"},
	{"control/api", "", "the C2 mirror is a leaf"},
	{"control/vault", "", "control/vault is a dependency-free cryptographic leaf"},
	{"control/db", "control", "control/db is the foundational schema/dialect layer and must not import control domain, service, or http packages"},
	{"control/db", "sandbox", "control/db must not depend on sandbox"},
	{"control/db", "sandbox-provider", "control/db must not depend on sandbox-provider"},
	{"control/service", "control/http", "control/service must not depend on the HTTP transport layer"},
	{"control/http/response", "", "control/http/response is a pure HTTP response leaf"},
	{"control/agent", "control/bot", "agent runtime talks to domain stores through agent.Host, not control/bot"},
	{"control/agent", "control/ecosystem", "agent runtime talks to apps through agent.Host, not control/ecosystem"},
	{"control/agent", "control/connectors", "agent runtime must not depend on external connectors directly"},
	{"control/agent", "control/identity", "agent runtime must not depend on identity stores"},
	{"control/agent", "control/vault", "agent runtime must never access the credential vault directly"},
	{"control/agent", "control/vcoder", "agent runtime talks to vcoder through agent.Host"},
	{"control/agent", "sandbox-provider", "agent runtime must not depend on sandbox-provider"},
	{"control/bot", "control/agent", "bot store must not depend on agent runtime"},
	{"control/bot", "control/ecosystem", "bot store must not depend on ecosystem store"},
	{"control/bot", "control/connectors", "bot store must not depend on external connectors"},
	{"control/bot", "control/identity", "bot store must not depend on identity stores"},
	{"control/bot", "control/vault", "bot store must not access the credential vault"},
	{"control/bot", "control/runner", "bot store must not depend on runner hub"},
	{"control/runner", "control/db", "runner hub is pure WS transport + cluster directory and must not import control/db"},
	{"control/runner", "control/vault", "runner hub must never access the credential vault"},
	{"control/runner", "control/agent", "runner hub must not depend on agent runtime"},
	{"control/runner", "control/bot", "runner hub must not depend on bot store"},
	{"control/runner", "control/ecosystem", "runner hub must not depend on ecosystem store"},
	{"control/identity", "control/agent", "identity packages must not depend on agent runtime"},
	{"control/identity", "control/bot", "identity packages must not depend on bot store"},
	{"control/identity", "control/ecosystem", "identity packages must not depend on ecosystem store"},
	{"control/identity", "control/connectors", "identity packages must not depend on external connectors"},
	{"control/identity", "control/runner", "identity packages must not depend on runner hub"},
	{"control/identity", "control/vault", "identity packages must not depend on the credential vault"},
}

// TestDependencyDirection keeps the three service domains one-way:
// control -> sandbox-provider -> auth, and sandbox stands alone.
func TestDependencyDirection(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != "." && (strings.HasPrefix(name, ".") || name == "testdata" || name == "data") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			isTest := strings.HasSuffix(path, "_test.go")
			if !isTest && under(dir, "control/http") && (p == "gorm.io/gorm" || p == module+"control/db") {
				t.Errorf("%s imports %s: HTTP transport handlers must not access GORM or control/db directly; route through control/service", path, p)
			}
			if !isTest && under(dir, "control/runner") && p == "gorm.io/gorm" {
				t.Errorf("%s imports %s: runner hub must not access GORM directly", path, p)
			}
			rel, ok := strings.CutPrefix(p, module)
			if !ok {
				continue
			}
			for _, r := range forbidden {
				if r.from == "control/db" && (r.to == "control" || r.to == "sandbox-provider") && under(dir, "control/db/dbtest") {
					continue
				}
				if under(dir, r.from) && (r.to == "" || (under(rel, r.to) && !under(rel, r.from))) {
					t.Errorf("%s imports %s: %s", path, rel, r.why)
				}
			}
			if under(rel, "control/ecosystem/grokimport") {
				t.Errorf("%s imports %s: Grok/Cursor import has been extracted to the standalone vbot-hub offline CLI", path, rel)
			}
			if under(rel, "control/agent/websearch") {
				t.Errorf("%s imports %s: web search must be integrated via standard platform-shared MCP rather than hardcoded in controld", path, rel)
			}
			if under(rel, "control/connectors/gitforge") {
				t.Errorf("%s imports %s: GitHub/Gitea integrations must use declarative standard MCP servers in vbot-hub rather than hardcoded connectors in controld", path, rel)
			}
			if dir == "control/connectors/ssrf" && !under(rel, "telemetry") {
				t.Errorf("%s imports %s: control/connectors/ssrf may only depend on telemetry", path, rel)
			}
			if dir == "control/llm" && !under(rel, "telemetry") {
				t.Errorf("%s imports %s: control/llm may only depend on telemetry", path, rel)
			}
			if dir == "control/policy" && !under(rel, "control/runner/protocol") {
				t.Errorf("%s imports %s: control/policy may only depend on control/runner/protocol", path, rel)
			}
			if dir == "control/agent/office" && !under(rel, "control/llm") {
				t.Errorf("%s imports %s: control/agent/office may only depend on control/llm", path, rel)
			}
			if dir == "control/db" && under(rel, "control/db/dbtest") {
				t.Errorf("%s imports %s: control/db must not depend on test suite control/db/dbtest", path, rel)
			}
			if under(rel, "control/http") && under(dir, "control") && !under(dir, "control/http") {
				t.Errorf("%s imports %s: control packages must not depend on the HTTP layer", path, rel)
			}
			if under(rel, "control/service") && under(dir, "control") && !under(dir, "control/service") && !under(dir, "control/http") {
				t.Errorf("%s imports %s: domain packages must not depend on control/service", path, rel)
			}
			if under(dir, "telemetry") && !under(rel, "telemetry") {
				t.Errorf("%s imports %s: telemetry is a dependency-free observability leaf", path, rel)
			}
			if under(dir, "control/http/middleware") && !under(rel, "control/http/response") && rel != "auth" && !under(rel, "telemetry") {
				t.Errorf("%s imports %s: control/http/middleware may only depend on control/http/response, auth, or telemetry", path, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func under(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}
