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
	{"tenant", "", "tenant is a dependency-free leaf shared by control and sandbox-provider"},
	{"control/api", "", "the C2 mirror is a leaf"},
}

// TestDependencyDirection keeps the three service domains one-way:
// control -> sandbox-provider -> tenant, and sandbox stands alone.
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
			rel, ok := strings.CutPrefix(p, module)
			if !ok {
				continue
			}
			for _, r := range forbidden {
				if under(dir, r.from) && (r.to == "" || under(rel, r.to)) {
					t.Errorf("%s imports %s: %s", path, rel, r.why)
				}
			}
			if under(rel, "control/transport") && under(dir, "control") && !under(dir, "control/transport") {
				t.Errorf("%s imports %s: domain packages must not depend on the transport layer", path, rel)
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
