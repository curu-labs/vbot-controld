package plugins

import (
	"os"
	"path/filepath"
	"testing"
)

// The two hub packages must parse with the real engine. This test reads the
// sibling vbot-hub checkout when present and skips otherwise, so it documents
// the cross-repo contract without making the build depend on the neighbour.
func TestHubPluginDeclarationsParse(t *testing.T) {
	for _, slug := range []string{"github", "gitea"} {
		path := filepath.Join("..", "..", "..", "vbot-hub", "plugins", slug+".json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Skipf("hub checkout not available (%v)", err)
		}
		decl, err := ParseDecl(raw)
		if err != nil {
			t.Fatalf("%s: %v", slug, err)
		}
		if decl.Slug != slug || decl.Family != "code-review" {
			t.Fatalf("%s: unexpected header %+v", slug, decl)
		}
		for _, name := range []string{"repo_list", "pr_list", "pr_fetch", "pr_comment", "pr_resolve_thread"} {
			tool, ok := decl.LookupTool(name)
			if !ok {
				t.Fatalf("%s: missing tool %q", slug, name)
			}
			if name == "pr_comment" || name == "pr_resolve_thread" {
				if !tool.Write || !tool.AlwaysConfirm {
					t.Fatalf("%s/%s: write tools must be always_confirm", slug, name)
				}
			}
			if name == "pr_fetch" && !tool.Taint {
				t.Fatalf("%s/pr_fetch: must be marked taint", slug)
			}
		}
	}
}
