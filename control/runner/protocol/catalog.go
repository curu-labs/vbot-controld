package protocol

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	agentrpc "github.com/curu-labs/vbot-controld/control/runner/protocol/spec"
)

// ToolEffect is how far a call's side effects reach.
type ToolEffect string

const (
	EffectNone     ToolEffect = "none"     // read-only
	EffectSandbox  ToolEffect = "sandbox"  // changes only the computer's workspace
	EffectExternal ToolEffect = "external" // reaches outside the sandbox
)

// ToolCategory is what the user's grant for their own computer decides on.
type ToolCategory string

const (
	CategoryRead ToolCategory = "read"
	CategoryEdit ToolCategory = "edit"
	CategoryExec ToolCategory = "exec"
)

// Escalations an operation may declare (policy applies them).
const (
	EscalateRequireRules   = "require_rules"   // commands matching a role's require rules are external
	EscalateSensitivePaths = "sensitive_paths" // writes to git hooks/config, .ssh or .env are external
)

// Op is one runner operation of the agent-rpc catalogue (spec/tools/*.json).
type Op struct {
	// Name is the canonical name sent on the wire (fs.read).
	Name string `json:"name"`
	// ModelNames are the names offered to the model (Read).
	ModelNames []string `json:"model_names"`
	// LegacyName is the name 1.0 runners dispatch the operation under.
	LegacyName string `json:"legacy_name,omitempty"`
	// Capability a runner must report to run the operation.
	Capability       string       `json:"capability"`
	Effect           ToolEffect   `json:"effect"`
	EffectEscalation string       `json:"effect_escalation,omitempty"`
	Category         ToolCategory `json:"category"`
	// Activity is the one-line step shown while the call runs, with {arg}
	// placeholders ("Reading {file_path}").
	Activity string          `json:"activity"`
	Args     json.RawMessage `json:"args"`
}

var placeholder = regexp.MustCompile(`\{([a-z_]+)\}`)

// ActivityStep fills the activity template with the first line of each
// argument (80 characters at most).
func (o Op) ActivityStep(args json.RawMessage) string {
	var parsed map[string]json.RawMessage
	_ = json.Unmarshal(args, &parsed)
	out := placeholder.ReplaceAllStringFunc(o.Activity, func(m string) string {
		raw, ok := parsed[m[1:len(m)-1]]
		if !ok {
			return ""
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			s = string(raw)
		}
		return ShortLine(s, 80)
	})
	return strings.Join(strings.Fields(out), " ")
}

// ShortLine is the first non-empty line of s, cut to max runes with "…".
func ShortLine(s string, max int) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			s = line
			break
		}
	}
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > max {
		return strings.TrimSpace(string(r[:max-1])) + "…"
	}
	return s
}

func (o Op) check() error {
	switch {
	case !strings.Contains(o.Name, "."):
		return fmt.Errorf("name %q must be namespaced (fs.read)", o.Name)
	case o.Capability == "":
		return fmt.Errorf("%s: capability is required", o.Name)
	case !slices.Contains([]ToolEffect{EffectNone, EffectSandbox, EffectExternal}, o.Effect):
		return fmt.Errorf("%s: unknown effect %q", o.Name, o.Effect)
	case !slices.Contains([]string{"", EscalateRequireRules, EscalateSensitivePaths}, o.EffectEscalation):
		return fmt.Errorf("%s: unknown effect_escalation %q", o.Name, o.EffectEscalation)
	case !slices.Contains([]ToolCategory{CategoryRead, CategoryEdit, CategoryExec}, o.Category):
		return fmt.Errorf("%s: unknown category %q", o.Name, o.Category)
	case (o.Category == CategoryRead) != (o.Effect == EffectNone):
		return fmt.Errorf("%s: category %s does not fit effect %s", o.Name, o.Category, o.Effect)
	case strings.TrimSpace(o.Activity) == "":
		return fmt.Errorf("%s: activity is required", o.Name)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	_ = json.Unmarshal(o.Args, &schema)
	for _, m := range placeholder.FindAllStringSubmatch(o.Activity, -1) {
		if _, ok := schema.Properties[m[1]]; !ok {
			return fmt.Errorf("%s: activity placeholder {%s} is not an argument", o.Name, m[1])
		}
	}
	return nil
}

// OpCatalog finds operations by canonical, model or legacy name.
type OpCatalog struct {
	ops    []Op
	byName map[string]Op
}

var (
	opsOnce sync.Once
	ops     *OpCatalog
)

// Ops is the embedded catalogue. The files are checked by the tests, so a bad
// file panics at first use.
func Ops() *OpCatalog {
	opsOnce.Do(func() {
		var err error
		if ops, err = loadOps(agentrpc.ToolsFS, "tools"); err != nil {
			panic(err)
		}
	})
	return ops
}

func loadOps(fsys fs.FS, dir string) (*OpCatalog, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	c := &OpCatalog{byName: map[string]Op{}}
	for _, e := range entries {
		if path.Ext(e.Name()) != ".json" {
			continue
		}
		raw, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var o Op
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if err := o.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if e.Name() != o.Name+".json" {
			return nil, fmt.Errorf("%s: file must be named %s.json", e.Name(), o.Name)
		}
		for _, n := range append([]string{o.Name, o.LegacyName}, o.ModelNames...) {
			if n == "" {
				continue
			}
			if prev, dup := c.byName[n]; dup && prev.Name != o.Name {
				return nil, fmt.Errorf("%s: name %q already used by %s", e.Name(), n, prev.Name)
			}
			c.byName[n] = o
		}
		c.ops = append(c.ops, o)
	}
	sort.Slice(c.ops, func(i, j int) bool { return c.ops[i].Name < c.ops[j].Name })
	return c, nil
}

// All returns the operations sorted by canonical name.
func (c *OpCatalog) All() []Op { return slices.Clone(c.ops) }

func (c *OpCatalog) Lookup(name string) (Op, bool) {
	o, ok := c.byName[name]
	return o, ok
}

// WireName is the name a runner of the given protocol dispatches: the legacy
// alias for 1.0 runners, the canonical name otherwise. Unknown names pass through.
func (c *OpCatalog) WireName(name, runnerProtocol string) string {
	o, ok := c.Lookup(name)
	switch {
	case !ok:
		return name
	case o.LegacyName != "" && !atLeast(runnerProtocol, "1.1"):
		return o.LegacyName
	}
	return o.Name
}

// Capabilities is what to trust for a runner: what it reported, plus — for 1.0
// runners, which never advertised them — the capabilities of the operations
// they ran under legacy names.
func (c *OpCatalog) Capabilities(reported []string, runnerProtocol string) []string {
	out := slices.DeleteFunc(slices.Clone(reported), func(capability string) bool {
		return capability == "worktree"
	})
	if atLeast(runnerProtocol, "1.1") {
		return out
	}
	for _, o := range c.ops {
		if o.LegacyName != "" && !slices.Contains(out, o.Capability) {
			out = append(out, o.Capability)
		}
	}
	return out
}

// Supports reports whether a runner with these capabilities can run name.
// Even if the shared executor advertises more operations, only C1 is routable.
func (c *OpCatalog) Supports(name string, capabilities []string) bool {
	o, ok := c.Lookup(name)
	return ok && slices.Contains(capabilities, o.Capability)
}
