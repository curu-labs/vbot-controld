// Package policy decides whether an employee's tool call runs, waits for the
// user (a pending action), or is refused.
package policy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

type Verdict string

const (
	VerdictAllow Verdict = "allow"
	VerdictAsk   Verdict = "ask"
	VerdictDeny  Verdict = "deny"
)

// Decision is the verdict on one call; Reason is shown to the user and the model.
type Decision struct {
	Verdict Verdict
	Reason  string
}

// Grant is the user's standing permission for their own computer.
type Grant string

const (
	GrantNever Grant = "never" // not usable
	GrantAsk   Grant = "ask"   // reads run; writes and commands wait for the user
	GrantEdit  Grant = "edit"  // reads and writes run; commands wait for the user
	GrantAll   Grant = "all"   // everything runs except what hard rules or taint gate
)

// Device is the user's own computer, connected through the desktop runner.
type Device struct {
	RunnerID string
	Name     string
	Grant    Grant
	// AllowRules are "always allow this kind of action" patterns over the call.
	AllowRules []string
}

// Usable reports whether the device may be worked on at all.
func (d *Device) Usable() bool {
	return d != nil && d.RunnerID != "" && (d.Grant == GrantAsk || d.Grant == GrantEdit || d.Grant == GrantAll)
}

// Rules are a role's approval rules: regular expressions matched against
// "<tool name> <arguments>". Invalid patterns never match.
type Rules struct {
	// AllowRules let matching external calls run without asking, unless the run
	// is tainted or a require rule matches.
	AllowRules []string
	// RequireRules make matching calls always wait for the user.
	RequireRules []string
	// ProtectedPushReason replaces the refusal text for a blocked git push.
	ProtectedPushReason string
}

// Call is one tool call as the gate sees it.
type Call struct {
	Name string
	Args json.RawMessage
	// Op is the runner catalogue operation (fs.write, bash.exec…); empty for
	// service tools.
	Op string
	// Effect a service tool declared for this call; runner operations take
	// theirs from the catalogue. Empty means external.
	Effect protocol.ToolEffect
	// Reason a service tool gives for asking.
	Reason        string
	AlwaysConfirm bool
	// Tainted: untrusted content entered the context during this run.
	Tainted bool
	// Unsandboxed: the primary computer is not a sandbox.
	Unsandboxed bool
	// Device is set when the call runs on the user's own computer.
	Device *Device
}

const (
	reasonTainted     = "本次处理中读入了不可信的外部内容，写入或执行操作需要你确认"
	reasonProtected   = "禁止直接推送到受保护分支或强制推送"
	reasonDestructive = "破坏性命令已被安全策略拦截"
)

var destructive = []string{"rm -rf /", "rm -rf ~", "mkfs.", ":(){:|:&};:", "/proc/1/environ"}

var protectedBranches = []string{"main", "master", "production", "prod"}

// Decide applies, in order: hard blocks, the role's require rules and the
// catalogue's escalations, then the effect of the call on the primary computer
// or the device grant on the user's own computer.
func Decide(c Call, r Rules) Decision {
	if c.Op == "bash.exec" {
		cmd := command(c.Args)
		for _, bad := range destructive {
			if strings.Contains(cmd, bad) {
				return Decision{VerdictDeny, reasonDestructive}
			}
		}
		if protectedPush(cmd) {
			reason := strings.TrimSpace(r.ProtectedPushReason)
			if reason == "" {
				reason = reasonProtected
			}
			return Decision{VerdictDeny, reason}
		}
	}

	haystack := c.Name + " " + string(c.Args)
	effect, category := c.Effect, protocol.CategoryExec
	escalated := ""
	if rule, ok := matchAny(r.RequireRules, haystack); ok {
		escalated = "命中岗位审批规则：" + rule
	}
	if c.Op != "" {
		effect = protocol.EffectExternal
		if t, ok := protocol.Ops().Lookup(c.Op); ok {
			effect, category = t.Effect, t.Category
			switch t.EffectEscalation {
			case protocol.EscalateRequireRules:
				// Rules also match the bare command.
				if rule, ok := matchAny(r.RequireRules, command(c.Args)); ok && escalated == "" {
					escalated = "命中岗位审批规则：" + rule
				}
			case protocol.EscalateSensitivePaths:
				if p, ok := sensitivePath(c.Args); ok && escalated == "" {
					escalated = "修改敏感配置文件需要确认：" + p
				}
			}
		}
	}
	if effect == "" || escalated != "" {
		effect = protocol.EffectExternal
	}

	if c.Device != nil {
		return onDevice(c, category, effect, escalated, haystack)
	}
	switch effect {
	case protocol.EffectNone:
		return Decision{Verdict: VerdictAllow}
	case protocol.EffectSandbox:
		if c.Unsandboxed {
			return Decision{VerdictAsk, "这台电脑不是沙箱，改动需要你确认"}
		}
		if c.Tainted {
			return Decision{VerdictAsk, reasonTainted}
		}
		return Decision{Verdict: VerdictAllow}
	}
	switch {
	case escalated != "":
		return Decision{VerdictAsk, escalated}
	case c.Tainted:
		return Decision{VerdictAsk, reasonTainted}
	}
	if !c.AlwaysConfirm {
		if _, ok := matchAny(r.AllowRules, haystack); ok {
			return Decision{Verdict: VerdictAllow}
		}
	}
	if c.Reason != "" {
		return Decision{VerdictAsk, c.Reason}
	}
	return Decision{VerdictAsk, c.Name + " 会影响沙箱之外，需要你确认"}
}

// DeviceRule remembers an exact argument set, never a wildcard or the
// command text. Exact rules are kept separate from legacy patterns.
func DeviceRule(name string, args json.RawMessage) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(args, &fields) != nil {
		return ""
	}
	delete(fields, "runner_id")
	normalized, _ := json.Marshal(fields)
	return fmt.Sprintf("exact:%s:%x", name, sha256.Sum256(normalized))
}

// onDevice applies the user's grant for their own computer. External effects
// always ask; reads always run.
func onDevice(c Call, category protocol.ToolCategory, effect protocol.ToolEffect, escalated, haystack string) Decision {
	d := c.Device
	switch {
	case !d.Usable():
		return Decision{VerdictDeny, "没有获得使用用户电脑的授权"}
	case effect == protocol.EffectExternal:
		if escalated == "" {
			escalated = "在用户电脑上的这类操作每次都需要确认"
		}
		return Decision{VerdictAsk, escalated}
	case category == protocol.CategoryRead:
		return Decision{Verdict: VerdictAllow}
	case c.Tainted:
		return Decision{VerdictAsk, reasonTainted}
	}
	if slices.Contains(d.AllowRules, DeviceRule(c.Name, c.Args)) {
		return Decision{Verdict: VerdictAllow}
	}
	for _, pattern := range d.AllowRules {
		if strings.HasPrefix(pattern, "exact:") {
			continue
		}
		if _, ok := matchAny([]string{pattern}, haystack); ok {
			return Decision{Verdict: VerdictAllow}
		}
	}
	switch {
	case d.Grant == GrantAll, d.Grant == GrantEdit && category == protocol.CategoryEdit:
		return Decision{Verdict: VerdictAllow}
	case category == protocol.CategoryEdit:
		return Decision{VerdictAsk, "修改用户电脑上的文件需要确认"}
	case c.Op == "bash.exec":
		return Decision{VerdictAsk, "在用户电脑上执行命令需要确认：" + protocol.ShortLine(command(c.Args), 80)}
	}
	return Decision{VerdictAsk, "在用户电脑上执行命令需要确认"}
}

func command(args json.RawMessage) string {
	var p struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(args, &p)
	return strings.TrimSpace(p.Command)
}

// sensitivePath reports the target of a file write when it is a git hook or
// config, under .ssh, or an .env file.
func sensitivePath(args json.RawMessage) (string, bool) {
	var p struct {
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
	}
	_ = json.Unmarshal(args, &p)
	target := p.FilePath
	if target == "" {
		target = p.Path
	}
	norm := strings.ReplaceAll(strings.TrimSpace(target), "\\", "/")
	switch {
	case norm == "":
		return "", false
	case strings.Contains(norm, ".git/hooks"),
		norm == ".git/config", strings.HasSuffix(norm, "/.git/config"),
		strings.HasPrefix(norm, ".ssh/"), strings.Contains(norm, "/.ssh/"),
		strings.HasSuffix(norm, ".env"):
		return norm, true
	}
	return "", false
}

// protectedPush reports a git push that forces or targets a protected branch,
// in any segment of a compound command.
func protectedPush(cmd string) bool {
	for _, seg := range strings.FieldsFunc(cmd, func(r rune) bool { return r == ';' || r == '&' || r == '|' || r == '\n' }) {
		fields := strings.Fields(seg)
		if len(fields) < 2 || fields[0] != "git" {
			continue
		}
		sub, rest := gitSubcommand(fields)
		if sub != "push" {
			continue
		}
		for _, tok := range rest {
			if tok == "--force" || tok == "-f" || strings.HasPrefix(tok, "--force-with-lease") || strings.HasPrefix(tok, "+") {
				return true
			}
			ref := tok
			if i := strings.LastIndex(ref, ":"); i >= 0 {
				ref = ref[i+1:]
			}
			ref = strings.TrimPrefix(ref, "refs/heads/")
			for _, b := range protectedBranches {
				if ref == b {
					return true
				}
			}
		}
	}
	return false
}

// gitSubcommand skips git's global options (-C dir, -c k=v…).
func gitSubcommand(fields []string) (string, []string) {
	for i := 1; i < len(fields); i++ {
		switch tok := fields[i]; {
		case tok == "-C" || tok == "-c" || tok == "--git-dir" || tok == "--work-tree" || tok == "--namespace":
			i++
		case strings.HasPrefix(tok, "-"):
		default:
			return tok, fields[i+1:]
		}
	}
	return "", nil
}

var patterns sync.Map // pattern → *regexp.Regexp (nil when invalid)

// matchAny returns the first pattern matching s. Role patterns are few and
// long-lived, so compiled patterns are kept.
func matchAny(pats []string, s string) (string, bool) {
	for _, p := range pats {
		v, ok := patterns.Load(p)
		if !ok {
			re, err := regexp.Compile(p)
			if err != nil {
				re = nil
			}
			v, _ = patterns.LoadOrStore(p, re)
		}
		if re := v.(*regexp.Regexp); re != nil && re.MatchString(s) {
			return p, true
		}
	}
	return "", false
}
