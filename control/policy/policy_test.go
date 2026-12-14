package policy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

func js(m map[string]any) json.RawMessage {
	b, _ := json.Marshal(m)
	return b
}

func bash(cmd string) Call {
	return Call{Name: "Bash", Op: "bash.exec", Args: js(map[string]any{"command": cmd})}
}

func write(path string) Call {
	return Call{Name: "Write", Op: "fs.write", Args: js(map[string]any{"file_path": path, "content": "x"})}
}

func read(path string) Call {
	return Call{Name: "Read", Op: "fs.read", Args: js(map[string]any{"file_path": path})}
}

func service(name string, effect protocol.ToolEffect) Call {
	return Call{Name: name, Args: js(map[string]any{}), Effect: effect}
}

func with(c Call, f func(*Call)) Call { f(&c); return c }

func device(g Grant) *Device { return &Device{RunnerID: "desk", Grant: g} }

func TestDecide(t *testing.T) {
	A, Q, D := VerdictAllow, VerdictAsk, VerdictDeny
	tainted := func(c *Call) { c.Tainted = true }
	onDev := func(g Grant) func(*Call) { return func(c *Call) { c.Device = device(g) } }
	require := Rules{RequireRules: []string{`npm publish`}}
	allowMail := Rules{AllowRules: []string{`^send_mail `}}

	cases := []struct {
		name  string
		call  Call
		rules Rules
		want  Verdict
	}{
		// Primary computer (sandbox).
		{"read", read("a.go"), Rules{}, A},
		{"write in sandbox", write("a.go"), Rules{}, A},
		{"command in sandbox", bash("go test ./..."), Rules{}, A},
		{"write when tainted", with(write("a.go"), tainted), Rules{}, Q},
		{"read when tainted", with(read("a.go"), tainted), Rules{}, A},
		{"write on an unsandboxed computer", with(write("a.go"), func(c *Call) { c.Unsandboxed = true }), Rules{}, Q},
		{"write .env", write("app/.env"), Rules{}, Q},
		{"write git hook", write(".git/hooks/pre-commit"), Rules{}, Q},
		{"require rule on command", bash("npm publish --tag next"), require, Q},
		{"unknown runner op fails closed", Call{Name: "X", Op: "x.unknown"}, Rules{}, Q},

		// Hard blocks.
		{"rm -rf /", bash("rm -rf / --no-preserve-root"), Rules{}, D},
		{"push to main", bash("git push origin main"), Rules{}, D},
		{"push with -C to main", bash("git -C sub push origin HEAD:refs/heads/main"), Rules{}, D},
		{"force push", bash("cd x && git push -f origin feat"), Rules{}, D},
		{"push feature branch", bash("git push origin feat/x"), Rules{}, A},
		{"hard block wins over device grant", with(bash("git push --force"), onDev(GrantAll)), Rules{}, D},

		// Service tools.
		{"read-only service tool", service("pr_list", protocol.EffectNone), Rules{}, A},
		{"sandbox service tool", service("deliverable_save", protocol.EffectSandbox), Rules{}, A},
		{"sandbox service tool when tainted", with(service("deliverable_save", protocol.EffectSandbox), tainted), Rules{}, Q},
		{"external service tool", service("send_mail", protocol.EffectExternal), Rules{}, Q},
		{"no declared effect is external", service("send_mail", ""), Rules{}, Q},
		{"allow rule waives external", service("send_mail", protocol.EffectExternal), allowMail, A},
		{"allow rule not when tainted", with(service("send_mail", protocol.EffectExternal), tainted), allowMail, Q},
		{"allow rule not when always confirm", with(service("send_mail", protocol.EffectExternal), func(c *Call) { c.AlwaysConfirm = true }), allowMail, Q},
		{"require rule beats allow rule", service("send_mail", protocol.EffectExternal), Rules{AllowRules: allowMail.AllowRules, RequireRules: []string{`^send_mail`}}, Q},
		{"require rule on a read-only service tool", service("pr_list", protocol.EffectNone), Rules{RequireRules: []string{`^pr_list`}}, Q},

		// The user's own computer.
		{"device never", with(read("a.go"), onDev(GrantNever)), Rules{}, D},
		{"device ask: read", with(read("a.go"), onDev(GrantAsk)), Rules{}, A},
		{"device ask: write", with(write("a.go"), onDev(GrantAsk)), Rules{}, Q},
		{"device ask: command", with(bash("ls"), onDev(GrantAsk)), Rules{}, Q},
		{"device edit: write", with(write("a.go"), onDev(GrantEdit)), Rules{}, A},
		{"device edit: command", with(bash("ls"), onDev(GrantEdit)), Rules{}, Q},
		{"device all: command", with(bash("ls"), onDev(GrantAll)), Rules{}, A},
		{"device all: tainted write", with(with(write("a.go"), onDev(GrantAll)), tainted), Rules{}, Q},
		{"device all: .env", with(write(".env"), onDev(GrantAll)), Rules{}, Q},
		{"device all: require rule", with(bash("npm publish"), onDev(GrantAll)), require, Q},
		{"device ask: saved allow rule", with(bash("ls -la"), func(c *Call) {
			c.Device = &Device{RunnerID: "desk", Grant: GrantAsk, AllowRules: []string{`"command":"ls`}}
		}), Rules{}, A},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.call, tc.rules)
			if got.Verdict != tc.want {
				t.Fatalf("got %s (%s), want %s", got.Verdict, got.Reason, tc.want)
			}
			if got.Verdict != VerdictAllow && got.Reason == "" {
				t.Fatalf("%s without a reason", got.Verdict)
			}
		})
	}
}

func TestDecideReasons(t *testing.T) {
	if got := Decide(bash("git push origin master"), Rules{ProtectedPushReason: "请用 vcoder_task_dispatch"}); got.Reason != "请用 vcoder_task_dispatch" {
		t.Fatalf("protected push reason: %q", got.Reason)
	}
	if got := Decide(service("app_connect", protocol.EffectExternal), Rules{}); !strings.Contains(got.Reason, "app_connect") {
		t.Fatalf("default ask reason should name the tool: %q", got.Reason)
	}
	c := service("app_connect", protocol.EffectExternal)
	c.Reason = "连接外部应用"
	if got := Decide(c, Rules{}); got.Reason != "连接外部应用" {
		t.Fatalf("tool reason: %q", got.Reason)
	}
	if got := Decide(write("x/.env"), Rules{}); !strings.Contains(got.Reason, "x/.env") {
		t.Fatalf("sensitive path reason: %q", got.Reason)
	}
	if got := Decide(bash("x"), Rules{RequireRules: []string{`(`}}); got.Verdict != VerdictAllow {
		t.Fatalf("an invalid pattern must not match: %+v", got)
	}
}
