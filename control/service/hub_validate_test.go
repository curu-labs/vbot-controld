package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/bot"
)

const (
	testBotJSON    = `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","instructions":"i","skills":[],"routines":[]}`
	testSkillMD    = "---\nname: demo-skill\ndescription: Demo\n---\n\nBody.\n"
	testMCPJSON    = `{"app_id":"builtin-demo","slug":"demo","title":"Demo","description":"d","kind":"mcp_http","auth_type":"token","endpoint_url":"https://demo.example/mcp"}`
	testMCPIcon    = `{"app_id":"builtin-demo","slug":"demo","title":"Demo","description":"d","kind":"mcp_http","auth_type":"token","endpoint_url":"https://demo.example/mcp","icon":"icons/demo.svg"}`
	testSVG        = `<svg viewBox="0 0 1 1"></svg>`
	testOtherSVG   = `<svg viewBox="0 0 2 2"></svg>`
	testPluginJSON = `{"format":"vbot.plugin/1","slug":"github","title":"GitHub","description":"d","auth":{"type":"token","default_endpoint":"https://api.github.com"},"tools":[{"name":"repo_list","request":{"method":"GET","path":"/user/repos"}}]}`
)

// writeHubFixture lays files out under a temp dir and builds catalog.json the way vbot-hub's validate.mjs does.
// `patch` can edit the catalog (as a generic map) before it is written, to simulate a stale or tampered one.
func writeHubFixture(t *testing.T, files map[string]string, removed *hubRemovedManifest, patch func(cat map[string]any)) string {
	t.Helper()
	root := t.TempDir()
	cat := map[string]any{"version": 1}
	var bots, skills, mcps, plugins []map[string]any
	for rel, content := range files {
		dst := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.HasPrefix(rel, "bots/"):
			bots = append(bots, map[string]any{"path": rel, "sha256": hubContentSHA256([]byte(content))})
		case strings.HasPrefix(rel, "skills/"):
			n, d, b, err := bot.ParseSkillMarkdown(content)
			sum := hubContentSHA256([]byte(content))
			if err == nil {
				sum = bot.SkillSHA256(n, d, b)
			}
			skills = append(skills, map[string]any{"path": rel, "sha256": sum})
		case strings.HasPrefix(rel, "mcp/") && strings.HasSuffix(rel, ".json"):
			e := map[string]any{"path": rel, "sha256": hubContentSHA256([]byte(content))}
			var app struct{ Icon string }
			_ = json.Unmarshal([]byte(content), &app)
			if app.Icon != "" {
				e["icon"] = app.Icon
				e["icon_sha256"] = hubContentSHA256([]byte(files["mcp/"+app.Icon]))
			}
			mcps = append(mcps, e)
		case strings.HasPrefix(rel, "plugins/") && strings.HasSuffix(rel, ".json"):
			plugins = append(plugins, map[string]any{"path": rel, "sha256": hubContentSHA256([]byte(content))})
		}
	}
	cat["bots"], cat["skills"], cat["mcp"] = bots, skills, mcps
	if plugins != nil {
		cat["plugins"] = plugins
	}
	if removed != nil {
		cat["removed"] = removed
	}
	if patch != nil {
		patch(cat)
	}
	raw, _ := json.Marshal(cat)
	if err := os.WriteFile(filepath.Join(root, "catalog.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestValidateHubDirAcceptsCompleteHub(t *testing.T) {
	root := writeHubFixture(t, map[string]string{
		"bots/helper.json":     testBotJSON,
		"skills/demo-skill.md": testSkillMD,
		"mcp/demo.json":        testMCPIcon,
		"mcp/icons/demo.svg":   testSVG,
	}, &hubRemovedManifest{Bots: []string{"old-bot", "builtin-older"}}, nil)
	removed, err := validateHubDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed.Bots) != 2 {
		t.Fatalf("removed = %+v", removed)
	}
}

// catalog.json 的 plugins 段必须参与登记与指纹核对，否则插件包会让整批同步被拒。
func TestValidateHubDirAcceptsPluginPackages(t *testing.T) {
	files := map[string]string{
		"bots/helper.json":    testBotJSON,
		"plugins/github.json": testPluginJSON,
	}
	root := writeHubFixture(t, files, nil, nil)
	if _, err := validateHubDir(root); err != nil {
		t.Fatalf("hub with plugins must pass: %v", err)
	}

	root = writeHubFixture(t, files, nil, func(cat map[string]any) {
		cat["plugins"] = []map[string]any{{"path": "plugins/github.json", "sha256": strings.Repeat("0", 64)}}
	})
	if _, err := validateHubDir(root); err == nil {
		t.Fatal("stale plugin fingerprint must be rejected")
	}

	// 文件在目录里但 catalog 没登记，也必须拒绝。
	root = writeHubFixture(t, files, nil, func(cat map[string]any) { delete(cat, "plugins") })
	if _, err := validateHubDir(root); err == nil {
		t.Fatal("unregistered plugin file must be rejected")
	}
}

// 技能文件头部是空的（`---\n---\n`）时，解析器曾经会 panic，整个控制面进程挂掉；现在只应该报错。
func TestValidateHubDirSkillWithEmptyHeaderIsRejectedNotPanic(t *testing.T) {
	root := writeHubFixture(t, map[string]string{"skills/x.md": "---\n---\n"}, nil, nil)
	if _, err := validateHubDir(root); err == nil {
		t.Fatal("empty skill header must be rejected")
	}
	if _, _, _, err := bot.ParseSkillMarkdown("---\n---\n"); err == nil {
		t.Fatal("ParseSkillMarkdown must reject an empty header")
	}
}

// 图标必须按"MCP 文件实际引用的那一个"核对指纹：目录里登记的和实际引用的不一致，或根本没登记，都不能放行。
func TestValidateHubDirChecksTheIconMCPActuallyReferences(t *testing.T) {
	files := map[string]string{"mcp/demo.json": testMCPIcon, "mcp/icons/demo.svg": testSVG}
	cases := map[string]func(cat map[string]any){
		"catalog 没登记图标": func(cat map[string]any) {
			e := cat["mcp"].([]map[string]any)[0]
			delete(e, "icon")
			delete(e, "icon_sha256")
		},
		"catalog 登记了别的图标": func(cat map[string]any) {
			cat["mcp"].([]map[string]any)[0]["icon"] = "icons/other.svg"
		},
		"没有图标指纹": func(cat map[string]any) {
			delete(cat["mcp"].([]map[string]any)[0], "icon_sha256")
		},
		"图标内容被换": func(cat map[string]any) {
			cat["mcp"].([]map[string]any)[0]["icon_sha256"] = sha256Hex([]byte(testOtherSVG))
		},
	}
	for name, patch := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := validateHubDir(writeHubFixture(t, files, nil, patch)); err == nil {
				t.Fatal("expected the icon mismatch to be rejected")
			}
		})
	}
	// MCP 文件没引用图标、catalog 却登记了，也算不一致。
	noIcon := writeHubFixture(t, map[string]string{"mcp/demo.json": testMCPJSON}, nil, func(cat map[string]any) {
		e := cat["mcp"].([]map[string]any)[0]
		e["icon"], e["icon_sha256"] = "icons/demo.svg", sha256Hex([]byte(testSVG))
	})
	if _, err := validateHubDir(noIcon); err == nil {
		t.Fatal("catalog icon not referenced by the mcp file must be rejected")
	}
	// 图标文件 CRLF/LF 不同不应影响指纹（与 validate.mjs 一致）。
	crlf := writeHubFixture(t, map[string]string{"mcp/demo.json": testMCPIcon, "mcp/icons/demo.svg": "<svg viewBox=\"0 0 1 1\">\r\n</svg>"}, nil, func(cat map[string]any) {
		cat["mcp"].([]map[string]any)[0]["icon_sha256"] = sha256Hex([]byte("<svg viewBox=\"0 0 1 1\">\n</svg>"))
	})
	if _, err := validateHubDir(crlf); err != nil {
		t.Fatalf("CRLF icon should hash like LF: %v", err)
	}
}

// 下架名单里的 `builtin-x` 和 `x` 指向同一个模板（bot.RemoveHubTemplates 会去掉前缀），校验要按同一个名字比。
func TestValidateHubDirTombstoneUsesTemplateIdentity(t *testing.T) {
	files := map[string]string{"bots/chief-assistant.json": testBotJSON}
	for _, bots := range [][]string{
		{"builtin-chief-assistant"}, // 仍在架（前缀写法）
		{"gone", "builtin-gone"},    // 同一个模板写了两遍
		{"builtin-"},                // 去掉前缀后是空名字
	} {
		if _, err := validateHubDir(writeHubFixture(t, files, &hubRemovedManifest{Bots: bots}, nil)); err == nil {
			t.Fatalf("tombstones %v must be rejected", bots)
		}
	}
	if _, err := validateHubDir(writeHubFixture(t, files, &hubRemovedManifest{Bots: []string{"builtin-gone"}}, nil)); err != nil {
		t.Fatalf("a retired template written with the prefix is fine: %v", err)
	}
}

// ParseBotSpecPackage 会给缺省字段补默认值，所以必须先按 hub 发布规则检查原始 JSON。
func TestValidateHubDirRejectsBotsBreakingPublishRules(t *testing.T) {
	bad := map[string]string{
		"缺 format":         `{"name":"Helper","description":"d","instructions":"i","skills":[],"routines":[]}`,
		"format 写错":        `{"name":"Updated","format":"bad-format","description":"d","instructions":"i","skills":[],"routines":[]}`,
		"缺 description":    `{"format":"vcoderbot.grok/1","name":"Helper","instructions":"i","skills":[],"routines":[]}`,
		"缺 instructions":   `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","skills":[],"routines":[]}`,
		"skills 不是数组":      `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","instructions":"i","skills":null,"routines":[]}`,
		"缺 routines":       `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","instructions":"i","skills":[]}`,
		"白名单有空名字":          `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","instructions":"i","skills":[],"routines":[],"tools_allowlist":["ok"," "]}`,
		"规则有空串":            `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","instructions":"i","skills":[],"routines":[],"allow_rules":[""]}`,
		"routine 缺 prompt": `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","instructions":"i","skills":[],"routines":[{"name":"r","cron_expr":"* * * * *"}]}`,
		"cron 只有 4 段":      `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","instructions":"i","skills":[],"routines":[{"name":"r","prompt":"p","cron_expr":"* * * *"}]}`,
	}
	for name, raw := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := validateHubDir(writeHubFixture(t, map[string]string{"bots/helper.json": raw}, nil, nil)); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	good := `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","instructions":"i","skills":[],"routines":[{"name":"r","prompt":"p","cron_expr":"0 9 * * 1"}],"tools_allowlist":["bash"],"require_rules":["^rm "]}`
	if _, err := validateHubDir(writeHubFixture(t, map[string]string{"bots/helper.json": good}, nil, nil)); err != nil {
		t.Fatal(err)
	}
}

func TestValidateHubDirCatalogGate(t *testing.T) {
	files := map[string]string{"bots/helper.json": testBotJSON}
	// 目录里有文件但 catalog 没登记 / 指纹不对 / 登记了不存在的文件 / 完全没有 catalog。
	cases := map[string]func(cat map[string]any){
		"未登记":  func(cat map[string]any) { cat["bots"] = []map[string]any{} },
		"指纹不对": func(cat map[string]any) { cat["bots"].([]map[string]any)[0]["sha256"] = "00" },
		"缺文件": func(cat map[string]any) {
			cat["bots"] = append(cat["bots"].([]map[string]any), map[string]any{"path": "bots/ghost.json", "sha256": "00"})
		},
	}
	for name, patch := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := validateHubDir(writeHubFixture(t, files, nil, patch)); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	root := writeHubFixture(t, files, nil, nil)
	_ = os.Remove(filepath.Join(root, "catalog.json"))
	if _, err := validateHubDir(root); err == nil {
		t.Fatal("missing catalog.json must be rejected")
	}
	secret := `{"format":"vcoderbot.grok/1","name":"Helper","description":"d","instructions":"token ghp_abcdefghijklmnopqrstuvwxyz","skills":[],"routines":[]}`
	if _, err := validateHubDir(writeHubFixture(t, map[string]string{"bots/helper.json": secret}, nil, nil)); err == nil {
		t.Fatal("secret-looking content must be rejected")
	}
}

// app_id 在目录表里唯一：两个文件用同一个 app_id，整批要在写库前就拒绝，而不是写到一半失败。
func TestValidateHubDirRejectsDuplicateAppID(t *testing.T) {
	other := strings.Replace(testMCPJSON, `"slug":"demo"`, `"slug":"other"`, 1)
	root := writeHubFixture(t, map[string]string{"mcp/demo.json": testMCPJSON, "mcp/other.json": other}, nil, nil)
	if _, err := validateHubDir(root); err == nil || !strings.Contains(err.Error(), "app_id") {
		t.Fatalf("duplicate app_id must be rejected, got %v", err)
	}
}
