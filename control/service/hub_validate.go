package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
)

// 与 vbot-hub scripts/validate.mjs 保持一致的规则。
var (
	hubSlugRE    = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	hubIconRE    = regexp.MustCompile(`^icons/[a-z0-9]+(-[a-z0-9]+)*\.svg$`)
	hubSecretRE  = regexp.MustCompile(`\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|PMAK-[A-Za-z0-9-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})\b`)
	hubMCPKinds  = map[string]bool{"http_api": true, "coder": true, "mcp_http": true}
	hubAuthTypes = map[string]bool{"token": true, "oauth": true, "none": true}
	hubScopes    = map[string]bool{"": true, "user": true, "platform": true}
	hubCapTagRE  = regexp.MustCompile(`^[a-z0-9]+([_-][a-z0-9]+)*(:[a-z0-9]+([_-][a-z0-9]+)*)?$`)
)

const hubMaxIconBytes = 12 * 1024

type hubRemovedManifest struct {
	Bots   []string `json:"bots"`
	Skills []string `json:"skills"`
	MCP    []string `json:"mcp"`
}

// hubCatalog is the subset of catalog.json the gate needs: every file's path and fingerprint plus tombstones.
type hubCatalog struct {
	Bots    []hubCatalogEntry   `json:"bots"`
	Skills  []hubCatalogEntry   `json:"skills"`
	MCP     []hubCatalogEntry   `json:"mcp"`
	Removed *hubRemovedManifest `json:"removed"`
}

type hubCatalogEntry struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Icon       string `json:"icon,omitempty"`
	IconSHA256 string `json:"icon_sha256,omitempty"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func listHubFiles(dir, ext string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, ent := range entries {
		if !ent.IsDir() && strings.HasSuffix(ent.Name(), ext) {
			names = append(names, ent.Name())
		}
	}
	return names, nil
}

// validateHubDir is the publishing gate (docs/design/hub-remote-sync.md §3.3): the whole batch must pass
// before anything is written. It returns the tombstones from catalog.json.
func validateHubDir(root string) (hubRemovedManifest, error) {
	raw, err := os.ReadFile(filepath.Join(root, "catalog.json"))
	if err != nil {
		return hubRemovedManifest{}, errors.New("缺少 catalog.json（请在 hub 仓库运行 scripts/validate.mjs 生成）")
	}
	var cat hubCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return hubRemovedManifest{}, fmt.Errorf("catalog.json 格式错误: %w", err)
	}
	want := map[string]string{}
	entries := map[string]hubCatalogEntry{}
	for _, list := range [][]hubCatalogEntry{cat.Bots, cat.Skills, cat.MCP} {
		for _, e := range list {
			want[e.Path] = e.SHA256
			entries[e.Path] = e
		}
	}
	// check 核对一个文件的指纹，并把它从 want 里划掉；最后 want 里剩下的就是"目录里有、仓库里没有"的文件。
	check := func(rel, got string) error {
		exp, ok := want[rel]
		if !ok {
			return fmt.Errorf("%s 不在 catalog.json 里（请重新运行 scripts/validate.mjs）", rel)
		}
		if exp != got {
			return fmt.Errorf("%s 的指纹与 catalog.json 不一致（请重新运行 scripts/validate.mjs）", rel)
		}
		delete(want, rel)
		return nil
	}
	read := func(rel string) ([]byte, error) {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err == nil && hubSecretRE.Match(b) {
			err = fmt.Errorf("%s 疑似包含令牌或密钥", rel)
		}
		return b, err
	}
	active := map[string]map[string]bool{"bots": {}, "skills": {}, "mcp": {}}
	appIDs := map[string]string{} // app_id 在目录表里唯一，重复会让一批写入写到一半失败

	bots, err := listHubFiles(filepath.Join(root, "bots"), ".json")
	if err != nil {
		return hubRemovedManifest{}, err
	}
	for _, name := range bots {
		rel, slug := "bots/"+name, strings.TrimSuffix(name, ".json")
		b, err := read(rel)
		if err != nil {
			return hubRemovedManifest{}, err
		}
		if !hubSlugRE.MatchString(slug) {
			return hubRemovedManifest{}, fmt.Errorf("%s: 文件名需为小写字母、数字和连字符", rel)
		}
		if err := validateHubBotRaw(b); err != nil {
			return hubRemovedManifest{}, fmt.Errorf("%s: %w", rel, err)
		}
		if _, err := bot.ParseBotSpecPackage(b); err != nil {
			return hubRemovedManifest{}, fmt.Errorf("%s: %w", rel, err)
		}
		if err := check(rel, sha256Hex(b)); err != nil {
			return hubRemovedManifest{}, err
		}
		active["bots"][slug] = true
	}

	skills, err := listHubFiles(filepath.Join(root, "skills"), ".md")
	if err != nil {
		return hubRemovedManifest{}, err
	}
	for _, name := range skills {
		rel := "skills/" + name
		b, err := read(rel)
		if err != nil {
			return hubRemovedManifest{}, err
		}
		skName, desc, body, err := bot.ParseSkillMarkdown(string(b))
		if err != nil {
			return hubRemovedManifest{}, fmt.Errorf("%s: %w", rel, err)
		}
		if skName+".md" != name {
			return hubRemovedManifest{}, fmt.Errorf("%s: 文件名需与 name %q 一致", rel, skName)
		}
		if err := check(rel, bot.SkillSHA256(skName, desc, body)); err != nil {
			return hubRemovedManifest{}, err
		}
		active["skills"][skName] = true
	}

	mcps, err := listHubFiles(filepath.Join(root, "mcp"), ".json")
	if err != nil {
		return hubRemovedManifest{}, err
	}
	for _, name := range mcps {
		rel, slug := "mcp/"+name, strings.TrimSuffix(name, ".json")
		b, err := read(rel)
		if err != nil {
			return hubRemovedManifest{}, err
		}
		icon, appID, err := validateHubMCP(root, rel, slug, b)
		if err != nil {
			return hubRemovedManifest{}, err
		}
		if other, dup := appIDs[appID]; dup {
			return hubRemovedManifest{}, fmt.Errorf("%s: app_id %q 与 %s 重复", rel, appID, other)
		}
		appIDs[appID] = rel
		if err := check(rel, sha256Hex(b)); err != nil {
			return hubRemovedManifest{}, err
		}
		if err := checkHubIcon(rel, icon, entries[rel], read); err != nil {
			return hubRemovedManifest{}, err
		}
		active["mcp"][slug] = true
	}
	if len(bots)+len(skills)+len(mcps) == 0 {
		return hubRemovedManifest{}, errors.New("bots/、skills/、mcp/ 都是空的，包不完整")
	}

	if len(want) > 0 {
		missing := make([]string, 0, len(want))
		for rel := range want {
			missing = append(missing, rel)
		}
		sort.Strings(missing)
		return hubRemovedManifest{}, fmt.Errorf("catalog.json 列出的文件在仓库里不存在: %s", strings.Join(missing, ", "))
	}

	var removed hubRemovedManifest
	if cat.Removed != nil {
		removed = *cat.Removed
	}
	for kind, slugs := range map[string][]string{"bots": removed.Bots, "skills": removed.Skills, "mcp": removed.MCP} {
		seen := map[string]bool{}
		for _, slug := range slugs {
			// 机器人模板下架时会去掉 builtin- 前缀再删（bot.RemoveHubTemplates），查重和"仍在架"也必须按同一个名字比。
			id := slug
			if kind == "bots" {
				id = bot.HubTemplateSlug(slug)
			}
			switch {
			case !hubSlugRE.MatchString(slug) || !hubSlugRE.MatchString(id):
				return hubRemovedManifest{}, fmt.Errorf("下架名单 %s 里的 %q 不是合法名字", kind, slug)
			case seen[id]:
				return hubRemovedManifest{}, fmt.Errorf("下架名单 %s 里的 %q 重复", kind, slug)
			case active[kind][id]:
				return hubRemovedManifest{}, fmt.Errorf("下架名单 %s 里的 %q 仍在架", kind, slug)
			}
			seen[id] = true
		}
	}
	return removed, nil
}

// validateHubMCP checks one mcp/*.json and returns the icon it references ("" if none) and its app_id.
func validateHubMCP(root, rel, slug string, raw []byte) (icon, appID string, err error) {
	var in ecosystem.SaveCatalogAppInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", "", fmt.Errorf("%s: %w", rel, err)
	}
	switch {
	case !hubSlugRE.MatchString(slug) || in.Slug != slug:
		return "", "", fmt.Errorf("%s: slug %q 需与文件名一致", rel, in.Slug)
	case in.AppID == "" || in.Title == "" || in.Description == "" || in.EndpointURL == "":
		return "", "", fmt.Errorf("%s: app_id、title、description、endpoint_url 必填", rel)
	case !hubMCPKinds[in.Kind]:
		return "", "", fmt.Errorf("%s: 不支持的 kind %q", rel, in.Kind)
	case !hubAuthTypes[in.AuthType]:
		return "", "", fmt.Errorf("%s: 不支持的 auth_type %q", rel, in.AuthType)
	case !hubScopes[in.Scope]:
		return "", "", fmt.Errorf("%s: 不支持的 scope %q（仅支持 user / platform）", rel, in.Scope)
	case in.OAuthClientSecret != nil && *in.OAuthClientSecret != "":
		return "", "", fmt.Errorf("%s: 公共目录不能包含 oauth_client_secret", rel)
	case in.PlatformSecret != nil && *in.PlatformSecret != "":
		return "", "", fmt.Errorf("%s: 公共目录不能包含 platform_secret", rel)
	}
	if u, err := url.Parse(in.EndpointURL); err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", fmt.Errorf("%s: endpoint_url 不是合法地址", rel)
	}
	if in.ServiceURL != "" {
		if u, err := url.Parse(in.ServiceURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", "", fmt.Errorf("%s: service_url 不是合法地址", rel)
		}
	}
	if in.ProbePath != "" && (!strings.HasPrefix(in.ProbePath, "/") || strings.ContainsAny(in.ProbePath, " \t\r\n")) {
		return "", "", fmt.Errorf("%s: probe_path 必须是以 / 开头的相对路径", rel)
	}
	for _, capTag := range in.Provides {
		if !hubCapTagRE.MatchString(capTag) {
			return "", "", fmt.Errorf("%s: provides 包含非法能力标识 %q", rel, capTag)
		}
	}
	for _, toolName := range in.AlwaysConfirm {
		if strings.TrimSpace(toolName) == "" {
			return "", "", fmt.Errorf("%s: always_confirm 不能包含空工具名", rel)
		}
	}
	if in.DeviceFlow != nil {
		if strings.TrimSpace(in.DeviceFlow.DeviceCodeURL) == "" || strings.TrimSpace(in.DeviceFlow.TokenURL) == "" {
			return "", "", fmt.Errorf("%s: device_flow 必须同时填写 device_code_url 与 token_url", rel)
		}
		if u, err := url.Parse(in.DeviceFlow.DeviceCodeURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", "", fmt.Errorf("%s: device_flow.device_code_url 不是合法地址", rel)
		}
		if u, err := url.Parse(in.DeviceFlow.TokenURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", "", fmt.Errorf("%s: device_flow.token_url 不是合法地址", rel)
		}
	}
	if in.TokenCreateURL != "" {
		if u, err := url.Parse(in.TokenCreateURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", "", fmt.Errorf("%s: token_create_url 不是合法地址", rel)
		}
	}
	if in.Icon == "" {
		return "", in.AppID, nil
	}
	if !hubIconRE.MatchString(in.Icon) {
		return "", "", fmt.Errorf("%s: icon 需为 icons/<名字>.svg", rel)
	}
	fi, err := os.Stat(filepath.Join(root, "mcp", filepath.FromSlash(in.Icon)))
	if err != nil {
		return "", "", fmt.Errorf("%s: 图标 %s 不存在", rel, in.Icon)
	}
	if fi.Size() > hubMaxIconBytes {
		return "", "", fmt.Errorf("%s: 图标 %s 超过 %d 字节", rel, in.Icon, hubMaxIconBytes)
	}
	return in.Icon, in.AppID, nil
}

// checkHubIcon verifies the icon an MCP file actually references against the fingerprint catalog.json
// registers for that same file: an icon that is not registered (or registered for another path) must not slip through.
func checkHubIcon(rel, icon string, e hubCatalogEntry, read func(string) ([]byte, error)) error {
	if icon != e.Icon {
		return fmt.Errorf("%s: icon 与 catalog.json 不一致（请重新运行 scripts/validate.mjs）", rel)
	}
	if icon == "" {
		return nil
	}
	iconRel := path.Join("mcp", icon)
	b, err := read(iconRel)
	if err != nil {
		return fmt.Errorf("图标 %s: %w", iconRel, err)
	}
	if e.IconSHA256 == "" || sha256Hex([]byte(strings.ReplaceAll(string(b), "\r\n", "\n"))) != e.IconSHA256 {
		return fmt.Errorf("%s 的指纹与 catalog.json 不一致（请重新运行 scripts/validate.mjs）", iconRel)
	}
	return nil
}

// validateHubBotRaw applies the vbot-hub publishing rules (scripts/validate.mjs validateBotSpec) to the raw JSON
// before ParseBotSpecPackage fills in defaults, so a package missing format/description/instructions cannot pass.
func validateHubBotRaw(raw []byte) error {
	var spec struct {
		Format       string            `json:"format"`
		Name         string            `json:"name"`
		Description  string            `json:"description"`
		Instructions string            `json:"instructions"`
		Skills       json.RawMessage   `json:"skills"`
		Routines     json.RawMessage   `json:"routines"`
		Tools        []json.RawMessage `json:"tools_allowlist"`
		Require      []json.RawMessage `json:"require_rules"`
		Allow        []json.RawMessage `json:"allow_rules"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		return err
	}
	switch {
	case spec.Format != bot.BotSpecFormatGrok1:
		return fmt.Errorf("format 必须是 %q", bot.BotSpecFormatGrok1)
	case strings.TrimSpace(spec.Name) == "" || strings.TrimSpace(spec.Description) == "" || strings.TrimSpace(spec.Instructions) == "":
		return errors.New("name、description、instructions 必填")
	case !isJSONArray(spec.Skills) || !isJSONArray(spec.Routines):
		return errors.New("skills 和 routines 必须是数组")
	}
	for field, list := range map[string][]json.RawMessage{"tools_allowlist": spec.Tools, "require_rules": spec.Require, "allow_rules": spec.Allow} {
		for _, item := range list {
			var s string
			if json.Unmarshal(item, &s) != nil || strings.TrimSpace(s) == "" {
				return fmt.Errorf("%s 只能包含非空字符串", field)
			}
		}
	}
	var routines []struct {
		Name     string  `json:"name"`
		Prompt   string  `json:"prompt"`
		CronExpr *string `json:"cron_expr"`
	}
	if err := json.Unmarshal(spec.Routines, &routines); err != nil {
		return fmt.Errorf("routines 格式错误: %w", err)
	}
	for _, r := range routines {
		if r.Name == "" || r.Prompt == "" || r.CronExpr == nil {
			return errors.New("每个 routine 都需要 name、cron_expr 和 prompt")
		}
		if n := len(strings.Fields(*r.CronExpr)); n != 5 {
			return fmt.Errorf("routine %q 的 cron_expr 需要 5 段，实际 %d 段", r.Name, n)
		}
	}
	return nil
}

func isJSONArray(raw json.RawMessage) bool {
	return len(raw) > 0 && raw[0] == '['
}
