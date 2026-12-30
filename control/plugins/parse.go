package plugins

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	toolNameRe = regexp.MustCompile(`^[a-z0-9]+(_[a-z0-9]+)*$`)
)

const (
	maxPreRequests = 5
	maxTools       = 32
)

// Supported enum values. Keep these lists small and orthogonal: the vocabulary
// is the engine's capability contract, not a configuration surface.
var (
	derivationOps = map[string]bool{
		"split_prefix": true, "split_suffix": true, "trim": true, "lower": true, "upper": true,
	}
	filterOps = map[string]bool{
		"eq": true, "eq_ignore_case": true, "contains": true,
		"prefix": true, "suffix": true, "in": true, "neq": true,
	}
	stopPolicies = map[string]bool{
		"page_shorter_than_page_size": true, "limit_reached": true, "empty_page": true,
	}
	coerceTypes = map[string]bool{"int": true, "bool": true, "string": true}
	httpMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
	effectTypes = map[string]bool{"deliverable": true, "track_task": true}
)

// ParseDecl decodes and fully validates a declaration document.
func ParseDecl(raw []byte) (*PluginDecl, error) {
	var decl PluginDecl
	if err := json.Unmarshal(raw, &decl); err != nil {
		return nil, validationErrf("invalid JSON: %v", err)
	}
	if err := validateDecl(&decl); err != nil {
		return nil, err
	}
	return &decl, nil
}

func validateDecl(d *PluginDecl) error {
	if d.Format != FormatVersion {
		return validationErrf("unsupported format %q (engine supports %q)", d.Format, FormatVersion)
	}
	d.Slug = strings.TrimSpace(d.Slug)
	if !slugRe.MatchString(d.Slug) {
		return validationErrf("invalid slug %q", d.Slug)
	}
	if strings.TrimSpace(d.Title) == "" {
		return validationErrf("title is required")
	}
	switch d.Auth.Type {
	case "token", "oauth", "none":
	default:
		return validationErrf("auth.type must be token | oauth | none, got %q", d.Auth.Type)
	}
	if d.Dispatch != nil {
		if strings.TrimSpace(d.Dispatch.ForgeKind) == "" {
			return validationErrf("dispatch.forge_kind is required when dispatch is present")
		}
	}
	if len(d.Tools) == 0 {
		return validationErrf("at least one tool is required")
	}
	if len(d.Tools) > maxTools {
		return validationErrf("too many tools: %d (max %d)", len(d.Tools), maxTools)
	}
	seen := make(map[string]bool, len(d.Tools))
	for i := range d.Tools {
		t := &d.Tools[i]
		if !toolNameRe.MatchString(t.Name) {
			return validationErrf("tool %q: name must be snake_case", t.Name)
		}
		if seen[t.Name] {
			return validationErrf("duplicate tool %q", t.Name)
		}
		seen[t.Name] = true
		if err := validateTool(d, t); err != nil {
			return err
		}
	}
	return nil
}

// declaredVars returns the set of variable names a tool may reference in
// templates: its input_schema properties, derivations, and pre_request extracts.
func declaredVars(t *ToolDecl) map[string]bool {
	vars := map[string]bool{}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if len(t.InputSchema) > 0 {
		_ = json.Unmarshal(t.InputSchema, &schema)
	}
	for name := range schema.Properties {
		vars[name] = true
	}
	for name := range t.Derivations {
		vars[name] = true
	}
	for _, pre := range t.PreRequests {
		for name := range pre.Extract {
			vars[pre.ID+"."+name] = true
		}
	}
	return vars
}

func validateTool(d *PluginDecl, t *ToolDecl) error {
	vars := declaredVars(t)
	if err := validateRequest(&t.Request, vars); err != nil {
		return fmt.Errorf("tool %q: %w", t.Name, err)
	}
	if len(t.PreRequests) > maxPreRequests {
		return validationErrf("tool %q: too many pre_requests: %d (max %d)", t.Name, len(t.PreRequests), maxPreRequests)
	}
	for i := range t.PreRequests {
		pre := &t.PreRequests[i]
		if !toolNameRe.MatchString(pre.ID) {
			return validationErrf("tool %q: pre_request id %q must be snake_case", t.Name, pre.ID)
		}
		if err := validateRequest(&pre.Request, vars); err != nil {
			return fmt.Errorf("tool %q pre_request %q: %w", t.Name, pre.ID, err)
		}
	}
	for name, der := range t.Derivations {
		if !derivationOps[der.Op] {
			return validationErrf("tool %q: derivation %q has unsupported op %q", t.Name, name, der.Op)
		}
		if (der.Op == "split_prefix" || der.Op == "split_suffix") && der.Sep == "" {
			return validationErrf("tool %q: derivation %q requires sep", t.Name, name)
		}
	}
	if t.Pagination != nil {
		if t.Pagination.PageParam == "" {
			return validationErrf("tool %q: pagination.page_param is required", t.Name)
		}
		if t.Pagination.PageSize <= 0 {
			return validationErrf("tool %q: pagination.page_size must be > 0", t.Name)
		}
		if t.Pagination.MaxFetch < 0 {
			return validationErrf("tool %q: pagination.max_fetch must be >= 0", t.Name)
		}
		for _, p := range t.Pagination.StopWhen {
			if !stopPolicies[p] {
				return validationErrf("tool %q: unknown stop_when policy %q", t.Name, p)
			}
		}
	}
	for _, rule := range t.Filter {
		if !filterOps[rule.Op] {
			return validationErrf("tool %q: unknown filter op %q", t.Name, rule.Op)
		}
	}
	if t.ResponseMap != nil {
		for out, c := range t.ResponseMap.Coerce {
			if !coerceTypes[c] {
				return validationErrf("tool %q: unknown coerce type %q for %q", t.Name, c, out)
			}
		}
		if len(t.ResponseMap.Extras) > 0 && t.ResponseMap.Type != "object" {
			return validationErrf("tool %q: response_map.extras requires type=object", t.Name)
		}
		for out := range t.ResponseMap.Extras {
			if _, clash := t.ResponseMap.Fields[out]; clash {
				return validationErrf("tool %q: response_map.extras key %q clashes with a mapped field", t.Name, out)
			}
		}
	}
	if t.BodyList != nil {
		if t.BodyList.From == "" {
			return validationErrf("tool %q: body_list.from is required", t.Name)
		}
		if len(t.BodyList.Item) == 0 {
			return validationErrf("tool %q: body_list.item must not be empty", t.Name)
		}
	}
	if t.Effects != nil {
		for _, eff := range t.Effects.OnSuccess {
			if !effectTypes[eff.Type] {
				return validationErrf("tool %q: unknown effect type %q", t.Name, eff.Type)
			}
		}
	}
	if !t.Write {
		if t.AlwaysConfirm {
			return validationErrf("tool %q: always_confirm requires write=true", t.Name)
		}
	}
	return nil
}

func validateRequest(r *RequestDecl, vars map[string]bool) error {
	if !httpMethods[strings.ToUpper(r.Method)] {
		return validationErrf("method %q is not allowed", r.Method)
	}
	r.Method = strings.ToUpper(r.Method)
	if !strings.HasPrefix(r.Path, "/") {
		return validationErrf("path %q must be absolute", r.Path)
	}
	if strings.Contains(r.Path, secretPrefix) {
		return validationErrf("secret refs are not allowed in the request path")
	}
	for k, v := range r.Query {
		if strings.Contains(v, secretPrefix) {
			return validationErrf("secret refs are not allowed in query parameter %q", k)
		}
		if err := checkTemplateVars(v, vars); err != nil {
			return fmt.Errorf("query %q: %w", k, err)
		}
	}
	if err := checkTemplateVars(r.Path, vars); err != nil {
		return fmt.Errorf("path: %w", err)
	}
	return checkBody(r.Body, vars)
}

func checkBody(body map[string]any, vars map[string]bool) error {
	for k, v := range body {
		if err := checkValueVars(v, vars); err != nil {
			return fmt.Errorf("body.%s: %w", k, err)
		}
	}
	return nil
}

func checkValueVars(v any, vars map[string]bool) error {
	switch t := v.(type) {
	case string:
		return checkTemplateVars(t, vars)
	case map[string]any:
		for k, item := range t {
			if err := checkValueVars(item, vars); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
	case []any:
		for i, item := range t {
			if err := checkValueVars(item, vars); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
	}
	return nil
}

// checkTemplateVars rejects template variables that are not declared by the
// tool (unknown variable = typo or injection attempt).
func checkTemplateVars(tpl string, vars map[string]bool) error {
	for i := 0; i < len(tpl); {
		if tpl[i] == '$' && strings.HasPrefix(tpl[i:], secretPrefix) {
			end := strings.IndexByte(tpl[i:], '}')
			if end < 0 {
				return validationErrf("unterminated secret ref in %q", tpl)
			}
			i += end + 1
			continue
		}
		if tpl[i] != '{' {
			i++
			continue
		}
		if strings.HasPrefix(tpl[i:], "{{") {
			end := strings.Index(tpl[i:], "}}")
			if end < 0 {
				return validationErrf("unterminated {{ in %q", tpl)
			}
			inner := tpl[i+2 : i+end]
			name := inner
			if pipe := strings.IndexByte(inner, '|'); pipe >= 0 {
				name = inner[:pipe]
			}
			if !vars[name] {
				return validationErrf("unknown template variable %q", name)
			}
			i += end + 2
			continue
		}
		end := strings.IndexByte(tpl[i:], '}')
		if end < 0 {
			return validationErrf("unterminated { in %q", tpl)
		}
		name := tpl[i+1 : i+end]
		if pipe := strings.IndexByte(name, '|'); pipe >= 0 {
			name = name[:pipe]
		}
		if !vars[name] {
			return validationErrf("unknown template variable %q", name)
		}
		i += end + 1
	}
	return nil
}

// LookupTool finds a tool declaration by name within a parsed plugin.
func (d *PluginDecl) LookupTool(name string) (*ToolDecl, bool) {
	for i := range d.Tools {
		if d.Tools[i].Name == name {
			return &d.Tools[i], true
		}
	}
	return nil, false
}
