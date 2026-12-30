package plugins

import (
	"context"
	"fmt"
	"strings"
)

// ExecResult is the structured outcome of one tool invocation.
type ExecResult struct {
	Output  any    // mapped structured output (or raw response when no response_map)
	IsError bool   // plugin-level failure surfaced to the model as a tool error
	Taint   bool   // whether the result must mark the turn as untrusted input
	Success string // human-readable success text, when declared
}

// Derivations computes declared derivation variables from the arguments.
// A failed derivation is an argument validation error (e.g. repo without "/").
func computeDerivations(decl map[string]Derivation, args map[string]any) (map[string]any, error) {
	if len(decl) == 0 {
		return nil, nil
	}
	out := make(map[string]any, len(decl))
	for name, d := range decl {
		raw, ok := args[d.From]
		if !ok || raw == nil {
			return nil, validationErrf("derivation %q: source %q is missing", name, d.From)
		}
		s := strings.TrimSpace(stringify(raw))
		var v string
		switch d.Op {
		case "split_prefix":
			i := strings.Index(s, d.Sep)
			if i < 0 {
				return nil, validationErrf("derivation %q: %q does not contain %q", name, s, d.Sep)
			}
			v = s[:i]
		case "split_suffix":
			i := strings.LastIndex(s, d.Sep)
			if i < 0 {
				return nil, validationErrf("derivation %q: %q does not contain %q", name, s, d.Sep)
			}
			v = s[i+len(d.Sep):]
		case "trim":
			v = s
		case "lower":
			v = strings.ToLower(s)
		case "upper":
			v = strings.ToUpper(s)
		default:
			return nil, validationErrf("derivation %q: unsupported op %q", name, d.Op)
		}
		out[name] = v
	}
	return out, nil
}

// Execute runs one tool declaration end to end:
//
//  1. derive variables
//  2. run pre_requests in order, extracting values into the variable table
//  3. render and send the main request
//  4. paginate if declared
//  5. filter in memory
//  6. map the response
//
// The caller supplies an SSRF-guarded HTTP client and a SecretResolver; the
// engine performs no vault access of its own.
func Execute(ctx context.Context, client Doer, decl *PluginDecl, tool *ToolDecl, conn ConnectionInfo, args map[string]any, resolver SecretResolver) (*ExecResult, error) {
	if tool == nil {
		return nil, ErrNotFound
	}
	refs := secretRefsFor(decl)
	vars := map[string]any{}
	for k, v := range args {
		vars[k] = v
	}
	derived, err := computeDerivations(tool.Derivations, args)
	if err != nil {
		return nil, err
	}
	for k, v := range derived {
		vars[k] = v
	}
	var vsrc VarSource = mapVars(vars)

	for _, pre := range tool.PreRequests {
		preBody, err := httpCall(ctx, client, conn, pre.Request, vsrc, resolver, refs)
		if err != nil {
			return nil, fmt.Errorf("pre_request %q: %w", pre.ID, err)
		}
		for name, path := range pre.Extract {
			v, err := jsonPathGet(preBody, path)
			if err != nil {
				return nil, fmt.Errorf("pre_request %q extract %q: %w", pre.ID, name, err)
			}
			if v == nil {
				return nil, fmt.Errorf("pre_request %q extract %q: path %q yielded no value", pre.ID, name, path)
			}
			vars[pre.ID+"."+name] = v
		}
		vsrc = mapVars(vars)
	}

	body := tool.Request.Body
	if tool.BodyList != nil {
		list, err := renderBodyList(tool.BodyList, args)
		if err != nil {
			return nil, err
		}
		if len(list) > 0 {
			if body == nil {
				body = map[string]any{}
			}
			body = withField(body, bodyListField(tool), list)
		}
	}
	req := tool.Request
	req.Body = body

	// Page 1 of a paginated call still needs the page/per_page parameters in
	// the query string; subsequent pages increment the same keys.
	if tool.Pagination != nil {
		p := tool.Pagination
		if req.Query == nil {
			req.Query = map[string]string{}
		}
		req.Query[p.PageParam] = "{" + p.PageParam + "}"
		if p.PerPageParam != "" {
			req.Query[p.PerPageParam] = "{" + p.PerPageParam + "}"
		}
		vsrc = overlay(vsrc, map[string]any{p.PageParam: float64(1)})
		if p.PerPageParam != "" {
			vsrc = overlay(vsrc, map[string]any{p.PerPageParam: float64(p.PageSize)})
		}
	}

	resp, err := httpCall(ctx, client, conn, req, vsrc, resolver, refs)
	if err != nil {
		return nil, err
	}

	items, pageItems, err := paginate(ctx, client, conn, tool, req, vsrc, resolver, refs, resp)
	if err != nil {
		return nil, err
	}

	out, err := mapResponse(tool, resp, items, pageItems, vsrc)
	if err != nil {
		return nil, err
	}
	return &ExecResult{
		Output:  out,
		Taint:   tool.Taint,
		Success: renderSuccess(tool.SuccessText, vars, resp),
	}, nil
}

// bodyListField returns the request body field the rendered list belongs to.
// The declaration puts body_list at the tool level; by convention the list is
// stored under a body key named after the source parameter ("comments").
func bodyListField(tool *ToolDecl) string {
	return tool.BodyList.From
}

func withField(body map[string]any, key string, list []any) map[string]any {
	out := make(map[string]any, len(body)+1)
	for k, v := range body {
		out[k] = v
	}
	out[key] = list
	return out
}

// paginate loops the main request when a pagination block is declared.
// It returns (items, isPaginated). The first response is assumed to be page 1
// (the main request already carried the page parameter rendered from the
// caller's variables); subsequent pages are fetched with page=2,3,...
func paginate(ctx context.Context, client Doer, conn ConnectionInfo, tool *ToolDecl, req RequestDecl, vsrc VarSource, resolver SecretResolver, refs SecretRefSet, firstResp any) ([]any, bool, error) {
	if tool.Pagination == nil {
		return nil, false, nil
	}
	p := tool.Pagination
	collect := func(resp any) ([]any, error) {
		if p.ItemsPath == "" {
			arr, ok := resp.([]any)
			if !ok {
				return nil, validationErrf("pagination expects an array response")
			}
			return arr, nil
		}
		return jsonPathGetAll(resp, p.ItemsPath)
	}
	all, err := collect(firstResp)
	if err != nil {
		return nil, false, err
	}
	maxFetch := p.MaxFetch
	if maxFetch <= 0 {
		maxFetch = 1000
	}
	if len(all) >= maxFetch {
		return all[:maxFetch], true, nil
	}
	page := 1
	for {
		if len(all) > 0 && len(all) < p.PageSize {
			break // short page means the platform has no more items
		}
		if len(all) == 0 {
			break
		}
		page++
		pageVars := overlay(vsrc, map[string]any{p.PageParam: float64(page)})
		if p.PerPageParam != "" {
			pageVars = overlay(pageVars, map[string]any{p.PerPageParam: float64(p.PageSize)})
		}
		resp, err := httpCall(ctx, client, conn, req, pageVars, resolver, refs)
		if err != nil {
			return nil, false, err
		}
		items, err := collect(resp)
		if err != nil {
			return nil, false, err
		}
		if len(items) == 0 {
			break
		}
		remaining := maxFetch - len(all)
		if remaining <= 0 {
			break
		}
		if len(items) > remaining {
			items = items[:remaining]
		}
		all = append(all, items...)
		if len(items) < p.PageSize {
			break
		}
	}
	return all, true, nil
}

func overlay(base VarSource, extra map[string]any) VarSource {
	return overlayVars{base: base, extra: extra}
}

type overlayVars struct {
	base  VarSource
	extra map[string]any
}

func (o overlayVars) Lookup(name string) (any, bool) {
	if v, ok := o.extra[name]; ok {
		return v, true
	}
	return o.base.Lookup(name)
}

// mapResponse applies filter + response_map to the aggregated response.
// vars supplies the rendered argument values that filter rules reference
// through {{author}}-style templates.
func mapResponse(tool *ToolDecl, resp any, items []any, pageItems bool, vars VarSource) (any, error) {
	if tool.ResponseMap == nil {
		return resp, nil
	}
	rm := tool.ResponseMap
	if !pageItems {
		if rm.ItemsPath != "" {
			got, err := jsonPathGetAll(resp, rm.ItemsPath)
			if err != nil {
				return nil, err
			}
			items = got
		} else if arr, ok := resp.([]any); ok {
			items = arr
		} else {
			return nil, validationErrf("response_map expects a list response")
		}
	}
	items, err := applyFilters(tool.Filter, items, vars)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, item := range items {
		row := map[string]any{}
		for outName, path := range rm.Fields {
			v, err := jsonPathGet(item, path)
			if err != nil {
				return nil, fmt.Errorf("response_map field %q: %w", outName, err)
			}
			if v == nil {
				if fb, has := rm.Fallbacks[outName]; has {
					v, err = jsonPathGet(item, fb)
					if err != nil {
						return nil, fmt.Errorf("response_map fallback %q: %w", outName, err)
					}
				}
			}
			row[outName] = coerce(v, rm.Coerce[outName])
		}
		out = append(out, row)
	}
	if rm.Type == "object" {
		if len(out) == 0 {
			out = []any{map[string]any{}}
		}
		row := out[0].(map[string]any)
		for outName, varName := range rm.Extras {
			v, ok := lookupPath(vars, varName)
			if !ok {
				return nil, validationErrf("response_map extras %q: variable %q not found", outName, varName)
			}
			row[outName] = v
		}
		return row, nil
	}
	return out, nil
}

// lookupPath resolves a dotted variable path ("files.items") against a
// VarSource. The engine stores pre-request extracts under "<id>.<name>", so a
// single map lookup already covers the common case; nested maps are walked
// for callers that keep structured extracts.
func lookupPath(src VarSource, name string) (any, bool) {
	if v, ok := src.Lookup(name); ok {
		return v, true
	}
	parts := strings.Split(name, ".")
	if len(parts) < 2 {
		return nil, false
	}
	cur, ok := src.Lookup(parts[0])
	if !ok {
		return nil, false
	}
	for _, part := range parts[1:] {
		m, isMap := cur.(map[string]any)
		if !isMap {
			return nil, false
		}
		cur, ok = m[part]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func applyFilters(rules []FilterRule, items []any, vars VarSource) ([]any, error) {
	if len(rules) == 0 {
		return items, nil
	}
	// Render each rule's argument template once up front. An optional rule
	// whose argument renders to "" is skipped (parameter not supplied).
	renderedArgs := make([]string, len(rules))
	for i, rule := range rules {
		arg, err := renderTemplate(rule.Arg, vars)
		if err != nil {
			return nil, fmt.Errorf("filter arg: %w", err)
		}
		renderedArgs[i] = strings.TrimSpace(arg)
	}
	out := make([]any, 0, len(items))
	for _, item := range items {
		keep := true
		for i, rule := range rules {
			v, err := jsonPathGet(item, rule.Field)
			if err != nil {
				return nil, fmt.Errorf("filter field %q: %w", rule.Field, err)
			}
			arg := renderedArgs[i]
			if rule.Optional && arg == "" {
				continue
			}
			if v == nil {
				if rule.Optional {
					continue
				}
				keep = false
				break
			}
			if !matchFilter(v, rule.Op, arg) {
				keep = false
				break
			}
		}
		if keep {
			out = append(out, item)
		}
	}
	return out, nil
}

func matchFilter(v any, op, arg string) bool {
	s := strings.TrimSpace(stringify(v))
	switch op {
	case "eq":
		return s == arg
	case "eq_ignore_case":
		return strings.EqualFold(s, arg)
	case "contains":
		return strings.Contains(s, arg)
	case "prefix":
		return strings.HasPrefix(s, arg)
	case "suffix":
		return strings.HasSuffix(s, arg)
	case "in":
		for _, part := range strings.Split(arg, ",") {
			if s == strings.TrimSpace(part) {
				return true
			}
		}
		return false
	case "neq":
		return s != arg
	default:
		return false
	}
}

func coerce(v any, kind string) any {
	if v == nil || kind == "" {
		return v
	}
	switch kind {
	case "int":
		switch t := v.(type) {
		case float64:
			return int64(t)
		case string:
			var n float64
			if _, err := fmt.Sscanf(strings.TrimSpace(t), "%g", &n); err == nil {
				return int64(n)
			}
		case bool:
			if t {
				return int64(1)
			}
			return int64(0)
		}
	case "bool":
		switch t := v.(type) {
		case bool:
			return t
		case string:
			return strings.TrimSpace(t) != "" && !strings.EqualFold(strings.TrimSpace(t), "false")
		case float64:
			return t != 0
		}
	case "string":
		return stringify(v)
	}
	return v
}

// renderSuccess fills the declared success text with variables and, when the
// response is an object, its top-level fields (e.g. {task.task_id}).
func renderSuccess(tpl string, vars map[string]any, resp any) string {
	if tpl == "" {
		return ""
	}
	src := mapVars(vars)
	if m, ok := resp.(map[string]any); ok {
		merged := map[string]any{}
		for k, v := range m {
			merged[k] = v
		}
		for k, v := range vars {
			if _, exists := merged[k]; !exists {
				merged[k] = v
			}
		}
		src = mapVars(merged)
	}
	out, err := renderTemplate(tpl, src)
	if err != nil {
		return tpl
	}
	return out
}
