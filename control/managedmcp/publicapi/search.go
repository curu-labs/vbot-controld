package publicapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Official registry API and response contract:
	// https://github.com/modelcontextprotocol/registry/blob/main/docs/reference/api/official-registry-api.md
	registryURL   = "https://registry.modelcontextprotocol.io/v0.1/servers"
	maxCandidates = 12
	maxListing    = 24 << 10 // Leave room for an approval result in the model context.
	maxDocument   = 4 << 20
)

// SearchURL performs no I/O. Choose either a public name to search in the
// registry or one concrete HTTPS JSON OpenAPI document, never both.
func SearchURL(query, openapiURL string) (string, error) {
	q := strings.TrimSpace(query)
	if (q == "") == (openapiURL == "") {
		return "", errors.New("请提供一个公开服务关键词或一个 OpenAPI HTTPS JSON 地址，两者选一")
	}
	if openapiURL != "" {
		return (Source{URL: openapiURL}).Resolve(nil)
	}
	valid := func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" ._-", r)
	}
	if n := utf8.RuneCountInString(q); n < 3 || n > 80 || strings.IndexFunc(q, valid) >= 0 || !publicText(q) {
		return "", errors.New("仅可按 3–80 个字符的公开产品名检索，不能包含网址、仓库路径或凭据")
	}
	return registryURL + "?limit=12&search=" + url.QueryEscape(q) + "&version=latest", nil
}

type candidate struct {
	Name        string      `json:"name"`
	Description string      `json:"description,omitempty"`
	Version     string      `json:"version,omitempty"`
	Repository  string      `json:"repository,omitempty"`
	Remotes     []remote    `json:"remotes,omitempty"`
	HasPackages bool        `json:"has_packages,omitempty"`
	Method      string      `json:"method,omitempty"`
	Source      *Source     `json:"source,omitempty"`
	Parameters  []parameter `json:"parameters,omitempty"`
}

type remote struct {
	Type            string `json:"type"`
	URL             string `json:"url"`
	RequiresHeaders bool   `json:"requires_headers,omitempty"`
}

type parameter struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Type     string `json:"type,omitempty"`
	Required bool   `json:"required"`
}

type discovery struct {
	Kind       string      `json:"kind"`
	Source     string      `json:"source"`
	Untrusted  bool        `json:"untrusted"`
	Candidates []candidate `json:"candidates"`
	HasMore    bool        `json:"has_more"`
}

func object(v any) map[string]any { obj, _ := v.(map[string]any); return obj }
func list(v any) []any            { values, _ := v.([]any); return values }
func str(v any) string            { s, _ := v.(string); return s }

func publicSnippet(v any) string {
	s := strings.Join(strings.Fields(str(v)), " ")
	if !publicText(s) {
		return ""
	}
	if utf8.RuneCountInString(s) > 200 {
		s = string([]rune(s)[:200]) + "…"
	}
	return s
}

// Search issues exactly one GET. Package commands, authorization examples,
// headers and sample payloads stay out of the model's view. Neither candidate
// servers nor external schema references are contacted during discovery.
func (c Client) Search(ctx context.Context, query, openapiURL string) (json.RawMessage, error) {
	target, err := SearchURL(query, openapiURL)
	if err != nil {
		return nil, err
	}
	data, err := c.getJSON(ctx, target, maxDocument, 150_000)
	if err != nil {
		return nil, err
	}
	result := discovery{Source: target, Untrusted: true, Candidates: []candidate{}}
	if openapiURL == "" {
		result.Kind = "mcp_registry"
		err = result.registry(object(data))
	} else {
		result.Kind = "openapi"
		err = result.openapi(object(data))
	}
	if err != nil {
		return nil, err
	}
	for {
		raw, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		if len(raw) <= maxListing {
			return raw, nil
		}
		if len(result.Candidates) == 0 {
			return nil, errors.New("检索结果过大")
		}
		result.Candidates = result.Candidates[:len(result.Candidates)-1]
		result.HasMore = true
	}
}

func (r *discovery) registry(doc map[string]any) error {
	servers, ok := doc["servers"].([]any)
	if !ok {
		return errors.New("MCP 目录没有返回有效的服务列表")
	}
	r.HasMore = str(object(doc["metadata"])["nextCursor"]) != ""
	for _, item := range servers {
		if len(r.Candidates) == maxCandidates {
			r.HasMore = true
			break
		}
		record := object(item)
		meta := object(object(record["_meta"])["io.modelcontextprotocol.registry/official"])
		if status := str(meta["status"]); status != "" && status != "active" {
			continue
		}
		server := object(record["server"])
		candidate := candidate{
			Name:        publicSnippet(server["name"]),
			Version:     publicSnippet(server["version"]),
			Description: publicSnippet(server["description"]),
			HasPackages: len(list(server["packages"])) != 0,
		}
		if candidate.Name == "" {
			continue
		}
		if repo := str(object(server["repository"])["url"]); repo != "" {
			candidate.Repository, _ = (Source{URL: repo}).Resolve(nil)
		}
		for _, item := range list(server["remotes"]) {
			rem := object(item)
			if str(rem["type"]) != "streamable-http" {
				continue
			}
			address, err := RemoteURL(str(rem["url"]))
			if err != nil {
				continue
			}
			candidate.Remotes = append(candidate.Remotes, remote{Type: "streamable-http", URL: address, RequiresHeaders: len(list(rem["headers"])) > 0})
			if len(candidate.Remotes) >= 3 {
				break
			}
		}
		r.Candidates = append(r.Candidates, candidate)
	}
	return nil
}

func (r *discovery) openapi(doc map[string]any) error {
	paths, ok := doc["paths"].(map[string]any)
	if !ok || len(paths) > 4096 || (!strings.HasPrefix(str(doc["openapi"]), "3.") && str(doc["swagger"]) != "2.0") {
		return errors.New("请提供含 paths 的 OpenAPI 3.x 或 Swagger 2.0 JSON 文档")
	}
	names := make([]string, 0, len(paths))
	for path := range paths {
		names = append(names, path)
	}
	sort.Strings(names)
	for _, path := range names {
		item := object(paths[path])
		op := object(item["get"])
		if op == nil || op["requestBody"] != nil || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") {
			continue
		}
		if !publicOperation(doc, op) {
			continue
		}
		if len(r.Candidates) == maxCandidates {
			r.HasMore = true
			break
		}
		base := apiBase(r.Source, doc, item, op)
		if base == "" {
			continue
		}
		source := Source{URL: base + path, Query: map[string]string{}}
		params, ok := operationParams(doc, item, op, &source)
		if !ok || source.Validate() != nil {
			continue
		}
		name := publicSnippet(op["operationId"])
		if name == "" {
			name = "GET " + path
		}
		r.Candidates = append(r.Candidates, candidate{Name: name, Method: "GET", Description: publicSnippet(op["summary"]), Source: &source, Parameters: params})
	}
	return nil
}

// Only advertise GET operations compatible with a public, headerless client.
func publicOperation(doc, op map[string]any) bool {
	security, local := op["security"]
	if !local {
		security = doc["security"]
	}
	if security != nil {
		requirements, ok := security.([]any)
		if !ok || len(requirements) > 64 {
			return false
		}
		anonymous := len(requirements) == 0
		for _, req := range requirements {
			if o := object(req); o != nil && len(o) == 0 {
				anonymous = true
			}
		}
		if !anonymous {
			return false
		}
	}
	var formats []string
	for _, code := range []string{"200", "2XX", "default"} {
		content := object(object(object(op["responses"])[code])["content"])
		if len(content) > 0 {
			for format := range content {
				formats = append(formats, format)
			}
			break
		}
	}
	if len(formats) == 0 {
		for _, value := range list(op["produces"]) {
			formats = append(formats, str(value))
		}
	}
	for _, format := range formats {
		if format == "*/*" || format == "application/json" || strings.HasSuffix(format, "+json") {
			return true
		}
	}
	return len(formats) == 0
}

// Resolve a declared server URL for display only. Do not expand variables
// or infer a different host when the declared server is unsupported.
func apiBase(target string, doc, item, op map[string]any) string {
	origin, _ := url.Parse(target)
	raw := "/"
	if str(doc["swagger"]) == "2.0" {
		if host := str(doc["host"]); host != "" {
			if len(host) > 260 {
				return ""
			}
			origin.Host = host
		}
		if base := str(doc["basePath"]); base != "" {
			raw = base
		}
		if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
			return ""
		}
	} else {
		for _, level := range []map[string]any{op, item, doc} {
			if servers := list(level["servers"]); len(servers) > 0 {
				raw = str(object(servers[0])["url"])
				break
			}
		}
	}
	if raw == "" || len(raw) > maxURL || strings.ContainsAny(raw, "?#{}") {
		return ""
	}
	server, err := origin.Parse(raw)
	if err != nil {
		return ""
	}
	address := strings.TrimRight(server.String(), "/")
	if _, err := endpoint(address); err != nil {
		return ""
	}
	return address
}

func operationParams(doc, item, op map[string]any, s *Source) ([]parameter, bool) {
	params := make(map[string]parameter)
	for _, level := range []map[string]any{item, op} {
		input := list(level["parameters"])
		if len(input) > 2*maxMappings {
			return nil, false
		}
		for _, raw := range input {
			p := object(raw)
			if ref := str(p["$ref"]); ref != "" {
				// One local parameter reference only. Never fetch a URL or
				// recursively expand an untrusted reference graph.
				switch {
				case strings.HasPrefix(ref, "#/components/parameters/"):
					p = object(object(object(doc["components"])["parameters"])[strings.TrimPrefix(ref, "#/components/parameters/")])
				case strings.HasPrefix(ref, "#/parameters/"):
					p = object(object(doc["parameters"])[strings.TrimPrefix(ref, "#/parameters/")])
				default:
					return nil, false
				}
			}
			if p == nil || p["$ref"] != nil {
				return nil, false
			}
			name, location := str(p["name"]), str(p["in"])
			required := p["required"] == true || location == "path"
			kind := str(object(p["schema"])["type"])
			if kind == "" {
				kind = str(p["type"])
			}
			scalar := kind == "" || kind == "string" || kind == "number" || kind == "integer" || kind == "boolean"
			if (location != "path" && location != "query") || !publicName(name) || !scalar {
				if required {
					return nil, false
				}
				continue
			}
			params[location+":"+name] = parameter{Name: name, In: location, Required: required, Type: kind}
		}
	}
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []parameter
	for _, key := range names {
		p := params[key]
		if p.In == "query" {
			s.Query[p.Name] = p.Name
		}
		out = append(out, p)
	}
	return out, true
}
