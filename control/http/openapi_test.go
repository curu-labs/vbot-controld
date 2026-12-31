package controlhttp

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/channel"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/remotetask"
	"github.com/curu-labs/vbot-controld/control/runner"
	"gopkg.in/yaml.v3"
)

var (
	ginParamRe     = regexp.MustCompile(`:([^/]+)`)
	openAPIParamRe = regexp.MustCompile(`\{([^}]+)\}`)
)

func ginPathToOpenAPI(path string) string {
	return ginParamRe.ReplaceAllString(path, `{$1}`)
}

func isOpenAPIScopedRoute(path string) bool {
	if strings.HasPrefix(path, "/api/v1/machine/desktop/proxy/") {
		return false
	}
	return path == "/healthz" || strings.HasPrefix(path, "/auth/") || strings.HasPrefix(path, "/api/v1/")
}

func resolveJSONPointer(root map[string]any, ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("external or non-root $ref not allowed: %q", ref)
	}
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var cur any = root
	for _, rawPart := range parts {
		part := strings.NewReplacer("~1", "/", "~0", "~").Replace(rawPart)
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("cannot traverse %q in %q (non-object parent)", part, ref)
		}
		next, exists := m[part]
		if !exists {
			return nil, fmt.Errorf("unresolved $ref %q (missing key %q)", ref, part)
		}
		cur = next
	}
	return cur, nil
}

func validateAllRefs(t *testing.T, root map[string]any, node any, loc string) {
	t.Helper()
	switch v := node.(type) {
	case map[string]any:
		if refRaw, hasRef := v["$ref"]; hasRef {
			refStr, ok := refRaw.(string)
			if !ok || strings.TrimSpace(refStr) == "" {
				t.Errorf("%s: $ref must be a non-empty string", loc)
			} else if _, err := resolveJSONPointer(root, refStr); err != nil {
				t.Errorf("%s: %v", loc, err)
			}
		}
		for k, child := range v {
			validateAllRefs(t, root, child, loc+"."+k)
		}
	case []any:
		for i, child := range v {
			validateAllRefs(t, root, child, fmt.Sprintf("%s[%d]", loc, i))
		}
	}
}

var validOpenAPI31Types = map[string]bool{
	"string": true, "number": true, "integer": true, "boolean": true, "array": true, "object": true, "null": true,
}

func validateSchemaNode(t *testing.T, root map[string]any, node any, loc string) {
	t.Helper()
	m, ok := node.(map[string]any)
	if !ok {
		t.Errorf("%s: schema must be an object, got %T", loc, node)
		return
	}
	if len(m) == 0 {
		// Empty schema `{}` is valid in OpenAPI 3.1 / JSON Schema 2020-12 (any JSON value).
		return
	}
	if _, hasRef := m["$ref"]; hasRef {
		return
	}

	if typRaw, hasType := m["type"]; hasType {
		switch tv := typRaw.(type) {
		case string:
			if !validOpenAPI31Types[tv] {
				t.Errorf("%s: invalid OpenAPI 3.1 type %q", loc, tv)
			}
			if tv == "array" {
				if items, ok := m["items"]; !ok {
					t.Errorf("%s: array schema missing 'items'", loc)
				} else {
					validateSchemaNode(t, root, items, loc+".items")
				}
			}
		case []any:
			if len(tv) == 0 {
				t.Errorf("%s: type array must not be empty", loc)
			}
			for _, elem := range tv {
				s, ok := elem.(string)
				if !ok || !validOpenAPI31Types[s] {
					t.Errorf("%s: invalid type element %v", loc, elem)
				}
			}
		default:
			t.Errorf("%s: invalid type value %T", loc, typRaw)
		}
	}

	if propsRaw, hasProps := m["properties"]; hasProps {
		props, ok := propsRaw.(map[string]any)
		if !ok {
			t.Errorf("%s.properties must be an object", loc)
		} else {
			for k, propSchema := range props {
				validateSchemaNode(t, root, propSchema, loc+".properties."+k)
			}
			if reqRaw, hasReq := m["required"]; hasReq {
				reqList, ok := reqRaw.([]any)
				if !ok {
					t.Errorf("%s.required must be an array", loc)
				} else {
					seen := make(map[string]bool)
					for _, item := range reqList {
						field, ok := item.(string)
						if !ok || field == "" {
							t.Errorf("%s.required contains non-string or empty entry %v", loc, item)
							continue
						}
						if seen[field] {
							t.Errorf("%s.required contains duplicate field %q", loc, field)
						}
						seen[field] = true
						if _, exists := props[field]; !exists {
							t.Errorf("%s.required lists %q which is not declared in properties", loc, field)
						}
					}
				}
			}
		}
	}

	if addProps, hasAdd := m["additionalProperties"]; hasAdd {
		if _, isBool := addProps.(bool); !isBool {
			validateSchemaNode(t, root, addProps, loc+".additionalProperties")
		}
	}

	for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
		if listRaw, has := m[comb]; has {
			list, ok := listRaw.([]any)
			if !ok || len(list) == 0 {
				t.Errorf("%s.%s must be a non-empty array", loc, comb)
				continue
			}
			for i, item := range list {
				validateSchemaNode(t, root, item, fmt.Sprintf("%s.%s[%d]", loc, comb, i))
			}
		}
	}

	if enumRaw, hasEnum := m["enum"]; hasEnum {
		list, ok := enumRaw.([]any)
		if !ok || len(list) == 0 {
			t.Errorf("%s.enum must be a non-empty array", loc)
		}
	}
}

func TestOpenAPISpecMatchesGinRoutes(t *testing.T) {
	specPath := filepath.Join("..", "..", "api", "openapi.yaml")
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}

	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil {
		t.Fatalf("parse %s: %v", specPath, err)
	}

	// 1. Validate OpenAPI 3.1 top-level metadata.
	version, _ := root["openapi"].(string)
	if !strings.HasPrefix(version, "3.1.") {
		t.Fatalf("expected openapi 3.1.x, got %q", version)
	}
	info, _ := root["info"].(map[string]any)
	if title, _ := info["title"].(string); strings.TrimSpace(title) == "" {
		t.Fatalf("openapi info.title must be non-empty")
	}
	if ver, _ := info["version"].(string); strings.TrimSpace(ver) == "" {
		t.Fatalf("openapi info.version must be non-empty")
	}

	// 2. Validate every $ref resolves cleanly inside the document.
	validateAllRefs(t, root, root, "$")

	// 3. Collect declared tags & securitySchemes.
	declaredTags := make(map[string]bool)
	if tagsRaw, ok := root["tags"].([]any); ok {
		for _, item := range tagsRaw {
			if tm, ok := item.(map[string]any); ok {
				if name, _ := tm["name"].(string); name != "" {
					declaredTags[name] = true
				}
			}
		}
	}
	components, _ := root["components"].(map[string]any)
	secSchemes, _ := components["securitySchemes"].(map[string]any)
	checkSecurity := func(secRaw any, loc string) {
		secList, ok := secRaw.([]any)
		if !ok {
			return
		}
		for _, item := range secList {
			reqMap, ok := item.(map[string]any)
			if !ok {
				t.Errorf("%s: security requirement must be an object", loc)
				continue
			}
			for schemeName := range reqMap {
				if _, exists := secSchemes[schemeName]; !exists {
					t.Errorf("%s: references undeclared securityScheme %q", loc, schemeName)
				}
			}
		}
	}
	checkSecurity(root["security"], "$.security")

	// 4. Validate all component schemas.
	if schemas, ok := components["schemas"].(map[string]any); ok {
		for name, schema := range schemas {
			validateSchemaNode(t, root, schema, "$.components.schemas."+name)
		}
	}

	// 5. Validate paths, operations, parameters, requestBody, and responses.
	pathsMap, ok := root["paths"].(map[string]any)
	if !ok || len(pathsMap) == 0 {
		t.Fatalf("openapi paths must be a non-empty object")
	}
	validHTTPMethods := map[string]bool{
		"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "options": true,
	}

	specRoutes := make(map[string]bool)
	seenOpIDs := make(map[string]string)

	for path, pathItemRaw := range pathsMap {
		if !strings.HasPrefix(path, "/") {
			t.Errorf("path %q must start with '/'", path)
		}
		pathItem, ok := pathItemRaw.(map[string]any)
		if !ok {
			t.Errorf("path %q must be an object", path)
			continue
		}

		// Extract template path parameters `{param}`.
		templateParams := make(map[string]bool)
		for _, m := range openAPIParamRe.FindAllStringSubmatch(path, -1) {
			templateParams[m[1]] = true
		}

		for method, opRaw := range pathItem {
			lower := strings.ToLower(strings.TrimSpace(method))
			if !validHTTPMethods[lower] {
				continue
			}
			key := fmt.Sprintf("%s %s", strings.ToUpper(lower), path)
			specRoutes[key] = true

			op, ok := opRaw.(map[string]any)
			if !ok {
				t.Errorf("%s: operation must be an object", key)
				continue
			}

			// operationId uniqueness & presence.
			opID, _ := op["operationId"].(string)
			if strings.TrimSpace(opID) == "" {
				t.Errorf("%s: missing operationId", key)
			} else if prev, dup := seenOpIDs[opID]; dup {
				t.Errorf("duplicate operationId %q on %s and %s", opID, prev, key)
			} else {
				seenOpIDs[opID] = key
			}

			if summary, _ := op["summary"].(string); strings.TrimSpace(summary) == "" {
				t.Errorf("%s: missing summary", key)
			}

			// Tags check.
			if tags, ok := op["tags"].([]any); !ok || len(tags) == 0 {
				t.Errorf("%s: missing tags", key)
			} else {
				for _, tag := range tags {
					ts, _ := tag.(string)
					if !declaredTags[ts] {
						t.Errorf("%s: uses undeclared tag %q", key, ts)
					}
				}
			}

			checkSecurity(op["security"], key+".security")

			// Path parameters parity check (merge path-level & operation-level parameters).
			declaredPathParams := make(map[string]bool)
			collectParams := func(raw any) {
				list, _ := raw.([]any)
				for idx, pRaw := range list {
					pMap, ok := pRaw.(map[string]any)
					if !ok {
						t.Errorf("%s: parameter[%d] must be an object", key, idx)
						continue
					}
					if ref, hasRef := pMap["$ref"].(string); hasRef {
						resolved, err := resolveJSONPointer(root, ref)
						if err != nil {
							continue // already reported by validateAllRefs
						}
						pMap, _ = resolved.(map[string]any)
					}
					in, _ := pMap["in"].(string)
					name, _ := pMap["name"].(string)
					if name == "" || in == "" {
						t.Errorf("%s: parameter missing name or in", key)
					}
					if in == "path" {
						declaredPathParams[name] = true
						if req, _ := pMap["required"].(bool); !req {
							t.Errorf("%s: path parameter %q must have required: true", key, name)
						}
					}
					if sch, hasSchema := pMap["schema"]; hasSchema {
						validateSchemaNode(t, root, sch, fmt.Sprintf("%s.param(%s).schema", key, name))
					}
				}
			}
			collectParams(pathItem["parameters"])
			collectParams(op["parameters"])

			for tp := range templateParams {
				if !declaredPathParams[tp] {
					t.Errorf("%s: path template parameter {%s} not declared in parameters", key, tp)
				}
			}
			for dp := range declaredPathParams {
				if !templateParams[dp] {
					t.Errorf("%s: declared path parameter %q not present in path template", key, dp)
				}
			}

			// RequestBody schemas.
			if rbRaw, hasRB := op["requestBody"]; hasRB {
				if rb, ok := rbRaw.(map[string]any); ok {
					if content, ok := rb["content"].(map[string]any); ok {
						for mt, mediaRaw := range content {
							if media, ok := mediaRaw.(map[string]any); ok {
								if sch, hasSch := media["schema"]; hasSch {
									validateSchemaNode(t, root, sch, fmt.Sprintf("%s.requestBody(%s)", key, mt))
								}
							}
						}
					}
				}
			}

			// Responses validation.
			responses, ok := op["responses"].(map[string]any)
			if !ok || len(responses) == 0 {
				t.Errorf("%s: missing responses", key)
				continue
			}
			hasSuccess := false
			hasError := false
			for code, respRaw := range responses {
				if strings.HasPrefix(code, "2") || strings.HasPrefix(code, "3") {
					hasSuccess = true
				}
				if code == "default" || strings.HasPrefix(code, "4") || strings.HasPrefix(code, "5") {
					hasError = true
				}
				respMap, ok := respRaw.(map[string]any)
				if !ok {
					t.Errorf("%s: response %q must be an object", key, code)
					continue
				}
				if ref, hasRef := respMap["$ref"].(string); hasRef {
					resolved, err := resolveJSONPointer(root, ref)
					if err != nil {
						continue
					}
					respMap, _ = resolved.(map[string]any)
				}
				if content, ok := respMap["content"].(map[string]any); ok {
					for mt, mediaRaw := range content {
						if media, ok := mediaRaw.(map[string]any); ok {
							if sch, hasSch := media["schema"]; hasSch {
								validateSchemaNode(t, root, sch, fmt.Sprintf("%s.responses[%s](%s)", key, code, mt))
							}
						}
					}
				}
			}
			if !hasSuccess {
				t.Errorf("%s: missing 2xx/3xx response", key)
			}
			if !hasError {
				t.Errorf("%s: missing default or 4xx/5xx error response", key)
			}
		}
	}

	// 6. Bidirectional route parity against Gin engine.
	cp := newTestCP(t, nil, runner.NewHub(""), nil, nil)
	ginRoutes := make(map[string]bool)
	for _, r := range cp.Engine().Routes() {
		if !isOpenAPIScopedRoute(r.Path) {
			continue
		}
		key := fmt.Sprintf("%s %s", strings.ToUpper(r.Method), ginPathToOpenAPI(r.Path))
		ginRoutes[key] = true
	}

	var missingInSpec []string
	for key := range ginRoutes {
		if !specRoutes[key] {
			missingInSpec = append(missingInSpec, key)
		}
	}
	var extraInSpec []string
	for key := range specRoutes {
		if !ginRoutes[key] {
			extraInSpec = append(extraInSpec, key)
		}
	}
	sort.Strings(missingInSpec)
	sort.Strings(extraInSpec)

	if len(missingInSpec) > 0 {
		t.Errorf("Gin routes missing from api/openapi.yaml (%d):\n  %s", len(missingInSpec), strings.Join(missingInSpec, "\n  "))
	}
	if len(extraInSpec) > 0 {
		t.Errorf("api/openapi.yaml routes not registered in Gin (%d):\n  %s", len(extraInSpec), strings.Join(extraInSpec, "\n  "))
	}

	// 7. Core C2 Go struct <-> OpenAPI component schema field parity.
	if schemas, ok := components["schemas"].(map[string]any); ok {
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "ErrorBody", reflect.TypeOf(response.ErrorBody{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "SessionView", reflect.TypeOf(api.SessionView{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "ChatMessageView", reflect.TypeOf(api.ChatMessageView{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "PendingActionView", reflect.TypeOf(api.PendingActionView{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "ActionRespondResult", reflect.TypeOf(api.ActionRespondResult{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "SessionHistoryResult", reflect.TypeOf(api.SessionHistoryResult{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "SessionStreamResult", reflect.TypeOf(api.SessionStreamResult{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "TakeoverLeaseView", reflect.TypeOf(api.TakeoverLeaseView{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "DeviceView", reflect.TypeOf(api.DeviceView{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "ChannelAdapter", reflect.TypeOf(channel.Adapter{}))
		assertOpenAPISchemaMatchesGoStruct(t, root, schemas, "RemoteTaskEngine", reflect.TypeOf(remotetask.Engine{}))
	}
}

// TestOpenAPISpecUpToDate ensures api/openapi.yaml matches the live Huma v2
// generated output byte-for-byte so Go contract changes cannot drift from the spec.
func TestOpenAPISpecUpToDate(t *testing.T) {
	specPath := filepath.Join("..", "..", "api", "openapi.yaml")

	existing, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}
	generated, err := GenerateOpenAPISpec()
	if err != nil {
		t.Fatalf("GenerateOpenAPISpec: %v", err)
	}
	if !bytes.Equal(existing, generated) {
		t.Fatalf("api/openapi.yaml is out of date with live Huma v2 routes; run `go run ./cmd/gen-openapi`")
	}
}

func collectGoJSONFields(rt reflect.Type, dst map[string]bool) {
	if rt.Kind() == reflect.Ptr {
		rt = rt.Elem()
	}
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if f.Anonymous && name == "" {
			collectGoJSONFields(f.Type, dst)
			continue
		}
		if name == "" {
			name = f.Name
		}
		dst[name] = true
	}
}

func collectOpenAPIObjectProps(root map[string]any, schema any, dst map[string]bool) {
	m, ok := schema.(map[string]any)
	if !ok {
		return
	}
	if ref, ok := m["$ref"].(string); ok {
		if resolved, err := resolveJSONPointer(root, ref); err == nil {
			collectOpenAPIObjectProps(root, resolved, dst)
		}
		return
	}
	if props, ok := m["properties"].(map[string]any); ok {
		for k := range props {
			dst[k] = true
		}
	}
	if allOf, ok := m["allOf"].([]any); ok {
		for _, sub := range allOf {
			collectOpenAPIObjectProps(root, sub, dst)
		}
	}
}

func assertOpenAPISchemaMatchesGoStruct(t *testing.T, root, schemas map[string]any, schemaName string, rt reflect.Type) {
	t.Helper()
	sch, ok := schemas[schemaName]
	if !ok {
		t.Errorf("openapi components.schemas missing %q", schemaName)
		return
	}
	goFields := make(map[string]bool)
	collectGoJSONFields(rt, goFields)
	specFields := make(map[string]bool)
	collectOpenAPIObjectProps(root, sch, specFields)

	for f := range goFields {
		if !specFields[f] {
			t.Errorf("openapi schema %s missing Go field %q", schemaName, f)
		}
	}
	for f := range specFields {
		if !goFields[f] {
			t.Errorf("openapi schema %s declares unknown field %q not in Go struct %s", schemaName, f, rt.Name())
		}
	}
}
