package plugins

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// VarSource resolves a template variable name to its value.
type VarSource interface {
	Lookup(name string) (value any, ok bool)
}

// mapVars adapts a map[string]any to VarSource.
type mapVars map[string]any

func (m mapVars) Lookup(name string) (any, bool) {
	v, ok := m[name]
	return v, ok
}

// SecretRef is a parsed ${secret:...} reference. It is produced by the template
// layer and resolved by the secrets layer (control/plugins/secrets.go, P2).
type SecretRef struct {
	Alias    string // connection alias from secret_bindings, or "config"
	Field    string // endpoint | secret | kind | <config key>
	IsConfig bool
}

const secretPrefix = "${secret:"

// ParseSecretRef parses the payload of a ${secret:...} token.
func ParseSecretRef(body string) (SecretRef, error) {
	parts := strings.SplitN(body, ".", 2)
	if len(parts) != 2 {
		return SecretRef{}, validationErrf("secret ref %q must be <alias>.<field>", body)
	}
	alias, field := parts[0], parts[1]
	if alias == "" || field == "" {
		return SecretRef{}, validationErrf("secret ref %q has empty alias or field", body)
	}
	return SecretRef{Alias: alias, Field: field, IsConfig: alias == "config"}, nil
}

// renderTemplate substitutes {var} and {{var|default}} in a string.
//
// Rules:
//   - {var}      value must exist, else error (declared variables only)
//   - {{var|d}}  value may be missing; d is used instead
//   - ${secret:alias.field} is NOT substituted here — it is validated and
//     passed through; resolution happens in the executor with vault access.
//   - Values are stringified; there is no expression evaluation of any kind.
func renderTemplate(tpl string, vars VarSource) (string, error) {
	var sb strings.Builder
	for i := 0; i < len(tpl); {
		c := tpl[i]
		if c == '$' && strings.HasPrefix(tpl[i:], secretPrefix) {
			end := strings.IndexByte(tpl[i:], '}')
			if end < 0 {
				return "", validationErrf("unterminated secret ref in %q", tpl)
			}
			token := tpl[i : i+end+1]
			if _, err := ParseSecretRef(strings.TrimSuffix(strings.TrimPrefix(token, secretPrefix), "}")); err != nil {
				return "", err
			}
			sb.WriteString(token) // passed through; resolved later
			i += len(token)
			continue
		}
		if c != '{' {
			sb.WriteByte(c)
			i++
			continue
		}
		// Find the matching close brace, tolerating one level of nesting for {{...}}.
		if strings.HasPrefix(tpl[i:], "{{") {
			end := strings.Index(tpl[i:], "}}")
			if end < 0 {
				return "", validationErrf("unterminated {{ in %q", tpl)
			}
			inner := tpl[i+2 : i+end]
			name, def := inner, ""
			if pipe := strings.IndexByte(inner, '|'); pipe >= 0 {
				name, def = inner[:pipe], inner[pipe+1:]
			}
			v, ok := vars.Lookup(name)
			if !ok || v == nil {
				sb.WriteString(def)
			} else {
				sb.WriteString(stringify(v))
			}
			i += end + 2
			continue
		}
		end := strings.IndexByte(tpl[i:], '}')
		if end < 0 {
			return "", validationErrf("unterminated { in %q", tpl)
		}
		name := tpl[i+1 : i+end]
		def, hasDefault := "", false
		if pipe := strings.IndexByte(name, '|'); pipe >= 0 {
			name, def, hasDefault = name[:pipe], name[pipe+1:], true
		}
		v, ok := vars.Lookup(name)
		if !ok || v == nil {
			if !hasDefault {
				return "", validationErrf("unknown or null template variable %q in %q", name, tpl)
			}
			sb.WriteString(def)
			i += end + 1
			continue
		}
		sb.WriteString(stringify(v))
		i += end + 1
	}
	return sb.String(), nil
}

// renderValue applies renderTemplate to strings and maps recursively; non-string
// scalars pass through untouched.
func renderValue(v any, vars VarSource) (any, error) {
	switch t := v.(type) {
	case string:
		return renderTemplate(t, vars)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, item := range t {
			rv, err := renderValue(item, vars)
			if err != nil {
				return nil, err
			}
			out[k] = rv
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for idx, item := range t {
			rv, err := renderValue(item, vars)
			if err != nil {
				return nil, err
			}
			out[idx] = rv
		}
		return out, nil
	default:
		return v, nil
	}
}

// stringify renders a variable value; floats with integral value drop the
// fractional part so {limit} renders "30" rather than "30.0".
func stringify(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%g", t)
	case bool:
		if t {
			return "true"
		}
		return "false"
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", v)
	}
}

// renderQuery renders the query map and url-encodes each rendered value.
func renderQuery(q map[string]string, vars VarSource) (string, error) {
	if len(q) == 0 {
		return "", nil
	}
	pairs := make([]string, 0, len(q))
	for k, v := range q {
		rv, err := renderTemplate(v, vars)
		if err != nil {
			return "", err
		}
		pairs = append(pairs, url.QueryEscape(k)+"="+url.QueryEscape(rv))
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "&"), nil
}

// RenderPreviewFields renders the declared preview field templates with the
// tool arguments. It is exported for the service layer's approval-card builder.
func RenderPreviewFields(fields map[string]string, args map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(fields))
	vars := mapVars(args)
	for k, tpl := range fields {
		v, err := renderTemplate(tpl, vars)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// renderPath renders the path template and percent-escapes each substituted
// path segment so a malicious repo name cannot inject "/" or "?" into the URL.
func renderPath(pathTpl string, vars VarSource) (string, error) {
	var sb strings.Builder
	for i := 0; i < len(pathTpl); {
		if pathTpl[i] != '{' {
			sb.WriteByte(pathTpl[i])
			i++
			continue
		}
		end := strings.IndexByte(pathTpl[i:], '}')
		if end < 0 {
			return "", validationErrf("unterminated { in path %q", pathTpl)
		}
		name := pathTpl[i+1 : i+end]
		v, ok := vars.Lookup(name)
		if !ok || v == nil {
			return "", validationErrf("unknown or null path variable %q in %q", name, pathTpl)
		}
		sb.WriteString(url.PathEscape(stringify(v)))
		i += end + 1
	}
	return sb.String(), nil
}
