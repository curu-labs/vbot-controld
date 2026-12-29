package plugins

import (
	"fmt"
	"strings"
)

// renderBodyList maps a user-supplied array parameter into the request body
// one item at a time. This is the only list-processing primitive in the
// vocabulary: the item template may only reference fields of the current
// element, and items missing required fields are skipped (skip_invalid) or
// rejected. It is a closed enumeration of foreach, not a general loop.
func renderBodyList(bl *BodyListDecl, args map[string]any) ([]any, error) {
	raw, ok := args[bl.From]
	if !ok || raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, validationErrf("body_list.from %q must be an array parameter", bl.From)
	}
	out := make([]any, 0, len(items))
	for idx, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			if bl.SkipInvalid {
				continue
			}
			return nil, validationErrf("body_list item %d is not an object", idx)
		}
		missing := false
		for _, req := range bl.ItemRequired {
			if !itemHasField(m, req) {
				missing = true
				break
			}
		}
		if missing {
			if bl.SkipInvalid {
				continue
			}
			return nil, validationErrf("body_list item %d is missing a required field", idx)
		}
		rendered, err := renderValue(bl.Item, itemVars(m))
		if err != nil {
			return nil, fmt.Errorf("body_list item %d: %w", idx, err)
		}
		out = append(out, rendered)
	}
	return out, nil
}

// itemVars scopes template lookup to the current item's fields only.
type itemVars map[string]any

func (m itemVars) Lookup(name string) (any, bool) {
	v, ok := m[name]
	return v, ok
}

// itemHasField reports whether a required field is present and non-blank.
func itemHasField(m map[string]any, key string) bool {
	v, exists := m[key]
	if !exists || v == nil {
		return false
	}
	if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
		return false
	}
	return true
}
