package plugins

import (
	"strconv"
	"strings"
)

// jsonPathGet evaluates a restricted JSONPath subset against a decoded JSON value.
//
// Supported syntax only:
//
//	$              the root
//	.key           object member access (also .key with - or _ in name)
//	["key"]        object member access with quoted key
//	[*]            all array elements (returns []any; non-arrays yield empty)
//	[n]            array index
//
// Filter expressions, wildcards on objects, recursive descent and slices are
// deliberately NOT supported: the path language must stay auditable.
func jsonPathGet(root any, path string) (any, error) {
	if path == "" {
		return nil, validationErrf("empty JSONPath")
	}
	if path == "$" {
		return root, nil
	}
	if !strings.HasPrefix(path, "$") {
		return nil, validationErrf("JSONPath %q must start with $", path)
	}

	segments, err := tokenizeJSONPath(path)
	if err != nil {
		return nil, err
	}
	cur := root
	for _, seg := range segments {
		switch seg.kind {
		case segKey:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, validationErrf("JSONPath %q: expected object at %q", path, seg.key)
			}
			v, exists := m[seg.key]
			if !exists {
				return nil, nil
			}
			cur = v
		case segIndex:
			arr, ok := cur.([]any)
			if !ok {
				return nil, validationErrf("JSONPath %q: expected array at index %d", path, seg.index)
			}
			if seg.index < 0 || seg.index >= len(arr) {
				return nil, nil
			}
			cur = arr[seg.index]
		case segWildcard:
			arr, ok := cur.([]any)
			if !ok {
				// A wildcard over a non-array yields an empty list; callers treat
				// this as "no items" rather than a hard error so response_map can
				// degrade gracefully on platforms that omit the array.
				return []any{}, nil
			}
			return arr, nil
		default:
			return nil, validationErrf("JSONPath %q: unsupported segment", path)
		}
	}
	return cur, nil
}

// jsonPathGetAll returns the list matched by a path ending in [*]; it is a
// thin wrapper that keeps call sites readable in response_map.
func jsonPathGetAll(root any, path string) ([]any, error) {
	v, err := jsonPathGet(root, path)
	if err != nil {
		return nil, err
	}
	switch t := v.(type) {
	case nil:
		return nil, nil
	case []any:
		return t, nil
	default:
		return []any{t}, nil
	}
}

type pathSegmentKind int

const (
	segKey pathSegmentKind = iota
	segIndex
	segWildcard
)

type pathSegment struct {
	kind  pathSegmentKind
	key   string
	index int
}

func tokenizeJSONPath(path string) ([]pathSegment, error) {
	rest := path[1:] // drop "$"
	var segs []pathSegment
	for len(rest) > 0 {
		switch rest[0] {
		case '.':
			rest = rest[1:]
			if len(rest) == 0 {
				return nil, validationErrf("JSONPath %q: trailing dot", path)
			}
			// .key — consume until the next '.' or '['
			i := 0
			for i < len(rest) && rest[i] != '.' && rest[i] != '[' {
				i++
			}
			key := rest[:i]
			if key == "" {
				return nil, validationErrf("JSONPath %q: empty key", path)
			}
			segs = append(segs, pathSegment{kind: segKey, key: key})
			rest = rest[i:]
		case '[':
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				return nil, validationErrf("JSONPath %q: missing ]", path)
			}
			inner := rest[1:end]
			rest = rest[end+1:]
			switch {
			case inner == "*":
				segs = append(segs, pathSegment{kind: segWildcard})
			case len(inner) >= 2 && (inner[0] == '"' || inner[0] == '\'') && inner[len(inner)-1] == inner[0]:
				segs = append(segs, pathSegment{kind: segKey, key: inner[1 : len(inner)-1]})
			default:
				idx, err := strconv.Atoi(inner)
				if err != nil {
					return nil, validationErrf("JSONPath %q: bad index %q", path, inner)
				}
				segs = append(segs, pathSegment{kind: segIndex, index: idx})
			}
		default:
			return nil, validationErrf("JSONPath %q: unexpected character %q", path, string(rest[0]))
		}
	}
	return segs, nil
}
