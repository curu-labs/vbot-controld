package service

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Strict MAJOR.MINOR.PATCH. The desktop client (api/version.ts) also tolerates a "v" prefix and
// suffixes, but the server only ships values every client parses the same way.
var clientContractRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)$`)

func parseClientContract(v string) ([3]int, error) {
	var out [3]int
	m := clientContractRe.FindStringSubmatch(v)
	if m == nil {
		return out, fmt.Errorf("%q is not MAJOR.MINOR.PATCH", v)
	}
	for i := range out {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return out, fmt.Errorf("%q: %w", v, err)
		}
		out[i] = n
	}
	return out, nil
}

// CheckClientContractBounds fails closed so a typo cannot silently disable the version gate:
// non-empty values must be MAJOR.MINOR.PATCH, and min must not exceed max when both are set.
func CheckClientContractBounds(minV, maxV string) error {
	minV, maxV = strings.TrimSpace(minV), strings.TrimSpace(maxV)
	var lo, hi [3]int
	var err error
	if minV != "" {
		if lo, err = parseClientContract(minV); err != nil {
			return fmt.Errorf("VBOT_MIN_CLIENT_CONTRACT: %w", err)
		}
	}
	if maxV != "" {
		if hi, err = parseClientContract(maxV); err != nil {
			return fmt.Errorf("VBOT_MAX_CLIENT_CONTRACT: %w", err)
		}
	}
	if minV == "" || maxV == "" {
		return nil
	}
	for i := range lo {
		if lo[i] != hi[i] {
			if lo[i] > hi[i] {
				return fmt.Errorf("min client contract %s is greater than max %s", minV, maxV)
			}
			return nil
		}
	}
	return nil
}
