package service

import (
	"strings"
	"testing"
)

func TestCheckClientContractBounds(t *testing.T) {
	cases := []struct {
		name     string
		min, max string
		wantErr  string // substring; empty means ok
	}{
		{name: "both unset"},
		{name: "min only", min: "3.2.0"},
		{name: "equal bounds", min: "3.1.0", max: "3.1.0"},
		{name: "whitespace trimmed", min: " 3.1.0 ", max: " 3.4.0 "},
		{name: "numeric not lexical", min: "3.9.0", max: "3.10.0"},
		{name: "letter O instead of zero", min: "3.O.0", wantErr: "VBOT_MIN_CLIENT_CONTRACT"},
		{name: "v prefix", min: "v3.0.0", wantErr: "VBOT_MIN_CLIENT_CONTRACT"},
		{name: "two segments", max: "3.1", wantErr: "VBOT_MAX_CLIENT_CONTRACT"},
		{name: "prerelease suffix", max: "3.1.0-beta", wantErr: "VBOT_MAX_CLIENT_CONTRACT"},
		{name: "overflow", max: "99999999999999999999.0.0", wantErr: "VBOT_MAX_CLIENT_CONTRACT"},
		{name: "min above max", min: "3.2.0", max: "3.1.9", wantErr: "greater than max"},
		{name: "max only", max: "2.9.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckClientContractBounds(tc.min, tc.max)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}
