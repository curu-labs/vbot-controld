package ecosystem

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestPublicMCPRefusesRetryAndUnverifiedCalls(t *testing.T) {
	const endpoint = "https://books.example.org/mcp"
	args := json.RawMessage(`{"id":42}`)
	for _, mode := range []string{"verify", "list-expired", "call-expired", "oversize", "redirect", "unauthorized", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			counts := map[string]int{}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var rpc struct {
					ID     int64  `json:"id"`
					Method string `json:"method"`
				}
				_ = json.NewDecoder(r.Body).Decode(&rpc)
				counts[rpc.Method]++
				if r.URL.String() != endpoint || counts[rpc.Method] > 1 {
					t.Fatal("redirect or retry")
				}
				var result any
				switch rpc.Method {
				case "initialize":
					switch mode {
					case "redirect":
						w.Header().Set("Location", "https://unexpected.test/mcp")
						w.WriteHeader(http.StatusTemporaryRedirect)
						return
					case "unauthorized":
						http.Error(w, "secret-value", http.StatusUnauthorized)
						return
					}
					w.Header().Set("Mcp-Session-Id", "anonymous")
					result = map[string]string{"protocolVersion": "2025-03-26"}
				case "notifications/initialized":
					w.WriteHeader(http.StatusAccepted)
					return
				case "tools/list":
					if mode == "list-expired" {
						http.Error(w, "secret-value", http.StatusNotFound)
						return
					}
					if mode == "oversize" {
						_, _ = w.Write([]byte(strings.Repeat("a", anonymousBodyLimit+1)))
						return
					}
					result = map[string]any{"tools": []any{}}
				case "tools/call":
					http.Error(w, "secret-value", http.StatusNotFound)
					return
				default:
					t.Fatalf("method %s", rpc.Method)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result})
			})
			client := &http.Client{Transport: memRoundTripper{handler: handler}}
			if _, err := PublicMCP(ctx, client, endpoint, "lookup", args, nil); !errors.Is(err, ErrMCPNotGranted) || len(counts) != 0 {
				t.Fatal("unverified call reached network")
			}
			verify := func(json.RawMessage) error {
				if mode == "verify" {
					return ErrMCPChanged
				}
				if mode == "canceled" {
					cancel()
				}
				return nil
			}
			_, err := PublicMCP(ctx, client, endpoint, "lookup", args, verify)
			want := ErrMCPUnavailable
			if mode == "verify" {
				want = ErrMCPChanged
			}
			if mode == "unauthorized" {
				want = ErrMCPCredentials
			}
			if mode == "canceled" {
				want = context.Canceled
			}
			if !errors.Is(err, want) || strings.Contains(err.Error(), "secret-value") {
				t.Fatalf("want %v, got %v", want, err)
			}
			if (counts["tools/call"] == 1) != (mode == "call-expired") {
				t.Fatalf("unexpected calls %+v", counts)
			}
		})
	}
}
