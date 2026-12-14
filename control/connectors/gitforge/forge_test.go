package gitforge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
)

func TestGiteaReview(t *testing.T) {
	gitea := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token gitea_pat_123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/team/svc/pulls/19/reviews":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       501,
				"html_url": "https://git.internal/team/svc/pulls/19#issuecomment-501",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gitea.Close()

	client := NewClient(true)
	conn := ecosystem.AppConnection{
		Kind:        ecosystem.ConnKindGitea,
		EndpointURL: gitea.URL,
		AuthHeader:  "Authorization",
		AuthPrefix:  "token ",
	}

	revURL, err := client.SubmitReview(context.Background(), conn, "gitea_pat_123", CreateReviewInput{
		Repo:     "team/svc",
		PRNumber: 19,
		Event:    "COMMENT",
		Body:     "Looks solid overall.",
		Comments: []InlineReviewComment{{Path: "main.go", Line: 1, Body: "Add doc comment"}},
	})
	if err != nil || revURL == "" {
		t.Fatalf("SubmitReview failed: %v (%s)", err, revURL)
	}
}
