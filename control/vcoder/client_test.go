package vcoder

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/tenant"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r)
}

func TestClientFailsClosedWithoutServiceTokenOrJWTAuth(t *testing.T) {
	called := false
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			called = true
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"tasks":[]}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	cli := NewClient(ClientConfig{
		BaseURL:    "http://vcoder-cloudd.internal:8788",
		Authn:      tenant.NewAuthenticator(""), // disabled authenticator
		HTTPClient: hc,
	})

	_, err := cli.ListTasks(context.Background(), tenant.Principal{OrgID: "org_acme", UserID: "alice"})
	if !errors.Is(err, ErrAuthNotConfigured) {
		t.Fatalf("expected ErrAuthNotConfigured when neither serviceToken nor JWT authn is enabled, got %v", err)
	}
	if called {
		t.Fatal("client must fail closed before sending any HTTP request with plaintext org:user")
	}
}

func TestClientUsesServiceTokenOrSignedJWT(t *testing.T) {
	var gotReq *http.Request
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotReq = r
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"tasks":[]}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	caller := tenant.Principal{OrgID: "org_acme", UserID: "alice"}

	// 1. Service token mode
	svcCli := NewClient(ClientConfig{
		BaseURL:      "http://vcoder-cloudd.internal:8788",
		ServiceToken: strings.Repeat("s", 32),
		HTTPClient:   hc,
	})
	if _, err := svcCli.ListTasks(context.Background(), caller); err != nil {
		t.Fatalf("ListTasks(serviceToken): %v", err)
	}
	if gotReq.Header.Get("X-VCoder-Service-Token") != strings.Repeat("s", 32) ||
		gotReq.Header.Get("X-VCoder-Org-Id") != "org_acme" ||
		gotReq.Header.Get("X-VCoder-User-Id") != "alice" ||
		gotReq.Header.Get("Authorization") != "" {
		t.Fatalf("unexpected service-token headers: %+v", gotReq.Header)
	}

	// 2. Signed JWT mode
	authn := tenant.NewAuthenticator(strings.Repeat("j", 32))
	jwtCli := NewClient(ClientConfig{
		BaseURL:    "http://vcoder-cloudd.internal:8788",
		Authn:      authn,
		HTTPClient: hc,
	})
	if _, err := jwtCli.ListTasks(context.Background(), caller); err != nil {
		t.Fatalf("ListTasks(jwt): %v", err)
	}
	authz := gotReq.Header.Get("Authorization")
	if !strings.HasPrefix(authz, "Bearer ") || authz == "Bearer org_acme:alice" {
		t.Fatalf("expected signed Bearer JWT, got %q", authz)
	}
	prin, err := authn.VerifyBearer(authz)
	if err != nil || prin.OrgID != caller.OrgID || prin.UserID != caller.UserID {
		t.Fatalf("signed bearer JWT did not verify: prin=%+v err=%v", prin, err)
	}
}
