package sso

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// token_exchange (AuthenticateExternalIDToken) receives an id_token directly from a client, so this
// service never issued a nonce for it. The nonce must therefore not be checked on this path, even when
// the token carries some other nonce or none at all.
func TestTokenExchange_SkipsNonceCheck(t *testing.T) {
	const (
		issuer       = "https://exchange.example.com"
		clientID     = "exchange-client"
		clientSecret = "exchange-shared-secret-hs256-32b!"
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/authorize",
			"token_endpoint":         issuer + "/token",
			"jwks_uri":               issuer + "/jwks",
		})
	})
	hc := &http.Client{Transport: handlerRoundTripper{handler: mux}}
	prov := NewOIDCProvider(OIDCConfig{
		IssuerURL:    issuer,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		HTTPClient:   hc,
	})

	cases := map[string]map[string]any{
		"foreign nonce": {"nonce": "someone-elses-nonce"},
		"no nonce":      {},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			claims := map[string]any{
				"iss":                issuer,
				"aud":                clientID,
				"sub":                "exchange-user-7",
				"preferred_username": "exchange.user",
				"exp":                time.Now().Add(time.Hour).Unix(),
			}
			for k, v := range extra {
				claims[k] = v
			}
			tok := signTestHS256JWT(t, clientSecret, claims)

			id, err := prov.AuthenticateExternalIDToken(context.Background(), tok)
			if err != nil {
				t.Fatalf("token exchange must not check nonce, got error: %v", err)
			}
			if id.Subject != "exchange-user-7" || id.Issuer != issuer {
				t.Fatalf("unexpected identity: %+v", id)
			}
		})
	}
}
