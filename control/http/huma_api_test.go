package controlhttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/danielgtaylor/huma/v2"
)

func TestHumaErrorModelAndStatusMapping(t *testing.T) {
	cases := []struct {
		inStatus   int
		wantStatus int
		wantCode   string
	}{
		{http.StatusBadRequest, http.StatusBadRequest, response.CodeInvalidArgument},
		{http.StatusUnprocessableEntity, http.StatusBadRequest, response.CodeInvalidArgument},
		{http.StatusUnauthorized, http.StatusUnauthorized, response.CodeUnauthorized},
		{http.StatusForbidden, http.StatusForbidden, response.CodeForbidden},
		{http.StatusNotFound, http.StatusNotFound, response.CodeNotFound},
		{http.StatusConflict, http.StatusConflict, response.CodeConflict},
		{http.StatusTooManyRequests, http.StatusTooManyRequests, response.CodeQuotaExceeded},
		{http.StatusInternalServerError, http.StatusInternalServerError, response.CodeInternalError},
	}

	for _, tc := range cases {
		se := huma.NewError(tc.inStatus, "boom")
		if se.GetStatus() != tc.wantStatus {
			t.Errorf("NewError(%d).GetStatus() = %d, want %d", tc.inStatus, se.GetStatus(), tc.wantStatus)
		}
		raw, err := json.Marshal(se)
		if err != nil {
			t.Fatalf("marshal error: %v", err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("unmarshal error body: %v (%s)", err, string(raw))
		}
		if body["code"] != tc.wantCode {
			t.Errorf("NewError(%d) code = %v, want %q (body=%s)", tc.inStatus, body["code"], tc.wantCode, string(raw))
		}
		if body["message"] != "boom" {
			t.Errorf("NewError(%d) message = %v, want %q", tc.inStatus, body["message"], "boom")
		}
		if _, hasRFC9457 := body["detail"]; hasRFC9457 {
			t.Errorf("NewError(%d) leaked RFC 9457 detail field: %s", tc.inStatus, string(raw))
		}
		if _, hasRFC9457 := body["title"]; hasRFC9457 {
			t.Errorf("NewError(%d) leaked RFC 9457 title field: %s", tc.inStatus, string(raw))
		}
	}
}

func TestHumaValidationAndAuthReturnVBotErrorBody(t *testing.T) {
	authn := auth.NewAuthenticator("huma-test-secret-0123456789")
	cp := newTestCP(t, nil, runner.NewHub(""), nil, authn)
	cp.AdminUsers = []string{"admin_root"}
	handler := cp.Handler()

	aliceTok, err := authn.SignToken(auth.Principal{UserID: "alice", Username: "alice", ExpUnix: 4102444800})
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := authn.SignToken(auth.Principal{UserID: "admin_root", Username: "admin_root", ExpUnix: 4102444800})
	if err != nil {
		t.Fatal(err)
	}

	assertError := func(t *testing.T, method, path, tok, reqID, payload string, wantStatus int, wantCode string) {
		t.Helper()
		var bodyReader *bytes.Reader
		if payload != "" {
			bodyReader = bytes.NewReader([]byte(payload))
		} else {
			bodyReader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, bodyReader)
		if payload != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if reqID != "" {
			req.Header.Set(response.HeaderRequestID, reqID)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != wantStatus {
			t.Fatalf("%s %s status = %d, want %d (body=%s)", method, path, rec.Code, wantStatus, rec.Body.String())
		}
		ct := rec.Header().Get("Content-Type")
		if !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("%s %s Content-Type = %q, want application/json", method, path, ct)
		}
		var eb response.ErrorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &eb); err != nil {
			t.Fatalf("%s %s invalid ErrorBody JSON: %v (%s)", method, path, err, rec.Body.String())
		}
		if eb.Code != wantCode {
			t.Fatalf("%s %s ErrorBody.code = %q, want %q (body=%s)", method, path, eb.Code, wantCode, rec.Body.String())
		}
		if strings.TrimSpace(eb.Message) == "" {
			t.Fatalf("%s %s ErrorBody.message is empty", method, path)
		}
		hdrReqID := rec.Header().Get(response.HeaderRequestID)
		if eb.RequestID == "" || eb.RequestID != hdrReqID {
			t.Fatalf("%s %s ErrorBody.request_id = %q, want header %q", method, path, eb.RequestID, hdrReqID)
		}
		if reqID != "" && eb.RequestID != reqID {
			t.Fatalf("%s %s ErrorBody.request_id = %q, want %q", method, path, eb.RequestID, reqID)
		}
	}

	// 1. Missing bearer token on Huma authed route -> 401 unauthorized + request_id.
	assertError(t, http.MethodGet, "/api/v1/devices", "", "req-unauth-1", "", http.StatusUnauthorized, response.CodeUnauthorized)

	// 2. Non-admin calling Huma admin route -> 403 forbidden + request_id.
	assertError(t, http.MethodGet, "/api/v1/admin/channels", aliceTok, "req-nonadmin-1", "", http.StatusForbidden, response.CodeForbidden)

	// 3. Invalid enum on PUT /api/v1/devices/{runnerID}/grant -> Huma 422 mapped to 400 invalid_argument + request_id.
	assertError(t, http.MethodPut, "/api/v1/devices/desk/grant", aliceTok, "req-enum-1", `{"grant":"invalid_level"}`, http.StatusBadRequest, response.CodeInvalidArgument)

	// 4. Missing required query parameter on DELETE /api/v1/devices/{runnerID}/rules -> 400 invalid_argument.
	assertError(t, http.MethodDelete, "/api/v1/devices/desk/rules", aliceTok, "req-query-1", "", http.StatusBadRequest, response.CodeInvalidArgument)

	// 5. Malformed JSON on PUT /api/v1/channels/{channel} -> 400 invalid_argument.
	assertError(t, http.MethodPut, "/api/v1/channels/chatim", aliceTok, "req-json-1", `{broken`, http.StatusBadRequest, response.CodeInvalidArgument)

	// 6. Missing required body field on PUT /api/v1/admin/channels -> 400 invalid_argument.
	assertError(t, http.MethodPut, "/api/v1/admin/channels", adminTok, "req-admin-val-1", `{"channel_id":"chatim"}`, http.StatusBadRequest, response.CodeInvalidArgument)
}

func TestHumaFullOpenAPIScope(t *testing.T) {
	cp := newTestCP(t, nil, runner.NewHub(""), nil, nil)
	spec := cp.HumaOpenAPI()

	opCount := 0
	for p, item := range spec.Paths {
		if strings.HasPrefix(p, "/internal/") || strings.HasPrefix(p, "/webhooks/") {
			t.Errorf("internal/webhook route %q must not be registered in Huma OpenAPI", p)
		}
		for _, op := range []*huma.Operation{item.Get, item.Post, item.Put, item.Patch, item.Delete} {
			if op != nil {
				opCount++
			}
		}
	}
	ginCount := 0
	for _, r := range cp.Engine().Routes() {
		if isOpenAPIScopedRoute(r.Path) {
			ginCount++
		}
	}
	if opCount != ginCount {
		t.Fatalf("expected HumaOpenAPI operation count (%d) to equal OpenAPI-scoped Gin routes (%d)", opCount, ginCount)
	}
}
