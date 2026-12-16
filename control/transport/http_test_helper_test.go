package transport

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
)

// apiResponse captures an HTTP response from the real Gin router in unit tests.
type apiResponse struct {
	Status int
	Body   []byte
	Err    *response.ErrorBody
}

func (r apiResponse) OK() bool {
	return r.Status >= 200 && r.Status < 300
}

func (r apiResponse) Decode(t *testing.T, out any) {
	t.Helper()
	if !r.OK() {
		t.Fatalf("expected 2xx response, got status=%d body=%s", r.Status, string(r.Body))
	}
	if out == nil {
		return
	}
	if err := json.Unmarshal(r.Body, out); err != nil {
		t.Fatalf("decode response JSON (%s): %v", string(r.Body), err)
	}
}

func (r apiResponse) ErrMsg() string {
	if r.Err != nil && r.Err.Message != "" {
		return r.Err.Message
	}
	return strings.TrimSpace(string(r.Body))
}

func (r apiResponse) ErrCode() string {
	if r.Err != nil {
		return r.Err.Code
	}
	return ""
}

// doAPI executes an HTTP request against h with optional Bearer token and JSON body.
func doAPI(t *testing.T, h http.Handler, token, method, path string, body any) apiResponse {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	raw := bytes.TrimSpace(rec.Body.Bytes())
	res := apiResponse{Status: rec.Code, Body: raw}
	if !res.OK() {
		var eb response.ErrorBody
		if json.Unmarshal(raw, &eb) == nil && (eb.Code != "" || eb.Message != "") {
			res.Err = &eb
		}
	}
	return res
}

// doAPIAs executes an HTTP request against cp.Handler() authenticated as caller.
func (cp *ControlPlane) doAPIAs(t *testing.T, caller tenant.Principal, method, path string, body any) apiResponse {
	t.Helper()
	prevVerify := cp.verifyBearer
	cp.verifyBearer = func(token string) (tenant.Principal, error) {
		if token == "Bearer __test_principal__" {
			return caller, nil
		}
		if prevVerify != nil {
			return prevVerify(token)
		}
		if cp.Authn != nil {
			return cp.Authn.VerifyBearer(token)
		}
		return tenant.Principal{}, tenant.ErrUnauthorized
	}
	defer func() { cp.verifyBearer = prevVerify }()
	return doAPI(t, cp.Handler(), "__test_principal__", method, path, body)
}
