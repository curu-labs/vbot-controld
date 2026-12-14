package transport

import (
	"log"
	"net/http"
	"runtime/debug"

	"github.com/curu-labs/vbot-controld/tenant"
)

type authedHTTPHandler func(w http.ResponseWriter, r *http.Request, caller tenant.Principal)

// withRecover guards the HTTP server against panics in request handlers so a bug
// in one endpoint returns HTTP 500 instead of tearing down the connection.
func withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[controld] http panic on %s %s: %v\n%s", r.Method, r.URL.Path, rec, debug.Stack())
				writeHTTPErrorJSON(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// withCORS attaches allowlisted CORS headers and answers browser OPTIONS preflight
// requests before method-specific Go 1.26 ServeMux routing runs.
func (cp *ControlPlane) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws/runner" || r.URL.Path == "/internal/runner-rpc" {
			next.ServeHTTP(w, r)
			return
		}
		cp.setCORS(w, r)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// withAuth authenticates a bearer token and returns a plain HTTP 401 on failure.
func (cp *ControlPlane) withAuth(next authedHTTPHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, err := cp.authenticateRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		next(w, r, caller)
	}
}

// withAuthJSON authenticates a bearer token and returns a JSON HTTP 401 on failure.
func (cp *ControlPlane) withAuthJSON(next authedHTTPHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, err := cp.authenticateRequest(r)
		if err != nil {
			writeHTTPErrorJSON(w, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		next(w, r, caller)
	}
}

// withAdminJSON authenticates a bearer token and verifies an active admin principal.
func (cp *ControlPlane) withAdminJSON(next authedHTTPHandler) http.HandlerFunc {
	return cp.withAuthJSON(func(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
		local := cp.ensureLocalAuthStore()
		if local == nil {
			writeHTTPErrorJSON(w, http.StatusInternalServerError, "认证存储不可用")
			return
		}
		if local.IsUserDisabled(r.Context(), caller) || !cp.isAdminPrincipal(r.Context(), caller) {
			writeHTTPErrorJSON(w, http.StatusForbidden, "需要管理员权限")
			return
		}
		next(w, r, caller)
	})
}
