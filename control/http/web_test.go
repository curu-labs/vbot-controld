package controlhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/gin-gonic/gin"
)

func TestServeAdminWeb(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fsys := fstest.MapFS{
		"index.html":    {Data: []byte("<html>admin</html>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}

	r := gin.New()
	r.GET("/admin", serveAdminWeb(fsys))
	r.GET("/admin/*filepath", serveAdminWeb(fsys))

	tests := []struct {
		name            string
		path            string
		wantBody        string
		wantContentType string
		wantCache       string
	}{
		{
			name:            "根路径返回 index.html",
			path:            "/admin",
			wantBody:        "<html>admin</html>",
			wantContentType: "text/html",
			wantCache:       "no-cache",
		},
		{
			name:            "前端路由刷新回退到 index.html",
			path:            "/admin/users/42",
			wantBody:        "<html>admin</html>",
			wantContentType: "text/html",
			wantCache:       "no-cache",
		},
		{
			name:            "静态资源直接返回并长缓存",
			path:            "/admin/assets/app.js",
			wantBody:        "console.log(1)",
			wantContentType: "javascript",
			wantCache:       "public, max-age=31536000, immutable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			r.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
			}
			if !strings.Contains(w.Body.String(), tt.wantBody) {
				t.Errorf("body = %q, want contains %q", w.Body.String(), tt.wantBody)
			}
			if got := w.Header().Get("Content-Type"); !strings.Contains(got, tt.wantContentType) {
				t.Errorf("content-type = %q, want contains %q", got, tt.wantContentType)
			}
			if got := w.Header().Get("Cache-Control"); got != tt.wantCache {
				t.Errorf("cache-control = %q, want %q", got, tt.wantCache)
			}
		})
	}
}
