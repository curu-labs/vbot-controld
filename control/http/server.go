package controlhttp

import (
	"net/http"

	"github.com/curu-labs/vbot-controld/control/service"
)

// Server wraps a `service.ControlPlane` and exposes its Gin HTTP router,
// REST v1 + SSE handlers, authentication flows, and webhooks.
type Server struct {
	*service.ControlPlane
	desktopPodCache desktopPodIPCache
}

// NewServer wraps an existing `service.ControlPlane` as an HTTP Server.
func NewServer(cp *service.ControlPlane) *Server {
	return &Server{ControlPlane: cp}
}

// Handler returns the configured Gin HTTP router as a standard `http.Handler`.
func (cp *Server) Handler() http.Handler {
	return cp.Engine()
}
