package http

import (
	"errors"
	nethttp "net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/gin-gonic/gin"
)

const defaultMaxBodyBytes int64 = 1 << 20 // 1 MiB

// ServerConfig configures the standalone K8s-deployed `provisionerd` Gin HTTP service.
type ServerConfig struct {
	Token        string
	Driver       model.Driver
	AccessLog    bool
	MaxBodyBytes int64
}

// Server exposes a unified `model.Driver` (`k8s` Pod/PVC or remote `docker` TCP IP:Port)
// over a Gin HTTP engine at `/api/v1/machines/:id` with uniform JSON envelope responses.
type Server struct {
	token  string
	driver model.Driver
	engine *gin.Engine
}

func init() {
	gin.SetMode(gin.ReleaseMode)
}

// NewServer constructs an authenticated `provisionerd` Gin HTTP server. Non-empty Token is mandatory.
func NewServer(cfg ServerConfig) (*Server, error) {
	tok := strings.TrimSpace(cfg.Token)
	if tok == "" {
		return nil, errors.New("provisionerd requires a non-empty auth token (PROVISIONER_TOKEN)")
	}
	if cfg.Driver == nil {
		return nil, errors.New("provisionerd requires a non-nil sandbox Driver")
	}
	bodyLimit := cfg.MaxBodyBytes
	if bodyLimit <= 0 {
		bodyLimit = defaultMaxBodyBytes
	}

	engine := gin.New()
	engine.HandleMethodNotAllowed = true
	_ = engine.SetTrustedProxies(nil)

	s := &Server{
		token:  tok,
		driver: cfg.Driver,
		engine: engine,
	}
	s.registerRoutes(engine, bodyLimit, cfg.AccessLog)

	return s, nil
}

// Engine returns the underlying `*gin.Engine` for route inspection or direct mounting.
func (s *Server) Engine() *gin.Engine {
	return s.engine
}

// Handler returns the `http.Handler` entrypoint for `http.Server` or `httptest.NewServer`.
func (s *Server) Handler() nethttp.Handler {
	return s.engine
}
