package tunnel

import (
	"io"
	"time"

	"github.com/hashicorp/yamux"
)

// YamuxConfig returns the shared yamux configuration for desktop reverse tunnels.
// KeepAlive keeps connections alive through intermediate L7 proxies and detects dead peers.
func YamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.ConnectionWriteTimeout = 10 * time.Second
	cfg.LogOutput = io.Discard
	return cfg
}
