// Package agentrpc embeds the agent-rpc contract files: the runner operation
// catalogue (tools/*.json) and the golden wire frames both sides must accept.
package agentrpc

import "embed"

//go:embed tools/*.json
var ToolsFS embed.FS

//go:embed golden_vectors.json
var GoldenVectors []byte
