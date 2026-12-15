package stdio

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"unicode/utf8"

	"github.com/curu-labs/vbot-controld/control/managedmcp/script"
)

// Worker is the child entry point. fd 3 is inherited only for bootstrap;
// close it before compiling source or handling protocol messages.
func Worker() error {
	file := os.NewFile(3, "managed-mcp-bootstrap")
	if file == nil {
		return errWorker
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxFrame+1))
	_ = file.Close()
	var b bootstrap
	if err != nil || len(raw) > maxFrame || !utf8.Valid(raw) || json.Unmarshal(raw, &b) != nil || !b.valid() {
		return errWorker
	}
	return serve(os.Stdin, os.Stdout, b)
}

type request struct {
	RPC    string          `json:"jsonrpc"`
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
type reply struct {
	RPC    string          `json:"jsonrpc"`
	ID     json.RawMessage `json:"id"`
	Result any             `json:"result,omitempty"`
	Error  *rpcError       `json:"error,omitempty"`
}

func validID(id json.RawMessage) bool {
	if len(id) == 0 || len(id) > 256 {
		return false
	}
	if id[0] == '"' {
		return true
	}
	_, err := strconv.ParseInt(string(id), 10, 64)
	return err == nil
}

func serve(in io.Reader, out io.Writer, b bootstrap) error {
	p, err := script.Compile(b.Tool.Source)
	if err != nil {
		return err
	}
	t := b.Tool
	r, w := frames(in), encoder(out)
	negotiated, ready := false, false
	for r.Scan() {
		var req request
		res := reply{RPC: "2.0"}
		switch {
		case !utf8.Valid(r.Bytes()) || !json.Valid(r.Bytes()):
			res.Error = &rpcError{-32700, "Parse error"}
		case json.Unmarshal(r.Bytes(), &req) != nil || req.RPC != "2.0" || req.Method == "":
			res.Error = &rpcError{-32600, "Invalid Request"}
		case len(req.ID) == 0:
			// Notifications never have a response.
			if negotiated && req.Method == "notifications/initialized" && (len(req.Params) == 0 || object(req.Params)) {
				ready = true
			}
			continue
		case !validID(req.ID):
			res.Error = &rpcError{-32600, "Invalid Request"}
		default:
			res.ID = req.ID
			switch {
			case req.Method == "ping":
				res.Result = struct{}{}
			case req.Method == "initialize" && !negotiated:
				var init struct {
					Version string `json:"protocolVersion"`
				}
				if json.Unmarshal(req.Params, &init) != nil || init.Version == "" {
					res.Error = &rpcError{-32602, "Invalid initialize parameters"}
					break
				}
				hello := initialized{Version: protocol, Server: server(t)}
				hello.Capabilities.Tools = &struct{}{}
				res.Result = hello
				negotiated = true
			case !ready:
				res.Error = &rpcError{-32600, "Initialization required"}
			case req.Method == "tools/list":
				if len(req.Params) != 0 && !object(req.Params) {
					res.Error = &rpcError{-32602, "Invalid parameters"}
					break
				}
				res.Result = listing{Tools: []descriptor{{t.Name, t.Description, t.InputSchema}}}
			case req.Method == "tools/call":
				var a callParams
				if json.Unmarshal(req.Params, &a) != nil || a.Name != t.Name || !object(a.Arguments) {
					res.Error = &rpcError{-32602, "Invalid tool or arguments"}
					break
				}
				value, runErr := p.Run(context.Background(), a.Arguments, b.Data)
				text := string(value)
				if runErr != nil {
					text = runErr.Error()
				}
				res.Result = callResult{Content: []content{{"text", text}}, IsError: runErr != nil}
			default:
				res.Error = &rpcError{-32601, "Method not found"}
			}
		}
		if w.Encode(res) != nil {
			return errWorker
		}
	}
	if r.Err() != nil {
		return errProtocol
	}
	return nil
}
