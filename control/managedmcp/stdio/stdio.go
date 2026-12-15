// Package stdio starts one credential-free MCP server per invocation. The
// fixed executable receives the approved program and projected snapshot on
// read-only fd 3. stdin/stdout carry only newline-delimited MCP messages.
package stdio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"time"
	"unicode/utf8"
)

const (
	WorkerArg = "--managed-mcp-worker"
	protocol  = "2025-03-26"
	maxFrame  = 3 << 20
)

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Source      string          `json:"source"`
	Version     string          `json:"version"`
}

type bootstrap struct {
	Tool Tool            `json:"tool"`
	Data json.RawMessage `json:"data"`
}

var (
	// Local resource admission only. Authorization and deployment state
	// remain in the caller's durable store.
	workers     = make(chan struct{}, 4)
	namePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)
	errWorker   = errors.New("MCP 工作进程不可用")
	errProtocol = errors.New("MCP 协议或工具定义校验失败")
)

func object(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) != 0 && raw[0] == '{' && utf8.Valid(raw) && json.Valid(raw)
}

func (b *bootstrap) valid() bool {
	t := b.Tool
	return namePattern.MatchString(t.Name) && len(t.Description) <= 4096 && utf8.ValidString(t.Description) &&
		len(t.Version) <= 128 && utf8.ValidString(t.Version) && len(t.Source) > 0 && len(t.Source) <= 16<<10 && utf8.ValidString(t.Source) &&
		len(t.InputSchema) <= 64<<10 && object(t.InputSchema) && len(b.Data) <= 1<<20 && utf8.Valid(b.Data) && json.Valid(b.Data)
}

func encoder(w io.Writer) *json.Encoder {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	return e
}
func frames(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), maxFrame)
	return s
}

// Call dispatches a single MCP tools/call after negotiating the protocol
// and matching the advertised tool against the approved definition.
func Call(ctx context.Context, tool Tool, input, data json.RawMessage) (result json.RawMessage, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case workers <- struct{}{}:
		defer func() { <-workers }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if data == nil {
		data = json.RawMessage("null")
	}
	b := bootstrap{Tool: tool, Data: data}
	if len(input)+len(data) > 1<<20 || !object(input) || !b.valid() {
		return nil, errors.New("MCP 输入、数据或工具定义无效")
	}

	exe, e := os.Executable()
	if e != nil {
		return nil, errWorker
	}
	initRead, initWrite, e := os.Pipe()
	if e != nil {
		return nil, errWorker
	}
	defer initRead.Close()
	defer initWrite.Close()
	cmd := exec.CommandContext(ctx, exe, WorkerArg)
	cmd.Dir = "/"
	cmd.Env = []string{"GOMEMLIMIT=64MiB", "GOMAXPROCS=1", "GORACE=atexit_sleep_ms=0"}
	cmd.ExtraFiles = []*os.File{initRead}
	in, e := cmd.StdinPipe()
	if e != nil {
		return nil, errWorker
	}
	defer in.Close()
	out, e := cmd.StdoutPipe()
	if e != nil {
		return nil, errWorker
	}
	defer out.Close()
	if e = cmd.Start(); e != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errWorker
	}
	// Drop our read end before writing. If startup fails, a large snapshot
	// must not block the parent on a pipe with no remaining consumer.
	_ = initRead.Close()
	defer func() {
		_ = in.Close()
		if err != nil {
			_ = cmd.Process.Kill()
		}
		waitErr := cmd.Wait()
		if ctx.Err() != nil {
			result, err = nil, ctx.Err()
		} else if waitErr != nil && err == nil {
			result, err = nil, errWorker
		}
	}()
	if encoder(initWrite).Encode(b) != nil || initWrite.Close() != nil {
		return nil, errWorker
	}
	return exchange(in, out, tool, input)
}
