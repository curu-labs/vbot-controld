package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
)

const (
	codeOK            = "ok"
	codeNotFound      = "not_found"
	codeQuotaExceeded = "quota_exceeded"
)

type wireEnvelope[T any] struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Data      T      `json:"data"`
	RequestID string `json:"request_id"`
}

// Client implements `Driver`, `HibernatableDriver`, `StatusProvider`, and `StoragePreservingDestroyer`
// by calling the standalone `provisionerd` `/api/v1/machines/:id` HTTP endpoints using only `net/http`
// (zero server-side Gin dependency for callers such as `cmd/controld`).
type Client struct {
	baseURL    string
	authToken  string
	httpClient *http.Client
}

var (
	_ model.Driver                     = (*Client)(nil)
	_ model.HibernatableDriver         = (*Client)(nil)
	_ model.StatusProvider             = (*Client)(nil)
	_ model.StoragePreservingDestroyer = (*Client)(nil)
)

// New constructs an HTTP client to `provisionerd`.
func New(baseURL, authToken string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &Client{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		authToken:  strings.TrimSpace(authToken),
		httpClient: httpClient,
	}
}

func (c *Client) Name() string {
	return "provisionerd-http"
}

func (c *Client) machinePath(id string) string {
	return "/api/v1/machines/" + url.PathEscape(id)
}

func (c *Client) CreateSandbox(ctx context.Context, spec model.SandboxSpec) (string, error) {
	st, err := doEnvelope[model.RuntimeStatus](ctx, c, http.MethodPut, c.machinePath(spec.SandboxID), spec)
	if err != nil {
		return "", err
	}
	if st.WorkspaceDir == "" {
		st.WorkspaceDir = "/workspace"
	}
	return st.WorkspaceDir, nil
}

func (c *Client) StartSandbox(ctx context.Context, spec model.SandboxSpec) (string, error) {
	st, err := doEnvelope[model.RuntimeStatus](ctx, c, http.MethodPost, c.machinePath(spec.SandboxID)+"/start", spec)
	if errors.Is(err, model.ErrRuntimeAbsent) {
		return c.CreateSandbox(ctx, spec)
	}
	if err != nil {
		return "", err
	}
	if st.WorkspaceDir == "" {
		st.WorkspaceDir = "/workspace"
	}
	return st.WorkspaceDir, nil
}

func (c *Client) StopSandbox(ctx context.Context, sandboxID string) error {
	_, err := doEnvelope[model.RuntimeStatus](ctx, c, http.MethodPost, c.machinePath(sandboxID)+"/stop", nil)
	return err
}

func (c *Client) DestroySandbox(ctx context.Context, sandboxID string) error {
	return c.DestroySandboxWithOptions(ctx, sandboxID, true)
}

func (c *Client) DestroySandboxWithOptions(ctx context.Context, sandboxID string, purgeStorage bool) error {
	p := c.machinePath(sandboxID)
	if purgeStorage {
		p += "?purge_storage=1"
	}
	_, err := doEnvelope[model.RuntimeStatus](ctx, c, http.MethodDelete, p, nil)
	return err
}

func (c *Client) StatusSandbox(ctx context.Context, sandboxID string) (model.RuntimeStatus, error) {
	return doEnvelope[model.RuntimeStatus](ctx, c, http.MethodGet, c.machinePath(sandboxID), nil)
}

func doEnvelope[T any](ctx context.Context, c *Client, method, path string, payload any) (T, error) {
	var zero T
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return zero, err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return zero, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return zero, err
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return zero, err
	}

	var env wireEnvelope[T]
	hasEnvelope := json.Unmarshal(rawResp, &env) == nil && env.Code != ""

	if resp.StatusCode == http.StatusNotFound || (hasEnvelope && env.Code == codeNotFound) {
		return zero, model.ErrRuntimeAbsent
	}
	if resp.StatusCode == http.StatusTooManyRequests || (hasEnvelope && env.Code == codeQuotaExceeded) {
		return zero, model.ErrSandboxQuotaExceeded
	}
	if resp.StatusCode >= 300 || (hasEnvelope && env.Code != codeOK) {
		if hasEnvelope {
			return zero, fmt.Errorf("provisionerd %s %s HTTP %d (%s): %s", method, path, resp.StatusCode, env.Code, env.Message)
		}
		return zero, fmt.Errorf("provisionerd %s %s HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	if !hasEnvelope {
		return zero, fmt.Errorf("provisionerd %s %s: malformed response envelope", method, path)
	}
	return env.Data, nil
}
