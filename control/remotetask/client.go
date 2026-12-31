package remotetask

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/telemetry"
)

// ClientConfig configures a remote task engine HTTP client.
type ClientConfig struct {
	Slug               string
	Title              string
	BaseURL            string
	ServiceTokenHeader string
	ServiceUserHeader  string
	ServiceToken       string
	WorkspacesPath     string
	WebhookURL         string
	WebhookSecret      string
	WebhookSigHeader   string
	Authn              *auth.Authenticator
	HTTPClient         *http.Client
}

// Client speaks the VBot Remote Task Engine HTTP SPI.
type Client struct {
	cfg        ClientConfig
	httpClient *http.Client
}

func NewClient(cfg ClientConfig) *Client {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.ServiceToken = strings.TrimSpace(cfg.ServiceToken)
	if strings.TrimSpace(cfg.ServiceTokenHeader) == "" {
		cfg.ServiceTokenHeader = DefaultServiceTokenHeader
	}
	if strings.TrimSpace(cfg.WorkspacesPath) == "" {
		cfg.WorkspacesPath = DefaultWorkspacesPath
	}
	if !strings.HasPrefix(cfg.WorkspacesPath, "/") {
		cfg.WorkspacesPath = "/" + cfg.WorkspacesPath
	}
	if strings.TrimSpace(cfg.WebhookSigHeader) == "" {
		cfg.WebhookSigHeader = DefaultWebhookSigHeader
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout:   95 * time.Second,
			Transport: telemetry.NewHTTPTransport(nil),
		}
	}
	return &Client{cfg: cfg, httpClient: hc}
}

func (c *Client) Enabled() bool {
	return c != nil && c.cfg.BaseURL != ""
}

func (c *Client) WebhookConfig() (webhookURL, webhookSecret string) {
	if c == nil {
		return "", ""
	}
	return c.cfg.WebhookURL, c.cfg.WebhookSecret
}

func (c *Client) doJSON(ctx context.Context, caller auth.Principal, method, apiPath string, reqBody any, respOut any) error {
	if !c.Enabled() {
		return ErrNotConfigured
	}
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+apiPath, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case c.cfg.ServiceToken != "":
		req.Header.Set(c.cfg.ServiceTokenHeader, c.cfg.ServiceToken)
		if !strings.EqualFold(c.cfg.ServiceTokenHeader, DefaultServiceTokenHeader) {
			req.Header.Set(DefaultServiceTokenHeader, c.cfg.ServiceToken)
		}
		req.Header.Set("X-VBot-User-Id", caller.UserID)
		if hdr := strings.TrimSpace(c.cfg.ServiceUserHeader); hdr != "" {
			req.Header.Set(hdr, caller.UserID)
		} else if prefix, ok := strings.CutSuffix(c.cfg.ServiceTokenHeader, "-Service-Token"); ok && prefix != "" {
			req.Header.Set(prefix+"-User-Id", caller.UserID)
		}
	case c.cfg.Authn != nil && c.cfg.Authn.Enabled():
		tok, terr := c.cfg.Authn.SignToken(auth.Principal{
			UserID:  caller.UserID,
			ExpUnix: time.Now().Add(5 * time.Minute).Unix(),
		})
		if terr != nil {
			return fmt.Errorf("sign remote task caller token: %w", terr)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	default:
		return ErrAuthNotConfigured
	}

	startTime := time.Now()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		slog.WarnContext(ctx, "remote task engine request failed",
			"engine", c.cfg.Slug,
			"method", method,
			"path", apiPath,
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return err
	}
	defer resp.Body.Close()

	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		slog.WarnContext(ctx, "remote task engine returned error status",
			"engine", c.cfg.Slug,
			"method", method,
			"path", apiPath,
			"status", resp.StatusCode,
			"duration_ms", time.Since(startTime).Milliseconds(),
		)
		var errBody struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(rawResp, &errBody) == nil {
			if strings.TrimSpace(errBody.Message) != "" {
				return fmt.Errorf("remote task engine (%d): %s", resp.StatusCode, strings.TrimSpace(errBody.Message))
			}
			if strings.TrimSpace(errBody.Error) != "" {
				return fmt.Errorf("remote task engine (%d): %s", resp.StatusCode, strings.TrimSpace(errBody.Error))
			}
		}
		return fmt.Errorf("remote task engine %s %s failed (%d): %s", method, apiPath, resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	if respOut != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, respOut); err != nil {
			return fmt.Errorf("decode remote task engine response: %w", err)
		}
	}
	return nil
}

func normalizeWorkspace(w *Workspace) {
	if w.WebIDEURL == "" && w.LegacyIDEURL != "" {
		w.WebIDEURL = w.LegacyIDEURL
	}
	if w.LegacyIDEURL == "" && w.WebIDEURL != "" {
		w.LegacyIDEURL = w.WebIDEURL
	}
}

func normalizeTask(t *Task) {
	if t.WebIDEURL == "" && t.LegacyIDEURL != "" {
		t.WebIDEURL = t.LegacyIDEURL
	}
	if t.LegacyIDEURL == "" && t.WebIDEURL != "" {
		t.LegacyIDEURL = t.WebIDEURL
	}
	if t.LastError == "" && t.ErrorText != "" {
		t.LastError = t.ErrorText
	}
}

func (d TaskDetail) checkOwner(caller auth.Principal, id string) (TaskDetail, error) {
	normalizeTask(&d.Task)
	t := d.Task
	if t.UserID != caller.UserID || t.TaskID == "" || (id != "" && t.TaskID != id) {
		return TaskDetail{}, errors.New("remote task engine task identity mismatch")
	}
	return d, nil
}

func (c *Client) ListWorkspaces(ctx context.Context, caller auth.Principal, hostURL, hostToken string) ([]Workspace, error) {
	cleanURL := strings.TrimRight(strings.TrimSpace(hostURL), "/")
	cleanTok := strings.TrimSpace(hostToken)
	payload := map[string]string{
		"workspace_host_url":   cleanURL,
		"workspace_host_token": cleanTok,
		"coder_url":            cleanURL,
		"coder_token":          cleanTok,
	}
	var out ListWorkspacesResponse
	if err := c.doJSON(ctx, caller, http.MethodPost, c.cfg.WorkspacesPath, payload, &out); err != nil {
		return nil, err
	}
	for i := range out.Workspaces {
		normalizeWorkspace(&out.Workspaces[i])
	}
	return out.Workspaces, nil
}

func (c *Client) WakeWorkspace(ctx context.Context, caller auth.Principal, hostURL, hostToken, owner, wsName string) (WakeWorkspaceResponse, error) {
	cleanURL := strings.TrimRight(strings.TrimSpace(hostURL), "/")
	cleanTok := strings.TrimSpace(hostToken)
	payload := map[string]string{
		"workspace_host_url":   cleanURL,
		"workspace_host_token": cleanTok,
		"coder_url":            cleanURL,
		"coder_token":          cleanTok,
		"workspace_owner":      strings.TrimSpace(owner),
		"workspace_name":       strings.TrimSpace(wsName),
	}
	var out WakeWorkspaceResponse
	wakePath := strings.TrimRight(c.cfg.WorkspacesPath, "/") + "/wake"
	if err := c.doJSON(ctx, caller, http.MethodPost, wakePath, payload, &out); err != nil {
		return WakeWorkspaceResponse{}, err
	}
	normalizeWorkspace(&out.Workspace)
	return out, nil
}

func (c *Client) ListTasks(ctx context.Context, caller auth.Principal) ([]Task, error) {
	if !c.Enabled() {
		return []Task{}, nil
	}
	var out struct {
		Tasks []Task `json:"tasks"`
	}
	if err := c.doJSON(ctx, caller, http.MethodGet, "/v1/tasks", nil, &out); err != nil {
		return nil, err
	}
	for i := range out.Tasks {
		normalizeTask(&out.Tasks[i])
	}
	return out.Tasks, nil
}

func (c *Client) DispatchTask(ctx context.Context, caller auth.Principal, req DispatchTaskRequest) (TaskDetail, error) {
	if req.LegacyWorkspaceURL == "" {
		req.LegacyWorkspaceURL = req.WorkspaceHostURL
	}
	if req.LegacyWorkspaceToken == "" {
		req.LegacyWorkspaceToken = req.WorkspaceHostToken
	}
	var out TaskDetail
	if err := c.doJSON(ctx, caller, http.MethodPost, "/v1/tasks", req, &out); err != nil {
		return TaskDetail{}, err
	}
	return out.checkOwner(caller, "")
}

func (c *Client) GetTask(ctx context.Context, caller auth.Principal, taskID string) (TaskDetail, error) {
	var out TaskDetail
	id := strings.TrimSpace(taskID)
	if err := c.doJSON(ctx, caller, http.MethodGet, "/v1/tasks/"+url.PathEscape(id), nil, &out); err != nil {
		return TaskDetail{}, err
	}
	return out.checkOwner(caller, id)
}

func (c *Client) SteerTask(ctx context.Context, caller auth.Principal, taskID, prompt, priority string) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, caller, http.MethodPost, "/v1/tasks/"+url.PathEscape(strings.TrimSpace(taskID))+"/steer", SteerTaskRequest{
		Prompt:   prompt,
		Priority: priority,
	}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) ApproveTaskGate(ctx context.Context, caller auth.Principal, taskID string, body map[string]any) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, caller, http.MethodPost, "/v1/tasks/"+url.PathEscape(strings.TrimSpace(taskID))+"/approve", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) CancelTask(ctx context.Context, caller auth.Principal, taskID string) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, caller, http.MethodPost, "/v1/tasks/"+url.PathEscape(strings.TrimSpace(taskID))+"/cancel", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return out, nil
}
