package remotetask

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

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/telemetry"
)

type ClientConfig struct {
	Slug, Title, BaseURL                        string
	ServiceTokenHeader, ServiceUserHeader       string
	ServiceToken, WorkspacesPath                string
	WebhookURL, WebhookSecret, WebhookSigHeader string
	Authn                                       *auth.Authenticator
	HTTPClient                                  *http.Client
}

type Client struct {
	cfg        ClientConfig
	httpClient *http.Client
}

func NewClient(cfg ClientConfig) *Client {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.ServiceToken = strings.TrimSpace(cfg.ServiceToken)
	cfg.ServiceTokenHeader = firstNonEmpty(cfg.ServiceTokenHeader, DefaultServiceTokenHeader)
	cfg.WorkspacesPath = firstNonEmpty(cfg.WorkspacesPath, DefaultWorkspacesPath)
	if !strings.HasPrefix(cfg.WorkspacesPath, "/") {
		cfg.WorkspacesPath = "/" + cfg.WorkspacesPath
	}
	cfg.WebhookSigHeader = firstNonEmpty(cfg.WebhookSigHeader, DefaultWebhookSigHeader)
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 95 * time.Second, Transport: telemetry.NewHTTPTransport(nil)}
	}
	return &Client{cfg: cfg, httpClient: hc}
}

func (c *Client) Enabled() bool { return c != nil && c.cfg.BaseURL != "" }

func (c *Client) WebhookConfig() (string, string) {
	if c == nil {
		return "", ""
	}
	return c.cfg.WebhookURL, c.cfg.WebhookSecret
}

func (c *Client) doJSON(ctx context.Context, caller auth.Principal, method, apiPath string, reqBody, respOut any) error {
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
		tok, err := c.cfg.Authn.SignToken(auth.Principal{UserID: caller.UserID, ExpUnix: time.Now().Add(5 * time.Minute).Unix()})
		if err != nil {
			return fmt.Errorf("sign remote task caller token: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	default:
		return ErrAuthNotConfigured
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var env struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(rawResp, &env)
		if msg := firstNonEmpty(env.Message, env.Error); msg != "" {
			return fmt.Errorf("remote task engine (%d): %s", resp.StatusCode, msg)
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
	if u := w.EffectiveWebIDEURL(); u != "" {
		w.WebIDEURL, w.LegacyIDEURL = u, u
	}
}

func normalizeTask(t *Task) {
	if u := t.EffectiveWebIDEURL(); u != "" {
		t.WebIDEURL, t.LegacyIDEURL = u, u
	}
	if t.LastError == "" {
		t.LastError = t.ErrorText
	}
}

func (d TaskDetail) checkOwner(caller auth.Principal, id string) (TaskDetail, error) {
	normalizeTask(&d.Task)
	if d.Task.UserID != caller.UserID || d.Task.TaskID == "" || (id != "" && d.Task.TaskID != id) {
		return TaskDetail{}, errors.New("remote task engine task identity mismatch")
	}
	return d, nil
}

func hostPayload(hostURL, hostToken string) map[string]string {
	u, tok := strings.TrimRight(strings.TrimSpace(hostURL), "/"), strings.TrimSpace(hostToken)
	return map[string]string{"workspace_host_url": u, "workspace_host_token": tok, "coder_url": u, "coder_token": tok}
}

func (c *Client) ListWorkspaces(ctx context.Context, caller auth.Principal, hostURL, hostToken string) ([]Workspace, error) {
	var out ListWorkspacesResponse
	if err := c.doJSON(ctx, caller, http.MethodPost, c.cfg.WorkspacesPath, hostPayload(hostURL, hostToken), &out); err != nil {
		return nil, err
	}
	for i := range out.Workspaces {
		normalizeWorkspace(&out.Workspaces[i])
	}
	return out.Workspaces, nil
}

func (c *Client) WakeWorkspace(ctx context.Context, caller auth.Principal, hostURL, hostToken, owner, wsName string) (WakeWorkspaceResponse, error) {
	p := hostPayload(hostURL, hostToken)
	p["workspace_owner"], p["workspace_name"] = strings.TrimSpace(owner), strings.TrimSpace(wsName)
	var out WakeWorkspaceResponse
	if err := c.doJSON(ctx, caller, http.MethodPost, strings.TrimRight(c.cfg.WorkspacesPath, "/")+"/wake", p, &out); err != nil {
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
	req.LegacyWorkspaceURL = firstNonEmpty(req.LegacyWorkspaceURL, req.WorkspaceHostURL)
	req.LegacyWorkspaceToken = firstNonEmpty(req.LegacyWorkspaceToken, req.WorkspaceHostToken)
	var out TaskDetail
	if err := c.doJSON(ctx, caller, http.MethodPost, "/v1/tasks", req, &out); err != nil {
		return TaskDetail{}, err
	}
	return out.checkOwner(caller, "")
}

func (c *Client) GetTask(ctx context.Context, caller auth.Principal, taskID string) (TaskDetail, error) {
	id := strings.TrimSpace(taskID)
	var out TaskDetail
	if err := c.doJSON(ctx, caller, http.MethodGet, "/v1/tasks/"+url.PathEscape(id), nil, &out); err != nil {
		return TaskDetail{}, err
	}
	return out.checkOwner(caller, id)
}

func (c *Client) postTaskAction(ctx context.Context, caller auth.Principal, taskID, action string, body any) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, caller, http.MethodPost, "/v1/tasks/"+url.PathEscape(strings.TrimSpace(taskID))+"/"+action, body, &out)
	return out, err
}

func (c *Client) SteerTask(ctx context.Context, caller auth.Principal, taskID, prompt, priority string) (map[string]any, error) {
	return c.postTaskAction(ctx, caller, taskID, "steer", SteerTaskRequest{Prompt: prompt, Priority: priority})
}

func (c *Client) ApproveTaskGate(ctx context.Context, caller auth.Principal, taskID string, body map[string]any) (map[string]any, error) {
	return c.postTaskAction(ctx, caller, taskID, "approve", body)
}

func (c *Client) CancelTask(ctx context.Context, caller auth.Principal, taskID string) (map[string]any, error) {
	return c.postTaskAction(ctx, caller, taskID, "cancel", map[string]any{})
}
