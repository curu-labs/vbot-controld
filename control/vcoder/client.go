package vcoder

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
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/telemetry"
)

var (
	ErrNotConfigured     = errors.New("vcoder-cloud service endpoint is not configured (set -vcoder-cloud-url / VBOT_VCODER_CLOUD_URL)")
	ErrAuthNotConfigured = errors.New("vcoder-cloud client authentication is not configured (set VCODER_SERVICE_TOKEN or enable JWT authenticator)")
)

type CoderWorkspaceSummary struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	OwnerName       string `json:"owner_name"`
	TemplateName    string `json:"template_name,omitempty"`
	TemplateDisplay string `json:"template_display_name,omitempty"`
	Status          string `json:"status"`
	AgentStatus     string `json:"agent_status,omitempty"`
	RunnerID        string `json:"runner_id"`
	RunnerOnline    bool   `json:"runner_online"`
	CoderWebIDEURL  string `json:"coder_web_ide_url"`
	VSCodeRemoteURI string `json:"vscode_remote_uri"`
	LastUsedAt      string `json:"last_used_at,omitempty"`
}

type WakeWorkspaceResponse struct {
	Workspace      CoderWorkspaceSummary `json:"workspace"`
	WokeFromSleep  bool                  `json:"woke_from_sleep"`
	PairingCommand string                `json:"pairing_command,omitempty"`
}

type DispatchTaskRequest struct {
	WebhookURL     string `json:"webhook_url,omitempty"`
	WebhookSecret  string `json:"webhook_secret,omitempty"`
	WorkspaceOwner string `json:"workspace_owner,omitempty"`
	WorkspaceName  string `json:"workspace_name"`
	CoderURL       string `json:"coder_url,omitempty"`
	CoderToken     string `json:"coder_token,omitempty"`
	RepoPath       string `json:"repo_path"`
	BaseBranch     string `json:"base_branch,omitempty"`
	Title          string `json:"title,omitempty"`
	Prompt         string `json:"prompt"`
	Model          string `json:"model,omitempty"`
	LLMProvider    string `json:"llm_provider,omitempty"`
	LLMBaseURL     string `json:"llm_base_url,omitempty"`
	LLMAPIKey      string `json:"llm_api_key,omitempty"`
	ForgeKind      string `json:"forge_kind,omitempty"`
	ForgeURL       string `json:"forge_url,omitempty"`
	ForgeToken     string `json:"forge_token,omitempty"`
	ForgeRepo      string `json:"forge_repo,omitempty"`
	// ForgeMCPURL / ForgeMCPToken 是提 PR 要调的 forge-mcp 地址和服务令牌：地址来自 hub 插件声明的
	// tool_service_url，令牌来自 controld 自身的配置。vcoder-cloud 自己不配置 forge-mcp。
	ForgeMCPURL   string `json:"forge_mcp_url,omitempty"`
	ForgeMCPToken string `json:"forge_mcp_token,omitempty"`
}

type CloudTask struct {
	TaskID          string `json:"task_id"`
	UserID          string `json:"user_id"`
	SessionID       string `json:"session_id"`
	WorkspaceOwner  string `json:"workspace_owner"`
	WorkspaceName   string `json:"workspace_name"`
	RunnerID        string `json:"runner_id"`
	RepoPath        string `json:"repo_path"`
	BaseBranch      string `json:"base_branch"`
	WorktreeSlug    string `json:"worktree_slug"`
	WorktreePath    string `json:"worktree_path"`
	BranchName      string `json:"branch_name"`
	Title           string `json:"title"`
	Prompt          string `json:"prompt"`
	Status          string `json:"status"`
	CoderWebIDEURL  string `json:"coder_web_ide_url,omitempty"`
	VSCodeRemoteURI string `json:"vscode_remote_uri,omitempty"`
	PRURL           string `json:"pr_url,omitempty"`
	Summary         string `json:"summary,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	CreatedAtMs     int64  `json:"created_at_ms"`
	UpdatedAtMs     int64  `json:"updated_at_ms"`
}

type PendingGate struct {
	GateID          string          `json:"gate_id"`
	GateKind        string          `json:"gate_kind"`
	ToolName        string          `json:"tool_name"`
	Reason          string          `json:"reason,omitempty"`
	Tainted         bool            `json:"tainted,omitempty"`
	Arguments       json.RawMessage `json:"arguments,omitempty"`
	OutboundPreview json.RawMessage `json:"outbound_preview,omitempty"`
	CreatedAtMs     int64           `json:"created_at_ms"`
}

type TaskDetail struct {
	Task        CloudTask    `json:"task"`
	PendingGate *PendingGate `json:"pending_gate,omitempty"`
}

type ClientConfig struct {
	BaseURL         string
	ServiceToken    string
	TrustedCoderURL string
	AllowPrivate    bool
	Authn           *auth.Authenticator
	HTTPClient      *http.Client
}

// Client bridges VBot's Office Control Plane (`controld`) to `vcoder-cloudd`
// (and supports direct Coder `/api/v2` workspace inspection when `vcoder-cloudd` URL is unset).
type Client struct {
	baseURL         string
	serviceToken    string
	trustedCoderURL string
	allowPrivate    bool
	authn           *auth.Authenticator
	hc              *http.Client
	safeCoderHC     *http.Client
}

func NewClient(cfg ClientConfig) *Client {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout:   95 * time.Second,
			Transport: telemetry.NewHTTPTransport(nil),
		}
	}
	safeHC := cfg.HTTPClient
	if safeHC == nil {
		safeHC = ssrf.NewSafeHTTPClient(25*time.Second, cfg.AllowPrivate)
	}
	return &Client{
		baseURL:         strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		serviceToken:    strings.TrimSpace(cfg.ServiceToken),
		trustedCoderURL: strings.TrimRight(strings.TrimSpace(cfg.TrustedCoderURL), "/"),
		allowPrivate:    cfg.AllowPrivate,
		authn:           cfg.Authn,
		hc:              hc,
		safeCoderHC:     safeHC,
	}
}

func (c *Client) Enabled() bool {
	return c != nil && c.baseURL != ""
}

func (c *Client) doServiceJSON(ctx context.Context, caller auth.Principal, method, apiPath string, reqBody any, out any) error {
	if !c.Enabled() {
		return ErrNotConfigured
	}
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+apiPath, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case c.serviceToken != "":
		req.Header.Set("X-VCoder-Service-Token", c.serviceToken)
		req.Header.Set("X-VCoder-User-Id", caller.UserID)
	case c.authn != nil && c.authn.Enabled():
		tok, terr := c.authn.SignToken(auth.Principal{
			UserID:  caller.UserID,
			ExpUnix: time.Now().Add(5 * time.Minute).Unix(),
		})
		if terr != nil {
			return fmt.Errorf("sign vcoder-cloud caller token: %w", terr)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	default:
		return ErrAuthNotConfigured
	}

	startTime := time.Now()
	resp, err := c.hc.Do(req)
	if err != nil {
		slog.WarnContext(ctx, "vcoder-cloud request failed",
			"method", method,
			"path", apiPath,
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		slog.WarnContext(ctx, "vcoder-cloud returned error status",
			"method", method,
			"path", apiPath,
			"status", resp.StatusCode,
			"duration_ms", time.Since(startTime).Milliseconds(),
		)
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBytes, &errObj) == nil && errObj.Error != "" {
			return fmt.Errorf("vcoder-cloud (%d): %s", resp.StatusCode, errObj.Error)
		}
		return fmt.Errorf("vcoder-cloud %s %s failed (%d): %s", method, apiPath, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode vcoder-cloud response: %w", err)
		}
	}
	return nil
}

func buildIDELinks(baseURL, owner, wsName string) (string, string) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" || owner == "" || wsName == "" {
		return "", ""
	}
	web := fmt.Sprintf("%s/@%s/%s/apps/code-server", base, url.PathEscape(owner), url.PathEscape(wsName))
	q := url.Values{}
	q.Set("owner", owner)
	q.Set("workspace", wsName)
	q.Set("url", base)
	return web, "vscode://coder.coder-remote/open?" + q.Encode()
}

func (c *Client) directCoderClient(coderURL string) (*http.Client, string, error) {
	base := strings.TrimRight(strings.TrimSpace(coderURL), "/")
	if base == "" {
		base = c.trustedCoderURL
	}
	if base == "" {
		return nil, "", errors.New("missing Coder server endpoint URL")
	}
	if c.trustedCoderURL != "" && strings.EqualFold(base, c.trustedCoderURL) {
		return c.hc, base, nil
	}
	if !c.allowPrivate {
		if _, err := ssrf.ValidateExternalEndpoint(base, false); err != nil {
			return nil, "", err
		}
	}
	return c.safeCoderHC, base, nil
}

func (c *Client) ListCoderWorkspaces(ctx context.Context, caller auth.Principal, coderURL, coderToken string) ([]CoderWorkspaceSummary, error) {
	if c.Enabled() {
		var res struct {
			Workspaces []CoderWorkspaceSummary `json:"workspaces"`
		}
		if err := c.doServiceJSON(ctx, caller, http.MethodPost, "/v1/coder/workspaces", map[string]string{
			"coder_url":   coderURL,
			"coder_token": coderToken,
		}, &res); err != nil {
			return nil, err
		}
		return res.Workspaces, nil
	}

	// Direct Coder `/api/v2/workspaces?q=owner:me` fallback when `vcoder-cloudd` is not yet attached
	hc, base, err := c.directCoderClient(coderURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v2/workspaces?q=owner:me", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Coder-Session-Token", strings.TrimSpace(coderToken))
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("coder api (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var payload struct {
		Workspaces []struct {
			ID                  string `json:"id"`
			Name                string `json:"name"`
			OwnerName           string `json:"owner_name"`
			TemplateName        string `json:"template_name"`
			TemplateDisplayName string `json:"template_display_name"`
			LastUsedAt          string `json:"last_used_at"`
			LatestBuild         struct {
				Status string `json:"status"`
			} `json:"latest_build"`
		} `json:"workspaces"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	out := make([]CoderWorkspaceSummary, 0, len(payload.Workspaces))
	for _, rw := range payload.Workspaces {
		web, vsc := buildIDELinks(base, rw.OwnerName, rw.Name)
		out = append(out, CoderWorkspaceSummary{
			ID:              rw.ID,
			Name:            rw.Name,
			OwnerName:       rw.OwnerName,
			TemplateName:    rw.TemplateName,
			TemplateDisplay: rw.TemplateDisplayName,
			Status:          strings.ToLower(strings.TrimSpace(rw.LatestBuild.Status)),
			RunnerID:        "coder:" + rw.OwnerName + ":" + rw.Name,
			CoderWebIDEURL:  web,
			VSCodeRemoteURI: vsc,
			LastUsedAt:      rw.LastUsedAt,
		})
	}
	return out, nil
}

func (c *Client) WakeCoderWorkspace(ctx context.Context, caller auth.Principal, coderURL, coderToken, owner, wsName string) (WakeWorkspaceResponse, error) {
	var out WakeWorkspaceResponse
	if err := c.doServiceJSON(ctx, caller, http.MethodPost, "/v1/coder/workspaces/wake", map[string]string{
		"coder_url":       coderURL,
		"coder_token":     coderToken,
		"workspace_owner": owner,
		"workspace_name":  wsName,
	}, &out); err != nil {
		return WakeWorkspaceResponse{}, err
	}
	return out, nil
}

func (d TaskDetail) checkOwner(caller auth.Principal, id string) (TaskDetail, error) {
	t := d.Task
	if t.UserID != caller.UserID || t.TaskID == "" || (id != "" && t.TaskID != id) {
		return TaskDetail{}, errors.New("vcoder-cloud task identity mismatch")
	}
	return d, nil
}

func (c *Client) DispatchTask(ctx context.Context, caller auth.Principal, req DispatchTaskRequest) (TaskDetail, error) {
	var out TaskDetail
	if err := c.doServiceJSON(ctx, caller, http.MethodPost, "/v1/tasks", req, &out); err != nil {
		return TaskDetail{}, err
	}
	return out.checkOwner(caller, "")
}

func (c *Client) ListTasks(ctx context.Context, caller auth.Principal) ([]CloudTask, error) {
	if !c.Enabled() {
		return []CloudTask{}, nil
	}
	var out struct {
		Tasks []CloudTask `json:"tasks"`
	}
	if err := c.doServiceJSON(ctx, caller, http.MethodGet, "/v1/tasks", nil, &out); err != nil {
		return nil, err
	}
	return out.Tasks, nil
}

func (c *Client) GetTask(ctx context.Context, caller auth.Principal, taskID string) (TaskDetail, error) {
	var out TaskDetail
	if err := c.doServiceJSON(ctx, caller, http.MethodGet, "/v1/tasks/"+url.PathEscape(strings.TrimSpace(taskID)), nil, &out); err != nil {
		return TaskDetail{}, err
	}
	return out.checkOwner(caller, strings.TrimSpace(taskID))
}

func (c *Client) SteerTask(ctx context.Context, caller auth.Principal, taskID, prompt, priority string) (map[string]any, error) {
	var out map[string]any
	if err := c.doServiceJSON(ctx, caller, http.MethodPost, "/v1/tasks/"+url.PathEscape(strings.TrimSpace(taskID))+"/steer", map[string]string{
		"prompt":   prompt,
		"priority": priority,
	}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) ApproveTaskGate(ctx context.Context, caller auth.Principal, taskID string, body map[string]any) (map[string]any, error) {
	var out map[string]any
	if err := c.doServiceJSON(ctx, caller, http.MethodPost, "/v1/tasks/"+url.PathEscape(strings.TrimSpace(taskID))+"/approve", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) CancelTask(ctx context.Context, caller auth.Principal, taskID string) (map[string]any, error) {
	var out map[string]any
	if err := c.doServiceJSON(ctx, caller, http.MethodPost, "/v1/tasks/"+url.PathEscape(strings.TrimSpace(taskID))+"/cancel", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return out, nil
}
