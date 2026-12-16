package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const MaxSnapshotBytes = 24 << 10

type ActionArgs struct {
	URL    string   `json:"url,omitempty"`
	Ref    string   `json:"ref,omitempty"`
	Text   string   `json:"text,omitempty"`
	Submit bool     `json:"submit,omitempty"`
	Key    string   `json:"key,omitempty"`
	Name   string   `json:"name,omitempty"`
	Action string   `json:"action,omitempty"` // browser_tabs: list | select | new | close
	Index  int      `json:"index,omitempty"`  // browser_tabs: 1-based tab index
	Paths  []string `json:"paths,omitempty"`  // browser_upload: workspace-confined file paths
}

type ActionResult struct {
	Title          string `json:"title,omitempty"`
	CurrentURL     string `json:"current_url,omitempty"`
	Snapshot       string `json:"snapshot,omitempty"`
	ScreenshotPath string `json:"screenshot_path,omitempty"`
	GateHint       string `json:"gate_hint,omitempty"`
}

// Controller drives a headless or Xvnc-attached Chromium instance over raw Chrome DevTools Protocol (CDP)
// without heavy Playwright/Selenium dependencies.
// When encountering login screens or human-verification challenges, it NEVER attempts to solve or bypass
// them — instead surfacing `GateHint` so the Bot calls `request_takeover` for human completion.
type Controller struct {
	cdpBaseURL   string // e.g. http://127.0.0.1:9222
	workspaceDir string
	httpClient   *http.Client

	mu             sync.Mutex
	activeTargetID string
	refURLs        map[string]string // e1 -> selector/expr per latest snapshot
}

func NewController(cdpBaseURL, workspaceDir string) *Controller {
	if cdpBaseURL == "" {
		cdpBaseURL = "http://127.0.0.1:9222"
	}
	return &Controller{
		cdpBaseURL:   strings.TrimRight(cdpBaseURL, "/"),
		workspaceDir: workspaceDir,
		httpClient:   &http.Client{Timeout: 15 * time.Second},
		refURLs:      make(map[string]string),
	}
}

func (c *Controller) Execute(ctx context.Context, op string, args ActionArgs) (ActionResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if op == "browser_tabs" {
		return c.executeTabs(ctx, args)
	}

	wsURL, err := c.resolvePageWSURL(ctx)
	if err != nil {
		slog.WarnContext(ctx, "sandbox cdp resolve page failed", "op", op, "cdp_url", c.cdpBaseURL, "error", err)
		return ActionResult{}, fmt.Errorf("connect chromium CDP (%s): %w", c.cdpBaseURL, err)
	}
	conn, _, err := websocket.DefaultDialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		slog.WarnContext(ctx, "sandbox cdp dial websocket failed", "op", op, "error", err)
		return ActionResult{}, fmt.Errorf("dial CDP target websocket: %w", err)
	}
	defer conn.Close()

	sess := &cdpConn{conn: conn}
	_ = sess.call(ctx, "Page.enable", nil, nil)
	_ = sess.call(ctx, "Runtime.enable", nil, nil)

	switch op {
	case "browser_open":
		u := strings.TrimSpace(args.URL)
		if u == "" {
			return ActionResult{}, errors.New("url is required")
		}
		lowerU := strings.ToLower(u)
		if strings.HasPrefix(lowerU, "file:") || strings.HasPrefix(lowerU, "javascript:") || strings.HasPrefix(lowerU, "chrome:") || strings.HasPrefix(lowerU, "data:") {
			return ActionResult{}, fmt.Errorf("blocked unsafe browser scheme in %q", u)
		}
		if !strings.Contains(u, "://") && !strings.HasPrefix(lowerU, "about:") {
			u = "https://" + u
			lowerU = strings.ToLower(u)
		}
		if !strings.HasPrefix(lowerU, "about:") {
			allowPriv := os.Getenv("VBOT_BROWSER_ALLOW_PRIVATE") == "1"
			if _, verr := ValidateBrowserEndpoint(u, allowPriv); verr != nil {
				return ActionResult{}, fmt.Errorf("blocked unsafe browser url: %w", verr)
			}
		}
		var nav struct {
			ErrorText string `json:"errorText"`
		}
		if err := sess.call(ctx, "Page.navigate", map[string]any{"url": u}, &nav); err != nil {
			return ActionResult{}, err
		}
		if nav.ErrorText != "" {
			return ActionResult{}, fmt.Errorf("navigation failed: %s", nav.ErrorText)
		}
		time.Sleep(450 * time.Millisecond)
		return c.captureSnapshot(ctx, sess)

	case "browser_snapshot":
		return c.captureSnapshot(ctx, sess)

	case "browser_click":
		if strings.TrimSpace(args.Ref) == "" {
			return ActionResult{}, errors.New("ref (e.g. e1) is required")
		}
		js := fmt.Sprintf(`(() => {
			const el = document.querySelector('[data-vbot-ref=%q]');
			if (!el) return 'not_found';
			el.scrollIntoView({block:'center'});
			el.click();
			return 'ok';
		})()`, args.Ref)
		out, err := sess.evalString(ctx, js)
		if err != nil {
			return ActionResult{}, err
		}
		if out == "not_found" {
			return ActionResult{}, fmt.Errorf("element ref %q not found on current page; take a fresh browser_snapshot", args.Ref)
		}
		time.Sleep(300 * time.Millisecond)
		return c.captureSnapshot(ctx, sess)

	case "browser_type":
		if strings.TrimSpace(args.Ref) == "" {
			return ActionResult{}, errors.New("ref (e.g. e1) is required")
		}
		textJSON, _ := json.Marshal(args.Text)
		js := fmt.Sprintf(`(() => {
			const el = document.querySelector('[data-vbot-ref=%q]');
			if (!el) return 'not_found';
			el.focus();
			if ('value' in el) {
				el.value = %s;
				el.dispatchEvent(new Event('input', {bubbles: true}));
				el.dispatchEvent(new Event('change', {bubbles: true}));
			} else if (el.isContentEditable) {
				el.textContent = %s;
			}
			return 'ok';
		})()`, args.Ref, string(textJSON), string(textJSON))
		out, err := sess.evalString(ctx, js)
		if err != nil {
			return ActionResult{}, err
		}
		if out == "not_found" {
			return ActionResult{}, fmt.Errorf("input ref %q not found; take a fresh browser_snapshot", args.Ref)
		}
		if args.Submit {
			_ = sess.call(ctx, "Input.dispatchKeyEvent", map[string]any{"type": "keyDown", "key": "Enter", "code": "Enter"}, nil)
			_ = sess.call(ctx, "Input.dispatchKeyEvent", map[string]any{"type": "keyUp", "key": "Enter", "code": "Enter"}, nil)
			time.Sleep(300 * time.Millisecond)
		}
		return c.captureSnapshot(ctx, sess)

	case "browser_press":
		k := strings.TrimSpace(args.Key)
		if k == "" {
			return ActionResult{}, errors.New("key is required")
		}
		_ = sess.call(ctx, "Input.dispatchKeyEvent", map[string]any{"type": "keyDown", "key": k}, nil)
		_ = sess.call(ctx, "Input.dispatchKeyEvent", map[string]any{"type": "keyUp", "key": k}, nil)
		time.Sleep(200 * time.Millisecond)
		return c.captureSnapshot(ctx, sess)

	case "browser_screenshot":
		var shot struct {
			Data string `json:"data"`
		}
		if err := sess.call(ctx, "Page.captureScreenshot", map[string]any{"format": "png"}, &shot); err != nil {
			return ActionResult{}, err
		}
		pngBytes, err := base64.StdEncoding.DecodeString(shot.Data)
		if err != nil {
			return ActionResult{}, err
		}
		name := strings.TrimSpace(args.Name)
		if name == "" {
			name = "shot-" + time.Now().Format("20060102-150405")
		}
		rel := filepath.Join("screenshots", filepath.Base(name)+".png")
		full := filepath.Join(c.workspaceDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return ActionResult{}, err
		}
		if err := os.WriteFile(full, pngBytes, 0o644); err != nil {
			return ActionResult{}, err
		}
		return ActionResult{ScreenshotPath: rel, Snapshot: "Saved screenshot to " + rel}, nil

	case "browser_upload":
		return c.executeUpload(ctx, sess, args)

	default:
		return ActionResult{}, fmt.Errorf("unsupported browser tool %q", op)
	}
}

type cdpPageTarget struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	Title                string `json:"title"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

func (c *Controller) listPageTargets(ctx context.Context) ([]cdpPageTarget, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cdpBaseURL+"/json/list", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var all []cdpPageTarget
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&all); err != nil {
		return nil, err
	}
	out := make([]cdpPageTarget, 0, len(all))
	for _, t := range all {
		if t.Type == "page" && t.WebSocketDebuggerURL != "" {
			out = append(out, t)
		}
	}
	return out, nil
}

func (c *Controller) executeTabs(ctx context.Context, args ActionArgs) (ActionResult, error) {
	act := strings.ToLower(strings.TrimSpace(args.Action))
	if act == "" {
		act = "list"
	}
	switch act {
	case "list":
		pages, err := c.listPageTargets(ctx)
		if err != nil {
			return ActionResult{}, err
		}
		var sb strings.Builder
		sb.WriteString("Open Browser Tabs:\n")
		for i, p := range pages {
			mark := " "
			if p.ID == c.activeTargetID || (c.activeTargetID == "" && i == 0) {
				mark = "*"
			}
			fmt.Fprintf(&sb, "%s [%d] %s (%s)\n", mark, i+1, p.Title, p.URL)
		}
		return ActionResult{Snapshot: sb.String()}, nil

	case "new":
		targetURL := strings.TrimSpace(args.URL)
		if targetURL == "" {
			targetURL = "about:blank"
		} else if !strings.Contains(targetURL, "://") && !strings.HasPrefix(targetURL, "about:") {
			targetURL = "https://" + targetURL
		}
		newReq, err := http.NewRequestWithContext(ctx, http.MethodPut, c.cdpBaseURL+"/json/new?"+targetURL, nil)
		if err != nil {
			return ActionResult{}, err
		}
		resp, err := c.httpClient.Do(newReq)
		if err != nil {
			return ActionResult{}, err
		}
		defer resp.Body.Close()
		var created cdpPageTarget
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&created)
		if created.ID != "" {
			c.activeTargetID = created.ID
		}
		return ActionResult{
			Title:      created.Title,
			CurrentURL: created.URL,
			Snapshot:   fmt.Sprintf("Opened new tab (%s)", targetURL),
		}, nil

	case "select":
		pages, err := c.listPageTargets(ctx)
		if err != nil {
			return ActionResult{}, err
		}
		if args.Index < 1 || args.Index > len(pages) {
			return ActionResult{}, fmt.Errorf("tab index %d out of range (1..%d)", args.Index, len(pages))
		}
		chosen := pages[args.Index-1]
		c.activeTargetID = chosen.ID
		actReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.cdpBaseURL+"/json/activate/"+chosen.ID, nil)
		if resp, err := c.httpClient.Do(actReq); err == nil {
			resp.Body.Close()
		}
		return ActionResult{
			Title:      chosen.Title,
			CurrentURL: chosen.URL,
			Snapshot:   fmt.Sprintf("Switched to tab [%d] %s (%s)", args.Index, chosen.Title, chosen.URL),
		}, nil

	case "close":
		pages, err := c.listPageTargets(ctx)
		if err != nil {
			return ActionResult{}, err
		}
		idx := args.Index
		if idx == 0 {
			idx = 1
		}
		if idx < 1 || idx > len(pages) {
			return ActionResult{}, fmt.Errorf("tab index %d out of range (1..%d)", idx, len(pages))
		}
		chosen := pages[idx-1]
		closeReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.cdpBaseURL+"/json/close/"+chosen.ID, nil)
		if resp, err := c.httpClient.Do(closeReq); err == nil {
			resp.Body.Close()
		}
		if c.activeTargetID == chosen.ID {
			c.activeTargetID = ""
		}
		return ActionResult{Snapshot: fmt.Sprintf("Closed tab [%d] %s", idx, chosen.URL)}, nil

	default:
		return ActionResult{}, fmt.Errorf("unsupported browser_tabs action %q", act)
	}
}

func (c *Controller) resolveConfinedUploadFiles(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, errors.New("paths is required for browser_upload")
	}
	wsRoot := filepath.Clean(c.workspaceDir)
	if wsRoot == "" || wsRoot == "." {
		wsRoot = "/workspace"
	}
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		clean := strings.TrimSpace(raw)
		if clean == "" {
			return nil, errors.New("empty upload path")
		}
		abs := clean
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(wsRoot, abs)
		}
		abs = filepath.Clean(abs)
		if abs == wsRoot || !strings.HasPrefix(abs, wsRoot+string(filepath.Separator)) {
			return nil, fmt.Errorf("upload file %q must reside inside workspace %s", raw, wsRoot)
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, fmt.Errorf("upload file not readable %q: %w", raw, err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("cannot upload directory %q", raw)
		}
		out = append(out, abs)
	}
	return out, nil
}

func (c *Controller) executeUpload(ctx context.Context, sess *cdpConn, args ActionArgs) (ActionResult, error) {
	if strings.TrimSpace(args.Ref) == "" {
		return ActionResult{}, errors.New("ref (e.g. e1) is required for browser_upload")
	}
	files, err := c.resolveConfinedUploadFiles(args.Paths)
	if err != nil {
		return ActionResult{}, err
	}
	_ = sess.call(ctx, "DOM.enable", nil, nil)

	var doc struct {
		Root struct {
			NodeID int64 `json:"nodeId"`
		} `json:"root"`
	}
	if err := sess.call(ctx, "DOM.getDocument", map[string]any{"depth": 1}, &doc); err != nil {
		return ActionResult{}, err
	}
	selector := fmt.Sprintf(`[data-vbot-ref=%q]`, args.Ref)
	var qRes struct {
		NodeID int64 `json:"nodeId"`
	}
	if err := sess.call(ctx, "DOM.querySelector", map[string]any{
		"nodeId":   doc.Root.NodeID,
		"selector": selector,
	}, &qRes); err != nil || qRes.NodeID == 0 {
		return ActionResult{}, fmt.Errorf("upload element ref %q not found; take a fresh browser_snapshot", args.Ref)
	}

	// Try direct `DOM.setFileInputFiles` on target node (or nested `input[type=file]`),
	// and also arm `Page.setInterceptFileChooserDialog` fallback (`bot-lite` parity).
	targetNode := qRes.NodeID
	var nested struct {
		NodeID int64 `json:"nodeId"`
	}
	if sess.call(ctx, "DOM.querySelector", map[string]any{
		"nodeId":   qRes.NodeID,
		"selector": `input[type="file"]`,
	}, &nested) == nil && nested.NodeID != 0 {
		targetNode = nested.NodeID
	}

	if err := sess.call(ctx, "DOM.setFileInputFiles", map[string]any{
		"nodeId": targetNode,
		"files":  files,
	}, nil); err != nil {
		_ = sess.call(ctx, "Page.setInterceptFileChooserDialog", map[string]any{"enabled": true}, nil)
		defer func() {
			_ = sess.call(ctx, "Page.setInterceptFileChooserDialog", map[string]any{"enabled": false}, nil)
		}()
		clickJS := fmt.Sprintf(`(() => {
			const el = document.querySelector('[data-vbot-ref=%q]');
			if (!el) return 'not_found';
			el.click();
			return 'ok';
		})()`, args.Ref)
		_, _ = sess.evalString(ctx, clickJS)
	}
	time.Sleep(250 * time.Millisecond)
	return c.captureSnapshot(ctx, sess)
}

func (c *Controller) resolvePageWSURL(ctx context.Context) (string, error) {
	targets, err := c.listPageTargets(ctx)
	if err != nil {
		return "", err
	}
	if c.activeTargetID != "" {
		for _, t := range targets {
			if t.ID == c.activeTargetID {
				return t.WebSocketDebuggerURL, nil
			}
		}
	}
	if len(targets) > 0 {
		c.activeTargetID = targets[0].ID
		return targets[0].WebSocketDebuggerURL, nil
	}
	// Create a blank tab if none exists
	newReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, c.cdpBaseURL+"/json/new?about:blank", nil)
	newResp, err := c.httpClient.Do(newReq)
	if err != nil {
		return "", errors.New("no active browser page target found")
	}
	defer newResp.Body.Close()
	var created cdpPageTarget
	_ = json.NewDecoder(io.LimitReader(newResp.Body, 64<<10)).Decode(&created)
	if created.WebSocketDebuggerURL == "" {
		return "", errors.New("failed to open new browser page target")
	}
	c.activeTargetID = created.ID
	return created.WebSocketDebuggerURL, nil
}

func (c *Controller) captureSnapshot(ctx context.Context, sess *cdpConn) (ActionResult, error) {
	const snapJS = `(() => {
		const hasChallenge = Boolean(
			document.querySelector('iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare.com"], .g-recaptcha, .cf-turnstile, .h-captcha')
		);
		const interactive = Array.from(document.querySelectorAll('a[href], button, input, textarea, select, [role="button"], [role="link"]'));
		const lines = [];
		let idx = 0;
		for (const el of interactive) {
			if (idx >= 120) break;
			idx++;
			const ref = 'e' + idx;
			el.setAttribute('data-vbot-ref', ref);
			const tag = el.tagName.toLowerCase();
			const label = (el.getAttribute('aria-label') || el.innerText || el.getAttribute('placeholder') || el.getAttribute('name') || '').trim().replace(/\s+/g, ' ').slice(0, 80);
			lines.push('[' + ref + '] ' + tag + (label ? ' "' + label + '"' : ''));
		}
		const bodyText = (document.body ? document.body.innerText : '').trim().slice(0, 4000);
		return JSON.stringify({
			title: document.title || '',
			url: location.href || '',
			has_challenge: hasChallenge,
			elements: lines.join('\n'),
			text: bodyText
		});
	})()`

	raw, err := sess.evalString(ctx, snapJS)
	if err != nil {
		return ActionResult{}, err
	}
	var parsed struct {
		Title        string `json:"title"`
		URL          string `json:"url"`
		HasChallenge bool   `json:"has_challenge"`
		Elements     string `json:"elements"`
		Text         string `json:"text"`
	}
	_ = json.Unmarshal([]byte(raw), &parsed)

	var sb strings.Builder
	fmt.Fprintf(&sb, "Page: %s\nURL: %s\n", parsed.Title, parsed.URL)
	var gateHint string
	if parsed.HasChallenge {
		gateHint = "HUMAN_VERIFICATION_DETECTED: Do NOT attempt to bypass or solve this challenge. Call request_takeover(reason, url) immediately so the user can complete it in the visible desktop window."
		fmt.Fprintf(&sb, "\n⚠️ %s\n", gateHint)
	}
	if parsed.Elements != "" {
		fmt.Fprintf(&sb, "\nInteractive Elements:\n%s\n", parsed.Elements)
	}
	if parsed.Text != "" {
		fmt.Fprintf(&sb, "\nVisible Text Excerpt:\n%s\n", parsed.Text)
	}
	snapText := sb.String()
	if len(snapText) > MaxSnapshotBytes {
		snapText = snapText[:MaxSnapshotBytes] + "\n... [snapshot truncated]"
	}
	return ActionResult{
		Title:      parsed.Title,
		CurrentURL: parsed.URL,
		Snapshot:   snapText,
		GateHint:   gateHint,
	}, nil
}

type cdpConn struct {
	conn   *websocket.Conn
	nextID atomic.Int64
}

func (c *cdpConn) call(ctx context.Context, method string, params any, out any) error {
	id := c.nextID.Add(1)
	dl := time.Now().Add(15 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok {
		dl = ctxDL
	}
	_ = c.conn.SetReadDeadline(dl)
	_ = c.conn.SetWriteDeadline(dl)
	if err := c.conn.WriteJSON(map[string]any{
		"id":     id,
		"method": method,
		"params": params,
	}); err != nil {
		return err
	}
	for {
		var msg struct {
			ID     int64           `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := c.conn.ReadJSON(&msg); err != nil {
			return err
		}
		if msg.ID != id {
			continue
		}
		if msg.Error != nil {
			return fmt.Errorf("cdp %s error (%d): %s", method, msg.Error.Code, msg.Error.Message)
		}
		if out != nil && len(msg.Result) > 0 {
			return json.Unmarshal(msg.Result, out)
		}
		return nil
	}
}

func (c *cdpConn) evalString(ctx context.Context, expression string) (string, error) {
	var res struct {
		Result struct {
			Type  string `json:"type"`
			Value any    `json:"value"`
		} `json:"result"`
	}
	if err := c.call(ctx, "Runtime.evaluate", map[string]any{
		"expression":    expression,
		"returnByValue": true,
	}, &res); err != nil {
		return "", err
	}
	if s, ok := res.Result.Value.(string); ok {
		return s, nil
	}
	raw, _ := json.Marshal(res.Result.Value)
	return string(raw), nil
}
