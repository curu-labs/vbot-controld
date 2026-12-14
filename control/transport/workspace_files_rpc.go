package transport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

const (
	MaxWorkspaceUploadBytes     = 10 << 20 // 10 MiB (`bot-lite` `maxUpload` parity)
	MaxDeliverablePreviewBytes  = 1 << 20  // 1 MiB inline preview cap
	MaxDeliverableDownloadBytes = 10 << 20
)

func sanitizeUploadFileName(raw string) string {
	n := path.Base(path.Clean("/" + strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))))
	if n == "/" || n == "." || n == "" || strings.HasPrefix(n, ".") {
		return ""
	}
	return n
}

func isInlineSafeContentType(ct string) bool {
	return strings.HasPrefix(ct, "text/plain") ||
		strings.HasPrefix(ct, "text/markdown") ||
		ct == "image/png" ||
		ct == "image/jpeg" ||
		ct == "image/gif" ||
		ct == "image/webp"
}

func (cp *ControlPlane) uploadFileToBotWorkspace(ctx context.Context, caller tenant.Principal, botID, fileName string, rawBytes []byte) (string, error) {
	if len(rawBytes) > MaxWorkspaceUploadBytes {
		return "", errors.New("文件大小超过 10 MB 上限")
	}
	cleanName := sanitizeUploadFileName(fileName)
	if cleanName == "" {
		return "", errors.New("文件名不合法（不能为空且不能以 . 开头）")
	}
	st := cp.ensureBotStore()
	if st == nil {
		return "", bot.ErrBotNotFound
	}
	b, err := st.GetBot(ctx, caller, botID)
	if err != nil {
		return "", err
	}
	runnerID, err := cp.resolveDefaultBotRunner(ctx, caller, b.RunnerID)
	if err != nil {
		return "", err
	}
	if runnerID == "" {
		return "", errors.New("云电脑尚未连接")
	}
	exec := cp.resolveRunnerExecutor()
	if exec == nil {
		return "", errors.New("runner hub unavailable")
	}
	relPath := "uploads/" + cleanName
	argsRaw, _ := json.Marshal(map[string]any{
		"file_path":      relPath,
		"content_base64": base64.StdEncoding.EncodeToString(rawBytes),
	})
	res, err := exec.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
		SessionID: b.SessionID,
		ToolName:  "fs.write_raw",
		Arguments: argsRaw,
		TimeoutMs: 30_000,
	}, nil)
	if err != nil {
		return "", err
	}
	if res.Status != protocol.ToolStatusOk {
		return "", errors.New(res.Output)
	}
	return relPath, nil
}

func (cp *ControlPlane) readDeliverableBytes(ctx context.Context, caller tenant.Principal, deliverableID string, download bool) (bot.Deliverable, []byte, string, error) {
	st := cp.ensureBotStore()
	if st == nil {
		return bot.Deliverable{}, nil, "", bot.ErrDeliverableInvalid
	}
	d, runnerID, err := st.GetDeliverableByID(ctx, caller, deliverableID)
	if err != nil {
		return bot.Deliverable{}, nil, "", err
	}
	if d.Kind != "file" {
		return d, nil, "", errors.New("仅文件类交付物支持内容预览或下载")
	}
	runnerID, err = cp.resolveDefaultBotRunner(ctx, caller, runnerID)
	if err != nil {
		return d, nil, "", err
	}
	exec := cp.resolveRunnerExecutor()
	if exec == nil || runnerID == "" {
		return d, nil, "", errors.New("云电脑当前不在线")
	}
	relTarget := strings.TrimPrefix(d.TargetRef, "/workspace/")
	argsRaw, _ := json.Marshal(map[string]any{"file_path": relTarget})
	res, err := exec.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
		SessionID: d.SessionID,
		ToolName:  "fs.read_raw",
		Arguments: argsRaw,
		TimeoutMs: 30_000,
	}, nil)
	if err != nil {
		return d, nil, "", err
	}
	if res.Status != protocol.ToolStatusOk {
		return d, nil, "", errors.New(res.Output)
	}
	rawBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(res.Output))
	if err != nil {
		return d, nil, "", errors.New("无法解码交付物内容")
	}
	limit := MaxDeliverablePreviewBytes
	if download {
		limit = MaxDeliverableDownloadBytes
	}
	if len(rawBytes) > limit {
		return d, nil, "", fmt.Errorf("文件超出大小上限（预览 1MB / 下载 10MB）")
	}
	ext := strings.ToLower(path.Ext(d.TargetRef))
	ct := mime.TypeByExtension(ext)
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	if ext == ".md" || ext == ".markdown" {
		ct = "text/markdown; charset=utf-8"
	}
	return d, rawBytes, ct, nil
}

func (cp *ControlPlane) serveBotUploadHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.URL.Path, "/memories") {
		cp.serveBotMemoriesHTTP(w, r)
		return
	}
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	caller, err := cp.authenticateRequest(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/bots/")
	botID := strings.Trim(strings.TrimSuffix(trimmed, "/upload"), "/")
	fileName := r.URL.Query().Get("name")
	rawBytes, err := io.ReadAll(io.LimitReader(r.Body, MaxWorkspaceUploadBytes+1))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(rawBytes) > MaxWorkspaceUploadBytes {
		http.Error(w, "file exceeds 10 MB limit", http.StatusRequestEntityTooLarge)
		return
	}
	relPath, err := cp.uploadFileToBotWorkspace(tenant.WithPrincipal(r.Context(), caller), caller, botID, fileName, rawBytes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"path": relPath, "size": len(rawBytes)})
}

func (cp *ControlPlane) serveDeliverableContentHTTP(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	caller, err := cp.authenticateRequest(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/deliverables/")
	delivID := strings.Trim(strings.TrimSuffix(trimmed, "/content"), "/")
	download := r.URL.Query().Get("download") == "1"

	d, data, ct, err := cp.readDeliverableBytes(tenant.WithPrincipal(r.Context(), caller), caller, delivID, download)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, bot.ErrDeliverableInvalid) {
			status = http.StatusNotFound
		} else if strings.Contains(err.Error(), "大小上限") {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if download || !isInlineSafeContentType(ct) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(d.TargetRef)}))
	} else {
		w.Header().Set("Content-Type", ct)
	}
	_, _ = w.Write(data)
}

func (cp *ControlPlane) handleWorkspaceFilesRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	switch method {
	case "workspace.upload_file":
		var p struct {
			BotID         string `json:"bot_id"`
			FileName      string `json:"file_name"`
			ContentBase64 string `json:"content_base64"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" || p.FileName == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "bot_id and file_name are required"}, true
		}
		rawBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.ContentBase64))
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid content_base64"}, true
		}
		relPath, err := cp.uploadFileToBotWorkspace(ctx, caller, p.BotID, p.FileName, rawBytes)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"path": relPath, "size": len(rawBytes)}, nil, true

	case "bot.deliverables.content":
		var p struct {
			DeliverableID string `json:"deliverable_id"`
			Download      bool   `json:"download"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.DeliverableID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing deliverable_id"}, true
		}
		d, rawBytes, ct, err := cp.readDeliverableBytes(ctx, caller, p.DeliverableID, p.Download)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		res := map[string]any{
			"deliverable_id": d.DeliverableID,
			"name":           d.Name,
			"content_type":   ct,
			"size":           len(rawBytes),
			"inline_safe":    isInlineSafeContentType(ct),
			"content_base64": base64.StdEncoding.EncodeToString(rawBytes),
		}
		if strings.HasPrefix(ct, "text/") {
			res["text"] = string(rawBytes)
		}
		return res, nil, true
	}
	return nil, nil, false
}
