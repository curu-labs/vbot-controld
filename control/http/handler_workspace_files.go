package controlhttp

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
	"github.com/curu-labs/vbot-controld/control/http/middleware"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

const (
	MaxWorkspaceUploadBytes     = 10 << 20 // 10 MiB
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

func (cp *Server) uploadFileToBotWorkspace(ctx context.Context, caller tenant.Principal, botID, fileName string, rawBytes []byte) (string, error) {
	if len(rawBytes) > MaxWorkspaceUploadBytes {
		return "", errors.New("文件大小超过 10 MB 上限")
	}
	cleanName := sanitizeUploadFileName(fileName)
	if cleanName == "" {
		return "", errors.New("文件名不合法（不能为空且不能以 . 开头）")
	}
	st := cp.Bots
	if st == nil {
		return "", bot.ErrBotNotFound
	}
	b, err := st.GetBot(ctx, caller, botID)
	if err != nil {
		return "", err
	}
	runnerID, err := cp.ResolveDefaultBotRunner(ctx, caller, b.RunnerID)
	if err != nil {
		return "", err
	}
	if runnerID == "" {
		return "", errors.New("云电脑尚未连接")
	}
	exec := cp.ResolveRunnerExecutor()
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

func (cp *Server) readDeliverableBytes(ctx context.Context, caller tenant.Principal, deliverableID string, download bool) (bot.Deliverable, []byte, string, error) {
	st := cp.Bots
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
	runnerID, err = cp.ResolveDefaultBotRunner(ctx, caller, runnerID)
	if err != nil {
		return d, nil, "", err
	}
	exec := cp.ResolveRunnerExecutor()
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

func (cp *Server) serveBotUploadHTTP(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	botID := strings.TrimSpace(c.Param("botID"))
	fileName := strings.TrimSpace(c.Query("name"))

	var rawBytes []byte
	ct := strings.ToLower(strings.TrimSpace(c.GetHeader("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxWorkspaceUploadBytes+1<<20)
		fh, err := c.FormFile("file")
		if err != nil {
			response.AbortErrorJSON(c, http.StatusBadRequest, "missing multipart file field: "+err.Error())
			return
		}
		if fileName == "" {
			fileName = strings.TrimSpace(c.PostForm("name"))
		}
		if fileName == "" {
			fileName = fh.Filename
		}
		f, err := fh.Open()
		if err != nil {
			response.AbortErrorJSON(c, http.StatusBadRequest, err.Error())
			return
		}
		defer f.Close()
		rawBytes, err = io.ReadAll(io.LimitReader(f, MaxWorkspaceUploadBytes+1))
		if err != nil {
			response.AbortErrorJSON(c, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		var err error
		rawBytes, err = io.ReadAll(io.LimitReader(c.Request.Body, MaxWorkspaceUploadBytes+1))
		if err != nil {
			response.AbortErrorJSON(c, http.StatusBadRequest, err.Error())
			return
		}
	}
	if len(rawBytes) > MaxWorkspaceUploadBytes {
		response.AbortErrorJSON(c, http.StatusRequestEntityTooLarge, "file exceeds 10 MB limit")
		return
	}
	relPath, err := cp.uploadFileToBotWorkspace(tenant.WithPrincipal(c.Request.Context(), caller), caller, botID, fileName, rawBytes)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"path": relPath, "size": len(rawBytes)})
}

func (cp *Server) handleBotUploadJSON(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p struct {
		BotID         string `json:"bot_id"`
		FileName      string `json:"file_name"`
		ContentBase64 string `json:"content_base64"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("bot_id and file_name are required"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		p.BotID = botID
	}
	if p.BotID == "" || p.FileName == "" {
		abortHTTPError(c, badRequestErr("bot_id and file_name are required"))
		return
	}
	rawBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.ContentBase64))
	if err != nil {
		abortHTTPError(c, badRequestErr("invalid content_base64"))
		return
	}
	relPath, err := cp.uploadFileToBotWorkspace(ctx, caller, p.BotID, p.FileName, rawBytes)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"path": relPath, "size": len(rawBytes)})
}

func (cp *Server) serveDeliverableContentHTTP(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	delivID := strings.TrimSpace(c.Param("id"))
	download := c.Query("download") == "1"

	d, data, ct, err := cp.readDeliverableBytes(tenant.WithPrincipal(c.Request.Context(), caller), caller, delivID, download)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, bot.ErrDeliverableInvalid) {
			status = http.StatusNotFound
		} else if strings.Contains(err.Error(), "大小上限") {
			status = http.StatusRequestEntityTooLarge
		}
		response.AbortErrorJSON(c, status, err.Error())
		return
	}
	c.Header("X-Content-Type-Options", "nosniff")
	if download || !isInlineSafeContentType(ct) {
		c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(d.TargetRef)}))
		c.Data(http.StatusOK, "application/octet-stream", data)
		return
	}
	c.Data(http.StatusOK, ct, data)
}

func (cp *Server) handleDeliverableContentJSON(c *gin.Context) {
	ctx, caller := requestContext(c)
	delivID := strings.TrimSpace(c.Param("id"))
	if delivID == "" {
		abortHTTPError(c, badRequestErr("missing deliverable_id"))
		return
	}
	d, rawBytes, ct, err := cp.readDeliverableBytes(ctx, caller, delivID, queryBool(c, "download"))
	if err != nil {
		abortDomainError(c, err)
		return
	}
	res := gin.H{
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
	c.JSON(http.StatusOK, res)
}
