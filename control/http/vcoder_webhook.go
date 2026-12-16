package controlhttp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/curu-labs/vbot-controld/control/vcoder"
	"github.com/gin-gonic/gin"
)

func (cp *Server) serveVCoderWebhook(c *gin.Context) {
	r := c.Request
	if cp.VCoderWebhookSecret() == "" || cp.Agent == nil {
		response.AbortPlainError(c, http.StatusNotFound, "404 page not found")
		return
	}
	if r.Method != http.MethodPost {
		c.Status(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, r.Body, 1<<20))
	if err != nil {
		c.Status(http.StatusRequestEntityTooLarge)
		return
	}
	mac := hmac.New(sha256.New, []byte(cp.VCoderWebhookSecret()))
	mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(signature), []byte(c.GetHeader("X-VCoder-Signature"))) {
		c.Status(http.StatusUnauthorized)
		return
	}
	var e struct {
		Event     string           `json:"event"`
		Timestamp int64            `json:"timestamp_ms"`
		Task      vcoder.CloudTask `json:"task"`
	}
	if json.Unmarshal(body, &e) != nil || (e.Event != "task.updated" && e.Event != "task.gate") || e.Event != c.GetHeader("X-VCoder-Event") || e.Task.TaskID == "" || e.Task.OrgID == "" || e.Task.UserID == "" {
		c.Status(http.StatusBadRequest)
		return
	}
	now := time.Now()
	if e.Timestamp < now.Add(-5*time.Minute).UnixMilli() || e.Timestamp > now.Add(5*time.Minute).UnixMilli() {
		c.Status(http.StatusUnauthorized)
		return
	}
	if err := cp.Agent.RefreshRemoteTask(r.Context(), service.TaskKindVCoder, e.Task.TaskID, e.Task.OrgID, e.Task.UserID); err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	c.Status(http.StatusNoContent)
}
