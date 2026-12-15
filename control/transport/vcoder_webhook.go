package transport

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/control/vcoder"
	"github.com/gin-gonic/gin"
)

// ConfigureVCoderWebhook is called before serving. Both empty means poll only.
func (cp *ControlPlane) ConfigureVCoderWebhook(endpoint, secret string) error {
	endpoint, secret = strings.TrimSpace(endpoint), strings.TrimSpace(secret)
	if endpoint != "" || secret != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "/webhooks/vcoder" || u.RawQuery != "" || u.Fragment != "" || len(secret) < 32 || secret == cp.VCoderServiceToken {
			return errors.New("configure VBOT_VCODER_WEBHOOK_URL with absolute /webhooks/vcoder URL and separate VBOT_VCODER_WEBHOOK_SECRET of at least 32 bytes")
		}
	}
	cp.vcoderWebhookURL, cp.vcoderWebhookSecret = endpoint, secret
	return nil
}

func (cp *ControlPlane) serveVCoderWebhook(c *gin.Context) {
	r := c.Request
	if cp.vcoderWebhookSecret == "" || cp.Agent == nil {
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
	mac := hmac.New(sha256.New, []byte(cp.vcoderWebhookSecret))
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
	if err := cp.Agent.RefreshRemoteTask(r.Context(), taskKindVCoder, e.Task.TaskID, e.Task.OrgID, e.Task.UserID); err != nil {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	c.Status(http.StatusNoContent)
}
