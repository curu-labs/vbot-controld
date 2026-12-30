package controlhttp

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/gin-gonic/gin"
)

// ssePingInterval keeps SSE connections alive through reverse proxies and NATs.
const ssePingInterval = 18 * time.Second

func writeSSEEvent(w io.Writer, flusher http.Flusher, evt protocol.SessionEventParams) error {
	raw, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	var sb strings.Builder
	// Only persistent events carry `id: <seq>` so transient events do not advance Last-Event-ID.
	if evt.Seq > 0 && !api.Transient(evt.Kind) {
		fmt.Fprintf(&sb, "id: %d\n", evt.Seq)
	}
	fmt.Fprintf(&sb, "event: session.event\n")
	fmt.Fprintf(&sb, "data: %s\n\n", raw)
	if _, err := io.WriteString(w, sb.String()); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

func (cp *Server) serveSessionEventsSSE(c *gin.Context) {
	ctx, caller := requestContext(c)

	sessionID := strings.TrimSpace(c.Param("id"))
	if sessionID == "" {
		abortHTTPError(c, badRequestErr("missing session id"))
		return
	}
	if cp.Agent == nil {
		abortHTTPError(c, internalErr("agent runtime unavailable"))
		return
	}
	if _, err := cp.AuthorizedSession(ctx, caller, sessionID); err != nil {
		abortDomainError(c, err)
		return
	}

	events := cp.Agent.Store()
	mode := strings.ToLower(strings.TrimSpace(c.Query("mode")))
	afterSeqRaw := strings.TrimSpace(c.GetHeader("Last-Event-ID"))
	if afterSeqRaw == "" {
		afterSeqRaw = strings.TrimSpace(c.Query("after_seq"))
	}

	var afterSeq uint64
	if mode == "live" || strings.EqualFold(afterSeqRaw, "latest") {
		tail, err := events.LatestEventSeq(ctx, sessionID)
		if err != nil {
			abortHTTPError(c, internalErr(err.Error()))
			return
		}
		afterSeq = tail
	} else if afterSeqRaw != "" {
		v, err := strconv.ParseUint(afterSeqRaw, 10, 64)
		if err != nil {
			abortHTTPError(c, badRequestErr("invalid after_seq / Last-Event-ID"))
			return
		}
		afterSeq = v
	}

	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		abortHTTPError(c, internalErr("streaming unsupported"))
		return
	}

	// Subscribe BEFORE listing replay history so no event in the gap is missed.
	liveCh, unsub := events.SubscribeEvents(sessionID)
	defer unsub()

	history, err := events.ListEventsSince(ctx, sessionID, afterSeq)
	if err != nil {
		abortHTTPError(c, internalErr(err.Error()))
		return
	}

	ctx = telemetry.WithAttrs(ctx, telemetry.SessionID(sessionID))
	sseStart := time.Now()
	eventsSent := 0
	disconnectReason := "completed"
	slog.InfoContext(ctx, "sse connected", "after_seq", afterSeq)
	defer func() {
		slog.InfoContext(ctx, "sse disconnected",
			"duration_ms", time.Since(sseStart).Milliseconds(),
			"events_sent", eventsSent,
			"reason", disconnectReason,
		)
	}()

	h := c.Writer.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	c.Writer.WriteHeader(http.StatusOK)
	flusher.Flush()

	minSeq := afterSeq
	for _, evt := range history {
		if evt.Seq > minSeq {
			minSeq = evt.Seq
		}
		if err := writeSSEEvent(c.Writer, flusher, evt); err != nil {
			disconnectReason = "write_error"
			return
		}
		eventsSent++
	}

	pingTicker := time.NewTicker(ssePingInterval)
	defer pingTicker.Stop()
	drainCh := cp.StreamShutdownCh()

	for {
		select {
		case <-ctx.Done():
			disconnectReason = "client_closed"
			return
		case <-drainCh:
			disconnectReason = "server_draining"
			return
		case <-pingTicker.C:
			if _, err := io.WriteString(c.Writer, ": ping\n\n"); err != nil {
				disconnectReason = "ping_error"
				return
			}
			flusher.Flush()
		case evt, ok := <-liveCh:
			if !ok {
				disconnectReason = "channel_closed"
				return
			}
			if evt.Seq > minSeq {
				minSeq = evt.Seq
				if err := writeSSEEvent(c.Writer, flusher, evt); err != nil {
					disconnectReason = "write_error"
					return
				}
				eventsSent++
			}
		}
	}
}
