package controlhttp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/tenant"
)

// subGapBus publishes one event right after the subscribe tail cursor is read,
// i.e. between the live-only cursor capture and the bus subscription.
type subGapBus struct {
	*cluster.MemoryEventBus
	armed atomic.Bool
	once  sync.Once
}

func (b *subGapBus) LatestSequence(ctx context.Context, sessionID string) (uint64, error) {
	seq, err := b.MemoryEventBus.LatestSequence(ctx, sessionID)
	if err == nil && b.armed.Load() {
		b.once.Do(func() { _, err = b.Publish(ctx, sessionID, "run", "text_delta", map[string]string{"text": "gap"}) })
	}
	return seq, err
}

func readSSEEvent(scanner *bufio.Scanner) (eventName string, id string, data string, ok bool) {
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if eventName != "" || data != "" {
				return eventName, id, data, true
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "id:") {
			id = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
		} else if strings.HasPrefix(line, "data:") {
			part := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if data == "" {
				data = part
			} else {
				data += "\n" + part
			}
		}
	}
	return "", "", "", false
}

func TestLiveOnlySubscriptionUsesRealCursorAndReplaysSetupGap(t *testing.T) {
	for _, gap := range []bool{false, true} {
		t.Run(map[bool]string{false: "normal", true: "concurrent_publish"}[gap], func(t *testing.T) {
			gdb, rawDB, _, err := controldb.Open(t.Context(), controldb.Config{
				DSN: fmt.Sprintf("file:subtest%d?mode=memory&cache=shared", testDBSeq.Add(1)),
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rawDB.Close() })
			bus := &subGapBus{MemoryEventBus: cluster.NewMemoryEventBus(0)}
			store, err := agent.NewStore(gdb, bus)
			if err != nil {
				t.Fatal(err)
			}

			owner := tenant.Principal{OrgID: "org", UserID: "user", ExpUnix: time.Now().Add(time.Hour).Unix()}
			ctx := tenant.WithPrincipal(context.Background(), owner)
			meta, err := store.CreateSession(ctx, agent.Session{OrgID: owner.OrgID, UserID: owner.UserID})
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if _, err = store.AppendEvent(ctx, meta.SessionID, "run", "text_delta", map[string]string{"text": "old"}); err != nil {
					t.Fatal(err)
				}
			}
			bus.armed.Store(gap)

			auth := tenant.NewAuthenticator("subscription-test")
			token, err := auth.SignToken(owner)
			if err != nil {
				t.Fatal(err)
			}
			cp := NewAuthenticatedControlPlane(agent.New(store, nil, nil, agent.Config{}), nil, nil, auth)
			srv := httptest.NewServer(cp.Handler())
			defer srv.Close()

			reqCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, srv.URL+"/api/v1/sessions/"+meta.SessionID+"/events?mode=live", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 SSE, got %d", resp.StatusCode)
			}

			scanner := bufio.NewScanner(resp.Body)
			wantSeq := uint64(2)
			if gap {
				evName, _, data, ok := readSSEEvent(scanner)
				if !ok || evName != "session.event" {
					t.Fatalf("expected gap event, got ok=%v event=%q data=%q", ok, evName, data)
				}
				var replayEvt protocol.SessionEventParams
				if err := json.Unmarshal([]byte(data), &replayEvt); err != nil {
					t.Fatal(err)
				}
				if replayEvt.Seq != 3 {
					t.Fatalf("wrong gap event seq: %+v", replayEvt)
				}
				wantSeq = 3
			}

			published, err := store.AppendEvent(ctx, meta.SessionID, "run", "text_delta", map[string]string{"text": "live"})
			if err != nil {
				t.Fatal(err)
			}
			evName, _, data, ok := readSSEEvent(scanner)
			if !ok || evName != "session.event" {
				t.Fatalf("expected live SSE event, got ok=%v event=%q", ok, evName)
			}
			var live protocol.SessionEventParams
			if err := json.Unmarshal([]byte(data), &live); err != nil {
				t.Fatal(err)
			}
			if live.Seq != published.Seq || live.Seq != wantSeq+1 {
				t.Fatalf("live=%+v, published=%+v, wantSeq=%d", live, published, wantSeq+1)
			}
		})
	}
}
