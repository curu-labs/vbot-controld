package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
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
			ln, stop := startInprocServer(t, http.HandlerFunc(cp.serveClientWS))
			defer stop()
			conn := dialInprocWS(t, ln, "/ws/client", token)
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))

			if err = conn.WriteJSON(map[string]any{"jsonrpc": "2.0", "id": "sub", "method": "session.subscribe", "params": map[string]any{"session_id": meta.SessionID, "after_seq": uint64(9007199254740991)}}); err != nil {
				t.Fatal(err)
			}
			var result struct {
				Replayed int    `json:"replayed"`
				LastSeq  uint64 `json:"last_seq"`
			}
			var replay []protocol.SessionEventParams
			for {
				var frame protocol.RawFrame
				if err = conn.ReadJSON(&frame); err != nil {
					t.Fatal(err)
				}
				if frame.Error != nil {
					t.Fatalf("subscribe error: %+v", frame.Error)
				}
				if frame.Method == "session.event" {
					var event protocol.SessionEventParams
					_ = json.Unmarshal(frame.Params, &event)
					replay = append(replay, event)
					continue
				}
				if err = json.Unmarshal(frame.Result, &result); err != nil {
					t.Fatal(err)
				}
				break
			}
			wantReplayed, wantSeq := 0, uint64(2)
			if gap {
				wantReplayed, wantSeq = 1, 3
			}
			if result.Replayed != wantReplayed || result.LastSeq != wantSeq || len(replay) != wantReplayed {
				t.Fatalf("result=%+v replay=%+v", result, replay)
			}
			if gap && replay[0].Seq != 3 {
				t.Fatalf("wrong gap event: %+v", replay)
			}

			published, err := store.AppendEvent(ctx, meta.SessionID, "run", "text_delta", map[string]string{"text": "live"})
			if err != nil {
				t.Fatal(err)
			}
			var frame protocol.RawFrame
			if err = conn.ReadJSON(&frame); err != nil {
				t.Fatal("live events stopped after MAX_SAFE_INTEGER subscribe: ", err)
			}
			var live protocol.SessionEventParams
			if err = json.Unmarshal(frame.Params, &live); err != nil {
				t.Fatal(err)
			}
			if live.Seq != published.Seq || live.Seq != wantSeq+1 {
				t.Fatalf("live=%+v, published=%+v", live, published)
			}
		})
	}
}
