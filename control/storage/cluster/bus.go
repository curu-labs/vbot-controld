// Package cluster holds what controld pods share: where each runner is
// connected, and each session's live event stream.
package cluster

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

// RunnerRoute says which pod holds a runner's connection, so any pod can
// forward a call to it.
type RunnerRoute struct {
	RunnerID     string              `json:"runner_id"`
	OrgID        string              `json:"org_id"`
	OwnerUserID  string              `json:"owner_user_id"`
	Mode         protocol.RunnerMode `json:"mode"`
	PodID        string              `json:"pod_id"`
	LeaseID      string              `json:"lease_id"`
	PodPeerURL   string              `json:"pod_peer_url"`
	ExpiresAtMs  int64               `json:"expires_at_ms"`
	WorkspaceKey string              `json:"workspace_key,omitempty"`
	// Negotiated at registration.
	Capabilities    []string `json:"capabilities,omitempty"`
	ProtocolVersion string   `json:"protocol_version,omitempty"`
	Sandboxed       bool     `json:"sandboxed,omitempty"`
}

// RunnerDirectory stores routes with a TTL. Refresh and Delete only touch the
// route of the same pod and lease, so a stale connection cannot take over a
// newer one.
type RunnerDirectory interface {
	PutRoute(ctx context.Context, route RunnerRoute, ttl time.Duration) error
	GetRoute(ctx context.Context, runnerID string) (RunnerRoute, bool, error)
	RefreshRoute(ctx context.Context, route RunnerRoute, ttl time.Duration) error
	DeleteRoute(ctx context.Context, runnerID, podID, leaseID string) error
}

// MemoryRunnerDirectory serves a single pod (and tests that share it).
type MemoryRunnerDirectory struct {
	mu     sync.Mutex
	routes map[string]RunnerRoute
}

func NewMemoryRunnerDirectory() *MemoryRunnerDirectory {
	return &MemoryRunnerDirectory{routes: map[string]RunnerRoute{}}
}

func (d *MemoryRunnerDirectory) PutRoute(_ context.Context, r RunnerRoute, ttl time.Duration) error {
	r.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	d.mu.Lock()
	d.routes[r.RunnerID] = r
	d.mu.Unlock()
	return nil
}

func (d *MemoryRunnerDirectory) RefreshRoute(_ context.Context, r RunnerRoute, ttl time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if cur, ok := d.routes[r.RunnerID]; ok && !sameLease(cur, r.PodID, r.LeaseID) {
		return nil
	}
	r.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	d.routes[r.RunnerID] = r
	return nil
}

func (d *MemoryRunnerDirectory) GetRoute(_ context.Context, runnerID string) (RunnerRoute, bool, error) {
	d.mu.Lock()
	r, ok := d.routes[runnerID]
	d.mu.Unlock()
	if !ok || time.Now().UnixMilli() > r.ExpiresAtMs {
		return RunnerRoute{}, false, nil
	}
	return r, true, nil
}

func (d *MemoryRunnerDirectory) DeleteRoute(_ context.Context, runnerID, podID, leaseID string) error {
	d.mu.Lock()
	if cur, ok := d.routes[runnerID]; ok && sameLease(cur, podID, leaseID) {
		delete(d.routes, runnerID)
	}
	d.mu.Unlock()
	return nil
}

func sameLease(r RunnerRoute, podID, leaseID string) bool {
	return r.PodID == podID && r.LeaseID == leaseID
}

// EventBus numbers each session's events and fans them out live. It keeps a
// bounded tail for replay; the durable history lives in SQL.
type EventBus interface {
	Publish(ctx context.Context, sessionID, turnID, kind string, payload any) (protocol.SessionEventParams, error)
	ReplaySince(ctx context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error)
	LatestSequence(ctx context.Context, sessionID string) (uint64, error)
	Subscribe(sessionID string) (<-chan protocol.SessionEventParams, func())
}

// SequenceAdvancer lets the store move an in-memory counter past the sequence
// numbers already in SQL after a restart.
type SequenceAdvancer interface {
	EnsureMinSequence(sessionID string, minSeq uint64)
}

// MemoryEventBus is the single-pod EventBus.
type MemoryEventBus struct {
	tail     int
	mu       sync.Mutex
	sessions map[string]*stream
	nextSub  uint64
}

type stream struct {
	seq    uint64
	recent []protocol.SessionEventParams
	subs   map[uint64]chan protocol.SessionEventParams
}

// NewMemoryEventBus keeps the last tail events per session (2048 when ≤ 0).
func NewMemoryEventBus(tail int) *MemoryEventBus {
	if tail <= 0 {
		tail = 2048
	}
	return &MemoryEventBus{tail: tail, sessions: map[string]*stream{}}
}

func (b *MemoryEventBus) stream(sessionID string) *stream {
	s := b.sessions[sessionID]
	if s == nil {
		s = &stream{subs: map[uint64]chan protocol.SessionEventParams{}}
		b.sessions[sessionID] = s
	}
	return s
}

// Publish never blocks: a subscriber that falls behind misses live events and
// catches up by replay.
func (b *MemoryEventBus) Publish(_ context.Context, sessionID, turnID, kind string, payload any) (protocol.SessionEventParams, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return protocol.SessionEventParams{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.stream(sessionID)
	s.seq++
	evt := protocol.SessionEventParams{SessionID: sessionID, TurnID: turnID, Seq: s.seq, TimestampMs: uint64(time.Now().UnixMilli()), Kind: kind, Payload: raw}
	s.recent = append(s.recent, evt)
	if over := len(s.recent) - b.tail; over > 0 {
		s.recent = append([]protocol.SessionEventParams(nil), s.recent[over:]...)
	}
	for _, ch := range s.subs {
		select {
		case ch <- evt:
		default:
		}
	}
	return evt, nil
}

func (b *MemoryEventBus) ReplaySince(_ context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []protocol.SessionEventParams
	for _, e := range b.stream(sessionID).recent {
		if e.Seq > afterSeq {
			out = append(out, e)
		}
	}
	return out, nil
}

func (b *MemoryEventBus) LatestSequence(_ context.Context, sessionID string) (uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stream(sessionID).seq, nil
}

func (b *MemoryEventBus) EnsureMinSequence(sessionID string, minSeq uint64) {
	b.mu.Lock()
	if s := b.stream(sessionID); s.seq < minSeq {
		s.seq = minSeq
	}
	b.mu.Unlock()
}

func (b *MemoryEventBus) Subscribe(sessionID string) (<-chan protocol.SessionEventParams, func()) {
	ch := make(chan protocol.SessionEventParams, 512)
	b.mu.Lock()
	b.nextSub++
	id, s := b.nextSub, b.stream(sessionID)
	s.subs[id] = ch
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(s.subs, id)
		b.mu.Unlock()
	}
}
