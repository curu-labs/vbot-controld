package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// ErrPeerClosed is returned by calls on a closed connection.
var ErrPeerClosed = errors.New("rpc peer connection closed")

// RequestHandler answers a request from the other side. A result of type
// AfterResponse runs its After func once the response is on the wire.
type RequestHandler func(ctx context.Context, method string, params json.RawMessage) (any, *RpcError)

// NotificationHandler receives notifications, in order, on the read loop.
type NotificationHandler func(method string, params json.RawMessage)

// AfterResponse makes a handler act only after its answer was sent, so no
// later frame can overtake it (a runner is routable only once it holds its
// registration result).
type AfterResponse struct {
	Result any
	After  func()
}

// Peer speaks JSON-RPC 2.0 both ways over one WebSocket: either side may call
// the other. Requests are handled concurrently; notifications in arrival order.
type Peer struct {
	conn     *websocket.Conn
	onReq    RequestHandler
	onNotify NotificationHandler

	writeMu sync.Mutex

	mu      sync.Mutex
	nextID  uint64
	waiting map[string]chan RawFrame
	closed  chan struct{}
	once    sync.Once
}

func NewPeer(conn *websocket.Conn, onReq RequestHandler, onNotify NotificationHandler) *Peer {
	return &Peer{conn: conn, onReq: onReq, onNotify: onNotify, waiting: map[string]chan RawFrame{}, closed: make(chan struct{})}
}

// Serve reads frames until the connection ends, then closes the peer.
func (p *Peer) Serve(ctx context.Context) error {
	defer p.Close()
	for {
		_, data, err := p.conn.ReadMessage()
		if err != nil {
			return err
		}
		var f RawFrame
		if err := json.Unmarshal(data, &f); err != nil {
			_ = p.write(RawFrame{ID: json.RawMessage(`"invalid"`), Error: &RpcError{Code: CodeParseError, Message: err.Error()}})
			continue
		}
		switch {
		case f.IsRequest():
			go p.answer(ctx, f)
		case f.IsNotification():
			if p.onNotify != nil {
				p.onNotify(f.Method, f.Params)
			}
		case f.IsResponse():
			key := idKey(f.ID)
			p.mu.Lock()
			ch := p.waiting[key]
			delete(p.waiting, key)
			p.mu.Unlock()
			if ch != nil {
				ch <- f
			}
		}
	}
}

func (p *Peer) answer(ctx context.Context, req RawFrame) {
	reply := RawFrame{ID: req.ID}
	if p.onReq == nil {
		reply.Error = &RpcError{Code: CodeMethodNotFound, Message: "method not supported"}
		_ = p.write(reply)
		return
	}
	res, rpcErr := p.onReq(ctx, req.Method, req.Params)
	if rpcErr != nil {
		reply.Error = rpcErr
		_ = p.write(reply)
		return
	}
	var after func()
	if ar, ok := res.(AfterResponse); ok {
		res, after = ar.Result, ar.After
	}
	raw, err := json.Marshal(res)
	if err != nil {
		reply.Error = &RpcError{Code: CodeInternalError, Message: err.Error()}
		_ = p.write(reply)
		return
	}
	reply.Result = raw
	if p.write(reply) == nil && after != nil {
		after()
	}
}

// Call sends a request and waits for its response; out receives the result.
func (p *Peer) Call(ctx context.Context, method string, params, out any) error {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	ch := make(chan RawFrame, 1)
	p.mu.Lock()
	select {
	case <-p.closed:
		p.mu.Unlock()
		return ErrPeerClosed
	default:
	}
	p.nextID++
	id, _ := json.Marshal(fmt.Sprintf("srv_%d", p.nextID))
	key := idKey(id)
	p.waiting[key] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiting, key)
		p.mu.Unlock()
	}()

	if err := p.write(RawFrame{ID: id, Method: method, Params: rawParams}); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.closed:
		return ErrPeerClosed
	case resp := <-ch:
		if resp.Error != nil {
			return resp.Error
		}
		if out != nil && len(resp.Result) > 0 {
			return json.Unmarshal(resp.Result, out)
		}
		return nil
	}
}

func (p *Peer) Notify(method string, params any) error {
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return p.write(RawFrame{Method: method, Params: raw})
}

func (p *Peer) write(f RawFrame) error {
	f.JSONRPC = JSONRPCVersion
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return p.conn.WriteMessage(websocket.TextMessage, data)
}

// Close ends the connection; pending calls fail with ErrPeerClosed.
func (p *Peer) Close() {
	p.once.Do(func() {
		p.mu.Lock()
		close(p.closed)
		p.mu.Unlock()
		_ = p.conn.Close()
	})
}

// Done is closed when the peer closes.
func (p *Peer) Done() <-chan struct{} { return p.closed }
