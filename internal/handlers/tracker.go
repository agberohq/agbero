package handlers

import (
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const freshPollInterval = 5 * time.Millisecond

type connKey struct{}

// ConnTracker uses Go's native sync.Map for safe, concurrent connection tracking.
type ConnTracker struct {
	conns sync.Map // connection → *atomic.Bool, true until a request reaches the handler
	count atomic.Int64
	fresh atomic.Int64
}

func NewConnTracker() *ConnTracker {
	return &ConnTracker{}
}

// ConnContext is an http.Server.ConnContext hook. It carries the connection's
// state to MarkRequest: the server's own StateActive is reported before its last
// shutdown check, so it does not prove that the request will be handled.
func (ct *ConnTracker) ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, ct.register(c))
}

func (ct *ConnTracker) Count() int64 {
	return ct.count.Load()
}

// MarkRequest records that a request on the connection has reached its handler.
func (ct *ConnTracker) MarkRequest(ctx context.Context) {
	if waiting, ok := ctx.Value(connKey{}).(*atomic.Bool); ok && waiting.Load() {
		ct.markServed(waiting)
	}
}

// QUICConnContext is the http3.Server counterpart of ConnContext.
func (ct *ConnTracker) QUICConnContext(ctx context.Context, c *quic.Conn) context.Context {
	if waiting, tracked := ct.conns.Load(c); tracked {
		return context.WithValue(ctx, connKey{}, waiting)
	}
	return ctx
}

func (ct *ConnTracker) Track(c net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew:
		ct.register(c)
	case http.StateClosed, http.StateHijacked:
		ct.forget(c)
	}
}

// TrackQUIC tracks an HTTP/3 connection until it is closed.
func (ct *ConnTracker) TrackQUIC(c *quic.Conn) {
	ct.register(c)
	context.AfterFunc(c.Context(), func() { ct.forget(c) })
}

func (ct *ConnTracker) Wait(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ct.Count() == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// WaitFresh waits until every connection has sent its first request, for at most
// limit: a client may open a connection and never use it.
func (ct *ConnTracker) WaitFresh(ctx context.Context, limit time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	ticker := time.NewTicker(freshPollInterval)
	defer ticker.Stop()
	for ct.fresh.Load() > 0 {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (ct *ConnTracker) forget(c any) {
	if v, loaded := ct.conns.LoadAndDelete(c); loaded {
		ct.markServed(v.(*atomic.Bool))
		ct.count.Add(-1)
	}
}

func (ct *ConnTracker) markServed(waiting *atomic.Bool) {
	if waiting.CompareAndSwap(true, false) {
		ct.fresh.Add(-1)
	}
}

func (ct *ConnTracker) register(c any) *atomic.Bool {
	waiting := new(atomic.Bool)
	waiting.Store(true)
	if v, loaded := ct.conns.LoadOrStore(c, waiting); loaded {
		return v.(*atomic.Bool)
	}
	ct.count.Add(1)
	ct.fresh.Add(1)
	return waiting
}
