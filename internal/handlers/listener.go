package handlers

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/handlers/xtcp"
	"github.com/agberohq/agbero/internal/handlers/xudp"
	"github.com/agberohq/agbero/internal/pkg/sockets"
)

type Listener interface {
	Addr() string
	Kind() string
	Start() error
	Stop(ctx context.Context) error
}

// Binder is a Listener that can take its socket before it starts serving. A
// reload binds the new listeners first, so the socket is never closed while the
// old ones drain.
type Binder interface {
	Bind() error
}

type HTTPListener struct {
	Srv     *http.Server
	Tracker *ConnTracker
	IsTLS   bool
	Sockets *sockets.Pool

	mu        sync.Mutex // guards ln
	ln        net.Listener
	serving   atomic.Bool
	stopping  atomic.Bool
	accepting chan struct{} // closed once the accept loop has returned
}

func (h *HTTPListener) Addr() string { return h.Srv.Addr }

func (h *HTTPListener) Bind() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ln != nil {
		return nil
	}
	ln, err := h.Sockets.ListenTCP(h.Srv.Addr)
	if err != nil {
		return err
	}
	h.ln = ln
	return nil
}

func (h *HTTPListener) Kind() string {
	if h.IsTLS {
		return "https"
	}
	return "http"
}

func (h *HTTPListener) Start() error {
	if err := h.Bind(); err != nil {
		return err
	}
	if h.serving.CompareAndSwap(false, true) {
		defer close(h.accepting)
	}
	var err error
	if h.IsTLS {
		err = h.Srv.ServeTLS(h.listener(), "", "")
	} else {
		err = h.Srv.Serve(h.listener())
	}
	if h.stopping.Load() && errors.Is(err, net.ErrClosed) {
		return http.ErrServerClosed
	}
	return err
}

// Stop drains the listener. http.Server drops connections it has accepted but
// not yet read a request from as soon as Shutdown begins, so stop accepting
// first and give those a moment to deliver their request.
func (h *HTTPListener) Stop(ctx context.Context) error {
	h.stopping.Store(true)
	if ln := h.listener(); ln != nil {
		_ = ln.Close()
		if h.serving.Load() {
			select {
			case <-h.accepting:
			case <-ctx.Done():
			}
		}
		h.Tracker.WaitFresh(ctx, def.ListenerFreshConnGrace)
	}
	err := h.Srv.Shutdown(ctx)
	h.Tracker.Wait(ctx)
	return err
}

func (h *HTTPListener) listener() net.Listener {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ln
}

// H3Listener serves HTTP/3. Its QUIC socket is shared with the listener that
// replaces it on reload, so clients connected to the old one can finish.
type H3Listener struct {
	Srv     *http3.Server
	Tracker *ConnTracker
	Sockets *sockets.Pool

	mu      sync.Mutex // guards the fields below
	ln      *sockets.QUICListener
	stopped bool
}

func (h *H3Listener) Addr() string { return h.Srv.Addr }

func (h *H3Listener) Bind() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopped {
		return http.ErrServerClosed
	}
	if h.ln != nil {
		return nil
	}
	ln, err := h.Sockets.ListenQUIC(h.Srv.Addr, http3.ConfigureTLSConfig(h.Srv.TLSConfig), &quic.Config{Allow0RTT: true})
	if err != nil {
		return err
	}
	ln.OnAccept = h.Tracker.TrackQUIC
	h.ln = ln
	return nil
}

func (h *H3Listener) Kind() string { return "h3" }

func (h *H3Listener) Start() error {
	if err := h.Bind(); err != nil {
		return err
	}
	return h.Srv.ServeListener(h.ln)
}

func (h *H3Listener) Stop(ctx context.Context) error {
	h.mu.Lock()
	h.stopped = true
	ln := h.ln
	h.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
		defer ln.Release()
		h.Tracker.WaitFresh(ctx, def.ListenerFreshConnGrace)
	}
	err := h.Srv.Shutdown(ctx)
	if err != nil {
		_ = h.Srv.Close()
	}
	return err
}

type TCPListener struct {
	Proxy *xtcp.Proxy
}

func (t *TCPListener) Addr() string { return t.Proxy.Listen }

func (t *TCPListener) Bind() error {
	return t.Proxy.Bind()
}

func (t *TCPListener) Kind() string { return "tcp" }

func (t *TCPListener) Start() error {
	return t.Proxy.Start()
}

func (t *TCPListener) Stop(ctx context.Context) error {
	return t.Proxy.GracefulStopCtx(ctx)
}

// UDPListener wraps an xudp.Proxy and implements the Listener interface.
type UDPListener struct {
	Proxy *xudp.Proxy
}

func (u *UDPListener) Addr() string { return u.Proxy.Listen }

func (u *UDPListener) Bind() error {
	return u.Proxy.Bind()
}

func (u *UDPListener) Kind() string { return "udp" }

func (u *UDPListener) Start() error {
	return u.Proxy.Start()
}

func (u *UDPListener) Stop(ctx context.Context) error {
	return u.Proxy.StopCtx(ctx)
}
