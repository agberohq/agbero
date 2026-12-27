package xudp

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/olekukonko/jack"
	"github.com/olekukonko/mappo"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/hub/lifecycle"
	"github.com/agberohq/agbero/internal/hub/resource"
	"github.com/agberohq/agbero/internal/middleware/dnsblock"
	"github.com/agberohq/agbero/internal/pkg/lb"
)

// udpRoute is the per-listen-address route holding a backend selector
// and the resolved Matcher for protocol-aware session keying.
type udpRoute struct {
	selector  *lb.Selector
	matcher   Matcher // nil = use src:port as session key
	proxyName string
}

func (r *udpRoute) stop() {
	for _, b := range r.selector.Backends() {
		if be, ok := b.(*Backend); ok {
			be.Stop()
		}
	}
}

// Proxy is the UDP load balancer for a single listen address.
// It manages the listen UDPConn, the session table, and all backend routing.
//
// The concurrency model:
//   - One goroutine reads datagrams from the listen socket.
//   - For each datagram, the session key is extracted via the Matcher (or falls
//     back to src:port). If a session exists, the datagram is forwarded to the
//     backend conn. If no session exists, a new backend is picked and a reply
//     goroutine is started for that session.
//   - Each session has one goroutine reading replies from the backend conn and
//     writing them back to the client via the shared listen conn.
type Proxy struct {
	Listen     string
	MaxSess    int64
	sessionTTL time.Duration

	mu     sync.RWMutex
	routes map[string]*udpRoute // keyed by SNI pattern (unused for UDP but kept for API parity)
	def    *udpRoute

	sessions *sessionTable
	closing  atomic.Bool

	res  *resource.Resource
	quit chan struct{}
	life *lifecycle.Controller

	conn    *net.UDPConn
	release func()

	// blocklist filters DNS queries before they reach the backend selector.
	// nil means no filtering (default).
	blocklist *dnsblock.Blocklist

	// pool dispatches datagram handling through a bounded worker pool,
	// preventing goroutine explosion under UDP flood conditions.
	// replyLoop goroutines are NOT routed through this pool — they are
	// per-session, long-lived, and bounded by maxSess.
	pool *jack.Pool
}

// NewProxy creates a UDP proxy for the given listen address.
func NewProxy(res *resource.Resource, listen string) *Proxy {
	return &Proxy{
		Listen: listen,
		routes: make(map[string]*udpRoute),
		res:    res,
		quit:   make(chan struct{}),
		life:   lifecycle.New(),
	}
}

// ActiveSessions returns the current number of active UDP sessions.
func (p *Proxy) ActiveSessions() int64 {
	if p.sessions == nil {
		return 0
	}
	return p.sessions.len()
}

// AddRoute registers a UDP route. For UDP, routing is not SNI-based —
// the route name is used as a label only. The first route added becomes
// the default unless a subsequent call overrides it.
func (p *Proxy) AddRoute(name string, cfg alaye.Proxy) {
	p.mu.Lock()
	defer p.mu.Unlock()

	route := p.buildRoute(cfg)
	if name == "" || name == "*" {
		p.def = route
	} else {
		p.routes[name] = route
		// Also set as default if we don't have one yet
		if p.def == nil {
			p.def = route
		}
	}
}

// Bind takes the listening socket without reading from it yet.
func (p *Proxy) Bind() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		return nil
	}
	conn, release, err := p.res.Sockets.ListenUDP(p.Listen)
	if err != nil {
		return fmt.Errorf("xudp: listen %q: %w", p.Listen, err)
	}
	p.conn, p.release = conn, release
	return nil
}

// SetSessionTTL configures the idle timeout for UDP sessions.
// Must be called before Start().
func (p *Proxy) SetSessionTTL(d time.Duration) {
	p.sessionTTL = d
}

// SnapBackends returns a snapshot of all backends for the uptime handler.
func (p *Proxy) SnapBackends() []*Backend {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var all []*Backend
	add := func(r *udpRoute) {
		if r == nil {
			return
		}
		for _, b := range r.selector.Backends() {
			if be, ok := b.(*Backend); ok {
				all = append(all, be)
			}
		}
	}
	add(p.def)
	for _, r := range p.routes {
		add(r)
	}
	return all
}

// Start begins listening on the UDP address. Non-blocking — runs the
// receive loop in a goroutine.
func (p *Proxy) Start() error {
	if err := p.Bind(); err != nil {
		return err
	}
	conn := p.conn

	// Update Listen to the real bound address — important when port 0
	// is used (OS assigns a free port) so callers can read p.Listen.
	p.Listen = conn.LocalAddr().String()
	if !p.life.Admit() {
		p.release()
		return fmt.Errorf("xudp: proxy is closed")
	}

	maxSess := p.MaxSess
	if maxSess <= 0 {
		maxSess = def.UDPMaxSessions
	}

	p.mu.Lock()
	ttl := p.sessionTTL
	if ttl <= 0 {
		ttl = def.UDPDefaultSessionTTL
	}
	p.sessions = newSessionTable(ttl, maxSess)

	// Store in TCPCache for uptime/management — reuse the same cache
	// keyed by listen address.
	p.res.TCPCache.Store(p.Listen, &mappo.Item{Value: p})
	p.mu.Unlock()

	// Build a bounded worker pool for datagram dispatch.  The pool has a
	// fixed number of goroutines and a capped queue; if the queue fills up
	// under a flood the receiveLoop drops the packet rather than spawning
	// an unbounded number of goroutines.
	p.pool = jack.NewPool(def.UDPWorkerPoolSize, jack.PoolingWithQueueSize(def.UDPPacketQueueSize))

	go p.receiveLoop(conn)

	p.res.Logger.Fields("bind", p.Listen, "max_sessions", maxSess, "workers", def.UDPWorkerPoolSize).
		Info("xudp: proxy started")
	return nil
}

// Stop gracefully shuts down the proxy — closes the listen socket,
// drains all sessions, and waits for all goroutines to exit.
func (p *Proxy) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), def.DefaultTransportDrainTimeout)
	defer cancel()
	if err := p.StopCtx(ctx); err != nil {
		p.res.Logger.Fields("bind", p.Listen, "err", err).Warn("xudp: stop did not drain fully")
	}
}

// StopCtx stops admission, closes sessions, drains the worker pool, and waits
// for receive/reply goroutines only until ctx expires.
func (p *Proxy) StopCtx(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, def.DefaultTransportDrainTimeout)
		defer cancel()
	}
	if !p.closing.CompareAndSwap(false, true) {
		return p.life.Wait(ctx)
	}
	p.life.Close()
	close(p.quit)
	p.mu.RLock()
	conn := p.conn
	p.mu.RUnlock()
	if conn != nil {
		// Wake the receive loop now, so it does not take a datagram meant for
		// the proxy that has replaced this one on the same socket.
		_ = conn.SetReadDeadline(time.Now())
	}

	if p.sessions != nil {
		p.sessions.closeAll()
	}

	poolTimeout := def.DefaultUDPWorkerDrainTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < poolTimeout {
			poolTimeout = remaining
			if poolTimeout < 0 {
				poolTimeout = 0
			}
		}
	}
	var poolErr error
	if p.pool != nil {
		poolErr = p.pool.Shutdown(poolTimeout)
	}

	drainErr := p.life.Wait(ctx)
	if poolErr != nil && drainErr == nil {
		drainErr = fmt.Errorf("lifecycle: worker pool drain: %w", poolErr)
	}
	if drainErr != nil {
		p.res.Logger.Fields("bind", p.Listen, "active", p.life.Active()).Warn("xudp: drain timed out")
	}

	p.mu.RLock()
	defaultRoute := p.def
	routes := p.routes
	p.mu.RUnlock()

	if defaultRoute != nil {
		defaultRoute.stop()
	}
	for _, r := range routes {
		r.stop()
	}

	p.res.Logger.Fields("bind", p.Listen).Info("xudp: proxy stopped")
	return drainErr
}

// WithBlocklist installs a pre-built DNS blocklist on this proxy.
// When set, every incoming DNS query is checked before backend selection.
// Must be called before Start().
func (p *Proxy) WithBlocklist(bl *dnsblock.Blocklist) {
	p.blocklist = bl
}

// activeRoute returns the current default route.
// Caller must hold at least p.mu.RLock.
func (p *Proxy) activeRoute() *udpRoute {
	return p.def
}

// buildRoute constructs a udpRoute from an alaye.Proxy config.
func (p *Proxy) buildRoute(cfg alaye.Proxy) *udpRoute {
	var backends []lb.Backend
	for _, srv := range cfg.Backends {
		be, err := NewBackend(BackendConfig{
			Server:   srv,
			Proxy:    cfg,
			Resource: p.res,
			Logger:   p.res.Logger,
		})
		if err != nil {
			p.res.Logger.Fields("backend", srv.Address.String(), "err", err).
				Error("xudp: failed to create backend")
			continue
		}
		backends = append(backends, be)
	}

	strategy := lb.ParseStrategy(cfg.Strategy)
	selector := lb.NewSelector(backends, strategy)
	selector.Update(backends)

	return &udpRoute{
		selector:  selector,
		matcher:   lookupMatcher(cfg.Matcher),
		proxyName: cfg.Name,
	}
}

// handleDatagram processes a single incoming datagram.
func (p *Proxy) handleDatagram(listenConn *net.UDPConn, clientAddr *net.UDPAddr, data []byte, buf []byte) {
	defer putDatagram(buf)

	p.mu.RLock()
	route := p.activeRoute()
	p.mu.RUnlock()

	if route == nil || len(route.selector.Backends()) == 0 {
		p.res.Logger.Fields("remote", clientAddr.String()).Debug("xudp: no route, dropping datagram")
		return
	}

	// DNS blocklist check — must run before session key resolution so
	// blocked queries never create a session or touch the backend selector.
	// In "nxdomain" mode we write a synthesised NXDOMAIN back to the client.
	// In "drop" mode (or on synthesise error) we silently discard the packet.
	if p.blocklist != nil {
		if resp, blocked := dnsblock.Filter(data, p.blocklist); blocked {
			if resp != nil {
				_, _ = listenConn.WriteToUDP(resp, clientAddr)
			}
			p.res.Logger.Fields("remote", clientAddr.String()).Debug("xudp: dns query blocked")
			return
		}
	}

	// Session key MUST always uniquely identify the client so that reply
	// datagrams are returned to the correct sender. It must never be
	// replaced with an application-layer value (e.g. a DNS domain name)
	// because two different clients querying the same domain would share
	// a session, causing cross-client data leakage and response blackholing.
	sessionKey := clientAddr.String() // always src_ip:src_port

	// Extract the application-layer routing key from the payload (e.g. the
	// DNS query domain or SIP Call-ID) purely for consistent load-balancing.
	// This value is hashed and passed to pickBackend so the same logical
	// "flow" (same domain, same call) consistently reaches the same backend,
	// but it plays no part in session lookup or reply addressing.
	var routingHash uint64
	if route.matcher != nil {
		if key, ok := route.matcher.Match(data); ok && key != "" {
			routingHash = lb.HashString(key)
		}
	}

	// Fast path: existing session
	if sess := p.sessions.get(sessionKey); sess != nil {
		if _, err := sess.backendConn.Write(data); err != nil {
			p.res.Logger.Fields("key", sessionKey[:min(20, len(sessionKey))], "err", err).
				Warn("xudp: write to backend failed, evicting session")
			p.sessions.delete(sessionKey)
			// Only penalise the backend if this session was still alive when
			// the write failed. If the sweeper already marked it removed and
			// closed the conn, the error is a normal expiry race — not a
			// genuine upstream failure — and must not trip the circuit breaker.
			if !sess.removed.Load() {
				sess.backend.OnDialFailure(err)
			}
		} else {
			sess.backend.Activity.Requests.Add(1)
			sess.backend.Activity.Datagrams.Add(1)
			sess.backend.Activity.BytesIn.Add(uint64(len(data)))
		}
		return
	}

	// Slow path: new session — pick a backend, honouring the routing hash
	// so that consistent-hashing strategies can pin a domain/call to a
	// specific upstream resolver or media server.
	backend := p.pickBackend(route, routingHash)
	if backend == nil {
		p.res.Logger.Fields("remote", clientAddr.String()).Warn("xudp: no available backend")
		return
	}

	if p.sessions.len() >= p.sessions.maxSess {
		p.res.Logger.Fields("remote", clientAddr.String(), "limit", p.sessions.maxSess).
			Warn("xudp: max sessions reached, dropping")
		return
	}

	// Dial a dedicated UDP conn to the backend for this session
	backendConn, err := net.DialTimeout("udp", backend.Address, def.UDPDialTimeout)
	if err != nil {
		p.res.Logger.Fields("backend", backend.Address, "err", err).Error("xudp: dial backend failed")
		backend.OnDialFailure(err)
		return
	}

	sess := newSession(backend, backendConn)
	if !p.sessions.create(sessionKey, sess) {
		// create() returned false: either the table is full, or a session
		// already exists for this key.
		existing := p.sessions.get(sessionKey)

		if existing != nil && existing.removed.Load() {
			// The existing entry is a dead session mid-deletion: its conn is
			// already closed but sessions.Delete hasn't run yet. Replace it
			// with our fresh session so the reconnecting client is not left
			// stranded waiting for the stale entry to clear.
			if p.sessions.createOrReplace(sessionKey, sess) {
				// Successfully installed — fall through to forward the packet.
				goto installed
			}
		}

		// Either a live session genuinely beat us, or the table is full.
		// Discard our new conn and forward via the winner if it's still alive.
		_ = backendConn.Close()
		if existing != nil && !existing.removed.Load() {
			_, _ = existing.backendConn.Write(data)
		}
		return
	}

installed:

	backend.Activity.StartRequest()

	// Forward the first datagram
	if _, err := backendConn.Write(data); err != nil {
		p.res.Logger.Fields("backend", backend.Address, "err", err).Error("xudp: write to backend failed")
		p.sessions.delete(sessionKey)
		backend.OnDialFailure(err)
		backend.Activity.EndRequest(0, true)
		return
	}
	backend.Activity.Requests.Add(1)
	backend.Activity.Datagrams.Add(1)
	backend.Activity.BytesIn.Add(uint64(len(data)))

	p.res.Logger.Fields(
		"remote", clientAddr.String(),
		"backend", backend.Address,
		"key", sessionKey[:min(20, len(sessionKey))],
		"matcher", matcherName(route.matcher),
	).Debug("xudp: new session")

	// Start reply forwarding goroutine for this session
	if !p.life.Admit() {
		p.sessions.delete(sessionKey)
		_ = backendConn.Close()
		return
	}
	go p.replyLoop(listenConn, clientAddr, sessionKey, sess)
}

// pickBackend selects a backend from the route using the lb selector.
//
// routingHash is an optional application-layer hash (e.g. derived from a DNS
// domain name or SIP Call-ID). When non-zero it is supplied to the selector's
// key function so that consistent-hashing strategies pin the same logical flow
// to the same backend. When zero (no matcher, or matcher produced no key) a
// random hash is used, giving the selector full freedom to load-balance.
func (p *Proxy) pickBackend(route *udpRoute, routingHash uint64) *Backend {
	keyFunc := func() uint64 {
		if routingHash != 0 {
			return routingHash
		}
		return uint64(rand.Uint32())<<32 | uint64(rand.Uint32())
	}

	for i := 0; i < def.BackendRetryCount; i++ {
		picked := route.selector.Pick(nil, keyFunc)
		if picked == nil {
			break
		}
		be, ok := picked.(*Backend)
		if !ok {
			continue
		}
		if be.IsUsable() {
			return be
		}
	}
	return nil
}

// receiveLoop reads datagrams from the listen socket and dispatches them.
func (p *Proxy) receiveLoop(conn *net.UDPConn) {
	defer p.life.Release()
	defer p.release()
	defer func() {
		if it, ok := p.res.TCPCache.Load(p.Listen); ok && it.Value == p {
			p.res.TCPCache.Delete(p.Listen)
		}
	}()

	for {
		select {
		case <-p.quit:
			return
		default:
		}

		// Short read deadline so we can check p.quit periodically
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))

		buf := getDatagram()
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			putDatagram(buf)
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			if p.closing.Load() {
				return
			}
			p.res.Logger.Fields("err", err).Warn("xudp: read error")
			continue
		}

		data := buf[:n]

		// Submit to the bounded worker pool rather than spawning a goroutine
		// per packet.  If the pool queue is full (flood condition) we drop
		// the datagram and recycle the buffer — standard UDP backpressure.
		clientAddrCopy := clientAddr // capture loop variable for the closure
		err = p.pool.Submit(jack.Func(func() error {
			p.handleDatagram(conn, clientAddrCopy, data, buf)
			return nil
		}))
		if err != nil {
			// Pool queue full: drop packet, recycle buffer, do not crash.
			putDatagram(buf)
			p.res.Logger.Fields("remote", clientAddr.String()).
				Debug("xudp: worker pool full, dropping datagram")
		}
	}
}

// replyLoop reads reply datagrams from the backend conn and writes them
// back to the original client via the shared listen conn.
// Runs for the lifetime of the session.
func (p *Proxy) replyLoop(
	listenConn *net.UDPConn,
	clientAddr *net.UDPAddr,
	sessionKey string,
	sess *session,
) {
	start := time.Now()
	defer p.life.Release()
	defer func() {
		p.sessions.delete(sessionKey)
		sess.backend.Activity.EndRequest(
			time.Since(start).Microseconds(),
			false,
		)
	}()

	ttl := p.sessions.ttl

	for {
		// Extend read deadline on each packet — session stays alive as long
		// as traffic flows within TTL.
		_ = sess.backendConn.SetReadDeadline(time.Now().Add(ttl))

		buf := getDatagram()
		n, err := sess.backendConn.Read(buf)
		if err != nil {
			putDatagram(buf)
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				// No traffic for TTL duration — session expired
				p.res.Logger.Fields(
					"key", sessionKey[:min(20, len(sessionKey))],
					"backend", sess.backend.Address,
				).Debug("xudp: session expired")
			} else if !p.closing.Load() {
				p.res.Logger.Fields(
					"backend", sess.backend.Address,
					"err", err,
				).Warn("xudp: backend read error")
				sess.backend.RecordResult(false)
			}
			return
		}

		sess.touch()
		// Reset the background lifetime timer so that server-driven traffic
		// (video stream, game state, telemetry) keeps the session alive.
		// Without this, the jack.Lifetime timer fires after TTL regardless of
		// how much data the backend is actively sending, forcibly closing the
		// backend conn and crashing this loop exactly TTL seconds after the
		// last client-originated packet.
		p.sessions.lifetime.ResetTimed(sessionKey)

		// Write reply back to the original client
		if _, err := listenConn.WriteToUDP(buf[:n], clientAddr); err != nil {
			putDatagram(buf)
			if !p.closing.Load() {
				p.res.Logger.Fields("remote", clientAddr.String(), "err", err).
					Warn("xudp: write to client failed")
			}
			return
		}
		sess.backend.Activity.Datagrams.Add(1)
		sess.backend.Activity.BytesOut.Add(uint64(n))
		putDatagram(buf)
	}
}

func matcherName(m Matcher) string {
	if m == nil {
		return def.DefaultUDPMatcher
	}
	return m.Name()
}
