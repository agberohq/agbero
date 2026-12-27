// Package sockets shares listening sockets between the outgoing and incoming
// listeners of a config reload.
//
// Closing a listener and binding the same address again leaves a window in which
// the kernel refuses connections. A Pool keeps the socket open instead: the new
// listener takes a handle before the old one releases its own, and the socket is
// closed only when the last handle is gone.
package sockets

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
)

const (
	anyPort    = "0"
	networkTCP = "tcp"
	networkUDP = "udp"
)

type udpSocket struct {
	conn *net.UDPConn
	refs int
}

type accepted struct {
	conn net.Conn
	err  error
}

// Pool hands out reference-counted handles on listening sockets, keyed by the
// configured address. A nil Pool is valid and binds a private socket each time.
type Pool struct {
	mu   sync.Mutex
	tcp  map[string]*tcpSocket
	udp  map[string]*udpSocket
	quic map[string]*quicSocket
}

func NewPool() *Pool {
	return &Pool{
		tcp:  make(map[string]*tcpSocket),
		udp:  make(map[string]*udpSocket),
		quic: make(map[string]*quicSocket),
	}
}

// ListenQUIC returns a QUIC listener for addr. The socket has one permanent
// listener, because closing a QUIC listener refuses every handshake in progress.
// New handshakes use the TLS configuration of the most recent handle; accepted
// connections go to any open handle and outlive the one that accepted them.
func (p *Pool) ListenQUIC(addr string, tlsConf *tls.Config, conf *quic.Config) (*QUICListener, error) {
	if p == nil || !shareable(addr) {
		s, err := newQUICSocket(addr, tlsConf, conf)
		if err != nil {
			return nil, err
		}
		return &QUICListener{sock: s, done: make(chan struct{}), release: s.close}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	s := p.quic[addr]
	if s == nil {
		var err error
		if s, err = newQUICSocket(addr, tlsConf, conf); err != nil {
			return nil, err
		}
		p.quic[addr] = s
	}
	s.tlsConf.Store(tlsConf)
	s.refs++
	return &QUICListener{sock: s, done: make(chan struct{}), release: func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if s.refs--; s.refs == 0 {
			delete(p.quic, addr)
			s.close()
		}
	}}, nil
}

// ListenTCP returns a listener for addr, reusing the open socket if there is one.
func (p *Pool) ListenTCP(addr string) (net.Listener, error) {
	if p == nil || !shareable(addr) {
		return net.Listen(networkTCP, addr)
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	s := p.tcp[addr]
	if s == nil {
		ln, err := net.Listen(networkTCP, addr)
		if err != nil {
			return nil, err
		}
		s = &tcpSocket{ln: ln, accepted: make(chan accepted), closed: make(chan struct{})}
		p.tcp[addr] = s
		go s.acceptLoop()
	}
	s.refs++
	return &handle{pool: p, addr: addr, sock: s, done: make(chan struct{})}, nil
}

// ListenUDP returns the UDP socket for addr and a function that releases it.
// The caller must release it instead of closing the connection.
func (p *Pool) ListenUDP(addr string) (*net.UDPConn, func(), error) {
	if p == nil || !shareable(addr) {
		conn, err := listenUDP(addr)
		if err != nil {
			return nil, nil, err
		}
		return conn, sync.OnceFunc(func() { _ = conn.Close() }), nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	s := p.udp[addr]
	if s == nil {
		conn, err := listenUDP(addr)
		if err != nil {
			return nil, nil, err
		}
		s = &udpSocket{conn: conn}
		p.udp[addr] = s
	}
	s.refs++
	return s.conn, sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if s.refs--; s.refs == 0 {
			delete(p.udp, addr)
			_ = s.conn.Close()
		}
	}), nil
}

type quicSocket struct {
	transport *quic.Transport
	conn      *net.UDPConn
	ln        *quic.EarlyListener
	tlsConf   atomic.Pointer[tls.Config]
	accepted  chan *quic.Conn
	closed    chan struct{}
	refs      int
}

func (s *quicSocket) acceptLoop() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		s.offer(conn)
	}
}

func (s *quicSocket) close() {
	close(s.closed)
	_ = s.ln.Close()
	_ = s.transport.Close()
	_ = s.conn.Close()
}

// configFor picks the current TLS configuration. crypto/tls does not consult
// GetConfigForClient on the config returned from here, so apply it as well.
func (s *quicSocket) configFor(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	conf := s.tlsConf.Load()
	if conf.GetConfigForClient == nil {
		return conf, nil
	}
	specific, err := conf.GetConfigForClient(hello)
	if err != nil || specific != nil {
		return specific, err
	}
	return conf, nil
}

func (s *quicSocket) offer(conn *quic.Conn) {
	select {
	case s.accepted <- conn:
	case <-s.closed:
	}
}

// QUICListener is one user's share of a QUIC socket. Close stops accepting;
// Release also gives up the socket, which ends its connections if no other
// handle is left.
type QUICListener struct {
	// OnAccept, if set, is called for each connection before Accept returns it.
	// It is never called once Close has returned.
	OnAccept func(*quic.Conn)

	sock    *quicSocket
	done    chan struct{}
	release func()

	mu          sync.Mutex // orders OnAccept against Close
	closed      bool
	releaseOnce sync.Once
}

func (l *QUICListener) Accept(ctx context.Context) (*quic.Conn, error) {
	select {
	case <-l.done:
		return nil, quic.ErrServerClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case conn := <-l.sock.accepted:
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.closed {
			// Closed at the same moment: leave the connection to another handle.
			go l.sock.offer(conn)
			return nil, quic.ErrServerClosed
		}
		if l.OnAccept != nil {
			l.OnAccept(conn)
		}
		return conn, nil
	}
}

func (l *QUICListener) Addr() net.Addr { return l.sock.ln.Addr() }

func (l *QUICListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
	return nil
}

func (l *QUICListener) Release() {
	_ = l.Close()
	l.releaseOnce.Do(l.release)
}

type tcpSocket struct {
	ln       net.Listener
	accepted chan accepted
	closed   chan struct{}
	refs     int
}

// acceptLoop is the socket's only acceptor. Handing connections over a channel
// means a handle that is being closed can never swallow one: it stays here until
// a live handle asks for it.
func (s *tcpSocket) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		select {
		case s.accepted <- accepted{conn: conn, err: err}:
		case <-s.closed:
			if conn != nil {
				_ = conn.Close()
			}
			return
		}
	}
}

type handle struct {
	pool *Pool
	addr string
	sock *tcpSocket
	done chan struct{}
	once sync.Once
}

func (h *handle) Accept() (net.Conn, error) {
	select {
	case <-h.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case <-h.done:
		return nil, net.ErrClosed
	case a := <-h.sock.accepted:
		return a.conn, a.err
	}
}

func (h *handle) Addr() net.Addr { return h.sock.ln.Addr() }

func (h *handle) Close() error {
	var err error
	h.once.Do(func() {
		close(h.done)
		h.pool.mu.Lock()
		defer h.pool.mu.Unlock()
		if h.sock.refs--; h.sock.refs == 0 {
			delete(h.pool.tcp, h.addr)
			close(h.sock.closed)
			err = h.sock.ln.Close()
		}
	})
	return err
}

func listenUDP(addr string) (*net.UDPConn, error) {
	resolved, err := net.ResolveUDPAddr(networkUDP, addr)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP(networkUDP, resolved)
}

func newQUICSocket(addr string, tlsConf *tls.Config, conf *quic.Config) (*quicSocket, error) {
	conn, err := listenUDP(addr)
	if err != nil {
		return nil, err
	}
	s := &quicSocket{
		transport: &quic.Transport{Conn: conn},
		conn:      conn,
		accepted:  make(chan *quic.Conn),
		closed:    make(chan struct{}),
	}
	s.tlsConf.Store(tlsConf)
	if s.ln, err = s.transport.ListenEarly(&tls.Config{GetConfigForClient: s.configFor}, conf); err != nil {
		_ = s.transport.Close()
		_ = conn.Close()
		return nil, err
	}
	go s.acceptLoop()
	return s, nil
}

// shareable reports whether addr names a fixed port. Port 0 asks for a new
// ephemeral port every time, so those sockets are never shared.
func shareable(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	return err == nil && port != "" && port != anyPort
}
