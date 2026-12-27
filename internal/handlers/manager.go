package handlers

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/woos"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/handlers/xtcp"
	"github.com/agberohq/agbero/internal/handlers/xudp"
	"github.com/agberohq/agbero/internal/hub/cook"
	"github.com/agberohq/agbero/internal/hub/discovery"
	"github.com/agberohq/agbero/internal/hub/orchestrator"
	"github.com/agberohq/agbero/internal/hub/resource"
	"github.com/agberohq/agbero/internal/hub/tlss"
	"github.com/agberohq/agbero/internal/middleware/dnsblock"
	"github.com/agberohq/agbero/internal/middleware/firewall"
	"github.com/agberohq/agbero/internal/middleware/ratelimit"
	"github.com/agberohq/agbero/internal/middleware/wasm"
	"github.com/agberohq/agbero/internal/pkg/bot"
	ja3pkg "github.com/agberohq/agbero/internal/pkg/ja3"
	"github.com/agberohq/agbero/internal/pkg/tunnel"
	"github.com/olekukonko/errors"
	"github.com/olekukonko/ll"
	"github.com/quic-go/quic-go/http3"
)

// RelayHandler dispatches public requests to registered relay agents.
type RelayHandler interface {
	Matches(*http.Request) bool
	ServeHTTP(http.ResponseWriter, *http.Request)
}

type ManagerConfig struct {
	Global      *alaye.Global
	HostManager *discovery.Host
	Resource    *resource.Resource
	IPMgr       *zulu.IPManager
	CookManager *cook.Manager
	TLSManager  *tlss.Manager
	SharedState woos.SharedState
	OrchManager *orchestrator.Manager
	// TunnelPools is a registry of named SOCKS5 tunnel pools built from the
	// global tunnel {} blocks. Nil map means no tunnels are configured.
	TunnelPools map[string]*tunnel.Pool
	Relay       RelayHandler

	// FirewallStore is the ban store handed over from the manager being replaced
	// during a config reload. bolt holds an exclusive file lock, so the new
	// engine must share the open handle instead of closing/reopening it while the
	// draining engine is still serving requests. Nil on first start.
	FirewallStore *firewall.Store
}

var managerSeq atomic.Uint64

type Manager struct {
	cfg                ManagerConfig
	wasmCache          sync.Map
	skipLogPrefixes    []string
	includeLogPrefixes []string

	baseHandler http.Handler
	acmeHandler http.Handler
	tlsConfig   *tls.Config

	firewall    *firewall.Engine
	rateLimiter *ratelimit.RateLimiter

	// buildMu serialises cold route construction. NewRoute applies route defaults
	// to the shared route config, so two concurrent builds of the same route must
	// not overlap (see routeBuilder).
	buildMu sync.Mutex

	// globalKey identifies the global config and instanceKey this very manager;
	// see RouteKey.
	globalKey   string
	instanceKey string

	logArgsPool   sync.Pool
	botChecker    *bot.Checker
	requestLogger *ll.Logger
}

type llWriter struct {
	logger interface{ Error(args ...any) }
}

func (w *llWriter) Write(p []byte) (n int, err error) {
	msg := strings.TrimSpace(string(p))
	w.logger.Error("source", "std_http", "msg", msg)
	return len(p), nil
}

func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.Global == nil {
		return nil, errors.New("global config required")
	}
	if cfg.HostManager == nil {
		return nil, errors.New("host manager required")
	}
	if cfg.Resource == nil {
		return nil, errors.New("resource manager required")
	}

	bc, err := bot.NewChecker(def.CacheMaxBot)
	if err != nil {
		return nil, errors.Newf("bot checker init: %w", err)
	}
	m := &Manager{
		cfg: cfg,
		logArgsPool: sync.Pool{
			New: func() any {
				s := make([]any, 0, 16)
				return &s
			},
		},
		botChecker:    bc,
		requestLogger: cfg.Resource.Logger.Namespace("request"),
		globalKey:     "-" + cfg.Global.Fingerprint(),
	}
	m.instanceKey = m.globalKey + "-" + strconv.FormatUint(managerSeq.Add(1), 10)
	if cfg.Global.Logging.Enabled.Active() {
		m.skipLogPrefixes = append(m.skipLogPrefixes, cfg.Global.Logging.Skip...)
		m.includeLogPrefixes = append(m.includeLogPrefixes, cfg.Global.Logging.Include...)
	}
	m.rateLimiter = buildGlobalRateLimiter(cfg.Global, cfg.IPMgr, cfg.SharedState, cfg.Resource.Logger)
	if cfg.Global.Security.Enabled.Active() {
		fwConfig := cfg.Global.Security.Firewall
		if fwConfig.Status.Active() {
			fw, err := firewall.New(firewall.Config{
				Firewall:       &fwConfig,
				TrustedProxies: cfg.Global.Security.Allow.Proxies,
				DataDir:        cfg.Global.Storage.DataDir,
				Logger:         cfg.Resource.Logger,
				IPMgr:          cfg.IPMgr,
				SharedState:    cfg.SharedState,
				BotChecker:     m.botChecker,
				// Adopt the store of the engine being replaced (config reload).
				Store: cfg.FirewallStore,
			})
			if err != nil {
				return nil, errors.Newf("firewall init: %w", err)
			}
			m.firewall = fw
		}
	}
	m.baseHandler = http.HandlerFunc(m.handleRequest)
	m.acmeHandler = m.baseHandler
	if len(cfg.Global.Bind.HTTPS) > 0 && cfg.Global.Bind.Redirect.Active() {
		m.acmeHandler = http.HandlerFunc(m.redirectToHTTPS)
	}
	if cfg.TLSManager != nil {
		handler, err := cfg.TLSManager.EnsureCertMagic(m.acmeHandler)
		if err == nil {
			m.acmeHandler = handler
		} else {
			cfg.Resource.Logger.Fields("err", err.Error()).Warn("certmagic not enabled; using HTTP handler without ACME")
		}
		origGetConfig := cfg.TLSManager.GetConfigForClient
		m.tlsConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS13,
			NextProtos: []string{def.AlpnTls, def.AlpnH3, def.AlpnH2, def.AlpnH11},
			// Wrap GetConfigForClient to capture the JA3 fingerprint before
			// delegating to the TLS manager. The fingerprint is stored in the
			// ja3 package store, keyed by remote address, and retrieved by the
			// firewall handler via ja3.Get(r.RemoteAddr).
			GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				ja3pkg.InjectHello(chi)
				return origGetConfig(chi)
			},
		}
	}
	return m, nil
}

// CloseFirewall closes the firewall engine (if any) and detaches it from the
// manager. Used when a manager is retired without a replacement adopting its
// store.
func (m *Manager) CloseFirewall() {
	if m != nil && m.firewall != nil {
		_ = m.firewall.Close()
		m.firewall = nil
	}
}

// FirewallStore exposes the ban store so a replacement manager can adopt it
// during a config reload (see ManagerConfig.FirewallStore).
func (m *Manager) FirewallStore() *firewall.Store {
	if m == nil || m.firewall == nil {
		return nil
	}
	return m.firewall.Store()
}

func (m *Manager) Close() {
	if m.firewall != nil {
		_ = m.firewall.Close()
	}
	if m.rateLimiter != nil {
		m.rateLimiter.Close()
	}
	m.wasmCleanup()
}

func (m *Manager) Firewall() *firewall.Engine {
	return m.firewall
}

func (m *Manager) BuildListeners() []Listener {
	var listeners []Listener
	hosts, _ := m.cfg.HostManager.LoadAll()
	usedPorts := make(map[string]bool)

	for _, h := range hosts {
		for i := range h.Routes {
			_ = m.routeBuilder(&h.Routes[i], h)
		}
	}

	for _, addr := range m.cfg.Global.Bind.HTTP {
		if !strings.Contains(addr, ":") {
			addr = ":" + addr
		}
		_, port, _ := net.SplitHostPort(addr)
		usedPorts[port] = true
		listeners = append(listeners, m.createHTTPListener(addr, port, false))
	}

	for _, addr := range m.cfg.Global.Bind.HTTPS {
		if !strings.Contains(addr, ":") {
			addr = ":" + addr
		}
		_, port, _ := net.SplitHostPort(addr)
		usedPorts[port] = true
		listeners = append(listeners, m.createHTTPListener(addr, port, true))
		if h3 := m.createH3Listener(addr, port); h3 != nil {
			listeners = append(listeners, h3)
		}
	}

	for _, h := range hosts {
		for _, port := range h.Bind {
			if usedPorts[port] {
				continue
			}
			usedPorts[port] = true
			addr := port
			if !strings.Contains(port, ":") {
				addr = ":" + port
			}
			isTLS := h.TLS.Mode != def.ModeLocalNone
			listeners = append(listeners, m.createHTTPListener(addr, port, isTLS))
			if isTLS {
				if h3 := m.createH3Listener(addr, port); h3 != nil {
					listeners = append(listeners, h3)
				}
			}
		}
	}

	tcpGroups := groupTCPRoutesByListen(hosts)
	// ll.Output("udp groups: %v", tcpGroups)

	for listen, routes := range tcpGroups {
		tp := xtcp.NewProxy(m.cfg.Resource, listen)
		if len(m.cfg.TunnelPools) > 0 {
			tp.WithTunnelPools(m.cfg.TunnelPools)
		}
		var maxC int64
		for _, r := range routes {
			pattern := r.SNI
			if pattern == "" {
				pattern = "*"
			}
			tp.AddRoute(pattern, r)
			if r.MaxConnections > maxC {
				maxC = r.MaxConnections
			}
		}
		tp.MaxConns = maxC
		listeners = append(listeners, &TCPListener{Proxy: tp})
	}

	udpGroups := groupUDPRoutesByListen(hosts)
	// ll.Output("udp groups: %v", udpGroups)

	for listen, routes := range udpGroups {
		up := xudp.NewProxy(m.cfg.Resource, listen)
		var maxS int64
		var sessionTTL expect.Duration
		for _, r := range routes {
			up.AddRoute(r.Name, r)
			if r.MaxSessions > maxS {
				maxS = r.MaxSessions
			}
			if r.SessionTTL > sessionTTL {
				sessionTTL = r.SessionTTL
			}
			// Build and install a DNS blocklist when dns_block is active.
			if r.DNSBlock.Enabled.Active() {
				bl := buildDNSBlocklist(r.DNSBlock, m.cfg.Resource.Logger)
				if bl != nil {
					up.WithBlocklist(bl)
				}
			}
		}
		up.MaxSess = maxS
		if sessionTTL > 0 {
			up.SetSessionTTL(sessionTTL.StdDuration())
		}
		listeners = append(listeners, &UDPListener{Proxy: up})
	}

	return listeners
}

func (m *Manager) createHTTPListener(addr, port string, isTLS bool) Listener {
	var handler http.Handler
	if isTLS {
		handler = m.chainBuild(m.baseHandler, true, port)
	} else {
		handler = m.chainBuild(m.acmeHandler, false, "")
	}

	owner := m.cfg.HostManager.GetByPort(port)
	tracker := NewConnTracker()
	wrappedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tracker.MarkRequest(r.Context())
		lctx := woos.ListenerCtx{Port: port, Owner: owner}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), woos.ListenerCtxKey, lctx)))
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           wrappedHandler,
		ReadTimeout:       m.cfg.Global.Timeouts.Read.StdDuration(),
		WriteTimeout:      m.cfg.Global.Timeouts.Write.StdDuration(),
		IdleTimeout:       m.cfg.Global.Timeouts.Idle.StdDuration(),
		ReadHeaderTimeout: m.cfg.Global.Timeouts.ReadHeader.StdDuration(),
		MaxHeaderBytes:    m.cfg.Global.General.MaxHeaderBytes,
		ErrorLog:          log.New(&llWriter{logger: m.cfg.Resource.Logger}, "", 0),
		ConnState:         tracker.Track,
		ConnContext:       tracker.ConnContext,
	}

	if isTLS {
		srv.TLSConfig = m.listenerTLSConfig(port)
	}

	return &HTTPListener{Srv: srv, Tracker: tracker, IsTLS: isTLS, Sockets: m.cfg.Resource.Sockets, accepting: make(chan struct{})}
}

// listenerTLSConfig builds the tls.Config handed to a TLS listener.
//
// It must preserve the callbacks that carry security behaviour, both of which
// live on m.tlsConfig:
//
//   - GetConfigForClient — the ja3.InjectHello capture plus the per-host policy
//     from tlss.Manager (tls.client_auth / client_cas).
//   - GetCertificate — SNI → certificate, including the port-owner fallback.
//
// The previous implementation nilled GetConfigForClient on the listener, which
// silently disabled mutual-TLS enforcement and JA3 fingerprinting for the whole
// process. It is instead kept here and *merged* per handshake: the per-host
// ClientAuth/ClientCAs are applied to a clone of the base config so ALPN
// (NextProtos), Min/MaxVersion and the certificate callback are always retained.
// Returning the raw GetConfigForClient result would drop ALPN and leave the
// handshake with no certificate at all ("tls: no certificates configured").
//
// Cost: zero extra work when no host requests client certs (the callback
// returns nil, nil and the base config is used). When a host does, one
// tls.Config clone per handshake — handshakes, not requests.
func (m *Manager) listenerTLSConfig(port string) *tls.Config {
	if m.tlsConfig == nil {
		return nil
	}

	certFn := func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if chi.ServerName != "" {
			if cert, err := m.cfg.TLSManager.GetCertificate(chi); err == nil {
				return cert, nil
			}
		}
		if owner := m.cfg.HostManager.GetByPort(port); owner != nil && len(owner.Domains) > 0 {
			fallbackChi := *chi
			fallbackChi.ServerName = owner.Domains[0]
			if cert, err := m.cfg.TLSManager.GetCertificate(&fallbackChi); err == nil {
				return cert, nil
			}
		}
		return nil, errors.New("no certificate found")
	}

	base := m.tlsConfig.Clone()
	outerGetConfigForClient := base.GetConfigForClient
	base.GetConfigForClient = nil
	base.GetCertificate = certFn

	if outerGetConfigForClient == nil {
		return base
	}

	base.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		sub, err := outerGetConfigForClient(chi)
		if err != nil {
			return nil, err
		}
		// No per-host TLS policy: let crypto/tls use the base config unchanged.
		if sub == nil || (sub.ClientAuth == tls.NoClientCert && sub.ClientCAs == nil) {
			return nil, nil
		}

		merged := base.Clone()
		merged.GetConfigForClient = nil // no recursion: crypto/tls uses this config as-is
		merged.ClientAuth = sub.ClientAuth
		if sub.ClientCAs != nil {
			merged.ClientCAs = sub.ClientCAs
		}
		if sub.MinVersion > merged.MinVersion {
			merged.MinVersion = sub.MinVersion
		}
		if sub.MaxVersion > 0 {
			merged.MaxVersion = sub.MaxVersion
		}
		return merged, nil
	}

	return base
}

func (m *Manager) createH3Listener(addr, port string) Listener {
	serverTLSCfg := m.listenerTLSConfig(port)
	if serverTLSCfg == nil {
		return nil
	}
	handler := m.chainBuild(m.baseHandler, false, "")
	owner := m.cfg.HostManager.GetByPort(port)
	tracker := NewConnTracker()
	wrappedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tracker.MarkRequest(r.Context())
		lctx := woos.ListenerCtx{Port: port, Owner: owner}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), woos.ListenerCtxKey, lctx)))
	})
	srv := &http3.Server{
		Addr:        addr,
		Handler:     wrappedHandler,
		TLSConfig:   serverTLSCfg,
		ConnContext: tracker.QUICConnContext,
	}
	return &H3Listener{Srv: srv, Tracker: tracker, Sockets: m.cfg.Resource.Sockets}
}

func (m *Manager) wasmManager(cfg *alaye.Wasm, key string) (*wasm.Manager, error) {
	if v, ok := m.wasmCache.Load(key); ok {
		return v.(*wasm.Manager), nil
	}
	mgr, err := wasm.NewManager(context.Background(), m.cfg.Resource.Logger, cfg)
	if err != nil {
		return nil, err
	}
	if actual, loaded := m.wasmCache.LoadOrStore(key, mgr); loaded {
		mgr.Close(context.Background())
		return actual.(*wasm.Manager), nil
	}
	return mgr, nil
}

func (m *Manager) wasmCleanup() {
	m.wasmCache.Range(func(key, value any) bool {
		if mgr, ok := value.(*wasm.Manager); ok {
			mgr.Close(context.Background())
		}
		m.wasmCache.Delete(key)
		return true
	})
}

func groupTCPRoutesByListen(hosts map[string]*alaye.Host) map[string][]alaye.Proxy {
	tcpGroups := make(map[string][]alaye.Proxy)
	for _, host := range hosts {
		for i := range host.Proxies {
			p := host.Proxies[i]
			if !p.IsUDP() {
				tcpGroups[p.Listen] = append(tcpGroups[p.Listen], p)
			}
		}
	}
	return tcpGroups
}

func groupUDPRoutesByListen(hosts map[string]*alaye.Host) map[string][]alaye.Proxy {
	udpGroups := make(map[string][]alaye.Proxy)
	for _, host := range hosts {
		for i := range host.Proxies {
			p := host.Proxies[i]
			if p.IsUDP() {
				udpGroups[p.Listen] = append(udpGroups[p.Listen], p)
			}
		}
	}
	return udpGroups
}

func buildGlobalRateLimiter(global *alaye.Global, ipMgr *zulu.IPManager, sharedState woos.SharedState, logger ...*ll.Logger) *ratelimit.RateLimiter {
	if global == nil || !global.RateLimits.Enabled.Active() || len(global.RateLimits.Rules) == 0 {
		return nil
	}
	rlc := global.RateLimits
	policy := func(r *http.Request) (bucket string, pol ratelimit.RatePolicy, ok bool) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/.well-known/acme-challenge/") {
			return def.BucketACME, ratelimit.RatePolicy{}, false
		}
		for _, rule := range rlc.Rules {
			if len(rule.Methods) > 0 {
				methodMatch := false
				for _, m := range rule.Methods {
					if strings.EqualFold(m, r.Method) {
						methodMatch = true
						break
					}
				}
				if !methodMatch {
					continue
				}
			}
			if len(rule.Prefixes) > 0 {
				prefixMatch := false
				for _, pref := range rule.Prefixes {
					if strings.HasPrefix(p, pref) {
						prefixMatch = true
						break
					}
				}
				if !prefixMatch {
					continue
				}
			}
			ruleName := rule.Name
			if ruleName == "" {
				ruleName = "global_default"
			}
			return ruleName, ratelimit.RatePolicy{
				Requests: rule.Requests,
				Window:   rule.Window.StdDuration(),
				Burst:    rule.Burst,
				KeySpec:  rule.Key,
			}, true
		}
		return "", ratelimit.RatePolicy{}, false
	}
	return ratelimit.New(ratelimit.Config{
		TTL:         rlc.TTL.StdDuration(),
		MaxEntries:  rlc.MaxEntries,
		Policy:      policy,
		IPManager:   ipMgr,
		SharedState: sharedState,
		Logger:      optionalLogger(logger),
	})
}

// buildDNSBlocklist constructs a *dnsblock.Blocklist from the given DNSBlock
// config. It loads inline domains, local files, and remote URLs synchronously
// at startup. Remote URL refresh is started in the background using a
// context tied to the manager's lifetime — currently using context.Background()
// since the manager does not expose a context; a future refactor may thread
// one through.
//
// Returns nil if no entries were loaded (disabled or empty config).
func buildDNSBlocklist(cfg alaye.DNSBlock, logger *ll.Logger) *dnsblock.Blocklist {
	bl := dnsblock.New(logger)

	// Inline domains
	if len(cfg.Domains) > 0 {
		bl.AddSlice(cfg.Domains)
	}

	// Local files
	for _, path := range cfg.Files {
		if err := bl.LoadFile(path); err != nil {
			logger.Fields("file", path, "err", err).Warn("dnsblock: failed to load file")
		}
	}

	// Remote URLs — loaded synchronously at startup, then refreshed in background
	for _, rawURL := range cfg.URLs {
		if err := bl.LoadURL(context.Background(), rawURL); err != nil {
			logger.Fields("url", rawURL, "err", err).Warn("dnsblock: failed to load URL")
		}
	}

	// Start background refresh for remote URLs
	if len(cfg.URLs) > 0 && cfg.Refresh > 0 {
		bl.Refresh(context.Background(), cfg.Refresh.StdDuration())
	}

	total := bl.Len() + bl.SuffixLen()
	if total == 0 {
		logger.Warn("dnsblock: enabled but no domains loaded")
		return bl // return anyway — may be useful as an empty list
	}

	logger.Fields(
		"exact", bl.Len(),
		"suffix", bl.SuffixLen(),
		"files", len(cfg.Files),
		"urls", len(cfg.URLs),
		"mode", cfg.Mode,
	).Info("dnsblock: blocklist ready")

	return bl
}
