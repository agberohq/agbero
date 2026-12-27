package xhttp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/olekukonko/errors"
	"github.com/olekukonko/jack"
	"github.com/olekukonko/ll"
	"github.com/yookoala/gofast"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/woos"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/handlers/upstream"
	"github.com/agberohq/agbero/internal/hub/resource"
	"github.com/agberohq/agbero/internal/pkg/health"
	"github.com/agberohq/agbero/internal/pkg/safedial"
)

type Backend struct {
	upstream.Base

	// Proxy is non-nil for http:// and https:// backends.
	Proxy *httputil.ReverseProxy
	// FastCGI is non-nil for cgi:// backends.
	FastCGI http.Handler
	Abort   *health.EarlyAbortController

	stop     chan struct{}
	stopOnce sync.Once
	Cond     *Conditions
	logger   *ll.Logger

	hcConfig     *alaye.HealthCheck
	routeDomains []string
	Fallback     http.Handler

	// bulkheadPartition and resource let ServeHTTP acquire a bulkhead slot
	// per route without a separate middleware wrapper.
	bulkheadPartition string
	hedger            *jack.Hedger
	resource          *resource.Resource

	// streaming mirrors the route's `streaming { enabled = true }` setting. The
	// listener's WriteTimeout bounds the whole response and ReadTimeout the whole
	// request, both of which kill long-lived streams and slow uploads. When set,
	// ServeHTTP clears those connection deadlines for this request.
	streaming bool
}

// NewBackend constructs an HTTP reverse proxy backend from the given config.
// Logger is sourced from Resource.Logger — no separate logger parameter is needed.
//
// Supported address schemes:
//
//	http://host:port   — plain HTTP reverse proxy (default when no scheme given)
//	https://host:port  — TLS HTTP reverse proxy
//	cgi://host:port    — FastCGI backend over TCP
//	cgi://unix:/path   — FastCGI backend over UNIX domain socket
func NewBackend(xhttpCfg ConfigBackend) (*Backend, error) {
	if xhttpCfg.Server.IsFastCGI() {
		return newFastCGIBackend(xhttpCfg)
	}
	return newHTTPBackend(xhttpCfg)
}

// Drain waits for in-flight requests to complete up to the given timeout.
func (b *Backend) Drain(timeout time.Duration) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.Now().Add(timeout)
	for {
		if b.Activity.InFlight.Load() <= 0 {
			break
		}
		if time.Now().After(deadline) {
			b.logger.Fields("backend", b.Address, "in_flight", b.Activity.InFlight.Load()).Warn("backend drain timeout, force closing")
			break
		}
		<-ticker.C
	}
}

// RouteDomains returns the domains this backend serves.
func (b *Backend) RouteDomains() []string {
	return b.routeDomains
}

// ServeHTTP proxies the request to the upstream backend.
// Applies circuit breaker and early abort checks before forwarding.
// For cgi:// backends, WebSocket upgrade requests are rejected immediately
// with 501 Not Implemented — the FastCGI protocol cannot tunnel WebSockets.
func (b *Backend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if b.streaming {
		// http.Server.WriteTimeout is a deadline on the entire response write, and
		// ReadTimeout on the entire request read — neither can be outlasted by a
		// media pull, SSE feed or long upload even when the route's own request
		// timeout allows it. Clear both for opted-in streaming routes; the route
		// timeout still bounds the handler context. ResponseController walks the
		// wrapper chain, so every ResponseWriter wrapper must implement Unwrap().
		// Errors are expected when an enclosing wrapper (notably the Coraza WAF
		// middleware) does not implement Unwrap(); wrapHandler clears the same
		// deadlines above every wrapper, so a failure here is not fatal. This call
		// still covers direct Backend callers that have no route chain.
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Time{})
		_ = rc.SetReadDeadline(time.Time{})
	}

	// FastCGI does not support WebSocket upgrades.
	if b.FastCGI != nil && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "WebSocket upgrades are not supported on FastCGI backends", http.StatusNotImplemented)
		return
	}

	if b.Abort.ShouldAbort(b.HealthScore) {
		if b.Fallback != nil {
			b.Fallback.ServeHTTP(w, r)
		} else {
			http.Error(w, "Service Unavailable (Health)", http.StatusServiceUnavailable)
		}
		return
	}

	// Acquire a bulkhead slot for this route partition when configured.
	// This gives per-route concurrency isolation — a slow backend can only
	// consume its own partition budget, not the entire proxy's connections.
	// Long-lived connections are mostly idle and must not use the budget up.
	if b.bulkheadPartition != "" && b.resource != nil && b.resource.Bulkhead != nil && !b.streaming && !isLongLived(r) {
		slots := b.resource.Bulkhead.Gate(b.bulkheadPartition)
		if err := slots.Enter(r.Context()); err != nil {
			if b.Fallback != nil {
				b.Fallback.ServeHTTP(w, r)
			} else {
				http.Error(w, "Service Unavailable (Bulkhead Full)", http.StatusServiceUnavailable)
			}
			return
		}
		defer slots.Leave()
	}

	b.serveInner(w, r)
}

// Stop closes the backend and drains the transport idle connections.
func (b *Backend) Stop() {
	b.stopOnce.Do(func() {
		close(b.stop)
		if b.HasProber {
			if doc, ok := b.Doctor().(*jack.Doctor); ok && doc != nil {
				doc.Stop(b.PatientID)
			}
		}
		if b.Proxy != nil {
			if tp, ok := b.Proxy.Transport.(*http.Transport); ok {
				tp.CloseIdleConnections()
			}
		}
	})
}

func (b *Backend) initHealth(res *resource.Resource, targetURL string) error {
	if !b.HasProber {
		return nil
	}
	if res.Doctor == nil {
		return errors.New("doctor is nil")
	}
	probeCfg := health.DefaultProbeConfig()
	if b.hcConfig.Path != "" {
		probeCfg.Path = b.hcConfig.Path
	}
	if b.hcConfig.Interval > 0 {
		probeCfg.StandardInterval = b.hcConfig.Interval.StdDuration()
	}
	if b.hcConfig.Timeout > 0 {
		probeCfg.Timeout = b.hcConfig.Timeout.StdDuration()
	}
	headers := http.Header{}
	hostHeader := ""
	for k, v := range b.hcConfig.Headers {
		if k == "Host" {
			hostHeader = v
		} else {
			headers.Set(k, v)
		}
	}
	if hostHeader == "" && len(b.routeDomains) > 0 && b.routeDomains[0] != "*" {
		hostHeader = b.routeDomains[0]
	}

	probeClient := &http.Client{
		Timeout: probeCfg.Timeout,
	}
	if b.Proxy != nil {
		probeClient.Transport = b.Proxy.Transport
	} else {
		probeClient.Transport = res.Transport
	}
	executor := &HTTPExecutor{
		URL:            targetURL,
		Method:         b.hcConfig.Method,
		Client:         probeClient,
		Header:         headers,
		Host:           hostHeader,
		ExpectedStatus: b.hcConfig.ExpectedStatus,
		ExpectedBody:   b.hcConfig.ExpectedBody,
	}
	return b.RegisterHealth(probeCfg, func(ctx context.Context) error {
		success, latency, err := executor.Probe(ctx)
		b.HealthScore.Update(health.Record{
			ProbeLatency: latency,
			ProbeSuccess: success,
			ConnHealth:   100,
			PassiveRate:  b.HealthScore.PassiveErrorRate(),
		})
		if !success {
			if err != nil {
				return err
			}
			return errors.New("http probe failed")
		}
		return nil
	}, nil)
}

// serveInner executes the actual proxied request, wrapped in the circuit
// breaker and optional hedger. Separated from ServeHTTP so the bulkhead
// callback can call it cleanly without nesting closures.
// WrapWithBreaker handles the circuit check internally via AcquireCircuit —
// no need for a separate pre-check here.
func (b *Backend) serveInner(w http.ResponseWriter, r *http.Request) {
	release, err := b.AcquireSem(r.Context())
	if err != nil {
		if b.Fallback != nil {
			b.Fallback.ServeHTTP(w, r)
		} else {
			http.Error(w, "Service Unavailable (Capacity)", http.StatusServiceUnavailable)
		}
		return
	}
	defer release()

	start := time.Now()
	b.Activity.StartRequest()

	var actualWriter http.ResponseWriter = w
	var sw *basicStatusWriter

	if _, ok := w.(*zulu.ResponseWriter); !ok {
		sw = basicStatusWriterPool.Get().(*basicStatusWriter)
		sw.ResponseWriter = w
		sw.code.Store(200)
		actualWriter = sw
	}

	isWebSocket := strings.EqualFold(r.Header.Get(def.HeaderKeyUpgrade), "websocket")
	if isWebSocket {
		b.Activity.AddWebSocket(1)
		defer b.Activity.AddWebSocket(-1)
	}

	// A hedged request may run twice concurrently. httputil.ReverseProxy mutates
	// request headers (X-Forwarded-For), so each attempt needs its own request
	// and header map. Bodies are never hedged: duplicating one needs buffering.
	bodyHedgingSafe := r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0
	useHedger := b.hedger != nil && bodyHedgingSafe && !isWebSocket

	proxyWriter := actualWriter
	var activityWriter *activityResponseWriter
	if b.Activity != nil {
		activityWriter = &activityResponseWriter{ResponseWriter: actualWriter, activity: b.Activity, start: start}
		proxyWriter = activityWriter
	}

	// doProxy executes a single attempt. Each hedged goroutine gets its own
	// backendState so the loser's ErrorHandler cannot corrupt the winner.
	doProxy := func(ctx context.Context, w http.ResponseWriter, hedged bool, race *hedgeState, id int32) (err error) {
		// httputil.ReverseProxy panics with http.ErrAbortHandler when copying a
		// response body fails. net/http recovers that on the serving goroutine,
		// but a hedged attempt runs in a jack-owned goroutine where an
		// unrecovered ErrAbortHandler terminates the process. Record the abort
		// for the winner so the serving goroutine can re-raise it.
		if hedged {
			defer func() {
				if rec := recover(); rec != nil {
					if rec == http.ErrAbortHandler && race != nil {
						race.markAborted(id)
					}
					err = errors.Newf("hedged proxy panic: %v", rec)
				}
			}()
		}
		state := backendStatePool.Get().(*backendState)
		state.failed = false
		defer backendStatePool.Put(state)

		req := r.WithContext(context.WithValue(ctx, backendCtxKey{}, state))
		if hedged {
			req = r.Clone(context.WithValue(ctx, backendCtxKey{}, state))
			req.Header = r.Header.Clone()
			if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
				req.Body = http.NoBody
			}
		}

		if b.FastCGI != nil {
			b.FastCGI.ServeHTTP(w, req)
		} else {
			b.Proxy.ServeHTTP(w, req)
		}

		failed := state.failed
		if rw, ok := actualWriter.(*zulu.ResponseWriter); ok {
			if rw.StatusCode == http.StatusBadGateway ||
				rw.StatusCode == http.StatusServiceUnavailable ||
				rw.StatusCode == http.StatusGatewayTimeout {
				failed = true
			}
		} else if sw != nil {
			code := sw.code.Load()
			if code == http.StatusBadGateway ||
				code == http.StatusServiceUnavailable ||
				code == http.StatusGatewayTimeout {
				failed = true
			}
		}
		if failed {
			return errors.New("upstream error")
		}
		return nil
	}

	var breakerErr error

	var hedgeRace *hedgeState
	if useHedger {
		hedgeRace = &hedgeState{}
		var attempt atomic.Int32

		_, breakerErr = b.hedger.Do(r.Context(), func(ctx context.Context) (any, error) {
			id := attempt.Add(1)
			hw := &hedgeWriter{
				ResponseWriter: proxyWriter,
				state:          hedgeRace,
				id:             id,
			}
			return nil, b.WrapWithBreaker(ctx, func(c context.Context) error {
				return doProxy(c, hw, true, hedgeRace, id)
			})
		})
		// Close the race before returning the shared writer to the pool. Any
		// late loser now discards instead of touching a released writer.
		hedgeRace.close()
	} else {
		breakerErr = b.WrapWithBreaker(r.Context(), func(c context.Context) error {
			return doProxy(c, proxyWriter, false, nil, 0)
		})
	}

	hedgeAborted := hedgeRace != nil && hedgeRace.isAborted()

	dur := time.Since(start)
	requestDuration := dur
	if activityWriter != nil {
		if hs := activityWriter.handshakeUs.Load(); hs > 0 {
			requestDuration = time.Duration(hs) * time.Microsecond
		}
	}
	failed := breakerErr != nil
	b.Activity.EndRequest(requestDuration.Microseconds(), failed)

	if sw != nil {
		sw.ResponseWriter = nil
		basicStatusWriterPool.Put(sw)
	}

	if b.HealthScore != nil {
		b.HealthScore.RecordPassiveRequest(!failed)
	}

	// RecordResult manages the circuit trip timestamp without double-counting —
	// EndRequest already incremented Activity.Failures above.
	if justTripped := b.RecordResult(!failed); justTripped {
		b.logger.Fields("backend", b.Address, "threshold", b.CBThreshold).Warn("circuit breaker tripped")
	}

	if hedgeAborted {
		// A hedged winner already committed the response headers/body and then
		// hit a copy error. Let net/http close the client connection instead of
		// returning as if the response completed. Outside a real HTTP server
		// there is no per-request recovery, so never panic a library caller.
		if r.Context().Value(http.ServerContextKey) != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}

	if errors.Is(breakerErr, jack.ErrBreakerOpen) {
		if b.Fallback != nil {
			b.Fallback.ServeHTTP(w, r)
		} else {
			http.Error(w, "Service Unavailable (Circuit Breaker)", http.StatusServiceUnavailable)
		}
		return
	}

	if failed {
		b.logger.Fields("backend", b.Address, "state", b.BreakerState()).Debug("backend request failed")
	}
}

// fcgiBuildTrusted returns a gofast Middleware (func(SessionHandler) SessionHandler)
// that injects proxy-controlled FastCGI parameters which have no safe
// HTTP-header equivalent. It is constructed per-request, capturing the live
// *http.Request as a closure so the params can be read before the session chain
// runs — gofast.SessionHandler does not expose the *http.Request directly.
//
// These values are set as plain FastCGI params (not HTTP_* headers), so they
// arrive in the backend's CGI environment under their canonical names regardless
// of what the client sent. A client cannot override REMOTE_ADDR or HTTPS by
// crafting an HTTP header — the FastCGI protocol transmits client HTTP headers
// under the HTTP_ prefix, which is a different namespace.
//
//   - REMOTE_ADDR      true client IP, resolved before X-Forwarded-For was
//     stripped (prevents LB IP reaching application rate-limiters).
//   - HTTPS            "on" when the client-facing connection was TLS.
//     Go's net/http/fcgi surfaces this on Request.TLS.
//   - SERVER_SOFTWARE  proxy identity string in backend server logs.
//   - SERVER_PORT      actual listener port from ListenerCtx, overriding the
//     port BasicParamsMap may have guessed from the Host header.
func fcgiBuildTrusted(r *http.Request, clientIP string) gofast.Middleware {
	return func(inner gofast.SessionHandler) gofast.SessionHandler {
		return func(client gofast.Client, req *gofast.Request) (*gofast.ResponsePipe, error) {
			// REMOTE_ADDR — override the raw socket IP set by gofast.MapRemoteHost.
			// When Agbero is behind a load balancer, the socket IP is the LB's
			// address. clientIP was resolved from X-Forwarded-For/X-Real-IP
			// (trusted-proxy-aware) before those headers were sanitized, so PHP
			// always receives the genuine end-user IP regardless of topology.
			if clientIP != "" {
				req.Params["REMOTE_ADDR"] = clientIP
			}

			// HTTPS — structural equivalent of X-Forwarded-Proto but unforgeable.
			if r.TLS != nil {
				req.Params["HTTPS"] = "on"
			}

			// SERVER_SOFTWARE — proxy identity in backend logs / server-detection.
			req.Params["SERVER_SOFTWARE"] = fmt.Sprintf("%s/fastcgi", def.Name)

			// SERVER_PORT — use the port the listener actually bound to when we
			// know it, overriding whatever BasicParamsMap derived from Host.
			if lctx, ok := r.Context().Value(woos.ListenerCtxKey).(woos.ListenerCtx); ok && lctx.Port != "" {
				req.Params["SERVER_PORT"] = lctx.Port
			}

			return inner(client, req)
		}
	}
}

// isLongLived reports whether the client asks for a WebSocket or an event stream.
func isLongLived(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get(def.HeaderKeyUpgrade), "websocket") ||
		strings.Contains(r.Header.Get("Accept"), "text/event-stream")
}

// newFastCGIBackend handles cgi:// backends.
//
// FastCGI provides two security properties that HTTP reverse proxying cannot:
//
// Explicit message framing — no request-smuggling / desync attacks.
// Structural parameter separation — proxy-injected values (REMOTE_ADDR,
//
//	HTTPS, SERVER_NAME, …) are sent as plain FastCGI params; client-supplied
//	HTTP headers are always prefixed with HTTP_, making header injection
//	structurally impossible rather than something to be blocked by a blocklist.
//
// The gofast session chain used here mirrors the PHP chain in the web handler
// (BasicParamsMap → MapHeader → MapRemoteHost) but intentionally omits
// NewPHPFS: there is no filesystem mapping for a generic application backend.
//
// WebSockets are rejected at connection time — the FastCGI protocol has no
// mechanism to tunnel them.
func newFastCGIBackend(xhttpCfg ConfigBackend) (*Backend, error) {
	network, address := xhttpCfg.Server.FastCGINetwork()
	if network == "" || strings.TrimSpace(address) == "" {
		return nil, def.ErrFastCGIMissingHost
	}

	cond, err := NewConditions(xhttpCfg.Server.Criteria)
	if err != nil {
		return nil, err
	}

	route := xhttpCfg.Route
	if route == nil {
		route = &alaye.Route{Path: "/"}
	}

	logger := xhttpCfg.Resource.Logger
	if logger == nil {
		logger = ll.New("backend").Disable()
	}

	domain := "*"
	if len(xhttpCfg.Domains) > 0 && xhttpCfg.Domains[0] != "" {
		domain = xhttpCfg.Domains[0]
	}

	statsKey := route.KeyBackend(domain, xhttpCfg.Server.Address.String())

	cbThreshold := int64(def.DefaultCircuitBreakerThreshold)
	if route.CircuitBreaker.Threshold > 0 {
		cbThreshold = int64(route.CircuitBreaker.Threshold)
	}

	hasProber := route.HealthCheck.Enabled.Active() || (route.HealthCheck.Enabled == expect.Unknown && route.HealthCheck.Path != "")

	baseCfg := upstream.Config{
		Address:        xhttpCfg.Server.Address.String(),
		Weight:         xhttpCfg.Server.Weight,
		MaxConnections: xhttpCfg.Server.MaxConnections,
		CBThreshold:    cbThreshold,
		HasProber:      hasProber,
		StatsKey:       statsKey,
		Resource:       xhttpCfg.Resource,
	}

	base, err := upstream.NewBase(baseCfg)
	if err != nil {
		return nil, err
	}

	b := &Backend{
		Base:     base,
		Cond:     cond,
		hcConfig: &route.HealthCheck,
		logger:   logger,
		stop:     make(chan struct{}),
		Fallback: xhttpCfg.Fallback,
	}

	if len(xhttpCfg.Domains) > 0 {
		b.routeDomains = make([]string, len(xhttpCfg.Domains))
		copy(b.routeDomains, xhttpCfg.Domains)
	}

	b.Abort = health.NewEarlyAbortController(b.Weights.EarlyAbortEnabled)

	// Build the gofast client factory for this backend's network/address.
	// Unix-socket FastCGI backends (network == "unix") never go through the
	// network stack's DNS/IP path, so SSRF protection is not applicable there.
	// TCP FastCGI backends use the same safedial dialer as HTTP backends when
	// EnforceSSRF is set (always true for Auto-API-registered routes).
	var connFactory gofast.ConnFactory
	if xhttpCfg.EnforceSSRF && network == "tcp" {
		safeDialer := safedial.New(&net.Dialer{Timeout: def.BackendDialTimeout}, "fastcgi")
		connFactory = func() (net.Conn, error) {
			return safeDialer(context.Background(), network, address)
		}
	} else {
		connFactory = gofast.SimpleConnFactory(network, address)
	}
	clientFactory := gofast.SimpleClientFactory(connFactory)

	// b.FastCGI is a thin http.Handler wrapper around gofast. The session
	// chain (BasicParamsMap → MapHeader → MapRemoteHost) is rebuilt per
	// request so that fcgiBuildSession can capture the live *http.Request and
	// inject trusted proxy params (HTTPS, SERVER_PORT, SERVER_SOFTWARE) that
	// have no HTTP-header equivalent, before the chain reads from r.
	//
	// NewPHPFS is deliberately absent — it maps SCRIPT_FILENAME from the
	// filesystem and is only meaningful for PHP-FPM file serving.
	b.FastCGI = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		// Resolve the true client IP from the original request BEFORE header
		// sanitization strips X-Forwarded-For and X-Real-IP.
		clientIP := zulu.IP.ClientIP(r)

		// Strip headers that gofast.MapHeader would convert into dangerous CGI
		// environment variables. Most critically, this prevents CVE-2016-5385
		// (HTTPoxy): a client-sent "Proxy" header becomes HTTP_PROXY, which many
		// runtimes use as their outbound proxy — letting an attacker intercept all
		// backend outbound traffic. See def.DangerousFastCGIHeaders for the full list.
		safeReq := r.Clone(r.Context())
		safeReq.Header = woos.SanitizeFastCGIHeaders(r)
		sess := gofast.Chain(
			gofast.BasicParamsMap,
			gofast.MapHeader,
			gofast.MapRemoteHost,
			fcgiBuildTrusted(r, clientIP),
		)(gofast.BasicSession)
		gofast.NewHandler(sess, clientFactory).ServeHTTP(w, safeReq)
	})

	logger.Fields(
		"backend", xhttpCfg.Server.Address.String(),
		"network", network,
		"address", address,
	).Info("FastCGI backend configured")

	// Register the health check prober if configured. This was missing from
	// the original implementation — without it, any health_check block on a
	// cgi:// backend is silently ignored and the backend permanently stays in
	// the Healthy state until passive failures trip the circuit breaker.
	//
	// For TCP FastCGI backends the probe URL is constructed as
	// http://address/<hcPath>. For UNIX socket backends the address is not
	// a usable HTTP target, so the probe is only registered when an explicit
	// health check path is configured that can be formed into a URL.
	if b.HasProber {
		hcURL := (&url.URL{Scheme: "http", Host: address}).ResolveReference(&url.URL{Path: b.hcConfig.Path}).String()
		if err := b.initHealth(xhttpCfg.Resource, hcURL); err != nil {
			b.logger.Fields("backend", b.Address, "err", err).Warn("failed to initialize health check")
		}
	}

	return b, nil
}

// newHTTPBackend handles http:// and https:// backends — the original path.
func newHTTPBackend(xhttpCfg ConfigBackend) (*Backend, error) {
	u, err := xhttpCfg.Server.Address.URL()
	if err != nil {
		return nil, err
	}
	if u.Scheme == "" {
		return nil, errors.Newf("%w :(http or https)", def.ErrBackendMissingScheme)
	}
	if u.Host == "" {
		return nil, def.ErrBackendMissingHost
	}
	switch u.Scheme {
	case def.Http, def.Https:
	default:
		return nil, errors.Newf("%w: %q", def.ErrBackendBadScheme, u.Scheme)
	}

	cond, err := NewConditions(xhttpCfg.Server.Criteria)
	if err != nil {
		return nil, err
	}

	route := xhttpCfg.Route
	if route == nil {
		route = &alaye.Route{Path: "/"}
	}

	logger := xhttpCfg.Resource.Logger
	if logger == nil {
		logger = ll.New("backend").Disable()
	}

	domain := "*"
	if len(xhttpCfg.Domains) > 0 && xhttpCfg.Domains[0] != "" {
		domain = xhttpCfg.Domains[0]
	}

	statsKey := route.KeyBackend(domain, xhttpCfg.Server.Address.String())

	cbThreshold := int64(def.DefaultCircuitBreakerThreshold)
	if route.CircuitBreaker.Threshold > 0 {
		cbThreshold = int64(route.CircuitBreaker.Threshold)
	}

	hasProber := route.HealthCheck.Enabled.Active() || (route.HealthCheck.Enabled == expect.Unknown && route.HealthCheck.Path != "")

	baseCfg := upstream.Config{
		Address:        xhttpCfg.Server.Address.String(),
		Weight:         xhttpCfg.Server.Weight,
		MaxConnections: xhttpCfg.Server.MaxConnections,
		CBThreshold:    cbThreshold,
		HasProber:      hasProber,
		StatsKey:       statsKey,
		Resource:       xhttpCfg.Resource,
	}

	base, err := upstream.NewBase(baseCfg)
	if err != nil {
		return nil, err
	}

	b := &Backend{
		Base:              base,
		Cond:              cond,
		hcConfig:          &route.HealthCheck,
		logger:            logger,
		stop:              make(chan struct{}),
		Fallback:          xhttpCfg.Fallback,
		bulkheadPartition: xhttpCfg.BulkheadPartition,
		resource:          xhttpCfg.Resource,
		streaming:         xhttpCfg.Server.Streaming.Enabled.Active(),
	}

	if xhttpCfg.UseHedger && xhttpCfg.Resource != nil && xhttpCfg.Resource.Hedger != nil {
		b.hedger = xhttpCfg.Resource.Hedger
	}

	if len(xhttpCfg.Domains) > 0 {
		b.routeDomains = make([]string, len(xhttpCfg.Domains))
		copy(b.routeDomains, xhttpCfg.Domains)
	}

	b.Abort = health.NewEarlyAbortController(b.Weights.EarlyAbortEnabled)

	rp := &httputil.ReverseProxy{
		BufferPool: proxyBufPool,
	}
	t := xhttpCfg.Resource.Transport.Clone()
	t.Proxy = nil
	t.ExpectContinueTimeout = 0
	// If a tunnel pool is configured, replace DialContext so all outbound
	// connections route through the SOCKS5 proxy pool.
	// Otherwise, install the SSRF-safe dialer unless the operator has
	// explicitly opted out via Security.AllowPrivateBackends.
	// Dynamic routes registered via the Auto API always use the safe dialer
	// (AllowPrivateBackends is never set on auto-registered ConfigBackend).
	if xhttpCfg.TunnelPool != nil {
		t = xhttpCfg.TunnelPool.WrapTransport(t)
	} else if xhttpCfg.EnforceSSRF {
		t.DialContext = safedial.New(&net.Dialer{
			Timeout:   def.DefaultTransportDialTimeout,
			KeepAlive: def.DefaultTransportKeepAlive,
		}, "backend")
	}
	if xhttpCfg.Server.Streaming.Enabled.Active() {
		t.ResponseHeaderTimeout = 0
		rp.FlushInterval = xhttpCfg.Server.Streaming.EffectiveFlushInterval()
		if rp.FlushInterval <= 0 {
			rp.FlushInterval = -1
		}
	} else {
		rp.FlushInterval = 0
	}
	rp.Transport = t

	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, context.Canceled) {
			b.logger.Fields("backend", u.Host, "remote", r.RemoteAddr).Debug("client disconnected early")
			w.WriteHeader(499)
			return
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			http.Error(w, "Gateway Timeout", http.StatusGatewayTimeout)
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			http.Error(w, "Gateway Timeout", http.StatusGatewayTimeout)
			return
		}
		if err != nil && strings.Contains(err.Error(), "request body too large") {
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		if state, ok := r.Context().Value(backendCtxKey{}).(*backendState); ok {
			state.failed = true
		}
		b.logger.Fields("backend", u.Host, "err", err).Error("proxy dial error")
		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Grpc-Status", "14")
			w.Header().Set("Grpc-Message", "upstream backend unavailable")
			w.WriteHeader(http.StatusOK)
			return
		}
		if b.Fallback != nil {
			b.Fallback.ServeHTTP(w, r)
			return
		}
		http.Error(w, "Bad Proxy", http.StatusBadGateway)
	}

	rp.Rewrite = func(pr *httputil.ProxyRequest) {
		pr.Out.URL.Scheme = u.Scheme
		pr.Out.URL.Host = u.Host
		pr.Out.URL.User = u.User
		apath := u.EscapedPath()
		bpath := pr.In.URL.EscapedPath()
		aslash := strings.HasSuffix(apath, "/")
		bslash := strings.HasPrefix(bpath, "/")
		switch {
		case aslash && bslash:
			pr.Out.URL.Path = u.Path + pr.In.URL.Path[1:]
			pr.Out.URL.RawPath = apath + bpath[1:]
		case !aslash && !bslash:
			pr.Out.URL.Path = u.Path + "/" + pr.In.URL.Path
			pr.Out.URL.RawPath = apath + "/" + bpath
		default:
			pr.Out.URL.Path = u.Path + pr.In.URL.Path
			pr.Out.URL.RawPath = apath + bpath
		}
		targetQuery := u.RawQuery
		inQuery := pr.In.URL.RawQuery
		if targetQuery == "" || inQuery == "" {
			pr.Out.URL.RawQuery = targetQuery + inQuery
		} else {
			pr.Out.URL.RawQuery = targetQuery + "&" + inQuery
		}
		if _, ok := pr.Out.Header["User-Agent"]; !ok {
			pr.Out.Header.Set("User-Agent", "")
		}
		pr.Out.Host = u.Host
		pr.SetXForwarded()
		isWebSocket := strings.EqualFold(pr.In.Header.Get("Upgrade"), "websocket")
		if isWebSocket {
			pr.Out.Header.Set("Upgrade", "websocket")
			pr.Out.Header.Set("Connection", "Upgrade")
			for _, h := range hopHeaders {
				if h != def.HeaderKeyUpgrade && h != def.HeaderKeyConnection {
					pr.Out.Header.Del(h)
				}
			}
		} else {
			for _, h := range hopHeaders {
				pr.Out.Header.Del(h)
			}
		}
		proto := def.Http
		if pr.In.TLS != nil {
			proto = def.Https
		}
		pr.Out.Header.Set(def.HeaderXForwardedHost, pr.In.Host)
		pr.Out.Header.Set(def.HeaderXForwardedProto, proto)
		pr.Out.Header.Set(def.HeaderXForwardedServer, def.Name)
		if lctx, ok := pr.Out.Context().Value(woos.ListenerCtxKey).(woos.ListenerCtx); ok && lctx.Port != "" {
			pr.Out.Header.Set("X-Forwarded-Port", lctx.Port)
		}
	}

	b.Proxy = rp

	if err := b.initHealth(xhttpCfg.Resource, u.ResolveReference(&url.URL{Path: b.hcConfig.Path}).String()); err != nil {
		b.logger.Fields("backend", b.Address, "err", err).Warn("failed to initialize health check")
	}

	return b, nil
}
