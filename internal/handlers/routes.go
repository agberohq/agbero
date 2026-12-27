package handlers

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/woos"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/handlers/web"
	"github.com/agberohq/agbero/internal/handlers/xhttp"
	"github.com/agberohq/agbero/internal/handlers/xserverless"
	resource "github.com/agberohq/agbero/internal/hub/resource"
	"github.com/agberohq/agbero/internal/middleware/attic"
	"github.com/agberohq/agbero/internal/middleware/auth"
	"github.com/agberohq/agbero/internal/middleware/compress"
	"github.com/agberohq/agbero/internal/middleware/cors"
	"github.com/agberohq/agbero/internal/middleware/errorpages"
	"github.com/agberohq/agbero/internal/middleware/headers"
	"github.com/agberohq/agbero/internal/middleware/ipallow"
	"github.com/agberohq/agbero/internal/middleware/nonce"
	"github.com/agberohq/agbero/internal/middleware/ratelimit"
	"github.com/agberohq/agbero/internal/middleware/rewrite"
	"github.com/agberohq/agbero/internal/middleware/waf"
	"github.com/agberohq/agbero/internal/pkg/tunnel"
	"github.com/agberohq/agbero/internal/pkg/wellknown"
	"github.com/olekukonko/ll"
)

type Route struct {
	handler   http.Handler
	Backends  []*xhttp.Backend
	Proxy     *xhttp.Proxy
	ipMgr     *zulu.IPManager
	global    *alaye.Global
	resource  *resource.Resource
	lastTouch atomic.Int64
}

func NewRoute(cfg resource.Proxy, route *alaye.Route) *Route {
	if route == nil {
		return FallbackRoute("nil route")
	}
	if err := cfg.Validate(); err != nil {
		return FallbackRoute("invalid config: " + err.Error())
	}
	// Apply defaults for callers that build a route outside discovery (tests,
	// programmatic routes). discovery applies them exactly once at publication
	// time (loadOne / LoadStatic / Host.Set / handleRouteUpdate), so for real
	// config this is a no-op; the build mutex in routeBuilder keeps two
	// concurrent cold builds of the same route from writing here at the same time.
	woos.DefaultRoute(route)
	cfg.Resource.Logger.Fields("path", route.Path, "enabled", route.Enabled).Debug("creating route")
	if err := route.Validate(); err != nil {
		cfg.Resource.Logger.Fields("path", route.Path, "err", err).Error("invalid route config")
		return FallbackRoute("invalid route config: " + err.Error())
	}

	nonceStores := buildNonceStores(route)

	var primary http.Handler
	if route.Serverless.Enabled.Active() {
		primary = xserverless.NewWithNonces(cfg, route, nonceStores)
	} else if route.Web.Root.IsSet() || route.Web.Git.Enabled.Active() || len(route.Web.Mounts) > 0 {
		primary = web.NewWebWithNonces(cfg.Resource, route, cfg.CookMgr, nonceStores)
	} else if len(route.Exposes) > 0 && len(route.Backends.Servers) == 0 && !route.Backends.HasTunnel() {
		// Expose-only route: nothing is served locally.
		primary = http.NotFoundHandler()
	} else {
		return newProxyRoute(cfg, route)
	}

	return wrapHandler(cfg, route, primary)
}

// routeStreams reports whether any backend on the route opts into streaming.
func routeStreams(route *alaye.Route) bool {
	for _, s := range route.Backends.Servers {
		if s.Streaming.Enabled.Active() {
			return true
		}
	}
	return false
}

func wrapHandler(cfg resource.Proxy, route *alaye.Route, primary http.Handler) *Route {
	chain := primary
	ipMgr := zulu.NewIPManager(cfg.Global.Security.Allow.Proxies)

	// ORDERING INVARIANT — read before adding middleware here.
	//
	// This function builds the chain by wrapping: the FIRST middleware applied is
	// the INNERMOST one and therefore the LAST to see a request. The cache must be
	// innermost so that authentication, IP allow-lists, WAF, firewall and rate
	// limiting all run (and can short-circuit) before a cached response can be
	// served. When attic was applied after the auth block it ran *outside* them,
	// which let an anonymous request receive a response cached for an authenticated
	// user (cache key carries no identity material).
	//
	// Execution order, outermost first:
	//   rewrite -> cors -> errorpages -> headers -> compress -> waf -> firewall
	//   -> ratelimit -> oauth -> forward_auth -> basic -> jwt -> ipallow
	//   -> cache(attic) -> backend/web/serverless
	//
	// Pass resource.Background pool so stale-while-revalidate revalidation
	// is submitted to an accountable pool that drains cleanly on shutdown.
	chain = attic.New(&route.Cache, cfg.Resource.Logger,
		attic.WithPool(cfg.Resource.Background),
	)(chain)

	if len(route.AllowedIPs) > 0 {
		chain = ipallow.New(route.AllowedIPs, cfg.Resource.Logger, ipMgr)(chain)
	}
	chain = auth.JWT(&route.JWTAuth)(chain)
	chain = auth.Basic(&route.BasicAuth, cfg.Resource.Logger)(chain)
	chain = auth.Protect(&route.Protect, route.Path, cfg.Resource, cfg.Resource.Logger)(chain)
	chain = auth.Forward(cfg.Resource, &route.ForwardAuth)(chain)
	chain = auth.OAuth(&route.OAuth)(chain)

	if rl := buildRouteLimiter(&route.RateLimit, &cfg.Global.RateLimits, ipMgr, cfg.SharedState, cfg.Resource.Logger); rl != nil {
		chain = rl.Handler(chain)
	}

	// Route-level Firewall: after rate limiting, before WAF. The global
	// firewall engine is reused here with the per-route FirewallRoute context
	// so that route-specific rules (IP blocks, UA bans, etc.) are enforced.
	// Without this, route.Firewall configuration is silently ignored.
	if cfg.Firewall != nil && route.Firewall.Status.Active() {
		chain = cfg.Firewall.Handler(chain, &route.Firewall)
	}

	// WAF: after rate limiting, before cache. Blocked requests never hit the backend or cache.
	wafEngine, err := waf.NewForRoute(waf.RouteConfig{
		Global: &cfg.Global.Security.WAF,
		Route:  &route.WAF,
		Logger: cfg.Resource.Logger,
	})
	if err != nil {
		cfg.Resource.Logger.Fields("path", route.Path, "err", err).Error("waf: failed to build engine, skipping")
	}
	chain = wafEngine.Middleware(chain) // nil-safe: no-op when wafEngine is nil

	chain = headers.Headers(&route.Headers)(chain)
	chain = compress.Compress(route)(chain)

	errCfg := errorpages.Config{
		RoutePages:  route.ErrorPages,
		HostPages:   cfg.Host.ErrorPages,
		GlobalPages: cfg.Global.ErrorPages,
	}
	chain = errorpages.New(errCfg)(chain)
	chain = cors.New(&route.CORS)(chain)
	chain = rewrite.New(cfg.Resource.Logger, route.StripPrefixes, route.Rewrites)(chain)

	// A streaming route must outlive the listener's WriteTimeout (a deadline on
	// the entire response write) and ReadTimeout (the entire request read).
	// Clear both here, outermost in the chain: the Coraza WAF wrapper below this
	// point does not implement Unwrap(), so http.ResponseController cannot reach
	// the connection from the backend handler. The route's timeouts.request still
	// bounds the handler context.
	inner := chain
	chain = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if routeStreams(route) {
			rc := http.NewResponseController(w)
			_ = rc.SetWriteDeadline(time.Time{})
			_ = rc.SetReadDeadline(time.Time{})
		}
		// SSE is self-identifying: clear the deadlines when the Content-Type
		// arrives, so a route that forgot the streaming flag still streams.
		inner.ServeHTTP(newSSEDeadlineWriter(w), r)
	})

	return &Route{
		handler:  chain,
		ipMgr:    ipMgr,
		global:   cfg.Global,
		resource: cfg.Resource,
	}
}

func newProxyRoute(cfg resource.Proxy, route *alaye.Route) *Route {
	var backends []*xhttp.Backend
	for i, backendCfg := range route.Backends.Servers {
		pool, err := resolveTunnelPool(route.Backends, cfg.TunnelPools, cfg.Resource.Logger)
		if err != nil {
			cfg.Resource.Logger.Fields("index", i, "backend", backendCfg.Address.String(), "err", err).Error("failed to resolve tunnel for backend")
			continue
		}
		b, err := xhttp.NewBackend(xhttp.ConfigBackend{
			Server:            backendCfg,
			Route:             route,
			Domains:           cfg.Host.Domains,
			Fallback:          nil,
			Resource:          cfg.Resource,
			TunnelPool:        pool,
			BulkheadPartition: strings.Join(cfg.Host.Domains, ",") + "|" + route.Path,
			UseHedger:         route.Backends.Idempotent,
			EnforceSSRF:       cfg.Global.Security.BlockPrivateBackends || route.EnforceBackendSSRF,
		})
		if err != nil {
			cfg.Resource.Logger.Fields("index", i, "backend", backendCfg.Address.String(), "err", err).Error("failed to create backend")
			continue
		}
		backends = append(backends, b)
	}

	fallbackCfg := resolveFallback(&route.Fallback, &cfg.Global.Fallback)
	var fallbackHandler http.Handler
	if fallbackCfg.IsActive() {
		safeDialer := &net.Dialer{}
		safeTransport := &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, fmt.Errorf("fallback proxy: invalid address %q: %w", addr, err)
				}

				ip := net.ParseIP(host)
				if ip == nil {
					// host is a DNS name — resolve it first.
					// We also apply the same TOCTOU / DNS-rebinding defence used
					// in ssrfSafeDialContext
					addrs, err := net.DefaultResolver.LookupHost(ctx, host)
					if err != nil {
						return nil, fmt.Errorf("fallback proxy: DNS resolution failed for %q: %w", host, err)
					}
					for _, a := range addrs {
						resolved := net.ParseIP(a)
						if resolved == nil {
							continue
						}
						if alaye.IsPrivateIP(resolved) {
							return nil, fmt.Errorf("fallback proxy: SSRF protection blocked connection to private/internal address %s (resolved from %s)", a, host)
						}
						// Dial the pre-resolved IP directly — no second DNS lookup.
						return safeDialer.DialContext(ctx, network, net.JoinHostPort(a, port))
					}
					return nil, fmt.Errorf("fallback proxy: no valid public address resolved for %q", host)
				}

				if alaye.IsPrivateIP(ip) {
					return nil, fmt.Errorf("fallback proxy: SSRF protection blocked connection to private/internal address %s:%s", host, port)
				}
				return safeDialer.DialContext(ctx, network, addr)
			},
		}
		fallbackHandler = buildFallbackHandler(fallbackCfg, cfg.Resource.Logger, safeTransport)
	}

	if len(backends) == 0 {
		if fallbackHandler != nil {
			return &Route{
				handler:  fallbackHandler,
				Backends: nil,
				ipMgr:    cfg.IPMgr,
				global:   cfg.Global,
				resource: cfg.Resource,
			}
		}
		return FallbackRoute("proxy route missing backends")
	}

	if fallbackHandler != nil {
		for _, b := range backends {
			b.Fallback = fallbackHandler
		}
	}

	timeout := cfg.Global.Timeouts.Read.StdDuration()
	if route.Timeouts.Request != 0 {
		timeout = route.Timeouts.Request.StdDuration()
	}

	balancerCfg := xhttp.ConfigProxy{
		Strategy: route.Backends.Strategy,
		Keys:     route.Backends.Keys,
		Timeout:  timeout,
		Fallback: fallbackHandler,
	}
	loadBalancer := xhttp.NewProxy(balancerCfg, backends, cfg.IPMgr)
	return wrapHandler(cfg, route, loadBalancer)
}

func (h *Route) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.handler == nil {
		http.Error(w, "route handler not initialized", http.StatusBadGateway)
		return
	}
	h.handler.ServeHTTP(w, r)
}

func (h *Route) Close() error {
	if h.Proxy != nil {
		h.Proxy.Stop()
	}
	if len(h.Backends) > 0 {
		drainTimeout := def.DefaultTransportDrainTimeout
		if h.global != nil && h.global.Timeouts.Read > 0 {
			drainTimeout = max(
				h.global.Timeouts.Read.StdDuration()+def.DefaultTransportResponseHeaderTimeout,
				def.DefaultTransportDrainTimeout,
			)
		}
		for _, b := range h.Backends {
			if b != nil {
				be := b
				go func() {
					be.Drain(drainTimeout)
					be.Stop()
				}()
			}
		}
	}
	return nil
}

func resolveFallback(routeFallback, globalFallback *alaye.Fallback) *alaye.Fallback {
	if routeFallback.Enabled.Active() {
		return routeFallback
	}
	if routeFallback.Enabled == expect.Unknown && globalFallback.IsActive() {
		return globalFallback
	}
	return routeFallback
}

func buildFallbackHandler(fallback *alaye.Fallback, logger *ll.Logger, transport ...http.RoundTripper) http.Handler {
	var rt http.RoundTripper = http.DefaultTransport
	if len(transport) > 0 && transport[0] != nil {
		rt = transport[0]
	}
	switch strings.ToLower(fallback.Type) {
	case "static":
		body := []byte(fallback.Body)
		contentType := fallback.ContentType
		statusCode := fallback.StatusCode
		cacheTTL := fallback.CacheTTL
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
			}
			if cacheTTL > 0 {
				w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(cacheTTL))
			}
			w.WriteHeader(statusCode)
			if len(body) > 0 {
				_, _ = w.Write(body)
			}
		})
	case "redirect":
		redirectURL := fallback.RedirectURL
		statusCode := fallback.StatusCode
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, redirectURL, statusCode)
		})
	case "proxy":
		proxyURL, err := url.Parse(fallback.ProxyURL)
		if err != nil {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "Fallback configuration error", http.StatusInternalServerError)
			})
		}
		proxy := &httputil.ReverseProxy{
			Transport: rt,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetXForwarded()
				pr.SetURL(proxyURL)
			},
		}
		proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Fields("err", err, "fallback_proxy", fallback.ProxyURL).Error("fallback proxy failed")
			http.Error(w, "Fallback service unavailable", http.StatusBadGateway)
		}
		return proxy
	default:
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		})
	}
}

func FallbackRoute(msg string) *Route {
	return &Route{
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, msg, http.StatusBadGateway)
		}),
	}
}

func buildRouteLimiter(rlc *alaye.RateRoute, global *alaye.RateGlobal, ipMgr *zulu.IPManager, sharedState woos.SharedState, logger ...*ll.Logger) *ratelimit.RateLimiter {
	if rlc == nil || (!rlc.Enabled.Active() && rlc.UsePolicy == "") {
		return nil
	}
	ttl := def.DefaultRateTTL
	maxEntries := def.DefaultRateMaxEntries
	if global != nil {
		if global.TTL > 0 {
			ttl = global.TTL.StdDuration()
		}
		if global.MaxEntries > 0 {
			maxEntries = global.MaxEntries
		}
	}
	var rules []alaye.RateRule
	if rlc.UsePolicy != "" && global != nil {
		for _, pol := range global.Policies {
			if pol.Name == rlc.UsePolicy {
				rules = append(rules, alaye.RateRule{
					Name:     pol.Name,
					Requests: pol.Requests,
					Window:   pol.Window,
					Burst:    pol.Burst,
					Key:      pol.Key,
				})
				break
			}
		}
	}
	if rlc.Rule.Enabled.Active() {
		rules = append(rules, rlc.Rule)
	}
	if len(rules) == 0 {
		return nil
	}
	policy := func(r *http.Request) (bucket string, pol ratelimit.RatePolicy, ok bool) {
		p := r.URL.Path
		if wellknown.IsACMEChallengePrefix(p) {
			return "", ratelimit.RatePolicy{}, false
		}
		for _, rule := range rules {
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
			return rule.Name, ratelimit.RatePolicy{
				Requests: rule.Requests,
				Window:   rule.Window.StdDuration(),
				Burst:    rule.Burst,
				KeySpec:  rule.Key,
			}, true
		}
		return "", ratelimit.RatePolicy{}, false
	}
	return ratelimit.New(ratelimit.Config{
		TTL:         ttl,
		MaxEntries:  maxEntries,
		Policy:      policy,
		IPManager:   ipMgr,
		SharedState: sharedState,
		Logger:      optionalLogger(logger),
	})
}

// optionalLogger returns the first logger passed to a variadic logger argument,
// or nil so ratelimit.New falls back to a disabled logger.
func optionalLogger(loggers []*ll.Logger) *ll.Logger {
	if len(loggers) > 0 {
		return loggers[0]
	}
	return nil
}

func buildNonceStores(route *alaye.Route) map[string]*nonce.Store {
	stores := make(map[string]*nonce.Store)
	for _, r := range route.Serverless.Replay {
		if r.Enabled.Active() && r.IsReplayMode() && r.Auth.Enabled.Active() && r.Auth.Method == "meta" {
			stores[r.Name] = nonce.NewStore(0)
		}
	}
	return stores
}

// resolveTunnelPool returns the tunnel.Pool for a backend block, or nil if
// no tunnel is configured (direct connection). It handles both the named
// `via` reference and the inline `tunnel = "socks5://..."` shorthand.
//
// Named references are resolved against the pools map built from global
// tunnel {} blocks. An unknown name is a fatal error logged by the caller.
func resolveTunnelPool(b alaye.Backend, pools map[string]*tunnel.Pool, logger *ll.Logger) (*tunnel.Pool, error) {
	// Named tunnel reference — looked up in the global registry.
	if b.Via != "" {
		pool, ok := pools[b.Via]
		if !ok {
			return nil, fmt.Errorf("backend references undefined tunnel %q — check global tunnel blocks", b.Via)
		}
		return pool, nil
	}
	// Inline socks5:// shorthand — build a one-off anonymous pool.
	if b.Tunnel != "" {
		pool, err := tunnel.NewFromURL(b.Tunnel)
		if err != nil {
			return nil, fmt.Errorf("backend tunnel %q: %w", b.Tunnel, err)
		}
		return pool, nil
	}
	// No tunnel configured — direct connection.
	return nil, nil
}
