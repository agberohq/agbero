package handlers

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/olekukonko/mappo"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/woos"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/hub/resource"
	"github.com/agberohq/agbero/internal/middleware/h3"
	"github.com/agberohq/agbero/internal/middleware/memory"
	"github.com/agberohq/agbero/internal/middleware/observability"
	"github.com/agberohq/agbero/internal/middleware/recovery"
	"github.com/agberohq/agbero/internal/pkg/wellknown"
)

// RouteKey returns the cache key of the handler this manager would build for
// route. It covers the host, the route and the global settings, so a handler is
// reused only while nothing it was built from has changed.
func (m *Manager) RouteKey(route *alaye.Route, host *alaye.Host) string {
	key := route.HandlerKey
	if key == "" {
		var domain string
		if host != nil && len(host.Domains) > 0 {
			domain = host.Domains[0]
		}
		key = alaye.HostRouteKey(domain, host, route)
	}
	// These handlers hold the shared-state client or the firewall engine, both
	// of which are replaced (and the old ones closed) on every reload.
	if m.cfg.SharedState != nil || (m.firewall != nil && route.Firewall.Status.Active()) {
		return key + m.instanceKey
	}
	return key + m.globalKey
}

// chainBuild assembles the HTTP middleware stack with optional HTTP/3 advertisement support.
// It composes memory, firewall, Prometheus metrics, and panic recovery middleware around the base handler.
func (m *Manager) chainBuild(next http.Handler, advertiseH3 bool, port string) http.Handler {
	h := memory.Middleware(next)
	if advertiseH3 {
		h = h3.AdvertiseHTTP3(port)(h)
	}
	h = m.chainBuildFirewall(h)
	if m.cfg.Global.Logging.Prometheus.Enabled.Active() {
		h = observability.Prometheus(m.cfg.HostManager)(h)
	}
	h = recovery.New(m.cfg.Resource.Logger)(h)
	return h
}

// chainBuildFirewall conditionally wraps the handler with firewall rule enforcement.
// The firewall handler is constructed once at chain build time, not per request.
func (m *Manager) chainBuildFirewall(next http.Handler) http.Handler {
	fw := m.firewall
	if fw == nil {
		return next
	}
	fwHandler := fw.Handler(next, nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fwHandler.ServeHTTP(w, r)
	})
}

// handleRequest is the primary HTTP request dispatcher that resolves host configuration and routes incoming traffic.
// It handles special paths like favicon and ACME challenges, validates request size, and delegates to the appropriate router.
func (m *Manager) handleRequest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	if m.wellKnownProcess(w, r) {
		return
	}

	var host string
	var hcfg *alaye.Host

	lctx, hasLctx := r.Context().Value(woos.ListenerCtxKey).(woos.ListenerCtx)

	if hasLctx && lctx.Owner != nil {
		hcfg = lctx.Owner
		if len(hcfg.Domains) > 0 {
			host = hcfg.Domains[0]
		} else {
			host = def.PrivateBindingHost
		}
	} else {
		host = zulu.NormalizeHost(r.Host)
		hcfg = m.cfg.HostManager.GetDomain(host)

		if hcfg == nil {
			if resolved, path, prefix, ok := m.cfg.HostManager.Resolve(host, r.URL.Path); ok {
				hcfg = resolved
				if r.URL != nil {
					r.URL.Path = path
					r.URL.RawPath = ""
				}
				r.Header.Set("X-Forwarded-Prefix", prefix)
			}
		}

		if hcfg == nil && hasLctx && lctx.Port != "" {
			if portMatch := m.cfg.HostManager.GetByPort(lctx.Port); portMatch != nil {
				hcfg = portMatch
			}
		}
	}

	if hcfg == nil {
		http.Error(w, "Hosting not found", http.StatusNotFound)
		m.logRequest(host, r, start, http.StatusNotFound, 0)
		return
	}

	maxBody := int64(def.DefaultMaxBodySize)
	if hcfg.Limits.MaxBodySize > 0 {
		maxBody = hcfg.Limits.MaxBodySize
	}

	if r.ContentLength > maxBody {
		http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
		m.logRequest(host, r, start, http.StatusRequestEntityTooLarge, 0)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBody)

	if m.cfg.Relay != nil && m.cfg.Relay.Matches(r) {
		rw := &zulu.ResponseWriter{ResponseWriter: w, StatusCode: http.StatusOK}
		m.cfg.Relay.ServeHTTP(rw, r)
		totalBytes := rw.BytesWritten + rw.HijackedBytesIn.Load() + rw.HijackedBytesOut.Load()
		m.logRequest(host, r, start, rw.StatusCode, totalBytes)
		return
	}

	var routerName string
	if len(hcfg.Domains) > 0 {
		routerName = hcfg.Domains[0]
	} else {
		routerName = host
	}

	router := m.cfg.HostManager.GetRouter(routerName)
	if router == nil && routerName != host {
		router = m.cfg.HostManager.GetRouter(host)
	}

	if router == nil {
		http.Error(w, "Hosting configuration found but router unavailable", http.StatusNotFound)
		m.logRequest(host, r, start, http.StatusNotFound, 0)
		return
	}

	res := router.Find(r.URL.Path)
	if res.Route != nil {
		rw := &zulu.ResponseWriter{
			ResponseWriter: w,
			StatusCode:     200,
		}

		m.handleRoute(rw, r, res.Route, hcfg)
		totalBytes := rw.BytesWritten + rw.HijackedBytesIn.Load() + rw.HijackedBytesOut.Load()
		m.logRequest(host, r, start, rw.StatusCode, totalBytes)
		return
	}

	http.Error(w, "Not found", http.StatusNotFound)
	m.logRequest(host, r, start, http.StatusNotFound, 0)
}

// handleRoute prepares the request context and applies route-specific middleware before delegation.
// It handles path prefix stripping, optional WASM middleware injection, rate limiting, and invokes the route handler.
func (m *Manager) handleRoute(w http.ResponseWriter, r *http.Request, route *alaye.Route, host *alaye.Host) {
	ctx := context.WithValue(r.Context(), def.CtxOriginalPath, r.URL.Path)
	reqOut := r.WithContext(ctx)

	if r.URL != nil {
		u := *r.URL
		reqOut.URL = &u
	}

	// Note: prefix stripping is handled exclusively by the rewrite middleware
	// in the route's handler chain (routes.go → rewrite.New). Stripping here
	// AND in the middleware produced a double-strip for requests whose path
	// contained the prefix more than once (e.g. /api/api/users → /users
	// instead of /api/users). The rewrite middleware is the canonical location.

	routeKey := m.RouteKey(route, host)
	var handler http.Handler = m.routeBuilder(route, host)

	if route.Wasm.Enabled.Active() {
		wm, err := m.wasmManager(&route.Wasm, routeKey)
		if err != nil {
			m.cfg.Resource.Logger.Fields("err", err, "module", route.Wasm.Module).Error("wasm: failed to load middleware")
			http.Error(w, "Internal Server Error (WASM)", http.StatusInternalServerError)
			return
		}
		handler = wm.Handler(handler)
	}

	if m.rateLimiter != nil {
		if !route.RateLimit.IgnoreGlobal {
			handler = m.rateLimiter.Handler(handler)
		}
	}

	handler.ServeHTTP(w, reqOut)
}

// logRequest records structured access log entries for HTTP requests with timing and metadata.
// It pools argument slices for efficiency and includes host, path, duration, status, and optional bot detection data.
func (m *Manager) logRequest(host string, r *http.Request, start time.Time, status int, bytes int64) {
	if m.cfg.Resource.Logger == nil {
		return
	}
	if m.cfg.Global != nil {
		if m.cfg.Global.Logging.Enabled.Inactive() {
			return
		}
		level := strings.ToLower(strings.TrimSpace(m.cfg.Global.Logging.Level))
		if level == "" {
			level = def.LogLevelInfo
		}
		switch level {
		case def.LogLevelInfo, def.LogLevelDebug:
		default:
			return
		}
	}

	if !m.shouldLogPath(r.URL.Path) {
		return
	}

	argsPtr := m.logArgsPool.Get().(*[]any)
	args := *argsPtr
	args = args[:0]

	remoteIP := r.RemoteAddr
	if m.cfg.IPMgr != nil {
		remoteIP = m.cfg.IPMgr.ClientIP(r)
	}

	args = append(args, "host", host)
	args = append(args, "path", r.URL.Path)
	args = append(args, "remote", remoteIP)
	args = append(args, "duration", time.Since(start))
	args = append(args, "proto", r.Proto)
	args = append(args, "status", status)
	args = append(args, "bytes", bytes)

	if lctx, ok := r.Context().Value(woos.ListenerCtxKey).(woos.ListenerCtx); ok && lctx.Port != "" {
		args = append(args, "port", lctx.Port)
	}

	if m.cfg.Global != nil {
		ua := r.UserAgent()
		if m.cfg.Global.Logging.Truncate.Active() {
			args = append(args, "ua", zulu.Truncate(ua, def.LogUATruncateLen))
		} else {
			args = append(args, "ua", ua)
		}
		if m.cfg.Global.Logging.BotChecker.Active() {
			args = append(args, "bot", m.botChecker.IsBot(ua))
		}
	}

	m.requestLogger.Fields(args...).Info(r.Method)
	*argsPtr = args
	m.logArgsPool.Put(argsPtr)
}

// redirectToHTTPS constructs and issues a permanent redirect to the HTTPS equivalent of the current request.
// It respects host-specific bind ports and falls back to global HTTPS configuration for the target URL.
//
// The redirect target is built from a *configured* domain, never from the raw
// Host header: echoing an arbitrary Host back inside a 301 turns this listener
// into an open redirect, and 301 responses are cacheable, so it is also a
// cache-poisoning primitive. Requests for unknown virtual hosts get 404.
func (m *Manager) redirectToHTTPS(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	if m.wellKnownProcess(w, r) {
		return
	}

	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	host = zulu.NormalizeHost(host)

	lctx, hasLctx := r.Context().Value(woos.ListenerCtxKey).(woos.ListenerCtx)
	if hasLctx && lctx.Owner != nil && len(lctx.Owner.Domains) > 0 {
		// A port-owned listener knows its own domain; it is authoritative and
		// does not depend on what the client sent.
		host = zulu.NormalizeHost(lctx.Owner.Domains[0])
	} else if host == "" || m.cfg.HostManager == nil || m.cfg.HostManager.Get(host) == nil {
		http.Error(w, "Hosting not found", http.StatusNotFound)
		m.logRequest(host, r, start, http.StatusNotFound, 0)
		return
	}

	if hasLctx && lctx.Owner != nil {
		for _, bindPort := range lctx.Owner.Bind {
			if bindPort != "" {
				if _, err := strconv.Atoi(bindPort); err != nil {
					continue
				}
				target := fmt.Sprintf("https://%s:%s%s", host, bindPort, r.URL.RequestURI())
				http.Redirect(w, r, target, http.StatusMovedPermanently)
				return
			}
		}
	}

	targetPort := def.DefaultHTTPSPortInt
	if len(m.cfg.Global.Bind.HTTPS) > 0 {
		_, port, err := net.SplitHostPort(m.cfg.Global.Bind.HTTPS[0])
		if err == nil {
			targetPort = port
		}
	}
	var target string
	if targetPort == def.DefaultHTTPSPortInt {
		target = fmt.Sprintf("https://%s%s", host, r.URL.RequestURI())
	} else {
		target = fmt.Sprintf("https://%s:%s%s", host, targetPort, r.URL.RequestURI())
	}
	http.Redirect(w, r, target, http.StatusMovedPermanently)
}

// routeBuilder - constructs and caches the handler chain for a given route
// Injects orchestrator to support serverless operations safely
func (m *Manager) routeBuilder(route *alaye.Route, host *alaye.Host) *Route {
	key := m.RouteKey(route, host)
	if it, ok := m.cfg.Resource.RouteCache.Load(key); ok {
		if h, ok := it.Value.(*Route); ok {
			now := time.Now().Unix()
			if now-h.lastTouch.Load() > 10 {
				h.lastTouch.Store(now)
				if m.cfg.Resource.Reaper != nil {
					m.cfg.Resource.Reaper.Touch(key)
				}
			}
			return h
		}
	}

	// Only one goroutine may build a given route at a time: NewRoute applies
	// defaults to the (published, shared) route config, and two concurrent cold
	// builds of the same route would write that memory simultaneously.
	m.buildMu.Lock()
	h := NewRoute(resource.Proxy{
		Global:      m.cfg.Global,
		Host:        host,
		IPMgr:       m.cfg.IPMgr,
		CookMgr:     m.cfg.CookManager,
		Resource:    m.cfg.Resource,
		SharedState: m.cfg.SharedState,
		Orch:        m.cfg.OrchManager,
		TunnelPools: m.cfg.TunnelPools,
		Firewall:    m.firewall,
	}, route)
	m.buildMu.Unlock()

	// Another goroutine may have won the race while we were building; reuse its
	// handler and discard ours.
	if it, ok := m.cfg.Resource.RouteCache.Load(key); ok {
		if existing, ok := it.Value.(*Route); ok {
			_ = h.Close()
			return existing
		}
	}

	newItem := &mappo.Item{Value: h}

	if it, loaded := m.cfg.Resource.RouteCache.LoadOrStore(key, newItem); loaded {
		_ = h.Close()
		if existing, ok := it.Value.(*Route); ok {
			now := time.Now().Unix()
			if now-existing.lastTouch.Load() > 10 {
				existing.lastTouch.Store(now)
				if m.cfg.Resource.Reaper != nil {
					m.cfg.Resource.Reaper.Touch(key)
				}
			}
			return existing
		}
	}

	h.lastTouch.Store(time.Now().Unix())
	if m.cfg.Resource.Reaper != nil {
		m.cfg.Resource.Reaper.Touch(key)
	}
	return h
}

// shouldLogPath applies logging.include and logging.skip as path prefixes.
// An empty include list means every path is eligible.
func (m *Manager) shouldLogPath(path string) bool {
	if len(m.includeLogPrefixes) > 0 {
		included := false
		for _, prefix := range m.includeLogPrefixes {
			if prefix != "" && strings.HasPrefix(path, prefix) {
				included = true
				break
			}
		}
		if !included {
			return false
		}
	}
	for _, prefix := range m.skipLogPrefixes {
		if prefix != "" && strings.HasPrefix(path, prefix) {
			return false
		}
	}
	return true
}

func (m *Manager) wellKnownProcess(w http.ResponseWriter, r *http.Request) bool {
	start := time.Now()
	if info := wellknown.NewPathInfo(r.URL.Path); info != nil {
		if info.IsACMEChallenge() {
			if m.cfg.TLSManager != nil && m.cfg.TLSManager.Challenges != nil {
				if token, ok := info.GetACMEToken(); ok {
					if keyAuth, ok := m.cfg.TLSManager.Challenges.GetKeyAuth(token); ok {
						w.Header().Set("Content-Type", "text/plain")
						w.WriteHeader(http.StatusOK)
						w.Write([]byte(keyAuth))
						m.logRequest(r.Host, r, start, http.StatusOK, int64(len(keyAuth)))
						return true
					}
				}
			}
			http.Error(w, "Challenge not found", http.StatusNotFound)
			return true
		}

		if routeKey, ok := info.GetWebhookRouteKey(); ok {
			if m.cfg.CookManager != nil {
				m.cfg.CookManager.HandleWebhook(w, r, routeKey)
				m.logRequest("Webhook", r, start, http.StatusAccepted, 0)
			} else {
				http.Error(w, "Git manager disabled", http.StatusServiceUnavailable)
				m.logRequest("Webhook", r, start, http.StatusServiceUnavailable, 0)
			}
			return true
		}
	}

	return false
}
