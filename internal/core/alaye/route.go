package alaye

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/olekukonko/errors"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
)

type Route struct {
	Enabled  expect.Toggle `hcl:"enabled,attr" json:"enabled"`
	Path     string        `hcl:"path,label" json:"path"`
	Protocol string        `hcl:"protocol,attr,omitempty" json:"protocol,omitempty"`

	Env map[string]expect.Value `hcl:"env,attr" json:"env,omitempty"`

	StripPrefixes []string  `hcl:"strip_prefixes,attr" json:"strip_prefixes,omitempty"`
	AllowedIPs    []string  `hcl:"allowed_ips,attr" json:"allowed_ips,omitempty"`
	Rewrites      []Rewrite `hcl:"rewrite,block" json:"rewrites,omitempty"`

	Web        Web        `hcl:"web,block,omitempty" json:"web,omitempty"`
	Backends   Backend    `hcl:"backend,block,omitempty" json:"backends,omitempty"`
	Serverless Serverless `hcl:"serverless,block,omitempty" json:"serverless,omitempty"`
	Exposes    []Expose   `hcl:"expose,block" json:"exposes,omitempty"`

	HealthCheck    HealthCheck    `hcl:"health_check,block,omitempty" json:"health_check,omitempty"`
	CircuitBreaker CircuitBreaker `hcl:"circuit_breaker,block,omitempty" json:"circuit_breaker,omitempty"`
	Timeouts       TimeoutRoute   `hcl:"timeouts,block,omitempty" json:"timeouts,omitempty"`

	BasicAuth   BasicAuth   `hcl:"basic_auth,block,omitempty" json:"basic_auth,omitempty"`
	Protect     Protect     `hcl:"protect,block,omitempty" json:"protect,omitempty"`
	ForwardAuth ForwardAuth `hcl:"forward_auth,block,omitempty" json:"forward_auth,omitempty"`
	JWTAuth     JWTAuth     `hcl:"jwt_auth,block,omitempty" json:"jwt_auth,omitempty"`
	OAuth       OAuth       `hcl:"o_auth,block,omitempty" json:"oauth,omitempty"`

	Headers     Headers       `hcl:"headers,block,omitempty" json:"headers,omitempty"`
	CORS        CORS          `hcl:"cors,block,omitempty" json:"cors,omitempty"`
	Cache       Cache         `hcl:"cache,block,omitempty" json:"cache,omitempty"`
	ErrorPages  ErrorPages    `hcl:"error_pages,block,omitempty" json:"error_pages,omitempty"`
	Wasm        Wasm          `hcl:"wasm,block,omitempty" json:"wasm,omitempty"`
	RateLimit   RateRoute     `hcl:"rate_limit,block,omitempty" json:"rate_limit,omitempty"`
	Firewall    FirewallRoute `hcl:"firewall,block,omitempty" json:"firewall,omitempty"`
	WAF         WAFRoute      `hcl:"waf,block,omitempty" json:"waf,omitempty"`
	Compression Compression   `hcl:"compression,block,omitempty" json:"compression,omitempty"`
	Fallback    Fallback      `hcl:"fallback,block,omitempty" json:"fallback,omitempty"`

	// EnforceBackendSSRF is a runtime flag set by the auto-registration path
	// to force SSRF protection on all backends regardless of global config.
	// It is never set by HCL config or JSON deserialisation.
	EnforceBackendSSRF bool `hcl:"-" json:"-"`

	// HandlerKey is the HostRouteKey stamped by discovery when it publishes the
	// route, so the request path never has to hash the configuration.
	HandlerKey string `hcl:"-" json:"-" fingerprint:"-"`
}

// Key fingerprints the route's complete configuration. It is not host-scoped;
// handler caches must use HostRouteKey.
func (r *Route) Key() string {
	return fingerprint(*r)
}

func (r *Route) KeyBackend(domain, backendAddr string) Key {
	return r.backendKey(def.RouteProtocolHTTP, domain, backendAddr)
}

func (r *Route) KeyReplay(domain, replayName string) Key {
	return r.backendKey("serverless", domain, replayName)
}

func (r *Route) KeyWorker(domain, workerName string) Key {
	return r.backendKey("worker", domain, workerName)
}

func (r *Route) Validate() error {
	if r.Path == "" {
		return def.ErrRoutePathRequired
	}
	if !strings.HasPrefix(r.Path, def.Slash) {
		return errors.Newf("%w: path %q must start with '/'", def.ErrRouteInvalidPrefix, r.Path)
	}
	switch strings.ToLower(strings.TrimSpace(r.Protocol)) {
	case "", def.RouteProtocolHTTP, def.RouteProtocolMCP:
	default:
		return errors.Newf("route %q: protocol must be http or mcp", r.Path)
	}

	if err := r.CheckSecrets(); err != nil {
		return errors.Newf("route %q: %w", r.Path, err)
	}

	for i := range r.Exposes {
		if err := r.Exposes[i].Validate(); err != nil {
			return errors.Newf("route %q: %w", r.Path, err)
		}
	}

	isWeb := r.Web.Root.IsSet() || len(r.Web.Mounts) > 0 ||
		(r.Web.Git.Enabled.Active() && !r.Serverless.Enabled.Active())
	isBackend := len(r.Backends.Servers) > 0 || r.Backends.HasTunnel()
	isServerless := r.Serverless.Enabled.Active()

	engines := 0
	if isWeb {
		engines++
	}
	if isBackend {
		engines++
	}
	if isServerless {
		engines++
	}

	if engines > 1 {
		return fmt.Errorf("route %q: engine conflict. Choose one: web, backend, or serverless", r.Path)
	}

	// A route with only relay exposures publishes other local hosts and
	// serves nothing here, so it has no engine to validate.
	if engines == 0 {
		if len(r.Exposes) > 0 {
			return nil
		}
		return def.ErrRouteNoBackendOrWeb
	}

	if err := r.RateLimit.Validate(); err != nil {
		return errors.Newf("rate_limit: %w", err)
	}
	if err := r.CORS.Validate(); err != nil {
		return errors.Newf("cors: %w", err)
	}
	if err := r.Cache.Validate(); err != nil {
		return errors.Newf("cache: %w", err)
	}
	if err := r.ErrorPages.Validate(); err != nil {
		return errors.Newf("route error_pages: %w", err)
	}
	if err := r.Fallback.Validate(); err != nil {
		return errors.Newf("fallback: %w", err)
	}

	for i := range r.Rewrites {
		if err := r.Rewrites[i].Validate(); err != nil {
			return errors.Newf("rewrite[%d]: %w", i, err)
		}
	}

	if r.Firewall.Status.Active() {
		for i, rule := range r.Firewall.Rules {
			if rule.Name == "" {
				rule.Name = "route_adhoc_" + r.Path
			}
			if err := rule.Validate(); err != nil {
				return errors.Newf("route firewall rule[%d]: %w", i, err)
			}
		}
	}

	if isServerless {
		if err := r.validateAuth(); err != nil {
			return err
		}
		return r.Serverless.Validate()
	}

	if isBackend {
		return r.validateProxyRoute()
	}

	return r.validateWebRoute()
}

func (r *Route) backendKey(protocol, domain, addr string) Key {
	if domain == "" {
		domain = "*"
	}
	path := r.Path
	if path == "" {
		path = "/"
	}
	return Key{
		Protocol: protocol,
		Domain:   domain,
		Path:     path,
		Addr:     addr,
	}
}

func (r *Route) validateAuth() error {
	// protect owns the browser session and login endpoints, so it cannot
	// be layered with another primary auth mode. Existing combinations such as
	// basic_auth + forward_auth remain supported.
	if r.Protect.Enabled.Active() &&
		(r.BasicAuth.Enabled.Active() ||
			r.ForwardAuth.Enabled.Active() ||
			r.JWTAuth.Enabled.Active() ||
			r.OAuth.Enabled.Active()) {
		return errors.New("route: protect cannot be combined with basic_auth, forward_auth, jwt_auth, or o_auth")
	}
	if r.Protect.Enabled.Active() && strings.Contains(r.Path, "*") {
		return errors.New("protect requires a concrete route path (wildcards are not supported)")
	}
	if err := r.BasicAuth.Validate(); err != nil {
		return errors.Newf("basic_auth: %w", err)
	}
	if err := r.Protect.Validate(); err != nil {
		return errors.Newf("protect: %w", err)
	}
	if err := r.ForwardAuth.Validate(); err != nil {
		return errors.Newf("forward_auth: %w", err)
	}
	if err := r.JWTAuth.Validate(); err != nil {
		return errors.Newf("jwt_auth: %w", err)
	}
	if err := r.OAuth.Validate(); err != nil {
		return errors.Newf("o_auth: %w", err)
	}
	return nil
}

func (r *Route) validatePlugins() error {
	if err := r.Headers.Validate(); err != nil {
		return errors.Newf("headers: %w", err)
	}
	if err := r.Wasm.Validate(); err != nil {
		return errors.Newf("wasm: %w", err)
	}
	if err := r.Compression.Validate(); err != nil {
		return errors.Newf("compression: %w", err)
	}
	return nil
}

func (r *Route) validateProxyRoute() error {
	// A tunnelled backend is a valid upstream with no explicit server list:
	// the tunnel itself is the connection target.
	if len(r.Backends.Servers) == 0 && !r.Backends.HasTunnel() {
		return def.ErrProxyRouteNoBackends
	}
	for i, b := range r.Backends.Servers {
		if err := b.Validate(); err != nil {
			return errors.Newf("backend[%d]: %w", i, err)
		}
	}
	// Tunnel validation: via and tunnel are mutually exclusive.
	// via name resolution happens at startup in server.go — unknown names
	// are a fatal startup error, not a config-parse error.
	via := strings.TrimSpace(r.Backends.Via)
	tunnel := strings.TrimSpace(r.Backends.Tunnel)
	if via != "" && tunnel != "" {
		return errors.New("backend: \"via\" and \"tunnel\" are mutually exclusive — use one or the other")
	}
	if tunnel != "" {
		if err := validateInlineTunnel(tunnel); err != nil {
			return errors.Newf("backend.tunnel: %w", err)
		}
	}
	for i, prefix := range r.StripPrefixes {
		if prefix == "" {
			return errors.Newf("%w [%d]: cannot be empty", def.ErrProxyRouteInvalidStrip, i)
		}
		if !strings.HasPrefix(prefix, def.Slash) {
			return errors.Newf("%w [%d]: %q must start with '/'", def.ErrProxyRouteInvalidStrip, i, prefix)
		}
	}
	if r.Backends.Strategy != "" && !ValidateStrategy(r.Backends.Strategy) {
		return errors.Newf("invalid strategy %q", r.Backends.Strategy)
	}
	if err := r.HealthCheck.Validate(); err != nil {
		return errors.Newf("health_check: %w", err)
	}
	if err := r.CircuitBreaker.Validate(); err != nil {
		return errors.Newf("circuit_breaker: %w", err)
	}
	if err := r.Timeouts.Validate(); err != nil {
		return errors.Newf("timeouts: %w", err)
	}
	if err := r.validateAuth(); err != nil {
		return err
	}
	return r.validatePlugins()
}

func (r *Route) validateWebRoute() error {
	if !r.Web.Root.IsSet() && !r.Web.Git.Enabled.Active() && len(r.Web.Mounts) == 0 {
		return def.ErrWebRouteRootRequired
	}
	if err := r.Web.Validate(); err != nil {
		return errors.Newf("web: %w", err)
	}
	if r.Backends.Strategy != "" && r.Backends.Strategy != def.StrategyRoundRobin {
		return def.ErrWebRouteUnsupportedLB
	}
	if r.HealthCheck.Enabled.Active() {
		return def.ErrWebRouteHealthCheck
	}
	if r.CircuitBreaker.Enabled.Active() {
		return def.ErrWebRouteCircuitBreaker
	}
	if r.Timeouts.Enabled.Active() {
		if err := r.Timeouts.Validate(); err != nil {
			return errors.Newf("timeouts: %w", err)
		}
	}
	if err := r.validateAuth(); err != nil {
		return err
	}
	return r.validatePlugins()
}

// validateInlineTunnel checks that an inline tunnel= value is a valid socks5:// URI.
func validateInlineTunnel(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("must be a valid socks5:// URI: %w", err)
	}
	if u.Scheme != def.SOCKS5 {
		return fmt.Errorf("must use the socks5:// scheme, got %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("host cannot be empty in %q", raw)
	}
	if u.Port() == "" {
		return fmt.Errorf("port is required in %q", raw)
	}
	return nil
}
