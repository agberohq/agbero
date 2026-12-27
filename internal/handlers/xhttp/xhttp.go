package xhttp

import (
	"net"
	"net/http"
	"time"

	"github.com/olekukonko/errors"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/hub/resource"
	"github.com/agberohq/agbero/internal/pkg/tunnel"
)

var hopHeaders = []string{
	def.HeaderKeyConnection,
	def.HeaderKeepAlive,
	def.HeaderProxyAuthenticate,
	def.HeaderProxyAuthorization,
	def.HeaderTE,
	def.HeaderTrailers,
	def.HeaderTransferEncoding,
	def.HeaderKeyUpgrade,
}

type ipRule struct {
	ip   net.IP
	cidr *net.IPNet
}

type ConfigProxy struct {
	Strategy string
	Keys     []string
	Timeout  time.Duration
	Fallback http.Handler
}

// Validate checks that ConfigProxy fields are within acceptable bounds.
func (c ConfigProxy) Validate() error {
	if c.Timeout < 0 {
		return errors.New("timeout cannot be negative")
	}
	return nil
}

type ConfigBackend struct {
	Server     alaye.Server
	Route      *alaye.Route
	Domains    []string
	Fallback   http.Handler
	Resource   *resource.Resource
	TunnelPool *tunnel.Pool

	// BulkheadPartition is the partition name used when the resource Bulkhead
	// is configured. It must name the host as well as the route, or hosts with the
	// same path would share one budget. Empty = no bulkhead.
	BulkheadPartition string
	// UseHedger enables speculative retry on slow responses using the shared
	// resource.Hedger. Off by default — only enable for idempotent backends.
	UseHedger bool
	// EnforceSSRF enables SSRF protection on this backend's dialer.
	// When true, the transport blocks connections to private, loopback, and
	// link-local IP addresses (defence against DNS-rebinding and cloud
	// metadata endpoint attacks).
	// Set to true for auto-registered routes. Static routes default to false
	// (preserving existing behaviour) unless the global config opts in.
	EnforceSSRF bool
}

// Validate checks that the backend address and resource manager are present.
func (c ConfigBackend) Validate() error {
	if c.Server.Address == "" {
		return errors.New("server address required")
	}
	if c.Resource == nil {
		return errors.New("resource manager required")
	}
	if c.Resource.Metrics == nil {
		return errors.New("metrics registry required")
	}
	if c.Resource.Health == nil {
		return errors.New("health registry required")
	}
	return nil
}
