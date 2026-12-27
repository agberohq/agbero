// Errors raised during configuration parsing and validation.
package def

import (
	"github.com/olekukonko/errors"
)

// shared
var (
	ErrCannotBeEmpty = errors.New("cannot be empty")
)

// web
var (
	ErrBadAddress        = errors.New("address must be unix:/path.sock or host:port")
	ErrIndexPath         = errors.New("index cannot contain path separators")
	ErrNegativeThreshold = errors.New("threshold cannot be negative")
	ErrNoAddress         = errors.New("address unix:... cannot be empty")
	ErrRootRequired      = errors.New("root is required for web block")
)

// wasm
var (
	ErrModulePathRequired = errors.New("wasm: module path is required")
	ErrNegativeBodySize   = errors.New("wasm: max_body_size cannot be negative")
	ErrUnknownCapability  = errors.New("wasm: unknown access capability")
)

// tls
var (
	ErrCertFileAbsolute = errors.New("cert_file must be an absolute path")
	ErrCertFileRequired = errors.New("cert_file is required for local TLS")
	ErrInvalidEmail     = errors.New("email must be a valid email address")
	ErrInvalidTLSMode   = errors.New("invalid TLS mode")
	ErrKeyFileAbsolute  = errors.New("key_file must be an absolute path")
	ErrKeyFileRequired  = errors.New("key_file is required for local TLS")

	ErrRootAbsolute         = errors.New("root must be an absolute path")
	ErrRootRequiredCustomCA = errors.New("root is required for custom_ca")
	ErrUnsupportedTLSMode   = errors.New("unsupported TLS mode")
)

// timeout
var (
	ErrNegativeIdleTimeout       = errors.New("idle timeout cannot be negative")
	ErrNegativeReadHeaderTimeout = errors.New("read_header timeout cannot be negative")
	ErrNegativeReadTimeout       = errors.New("read timeout cannot be negative")
	ErrNegativeRequestTimeout    = errors.New("request timeout cannot be negative")
	ErrNegativeWriteTimeout      = errors.New("write timeout cannot be negative")
)

// backend
var (
	ErrBackendAddressRequired = errors.New("backend address is required")
	ErrBackendInvalidScheme   = errors.New("invalid scheme")
	ErrBackendInvalidSourceIP = errors.New("invalid source IP/CIDR condition")
	ErrBackendNegativeWeight  = errors.New("backend weight cannot be negative")
)

// route
var (
	ErrProxyRouteInvalidLBStrategy = errors.New("strategy is invalid")
	ErrProxyRouteInvalidStrip      = errors.New("invalid strip_fixes")
	ErrProxyRouteNoBackends        = errors.New("backends cannot be empty for proxy route")

	ErrRouteInvalidPrefix     = errors.New("invalid path prefix")
	ErrRouteNoBackendOrWeb    = errors.New("route must have either 'backend', 'serverless` or a 'web' block")
	ErrRoutePathRequired      = errors.New("path is required")
	ErrWebRouteCircuitBreaker = errors.New("web routes cannot have circuit_breaker")
	ErrWebRouteHealthCheck    = errors.New("web routes cannot have health_check")

	ErrWebRouteRootRequired  = errors.New("web root cannot be empty")
	ErrWebRouteStripPrefixes = errors.New("web routes cannot have strip_prefixes")
	ErrWebRouteUnsupportedLB = errors.New("web routes only support default load balancing")
)

// rate
var (
	ErrProxyRouteInvalidAuthPrefix  = errors.New("invalid auth_prefix")
	ErrProxyRouteNegativeMaxEntries = errors.New("max_entries cannot be negative")
	ErrProxyRouteNegativeTTL        = errors.New("ttl cannot be negative")

	ErrRateLimitBurstTooSmall    = errors.New("burst cannot be less than requests")
	ErrRateLimitInvalidKeyHeader = errors.New("key_header cannot contain spaces")
	ErrRateLimitInvalidWindow    = errors.New("window must be positive when requests > 0")
	ErrRateLimitNegativeBurst    = errors.New("burst cannot be negative")
	ErrRateLimitNegativeRequests = errors.New("requests cannot be negative")
)

// limit
var (
	ErrNegativeMacBodySize = errors.New("max_body_size cannot be negative")
)

// host
var (
	ErrDomainHasProtocol = errors.New("domain must not include protocol")

	ErrInvalidPort = errors.New("Invalid Port")
	ErrNoDomains   = errors.New("host must have at least one domain")
	ErrNoRoutes    = errors.New("host must have at least one route")
)

// health
var (
	ErrHealthPathInvalid  = errors.New("invalid health path")
	ErrHealthPathRequired = errors.New("path is required for health_check")

	ErrNegativeInterval       = errors.New("interval cannot be negative")
	ErrNegativeTimeout        = errors.New("timeout cannot be negative")
	ErrTimeoutExceedsInterval = errors.New("timeout cannot be greater than interval")
)

// header
var (
	ErrAddHeaderKeyEmpty   = errors.New("add header key cannot be empty")
	ErrAddHeaderValueEmpty = errors.New("empty add header value")
	ErrHeaderNameEmpty     = errors.New("header name cannot be empty")

	ErrSetHeaderKeyEmpty   = errors.New("set header key cannot be empty")
	ErrSetHeaderValueEmpty = errors.New("empty set header value")
)

// gossip
var (
	ErrInvalidSecretKey   = errors.New("secret_key must be 16, 24, or 32 bytes")
	ErrInvalidSeed        = errors.New("seed must be a valid host:port")
	ErrInvalidSeedFormat  = errors.New("invalid seed format")
	ErrPrivateKeyAbsolute = errors.New("private_key_file must be an absolute path")
	ErrSeedEmpty          = errors.New("seed cannot be empty")
)

// global
var (
	ErrInvalidProxy           = errors.New("trusted proxy must be a valid CIDR or IP address")
	ErrNegativeMaxHeaderBytes = errors.New("max_header_bytes cannot be negative")
)

// compression
var (
	ErrInvalidCompressionLevel = errors.New("compression level must be between 0 and 11")
	ErrInvalidCompressionType  = errors.New("compression type must be 'gzip' or 'brotli'")
)

// circuit breaker
var (
	ErrNegativeDuration = errors.New("duration cannot be negative")
)

// bind
var (
	ErrEmptyAddress    = errors.New("address cannot be empty")
	ErrNoBindAddresses = errors.New("at least one of 'http' or 'https' bind addresses must be configured")
)

// jwt
var (
	ErrSecretRequired = errors.New("secret is required")
)

// auth-forward
var (
	ErrForwardAuthOnFailureInvalid = errors.New("on_failure must be 'allow' or 'deny'")
	ErrForwardAuthURLInvalid       = errors.New("url must start with http:// or https://")
	ErrForwardAuthURLRequired      = errors.New("url is required for forward_auth")
)

// auth-basic
var (
	ErrEmptyUsers   = errors.New("users cannot be empty for basic_auth")
	ErrInvaliFormat = errors.New("invalid format")
)

// admin
var (
	ErrAdminAddressRequired = errors.New("admin address is required")
)

// pprof
var (
	ErrPprofLoopbackOnly = errors.New("pprof bind address must be a loopback address")
	ErrPprofPortRequired = errors.New("pprof port is required when pprof is enabled")
)

// fallback
var (
	ErrFallbackBodyRequired        = errors.New("fallback: body required for type=static")
	ErrFallbackProxyURLRequired    = errors.New("fallback: proxy_url required for type=proxy")
	ErrFallbackRedirectURLRequired = errors.New("fallback: redirect_url required for type=redirect")
	ErrFallbackTypeInvalid         = errors.New("fallback: type must be 'static', 'redirect', or 'proxy'")
)
