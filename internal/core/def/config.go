// Constants used during configuration parsing and validation.
package def

import "time"

const (
	ModeLocalAuto = "auto" // Auto-generate local certificates
)

// Strategy constants
const (
	StrategyAdaptive          = "adaptive"
	StrategyConsistentHash    = "consistent_hash"
	StrategyIPHash            = "ip_hash"
	StrategyLeastConn         = "least_conn"
	StrategyLeastResponseTime = "least_response_time"
	StrategyPowerOfTwoChoices = "power_of_two"
	StrategyRandom            = "random"
	StrategyRoundRobin        = "round_robin"
	StrategySticky            = "sticky"
	StrategyURLHash           = "url_hash"
	StrategyWeightedLeastConn = "weighted_least_conn"
)

const (
	ModeCustomCA    TlsMode = "custom_ca"
	ModeLetsEncrypt TlsMode = "letsencrypt"
	ModeLocalCert   TlsMode = "local"
	ModeLocalNone   TlsMode = "none"

	TlsNone             = "none"
	TlsRequest          = "request"
	TlsRequire          = "require"
	TlsRequireAndVerify = "require_and_verify"
	TlsVerifyIfGiven    = "verify_if_given"
)

// Default timeouts
const (
	DefaultIdleTimeout        = 120 * time.Second
	DefaultProxyFlushInterval = 100 * time.Millisecond
	DefaultReadHeaderTimeout  = 5 * time.Second
	DefaultReadTimeout        = 10 * time.Second
	DefaultWriteTimeout       = 30 * time.Second
)

// Default limits
const (
	// 100 MiB accommodates audio and short video uploads while still giving
	// deployments a bounded default. Hosts can lower this per route/host when
	// they do not accept large bodies.
	DefaultMaxBodySize    = 100 << 20 // 100 MiB
	DefaultMaxHeaderBytes = 1 << 20   // 1MB
)

// Wasm access capabilities
const (
	AccessBody    = "body"
	AccessConfig  = "config"
	AccessHeaders = "headers"
	AccessMethod  = "method"
	AccessURI     = "uri"
)

// Health check defaults
const (
	DefaultHealthInterval  = 10 * time.Second
	DefaultHealthThreshold = 3
	DefaultHealthTimeout   = 5 * time.Second
)

// Gossip config
const (
	DefaultGossipPort = 7946

	MaxPort = 65535
	MinPort = 0

	SecretKeyLen16 = 16
	SecretKeyLen24 = 24
	SecretKeyLen32 = 32
)

// Compression
const (
	DefaultCompressionType = "gzip"
	MaxCompressionLevel    = 11
	MinCompressionLevel    = 0
)

// Circuit breaker
const (
	DefaultCircuitBreakerDuration  = 30 * time.Second
	DefaultCircuitBreakerThreshold = 5
)

// Auth-forward
const (
	DefaultForwardAuthOnFailure = "deny"
)

// Path / routing primitives
const (
	RegexPrefix         = "~"
	Slash               = "/"
	SlashByte           = '/'
	SlashStar           = "/*"
	Star                = "*"
	TemplateClose       = "}"
	TemplateOpen        = "{"
	TemplateSep         = ":"
	TemplateWildcardKey = "*"
)

// Scheme prefixes
const (
	HTTPPrefix  = "http://"
	HTTPSPrefix = "https://"
	TCPPrefix   = "tcp://"
	UNIXPrefix  = "unix:"
)

// Git
const (
	GitModeAuto = "auto"
	GitModeBoth = "both"
	GitModePull = "pull"
	GitModePush = "push"
)

var ValidStrategies = map[string]bool{
	StrategyRandom:            true,
	StrategyLeastConn:         true,
	StrategyRoundRobin:        true,
	StrategyIPHash:            true,
	StrategyURLHash:           true,
	StrategyWeightedLeastConn: true,
	StrategyLeastResponseTime: true,
	StrategyPowerOfTwoChoices: true,
	StrategyConsistentHash:    true,
	StrategyAdaptive:          true,
	StrategySticky:            true,
}

// TLS modes
type TlsMode string
