// Constants used during proxy operation and runtime subsystems.
package def

import "time"

// Application identity

const (
	Description  = "High-performance reverse proxy / load balancer with TLS"
	Display      = "agbero proxy"
	Issuer       = "agbero"
	Name         = "agbero"
	Organization = "aibox Systems"
)

// Setup / initialization

const (
	SetupStepAdmin         = "admin"
	SetupStepDomain        = "domain"
	SetupStepDone          = "done"
	SetupStepInit          = "init"
	SetupStepKeeperSecrets = "keeper_secrets"
	SetupStepLetsEncrypt   = "letsencrypt"
	SetupStepTOTP          = "totp"
)

const (
	ConfigFormatVersion = 1
	MaxPortRetries      = 10

	Off = "off"
	On  = "on"
)

// Security / credentials

const (
	ChallengeSecretSize = 32

	ChallengeTokenIssuer = "agbero-challenge"
	ChallengeTokenTTL    = 5 * time.Minute
	ClusterSecretLen     = 32

	DefaultAuthJitter       = 10 * time.Millisecond
	DefaultPasswordLength   = 32
	DefaultTOTPDigits       = 6
	DefaultTOTPPeriod       = 30
	DefaultTOTPSecretLength = 16

	DefaultTOTPWindow = 1
	// DummyPassword is used in constant-time comparisons to prevent timing attacks.
	DummyPassword       = "dummy-password-for-timing"
	InternalAuthKeyName = "internal_auth.key"

	JTIBytesSize = 16

	JWTSecretLength = 128

	MinGossipSecretLen = 16

	MinPasswordLength = 8
)

// Token / signing

const (
	BlockPrivateKey = "PRIVATE KEY"
	DefaultIssuer   = "agbero"
	TokenAlg        = "alg"
	TokenSub        = "sub"
)

// Networking: hosts, protocols, schemes

const (
	Localhost      = "localhost"
	LocalhostExact = "localhost"

	LocalhostIPv4               = "127.0.0.1"
	LocalhostSuffixDotInternal  = ".internal"
	LocalhostSuffixDotLocal     = ".local"
	LocalhostSuffixDotLocalhost = ".localhost"
	LocalhostSuffixDotTest      = ".test"
)

const (
	FastCGI           = "cgi" // cgi:// backend scheme — proxy-to-backend via FastCGI protocol
	Http              = "http"
	Https             = "https"
	ProtocolSeparator = "://"
	SchemeHTTP        = "http@"

	SchemeHTTPS = "https@"
	TCP         = "tcp"

	UDP = "udp"
)

const (
	DefaultConfigAddr   = "disabled"
	DefaultHTTPSPort    = 443
	DefaultHTTPSPortInt = "443"
	H3KeyPrefix         = "h3@"

	PrivateBindingHost = "private-binding"
)

// HTTP headers

const (
	AuthorizationHeaderKey = "Authorization"
	CookieHeaderKey        = "Cookie"
	HeaderAcceptEncoding   = "Accept-Encoding"
	HeaderCacheControl     = "Cache-Control"
	HeaderContentEnc       = "Content-Encoding"
	HeaderContentType      = "Content-Type"
	HeaderHost             = "Discovery"
	HeaderKeepAlive        = "Keep-alive"
	HeaderKeyAltSvc        = "Alt-Svc"
	HeaderKeyBearer        = "Bearer"
	HeaderKeyConnection    = "Connection"

	HeaderKeyUpgrade         = "Upgrade"
	HeaderKeyVary            = "Vary"
	HeaderProxyAuthenticate  = "Proxy-Authenticate"
	HeaderProxyAuthorization = "Proxy-Authorization"
	HeaderServer             = "Server"

	HeaderTE               = "Te"
	HeaderTrailers         = "Trailers"
	HeaderTransferEncoding = "Transfer-Encoding"
	HeaderVia              = "Via"
	HeaderWWWAuthenticate  = "WWW-Authenticate"
	HeaderXAgberoJTI       = "X-Agbero-JTI"

	HeaderXAgberoReplayNonce = "X-Agbero-Replay-Nonce"
	HeaderXAgberoReplayURL   = "X-Agbero-Replay-Url"
	HeaderXAgberoService     = "X-Agbero-Service"
	HeaderXForwardedFor      = "X-Forwarded-For"
	HeaderXForwardedHost     = "X-Forwarded-Discovery"
	HeaderXForwardedProto    = "X-Forwarded-Proto"
	HeaderXForwardedServer   = "X-Forwarded-Server"
	HeaderXOriginalMethod    = "X-Original-Method"

	HeaderXOriginalURI = "X-Original-URI"
	HeaderXRealIP      = "X-Real-IP"
)

// MIME types

const (
	MimeHTML = "text/html; charset=utf-8"
	MimeJSON = "application/json"
	MimeText = "text/plain; charset=utf-8"
)

// TLS / ALPN / certificates

const (
	AlpnH11 = "http/1.1"
	AlpnH2  = "h2"
	AlpnH3  = "h3"
	AlpnTls = "acme-tls/1"
)

const (
	CAMarkerFile    = ".mkcert_ca_installed"
	CAValidityYears = 10
	CertExtCRT      = ".crt"
	CertExtKEY      = ".key"

	CertExtPEM      = ".pem"
	FileModePrivate = 0600
	HomeDirPrefix   = "~/"

	IPv4LoopbackSAN = "127.0.0.1"
	IPv6LoopbackSAN = "::1"

	LeafCertValidityYears = 2
	LocalhostWildcardSAN  = "*.localhost"
)

const (
	Colon            = ":"
	Dot              = "."
	IPv6BracketClose = "]"
	IPv6BracketOpen  = "["
)

// ACME / Let's Encrypt

const (
	AcmeProfileShortLived = "shortlived"
	BucketACME            = "acme"
	LetsEncryptProdDir    = "https://acme-v02.api.letsencrypt.org/directory"

	LetsEncryptStagingDir = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// NSS / certutil

const (
	CertutilBinary = "certutil"

	NSSInstallHintDarwin = "NSS certutil not found. Firefox trust store will not be updated. Install with: brew install nss"
	NSSInstallHintLinux  = "NSS certutil not found. Firefox trust store will not be updated. Install with: sudo apt-get install libnss3-tools  (Debian/Ubuntu)  or  sudo dnf install nss-tools  (Fedora/RHEL)"
	NSSInstallHintOther  = "NSS certutil not found. Firefox trust store may not be updated automatically."

	NSSPathDarwinHomebrewBin   = "/opt/homebrew/bin/certutil"
	NSSPathDarwinMozillaNSS    = "/opt/homebrew/opt/nss/bin/certutil"
	NSSPathDarwinMozillaNSSAlt = "/usr/local/opt/nss/bin/certutil"
	NSSPathDarwinUsrLocalBin   = "/usr/local/bin/certutil"

	NSSPathLinuxSnapBin     = "/snap/bin/certutil"
	NSSPathLinuxUsrBin      = "/usr/bin/certutil"
	NSSPathLinuxUsrLocalBin = "/usr/local/bin/certutil"
)

// Transport defaults

const (
	DefaultTransportDialTimeout           = 3 * time.Second
	DefaultTransportDrainTimeout          = 30 * time.Second
	DefaultTransportExpectContinueTimeout = 1 * time.Second
	DefaultTransportIdleConnTimeout       = 90 * time.Second
	DefaultTransportKeepAlive             = 30 * time.Second
	DefaultTransportMaxIdleConns          = 10000
	DefaultTransportMaxIdleConnsPerHost   = 10000
	DefaultTransportResponseHeaderTimeout = 5 * time.Second
	DefaultTransportTLSHandshakeTimeout   = 5 * time.Second
)

const (
	TCPKeepAlivePeriod = 30 * time.Second
	TCPPoolMaxSize     = 3
)

// TCP / UDP proxy

const (
	AcceptLoopDeadline = 500 * time.Millisecond

	BackendDialTimeout = 5 * time.Second
	BackendRetryCount  = 3

	DefaultReplayTimeout = 30 * time.Second
	IdleTimeoutDeadline  = 5 * time.Minute

	InitialReadTimeout = 1000 * time.Millisecond
	PeekBufferSize     = 4096

	TCPHealthCheckInterval = 5 * time.Second
	TCPHealthCheckTimeout  = 2 * time.Second
	UDPBufSize             = 65535
	UDPDefaultMaxSessions  = int64(100_000)
	UDPDefaultSessionTTL   = 30 * time.Second
	UDPDialTimeout         = 5 * time.Second
	UDPHealthCheckInterval = 5 * time.Second
	UDPHealthCheckTimeout  = 2 * time.Second
	UDPMaxSessions         = 100_000
	// UDPPacketQueueSize is the jack.Pool queue depth.  When the queue is full
	// the receiveLoop drops the packet — correct UDP congestion behaviour.
	UDPPacketQueueSize      = 4096
	UDPSweepIntervalSeconds = 10
	UDPSweepPoolSize        = 1

	UDPSweepRoutineName = "xudp-session-sweeper"

	// UDPWorkerPoolSize is the number of goroutines in the jack.Pool used
	// to dispatch incoming datagrams.  Using a bounded pool prevents the
	// goroutine-per-packet explosion that a UDP flood would otherwise cause.
	UDPWorkerPoolSize = 16
)

// TLS ClientHello parsing constants.
const (
	ExtTypeServerName = 0x0000
	HandshakeLength   = 3

	HandshakeTypeClientHello = 0x01
	HandshakeTypeLen         = 1
	MinClientHelloLen        = 6
	NameTypeHostName         = 0x00
	RandomLen                = 32

	RecordHeaderLen     = 5
	RecordTypeHandshake = 0x16

	VersionLen = 2
)

const (
	KindLiteral Kind = iota
	KindTemplate
	KindRegex
	KindCatchAll
)

const (
	StRoundRobin uint8 = iota
	StIPHash
	StURLHash
	StLeastConn
	StRandom
	StWeightedLeastConn
)

const (
	AdaptiveLearningRate   = 0.15
	DefaultOAuthSessionTTL = 24 * time.Hour // Fallback when the IdP does not return an expiry
	StickyCacheSize        = 1024
	StickySessionTTL       = 30 * time.Minute
)

// Health checks

const (
	DefaultHealthCheckInterval  = 10 * time.Second
	DefaultHealthCheckThreshold = 3
	DefaultHealthCheckTimeout   = 5 * time.Second
	HealthAbortThreshold        = 30

	HealthAbortWindow         = 5
	HealthCheckJitterFraction = 2
)

// Rate limiting

const (
	DefaultRateLimitMaxEntries = 100_000
	DefaultRateLimitTTL        = 30 * time.Minute

	DefaultRateMaxEntries = 100_000
	DefaultRateTTL        = 30 * time.Minute

	RateLimitCleanupInterval = 5 * time.Minute
)

// Auth / access control

const (
	Allow                  = "allow"
	BucketAuth             = "auth"
	BucketAuthDisabled     = "auth_disabled"
	CacheClientMaxIdleCons = 100

	CacheClientMaxIdleTimeOuts = 90 * time.Second
	CacheSetTTL                = 10 * time.Second
	DefaultAuthPath            = "/.well-known/agbero"

	DefaultAuthTimeout = 2 * time.Second
	Deny               = "deny"

	Realm = "Restricted"
	User  = "user"
)

// Admin auth.
const (
	AdminAuthRateBurst    = 10
	AdminAuthRateRequests = 10

	// AdminAuthRate* are hard limits applied to /login and /login/challenge
	// regardless of the rate_limits config block: 10 attempts per minute per
	// client IP with a burst of 10, shared by both endpoints (one login
	// round-trip counts twice). bcrypt is otherwise the only cost of a password
	// guess, and the TOTP / keeper-passphrase challenge is a 6-digit space.
	AdminAuthRateWindow = time.Minute
	// The admin page runs exactly two inline scripts, allowed by content hash
	// rather than 'unsafe-inline', so injected markup cannot execute. Changing
	// either one requires a new hash; TestAdminCSPAllowsOnlyKnownInlineScripts
	// prints it.
	AdminCSPBootHash = "'sha256-5JXEdu5OipNI11jU+dYBVk7f7IR1tzmfBJJbjzQixT4='" // <script> in admin/index.html
	// AdminCSPHeader is the policy served with every admin response. There is no
	// third-party script origin: the map renders with native SVG (js/graph.js),
	// so the admin UI works air-gapped and a compromised CDN cannot inject code.
	AdminCSPHeader = "default-src 'self'; " +
		"script-src 'self' blob: 'unsafe-hashes' " + AdminCSPBootHash + " " + AdminCSPStopClickHash + "; " +
		"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
		"font-src 'self' https://fonts.gstatic.com; " +
		"img-src 'self' data:; " +
		"connect-src 'self'; " +
		"frame-ancestors 'none'"

	AdminCSPStopClickHash = "'sha256-jHF5hTIlMDyGZRAsNK0HO/WFYrwPvI2I1q0o1xKKB6I='" // onclick="event.stopPropagation()"
	AdminTokenIssuer      = "agbero-admin"

	AdminTokenTTL = 8 * time.Hour
)

// OAuth / session

const (
	CallBackCodeKey = "code"
	DefaultByteLen  = 16

	GothSessionCookie = "agbero_oauth_state"
	ProtectCookieName = "protect_session"
	ProtectCSRFName   = "protect_csrf"
	ProtectPathSeg    = "_agbero"
	// ProtectSessionTTL is the default lifetime of a route-local login
	// session. Route-specific protect blocks can override it.
	ProtectSessionTTL = 8 * time.Hour
	SessionCookieName = "agbero_sess"
	StateTTL          = 10 * time.Minute
)

const (
	ProviderGeneric = "generic"
	ProviderGitHub  = "github"
	ProviderGitLab  = "gitlab"
	ProviderGoogle  = "google"
	ProviderOIDC    = "oidc"

	ScopeEmail   = "email"
	ScopeOpenID  = "openid"
	ScopeProfile = "profile"
)

// Gossip / cluster / memberlist

const (
	DefaultGossipTTL        = 30
	DefaultPushPullInterval = 60 * time.Second

	IgnoreStreamMsg1 = "Stream connection"

	IgnoreStreamMsg2 = "Initiating push/pull sync"
	LogDebug         = "[DEBUG]"

	LogErr               = "[ERR]"
	LogWarn              = "[WARN]"
	MemberlistNamePrefix = "agbero-"
)

const (
	ClusterChallengeTTL  = 15 * time.Minute
	ClusterFullSyncDelay = 2 * time.Second
	ClusterLeaveTimeout  = 5 * time.Second
	ClusterLockTTL       = 60 * time.Second
	ClusterPruneInterval = 30 * time.Second
	ClusterTombstoneTTL  = 24 * time.Hour
)

const (
	BucketGlobal         = "global"
	BucketGlobalDisabled = "global_disabled"
)

const (
	URLFormat       = "http://%s:%d%s"
	URLPrefixFormat = "http://%s:%d"
)

// Firewall

const (
	DefaultFirewallMaxInspectBytes = int64(8192)
	FirewallCounterCleanup         = 1 * time.Minute
	FirewallCounterShards          = 64
)

// Middleware runtime defaults

const (
	DefaultCacheTTL             = 5 * time.Minute
	DefaultCompressionLevel     = 5
	DefaultCORSMaxAge           = 86400
	DefaultFallbackProxyCode    = 200
	DefaultFallbackRedirectCode = 307
	DefaultFallbackStaticCode   = 503
	DefaultForwardAuthTimeout   = 5 * time.Second
	DefaultRedisPort            = 6379
	DefaultRegexTimeout         = 100 * time.Millisecond
	ForwardAuthMaxBodyDefault   = int64(64 * 1024)
)

// Compression

const (
	BrotliEncodingType = "br"
	CompressionBrotli  = "brotli"
	CompressionGzip    = "gzip"
	DynamicGzMaxSize   = 10 * 1024 * 1024
	GzipEncodingType   = "gzip"
)

// Caching

const (
	CacheBufferSize  = 4096
	CacheMax         = 10_000
	CacheMaxBig      = 100_000
	CacheMaxBodySize = 5 * 1024 * 1024

	CacheMaxBot          = 2_000
	DefaultCacheMaxItems = 10000

	RouteCacheTTL = 10 * time.Minute
)

// Web / static file serving

const (
	DefaultPHPFPMAddr       = "127.0.0.1:9000"
	MaxMultipartMemory      = 4 << 20 // 4MB
	WebCacheDefaultMaxAge   = 300
	WebCacheImmutableMaxAge = 31536000
	WebDynamicGzCacheItems  = 256
	WebDynamicGzMaxBytes    = 512 * 1024

	WebDynamicGzMinBytes = 1024
	WebDynamicGzTTL      = 60 * time.Second
	WebGzCacheTTL        = 60 * time.Second
	// WebMarkdownMaxBytes caps the size of a Markdown source file that will
	// be rendered server-side. Files larger than this are rejected with 413
	// rather than being read entirely into RAM. Without a limit, a large .md
	// file causes io.ReadAll to load the full content and goldmark to build an
	// AST 5-10x that size, exhausting system memory and triggering the OOM killer.
	WebMarkdownMaxBytes = int64(2 * 1024 * 1024) // 2 MB
	WebPHPTimeout       = 30 * time.Second
)

const (
	HistogramSigFigs = 3
	HistogramWindow  = 60 * time.Second
	MaxUS            = int64(60_000_000)
	MinUS            = int64(1)
)

const (
	TelemetryBatchSize       = 100
	TelemetryCollectInterval = 60 * time.Second
	TelemetryFlushInterval   = 5 * time.Second
	TelemetryRetention       = 24 * time.Hour
	TelemetryWriteBuffer     = 256
)

// Logging

const (
	BufferSize            = 32 * 1024
	DefaultFilePermDir    = 0o755
	DefaultFilePermFile   = 0o666
	DefaultFlushInterval  = 700 * time.Millisecond
	DefaultLogDedupWindow = 5 * time.Second

	DefaultLogRenameDelay = 50 * time.Millisecond
	DefaultLogRotateSize  = 50 * 1024 * 1024
	DefaultMaxBuffer      = 12_000

	DefaultVictoriaBatch = 500

	LogLevelDebug = "debug"
	LogLevelError = "error"
	LogLevelInfo  = "info"
	LogLevelWarn  = "warn"

	LogMaxLineBytes  = 64 * 1024
	LogUATruncateLen = 50
)

// Admin server

const (
	DefaultAdminIdleTimeout = 120 * time.Second
	DefaultAdminLogLimit    = 50

	DefaultAdminLogMaxLimit   = 1000
	DefaultAdminReadTimeout   = 10 * time.Second
	DefaultAdminWriteTimeout  = 60 * time.Second
	DefaultReloadDrainTimeout = 5 * time.Second
	DefaultReloadTimeout      = 30 * time.Second

	DefaultShutdownGraceTimeout = 10 * time.Second
	// DefaultShutdownHardTimeout is the process-level backstop for a callback
	// that ignores cancellation.
	DefaultShutdownHardTimeout = 20 * time.Second
	DefaultShutdownTimeout     = 5 * time.Second

	// DefaultUDPWorkerDrainTimeout bounds the xudp worker-pool drain.
	DefaultUDPWorkerDrainTimeout = 2 * time.Second
	// ListenerFreshConnGrace bounds how long a stopping listener waits for
	// accepted connections to send their first request.
	ListenerFreshConnGrace = 500 * time.Millisecond
)

// Git / cook (config reload)

const (
	CookTimeout         = 5 * time.Minute
	CookTimeoutStop     = 30 * time.Second
	CookWebhookBodySize = 1 << 20

	DefaultGitInterval     = 30 * time.Minute
	DefaultGitKeepVersions = 2
	DefaultGitPoolTimeout  = 1 * time.Second
)

// Wasm / worker

const (
	DefaultWasmTimeout     = 30 * time.Second
	DefaultWorkerCPUWeight = 100
	DefaultWorkerMaxMemory = 512 * 1024 * 1024

	DefaultWorkerMaxPIDs  = 32
	DefaultWorkerPoolSize = 10
	DefaultWorkerRestart  = "on-failure"
	DefaultWorkerTimeout  = 30 * time.Second
	MaxWorkerNameLen      = 64

	WasmMaxHeaderKey   = 1024
	WasmMaxHeaderValue = 4096
	WasmMemoryPages    = 512
)

// Worker pool

const (
	// DefaultBulkheadCapacity is how many requests each route of each host may
	// have in progress at once. It keeps one slow backend from using up the
	// resources of all others; it is not meant to limit normal traffic.
	DefaultBulkheadCapacity = 1024
	// GateMaxWait is how long a request waits for a free slot, of its route or of
	// a backend with max_connections, before it is answered with 503.
	GateMaxWait        = 500 * time.Millisecond
	LifetimeHostShards = 4
	LifetimeShards     = 32

	PoolQueueSize = 10240

	PoolWorkers = 8
)

// Bot detection

const (
	BotCacheTTL     = 1 * time.Hour
	MaxUserAgentLen = 200
	NotBotCacheTTL  = 24 * time.Hour
)

// Self-update

const (
	GitHubReleaseAPIURL   = "https://api.github.com/repos/agberohq/agbero/releases/latest"
	UpdateDownloadTimeout = 120 * time.Second
	UpdateFetchTimeout    = 30 * time.Second
)

// Trash / retention

const (
	TrashDirName   = ".trash"
	TrashRetention = 7 * 24 * time.Hour
)

// Filesystem / config / directories

const (
	// BackupHMACKey is the well-known label used as the HMAC-SHA256 key when
	// signing an unencrypted backup manifest. It provides format integrity
	// (detects accidental corruption) but NOT authenticity — anyone can
	// compute the same HMAC. Password-protected backups use the password as
	// the key and provide both integrity and authenticity.
	BackupHMACKey             = "agbero-backup-v1"
	CertDir            string = "certs.d"
	ConfigFilePerm            = 0644
	ConfigHCLExtension        = ".hcl"
	ConfigTempSuffix          = ".tmp"

	DataDir string = "data.d"
	// Local ownership and control-plane defaults.
	DefaultAuthorityLockName   = ".owner.lock"
	DefaultAuthorityRetryDelay = 25 * time.Millisecond
	DefaultConfigName          = "agbero.hcl"
	DefaultControlDialTimeout  = 500 * time.Millisecond
	DefaultControlFallbackWait = 2 * time.Second

	DefaultControlPathMax    = 100
	DefaultControlRetryDelay = 50 * time.Millisecond
	DefaultControlRevokeTTL  = 24 * time.Hour
	DefaultControlRevokeWait = 750 * time.Millisecond
	DefaultControlSocketName = "control.sock"
	DefaultFirewallDBName    = "firewall.db"
	DefaultKeeperName        = "keeper.db"
	DefaultLogName           = "agbero.log"
	DefaultPIDName           = "agbero.pid"
	DefaultRevokedDBName     = "revoked.db"

	DefaultRevokedName = "revoked.json"
	HCLSuffix          = ".hcl"
	// HostConfigMaxBytes caps an uploaded host configuration (JSON or HCL) on
	// the admin API. Handlers must wrap r.Body with http.MaxBytesReader before
	// reading it, otherwise a single authenticated call can force an unbounded
	// allocation. 4 MiB matches the keeper import limit and is far above any
	// realistic host file.
	HostConfigMaxBytes        = 4 << 20
	HostDir            string = "hosts.d"
	LogDir             string = "logs.d"

	// RedactedValue is the marker written in place of every credential in an
	// API/exposed config clone (see alaye.RedactGlobal / alaye.RedactRoute).
	RedactedValue = "***"

	WorkDir string = "work.d"

	WorkDirPerm = 0755
)

const (
	Darwin         = "darwin"
	ENVProgramData = "ProgramData"
	ETCPath        = "/etc"

	Linux           = "linux"
	WindowBackSlash = '\\'
	Windows         = "windows"
)

const (
	EnvHome    = "HOME"
	EnvLogName = "LOGNAME"
	EnvUser    = "USER"
)

// Request context keys

const (
	CtxIP           = "client-ip"
	CtxOriginalPath = "original-path"
	CtxPort         = "local-port"
)

// UI / terminal

const (
	DefaultInputWidth    = 60
	DefaultTerminalWidth = 80
	DefaultUIIndent      = 3
	SecretBoxMaxLength   = 60
)

// Keeper / secrets store

const (
	KeeperSchemeDefault = "default"
	KeeperSchemeVault   = "vault"
)

// DNS

const DNSMinLen = 12

// Miscellaneous / shared primitives

const (
	Empty    = ""
	Straight = "|"
)

const (
	MaxDecompressedConfigSize = 10 * 1024 * 1024
	MaxReliablePayloadSize    = 5 * 1024 * 1024
)

const (
	CRCShift          = 32
	DefaultUDPMatcher = "src_port"
)

const (
	// DefaultTunnelDialTimeout is the maximum time to establish a connection
	// through a SOCKS5 tunnel before giving up.
	DefaultTunnelDialTimeout = DefaultTransportDialTimeout

	// SOCKS5 is the scheme identifier for SOCKS5 tunnel backends.
	SOCKS5 = "socks5"

	// TunnelStrategyRandom picks a tunnel server at random per connection.
	TunnelStrategyRandom = StrategyRandom

	// TunnelStrategyRoundRobin rotates through tunnel servers sequentially.
	TunnelStrategyRoundRobin = StrategyRoundRobin
)

var TelemetryQueryRanges = map[string]QueryRange{
	"30m": {30 * time.Minute, time.Minute, "30 minutes"},
	"1h":  {time.Hour, time.Minute, "1 hour"},
	"6h":  {6 * time.Hour, 5 * time.Minute, "6 hours"},
	"24h": {24 * time.Hour, 15 * time.Minute, "24 hours"},
}

// Load balancer

// Load balancer strategy codes.
type Kind uint8

// Telemetry / metrics

// QueryRange defines a telemetry time window with its resolution.
type QueryRange struct {
	Duration   time.Duration
	Resolution time.Duration
	Label      string
}
