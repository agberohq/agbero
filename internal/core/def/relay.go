// Constants used by the relay tunnel, its transports and diagnostics.
package def

import "time"

// Relay transport and protocol.
const (
	RelayAcceptWait       = 10 * time.Second
	RelayBindAny          = "0.0.0.0"
	RelayBufioBytes       = 4096
	RelayByeTimeout       = time.Second
	RelayCopyBufferBytes  = 32 << 10
	RelayDefaultPort      = "443"
	RelayHandshakeTimeout = 15 * time.Second
	RelayHeartbeat        = 25 * time.Second
	RelayHTTPPort         = "80"
	RelayHTTPSPort        = "443"
	RelayMaxFrameBytes    = 64 << 10
	RelayMuxAcceptBacklog = 256
	RelayMuxKeepAlive     = 30 * time.Second
	RelayMuxMagic         = "AGBY"
	RelayMuxStreamClose   = 30 * time.Second
	RelayMuxStreamOpen    = 15 * time.Second
	RelayMuxStreamWindow  = 6 << 20
	RelayMuxWriteTimeout  = 10 * time.Second
	RelayReconnectBase    = time.Second
	RelayReconnectMax     = 30 * time.Second
	RelaySessionHistory   = 32
	RelayUDPBufferBytes   = 65535
	RelayUDPReadTimeout   = 5 * time.Second
)

// Log field names used by the relay and its diagnostics.
const (
	FieldAddr   = "addr"
	FieldAgent  = "agent"
	FieldDomain = "domain"
	FieldErr    = "err"
	FieldExpose = "expose"
	FieldListen = "listen"
	FieldPort   = "port"
	FieldReason = "reason"
	FieldRelay  = "relay"
	FieldRemote = "remote"
	FieldStage  = "stage"
)

// Relay session event kinds, as recorded in the relay's session history.
const (
	RelayEventClosed     = "closed"
	RelayEventOpened     = "opened"
	RelayEventProxyError = "proxy_error"
	RelayEventReplaced   = "replaced"
)

// RelayAgentNamespace is the logger namespace used by the local agent.
const RelayAgentNamespace = "relay-agent"

// Relay identifiers, storage and network names.
const (
	AgentStatusActive    = "active"
	AgentStatusRevoked   = "revoked"
	AuthMethodEnrollment = "enrollment"
	RelayAgentsBucket    = "relay_agents"
	RelayBucket          = "relay_routes"
	RelayClaimsBucket    = "relay_claims"
	RelayName            = "relay"
)

// Relay message and error strings shared by the protocol and diagnostics.
const (
	ErrLoadConfig    = "load config: "
	ErrLoadHosts     = "load hosts: "
	ErrRelayAuth     = "authentication failed"
	ErrRelayURL      = "invalid relay URL"
	MsgControlClosed = "relay control connection closed"
	SecretScheme     = "ss://"
	StateRunning     = "running"
	StateStopped     = "stopped"
)

// Relay diagnostics.
const (
	RelayAuthTimeout     = 10 * time.Second
	RelayCertWarnBefore  = 14 * 24 * time.Hour
	RelayCheckAttempts   = 4
	RelayCheckBodyBytes  = 64 << 10
	RelayCheckMaxWait    = 8 * time.Second
	RelayCheckTimeout    = 5 * time.Second
	RelayCheckWait       = time.Second
	RelayChurnWindow     = 15 * time.Minute
	RelayDialTimeout     = 2 * time.Second
	RelayFreshSessionAge = 30 * time.Second
	RelayStateTimeout    = 2 * time.Second
)
