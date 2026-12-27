// Errors raised during proxy operation, server startup, and runtime subsystems.
package def

import (
	"github.com/olekukonko/errors"
	"github.com/olekukonko/errors/errmgr"
)

// general
var (
	ErrDefined = errmgr.Define("ErrDefined,", "error occurred with (%s): %s")
)

var (
	ErrAlreadyExists = errors.New("reference required")
)

// server
var (
	ErrConfigExists         = errors.New("configuration already exists")
	ErrGlobalConfigRequired = errors.New("global config is required")
	ErrHostManagerRequired  = errors.New("host manager is required")
	ErrLoggerRequired       = errors.New("logger is required")
	ErrNoBindAddr           = errors.New("no http/https/tcp bind addresses configured")
	ErrPortConflict         = errors.New("port conflict")
)

// matcher
var (
	ErrCatchAllNotAtEndMsg = errors.New("catch-all must be at the end")
	ErrDuplicateParamName  = errors.New("duplicate parameter name")
	ErrDuplicateRoute      = errors.New("duplicate route")

	ErrEmptyParamName           = errors.New("empty parameter name")
	ErrEmptyPath                = errors.New("empty path")
	ErrEmptyPattern             = errors.New("empty pattern")
	ErrEmptyRegexPatternSegment = errors.New("empty regex pattern in segment")

	ErrEmptyTemplateParam = errors.New("empty template parameter")
	ErrInvalidParamRegex  = errors.New("invalid parameter regex")

	ErrInvalidPath           = errors.New("invalid path")
	ErrInvalidTemplateBraces = errors.New("invalid template braces")

	ErrMultipleCatchAllsMsg = errors.New("multiple catch-alls not allowed")
	ErrUnclosedTemplate     = errors.New("unclosed template")
)

// security
var (
	ErrInvalidPEMFile = errors.New("invalid pem file")
	ErrNotEd25519Key  = errors.New("key is not ed25519")
)

// token
var (
	ErrInvalidClaims       = errors.New("invalid claims")
	ErrInvalidToken        = errors.New("invalid token")
	ErrMissingTokenSubject = errors.New("token missing subject")
)

// mkcert
var (
	ErrMkCertCAROOTFail  = errors.New("mkcert -CAROOT failed")
	ErrMkCertEmptyCAROOT = errors.New("mkcert returned empty CAROOT")
)

// parser
var (
	ErrEmptyConfigPath = errors.New("config path is empty")
)

// tls manager
var (
	ErrCertNotfound              = errors.New("cert not found")
	ErrCustomCALocalCertRequired = errors.New("custom_ca requires local cert_file and key_file")
	ErrCustomCAMissingRoot       = errors.New("tls=custom_ca requires root cert")
	ErrEmptyCertFile             = errors.New("cert_dir is empty")

	ErrEmptyLEEmail          = errors.New("le_email is empty")
	ErrHomeDirNotFound       = errors.New("failed to resolve user home directory")
	ErrInvalidCustomCAPEM    = errors.New("invalid custom CA PEM")
	ErrInvalidSNI            = errors.New("invalid SNI: not a valid hostname")
	ErrLetsEncryptNotEnabled = errors.New("letsencrypt not enabled globally")
	ErrLoadCustomCARoot      = errors.New("loading custom CA root error")
	ErrLocalAutoNotAllowed   = errors.New("tls=local_auto is only allowed for localhost hosts")
	ErrLocalCertMissingFiles = errors.New("tls=local_cert requires tls.local cert_file and key_file")
	ErrLocalTLSMissingFiles  = errors.New("local tls requires cert_file and key_file")

	ErrMissingSNI           = errors.New("missing SNI")
	ErrOnDemandDenied       = errors.New("on-demand denied")
	ErrStorageDirCreateFail = errors.New("failed to create storage directory")
	ErrTLSDisabled          = errors.New("tls disabled")

	ErrUnknownHost    = errors.New("unknown host")
	ErrUnknownTLSMode = errors.New("unknown tls mode")
)

// tls installer
var (
	ErrExpired               = errors.New("expired")
	ErrMkCertFailed          = errors.New("mkcert failed")
	ErrMkCertInstalledFailed = errors.New("mkcert -install failed")

	ErrMkCertRequired = errors.New("mkcert is required for development TLS")
	ErrNoCertificate  = errors.New("no certificate in key pair")
	ErrNotYetValid    = errors.New("not yet valid")
	ErrParseLeaf      = errors.New("parse leaf")
	ErrReadCert       = errors.New("read cert")
	ErrReadKey        = errors.New("read key")
	ErrVerifyHost     = errors.New("verify host")
	ErrVerifyWildcard = errors.New("verify wildcard via")
	ErrX509Pair       = errors.New("x509 key pair")
)

// gossip
// Note: ErrInvalidSecretKey for config validation lives in errors_config.go.
var (
	ErrAuthEndpoint = errors.New("auth endpoint returned non-OK status")
	ErrEmptyToken   = errors.New("empty token received from auth endpoint")
)

// backend
var (
	ErrBackendBadScheme     = errors.New("unsupported backend scheme")
	ErrBackendMissingHost   = errors.New("backend address is missing host")
	ErrBackendMissingScheme = errors.New("backend address is missing scheme")
	ErrFastCGIMissingHost   = errors.New("cgi:// backend address is missing host or socket path")
	ErrFastCGINoWebSockets  = errors.New("cgi:// backends do not support WebSocket upgrades")
	ErrInvalidSrcCond       = errors.New("invalid source ip/cidr condition")
)

// tcp
var (
	ErrNotClientHello = errors.New("not client hello")
	ErrNotTLS         = errors.New("not tls")
	ErrShort          = errors.New("short data during parsing")
	ErrShortData      = errors.New("short data")
	ErrShortExt       = errors.New("short ext")
	ErrShortName      = errors.New("short hostname")
	ErrShortSNI       = errors.New("short sni extension")
	ErrShortSNIList   = errors.New("short sni list")
)

// jwt
var (
	ErrInvalidAuthURL          = errors.New("auth_url (issuer) is required for oidc provider")
	ErrUnexpectedSigningMethod = errors.New("unexpected signing method")
	ErrUnsupportedProvider     = errors.New("unsupported provider")
)

// firewall
var (
	ErrDataDirNotSet  = errors.New("data directory not set")
	ErrFailedToOpenDB = errors.New("failed to open firewall db")
)
