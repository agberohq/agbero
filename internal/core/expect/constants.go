package expect

import "regexp"

// Standard URI Schemes
const (
	AliasB64    = "b64."
	AliasEnv    = "env."
	AliasKeeper = "keeper."
	// Dot-notation Aliases
	AliasSS                   = "ss."
	SchemeCerts  SecretScheme = "certs"
	SchemeEnv    SecretScheme = "env"
	SchemeFile   SecretScheme = "file"
	SchemeKeeper SecretScheme = "keeper"

	SchemeSecret SecretScheme = "secret"
	SchemeSpaces SecretScheme = "spaces"
	SchemeSS     SecretScheme = "ss"
	SchemeVault  SecretScheme = "vault"
)

// KeeperStorePrefixes contains all prefixes that must be resolved via the Keeper
var KeeperStorePrefixes = []string{
	string(SchemeSS) + "://",
	string(SchemeVault) + "://",
	string(SchemeKeeper) + "://",
	string(SchemeCerts) + "://",
	string(SchemeSpaces) + "://",
	AliasSS,
	AliasKeeper,
}

var (
	RegexNamespace = regexp.MustCompile(`^[a-zA-Z0-9_\-]+$`)
	RegexSecretKey = regexp.MustCompile(`^[a-zA-Z0-9_.\-]+$`)
	RegexSubKey    = regexp.MustCompile(`^[a-zA-Z0-9_\-]+$`)
)

type SecretScheme string
