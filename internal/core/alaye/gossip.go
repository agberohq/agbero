package alaye

import (
	"fmt"
	"net"

	"github.com/olekukonko/errors"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
)

type SharedState struct {
	Enabled expect.Toggle `hcl:"enabled,attr" json:"enabled"`
	Driver  string        `hcl:"driver,attr" json:"driver"`
	Redis   *RedisState   `hcl:"redis,block" json:"redis,omitempty"`
}

type RedisState struct {
	Host      string `hcl:"host,attr" json:"host"`
	Port      int    `hcl:"port,attr" json:"port"`
	Password  string `hcl:"password,attr" json:"password"`
	DB        int    `hcl:"db,attr" json:"db"`
	KeyPrefix string `hcl:"key_prefix,attr" json:"key_prefix"`
}

type Gossip struct {
	Enabled     expect.Toggle `hcl:"enabled,attr" json:"enabled"`
	Port        int           `hcl:"port,attr" json:"port"`
	SecretKey   expect.Value  `hcl:"secret_key,attr" json:"secret-key"`
	Seeds       []string      `hcl:"seeds,attr" json:"seeds"`
	TTL         int           `hcl:"ttl,attr" json:"ttl"`
	SharedState SharedState   `hcl:"shared_state,block" json:"shared_state"`
}

func (g *Gossip) Validate() error {
	if g.Enabled.NotActive() {
		return nil
	}

	if g.Port < def.MinPort || g.Port > def.MaxPort {
		return errors.Newf("%w: port must be between 0 and 65535", def.ErrInvalidPort)
	}

	if g.SecretKey == "" {
		// Without a pre-shared key memberlist runs unencrypted and accepts any
		// peer that can reach the gossip port; those peers can then push
		// OpConfig / OpCert / OpSecret payloads (see hub/cluster/manager.go).
		// Refusing to start is the only safe default.
		return errors.Newf("%w: gossip.secret_key is required (16, 24 or 32 bytes) — "+
			"an unkeyed cluster accepts unauthenticated config, certificate and "+
			"secret injection from any network peer", def.ErrInvalidSecretKey)
	}

	// Only validate the byte length when the value is a plain literal.
	// Refs (keeper, env, b64) are resolved at runtime after the store is open —
	// Validate() runs before that and has no business trying to resolve them.
	isRef := g.SecretKey.IsSecretStoreRef() || g.SecretKey.IsEnvRef() || g.SecretKey.IsBase64()
	if !isRef {
		keyLen := len(g.SecretKey)
		if keyLen != def.SecretKeyLen16 && keyLen != def.SecretKeyLen24 && keyLen != def.SecretKeyLen32 {
			return def.ErrInvalidSecretKey
		}
	}

	for i, seed := range g.Seeds {
		if seed == "" {
			return errors.Newf("seeds[%d]: %w", i, def.ErrSeedEmpty)
		}
		if _, _, err := net.SplitHostPort(seed); err != nil {
			if _, _, err := net.SplitHostPort(fmt.Sprintf("%s:%d", seed, def.DefaultGossipPort)); err != nil {
				return errors.Newf("%w: seeds[%d]: %q is not a valid host:port", def.ErrInvalidSeedFormat, i, seed)
			}
		}
	}

	if g.SharedState.Enabled.Active() {
		if g.SharedState.Driver != "memory" && g.SharedState.Driver != "redis" {
			return errors.Newf("unsupported shared_state driver: %s", g.SharedState.Driver)
		}
	}

	return nil
}
