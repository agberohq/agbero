package lb

import (
	"encoding/binary"
	"net/http"

	"github.com/cespare/xxhash/v2"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/pkg/raw/ahash"
)

const (
	StrategyRoundRobin Strategy = iota
	StrategyRandom
	StrategyLeastConn
	StrategyWeightedLeastConn
	StrategyIPHash
	StrategyURLHash
	StrategyLeastResponseTime
	StrategyPowerOfTwoChoices
	StrategyConsistentHash
)

type Strategy uint8

type Activity interface {
	InFlight() int64
	ResponseTime() int64
}

type Backend interface {
	Activity
	Alive() bool
	IsUsable() bool
	Status(v bool)
	Weight() int
}

type Balancer interface {
	Backends() []Backend
	Pick(r *http.Request, keyFunc func() uint64) Backend
	Stop()
	Update(backends []Backend)
}

// HashBytes processes the payload rapidly targeting the underlying architecture.
// Uses hardware-accelerated CRC32 instructions for routing resolutions.
func HashBytes(b []byte) uint64 {
	return ahash.CRC32HashBytes(b)
}

// HashString processes the payload rapidly targeting the underlying architecture.
// Uses hardware-accelerated CRC32 instructions for routing resolutions.
func HashString(s string) uint64 {
	return ahash.CRC32Hash(s)
}

// HashUint64 retains xxhash purely to satisfy distribution qualities required by consistent hashing.
// Evaluates integer placements uniformly avoiding clustered collisions heavily.
func HashUint64(x uint64) uint64 {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], x)
	return xxhash.Sum64(buf[:])
}

// ParseStrategy translates string definitions into load balancing enumerators securely.
// Assigns the standard RoundRobin approach if matching configurations fail.
func ParseStrategy(s string) Strategy {
	switch s {
	case def.StrategyLeastConn:
		return StrategyLeastConn
	case def.StrategyRandom:
		return StrategyRandom
	case def.StrategyWeightedLeastConn:
		return StrategyWeightedLeastConn
	case def.StrategyIPHash:
		return StrategyIPHash
	case def.StrategyURLHash:
		return StrategyURLHash
	case def.StrategyLeastResponseTime:
		return StrategyLeastResponseTime
	case def.StrategyPowerOfTwoChoices:
		return StrategyPowerOfTwoChoices
	case def.StrategyConsistentHash:
		return StrategyConsistentHash
	default:
		return StrategyRoundRobin
	}
}
