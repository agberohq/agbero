// Package gate limits how many requests run at the same time.
package gate

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrFull is returned when no slot became free in time.
var ErrFull = errors.New("too many concurrent requests")

// Gate is a fixed number of slots. Waiters are served in order, and a slot that
// is given back always reaches one of them.
type Gate struct {
	slots   chan struct{}
	maxWait time.Duration
}

// New returns a gate with size slots, for which Enter waits at most maxWait.
func New(size int, maxWait time.Duration) *Gate {
	return &Gate{slots: make(chan struct{}, max(size, 1)), maxWait: maxWait}
}

// Enter takes a slot. The caller must call Leave when it returns nil.
func (g *Gate) Enter(ctx context.Context) error {
	select {
	case g.slots <- struct{}{}:
		return nil
	default:
	}
	timer := time.NewTimer(g.maxWait)
	defer timer.Stop()
	select {
	case g.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrFull
	}
}

// Leave gives a slot back.
func (g *Gate) Leave() { <-g.slots }

// Group holds one gate per name, all of the same size.
type Group struct {
	mu      sync.RWMutex
	gates   map[string]*Gate
	size    int
	maxWait time.Duration
}

// NewGroup returns an empty group.
func NewGroup(size int, maxWait time.Duration) *Group {
	return &Group{gates: make(map[string]*Gate), size: size, maxWait: maxWait}
}

// Gate returns the gate for name, creating it on first use.
func (g *Group) Gate(name string) *Gate {
	g.mu.RLock()
	gate := g.gates[name]
	g.mu.RUnlock()
	if gate != nil {
		return gate
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if gate = g.gates[name]; gate == nil {
		gate = New(g.size, g.maxWait)
		g.gates[name] = gate
	}
	return gate
}
