package gate

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGate_FullAndCancelled(t *testing.T) {
	g := NewGroup(1, 20*time.Millisecond)
	if err := g.Gate("a").Enter(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := g.Gate("a").Enter(context.Background()); !errors.Is(err, ErrFull) {
		t.Errorf("full gate: %v, want ErrFull", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.Gate("a").Enter(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if err := g.Gate("b").Enter(context.Background()); err != nil {
		t.Errorf("another name must have its own slots: %v", err)
	}
	g.Gate("a").Leave()
	if err := g.Gate("a").Enter(context.Background()); err != nil {
		t.Errorf("slot was not given back: %v", err)
	}
}

// Under contention every caller must get through: a slot that is given back while
// another caller starts to wait used to be lost, and that caller waited forever.
func TestGate_NoLostWakeups(t *testing.T) {
	const size, callers, rounds = 4, 64, 2000
	g := New(size, 30*time.Second)
	var running, failed atomic.Int64
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			for range rounds {
				if err := g.Enter(context.Background()); err != nil {
					failed.Add(1)
					return
				}
				if running.Add(1) > size {
					failed.Add(1)
				}
				runtime.Gosched()
				running.Add(-1)
				g.Leave()
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a caller is stuck although slots are free")
	}
	if failed.Load() > 0 {
		t.Fatalf("%d callers failed", failed.Load())
	}
}
