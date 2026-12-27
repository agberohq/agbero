package metrics

import (
	"github.com/olekukonko/mappo"

	"github.com/agberohq/agbero/internal/core/alaye"
)

type BackendStats struct {
	Activity *Activity
}

func (s *BackendStats) Close() {
	if s.Activity != nil && s.Activity.Latency != nil {
		s.Activity.Latency.Close()
	}
}

type Registry struct {
	items *mappo.Concurrent[alaye.Key, *BackendStats]
}

func NewRegistry() *Registry {
	return &Registry{
		items: mappo.NewConcurrent[alaye.Key, *BackendStats](),
	}
}

func (r *Registry) Clear() {
	r.items.Clear()
}

func (r *Registry) Close() {
	r.items.Range(func(k alaye.Key, v *BackendStats) bool {
		v.Close()
		return true
	})
}

func (r *Registry) Get(key alaye.Key) *BackendStats {
	stats, _ := r.items.Get(key)
	return stats
}

func (r *Registry) GetOrRegister(key alaye.Key) *BackendStats {
	stats := r.items.Compute(key, func(current *BackendStats, exists bool) (*BackendStats, bool) {
		if exists {
			return current, true
		}
		return &BackendStats{
			Activity: NewActivity(),
		}, true
	})
	return stats
}

func (r *Registry) Prune(keepKeys map[alaye.Key]bool) {
	var toClose []*BackendStats

	r.items.Range(func(k alaye.Key, v *BackendStats) bool {
		if !keepKeys[k] {
			toClose = append(toClose, v)
			r.items.Delete(k)
		}
		return true
	})

	for _, v := range toClose {
		v.Close()
	}
}

// Snapshot returns a stable copy of every registered key together with its stats
// pointer. Callers that only need to *observe* the set of backends (telemetry,
// metrics exporters) must use this instead of walking the host configuration:
// the config is owned by discovery and may be rewritten while it is being built,
// whereas the registry is the canonical, concurrency-safe list.
func (r *Registry) Snapshot() map[alaye.Key]*BackendStats {
	out := make(map[alaye.Key]*BackendStats, r.items.Len())
	r.items.Range(func(k alaye.Key, v *BackendStats) bool {
		out[k] = v
		return true
	})
	return out
}
