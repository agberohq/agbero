package health

import (
	"github.com/olekukonko/mappo"

	"github.com/agberohq/agbero/internal/core/alaye"
)

// Registry provides a high-performance, lock-free global store for backend health scores.
type Registry struct {
	scores *mappo.Concurrent[alaye.Key, *Score]
}

// NewRegistry initializes an empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		scores: mappo.NewConcurrent[alaye.Key, *Score](),
	}
}

// Clear empties the entire registry.
func (r *Registry) Clear() {
	r.scores.Clear()
}

// Delete removes a score from the registry.
func (r *Registry) Delete(key alaye.Key) {
	r.scores.Delete(key)
}

// Get retrieves a health score by its key.
func (r *Registry) Get(key alaye.Key) (*Score, bool) {
	return r.scores.Get(key)
}

// GetOrSet retrieves an existing score or atomically sets a new one if it doesn't exist.
func (r *Registry) GetOrSet(key alaye.Key, score *Score) *Score {
	s := r.scores.Compute(key, func(current *Score, exists bool) (newValue *Score, keep bool) {
		if exists {
			return current, true
		}
		return score, true
	})
	return s
}

// Set stores a health score at the given key, overwriting any existing value.
func (r *Registry) Set(key alaye.Key, score *Score) {
	r.scores.Set(key, score)
}
