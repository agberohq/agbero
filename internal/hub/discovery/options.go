package discovery

import (
	"github.com/fsnotify/fsnotify"
	"github.com/olekukonko/jack"
	"github.com/olekukonko/ll"

	"github.com/agberohq/agbero/internal/hub/cluster"
)

type Option func(host *Host)

// WithClusterManager configures cluster support for the host discovery module.
// Enables automatic synchronization of local file changes with the broader network.
func WithClusterManager(cm *cluster.Manager) Option {
	return func(h *Host) {
		h.clusterMgr = cm
	}
}

func WithLifetime(l *jack.Lifetime) Option {
	return func(h *Host) {
		h.lifetimes = l
	}
}

func WithLogger(logger *ll.Logger) Option {
	return func(host *Host) {
		host.logger = logger
	}
}

func WithWatcher(watcher *fsnotify.Watcher) Option {
	return func(host *Host) {
		host.watcher = watcher
	}
}
