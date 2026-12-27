package agbero

import (
	"github.com/agberohq/keeper"
	"github.com/olekukonko/jack"
	"github.com/olekukonko/ll"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/hub/discovery"
	"github.com/agberohq/agbero/internal/hub/resource"
	"github.com/agberohq/agbero/internal/operation/api"
)

type Option func(server *Server)

func WithAPIShared(shared *api.Shared) Option {
	return func(server *Server) {
		server.apiShared = shared
	}
}

// WithControlSocket enables the local coordinator socket used by CLI commands.
func WithControlSocket(path string) Option {
	return func(server *Server) {
		server.controlPath = path
	}
}

func WithGlobalConfig(global *alaye.Global) Option {
	return func(server *Server) {
		server.global = global
	}
}

func WithHostManager(hm *discovery.Host) Option {
	return func(server *Server) {
		server.hostManager = hm
	}
}

func WithKeeper(store *keeper.Keeper) Option {
	return func(server *Server) {
		server.keeperStore = store
	}
}

func WithLogger(logger *ll.Logger) Option {
	return func(server *Server) {
		server.logger = logger
	}
}

func WithResource(res *resource.Resource) Option {
	return func(server *Server) {
		server.resource = res
	}
}

func WithShutdownManager(sm *jack.Shutdown) Option {
	return func(server *Server) {
		server.shutdown = sm
	}
}
