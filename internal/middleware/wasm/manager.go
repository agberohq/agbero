package wasm

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"sync"

	"github.com/olekukonko/ll"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"

	"github.com/agberohq/agbero/internal/core/alaye"
)

// Manager manages WASM module and instance pooling
type Manager struct {
	logger     *ll.Logger
	runtime    wazero.Runtime
	compiled   wazero.CompiledModule
	config     *alaye.Wasm
	configJSON []byte

	pool     sync.Pool // Pool of reusable instances
	hostOnce sync.Once // Ensures ExportHostFunctions runs exactly once per Manager
}

// NewManager initializes the WASM runtime and precompiled module
func NewManager(ctx context.Context, logger *ll.Logger, cfg *alaye.Wasm) (*Manager, error) {
	code, err := os.ReadFile(cfg.Module)
	if err != nil {
		return nil, err
	}

	// Keeper copy of config
	safeConfig := make(map[string]string)
	if cfg.Config != nil {
		maps.Copy(safeConfig, cfg.Config)
	}
	cfgJSON, err := json.Marshal(safeConfig)
	if err != nil {
		return nil, err
	}

	// Cap Wasm memory to 512 pages (32 Megabytes) per instance
	runtimeConfig := wazero.NewRuntimeConfig().WithMemoryLimitPages(512)
	r := wazero.NewRuntimeWithConfig(ctx, runtimeConfig)
	wasi_snapshot_preview1.MustInstantiate(ctx, r)

	compiled, err := r.CompileModule(ctx, code)
	if err != nil {
		return nil, err
	}

	m := &Manager{
		logger:     logger.Namespace("wasm"),
		runtime:    r,
		compiled:   compiled,
		config:     cfg,
		configJSON: cfgJSON,
	}

	// Initialize sync.Pool for module instances
	m.pool.New = func() any {
		modConfig := wazero.NewModuleConfig().
			WithStdout(os.Stdout).
			WithStderr(os.Stderr).
			WithName("") // empty name → wazero assigns a unique anonymous name per instance,
		// preventing "module already instantiated" errors under concurrency
		mod, err := m.runtime.InstantiateModule(ctx, m.compiled, modConfig)
		if err != nil {
			m.logger.Error("failed to instantiate wasm module for pool: %v", err)
			return nil
		}
		return &Instance{
			m:   m,
			c:   modConfig,
			mod: mod,
		}
	}

	// Register the host function module ("env") exactly once per Manager.
	// Doing this here rather than in Handler() prevents per-request compilation
	// and lock contention inside wazero's module registry.
	m.ExportHostFunctions()

	return m, nil
}

// Close shuts down the WASM runtime
func (m *Manager) Close(ctx context.Context) {
	m.runtime.Close(ctx)
}

// CloseInstance returns the WASM instance to the pool
func (m *Manager) CloseInstance(ctx context.Context, i *Instance) {
	if i == nil || i.mod == nil {
		return
	}
	m.pool.Put(i)
}

// GetInstance returns a pooled WASM instance
func (m *Manager) GetInstance(ctx context.Context) (*Instance, error) {
	obj := m.pool.Get()
	if obj == nil {
		// Pool.New failed, instantiate manually
		modConfig := wazero.NewModuleConfig().
			WithStdout(os.Stdout).
			WithStderr(os.Stderr).
			WithName("") // consistent with pool.New: unique anonymous instance
		mod, err := m.runtime.InstantiateModule(ctx, m.compiled, modConfig)
		if err != nil {
			return nil, err
		}
		return &Instance{
			m:   m,
			c:   modConfig,
			mod: mod,
		}, nil
	}
	inst := obj.(*Instance)
	return inst, nil
}
