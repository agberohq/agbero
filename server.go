package agbero

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/hub/secrets"
	"github.com/agberohq/agbero/internal/pkg/update"

	"github.com/agberohq/agbero/internal/core/woos"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/handlers"
	"github.com/agberohq/agbero/internal/hub/cluster"
	"github.com/agberohq/agbero/internal/hub/control"
	"github.com/agberohq/agbero/internal/hub/cook"
	"github.com/agberohq/agbero/internal/hub/discovery"
	"github.com/agberohq/agbero/internal/hub/orchestrator"
	relayhub "github.com/agberohq/agbero/internal/hub/relay"
	"github.com/agberohq/agbero/internal/hub/resource"
	"github.com/agberohq/agbero/internal/hub/tlss"
	"github.com/agberohq/agbero/internal/middleware/firewall"
	"github.com/agberohq/agbero/internal/operation/api"
	"github.com/agberohq/agbero/internal/pkg/parser"
	"github.com/agberohq/agbero/internal/pkg/revoke"
	"github.com/agberohq/agbero/internal/pkg/security"
	"github.com/agberohq/agbero/internal/pkg/telemetry"
	"github.com/agberohq/agbero/internal/pkg/tunnel"
	"github.com/agberohq/keeper"
	"github.com/agberohq/oshodi"
	"github.com/olekukonko/errors"
	"github.com/olekukonko/jack"
	"github.com/olekukonko/ll"
	"github.com/olekukonko/mappo"
)

type Server struct {
	configPath string
	configSHA  string

	hostManager     *discovery.Host
	global          *alaye.Global
	tlsManager      *tlss.Manager
	securityManager *security.PPK
	resource        *resource.Resource
	orchManager     *orchestrator.Manager

	reloadMu  sync.Mutex
	mu        sync.RWMutex
	listeners []handlers.Listener

	logger *ll.Logger

	clusterManager *cluster.Manager
	cookManager    *cook.Manager
	trafficManager *handlers.Manager

	relayServers    map[string]*relayhub.Server // by config fingerprint
	relayAgents     map[string]context.CancelFunc
	relayDispatcher *relayhub.Dispatcher

	shutdown *jack.Shutdown

	firewall    *firewall.Engine
	sharedState woos.SharedState

	telemetryStore     *telemetry.Store
	telemetryCollector *telemetry.Collector

	adminSrv      *http.Server
	pprofSrv      *http.Server
	controlPath   string
	controlServer *control.Server

	keeperStore   *keeper.Keeper
	revokeStore   *revoke.Store
	updateChecker *update.Checker

	totpHandler *api.TOTP
	apiShared   *api.Shared
}

func NewServer(opts ...Option) *Server {
	s := &Server{}
	for _, opt := range opts {
		opt(s)
	}

	if s.resource == nil {
		s.resource = resource.New(
			resource.WithLogger(s.logger),
			resource.WithShutdown(s.shutdown),
			resource.WithReaper(func(ctx context.Context, id string) {
				if s.resource != nil {
					if it, ok := s.resource.RouteCache.Load(id); ok {
						if h, ok := it.Value.(*handlers.Route); ok {
							h.Close()
						}
					}
					s.resource.RouteCache.Delete(id)
				}
			}))
	}
	return s
}

// clusterNodeName names this node in the cluster, or returns "" to leave that to
// the cluster manager. Names must be unique, so the admin address serves only if it
// identifies the machine; its default is a loopback address, the same on every node.
func clusterNodeName(global *alaye.Global) string {
	host, _, err := net.SplitHostPort(global.Admin.Address)
	ip := net.ParseIP(host)
	local := host == "" || host == def.LocalhostExact || (ip != nil && (ip.IsLoopback() || ip.IsUnspecified()))
	if err == nil && !local {
		return global.Admin.Address
	}
	return ""
}

func (s *Server) OnClusterChange(key string, value []byte, deleted bool) {
	if s.hostManager != nil {
		s.hostManager.OnClusterChange(key, value, deleted)
	}
}

func (s *Server) OnClusterCert(domain string, certPEM, keyPEM []byte) error {
	if s.tlsManager != nil {
		return s.tlsManager.ApplyClusterCertificate(domain, certPEM, keyPEM)
	}
	return nil
}

func (s *Server) OnClusterChallenge(token, keyAuth string, deleted bool) {
	if s.tlsManager != nil {
		s.tlsManager.ApplyClusterChallenge(token, keyAuth, deleted)
	}
}

func (s *Server) Start(configPath string) error {
	s.mu.Lock()
	s.configPath = configPath
	s.mu.Unlock()

	if s.hostManager == nil {
		return def.ErrHostManagerRequired
	}
	if s.global == nil {
		return def.ErrGlobalConfigRequired
	}
	if s.logger == nil {
		s.logger = ll.New(def.Name).Enable()
	}

	if configPath != "" {
		absConfigPath, err := filepath.Abs(configPath)
		if err != nil {
			absConfigPath = configPath
		}
		woos.DefaultApply(s.global, absConfigPath)
		if sha, err := s.configComputeSHA(); err == nil {
			s.configSHA = sha
			s.logger.Fields("config_path", absConfigPath, "sha256", sha[:12]).Infof("config loaded")
		}
	} else {
		woos.DefaultApply(s.global, ".")
		s.logger.Info("starting in ephemeral mode")
	}
	s.resource.UpdateGlobal(s.global.Env)

	var err error
	if s.keeperStore == nil && configPath != "" {
		s.keeperStore, err = secrets.Open(secrets.Config{
			DataDir:         s.global.Storage.DataDir,
			Setting:         &s.global.Security.Keeper,
			Logger:          s.logger,
			Interactive:     false,
			DisableAutoLock: true,
		})
		if err != nil {
			s.logger.Fatal("Keeper initialization failed. Cannot start: ", err)
		}
	}

	if s.keeperStore != nil {
		if s.keeperStore.IsLocked() {
			s.logger.Fatal("Keeper is locked. Set AGBERO_KEEPER_PASSPHRASE, configure keeper.passphrase_file, or set keeper.passphrase in agbero.hcl")
		}

		s.resource.Apply(resource.WithKeeper(s.keeperStore))
		s.logger.Info("Keeper unlocked successfully")

		secrets.NewResolver(s.keeperStore).Wire()
		s.logger.Info("Secret resolver wired")

		ppkPEM, err := s.keeperStore.Get(expect.Vault().Key("internal"))
		if err != nil {
			s.logger.Fatal("Failed to load Internal Auth Key from Keeper. Run 'agbero init' first. Error: ", err)
		}
		s.securityManager, err = security.LoadPPKFromPEM(ppkPEM)
		if err != nil {
			s.logger.Fatal("Failed to parse Internal Auth Key: ", err)
		}
		s.logger.Info("Loaded Internal Auth Key (PPK)")
	}

	// Start background update check once — non-blocking, result served via /uptime.
	if s.updateChecker == nil {
		s.updateChecker = update.New(woos.Version, "https://api.github.com/repos/agberohq/agbero/releases/latest")
		s.updateChecker.Start()
	}

	if err := s.tlsValidate(); err != nil {
		return err
	}

	if configPath != "" {
		if err := s.hostManager.ReloadFull(); err != nil {
			return err
		}
	}

	hosts, _ := s.hostManager.LoadAll()

	cookCfg := cook.ManagerConfig{
		WorkDir: s.global.Storage.WorkDir,
		Pool:    s.resource.Background,
		Logger:  s.logger,
	}

	cookMgr, err := cook.NewManager(cookCfg)
	if err == nil {
		s.cookManager = cookMgr
		seenGitConfigs := make(map[string]alaye.Git)
		for _, hcfg := range hosts {
			for _, r := range hcfg.Routes {

				if r.Web.Git.Enabled.Active() {
					s.registerGitConfig(r.Web.Git, seenGitConfigs)
				}
				for _, mount := range r.Web.Mounts {
					if mount.Git.Enabled.Active() {
						s.registerGitConfig(mount.Git, seenGitConfigs)
					}
				}

				if r.Serverless.Git.Enabled.Active() {
					if !s.global.Security.Allow.ServerlessGit.Active() {
						return fmt.Errorf(
							"serverless git is disabled by default due to RCE risk: "+
								"a compromised repository grants arbitrary code execution on this host. "+
								"Set 'serverless_git = true' in your  allow security block to opt in. "+
								"Offending git id: %q",
							r.Serverless.Git.ID,
						)
					}
					s.logger.Warn(
						"\u26a0\ufe0f  SECURITY WARNING: serverless git is enabled. " +
							"A compromised repository is equivalent to remote code execution on this host. " +
							"Ensure all wired repositories are trusted and access-controlled.",
					)
					s.registerGitConfig(r.Serverless.Git, seenGitConfigs)
				}
			}
		}
	} else {
		s.logger.Fields("err", err).Error("failed to initialize git cook manager on boot")
	}

	s.orchManager = orchestrator.New(orchestrator.Config{
		Logger:          s.logger,
		WorkDir:         s.global.Storage.WorkDir,
		CookMgr:         s.cookManager,
		GlobalEnv:       s.global.Env,
		AllowedCommands: s.global.Security.Allow.Commands,
		DropPrivileges:  !s.global.Development,
	})

	if s.global.Gossip.SharedState.Enabled.Active() {
		if s.global.Gossip.SharedState.Driver == "redis" {
			ss, err := cluster.NewRedisSharedState(s.global.Gossip.SharedState.Redis)
			if err != nil {
				s.logger.Error("failed to initialize redis shared state", "err", err)
			} else {
				s.sharedState = ss
				if s.shutdown != nil {
					s.shutdown.RegisterFunc("SharedState", func() { _ = ss.Close() })
				}
				s.logger.Info("redis shared state initialized for cluster")
			}
		}
	}

	if s.global.Gossip.Enabled.Active() {

		cfg := cluster.Config{
			Name:     clusterNodeName(s.global),
			BindPort: s.global.Gossip.Port,
			Secret:   []byte(s.global.Gossip.SecretKey.String()),
			Seeds:    s.global.Gossip.Seeds,
			HostsDir: s.global.Storage.HostsDir,
		}

		if s.keeperStore != nil {
			cfg.KeeperSnapshot = s.keeperSnapshot
			cfg.KeeperWrite = s.keeperWrite
		}

		cm, err := cluster.NewManager(cfg, s, s.logger)
		if err != nil {
			s.logger.Fields("err", err).Error("cluster disabled: failed to start")
		} else {
			s.clusterManager = cm
			s.hostManager.SetClusterManager(cm)
			if s.shutdown != nil {
				s.shutdown.RegisterFunc("ClusterHandler", func() { _ = s.clusterManager.Shutdown() })
			}
		}
	}

	var telemetryCollector *telemetry.Collector
	if s.global.Storage.DataDir != "" {
		ts, err := telemetry.NewStore(s.global.Storage.DataDir)
		if err != nil {
			s.logger.Fields("err", err).Warn("telemetry store unavailable, history disabled")
		} else {
			s.telemetryStore = ts
			col := telemetry.NewCollector(ts, s.hostManager, s.resource, s.logger)
			// Started after BuildListeners() below: the collector samples
			// immediately, and sampling before the route handlers exist read
			// config that was still being prepared at startup.
			telemetryCollector = col
			s.telemetryCollector = col
			if s.shutdown != nil {
				s.shutdown.RegisterFunc("Telemetry", func() {
					col.Stop()
					_ = ts.Close()
				})
			}
			s.logger.Info("telemetry store initialized")
		}
	}

	if s.global.Storage.DataDir != "" {
		if rs, err := revoke.New(s.global.Storage.DataDir, s.logger); err != nil {
			s.logger.Fields("err", err).Warn("revoke store failed to load, token revocation disabled")
		} else {
			s.revokeStore = rs
		}
	}

	if s.controlPath != "" {
		cs := control.NewServer(s.controlPath)
		cs.Handle("revoke.add", s.controlRevoke)
		if err := cs.Start(); err != nil {
			return errors.Newf("control socket: %w", err)
		}
		s.controlServer = cs
		if s.shutdown != nil {
			s.shutdown.RegisterFunc("ControlSocket", func() { _ = cs.Close() })
		}
		s.logger.Fields("socket", s.controlPath).Info("local control socket started")
	}

	s.tlsManager = tlss.NewManager(s.logger, s.hostManager, s.global, s.keeperStore)
	if s.shutdown != nil {
		s.shutdown.RegisterFunc("TLSManager", s.tlsManager.Close)
	}
	if s.clusterManager != nil {
		s.tlsManager.SetUpdateCallback(func(domain string, certPEM, keyPEM []byte) {
			_ = s.clusterManager.BroadcastCert(domain, certPEM, keyPEM)
		})
		s.tlsManager.SetCluster(s.clusterManager)
	}

	s.tlsManager.PreloadLocalCertificates(hosts)

	s.syncRelay()

	var trustedProxies []string
	if s.global.Security.Enabled.Active() {
		trustedProxies = s.global.Security.Allow.Proxies
	}
	ipMgr := zulu.NewIPManager(trustedProxies)

	// Build the named tunnel pool registry from global tunnel {} blocks.
	// An error here is fatal — a misconfigured tunnel referenced by a route
	// would silently send traffic direct, which is never the right fallback.
	tunnelPools, err := buildTunnelPools(s.global.Tunnels, s.logger)
	if err != nil {
		return errors.Newf("tunnel init: %w", err)
	}

	tmCfg := handlers.ManagerConfig{
		Global:      s.global,
		HostManager: s.hostManager,
		Resource:    s.resource,
		IPMgr:       ipMgr,
		CookManager: s.cookManager,
		TLSManager:  s.tlsManager,
		SharedState: s.sharedState,
		OrchManager: s.orchManager,
		TunnelPools: tunnelPools,
		Relay:       s.relayDispatcher,
	}

	tm, err := handlers.NewManager(tmCfg)
	if err != nil {
		return errors.Newf("traffic manager init: %w", err)
	}
	s.trafficManager = tm
	s.firewall = tm.Firewall()

	if s.shutdown != nil {
		_ = s.shutdown.RegisterWithPriority("TrafficManager", 1, func(ctx context.Context) error {
			tm.Close()
			return nil
		})
	}

	s.apiShared = &api.Shared{
		Logger:        s.logger,
		Cluster:       s.clusterManager,
		Keeper:        s.keeperStore,
		Discovery:     s.hostManager,
		PPK:           s.securityManager,
		Telemetry:     s.telemetryStore,
		RevokeStore:   s.revokeStore,
		UpdateChecker: s.updateChecker,
		Relay:         s.relayDispatcher,
	}

	s.apiShared.UpdateState(&api.ActiveState{
		Global:   s.global,
		Firewall: s.firewall,
		TLSS:     s.tlsManager,
	})

	if s.global.Admin.TOTP.Enabled.Active() {
		s.totpHandler = api.NewTOTP(s.apiShared)
	}

	listeners := tm.BuildListeners()
	s.mu.Lock()
	s.listeners = listeners
	s.mu.Unlock()

	// Routes now exist, so the first telemetry sample is safe to take.
	if telemetryCollector != nil {
		telemetryCollector.Start()
	}

	if len(listeners) == 0 {
		return def.ErrNoBindAddr
	}

	for _, l := range listeners {
		go func(listener handlers.Listener) {
			s.logger.Fields("bind", listener.Addr(), "proto", listener.Kind()).Info("listener starting")
			if err := listener.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Fields("err", err, "bind", listener.Addr()).Error("listener failed")
			}
		}(l)
	}

	if s.shutdown != nil {
		s.shutdown.RegisterFunc("Relay", s.stopRelay)
	}

	if configPath != "" {
		go s.serverWatchConfig()
	}

	s.startAdminServer()
	s.startPprofServer()

	if s.shutdown != nil {
		// Priority 0 — stop accepting new connections first.
		// Must run before resource cleanup so in-flight requests can drain.
		_ = s.shutdown.RegisterWithPriority("Listeners", 0, s.shutdownImpl)
		// TrafficManager and TLSManager move to priority 1 — after listeners drain.
	}

	<-s.shutdown.Done()
	return nil
}

func (s *Server) Reload() {
	// The config watcher, a signal and the admin API can all ask for a reload;
	// overlapping runs would each swap the relay and listener state.
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	s.mu.RLock()
	configPath := s.configPath
	s.mu.RUnlock()

	if configPath == "" {
		s.logger.Warn("reload requested but no config path is set")
		return
	}

	sha, err := s.configComputeSHA()
	if err != nil {
		s.logger.Fields("err", err).Error("reload: failed to hash config")
		return
	}

	s.mu.RLock()
	currentSHA := s.configSHA
	currentGlobal := s.global
	s.mu.RUnlock()

	if sha == currentSHA {
		s.logger.Info("reload: config unchanged")
		return
	}

	global, err := parser.LoadGlobal(configPath)
	if err != nil {
		s.logger.Fields("err", err).Error("reload: failed to parse config, keeping existing config")
		return
	}

	if currentGlobal.Logging.Diff.Active() {
		for _, v := range zulu.Diff(currentGlobal, global) {
			s.logger.Debug(v)
		}
	}

	absConfigPath, _ := filepath.Abs(configPath)
	woos.DefaultApply(global, absConfigPath)

	if err := s.hostManager.ReloadFull(); err != nil {
		s.logger.Fields("err", err).Error("reload: failed to reload hosts")
	}

	var newSharedState woos.SharedState
	if global.Gossip.SharedState.Enabled.Active() && global.Gossip.SharedState.Driver == "redis" {
		ss, err := cluster.NewRedisSharedState(global.Gossip.SharedState.Redis)
		if err == nil {
			newSharedState = ss
			s.logger.Info("redis shared state reloaded")
		} else {
			s.logger.Error("failed to reload redis shared state", "err", err)
		}
	}

	var trustedProxies []string
	if global.Security.Enabled.Active() {
		trustedProxies = global.Security.Allow.Proxies
	}
	ipMgr := zulu.NewIPManager(trustedProxies)

	newTLSManager := tlss.NewManager(s.logger, s.hostManager, global, s.keeperStore)
	if s.clusterManager != nil {
		newTLSManager.SetUpdateCallback(func(domain string, certPEM, keyPEM []byte) {
			_ = s.clusterManager.BroadcastCert(domain, certPEM, keyPEM)
		})
		newTLSManager.SetCluster(s.clusterManager)
	}

	// Bring the relays in line before the traffic manager, so the dispatcher it
	// is given covers them.
	hosts, _ := s.hostManager.LoadAll()
	s.syncRelay()

	// Rebuild tunnel pools from the reloaded global config.
	var reloadedTunnelPools map[string]*tunnel.Pool
	reloadedTunnelPools, err = buildTunnelPools(global.Tunnels, s.logger)
	if err != nil {
		s.logger.Fields("err", err).Error("reload: failed to build tunnel pools, keeping existing config")
		if newSharedState != nil {
			_ = newSharedState.Close()
		}
		newTLSManager.Close()
		return
	}

	tmCfg := handlers.ManagerConfig{
		Global:      global,
		HostManager: s.hostManager,
		Resource:    s.resource,
		IPMgr:       ipMgr,
		CookManager: s.cookManager,
		TLSManager:  newTLSManager,
		SharedState: newSharedState,
		OrchManager: s.orchManager,
		TunnelPools: reloadedTunnelPools,
		Relay:       s.relayDispatcher,
	}

	s.mu.RLock()
	oldTrafficManagerForFirewall := s.trafficManager
	s.mu.RUnlock()

	// Hand the open firewall database to the replacement manager instead of
	// closing it here: bolt holds an exclusive file lock, so the file can only be
	// reopened after the old engine is closed — but the old listeners are still
	// draining in-flight requests through that engine. Sharing the store keeps
	// bans working (and persistent) for both engines across the swap; ownership is
	// reference counted and the last manager to close releases the file.
	if oldTrafficManagerForFirewall != nil {
		tmCfg.FirewallStore = oldTrafficManagerForFirewall.FirewallStore()
	}

	newTM, err := handlers.NewManager(tmCfg)
	if err != nil {
		s.logger.Fields("err", err).Error("reload: failed to create traffic manager, keeping existing config")
		if newSharedState != nil {
			_ = newSharedState.Close()
		}
		newTLSManager.Close()
		return
	}

	newListeners := newTM.BuildListeners()

	// Take the sockets before the old listeners let go of them; otherwise every
	// reload refuses connections until the ports are bound again. A listener that
	// cannot bind yet (an address the old config holds in another form) is
	// retried below once the old one has stopped.
	for _, l := range newListeners {
		if b, ok := l.(handlers.Binder); ok {
			if err := b.Bind(); err != nil {
				s.logger.Fields("err", err, "bind", l.Addr(), "proto", l.Kind()).Debug("reload: socket not free yet, will retry")
			}
		}
	}

	s.mu.Lock()
	oldListeners := s.listeners
	oldTrafficManager := s.trafficManager
	oldSharedState := s.sharedState
	oldTLSManager := s.tlsManager

	s.global = global
	s.configSHA = sha
	s.sharedState = newSharedState

	s.resource.UpdateGlobal(s.global.Env)

	s.tlsManager = newTLSManager

	s.trafficManager = newTM
	s.firewall = newTM.Firewall()
	s.listeners = newListeners
	s.mu.Unlock()

	s.apiShared.Relay = s.relayDispatcher
	s.apiShared.UpdateState(&api.ActiveState{
		Global:   global,
		Firewall: newTM.Firewall(),
		TLSS:     newTLSManager,
	})

	if global.Admin.TOTP.Enabled.Active() && s.totpHandler == nil {
		s.totpHandler = api.NewTOTP(s.apiShared)
	}

	validKeys := make(map[alaye.Key]bool)
	validRouteKeys := make(map[string]bool)

	for domain, h := range hosts {
		for _, r := range h.Routes {
			validRouteKeys[newTM.RouteKey(&r, h)] = true
			if r.Backends.Enabled.Active() {
				for _, srv := range r.Backends.Servers {
					validKeys[r.KeyBackend(domain, srv.Address.String())] = true
				}
			}

			if r.Serverless.Enabled.Active() {
				for _, rp := range r.Serverless.Replay {
					validKeys[r.KeyReplay(domain, rp.Name)] = true
				}
				for _, wk := range r.Serverless.Workers {
					validKeys[r.KeyWorker(domain, wk.Name)] = true
				}
			}
		}
		for _, proxy := range h.Proxies {
			for _, srv := range proxy.Backends {
				validKeys[proxy.BackendKey(srv.Address.String())] = true
			}
		}
	}

	s.resource.Metrics.Prune(validKeys)

	if s.cookManager != nil {
		validGitIDs := make(map[string]bool)
		seenGitConfigs := make(map[string]alaye.Git)
		for _, hcfg := range hosts {
			for _, r := range hcfg.Routes {
				if r.Web.Git.Enabled.Active() {
					validGitIDs[r.Web.Git.ID] = true
					s.registerGitConfig(r.Web.Git, seenGitConfigs)
				}
				for _, mount := range r.Web.Mounts {
					if mount.Git.Enabled.Active() {
						validGitIDs[mount.Git.ID] = true
						s.registerGitConfig(mount.Git, seenGitConfigs)
					}
				}
				if r.Serverless.Git.Enabled.Active() {
					if !s.global.Security.Allow.ServerlessGit.Active() {
						s.logger.Fields("git_id", r.Serverless.Git.ID).Error(
							"serverless git route ignored: serverless_git is not set in security block",
						)
					} else {
						validGitIDs[r.Serverless.Git.ID] = true
						s.registerGitConfig(r.Serverless.Git, seenGitConfigs)
					}
				}
			}
		}
		s.cookManager.Prune(validGitIDs)
	}

	var staleRoutes []string
	s.resource.RouteCache.Range(func(k string, it *mappo.Item) bool {
		if !validRouteKeys[k] {
			staleRoutes = append(staleRoutes, k)
		}
		return true
	})
	for _, k := range staleRoutes {
		s.resource.RouteCache.Delete(k)
		if s.resource.Reaper != nil {
			s.resource.Reaper.Remove(k)
		}
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), def.DefaultReloadDrainTimeout)
		defer cancel()

		var wg sync.WaitGroup
		for _, l := range oldListeners {
			wg.Add(1)
			go func(oldListener handlers.Listener) {
				defer wg.Done()
				if err := oldListener.Stop(ctx); err != nil {
					s.logger.Fields("bind", oldListener.Addr(), "proto", oldListener.Kind(), "err", err).
						Warn("old listener did not drain cleanly")
				}
			}(l)
		}
		wg.Wait()

		// Close the old firewall database only after all old listeners have
		// stopped. Moving CloseFirewall() to here (from before NewManager)
		// closes the race window where in-flight requests on the old listeners
		// could hit a closed bbolt database and panic with "database not open".
		//if oldTrafficManagerForFirewall != nil {
		//	oldTrafficManagerForFirewall.CloseFirewall()
		//}

		oldTLSManager.Close()

		if oldTrafficManager != nil {
			oldTrafficManager.Close()
		}

		if oldSharedState != nil {
			_ = oldSharedState.Close()
		}
	}()

	for _, l := range newListeners {
		go func(listener handlers.Listener) {
			s.logger.Fields("bind", listener.Addr(), "proto", listener.Kind()).Info("reloaded listener")
			// Sockets are shared across reloads; this only covers an address the
			// old config held in another form, until its listener has drained.
			deadline := time.Now().Add(2 * def.DefaultReloadDrainTimeout)
			for {
				err := listener.Start()
				if err != nil {
					errStr := err.Error()

					if strings.Contains(errStr, "address already in use") || strings.Contains(errStr, "Only one usage") {
						if time.Now().Before(deadline) {
							time.Sleep(100 * time.Millisecond)
							continue
						}
					}
					if !errors.Is(err, http.ErrServerClosed) {
						s.logger.Fields("err", err, "bind", listener.Addr()).Error("reloaded listener failed")
					}
				}
				break
			}
		}(l)
	}

	s.logger.Info("configuration reloaded successfully")
}

func (s *Server) shutdownImpl(ctx context.Context) error {
	if s.clusterManager != nil {
		s.clusterManager.BroadcastStatus("draining")
	}
	if s.cookManager != nil {
		s.cookManager.Stop()
	}

	s.mu.RLock()
	listeners := s.listeners
	s.mu.RUnlock()

	var wg sync.WaitGroup
	var firstErr error
	var errMu sync.Mutex
	for _, l := range listeners {
		wg.Add(1)
		go func(listener handlers.Listener) {
			defer wg.Done()
			if err := listener.Stop(ctx); err != nil {
				s.logger.Fields("bind", listener.Addr(), "proto", listener.Kind(), "err", err).
					Warn("listener did not drain cleanly")
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
			}
		}(l)
	}
	wg.Wait()

	s.mu.RLock()
	adminSrv := s.adminSrv
	pprofSrv := s.pprofSrv
	s.mu.RUnlock()

	if adminSrv != nil {
		if err := adminSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if pprofSrv != nil {
		if err := pprofSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}

type controlRevokeRequest struct {
	JTI       string    `json:"jti"`
	Service   string    `json:"service"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) controlRevoke(_ context.Context, raw json.RawMessage) (any, error) {
	if s.revokeStore == nil {
		return nil, errors.New("revocation store unavailable")
	}
	var req controlRevokeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	if req.JTI == "" {
		return nil, errors.New("jti is required")
	}
	if req.ExpiresAt.IsZero() {
		req.ExpiresAt = time.Now().Add(def.DefaultControlRevokeTTL)
	}
	if err := s.revokeStore.Revoke(req.JTI, req.Service, req.ExpiresAt); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

func (s *Server) configComputeSHA() (string, error) {
	hasher := sha256.New()

	s.mu.RLock()
	configPath := s.configPath
	var hostDir string
	if s.global != nil {
		hostDir = s.global.Storage.HostsDir.Path()
	}
	s.mu.RUnlock()

	mainData, err := os.ReadFile(configPath)
	if err != nil {
		return "", err
	}
	hasher.Write(mainData)

	entries, err := os.ReadDir(hostDir)
	if err != nil {
		return hex.EncodeToString(hasher.Sum(nil)), nil
	}

	var files []string
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	for _, name := range files {
		path := filepath.Join(hostDir, name)
		data, _ := os.ReadFile(path)
		hasher.Write([]byte(name))
		hasher.Write(data)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func (s *Server) tlsValidate() error {
	hosts, _ := s.hostManager.LoadAll()
	for domain, h := range hosts {
		if h.TLS.Mode == def.ModeLocalCert && h.TLS.Local.Enabled.Active() {
			if _, err := tls.LoadX509KeyPair(h.TLS.Local.CertFile, h.TLS.Local.KeyFile); err != nil {
				return fmt.Errorf("tls: host %q: %w", domain, err)
			}
		}
	}
	return nil
}

func (s *Server) serverWatchConfig() {
	for {
		select {
		case <-s.hostManager.Changed():
			s.Reload()
		case <-s.shutdown.Done():
			return
		}
	}
}

// stopRelay tears down the active relay listeners and agent loops.
func (s *Server) stopRelay() {
	s.mu.Lock()
	agents, servers := s.relayAgents, s.relayServers
	s.relayAgents, s.relayServers, s.relayDispatcher = nil, nil, nil
	s.mu.Unlock()
	for _, cancel := range agents {
		cancel()
	}
	for _, rs := range servers {
		_ = rs.Close()
	}
}

// relayCertificate serves relay TLS from whichever TLS manager is current, since
// a relay listener outlives the manager it was started with.
func (s *Server) relayCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.RLock()
	m := s.tlsManager
	s.mu.RUnlock()
	return m.GetCertificate(hello)
}

// syncRelay makes the running relay listeners and agents match the loaded hosts.
// Restarting one drops every tunnel through it, so those whose configuration has
// not changed are left alone. Relay-only hosts are valid and have no normal
// routes.
func (s *Server) syncRelay() {
	canonical, err := s.hostManager.LoadCanonical()
	if err != nil {
		s.logger.Fields("err", err).Error("relay: failed to load hosts, keeping current relays")
		return
	}
	hosts := make([]*alaye.Host, 0, len(canonical))
	for _, id := range slices.Sorted(maps.Keys(canonical)) {
		if h := canonical[id]; h != nil && len(h.Domains) > 0 {
			hosts = append(hosts, h)
		}
	}
	s.syncRelayServers(hosts)
	s.syncRelayAgents(hosts)
}

func (s *Server) syncRelayServers(hosts []*alaye.Host) {
	type wanted struct {
		host  *alaye.Host
		relay alaye.Relay
	}
	want := make(map[string]wanted)
	var order []string
	for _, hcfg := range hosts {
		for _, rcfg := range hcfg.Relays {
			key := alaye.Fingerprint(hcfg.Domains[0], hcfg.Bind, hcfg.TLS, rcfg)
			if _, dup := want[key]; !dup {
				want[key] = wanted{host: hcfg, relay: rcfg}
				order = append(order, key)
			}
		}
	}

	s.mu.RLock()
	current := s.relayServers
	s.mu.RUnlock()

	next := make(map[string]*relayhub.Server, len(want))
	for key, rs := range current {
		if _, keep := want[key]; keep {
			next[key] = rs
			continue
		}
		_ = rs.Close()
	}
	servers := make([]*relayhub.Server, 0, len(order))
	for _, key := range order {
		rs := next[key]
		if rs == nil {
			if rs = s.startRelayServer(want[key].host, want[key].relay); rs == nil {
				continue
			}
			next[key] = rs
		}
		servers = append(servers, rs)
	}

	s.mu.Lock()
	s.relayServers = next
	s.relayDispatcher = relayhub.NewDispatcher(servers)
	s.mu.Unlock()
}

func (s *Server) startRelayServer(hcfg *alaye.Host, rcfg alaye.Relay) *relayhub.Server {
	listen := net.JoinHostPort(rcfg.Listen.Address, strconv.Itoa(rcfg.Listen.Port))
	var relayDB *oshodi.DB
	if s.revokeStore != nil {
		relayDB = s.revokeStore.DB()
	}
	rs := relayhub.NewServer(relayhub.ServerConfig{
		Name:            rcfg.Name,
		BaseDomain:      hcfg.Domains[0],
		Listen:          listen,
		AuthMethod:      rcfg.Auth.Method,
		EnrollTokenFunc: func() string { return rcfg.Auth.Token.String() },
		Policy:          rcfg.Policy,
		TLSConfig: &tls.Config{
			GetCertificate: s.relayCertificate,
			MinVersion:     tls.VersionTLS12,
		},
		Logger: s.logger,
		DB:     relayDB,
		RegisterHost: func(domain string) {
			s.hostManager.SetRuntime(domain, &alaye.Host{
				Domains: []string{domain},
				Bind:    hcfg.Bind,
				TLS:     hcfg.TLS,
			})
		},
		UnregisterHost: func(domain string) {
			s.hostManager.SetRuntime(domain, nil)
		},
	})
	if err := rs.Start(); err != nil {
		s.logger.Fields("relay", rcfg.Name, "listen", listen, "err", err).Error("relay listener failed")
		return nil
	}
	return rs
}

func (s *Server) syncRelayAgents(hosts []*alaye.Host) {
	// Agents are relay-wide identities, not per-host ones. Merge every host
	// that references an agent name into one client so two hosts using the
	// same name do not take each other's session over. The definition may
	// live in any host; exposures from all of them are combined.
	type agentGroup struct {
		cfg     alaye.Agent
		host    *alaye.Host
		exposes []alaye.Expose
		seen    map[string]string
	}
	agentDefs := make(map[string]alaye.Agent)
	agentHost := make(map[string]*alaye.Host)
	var agentOrder []string
	for _, hcfg := range hosts {
		for _, acfg := range hcfg.Agents {
			if _, exists := agentDefs[acfg.Name]; exists {
				first := agentDefs[acfg.Name]
				if first.Relay != acfg.Relay || first.Enroll.String() != acfg.Enroll.String() ||
					first.Token.String() != acfg.Token.String() || first.Local != acfg.Local ||
					first.LocalSNI != acfg.LocalSNI || first.LocalInsecure != acfg.LocalInsecure {
					s.logger.Fields(def.FieldAgent, acfg.Name, def.FieldDomain, hcfg.Domains[0]).
						Error("relay agent name is defined with different connection settings; using the first definition")
				}
				continue
			}
			agentDefs[acfg.Name] = acfg
			agentHost[acfg.Name] = hcfg
			agentOrder = append(agentOrder, acfg.Name)
		}
	}

	groups := make(map[string]*agentGroup, len(agentDefs))
	for _, hcfg := range hosts {
		for _, r := range hcfg.Routes {
			for _, ex := range r.Exposes {
				if _, ok := agentDefs[ex.Via]; !ok {
					s.logger.Fields(def.FieldDomain, hcfg.Domains[0], def.FieldAgent, ex.Via, def.FieldExpose, ex.ID).
						Error("relay expose references an unknown agent; ignoring")
					continue
				}
				g, ok := groups[ex.Via]
				if !ok {
					g = &agentGroup{cfg: agentDefs[ex.Via], host: agentHost[ex.Via], seen: make(map[string]string)}
					groups[ex.Via] = g
				}
				if ex.LocalPath == "" {
					ex.LocalPath = "/"
				}
				if ex.LocalHost == "" && len(hcfg.Domains) > 0 {
					ex.LocalHost = hcfg.Domains[0]
				}
				duplicate := false
				for _, key := range ex.PublicKeys() {
					if first, exists := g.seen[key]; exists {
						s.logger.Fields(def.FieldAgent, ex.Via, def.FieldExpose, ex.ID, "key", key,
							def.FieldDomain, hcfg.Domains[0], "first_domain", first).
							Error("duplicate relay exposure identity; the later definition is ignored")
						duplicate = true
						break
					}
				}
				if duplicate {
					continue
				}
				for _, key := range ex.PublicKeys() {
					g.seen[key] = hcfg.Domains[0]
				}
				g.exposes = append(g.exposes, ex)
			}
		}
	}

	s.mu.RLock()
	current := s.relayAgents
	s.mu.RUnlock()
	next := make(map[string]context.CancelFunc, len(agentOrder))
	var clients []*relayhub.Client
	var contexts []context.Context

	for _, name := range agentOrder {
		g := groups[name]
		if g == nil || len(g.exposes) == 0 {
			continue
		}
		localURL, localSNI, localInsecure := relayhub.ResolveLocal(g.host, g.cfg)
		if localSNI == "" {
			for _, ex := range g.exposes {
				if ex.LocalHost != "" {
					localSNI = ex.LocalHost
					break
				}
			}
		}
		a := g.cfg
		key := alaye.Fingerprint(a, localURL, localSNI, localInsecure, g.exposes)
		if cancel, running := current[key]; running {
			next[key] = cancel
			continue
		}
		credentialKey := "relay/agents/" + a.Name + "/credential"
		loadCredential := func() string {
			if s.keeperStore == nil {
				return ""
			}
			b, err := s.keeperStore.Get(credentialKey)
			if err != nil {
				return ""
			}
			return string(b)
		}
		saveCredential := func(v string) error {
			if s.keeperStore == nil {
				return nil
			}
			if err := s.keeperStore.EnsureBucket(credentialKey); err != nil {
				return err
			}
			return s.keeperStore.Set(credentialKey, []byte(v))
		}
		client := relayhub.NewClient(relayhub.ClientConfig{
			Agent:           a.Name,
			Relay:           a.Relay,
			Enroll:          a.Enroll.String(),
			EnrollTokenFunc: func() string { return a.Enroll.String() },
			Token:           a.Token.String(),
			Local:           localURL,
			LocalSNI:        localSNI,
			LocalInsecure:   localInsecure,
			Insecure:        a.Insecure,
			Pool:            a.Pool,
			Exposes:         g.exposes,
			LoadCredential:  loadCredential,
			SaveCredential:  saveCredential,
			Logger:          s.logger,
		})
		ctx, cancel := context.WithCancel(context.Background())
		next[key] = cancel
		clients = append(clients, client)
		contexts = append(contexts, ctx)
	}

	// Stop outgoing agents first: one name can hold only one session.
	for key, cancel := range current {
		if _, keep := next[key]; !keep {
			cancel()
		}
	}
	for i, client := range clients {
		go client.Run(contexts[i])
	}
	s.mu.Lock()
	s.relayAgents = next
	s.mu.Unlock()
}

func (s *Server) registerGitConfig(cfg alaye.Git, seen map[string]alaye.Git) {
	gitID := cfg.ID
	if existing, exists := seen[gitID]; exists {

		if existing.URL != cfg.URL || existing.Branch != cfg.Branch ||
			existing.WorkDir != cfg.WorkDir || existing.Mode != cfg.Mode {
			s.logger.Fields("id", gitID).Warn("server: git ID collision with differing configurations, skipping duplicate")
		}
		return
	}
	seen[gitID] = cfg
	if err := s.cookManager.Register(gitID, cfg); err != nil {
		s.logger.Fields("id", gitID, "err", err).Error("failed to register git cook")
	}
}

func (s *Server) keeperSnapshot() map[string][]byte {
	out := make(map[string][]byte)
	for _, scheme := range []string{"vault", "default"} {
		namespaces, err := s.keeperStore.ListNamespacesInSchemeFull(scheme)
		if err != nil {
			s.logger.Fields("scheme", scheme, "err", err).Warn("cluster: keeper snapshot could not list namespaces")
			continue
		}
		for _, ns := range namespaces {
			if ns == "__default__" {
				continue
			}
			keys, err := s.keeperStore.ListNamespacedFull(scheme, ns)
			if err != nil {
				s.logger.Fields("scheme", scheme, "ns", ns, "err", err).Warn("cluster: keeper snapshot could not list keys")
				continue
			}
			for _, k := range keys {
				fullKey := ns + "/" + k
				if scheme == "vault" {
					fullKey = "vault://" + fullKey
				}
				val, err := s.keeperStore.Get(fullKey)
				if err != nil {
					s.logger.Fields("key", fullKey, "err", err).Warn("cluster: keeper snapshot skipping unreadable key")
					continue
				}
				out[fullKey] = val
			}
		}
	}
	s.logger.Fields("keys", len(out)).Info("cluster: keeper snapshot prepared for join sync")
	return out
}

func (s *Server) keeperWrite(key string, value []byte) {
	if value == nil {
		// nil signals deletion — propagated from OpSecret delete broadcast.
		if err := s.keeperStore.Delete(key); err != nil {
			s.logger.Fields("key", key, "err", err).Warn("cluster: keeper sync could not delete key")
		} else {
			s.logger.Fields("key", key).Debug("cluster: keeper secret deleted from peer broadcast")
		}
		return
	}
	if err := s.keeperStore.EnsureBucket(key); err != nil {
		s.logger.Fields("key", key, "err", err).Warn("cluster: keeper sync could not ensure bucket")
		return
	}
	if err := s.keeperStore.Set(key, value); err != nil {
		s.logger.Fields("key", key, "err", err).Error("cluster: keeper sync failed to write secret")
		return
	}
	s.logger.Fields("key", key).Debug("cluster: keeper secret synced from join")
}

// buildTunnelPools constructs the named tunnel pool registry from global
// tunnel {} config blocks. Each enabled tunnel becomes a *tunnel.Pool
// keyed by its name. Disabled tunnels are silently skipped.
// Returns an error if any enabled tunnel pool cannot be initialised.
func buildTunnelPools(tunnels []alaye.Tunnel, logger *ll.Logger) (map[string]*tunnel.Pool, error) {
	if len(tunnels) == 0 {
		return nil, nil
	}
	pools := make(map[string]*tunnel.Pool, len(tunnels))
	for _, t := range tunnels {
		if t.Enabled.NotActive() {
			continue
		}
		pool, err := tunnel.New(tunnel.Config{
			Name:     t.Name,
			Servers:  t.Servers,
			Username: t.Username.String(),
			Password: t.Password.String(),
			Strategy: t.Strategy,
		})
		if err != nil {
			return nil, fmt.Errorf("tunnel %q: %w", t.Name, err)
		}
		pools[t.Name] = pool
		logger.Fields(
			"tunnel", t.Name,
			"servers", len(t.Servers),
			"strategy", t.Strategy,
		).Info("tunnel pool ready")
	}
	return pools, nil
}
