package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/olekukonko/jack"
	"github.com/olekukonko/ll"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/woos"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/hub/cluster"
	"github.com/agberohq/agbero/internal/pkg/matcher"
	"github.com/agberohq/agbero/internal/pkg/parser"
)

const ClusterRoutePrefix = "route:"

const (
	adminHostName    = "admin"
	debounceDelay    = 500 * time.Millisecond
	debounceMaxWait  = 2 * time.Second
	emptyString      = ""
	localhostSuffix  = ".localhost"
	notifyChanBuffer = 1
	zeroValue        = 0
)

var hostTempSeq atomic.Uint64

// ClusterRouteWrapper is the gossip payload for ephemeral routes created via
// the auto API. Exported so the api package can marshal/unmarshal without
// duplicating the type.
type ClusterRouteWrapper struct {
	Route     alaye.Route `json:"route"`
	ExpiresAt time.Time   `json:"expires_at"`
	// Secrets carries what the JSON form of the route hides. Cluster traffic is
	// encrypted with the gossip secret key.
	Secrets map[string]string `json:"secrets,omitempty"`
}

type acceptEntry struct {
	prefix string
	strip  bool
	host   *alaye.Host
}

type Host struct {
	hostsDir expect.Folder

	mu            sync.RWMutex
	hosts         map[string]*alaye.Host
	edits         uint64 // counts hosts set or deleted through the API
	clusterRoutes map[string]alaye.Route
	// runtime holds hosts that exist only in memory (relay subdomains), keyed by
	// domain, so that rescanning the hosts directory does not drop them.
	runtime map[string]*alaye.Host

	lookupMap    atomic.Value
	aliasLookup  atomic.Value
	acceptIndex  atomic.Value
	portLookup   atomic.Value
	routers      atomic.Value
	aliasRouters atomic.Value

	watcher *fsnotify.Watcher
	logger  *ll.Logger
	changed chan struct{}

	debouncer    *jack.Debouncer
	lifetimes    *jack.Lifetime
	loaded       bool
	ownsLifetime bool

	clusterMgr *cluster.Manager
}

func NewHost(hostsDir expect.Folder, opts ...Option) *Host {
	h := &Host{
		hostsDir:      hostsDir,
		hosts:         make(map[string]*alaye.Host),
		clusterRoutes: make(map[string]alaye.Route),
		runtime:       make(map[string]*alaye.Host),
		changed:       make(chan struct{}, notifyChanBuffer),
		loaded:        false,
	}
	for _, opt := range opts {
		opt(h)
	}
	if h.logger == nil {
		h.logger = ll.New(def.Name).Disable()
	}

	h.lookupMap.Store(make(map[string]*alaye.Host))
	h.aliasLookup.Store(make(map[string]*alaye.Host))
	h.acceptIndex.Store(make(map[string][]acceptEntry))
	h.portLookup.Store(make(map[string]*alaye.Host))
	h.routers.Store(make(map[string]*matcher.Tree))
	h.aliasRouters.Store(make(map[string]*matcher.Tree))

	if h.lifetimes == nil {
		h.lifetimes = jack.NewLifetime(
			jack.LifetimeWithLogger(h.logger),
			jack.LifetimeWithShards(def.LifetimeShards),
		)

		// internal lifetimes are not subject to cluster expiration
		h.ownsLifetime = true
	}

	h.debouncer = jack.NewDebouncer(
		jack.WithDebounceDelay(debounceDelay),
		jack.WithDebounceMaxWait(debounceMaxWait),
	)

	return h
}

// Canonical returns the host exactly as its config file defines it, with every
// domain it serves. Get returns a per-domain view whose Domains holds only the
// name that was looked up; writing that view back would drop the others.
func (hm *Host) Canonical(hostname string) *alaye.Host {
	view := hm.Get(hostname)
	if view == nil || view.SourceFile == "" {
		return view
	}
	hm.mu.RLock()
	defer hm.mu.RUnlock()
	for _, h := range hm.hosts {
		if h != nil && h.SourceFile == view.SourceFile {
			return h
		}
	}
	return view
}

// Changed provides a read-only channel to observe reload events.
// The core server listens to this channel to trigger global reloads.
func (hm *Host) Changed() <-chan struct{} {
	return hm.changed
}

// Close gracefully ceases file watching operations and background debouncers.
// Must be called on application shutdown to prevent routine leaks.
func (hm *Host) Close() error {
	hm.mu.Lock()
	defer hm.mu.Unlock()

	// Only stop it if we created it locally. If it came from Resource,
	// Resource.Close() will handle stopping it.
	if hm.lifetimes != nil && hm.ownsLifetime {
		hm.lifetimes.Stop()
	}

	if hm.debouncer != nil {
		hm.debouncer.Cancel()
	}

	if hm.watcher != nil {
		return hm.watcher.Close()
	}
	return nil
}

// Create writes cfg to disk for domain without requiring the host to be present
// in the in-memory store. Used by the admin API to persist before updating memory.
func (hm *Host) Create(domain string, cfg *alaye.Host) error {
	data, err := parser.MarshalPrivate(cfg)
	if err != nil {
		return fmt.Errorf("encode host: %w", err)
	}
	return hm.CreateRaw(domain, cfg, data)
}

// CreateRaw writes raw HCL bytes directly to disk for a domain, bypassing
// struct re-encoding so comments and formatting are preserved exactly.
// The caller is responsible for ensuring raw has already been validated
// and parsed — CreateRaw only handles filename resolution and atomic write.
func (hm *Host) CreateRaw(domain string, cfg *alaye.Host, raw []byte) error {
	filename := cfg.SourceFile
	if filename == "" {
		filename = zulu.NormalizeHost(domain) + def.HCLSuffix
		cfg.SourceFile = filename
	}

	// Create() already used os.OpenRoot here; CreateRaw previously joined the
	// name onto the directory path directly, which let a body-supplied domain
	// ("../pwn") write anywhere the process could reach. Validate the name and
	// keep the write inside the root.
	safeName, err := sanitizeHostFilename(filename)
	if err != nil {
		return err
	}

	root, err := os.OpenRoot(hm.hostsDir.Path())
	if err != nil {
		return fmt.Errorf("open hosts root: %w", err)
	}
	defer root.Close()

	// A fixed <name>.tmp collides when two tabs/requests create the same
	// domain concurrently: one request's rename/remove can fail the other.
	tmpName := fmt.Sprintf("%s.%d.%d.tmp", safeName, time.Now().UnixNano(), hostTempSeq.Add(1))
	f, err := root.Create(tmpName)
	if err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := root.Rename(tmpName, safeName); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("rename temp config: %w", err)
	}
	return nil
}

func (hm *Host) DeleteFile(domain string) error {
	hm.mu.Lock()
	defer hm.mu.Unlock()

	domain = zulu.NormalizeHost(domain)
	if domain == emptyString {
		return fmt.Errorf("invalid domain")
	}

	if hm.LikelyInternal(domain) {
		return fmt.Errorf("cannot delete internal host %q", domain)
	}

	m := hm.lookupMap.Load().(map[string]*alaye.Host)
	domainKey := hm.resolveDomain(m, domain)
	if domainKey == "" {
		return fmt.Errorf("host %q not found", domain)
	}
	cfg := m[domainKey]

	filename := cfg.SourceFile
	if filename == "" {
		filename = domain + def.HCLSuffix
	}
	safeName, err := sanitizeHostFilename(filename)
	if err != nil {
		return err
	}

	hostID := strings.TrimSuffix(safeName, def.HCLSuffix)
	delete(hm.hosts, hostID)
	hm.edits++
	hm.rebuildLookupLocked()

	root, err := os.OpenRoot(hm.hostsDir.Path())
	if err != nil {
		return fmt.Errorf("open hosts root: %w", err)
	}
	defer root.Close()

	if err := root.Remove(safeName); err != nil && !os.IsNotExist(err) {
		return err
	}

	hm.logger.Fields("domain", domain, "file", safeName).Info("host configuration deleted")
	return nil
}

// Get queries the active lock-free map for a specific host configuration.
// Utilizes prefix matching to securely resolve wildcard configurations.
func (hm *Host) Get(hostname string) *alaye.Host {
	hostname = zulu.NormalizeHost(hostname)
	if hostname == emptyString {
		return nil
	}

	m := hm.lookupMap.Load().(map[string]*alaye.Host)
	if h, ok := m[hostname]; ok {
		return h
	}
	if am, ok := hm.aliasLookup.Load().(map[string]*alaye.Host); ok {
		if h, ok := am[hostname]; ok {
			return h
		}
	}
	key := hm.resolveDomain(m, hostname)
	if key == emptyString {
		return nil
	}
	return m[key]
}

// GetByPort searches the configuration explicitly for binding targets.
// Utilized when standard domain resolution falls back to port-based binding.
func (hm *Host) GetByPort(port string) *alaye.Host {
	m := hm.portLookup.Load().(map[string]*alaye.Host)
	return m[port]
}

// GetDomain returns the host that owns hostname as a domain. Unlike Get it
// deliberately ignores accept aliases; TLS and ACME identities come from
// domains, not ingress aliases.
func (hm *Host) GetDomain(hostname string) *alaye.Host {
	hostname = zulu.NormalizeHost(hostname)
	if hostname == emptyString {
		return nil
	}
	m := hm.lookupMap.Load().(map[string]*alaye.Host)
	key := hm.resolveDomain(m, hostname)
	if key == emptyString {
		return nil
	}
	return m[key]
}

// GetRouter returns the compiled fast-matching radix tree for the given host.
// Rejects unknown domains without establishing an expensive lock attempt.
func (hm *Host) GetRouter(hostname string) *matcher.Tree {
	hostname = zulu.NormalizeHost(hostname)
	if hostname == emptyString {
		return nil
	}

	m := hm.lookupMap.Load().(map[string]*alaye.Host)
	if _, ok := m[hostname]; ok {
		r := hm.routers.Load().(map[string]*matcher.Tree)
		return r[hostname]
	}
	if ar, ok := hm.aliasRouters.Load().(map[string]*matcher.Tree); ok {
		if tr, ok := ar[hostname]; ok {
			return tr
		}
	}
	key := hm.resolveDomain(m, hostname)
	if key == emptyString {
		return nil
	}

	r := hm.routers.Load().(map[string]*matcher.Tree)
	return r[key]
}

// InvalidFiles parses every host file and returns the error for each one that
// does not parse or validate, keyed by path relative to the hosts directory.
func (hm *Host) InvalidFiles() (map[string]error, error) {
	invalid := make(map[string]error)
	if !hm.hostsDirExists() {
		return invalid, nil
	}
	root := hm.hostsDir.Path()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), def.HCLSuffix) {
			return nil
		}
		name, relErr := filepath.Rel(root, p)
		if relErr != nil {
			name = p
		}
		cfg, err := hm.loadOne(p)
		if err == nil {
			err = cfg.Validate()
		}
		if err != nil {
			invalid[name] = err
		}
		return nil
	})
	return invalid, err
}

// LikelyInternal reports whether name is the admin console's own host. Matching
// by prefix also caught ordinary hosts such as "webhooks.example.com"; anything
// else an operator wants locked is marked `protected` in its config.
func (hm *Host) LikelyInternal(name string) bool {
	return name == adminHostName || name == adminHostName+localhostSuffix
}

// LoadAll returns a safe snapshot of the entire host configuration map.
// Copies pointers to prevent external mutation of internal maps.
func (hm *Host) LoadAll() (map[string]*alaye.Host, error) {
	hm.mu.Lock()
	defer hm.mu.Unlock()

	if !hm.loaded {
		nh, _, err := hm.scanFromDisk()
		if err != nil {
			return nil, err
		}
		hm.hosts = nh
		hm.rebuildLookupLocked()
		hm.loaded = true
	}

	m := hm.lookupMap.Load().(map[string]*alaye.Host)
	out := make(map[string]*alaye.Host, len(m))
	maps.Copy(out, m)
	return out, nil
}

// LoadCanonical returns the host map keyed by host ID, before rebuildLookupLocked
// expands every domain alias into its own copy. Use this for per-host reporting;
// LoadAll is for routing lookups and has one entry per domain.
func (hm *Host) LoadCanonical() (map[string]*alaye.Host, error) {
	hm.mu.Lock()
	defer hm.mu.Unlock()

	if !hm.loaded {
		nh, _, err := hm.scanFromDisk()
		if err != nil {
			return nil, err
		}
		hm.hosts = nh
		hm.rebuildLookupLocked()
		hm.loaded = true
	}

	out := make(map[string]*alaye.Host, len(hm.hosts))
	maps.Copy(out, hm.hosts)
	return out, nil
}

// LoadCanonicalByDomain is LoadCanonical keyed by each host's first domain, so
// multi-domain aliases collapse to a single entry.
func (hm *Host) LoadCanonicalByDomain() (map[string]*alaye.Host, error) {
	hosts, err := hm.LoadCanonical()
	if err != nil {
		return nil, err
	}
	out := make(map[string]*alaye.Host, len(hosts))
	for _, h := range hosts {
		if h == nil || len(h.Domains) == 0 {
			continue
		}
		domain := strings.ToLower(strings.TrimSpace(h.Domains[0]))
		if domain == "" {
			continue
		}
		out[domain] = h
	}
	return out, nil
}

// LoadStatic injects predefined configurations directly into memory.
// Utilized heavily in ephemeral modes where disk persistence isn't required.
func (hm *Host) LoadStatic(staticHosts map[string]*alaye.Host) {
	hm.mu.Lock()
	defer hm.mu.Unlock()

	for _, h := range staticHosts {
		woos.DefaultHost(h)
		hm.sortRoutes(h.Routes)
	}

	hm.hosts = staticHosts
	hm.rebuildLookupLocked()
	hm.loaded = true

	hm.logger.Fields("count", len(staticHosts)).Info("static hosts loaded from memory")
}

// OnClusterCert handles certificate updates from the cluster.
// Domain is validated to prevent path traversal before writing any file.
func (hm *Host) OnClusterCert(domain string, certPEM, keyPEM []byte) error {
	if err := validatePathSegment(domain); err != nil {
		return fmt.Errorf("cluster cert rejected: %w", err)
	}

	certDir := filepath.Join(hm.hostsDir.Path(), "..", "certs")
	if err := os.MkdirAll(certDir, 0755); err != nil {
		return fmt.Errorf("create certs dir: %w", err)
	}

	certTmp := filepath.Join(certDir, domain+".crt.tmp")
	keyTmp := filepath.Join(certDir, domain+".key.tmp")
	certPath := filepath.Join(certDir, domain+".crt")
	keyPath := filepath.Join(certDir, domain+".key")

	if err := os.WriteFile(certTmp, certPEM, def.ConfigFilePerm); err != nil {
		return fmt.Errorf("write cert tmp: %w", err)
	}
	if err := os.WriteFile(keyTmp, keyPEM, 0600); err != nil {
		_ = os.Remove(certTmp)
		return fmt.Errorf("write key tmp: %w", err)
	}
	if err := os.Rename(certTmp, certPath); err != nil {
		_ = os.Remove(certTmp)
		_ = os.Remove(keyTmp)
		return fmt.Errorf("rename cert: %w", err)
	}
	if err := os.Rename(keyTmp, keyPath); err != nil {
		_ = os.Remove(keyTmp)
		return fmt.Errorf("rename key: %w", err)
	}

	hm.logger.Fields("domain", domain).Info("cluster certificate applied")
	return nil
}

// OnClusterChallenge handles ACME challenge updates from the cluster.
// Token is validated against RFC 8555 format before any file operation.
func (hm *Host) OnClusterChallenge(token, keyAuth string, deleted bool) {
	if err := validateACMEToken(token); err != nil {
		hm.logger.Fields("token", token, "err", err).Error("cluster challenge rejected: invalid token")
		return
	}

	challengeDir := filepath.Join(hm.hostsDir.Path(), ".well-known", "acme-challenge")

	if deleted {
		_ = os.Remove(filepath.Join(challengeDir, token))
		hm.logger.Fields("token", token).Debug("cluster challenge removed")
		return
	}

	if err := os.MkdirAll(challengeDir, 0755); err != nil {
		hm.logger.Fields("token", token, "err", err).Error("failed to create challenge dir")
		return
	}

	challengePath := filepath.Join(challengeDir, token)
	if err := os.WriteFile(challengePath, []byte(keyAuth), def.ConfigFilePerm); err != nil {
		hm.logger.Fields("token", token, "err", err).Error("failed to write cluster challenge")
		return
	}

	hm.logger.Fields("token", token).Debug("cluster challenge applied")
}

// OnClusterChange processes incoming routing updates from the gossip network.
// Segregates cluster-specific routes and signals the router to rebuild.
func (hm *Host) OnClusterChange(key string, value []byte, deleted bool) {
	if !strings.HasPrefix(key, ClusterRoutePrefix) {
		return
	}

	trimmedKey := strings.TrimPrefix(key, ClusterRoutePrefix)

	if deleted {
		hm.handleRouteDeletion(trimmedKey)
	} else {
		hm.handleRouteUpdate(key, trimmedKey, value)
	}
}

// ReloadFull forcibly clears the active lookup maps and scans the disk anew.
// Triggers the changed channel to notify core processing modules.
func (hm *Host) ReloadFull() error {
	if err := hm.loadInternal(); err != nil {
		return err
	}
	hm.notifyChanged()
	return nil
}

// Resolve maps a public accept host + path to the canonical host and the path
// that should be used for route matching. Longest prefix wins; strip removes the
// accepted prefix. Host-only accepts use "/" and match every path.
func (hm *Host) Resolve(hostname, requestPath string) (*alaye.Host, string, string, bool) {
	hostname = zulu.NormalizeHost(hostname)
	if hostname == emptyString {
		return nil, "", "", false
	}
	if requestPath == "" {
		requestPath = def.Slash
	}
	idx, _ := hm.acceptIndex.Load().(map[string][]acceptEntry)
	entries := idx[hostname]
	for _, entry := range entries {
		prefix := entry.prefix
		if prefix == def.Slash {
			return entry.host, requestPath, prefix, true
		}
		if requestPath == prefix {
			path := def.Slash
			if !entry.strip {
				path = requestPath
			}
			return entry.host, path, prefix, true
		}
		if strings.HasPrefix(requestPath, prefix+def.Slash) {
			path := requestPath[len(prefix):]
			if path == "" {
				path = def.Slash
			}
			if !entry.strip {
				path = requestPath
			}
			return entry.host, path, prefix, true
		}
	}
	return nil, "", "", false
}

// RouteExists checks if a specific path is mapped under the given hostname.
// Exclusively queries the active lock-free map to avoid bottlenecking.
func (hm *Host) RouteExists(host, path string) bool {
	host, path = normalizeHostPath(host, path)
	if host == emptyString {
		return false
	}

	m := hm.lookupMap.Load().(map[string]*alaye.Host)
	cfg, ok := m[host]
	if !ok || cfg == nil {
		return false
	}
	for _, r := range cfg.Routes {
		p := r.Path
		if p == emptyString {
			p = def.Slash
		}
		if p == path {
			return true
		}
	}
	return false
}

// Save attempts to serialize the current memory host layout down to disk.
// Commits state effectively resolving synchronization boundaries manually.
func (hm *Host) Save(domain string) error {
	hm.mu.RLock()
	defer hm.mu.RUnlock()

	m := hm.lookupMap.Load().(map[string]*alaye.Host)
	domainKey := hm.resolveDomain(m, domain)
	if domainKey == "" {
		return fmt.Errorf("host %q not found", domain)
	}
	cfg := m[domainKey]

	filename := cfg.SourceFile
	if filename == "" {
		filename = zulu.NormalizeHost(domain) + def.HCLSuffix
	}
	filename, err := sanitizeHostFilename(filename)
	if err != nil {
		return err
	}

	root, err := os.OpenRoot(hm.hostsDir.Path())
	if err != nil {
		return fmt.Errorf("open hosts root: %w", err)
	}
	defer root.Close()

	f, err := root.Create(filename)
	if err != nil {
		return fmt.Errorf("create %q in hosts root: %w", filename, err)
	}
	defer f.Close()

	return parser.Marshal(f, cfg)
}

// Set mutates a configuration dynamically into memory without disk IO.
// Exclusively updates the active routing maps and locks correctly.
func (hm *Host) Set(domain string, cfg *alaye.Host) {
	hm.set(domain, cfg)
}

// SetClusterManager makes changes to host files reach the other nodes.
func (hm *Host) SetClusterManager(cm *cluster.Manager) {
	hm.mu.Lock()
	defer hm.mu.Unlock()
	hm.clusterMgr = cm
}

// SetRuntime installs an in-memory host without notifying the config watcher.
// It is used for ephemeral relay subdomains, whose registration is derived from
// the relay session rather than from a file change.
func (hm *Host) SetRuntime(domain string, cfg *alaye.Host) {
	domain = zulu.NormalizeHost(domain)
	if domain == emptyString {
		return
	}
	hm.mu.Lock()
	defer hm.mu.Unlock()

	if old := hm.runtime[domain]; old != nil {
		delete(hm.runtime, domain)
		if hm.hosts[domain] == old {
			delete(hm.hosts, domain)
		}
	}
	if cfg != nil {
		woos.DefaultHost(cfg)
		cfg.SourceFile = domain + def.HCLSuffix
		hm.runtime[domain] = cfg
	}
	hm.mergeRuntimeLocked()
	hm.rebuildLookupLocked()
}

// Watch initializes the file system observer over the hosts directory.
// Establishes recursive monitoring to capture sub-directory changes immediately.
func (hm *Host) Watch() error {
	var err error
	hm.watcher, err = fsnotify.NewWatcher()
	if err != nil {
		return err
	}

	if err := hm.loadInternal(); err != nil {
		_ = hm.watcher.Close()
		return err
	}

	if hm.hostsDirExists() {
		if err := hm.addWatchRecursive(hm.hostsDir.Path()); err != nil {
			_ = hm.watcher.Close()
			return err
		}
		go hm.watchLoop()
		hm.logger.Fields("dir", hm.hostsDir).Info("host discovery watching")
	} else {
		hm.logger.Fields("dir", hm.hostsDir).Error("hosts directory does not exist, skipping watch")
	}

	return nil
}

// addWatchRecursive registers all subdirectories for fsnotify events.
// Crucial for recognizing nested host configuration topologies.
func (hm *Host) addWatchRecursive(root string) error {
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		return hm.watcher.Add(p)
	})
}

// Processes incoming fsnotify events for configuration changes
// Triggers a debounced reload to prevent excessive parsing on multiple rapid events
func (hm *Host) handleEvent(event fsnotify.Event, debouncedReload func()) {
	if event.Op == fsnotify.Chmod {
		return
	}

	if event.Has(fsnotify.Create) {
		if fi, err := os.Stat(event.Name); err == nil && fi.IsDir() {
			_ = hm.addWatchRecursive(event.Name)
			return
		}
	}

	name := strings.ToLower(event.Name)
	if !strings.HasSuffix(name, def.HCLSuffix) {
		return
	}

	base := filepath.Base(event.Name)
	if strings.HasPrefix(base, ".") {
		return
	}

	hm.logger.Fields(
		"event", event.Op.String(),
		"file", filepath.Base(event.Name),
	).Debug("config change detected, scheduling reload")

	debouncedReload()
}

// handleRouteDeletion removes an ephemeral route and triggers a routing rebuild.
// It runs for a deletion that came from the cluster and when a route expires,
// which every node notices by itself, so there is nothing to broadcast.
func (hm *Host) handleRouteDeletion(key string) {
	hm.mu.Lock()
	delete(hm.clusterRoutes, key)
	hm.mu.Unlock()

	hm.lifetimes.CancelTimed(key)

	hm.logger.Fields("key", key).Info("cluster route removed")
	hm.debouncer.Do(hm.rebuildAndNotify)
}

// handleRouteUpdate merges an incoming cluster route into local memory.
// Establishes a TTL schedule if the route configuration defines an expiration time.
func (hm *Host) handleRouteUpdate(originalKey, trimmedKey string, value []byte) {
	var wrapper ClusterRouteWrapper
	if err := json.Unmarshal(value, &wrapper); err != nil {
		var simpleRoute alaye.Route
		if err2 := json.Unmarshal(value, &simpleRoute); err2 == nil {
			wrapper.Route = simpleRoute
			wrapper.ExpiresAt = time.Time{}
		} else {
			hm.logger.Fields("key", originalKey, "err", err).Error("failed to unmarshal cluster route")
			return
		}
	}
	wrapper.Route.SetSecrets(wrapper.Secrets)
	woos.DefaultRoute(&wrapper.Route)
	if err := wrapper.Route.CheckSecrets(); err != nil {
		hm.logger.Fields("key", originalKey, "err", err).Error("ignoring cluster route without its secrets")
		return
	}

	if !wrapper.ExpiresAt.IsZero() {
		timeLeft := time.Until(wrapper.ExpiresAt)
		if timeLeft <= zeroValue {
			hm.handleRouteDeletion(trimmedKey)
			return
		}

		hm.lifetimes.ScheduleTimed(context.Background(), trimmedKey, func(ctx context.Context, id string) {
			hm.logger.Fields("key", id).Info("route expired via lifetime")
			hm.handleRouteDeletion(id)
		}, timeLeft)
	} else {
		hm.lifetimes.CancelTimed(trimmedKey)
	}

	hm.mu.Lock()
	hm.clusterRoutes[trimmedKey] = wrapper.Route
	hm.mu.Unlock()

	hm.logger.Fields("key", trimmedKey).Debug("cluster route updated")
	hm.debouncer.Do(hm.rebuildAndNotify)
}

// hostsDirExists asserts the validity of the fundamental discovery path.
// Prevents panic states during recursive tree traversals.
func (hm *Host) hostsDirExists() bool {
	p := hm.hostsDir.Path()
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// loadInternal safely swaps out the configuration states from scanned files.
// Protects the underlying mappings with a brief write lock.
func (hm *Host) loadInternal() error {
	hm.mu.RLock()
	edits := hm.edits
	hm.mu.RUnlock()

	newHosts, total, err := hm.scanValid()
	if err != nil {
		return err
	}

	hm.mu.Lock()
	defer hm.mu.Unlock()

	// A host saved or deleted during the scan may be missing from the result, or
	// still in it. Read the directory again with edits held back.
	if hm.edits != edits {
		if newHosts, total, err = hm.scanValid(); err != nil {
			return err
		}
	}

	hm.hosts = newHosts
	hm.mergeRuntimeLocked()
	hm.loaded = true
	hm.rebuildLookupLocked()

	hm.logger.Fields(
		"total_files", total,
		"valid_hosts", len(newHosts),
	).Info("host configuration loaded")

	return nil
}

// loadOne extracts structure definitions directly from raw HCL representations.
// Performs default value injection immediately post-parsing.
func (hm *Host) loadOne(path string) (*alaye.Host, error) {
	var hostConfig alaye.Host
	parser := parser.NewParser(path)
	if err := parser.Unmarshal(&hostConfig); err != nil {
		return nil, err
	}

	woos.DefaultHost(&hostConfig)

	hm.sortRoutes(hostConfig.Routes)
	return &hostConfig, nil
}

// mergeRuntimeLocked adds the runtime hosts to the host map. A configured host
// always wins over a runtime one for the same domain.
func (hm *Host) mergeRuntimeLocked() {
	if len(hm.runtime) == 0 {
		return
	}
	configured := make(map[string]bool)
	for id, h := range hm.hosts {
		if h == nil || hm.runtime[id] == h {
			continue
		}
		for _, d := range h.Domains {
			configured[strings.ToLower(strings.TrimSpace(d))] = true
		}
	}
	for domain, h := range hm.runtime {
		if _, taken := hm.hosts[domain]; !taken && !configured[domain] {
			hm.hosts[domain] = h
		}
	}
}

// notifyChanged signals the system that internal routing maps have transformed.
// Drops consecutive triggers if the channel buffer is already saturated.
func (hm *Host) notifyChanged() {
	select {
	case hm.changed <- struct{}{}:
	default:
	}
}

func (hm *Host) rebuildAndNotify() {
	hm.mu.Lock()
	hm.rebuildLookupLocked()
	hm.mu.Unlock()
	hm.logger.Info("router rebuilt from updates")
	hm.notifyChanged()
}

// rebuildLookupLocked constructs flattened routing structures for lightning-fast lookups.
// Instantiates precompiled matchers and isolates cluster routes organically.
func (hm *Host) rebuildLookupLocked() {
	newLookup := make(map[string]*alaye.Host)
	newPortLookup := make(map[string]*alaye.Host)
	domainToConfig := make(map[string]*alaye.Host)
	domainToRoutes := make(map[string][]alaye.Route)

	for _, cfg := range hm.hosts {
		for _, port := range cfg.Bind {
			newPortLookup[port] = cfg
		}
		for _, domain := range cfg.Domains {
			domain = strings.ToLower(strings.TrimSpace(domain))
			if domain == emptyString {
				continue
			}
			if _, exists := domainToConfig[domain]; !exists {
				domainToConfig[domain] = cfg
			}
			domainToRoutes[domain] = append(domainToRoutes[domain], cfg.Routes...)
		}
	}

	for key, route := range hm.clusterRoutes {
		parts := strings.SplitN(key, "|", 2)
		host := parts[zeroValue]

		if len(parts) > 1 && route.Path == emptyString {
			route.Path = parts[1]
		}
		if route.Path == emptyString {
			route.Path = def.Slash
		}

		domainToRoutes[host] = append(domainToRoutes[host], route)

		if _, exists := domainToConfig[host]; !exists {

			defaultHost := &alaye.Host{
				Domains: []string{host},
				TLS:     alaye.TLS{Mode: def.ModeLocalAuto},
			}

			if !woos.IsLocalContext(host) {
				defaultHost.TLS.Mode = def.ModeLetsEncrypt
			}
			woos.DefaultHost(defaultHost)
			domainToConfig[host] = defaultHost
		}
	}

	for domain, baseCfg := range domainToConfig {
		combined := *baseCfg
		combined.Domains = []string{domain}

		rts := domainToRoutes[domain]
		combined.Routes = make([]alaye.Route, len(rts))
		copy(combined.Routes, rts)

		hm.sortRoutes(combined.Routes)
		for i := range combined.Routes {
			combined.Routes[i].HandlerKey = alaye.HostRouteKey(domain, baseCfg, &combined.Routes[i])
		}
		newLookup[domain] = &combined
	}

	newRouters := make(map[string]*matcher.Tree, len(newLookup))
	for domain, cfg := range newLookup {
		tr := matcher.NewTree()
		for i := range cfg.Routes {
			_ = tr.Insert(cfg.Routes[i].Path, &cfg.Routes[i])
		}
		newRouters[domain] = tr
	}

	newAliasLookup := make(map[string]*alaye.Host)
	newAliasRouters := make(map[string]*matcher.Tree)
	newAcceptIndex := make(map[string][]acceptEntry)
	for _, cfg := range hm.hosts {
		if cfg == nil || len(cfg.Domains) == 0 || len(cfg.Accept) == 0 {
			continue
		}
		canonical := strings.ToLower(strings.TrimSpace(cfg.Domains[0]))
		base := newLookup[canonical]
		if base == nil {
			continue
		}
		tree := newRouters[canonical]
		for _, a := range cfg.Accept {
			alias := strings.ToLower(strings.TrimSpace(a.Host))
			if alias == "" {
				continue
			}
			prefix := strings.TrimSpace(a.Path)
			if prefix == "" {
				prefix = "/"
			}
			prefix = strings.TrimRight(prefix, "/")
			if prefix == "" {
				prefix = "/"
			}
			newAliasLookup[alias] = base
			if tree != nil {
				newAliasRouters[alias] = tree
			}
			newAcceptIndex[alias] = append(newAcceptIndex[alias], acceptEntry{
				prefix: prefix,
				strip:  a.Strip,
				host:   base,
			})
		}
	}
	for alias := range newAcceptIndex {
		sort.SliceStable(newAcceptIndex[alias], func(i, j int) bool {
			return len(newAcceptIndex[alias][i].prefix) > len(newAcceptIndex[alias][j].prefix)
		})
	}

	hm.lookupMap.Store(newLookup)
	hm.aliasLookup.Store(newAliasLookup)
	hm.acceptIndex.Store(newAcceptIndex)
	hm.portLookup.Store(newPortLookup)
	hm.routers.Store(newRouters)
	hm.aliasRouters.Store(newAliasRouters)
}

// resolveDomain matches an exact domain or falls back to wildcard expressions.
// Assures requests are directed accurately within complex wildcard domains.
func (hm *Host) resolveDomain(lookup map[string]*alaye.Host, hostname string) string {
	if _, ok := lookup[hostname]; ok {
		return hostname
	}

	var bestMatch string
	var maxLen int

	for domain := range lookup {
		if strings.HasPrefix(domain, "*.") {
			suffix := domain[1:]
			if strings.HasSuffix(hostname, suffix) {
				if len(suffix) > maxLen {
					maxLen = len(suffix)
					bestMatch = domain
				}
			}
		}
	}
	return bestMatch
}

// scanFromDisk parses all valid HCL configuration files in the directory tree.
// Filters broken definitions and returns the verified mappings.
func (hm *Host) scanFromDisk() (map[string]*alaye.Host, struct{ TotalFiles int }, error) {
	out := make(map[string]*alaye.Host)
	stats := struct{ TotalFiles int }{}

	if !hm.hostsDirExists() {
		return out, stats, nil
	}

	root := hm.hostsDir.Path()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}

		name := d.Name()
		if !strings.HasSuffix(strings.ToLower(name), def.HCLSuffix) {
			return nil
		}

		stats.TotalFiles++

		cfg, err := hm.loadOne(p)
		if err != nil {
			hm.logger.Fields("file", name, "err", err).Error("failed to parse host config")
			return nil
		}

		if len(cfg.Domains) == zeroValue {
			hm.logger.Fields("file", name).Warn("host file has no domains, ignoring")
			return nil
		}

		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			rel = p
		}

		cfg.SourceFile = rel

		hostID := strings.TrimSuffix(rel, def.HCLSuffix)
		hostID = strings.ReplaceAll(hostID, string(filepath.Separator), def.Slash)

		out[hostID] = cfg
		return nil
	})

	return out, stats, err
}

// scanValid reads every host file and checks the hosts against each other.
func (hm *Host) scanValid() (map[string]*alaye.Host, int, error) {
	hosts, stats, err := hm.scanFromDisk()
	if err != nil {
		hm.logger.Fields("err", err).Error("failed to scan hosts from disk")
		return nil, 0, err
	}
	if err := alaye.ValidateHosts(hosts); err != nil {
		hm.logger.Fields("err", err).Error("host configuration failed relay-wide validation")
		return nil, 0, err
	}
	return hosts, stats.TotalFiles, nil
}

func (hm *Host) set(domain string, cfg *alaye.Host) {
	hm.mu.Lock()
	defer hm.mu.Unlock()

	domain = zulu.NormalizeHost(domain)
	if domain == emptyString {
		return
	}
	hm.edits++

	if cfg == nil {
		m := hm.lookupMap.Load().(map[string]*alaye.Host)
		if existing := m[domain]; existing != nil && existing.SourceFile != "" {
			hostID := strings.TrimSuffix(existing.SourceFile, def.HCLSuffix)
			delete(hm.hosts, hostID)
		} else {
			delete(hm.hosts, domain)
		}
	} else {
		// Defaults are applied HERE, once, before the config becomes visible to
		// any reader, and never again. Applying them later (e.g. while building a
		// route) mutates memory that the telemetry collector, health prober and
		// request path read concurrently — a data race, because the route structs
		// (and the Backends.Servers arrays inside them) are shared between the
		// in-memory host map and the published lookup map.
		woos.DefaultHost(cfg)

		hostID := strings.TrimSuffix(cfg.SourceFile, def.HCLSuffix)
		if hostID == "" {
			hostID = zulu.NormalizeHost(domain)
			cfg.SourceFile = hostID + def.HCLSuffix
		}
		hm.hosts[hostID] = cfg
	}

	hm.rebuildLookupLocked()
	hm.notifyChanged()
}

// sortRoutes re-orders pathways from longest to shortest.
// Ensures specific paths take precedence over generalized matching logic.
func (hm *Host) sortRoutes(routes []alaye.Route) {
	sort.SliceStable(routes, func(i, j int) bool {
		return len(routes[i].Path) > len(routes[j].Path)
	})
}

// syncCluster sends the host files that were changed or deleted on this node to
// the others. It compares the directory with what was last sent or received,
// because file events alone are misleading: editors that save by renaming report
// a deletion for a file that is still there.
func (hm *Host) syncCluster() {
	hm.mu.RLock()
	cm := hm.clusterMgr
	hm.mu.RUnlock()
	if cm == nil {
		return
	}
	files, err := hm.hostsDir.ReadFiles()
	if err != nil {
		hm.logger.Fields("err", err).Warn("cannot read hosts directory, cluster not updated")
		return
	}

	onDisk := make(map[string]bool)
	for _, file := range files {
		name, isHCL := strings.CutSuffix(file.Name(), def.HCLSuffix)
		if !isHCL || strings.HasPrefix(name, ".") {
			continue
		}
		onDisk[name] = true
		if name == adminHostName {
			continue // describes this node only
		}
		content, err := os.ReadFile(hm.hostsDir.FilePath(file.Name()))
		if err != nil || !cm.ConfigManager().ShouldBroadcast(name, content) {
			continue
		}
		if err := cm.BroadcastConfig(name, content, false); err != nil {
			hm.logger.Fields("host", name, "err", err).Error("failed to send host to cluster")
		}
	}

	tracked := cm.ConfigManager().Tracked()
	if len(onDisk) == 0 && len(tracked) > 1 {
		hm.logger.Warn("hosts directory is empty; not deleting all hosts from the cluster")
		return
	}
	for _, name := range tracked {
		if onDisk[name] || name == adminHostName {
			continue
		}
		if err := cm.BroadcastConfig(name, nil, true); err != nil {
			hm.logger.Fields("host", name, "err", err).Error("failed to delete host from cluster")
		}
	}
}

// watchLoop continuously intercepts fsnotify events until shutdown.
// Filters out noise and executes debounced reloads on legitimate changes.
func (hm *Host) watchLoop() {
	debouncedReload := zulu.Debounce(debounceDelay, func() {
		_ = hm.ReloadFull()
		hm.syncCluster()
	})

	for {
		select {
		case event, ok := <-hm.watcher.Events:
			if !ok {
				return
			}
			hm.handleEvent(event, debouncedReload)

		case err, ok := <-hm.watcher.Errors:
			if !ok {
				return
			}
			hm.logger.Fields("err", err.Error()).Error("watcher error")
		}
	}
}

// EncodeClusterRoute renders a route for the other nodes. A zero ttl never expires.
func EncodeClusterRoute(route alaye.Route, ttl time.Duration) ([]byte, error) {
	wrapper := ClusterRouteWrapper{Route: route, Secrets: route.Secrets()}
	if ttl > 0 {
		wrapper.ExpiresAt = time.Now().Add(ttl)
	}
	return json.Marshal(wrapper)
}

// normalizeHostPath coerces routing constraints into predictable lowercase formats.
// Safeguards against user-induced path definition abnormalities.
func normalizeHostPath(host, path string) (string, string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if path == emptyString {
		path = def.Slash
	}
	if !strings.HasPrefix(path, def.Slash) {
		path = def.Slash + path
	}
	return host, path
}

// sanitizeHostFilename validates a host config filename before it is joined onto
// the hosts directory. Every writer in this file must go through it: `domain`
// and `Host.SourceFile` are both attacker-influenced (the admin API accepts a
// domain from the HCL body and a `source_file` from JSON), so without this a
// value like "../../etc/pwn" escapes the hosts tree.
//
// Returns the cleaned relative filename, or an error describing why it is
// rejected. Only clean, relative, ".hcl" paths inside the hosts directory are
// accepted (nested sub-directories are allowed — scanFromDisk walks them).
func sanitizeHostFilename(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("host config filename is empty")
	}
	if strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("host config filename %q contains a NUL byte", name)
	}
	// Reject Windows separators explicitly: on unix they are valid filename
	// characters, but they must never be able to produce a traversal on any OS.
	if strings.Contains(name, `\`) {
		return "", fmt.Errorf("host config filename %q contains a path separator", name)
	}
	if filepath.IsAbs(name) || strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("host config filename %q must be relative to the hosts directory", name)
	}
	cleaned := filepath.Clean(name)
	if cleaned == "." || cleaned == ".." ||
		strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("host config filename %q escapes the hosts directory", name)
	}
	if !strings.HasSuffix(strings.ToLower(cleaned), def.HCLSuffix) {
		return "", fmt.Errorf("host config filename %q must end in %q", name, def.HCLSuffix)
	}
	return cleaned, nil
}

// validateACMEToken rejects token values that do not conform to the RFC 8555 token format.
// Valid tokens contain only URL-safe base64 characters: [A-Za-z0-9_-].
func validateACMEToken(token string) error {
	if err := validatePathSegment(token); err != nil {
		return err
	}
	for _, c := range token {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-') {
			return fmt.Errorf("token %q contains invalid character %q", token, c)
		}
	}
	return nil
}

// validatePathSegment rejects values that could escape a base directory via path traversal.
// Segments must contain no path separators, no ".." sequences, and must not be empty.
func validatePathSegment(segment string) error {
	if segment == "" {
		return fmt.Errorf("segment cannot be empty")
	}
	if strings.ContainsAny(segment, "/\\") {
		return fmt.Errorf("segment %q contains illegal path separator", segment)
	}
	if strings.Contains(segment, "..") {
		return fmt.Errorf("segment %q contains illegal path traversal sequence", segment)
	}
	return nil
}
