package cook

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/olekukonko/errors"
	"github.com/olekukonko/jack"
	"github.com/olekukonko/ll"
	"github.com/olekukonko/mappo"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
)

type WebhookPayload struct {
	Ref        string `json:"ref"`
	Before     string `json:"before"`
	After      string `json:"after"`
	Repository struct {
		CloneURL string `json:"clone_url"`
	} `json:"repository"`
}

type ManagerConfig struct {
	WorkDir expect.Folder
	Pool    *jack.Pool
	Logger  *ll.Logger
}

type Entry struct {
	Cook   *Cook
	Config alaye.Git
	ctx    context.Context
	cancel context.CancelFunc
}

type HealthStatus struct {
	State       string `json:"state"`
	CurrentPath string `json:"current_path"`
	Commit      string `json:"commit"`
	Deployments int    `json:"deployments"`
}

type Manager struct {
	entries *mappo.Concurrent[string, *Entry]
	logger  *ll.Logger
	workDir string
	pool    *jack.Pool
	wg      sync.WaitGroup
}

func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.WorkDir == "" {
		return nil, errors.New("work directory is required")
	}
	if cfg.Pool == nil {
		return nil, errors.New("worker pool is required")
	}
	if err := cfg.WorkDir.Init(def.WorkDirPerm); err != nil {
		return nil, fmt.Errorf("failed to create manager workdir: %w", err)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = ll.New("cookmgr").Disable()
	} else {
		logger = logger.Namespace("cookmgr")
	}
	return &Manager{
		entries: mappo.NewConcurrent[string, *Entry](),
		logger:  logger,
		workDir: cfg.WorkDir.Path(),
		pool:    cfg.Pool,
	}, nil
}

func (m *Manager) CurrentPath(routeKey string) string {
	entry, ok := m.entries.Get(routeKey)
	if !ok {
		return ""
	}
	basePath := entry.Cook.CurrentPath()
	if basePath == "" {
		return ""
	}
	if entry.Config.SubDir != "" {
		return filepath.Join(basePath, entry.Config.SubDir)
	}
	return basePath
}

func (m *Manager) GetCook(routeKey string) (*Cook, bool) {
	entry, ok := m.entries.Get(routeKey)
	if !ok {
		return nil, false
	}
	return entry.Cook, true
}

func (m *Manager) HandleWebhook(w http.ResponseWriter, r *http.Request, routeKey string) {
	entry, ok := m.entries.Get(routeKey)
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if entry.Config.EffectiveMode() == def.GitModePull {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, def.CookWebhookBodySize)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		m.logger.Fields("route", routeKey, "err", err).Warn("failed to read webhook body")
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	if secret := entry.Config.Secret.String(); secret != "" {
		if err := verifyWebhookSignature(r, body, secret); err != nil {
			m.logger.Fields("route", routeKey, "err", err).Warn("invalid webhook signature")
			http.Error(w, "Invalid signature", http.StatusForbidden)
			return
		}
	}

	var payload WebhookPayload
	_ = json.Unmarshal(body, &payload)

	// A push-only route (Config.URL == "") is deliberately configured that way
	// by the operator. Allowing a webhook payload to supply a clone URL and
	// silently upgrade the route to a full git-clone deploy is an unauthenticated
	// RCE vector: an attacker who can send a forged webhook (or who controls the
	// upstream repository metadata) can point the route at an arbitrary repo and
	// have the Orchestrator execute its contents. The upgrade block has been
	// removed. Push-only routes stay push-only; clone URLs must be set in config.

	if entry.Config.URL == "" {
		if err := m.writePushPayload(entry, body); err != nil {
			m.logger.Fields("route", routeKey, "err", err).Error("push-only write failed")
			http.Error(w, "Write Failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("Content Received"))
		return
	}

	if entry.Config.Branch != "" && payload.Ref != "" {
		expected := "refs/heads/" + entry.Config.Branch
		if payload.Ref != expected {
			m.logger.Fields("route", routeKey, "ref", payload.Ref, "expected", expected).
				Info("ignoring webhook for different branch")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Ignored: branch mismatch"))
			return
		}
	}

	if err := m.pool.Submit(jack.Func(func() error {
		if _, exists := m.entries.Get(routeKey); !exists {
			m.logger.Fields("route", routeKey).Info("ghost deployment prevented: route unregistered")
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), def.CookTimeoutStop)
		defer cancel()
		if err := entry.Cook.Make(ctx); err != nil {
			if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "context canceled") {
				m.logger.Fields("route", routeKey, "err", err).Error("webhook deployment failed")
			}
		}
		return nil
	})); err != nil {
		m.logger.Fields("route", routeKey, "err", err).Warn("failed to queue webhook deployment")
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}

	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte("Deployment Triggered"))
}

func (m *Manager) Health() map[string]HealthStatus {
	status := make(map[string]HealthStatus)
	m.entries.Range(func(key string, entry *Entry) bool {
		path := entry.Cook.CurrentPath()
		state := "healthy"
		if path == "" {
			state = "unavailable"
		}
		deps, _ := entry.Cook.ListDeployments()
		status[key] = HealthStatus{
			State:       state,
			CurrentPath: path,
			Commit:      entry.Cook.CurrentCommit(),
			Deployments: len(deps),
		}
		return true
	})
	return status
}

func (m *Manager) Prune(activeIDs map[string]bool) {
	var toDelete []string
	m.entries.Range(func(key string, _ *Entry) bool {
		if !activeIDs[key] {
			toDelete = append(toDelete, key)
		}
		return true
	})
	for _, key := range toDelete {
		m.logger.Fields("route_key", key).Info("git integration removed from config, stopping")
		m.Unregister(key)
	}
}

func (m *Manager) Register(routeKey string, cfg alaye.Git) error {
	if cfg.URL == "" {
		return m.registerPushOnly(routeKey, cfg)
	}

	if existing, ok := m.entries.Get(routeKey); ok {
		unchanged := existing.Config.URL == cfg.URL &&
			existing.Config.Branch == cfg.Branch &&
			existing.Config.WorkDir == cfg.WorkDir &&
			existing.Config.Interval == cfg.Interval &&
			existing.Config.Secret == cfg.Secret &&
			existing.Config.Mode == cfg.Mode &&
			existing.Config.Auth.Type == cfg.Auth.Type &&
			existing.Config.Auth.Username == cfg.Auth.Username &&
			cookAuthUnchanged(existing.Cook, cfg)
		if unchanged {
			m.logger.Fields("route_key", routeKey).Debug("git integration already configured, skipping")
			return nil
		}
		m.logger.Fields("route_key", routeKey).Info("git integration configuration changed, reloading")
		if existing.cancel != nil {
			existing.cancel()
		}
	}

	targetWorkDir := filepath.Join(m.workDir, routeKey)
	if cfg.WorkDir != "" {
		targetWorkDir = cfg.WorkDir.Path()
	}

	c, err := New(Config{
		ID:       routeKey,
		URL:      cfg.URL,
		Branch:   cfg.Branch,
		WorkDir:  targetWorkDir,
		Logger:   m.logger,
		KeepLast: 2,
		Auth: AuthConfig{
			Type:             cfg.Auth.Type,
			Username:         cfg.Auth.Username,
			Password:         cfg.Auth.Password.String(),
			SSHKey:           cfg.Auth.SSHKey.String(),
			SSHKeyPassphrase: cfg.Auth.SSHKeyPassphrase.String(),
		},
	})
	if err != nil {
		return fmt.Errorf("failed to create cook for %s: %w", routeKey, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.entries.Set(routeKey, &Entry{Cook: c, Config: cfg, ctx: ctx, cancel: cancel})
	m.logger.Fields(
		"route_key", routeKey,
		"mode", cfg.EffectiveMode(),
		"webhook", "/.well-known/agbero/webhook/git/"+routeKey,
	).Info("git integration configured")

	if err := m.pool.Submit(jack.Func(func() error {
		if err := c.Make(ctx); err != nil {
			if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "context canceled") {
				m.logger.Fields("route", routeKey, "err", err).Error("initial git pull failed")
			}
		}
		return nil
	})); err != nil {
		m.logger.Fields("route", routeKey, "err", err).Warn("failed to queue initial deployment")
	}

	if cfg.IsPull() && cfg.Interval > 0 {
		m.wg.Add(1)
		go m.poll(ctx, routeKey, c, cfg.Interval.StdDuration())
	}

	return nil
}

func (m *Manager) Stop() {
	m.entries.Range(func(_ string, entry *Entry) bool {
		if entry.cancel != nil {
			entry.cancel()
		}
		return true
	})

	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(def.CookTimeoutStop):
		m.logger.Warn("timeout waiting for pollers")
	}
}

func (m *Manager) Unregister(routeKey string) {
	if entry, ok := m.entries.Get(routeKey); ok {
		m.entries.Delete(routeKey)
		if entry.cancel != nil {
			entry.cancel()
		}
	}
}

func (m *Manager) WebhookHandler(routeKey string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		m.HandleWebhook(w, r, routeKey)
	}
}

func (m *Manager) poll(ctx context.Context, routeKey string, c *Cook, interval time.Duration) {
	defer m.wg.Done()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := m.pool.Submit(jack.Func(func() error {
				if _, exists := m.entries.Get(routeKey); !exists {
					return nil
				}
				if err := c.Make(ctx); err != nil {
					if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "context canceled") {
						m.logger.Fields("route", routeKey, "err", err).Error("scheduled git pull failed")
					}
				}
				return nil
			})); err != nil {
				m.logger.Fields("route", routeKey, "err", err).Warn("failed to queue scheduled deployment")
			}
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) registerPushOnly(routeKey string, cfg alaye.Git) error {
	if cfg.Secret.String() == "" {
		return errors.New("git: push-only mode (no url) requires a secret")
	}

	if existing, ok := m.entries.Get(routeKey); ok {
		if existing.Config.Secret == cfg.Secret {
			m.logger.Fields("route_key", routeKey).Debug("push-only git already registered, skipping")
			return nil
		}
		if existing.cancel != nil {
			existing.cancel()
		}
	}

	targetWorkDir := filepath.Join(m.workDir, routeKey)
	if cfg.WorkDir != "" {
		targetWorkDir = cfg.WorkDir.Path()
	}

	if err := os.MkdirAll(targetWorkDir, def.WorkDirPerm); err != nil {
		return fmt.Errorf("push-only: create work dir: %w", err)
	}

	c, err := New(Config{
		ID:      routeKey,
		URL:     "",
		WorkDir: targetWorkDir,
		Logger:  m.logger,
	})
	if err != nil {
		return fmt.Errorf("push-only cook for %s: %w", routeKey, err)
	}

	c.SetCurrentPath(targetWorkDir)

	ctx, cancel := context.WithCancel(context.Background())
	m.entries.Set(routeKey, &Entry{Cook: c, Config: cfg, ctx: ctx, cancel: cancel})
	m.logger.Fields(
		"route_key", routeKey,
		"mode", "push-only",
		"work_dir", targetWorkDir,
		"webhook", "/.well-known/agbero/webhook/git/"+routeKey,
	).Info("push-only git integration configured")

	return nil
}

func (m *Manager) writePushPayload(entry *Entry, body []byte) error {
	workDir := entry.Cook.CurrentPath()
	if workDir == "" {
		return errors.New("push-only work directory not available")
	}
	return os.WriteFile(filepath.Join(workDir, ".payload.json"), body, def.ConfigFilePerm)
}

func constantTimeEqual(got, want string) error {
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
		return nil
	}
	return errors.New("invalid webhook signature")
}

// cookAuthUnchanged compares the credentials the running cook actually holds
// with the currently resolved config. Auth values are expect.Value secrets;
// resolving them only at registration means a cook registered while the Keeper
// was locked keeps an empty password forever. Comparing the resolved values
// makes the reload after unlock (or a secret rotation) replace the cook.
func cookAuthUnchanged(c *Cook, cfg alaye.Git) bool {
	if c == nil {
		return false
	}
	return c.config.Auth.Password == cfg.Auth.Password.String() &&
		c.config.Auth.SSHKey == cfg.Auth.SSHKey.String() &&
		c.config.Auth.SSHKeyPassphrase == cfg.Auth.SSHKeyPassphrase.String()
}

// verifyWebhookSignature accepts the header formats used by the common git
// hosts. Gitea and Gogs send a bare hex SHA-256 digest; GitHub sends
// "sha256=<hex>"; older servers send "sha1=<hex>"; GitLab sends the secret
// itself in X-Gitlab-Token instead of an HMAC.
func verifyWebhookSignature(r *http.Request, body []byte, secret string) error {
	sha256MAC := func() string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return hex.EncodeToString(mac.Sum(nil))
	}
	sha1MAC := func() string {
		mac := hmac.New(sha1.New, []byte(secret))
		mac.Write(body)
		return hex.EncodeToString(mac.Sum(nil))
	}
	switch {
	case r.Header.Get("X-Hub-Signature-256") != "":
		return constantTimeEqual(r.Header.Get("X-Hub-Signature-256"), "sha256="+sha256MAC())
	case r.Header.Get("X-Gitea-Signature") != "":
		return constantTimeEqual(strings.ToLower(r.Header.Get("X-Gitea-Signature")), sha256MAC())
	case r.Header.Get("X-Gogs-Signature") != "":
		return constantTimeEqual(strings.ToLower(r.Header.Get("X-Gogs-Signature")), sha256MAC())
	case r.Header.Get("X-Hub-Signature") != "":
		return constantTimeEqual(r.Header.Get("X-Hub-Signature"), "sha1="+sha1MAC())
	case r.Header.Get("X-Gitlab-Token") != "":
		return constantTimeEqual(r.Header.Get("X-Gitlab-Token"), secret)
	default:
		return errors.New("missing webhook signature")
	}
}
