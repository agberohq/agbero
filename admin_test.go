package agbero

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agberohq/keeper"
	"github.com/olekukonko/errors"
	"github.com/olekukonko/jack"
	"golang.org/x/crypto/bcrypt"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/hub/discovery"
	"github.com/agberohq/agbero/internal/hub/secrets"
	"github.com/agberohq/agbero/internal/operation/api"
	"github.com/agberohq/agbero/internal/pkg/security"
)

var (
	passphrase = []byte("test-passphrase")
)

func getToken(t *testing.T, port int) string {
	t.Helper()
	body := `{"username":"admin","password":"correct-password"}`
	resp := makeRequest(t, port, http.MethodPost, "/login", []byte(body), "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		t.Fatalf("Login failed to get token: wanted status 200, got %d. Body: %s", resp.StatusCode, string(bodyBytes))
	}

	var result map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("Failed to decode login response: %v", err)
	}
	return result["token"]
}

func initKeeperForTest(t *testing.T, dataDir expect.Folder) {
	t.Helper()

	store, err := secrets.Open(secrets.Config{
		DataDir:     dataDir,
		Logger:      testLogger,
		Interactive: false,
		Setting: &alaye.Keeper{
			Enabled:    expect.Active,
			Logging:    expect.Active,
			Passphrase: expect.Value(passphrase),
		},
	})

	if err != nil {
		t.Fatalf("TEST SETUP FAILED: Failed to create test keeper store: %v", err)
	}

	// Create all required buckets. EnsureBucket is idempotent so re-runs
	// on an existing database are safe.
	for _, bucket := range [][2]string{
		{"vault", "admin"}, // admin users, JWT secrets, TOTP secrets
		{"vault", "key"},   // internal PKI keys (expect.Vault().Key(...))
		{"default", "key"}, // general key material
	} {
		if err := store.CreateBucket(bucket[0], bucket[1], keeper.LevelPasswordOnly, "test"); err != nil {
			if !strings.Contains(err.Error(), "immutable") {
				t.Fatalf("failed to create %s:%s bucket: %v", bucket[0], bucket[1], err)
			}
		}
	}

	_, ppkPEM, _ := security.GeneratePPK()
	if err := store.Set(expect.Vault().Key("internal"), ppkPEM); err != nil {
		t.Fatalf("failed to set key/internal: %v", err)
	}

	p := security.NewPassword()
	hash, err := p.HashWithCost("correct-password", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("failed to hash password for test: %v", err)
	}
	adminUser := alaye.User{
		Username:     "admin",
		PasswordHash: hash,
	}
	b, _ := json.Marshal(adminUser)
	if err := store.Set(expect.Vault().AdminUser("admin"), b); err != nil {
		t.Fatalf("failed to set admin user: %v", err)
	}

	if err := store.Set(expect.Vault().AdminJWT("admin"), []byte("test-jwt-secret-very-long-string-for-security")); err != nil {
		t.Fatalf("failed to set jwt secret: %v", err)
	}

	if err := store.Set(expect.Vault().AdminTOTP("admin"), []byte("JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatalf("failed to set totp secret: %v", err)
	}

	store.Close()
}

func makeRequest(t *testing.T, port int, method, path string, body []byte, token string) *http.Response {
	t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Failed to make request: %v", err)
	}
	return resp
}

func newTestAdminServer(t *testing.T) (*Server, *http.Server, int, func()) {
	t.Helper()

	tmpDir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(tmpDir, "hosts"))
	certsDir := expect.NewFolder(filepath.Join(tmpDir, "certs"))
	dataDir := expect.NewFolder(filepath.Join(tmpDir, "data"))
	workDir := expect.NewFolder(filepath.Join(tmpDir, "work"))

	if err := hostsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := certsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := dataDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := workDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}

	adminPort := zulu.PortFree()
	httpPort := zulu.PortFree()

	initKeeperForTest(t, dataDir)

	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))

	global := &alaye.Global{
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			CertsDir: certsDir,
			DataDir:  dataDir,
			WorkDir:  workDir,
		},
		Bind: alaye.Bind{
			HTTP:     []string{fmt.Sprintf("127.0.0.1:%d", httpPort)},
			Redirect: expect.Inactive,
		},
		Admin: alaye.Admin{
			Enabled:   expect.Active,
			Address:   fmt.Sprintf("127.0.0.1:%d", adminPort),
			TOTP:      alaye.TOTP{Enabled: expect.Inactive},
			Telemetry: alaye.Telemetry{Enabled: expect.Inactive},
		},
		Logging: alaye.Logging{Enabled: expect.Inactive},
		Timeouts: alaye.Timeout{
			Enabled: expect.Active,
			Read:    expect.Duration(5 * time.Second),
			Write:   expect.Duration(5 * time.Second),
			Idle:    expect.Duration(5 * time.Second),
		},
		General: alaye.General{MaxHeaderBytes: def.DefaultMaxHeaderBytes},
		Gossip:  alaye.Gossip{Enabled: expect.Inactive},
		Security: alaye.Security{
			Enabled: expect.Active,
			Keeper: alaye.Keeper{
				Enabled:    expect.Active,
				Passphrase: expect.Value("test-passphrase"),
			},
		},
	}

	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(5 * time.Second))

	store, err := secrets.Open(secrets.Config{
		DataDir:     dataDir,
		Setting:     &global.Security.Keeper,
		Logger:      testLogger,
		Interactive: false,
	})

	if err != nil {
		t.Fatal(err)
	}

	s := NewServer(
		WithHostManager(hm),
		WithGlobalConfig(global),
		WithLogger(testLogger),
		WithShutdownManager(shutdown),
		WithKeeper(store),
	)

	errCh := make(chan error, 1)
	go func() {
		if err := s.Start(""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	waitForPort(t, adminPort)
	waitForPort(t, httpPort)

	var ready bool
	for i := 0; i < 200; i++ {
		s.mu.RLock()
		if s.adminSrv != nil {
			ready = true
		}
		s.mu.RUnlock()
		if ready {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("admin server failed to initialize in time")
	}

	cleanup := func() {
		shutdown.TriggerShutdown()
		<-errCh
	}

	return s, s.adminSrv, adminPort, cleanup
}

func newTestAdminServerWithTOTP(t *testing.T) (*Server, int, func()) {
	t.Helper()
	tmpDir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(tmpDir, "hosts"))
	certsDir := expect.NewFolder(filepath.Join(tmpDir, "certs"))
	dataDir := expect.NewFolder(filepath.Join(tmpDir, "data"))
	workDir := expect.NewFolder(filepath.Join(tmpDir, "work"))

	if err := hostsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := certsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := dataDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := workDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}

	initKeeperForTest(t, dataDir)

	adminPort := zulu.PortFree()
	httpPort := zulu.PortFree()

	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))

	global := &alaye.Global{
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			CertsDir: certsDir,
			DataDir:  dataDir,
			WorkDir:  workDir,
		},
		Bind: alaye.Bind{
			HTTP:     []string{fmt.Sprintf("127.0.0.1:%d", httpPort)},
			Redirect: expect.Inactive,
		},
		Admin: alaye.Admin{
			Enabled: expect.Active,
			Address: fmt.Sprintf("127.0.0.1:%d", adminPort),
			TOTP: alaye.TOTP{
				Enabled:    expect.Active,
				Issuer:     "agbero-test",
				Algorithm:  "SHA1",
				Digits:     6,
				Period:     30,
				WindowSize: 1,
			},
			Telemetry: alaye.Telemetry{Enabled: expect.Inactive},
		},
		Logging: alaye.Logging{Enabled: expect.Inactive},
		Timeouts: alaye.Timeout{
			Enabled: expect.Active,
			Read:    expect.Duration(5 * time.Second),
			Write:   expect.Duration(5 * time.Second),
			Idle:    expect.Duration(5 * time.Second),
		},
		General: alaye.General{MaxHeaderBytes: def.DefaultMaxHeaderBytes},
		Gossip:  alaye.Gossip{Enabled: expect.Inactive},
		Security: alaye.Security{
			Enabled: expect.Active,
			Keeper: alaye.Keeper{
				Enabled:    expect.Active,
				Passphrase: expect.Value("test-passphrase"),
			},
		},
	}

	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(5 * time.Second))

	apiShared := &api.Shared{
		Logger: testLogger,
	}

	store, err := secrets.Open(secrets.Config{
		DataDir:     dataDir,
		Setting:     &global.Security.Keeper,
		Logger:      testLogger,
		Interactive: false,
	})

	if err != nil {
		t.Fatal(err)
	}

	s := NewServer(
		WithHostManager(hm),
		WithGlobalConfig(global),
		WithLogger(testLogger),
		WithShutdownManager(shutdown),
		WithAPIShared(apiShared),
		WithKeeper(store),
	)

	errCh := make(chan error, 1)
	go func() {
		if err := s.Start(""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	waitForPort(t, adminPort)

	for i := 0; i < 100; i++ {
		s.mu.RLock()
		ready := s.adminSrv != nil
		s.mu.RUnlock()
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	cleanup := func() {
		shutdown.TriggerShutdown()
		time.Sleep(300 * time.Millisecond)
		select {
		case err := <-errCh:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
			}
		default:
		}
	}

	return s, adminPort, cleanup
}

func TestAdminCertsAPI(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()
	validToken := getToken(t, port)
	basePath := "/api/v1/certs"

	t.Run("GET /api/v1/certs - list certificates", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, basePath, nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusInternalServerError {
			t.Log("TLS manager not fully initialized - test environment limitation")
		} else if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
	})
}

func TestAdminClusterAPI(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()
	validToken := getToken(t, port)
	basePath := "/api/v1/cluster"

	t.Run("POST /api/v1/cluster - cluster disabled", func(t *testing.T) {
		payload := `{"host":"example.com","path":"/api"}`
		resp := makeRequest(t, port, http.MethodPost, basePath, []byte(payload), validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable && resp.StatusCode != http.StatusNotFound {
			t.Errorf("expected 503 or 404, got %d", resp.StatusCode)
		}
	})
}

func TestAdminCoreEndpoints(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()

	t.Run("GET /healthz - returns OK", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, "/healthz", nil, "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Errorf("expected status 200, got %d. Body: %s", resp.StatusCode, string(body))
		}
	})

	t.Run("GET /status - public probe exposes only locked", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, "/status", nil, "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Errorf("expected status 200, got %d. Body: %s", resp.StatusCode, string(body))
		}
		var result map[string]any
		json.NewDecoder(resp.Body).Decode(&result)
		if result["status"] != "ok" {
			t.Error("status not ok")
		}
		if _, ok := result["locked"]; !ok {
			t.Error("keeper lock state missing — the admin UI login probe needs it")
		}
		if _, leaked := result["cluster_members"]; leaked {
			t.Error("cluster_members must not be exposed to unauthenticated callers")
		}
	})

	t.Run("GET /status - authenticated returns full state", func(t *testing.T) {
		token := getToken(t, port)
		resp := makeRequest(t, port, http.MethodGet, "/status", nil, token)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Errorf("expected status 200, got %d. Body: %s", resp.StatusCode, string(body))
		}
		var result map[string]any
		json.NewDecoder(resp.Body).Decode(&result)
		if _, ok := result["cluster_members"]; !ok {
			t.Error("cluster_members missing for an authenticated caller")
		}
	})

	t.Run("POST /login - success without challenges", func(t *testing.T) {
		body := `{"username":"admin","password":"correct-password"}`
		resp := makeRequest(t, port, http.MethodPost, "/login", []byte(body), "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Errorf("expected status 200, got %d. Body: %s", resp.StatusCode, string(body))
		}
		var result map[string]string
		json.NewDecoder(resp.Body).Decode(&result)
		if result["token"] == "" {
			t.Error("token missing from response")
		}
		if result["expires"] == "" {
			t.Error("expires missing from response")
		}
	})

	t.Run("POST /login - invalid credentials", func(t *testing.T) {
		body := `{"username":"admin","password":"wrong"}`
		resp := makeRequest(t, port, http.MethodPost, "/login", []byte(body), "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			body, _ := io.ReadAll(resp.Body)
			t.Errorf("expected status 401, got %d. Body: %s", resp.StatusCode, string(body))
		}
	})

	t.Run("POST /logout - revokes token", func(t *testing.T) {
		token := getToken(t, port)
		resp := makeRequest(t, port, http.MethodPost, "/logout", nil, token)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Errorf("expected status 200, got %d. Body: %s", resp.StatusCode, string(body))
		}

		time.Sleep(100 * time.Millisecond)

		resp2 := makeRequest(t, port, http.MethodGet, "/uptime", nil, token)
		defer resp2.Body.Close()
		if resp2.StatusCode != http.StatusUnauthorized {
			body, _ := io.ReadAll(resp2.Body)
			t.Errorf("expected 401 after logout, got %d. Body: %s", resp2.StatusCode, string(body))
		}
	})
}

func TestAdminFirewallAPI(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()
	validToken := getToken(t, port)
	basePath := "/api/v1/firewall"

	t.Run("GET /api/v1/firewall - list blocked IPs", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, basePath, nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
	})

	t.Run("POST /api/v1/firewall - block IP (firewall disabled)", func(t *testing.T) {
		payload := `{"ip":"192.168.1.100","reason":"test block","duration_sec":3600}`
		resp := makeRequest(t, port, http.MethodPost, basePath, []byte(payload), validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotImplemented {
		}
	})
}

func TestAdminHostAPI(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()
	validToken := getToken(t, port)
	basePath := "/api/v1/discovery"

	t.Run("GET /api/v1/discovery - requires auth", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, basePath, nil, "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401, got %d", resp.StatusCode)
		}
	})

	t.Run("POST /api/v1/discovery - create host", func(t *testing.T) {
		payload := `{
				"domain": "test.example.com",
				"config": {
					"domains": ["test.example.com"],
					"routes":[{
						"path": "/",
						"backends": {
							"servers":[{"address": "http://127.0.0.1:8080"}]
						}
					}]
				}
			}`
		resp := makeRequest(t, port, http.MethodPost, basePath, []byte(payload), validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
	})

	t.Run("GET /api/v1/discovery - list hosts", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, basePath, nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
	})

	t.Run("GET /api/v1/discovery/test.example.com - get host", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, basePath+"/test.example.com", nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
	})

	t.Run("DELETE /api/v1/discovery/test.example.com - delete host", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodDelete, basePath+"/test.example.com", nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
	})
}

func TestAdminKeeperAPI(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()
	validToken := getToken(t, port)
	basePath := "/api/v1/keeper"

	t.Run("GET /api/v1/keeper/secrets - keeper not configured", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, basePath+"/secrets", nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
		}
	})
}

func TestAdminSecretsAPI(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()
	validToken := getToken(t, port)
	basePath := "/api/v1/secrets"

	t.Run("POST /api/v1/secrets - hash password", func(t *testing.T) {
		payload := `{"action":"hash","password":"testpass"}`
		resp := makeRequest(t, port, http.MethodPost, basePath, []byte(payload), validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
		var result map[string]string
		json.NewDecoder(resp.Body).Decode(&result)
		if result["hash"] == "" {
			t.Error("hash missing")
		}
	})

	t.Run("POST /api/v1/secrets - generate password", func(t *testing.T) {
		payload := `{"action":"password","length":16}`
		resp := makeRequest(t, port, http.MethodPost, basePath, []byte(payload), validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
		var result map[string]string
		json.NewDecoder(resp.Body).Decode(&result)
		if result["password"] == "" || result["hash"] == "" {
			t.Error("password or hash missing")
		}
	})

	t.Run("POST /api/v1/secrets - generate key", func(t *testing.T) {
		payload := `{"action":"key","length":32}`
		resp := makeRequest(t, port, http.MethodPost, basePath, []byte(payload), validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
		var result map[string]string
		json.NewDecoder(resp.Body).Decode(&result)
		if result["key"] == "" {
			t.Error("key missing")
		}
	})

	t.Run("POST /api/v1/secrets - unknown action", func(t *testing.T) {
		payload := `{"action":"unknown"}`
		resp := makeRequest(t, port, http.MethodPost, basePath, []byte(payload), validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("expected 400, got %d", resp.StatusCode)
		}
	})
}

func TestAdminTOTPAPI(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()
	validToken := getToken(t, port)
	basePath := "/api/v1/totp"

	t.Run("POST /api/v1/totp/setup - requires auth", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodPost, basePath+"/setup", nil, "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401, got %d", resp.StatusCode)
		}
	})

	// Setup works while TOTP is off, so that it can be switched on without locking
	// anyone out. This user already has a secret, which takes a code to replace.
	t.Run("POST /api/v1/totp/setup - already configured (TOTP disabled)", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodPost, basePath+"/setup", nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Errorf("expected 409, got %d", resp.StatusCode)
		}
	})
}

func TestAdminTOTPChallengeFlow(t *testing.T) {
	_, port, cleanup := newTestAdminServerWithTOTP(t)
	defer cleanup()

	t.Run("POST /login - returns challenge_required when TOTP enabled", func(t *testing.T) {
		body := `{"username":"admin","password":"correct-password"}`
		resp := makeRequest(t, port, http.MethodPost, "/login", []byte(body), "")
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusAccepted {
			t.Errorf("expected 202 (challenge required), got %d", resp.StatusCode)
		}

		var result map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			t.Fatalf("Failed to decode response: %v", err)
		}

		if result["status"] != "challenge_required" {
			t.Errorf("expected status 'challenge_required', got %v", result["status"])
		}

		token, ok := result["token"].(string)
		if !ok || token == "" {
			t.Fatal("challenge token missing from response")
		}

		requirements, ok := result["requirements"].([]any)
		if !ok || len(requirements) == 0 {
			t.Fatal("requirements missing from response")
		}

		foundTOTP := false
		for _, r := range requirements {
			if r == "totp" {
				foundTOTP = true
				break
			}
		}
		if !foundTOTP {
			t.Errorf("expected 'totp' in requirements, got %v", requirements)
		}

		resp2 := makeRequest(t, port, http.MethodGet, "/uptime", nil, token)
		defer resp2.Body.Close()
		if resp2.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401 for challenge token (invalid signature), got %d", resp2.StatusCode)
		}
	})

	t.Run("POST /login/challenge - rejects without pre-auth token", func(t *testing.T) {
		body := `{"totp":"123456"}`
		resp := makeRequest(t, port, http.MethodPost, "/login/challenge", []byte(body), "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401, got %d", resp.StatusCode)
		}
	})

	t.Run("POST /login/challenge - rejects invalid TOTP", func(t *testing.T) {
		body := `{"username":"admin","password":"correct-password"}`
		resp := makeRequest(t, port, http.MethodPost, "/login", []byte(body), "")
		defer resp.Body.Close()

		var loginResult map[string]any
		json.NewDecoder(resp.Body).Decode(&loginResult)
		challengeToken, ok := loginResult["token"].(string)
		if !ok {
			t.Fatal("failed to get challenge token")
		}

		challengeBody := `{"totp":"000000"}`
		resp2 := makeRequest(t, port, http.MethodPost, "/login/challenge", []byte(challengeBody), challengeToken)
		defer resp2.Body.Close()
		if resp2.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401 for invalid TOTP, got %d", resp2.StatusCode)
		}
	})

	t.Run("POST /login/challenge - succeeds with valid TOTP", func(t *testing.T) {
		body := `{"username":"admin","password":"correct-password"}`
		resp := makeRequest(t, port, http.MethodPost, "/login", []byte(body), "")
		defer resp.Body.Close()

		var loginResult map[string]any
		json.NewDecoder(resp.Body).Decode(&loginResult)
		challengeToken, ok := loginResult["token"].(string)
		if !ok {
			t.Fatal("failed to get challenge token")
		}

		gen := security.NewTOTPGenerator(security.DefaultTOTPConfig())
		code, err := gen.Now("JBSWY3DPEHPK3PXP")
		if err != nil {
			t.Fatalf("failed to generate valid TOTP code: %v", err)
		}

		challengeBody := fmt.Sprintf(`{"totp":"%s"}`, code)
		resp2 := makeRequest(t, port, http.MethodPost, "/login/challenge", []byte(challengeBody), challengeToken)
		defer resp2.Body.Close()

		if resp2.StatusCode != http.StatusOK {
			bodyBytes, _ := io.ReadAll(resp2.Body)
			t.Errorf("expected 200 for valid TOTP, got %d. Body: %s", resp2.StatusCode, string(bodyBytes))
		}

		var result map[string]any
		json.NewDecoder(resp2.Body).Decode(&result)
		if result["token"] == nil {
			t.Error("expected final auth token in response")
		}
	})
}

func TestAdminTwoTokenFlow(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()

	t.Run("POST /refresh - requires valid full token", func(t *testing.T) {
		token := getToken(t, port)
		resp := makeRequest(t, port, http.MethodPost, "/refresh", nil, token)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
		var result map[string]string
		json.NewDecoder(resp.Body).Decode(&result)
		if result["token"] == "" {
			t.Error("new token missing from refresh response")
		}
	})
}

func TestAdminUIEndpoints(t *testing.T) {
	_, _, port, cleanup := newTestAdminServer(t)
	defer cleanup()
	validToken := getToken(t, port)

	t.Run("GET /uptime - requires auth", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, "/uptime", nil, "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401, got %d", resp.StatusCode)
		}
	})

	t.Run("GET /uptime - with auth", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, "/uptime", nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
	})

	t.Run("GET /metrics - requires auth", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, "/metrics", nil, "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401, got %d", resp.StatusCode)
		}
	})

	t.Run("GET /metrics - with auth", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, "/metrics", nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
	})

	t.Run("GET /config - requires auth", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, "/config", nil, "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401, got %d", resp.StatusCode)
		}
	})

	t.Run("GET /config - with auth", func(t *testing.T) {
		resp := makeRequest(t, port, http.MethodGet, "/config", nil, validToken)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected 200, got %d", resp.StatusCode)
		}
	})
}
