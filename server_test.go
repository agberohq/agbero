package agbero

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/woos"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/hub/cluster"
	discovery "github.com/agberohq/agbero/internal/hub/discovery"
	"github.com/agberohq/agbero/internal/pkg/parser"
	"github.com/olekukonko/jack"
	"github.com/olekukonko/ll"
	"github.com/quic-go/quic-go/http3"
)

var (
	testLogger = ll.New("test").Disable()
)

// TestNewServer_Basic tests basic server initialization
func TestNewServer_Basic(t *testing.T) {
	s := NewServer()
	if s == nil {
		t.Error("NewServer returned nil")
	}
	if s.listeners == nil {
		// Accept nil slice as valid initialization state
	}
}

// TestServer_Start_NoConfig tests that Start requires a host manager
func TestServer_Start_NoConfig(t *testing.T) {
	s := NewServer()
	err := s.Start("")
	if err == nil || !strings.Contains(err.Error(), "host manager") {
		t.Errorf("Expected host manager error, got %v", err)
	}
}

// TestServer_Start_NoGlobalConfig tests that Start requires global config
func TestServer_Start_NoGlobalConfig(t *testing.T) {
	hm := discovery.NewHost("", discovery.WithLogger(testLogger))
	s := NewServer(WithHostManager(hm))
	err := s.Start("")
	if err == nil || !strings.Contains(err.Error(), "global config") {
		t.Errorf("Expected global config error, got %v", err)
	}
}

// TestServer_Start_Minimal tests minimal server startup with shutdown
func TestServer_Start_Minimal(t *testing.T) {
	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(100 * time.Millisecond))
	tmpDir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(tmpDir, "hosts"))
	if err := hostsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	dataDir := expect.NewFolder(filepath.Join(tmpDir, "data"))
	if err := dataDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}

	// Initialize keeper for test (uses admin_test.go definition)
	initKeeperForTest(t, dataDir)

	global := &alaye.Global{
		Bind: alaye.Bind{HTTP: []string{":0"}},
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			DataDir:  dataDir,
			CertsDir: expect.NewFolder(filepath.Join(tmpDir, "certs")),
		},
		Timeouts: alaye.Timeout{
			Enabled:    expect.Active,
			Read:       expect.Duration(10 * time.Second),
			Write:      expect.Duration(30 * time.Second),
			Idle:       expect.Duration(60 * time.Second),
			ReadHeader: expect.Duration(5 * time.Second),
		},
		General: alaye.General{
			MaxHeaderBytes: 1048576,
		},
		Security: alaye.Security{
			Enabled: expect.Active,
			Keeper: alaye.Keeper{
				Enabled:    expect.Active,
				Passphrase: expect.Value("test-passphrase"),
			},
		},
	}

	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))
	s := NewServer(
		WithGlobalConfig(global),
		WithHostManager(hm),
		WithLogger(testLogger),
		WithShutdownManager(shutdown),
	)

	configPath := filepath.Join(tmpDir, "config.hcl")
	_ = os.WriteFile(configPath, []byte(""), expect.FilePerm)

	errCh := make(chan error)
	go func() {
		errCh <- s.Start(configPath)
	}()

	time.Sleep(200 * time.Millisecond)
	shutdown.TriggerShutdown()

	select {
	case err := <-errCh:
		if err != nil && !strings.Contains(err.Error(), "server closed") {
			t.Errorf("Unexpected error from Start: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Test timed out waiting for server shutdown")
	}
}

// TestServer_Start_WithBackend tests server with a working backend route
func TestServer_Start_WithBackend(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("backend response"))
	}))
	defer backend.Close()
	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(5 * time.Second))

	tmpDir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(tmpDir, "hosts"))
	if err := hostsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	dataDir := expect.NewFolder(filepath.Join(tmpDir, "data"))
	if err := dataDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}

	// Initialize keeper for test
	initKeeperForTest(t, dataDir)

	hostFile := "example.com.hcl"
	content := fmt.Sprintf(`
domains = ["example.com"]
route "/" {
  backend {
    server {
      address = "%s"
    }
  }
}
`, backend.URL)
	if err := hostsDir.Put(hostFile, []byte(content), expect.FilePerm); err != nil {
		t.Fatal(err)
	}

	testPort := zulu.PortFree()
	global := &alaye.Global{
		Bind: alaye.Bind{HTTP: []string{fmt.Sprintf(":%d", testPort)}},
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			DataDir:  dataDir,
			CertsDir: expect.NewFolder(filepath.Join(tmpDir, "certs")),
		},
		Timeouts: alaye.Timeout{
			Enabled:    expect.Active,
			Read:       expect.Duration(10 * time.Second),
			Write:      expect.Duration(30 * time.Second),
			Idle:       expect.Duration(60 * time.Second),
			ReadHeader: expect.Duration(5 * time.Second),
		},
		General: alaye.General{
			MaxHeaderBytes: 1048576,
		},
		Security: alaye.Security{
			Enabled: expect.Active,
			Keeper: alaye.Keeper{
				Enabled:    expect.Active,
				Passphrase: expect.Value("test-passphrase"),
			},
		},
	}

	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))
	if err := hm.ReloadFull(); err != nil {
		t.Fatal(err)
	}

	s := NewServer(
		WithGlobalConfig(global),
		WithHostManager(hm),
		WithLogger(testLogger),
		WithShutdownManager(shutdown),
	)

	configPath := filepath.Join(tmpDir, "config.hcl")
	_ = os.WriteFile(configPath, []byte(""), expect.FilePerm)

	errCh := make(chan error)
	go func() {
		errCh <- s.Start(configPath)
	}()

	waitForPort(t, testPort)

	client := &http.Client{Timeout: 2 * time.Second}
	reqURL := fmt.Sprintf("http://127.0.0.1:%d", testPort)
	req, err := http.NewRequest("GET", reqURL, nil)
	if err != nil {
		shutdown.TriggerShutdown()
		<-errCh
		t.Fatal(err)
	}
	req.Host = "example.com"

	resp, err := client.Do(req)
	if err != nil {
		shutdown.TriggerShutdown()
		<-errCh
		t.Fatalf("Failed to connect: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected 200 OK, got %d", resp.StatusCode)
	}

	shutdown.TriggerShutdown()

	select {
	case err := <-errCh:
		if err != nil && !strings.Contains(err.Error(), "server closed") {
			t.Errorf("Unexpected error from Start: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("Test timed out waiting for server shutdown")
	}
}

// TestServer_Reload_DynamicBind tests dynamic port binding on config reload
func TestServer_Reload_DynamicBind(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("backend-ok"))
	}))
	defer backend.Close()

	tmpDir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(tmpDir, "hosts"))
	if err := hostsDir.Init(0755); err != nil {
		t.Fatal(err)
	}
	certsDir := expect.NewFolder(filepath.Join(tmpDir, "certs"))
	if err := certsDir.Init(0755); err != nil {
		t.Fatal(err)
	}
	dataDir := expect.NewFolder(filepath.Join(tmpDir, "data"))
	if err := dataDir.Init(0755); err != nil {
		t.Fatal(err)
	}

	// Initialize keeper for test
	initKeeperForTest(t, dataDir)

	hostFile := "dynamic.hcl"
	initialHostConfig := fmt.Sprintf(`
domains = ["localhost"]
tls { mode = "none" }
route "/" {
  backend {
    server { address = "%s" }
  }
}
`, backend.URL)
	if err := hostsDir.Put(hostFile, []byte(initialHostConfig), expect.FilePerm); err != nil {
		t.Fatal(err)
	}

	configFile := filepath.Join(tmpDir, "agbero.hcl")
	mainPort := zulu.PortFree()
	time.Sleep(100 * time.Millisecond)

	initialGlobalConfig := fmt.Sprintf(`version = 1
bind {
  http = [":%d"]
}
storage {
  hosts_dir = "%s"
  certs_dir = "%s"
  data_dir = "%s"
}
timeouts {
  enabled = true
  read = "10s"
  write = "30s"
  idle = "60s"
  read_header = "5s"
}
security {
  enabled = true
  keeper {
    enabled = true
    passphrase = "test-passphrase"
  }
}
`, mainPort, hostsDir.Path(), certsDir.Path(), dataDir.Path())
	if err := os.WriteFile(configFile, []byte(initialGlobalConfig), expect.FilePerm); err != nil {
		t.Fatal(err)
	}

	global, err := parser.LoadGlobal(configFile)
	if err != nil {
		t.Fatalf("Failed to parse initial config: %v", err)
	}
	woos.DefaultApply(global, configFile)

	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(10 * time.Second))
	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))

	if err := hm.Watch(); err != nil {
		t.Fatalf("Failed to start watcher: %v", err)
	}
	defer hm.Close()

	s := NewServer(
		WithGlobalConfig(global),
		WithHostManager(hm),
		WithLogger(testLogger),
		WithShutdownManager(shutdown),
	)

	go func() {
		if err := s.Start(configFile); err != nil && !strings.Contains(err.Error(), "server closed") {
			t.Logf("Server stopped: %v", err)
		}
	}()
	defer shutdown.TriggerShutdown()

	waitForPort(t, mainPort)

	targetPort := zulu.PortFree()
	if targetPort == mainPort {
		t.Fatal("getFreePort returned the same port as mainPort")
	}

	time.Sleep(500 * time.Millisecond)

	if isPortOpen(t, targetPort) {
		t.Fatalf("Port %d is still open (zombie listener?)", targetPort)
	}

	updatedGlobalConfig := fmt.Sprintf(`version = 1
bind {
  http = [":%d"]
}
storage {
  hosts_dir = "%s"
  certs_dir = "%s"
  data_dir = "%s"
}
timeouts {
  enabled = true
  read = "10s"
  write = "30s"
  idle = "60s"
  read_header = "5s"
}
security {
  enabled = true
  keeper {
    enabled = true
    passphrase = "test-passphrase"
  }
}
`, targetPort, hostsDir.Path(), certsDir.Path(), dataDir.Path())
	if err := os.WriteFile(configFile, []byte(updatedGlobalConfig), expect.FilePerm); err != nil {
		t.Fatal(err)
	}
	if err := hostsDir.Put(hostFile, []byte(initialHostConfig+" # trigger reload"), expect.FilePerm); err != nil {
		t.Fatal(err)
	}

	waitForPort(t, targetPort)

	client := &http.Client{
		Timeout: 2 * time.Second,
	}

	reqURL := fmt.Sprintf("http://127.0.0.1:%d", targetPort)
	req, err := http.NewRequest("GET", reqURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "localhost"

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Failed to connect to dynamic port %d: %v", targetPort, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Errorf("Expected 200 OK, got %d", resp.StatusCode)
	}
}

// TestServer_Cluster_ConfigSync_RoutePropagation tests cluster route propagation
func TestServer_Cluster_ConfigSync_RoutePropagation(t *testing.T) {
	tmpDir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(tmpDir, "hosts"))
	if err := hostsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}

	// Separate data dirs for each node to avoid bbolt lock conflicts
	dataDir1 := expect.NewFolder(filepath.Join(tmpDir, "data1"))
	dataDir2 := expect.NewFolder(filepath.Join(tmpDir, "data2"))
	if err := dataDir1.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := dataDir2.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}

	// Initialize keeper for node1
	initKeeperForTest(t, dataDir1)
	// Copy the seeded keeper DB to node2 so both have the PPK
	srcDB := dataDir1.FilePath(def.DefaultKeeperName)
	dstDB := dataDir2.FilePath(def.DefaultKeeperName)
	srcData, err := os.ReadFile(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstDB, srcData, expect.FilePerm); err != nil {
		t.Fatal(err)
	}

	port1 := zulu.PortFree()
	port2 := zulu.PortFree()

	global1 := &alaye.Global{
		Bind: alaye.Bind{HTTP: []string{":0"}},
		Gossip: alaye.Gossip{
			Enabled:   expect.Active,
			Port:      port1,
			SecretKey: "0123456789abcdef0123456789abcdef",
		},
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			DataDir:  dataDir1,
			CertsDir: expect.NewFolder(filepath.Join(tmpDir, "certs1")),
		},
		Timeouts: alaye.Timeout{
			Enabled:    expect.Active,
			Read:       expect.Duration(10 * time.Second),
			Write:      expect.Duration(30 * time.Second),
			Idle:       expect.Duration(60 * time.Second),
			ReadHeader: expect.Duration(5 * time.Second),
		},
		General: alaye.General{
			MaxHeaderBytes: 1048576,
		},
		Security: alaye.Security{
			Enabled: expect.Active,
			Keeper: alaye.Keeper{
				Enabled:    expect.Active,
				Passphrase: expect.Value("test-passphrase"),
			},
		},
	}

	global2 := &alaye.Global{
		Bind: alaye.Bind{HTTP: []string{":0"}},
		Gossip: alaye.Gossip{
			Enabled:   expect.Active,
			Port:      port2,
			Seeds:     []string{fmt.Sprintf("127.0.0.1:%d", port1)},
			SecretKey: "0123456789abcdef0123456789abcdef",
		},
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			DataDir:  dataDir2,
			CertsDir: expect.NewFolder(filepath.Join(tmpDir, "certs2")),
		},
		Timeouts: alaye.Timeout{
			Enabled:    expect.Active,
			Read:       expect.Duration(10 * time.Second),
			Write:      expect.Duration(30 * time.Second),
			Idle:       expect.Duration(60 * time.Second),
			ReadHeader: expect.Duration(5 * time.Second),
		},
		General: alaye.General{
			MaxHeaderBytes: 1048576,
		},
		Security: alaye.Security{
			Enabled: expect.Active,
			Keeper: alaye.Keeper{
				Enabled:    expect.Active,
				Passphrase: expect.Value("test-passphrase"),
			},
		},
	}

	shutdown1 := jack.NewShutdown(jack.ShutdownWithTimeout(5 * time.Second))
	shutdown2 := jack.NewShutdown(jack.ShutdownWithTimeout(5 * time.Second))

	hm1 := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))
	hm2 := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))

	s1 := NewServer(
		WithGlobalConfig(global1),
		WithHostManager(hm1),
		WithLogger(testLogger),
		WithShutdownManager(shutdown1),
	)

	s2 := NewServer(
		WithGlobalConfig(global2),
		WithHostManager(hm2),
		WithLogger(testLogger),
		WithShutdownManager(shutdown2),
	)

	configPath := filepath.Join(tmpDir, "config.hcl")
	_ = os.WriteFile(configPath, []byte(""), expect.FilePerm)

	var cm1, cm2 *cluster.Manager
	var cmMu sync.Mutex

	errCh1 := make(chan error, 1)
	errCh2 := make(chan error, 1)

	go func() {
		if err := s1.Start(configPath); err != nil && !strings.Contains(err.Error(), "server closed") {
			errCh1 <- err
		}
		cmMu.Lock()
		cm1 = s1.clusterManager
		cmMu.Unlock()
	}()
	// Small delay to let node1 acquire keeper lock first
	time.Sleep(100 * time.Millisecond)
	go func() {
		if err := s2.Start(configPath); err != nil && !strings.Contains(err.Error(), "server closed") {
			errCh2 <- err
		}
		cmMu.Lock()
		cm2 = s2.clusterManager
		cmMu.Unlock()
	}()

	time.Sleep(2 * time.Second)

	cmMu.Lock()
	if cm1 == nil || cm2 == nil {
		cmMu.Unlock()
		t.Skip("Cluster manager not initialized, skipping cluster sync test")
	}
	cmMu.Unlock()

	members1 := cm1.Members()
	members2 := cm2.Members()
	if len(members1) < 2 || len(members2) < 2 {
		t.Skip("Cluster nodes did not join, skipping sync test")
	}

	route := alaye.Route{
		Enabled: expect.Active,
		Path:    "/api/v1/test",
		Backends: alaye.Backend{
			Enabled: expect.Active,
			Servers: alaye.NewServers("http://localhost:9999"),
		},
	}
	wrapper := struct {
		Route     alaye.Route `json:"route"`
		ExpiresAt time.Time   `json:"expires_at"`
	}{
		Route:     route,
		ExpiresAt: time.Time{},
	}
	val, err := json.Marshal(wrapper)
	if err != nil {
		t.Fatalf("Failed to marshal route: %v", err)
	}

	key := fmt.Sprintf("%s%s|%s", discovery.ClusterRoutePrefix, "test.example.com", "/api/v1/test")
	cm1.Set(key, val)

	time.Sleep(1 * time.Second)

	host2, _ := hm2.LoadAll()
	found := false
	for _, h := range host2 {
		if h != nil {
			for _, r := range h.Routes {
				if r.Path == "/api/v1/test" {
					found = true
					break
				}
			}
		}
	}
	if !found {
		t.Error("Route not propagated to node2 host manager")
	}

	cm1.Delete(key)
	time.Sleep(1 * time.Second)

	host2After, _ := hm2.LoadAll()
	stillPresent := false
	for _, h := range host2After {
		if h != nil {
			for _, r := range h.Routes {
				if r.Path == "/api/v1/test" {
					stillPresent = true
					break
				}
			}
		}
	}
	if stillPresent {
		t.Error("Deleted route still present on node2")
	}

	shutdown1.TriggerShutdown()
	shutdown2.TriggerShutdown()

	select {
	case <-errCh1:
	case <-time.After(3 * time.Second):
	}
	select {
	case <-errCh2:
	case <-time.After(3 * time.Second):
	}
}

// TestServer_Cluster_ConfigSync_TombstoneDeletion tests ephemeral route tombstone deletion
func TestServer_Cluster_ConfigSync_TombstoneDeletion(t *testing.T) {
	tmpDir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(tmpDir, "hosts"))
	if err := hostsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}

	// Separate data dirs for each node
	dataDir1 := expect.NewFolder(filepath.Join(tmpDir, "data1"))
	dataDir2 := expect.NewFolder(filepath.Join(tmpDir, "data2"))
	if err := dataDir1.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	if err := dataDir2.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}

	// Initialize keeper for node1 and copy to node2
	initKeeperForTest(t, dataDir1)
	srcDB := dataDir1.FilePath(def.DefaultKeeperName)
	dstDB := dataDir2.FilePath(def.DefaultKeeperName)
	srcData, err := os.ReadFile(srcDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstDB, srcData, expect.FilePerm); err != nil {
		t.Fatal(err)
	}

	port1 := zulu.PortFree()
	port2 := zulu.PortFree()

	global1 := &alaye.Global{
		Bind: alaye.Bind{HTTP: []string{":0"}},
		Gossip: alaye.Gossip{
			Enabled:   expect.Active,
			Port:      port1,
			SecretKey: "0123456789abcdef0123456789abcdef",
		},
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			DataDir:  dataDir1,
			CertsDir: expect.NewFolder(filepath.Join(tmpDir, "certs1")),
		},
		Timeouts: alaye.Timeout{
			Enabled:    expect.Active,
			Read:       expect.Duration(10 * time.Second),
			Write:      expect.Duration(30 * time.Second),
			Idle:       expect.Duration(60 * time.Second),
			ReadHeader: expect.Duration(5 * time.Second),
		},
		General: alaye.General{
			MaxHeaderBytes: 1048576,
		},
		Security: alaye.Security{
			Enabled: expect.Active,
			Keeper: alaye.Keeper{
				Enabled:    expect.Active,
				Passphrase: expect.Value("test-passphrase"),
			},
		},
	}

	global2 := &alaye.Global{
		Bind: alaye.Bind{HTTP: []string{":0"}},
		Gossip: alaye.Gossip{
			Enabled:   expect.Active,
			Port:      port2,
			Seeds:     []string{fmt.Sprintf("127.0.0.1:%d", port1)},
			SecretKey: "0123456789abcdef0123456789abcdef",
		},
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			DataDir:  dataDir2,
			CertsDir: expect.NewFolder(filepath.Join(tmpDir, "certs2")),
		},
		Timeouts: alaye.Timeout{
			Enabled:    expect.Active,
			Read:       expect.Duration(10 * time.Second),
			Write:      expect.Duration(30 * time.Second),
			Idle:       expect.Duration(60 * time.Second),
			ReadHeader: expect.Duration(5 * time.Second),
		},
		General: alaye.General{
			MaxHeaderBytes: 1048576,
		},
		Security: alaye.Security{
			Enabled: expect.Active,
			Keeper: alaye.Keeper{
				Enabled:    expect.Active,
				Passphrase: expect.Value("test-passphrase"),
			},
		},
	}

	shutdown1 := jack.NewShutdown(jack.ShutdownWithTimeout(5 * time.Second))
	shutdown2 := jack.NewShutdown(jack.ShutdownWithTimeout(5 * time.Second))

	hm1 := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))
	hm2 := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))

	s1 := NewServer(
		WithGlobalConfig(global1),
		WithHostManager(hm1),
		WithLogger(testLogger),
		WithShutdownManager(shutdown1),
	)

	s2 := NewServer(
		WithGlobalConfig(global2),
		WithHostManager(hm2),
		WithLogger(testLogger),
		WithShutdownManager(shutdown2),
	)

	configPath := filepath.Join(tmpDir, "config.hcl")
	_ = os.WriteFile(configPath, []byte(""), expect.FilePerm)

	var cm1, cm2 *cluster.Manager
	var cmMu sync.Mutex

	errCh1 := make(chan error, 1)
	errCh2 := make(chan error, 1)

	go func() {
		if err := s1.Start(configPath); err != nil && !strings.Contains(err.Error(), "server closed") {
			errCh1 <- err
		}
		cmMu.Lock()
		cm1 = s1.clusterManager
		cmMu.Unlock()
	}()
	time.Sleep(100 * time.Millisecond)
	go func() {
		if err := s2.Start(configPath); err != nil && !strings.Contains(err.Error(), "server closed") {
			errCh2 <- err
		}
		cmMu.Lock()
		cm2 = s2.clusterManager
		cmMu.Unlock()
	}()

	time.Sleep(2 * time.Second)

	cmMu.Lock()
	if cm1 == nil || cm2 == nil {
		cmMu.Unlock()
		t.Skip("Cluster manager not initialized, skipping tombstone test")
	}
	cmMu.Unlock()

	members1 := cm1.Members()
	members2 := cm2.Members()
	if len(members1) < 2 || len(members2) < 2 {
		t.Skip("Cluster nodes did not join, skipping tombstone test")
	}

	route := alaye.Route{
		Enabled: expect.Active,
		Path:    "/ephemeral",
		Backends: alaye.Backend{
			Enabled: expect.Active,
			Servers: alaye.NewServers("http://localhost:8888"),
		},
	}
	wrapper := struct {
		Route     alaye.Route `json:"route"`
		ExpiresAt time.Time   `json:"expires_at"`
	}{
		Route:     route,
		ExpiresAt: time.Now().Add(5 * time.Second),
	}
	val, err := json.Marshal(wrapper)
	if err != nil {
		t.Fatalf("Failed to marshal route: %v", err)
	}

	key := fmt.Sprintf("%s%s|%s", discovery.ClusterRoutePrefix, "temp.example.com", "/ephemeral")
	cm1.Set(key, val)
	time.Sleep(500 * time.Millisecond)

	host2, _ := hm2.LoadAll()
	initialCount := 0
	for _, h := range host2 {
		if h != nil {
			for _, r := range h.Routes {
				if r.Path == "/ephemeral" {
					initialCount++
				}
			}
		}
	}
	if initialCount == 0 {
		t.Error("Ephemeral route not received by node2")
	}

	cm1.Delete(key)
	time.Sleep(1 * time.Second)

	host2After, _ := hm2.LoadAll()
	finalCount := 0
	for _, h := range host2After {
		if h != nil {
			for _, r := range h.Routes {
				if r.Path == "/ephemeral" {
					finalCount++
				}
			}
		}
	}
	if finalCount > 0 {
		t.Error("Tombstone deletion not propagated; route still present")
	}

	shutdown1.TriggerShutdown()
	shutdown2.TriggerShutdown()

	select {
	case <-errCh1:
	case <-time.After(3 * time.Second):
	}
	select {
	case <-errCh2:
	case <-time.After(3 * time.Second):
	}
}

// TestServer_WithFirewall tests firewall configuration
func TestServer_WithFirewall(t *testing.T) {
	tmpDir := t.TempDir()
	dataDir := expect.NewFolder(filepath.Join(tmpDir, "data"))
	if err := dataDir.Init(0755); err != nil {
		t.Fatal(err)
	}
	global := &alaye.Global{
		Security: alaye.Security{
			Enabled: expect.Active,
			Firewall: alaye.Firewall{
				Status: expect.Active,
				Mode:   "active",
				Rules: []alaye.Rule{
					{
						Name: "block-localhost",
						Type: "static",
						Match: alaye.Match{
							Enabled: expect.Active,
							IP:      []string{"127.0.0.1/32"},
						},
					},
				},
			},
		},
		Storage: alaye.Storage{
			DataDir: dataDir,
		},
	}

	if !global.Security.Enabled.Active() {
		t.Error("Security should be enabled")
	}
	if !global.Security.Firewall.Status.Active() {
		t.Error("Firewall should be enabled")
	}
}

// TestServer_Options tests the option pattern
func TestServer_Options(t *testing.T) {
	hm := discovery.NewHost("", discovery.WithLogger(testLogger))
	global := &alaye.Global{}
	logger := ll.New("test").Disable()
	shutdown := jack.NewShutdown()
	s := NewServer(
		WithHostManager(hm),
		WithGlobalConfig(global),
		WithLogger(logger),
		WithShutdownManager(shutdown),
	)

	if s.hostManager != hm {
		t.Error("WithHostManager failed")
	}
	if s.global != global {
		t.Error("WithGlobalConfig failed")
	}
	if s.logger != logger {
		t.Error("WithLogger failed")
	}
	if s.shutdown != shutdown {
		t.Error("WithShutdownManager failed")
	}
}

// TestServer_ClusterHandlers tests cluster integration handler methods
func TestServer_ClusterHandlers(t *testing.T) {
	dataDir := expect.NewFolder(t.TempDir())
	hostsDir := expect.NewFolder(t.TempDir())
	global := &alaye.Global{
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			DataDir:  dataDir,
		},
	}
	s := NewServer(
		WithHostManager(discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))),
		WithGlobalConfig(global),
		WithLogger(testLogger),
	)

	// Test OnClusterChange - should not panic
	s.OnClusterChange("test-key", []byte("test-value"), false)
	s.OnClusterChange("test-key", nil, true)

	// Test OnClusterCert - should not panic with nil tlsManager
	err := s.OnClusterCert("example.com", []byte("cert"), []byte("key"))
	if err != nil {
		t.Errorf("OnClusterCert returned error: %v", err)
	}

	// Test OnClusterChallenge - should not panic with nil tlsManager
	s.OnClusterChallenge("token", "keyAuth", false)
	s.OnClusterChallenge("token", "keyAuth", true)
}

// TestServer_configComputeSHA tests config SHA computation
func TestServer_configComputeSHA(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.hcl")
	if err := os.WriteFile(configPath, []byte("test config"), expect.FilePerm); err != nil {
		t.Fatal(err)
	}
	hostsDir := expect.NewFolder(filepath.Join(tmpDir, "hosts"))
	if err := hostsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}

	global := &alaye.Global{
		Storage: alaye.Storage{
			HostsDir: hostsDir,
		},
	}

	s := &Server{
		configPath: configPath,
		global:     global,
	}

	sha1, err := s.configComputeSHA()
	if err != nil {
		t.Fatalf("configComputeSHA failed: %v", err)
	}
	if len(sha1) != 64 {
		t.Errorf("Expected SHA256 hex string (64 chars), got %d", len(sha1))
	}

	// Modify config and verify SHA changes
	if err := os.WriteFile(configPath, []byte("modified config"), expect.FilePerm); err != nil {
		t.Fatal(err)
	}
	sha2, err := s.configComputeSHA()
	if err != nil {
		t.Fatalf("configComputeSHA failed: %v", err)
	}
	if sha1 == sha2 {
		t.Error("SHA should change when config is modified")
	}
}

// TestServer_shutdownImpl tests graceful shutdown
func TestServer_shutdownImpl(t *testing.T) {
	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(1 * time.Second))
	dataDir := expect.NewFolder(t.TempDir())
	hostsDir := expect.NewFolder(t.TempDir())
	if err := hostsDir.Init(expect.DirPerm); err != nil {
		t.Fatal(err)
	}
	global := &alaye.Global{
		Bind: alaye.Bind{HTTP: []string{":0"}},
		Storage: alaye.Storage{
			HostsDir: hostsDir,
			DataDir:  dataDir,
		},
		Timeouts: alaye.Timeout{
			Enabled:    expect.Active,
			Read:       expect.Duration(10 * time.Second),
			Write:      expect.Duration(30 * time.Second),
			Idle:       expect.Duration(60 * time.Second),
			ReadHeader: expect.Duration(5 * time.Second),
		},
	}

	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))
	s := NewServer(
		WithGlobalConfig(global),
		WithHostManager(hm),
		WithLogger(testLogger),
		WithShutdownManager(shutdown),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	// Should not panic with empty listeners
	err := s.shutdownImpl(ctx)
	if err != nil {
		t.Errorf("shutdownImpl returned error: %v", err)
	}
}

// TestServer_Reload_ZeroDowntime_And_NoRace verifies that Reload() gracefully drains
// old connections asynchronously without blocking the launch of new listeners.
func TestServer_Reload_ZeroDowntime_And_NoRace(t *testing.T) {
	slowReady := make(chan struct{})
	slowBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-slowReady:
		default:
			close(slowReady)
		}
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("slow-backend"))
	}))
	defer slowBackend.Close()

	fastBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("fast-backend"))
	}))
	defer fastBackend.Close()

	tmpDir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(tmpDir, "hosts"))
	if err := hostsDir.Init(0755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(tmpDir, "config.hcl")
	hostPath := "domain.hcl"
	dataDir := expect.NewFolder(filepath.Join(tmpDir, "data"))
	if err := dataDir.Init(0755); err != nil {
		t.Fatal(err)
	}

	// Initialize keeper for test
	initKeeperForTest(t, dataDir)

	proxyPort := zulu.PortFree()

	writeConfigs := func(port int, backendURL string) {
		globalCfg := fmt.Sprintf(`version = 1
bind {
  http = [":%d"]
}
storage {
  hosts_dir = "%s"
  data_dir = "%s"
}
timeouts {
  enabled = true
  read = "10s"
  write = "30s"
  idle = "60s"
}
security {
  enabled = true
  keeper {
    enabled = true
    passphrase = "test-passphrase"
  }
}
`, port, hostsDir.Path(), dataDir.Path())
		if err := os.WriteFile(configPath, []byte(globalCfg), expect.FilePerm); err != nil {
			t.Fatal(err)
		}

		hostCfg := fmt.Sprintf(`domains = ["localhost"]
tls {
  mode = "none"
}
route "/" {
  backend {
    server {
      address = "%s"
    }
  }
}
`, backendURL)
		if err := hostsDir.Put(hostPath, []byte(hostCfg), expect.FilePerm); err != nil {
			t.Fatal(err)
		}
	}
	writeConfigs(proxyPort, slowBackend.URL)

	global, err := parser.LoadGlobal(configPath)
	if err != nil {
		t.Fatalf("Failed to parse initial config: %v", err)
	}
	woos.DefaultApply(global, configPath)

	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(10 * time.Second))
	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))

	if err := hm.Watch(); err != nil {
		t.Fatalf("Failed to start watcher: %v", err)
	}
	defer hm.Close()

	s := NewServer(
		WithGlobalConfig(global),
		WithHostManager(hm),
		WithLogger(testLogger),
		WithShutdownManager(shutdown),
	)

	errCh := make(chan error, 1)
	go func() {
		if err := s.Start(configPath); err != nil && !strings.Contains(err.Error(), "server closed") {
			errCh <- err
		}
	}()
	defer shutdown.TriggerShutdown()

	waitForPort(t, proxyPort)

	slowReq, err := http.NewRequestWithContext(
		context.Background(), "GET",
		fmt.Sprintf("http://127.0.0.1:%d", proxyPort), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	slowReq.Host = "localhost"

	slowRespCh := make(chan *http.Response, 1)
	slowErrCh := make(chan error, 1)
	go func() {
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Do(slowReq)
		if err != nil {
			slowErrCh <- err
			return
		}
		slowRespCh <- resp
	}()

	select {
	case <-slowReady:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for slow backend to receive request")
	}

	writeConfigs(proxyPort, fastBackend.URL)
	s.Reload()

	var fastResponse string
	pollDeadline := time.Now().Add(5 * time.Second)
	fastClient := &http.Client{Timeout: 2 * time.Second}

	for time.Now().Before(pollDeadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET",
			fmt.Sprintf("http://127.0.0.1:%d", proxyPort), nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		req.Host = "localhost"

		resp, err := fastClient.Do(req)
		cancel()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}

		body := make([]byte, 1024)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		bodyStr := string(body[:n])

		if strings.Contains(bodyStr, "fast-backend") {
			fastResponse = bodyStr
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	if fastResponse == "" {
		t.Fatal("timed out waiting for fast backend response after reload")
	}

	select {
	case resp := <-slowRespCh:
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("slow backend returned non-200: %d", resp.StatusCode)
		}
		body := make([]byte, 1024)
		n, _ := resp.Body.Read(body)
		if !strings.Contains(string(body[:n]), "slow-backend") {
			t.Errorf("slow backend returned wrong body: %s", string(body[:n]))
		}
		t.Log("slow request completed successfully after reload")
	case err := <-slowErrCh:
		t.Errorf("slow request failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Error("slow request timed out — connection may have been terminated prematurely")
	}

	t.Log("zero-downtime reload test passed")
}

// Helper functions
func writeSyncedFile(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, def.ConfigFilePerm)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}

func waitForPort(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		timeout := 200 * time.Millisecond
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), timeout)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("Timeout waiting for port %d to open", port)
}

func isPortOpen(t testing.TB, port int) bool {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
	if err == nil {
		conn.Close()
		return true
	}
	return false
}

// A full server reload must not fail HTTP/3 clients: neither one that keeps its
// connection, nor new ones, nor a download that is still running.
func TestServer_Reload_KeepsHTTP3Clients(t *testing.T) {
	const reloads = 5
	finish := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/slow" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		_, _ = io.WriteString(w, "start ")
		_ = http.NewResponseController(w).Flush()
		<-finish
		_, _ = io.WriteString(w, "end")
	}))
	defer backend.Close()

	dir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(dir, "hosts"))
	dataDir := expect.NewFolder(filepath.Join(dir, "data"))
	for _, f := range []expect.Folder{hostsDir, dataDir} {
		if err := f.Init(0o755); err != nil {
			t.Fatal(err)
		}
	}
	initKeeperForTest(t, dataDir)

	certs := httptest.NewTLSServer(http.NotFoundHandler())
	defer certs.Close()
	pair := certs.TLS.Certificates[0]
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for name, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: pair.Certificate[0]},
		keyFile:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(name, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	port := zulu.PortFree()
	configPath := filepath.Join(dir, "agbero.hcl")
	config := fmt.Sprintf(`version = 1
bind {
  https = [":%d"]
}
storage {
  hosts_dir = "%s"
  data_dir  = "%s"
}
security {
  enabled = true
  keeper {
    enabled    = true
    passphrase = "test-passphrase"
  }
}
`, port, hostsDir.Path(), dataDir.Path())
	if err := os.WriteFile(configPath, []byte(config), expect.FilePerm); err != nil {
		t.Fatal(err)
	}
	writeHost := func(version int) {
		host := fmt.Sprintf(`domains = ["localhost"]
tls {
  mode = "local"
  local {
    enabled   = true
    cert_file = "%s"
    key_file  = "%s"
  }
}
route "/" {
  headers {
    enabled = true
    response {
      enabled = true
      set = { "X-Ver" = "%d" }
    }
  }
  backend {
    server { address = "%s" }
  }
}
`, certFile, keyFile, version, backend.URL)
		if err := hostsDir.Put("site.hcl", []byte(host), expect.FilePerm); err != nil {
			t.Fatal(err)
		}
	}
	writeHost(0)

	global, err := parser.LoadGlobal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	woos.DefaultApply(global, configPath)
	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(10 * time.Second))
	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))
	defer hm.Close()
	s := NewServer(WithGlobalConfig(global), WithHostManager(hm), WithLogger(testLogger), WithShutdownManager(shutdown))
	go func() { _ = s.Start(configPath) }()
	defer shutdown.TriggerShutdown()
	waitForPort(t, port)

	newTransport := func() *http3.Transport {
		return &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}}
	}
	base := fmt.Sprintf("https://127.0.0.1:%d", port)
	request := func(ctx context.Context, tr *http3.Transport, path string) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		req.Host = "localhost"
		resp, err := tr.RoundTrip(req)
		if err == nil && resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			err = fmt.Errorf("status %d", resp.StatusCode)
		}
		return resp, err
	}
	get := func(tr *http3.Transport) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := request(ctx, tr, "/")
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		_, err = io.Copy(io.Discard, resp.Body)
		return resp.Header.Get("X-Ver"), err
	}

	kept := newTransport()
	defer kept.Close()
	if _, err := get(kept); err != nil {
		t.Fatalf("first request: %v", err)
	}
	slowTransport := newTransport()
	defer slowTransport.Close()
	download, err := request(t.Context(), slowTransport, "/slow")
	if err != nil {
		t.Fatal(err)
	}
	defer download.Body.Close()

	var (
		wg       sync.WaitGroup
		requests atomic.Int64
		failures atomic.Int64
		stop     = make(chan struct{})
	)
	loop := func(once func() error) {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				requests.Add(1)
				if err := once(); err != nil && failures.Add(1) <= 3 {
					t.Logf("failure: %v", err)
				}
			}
		})
	}
	for range 2 {
		loop(func() error { _, err := get(kept); return err })
		loop(func() error {
			fresh := newTransport()
			defer fresh.Close()
			_, err := get(fresh)
			return err
		})
	}

	for v := 1; v <= reloads; v++ {
		time.Sleep(200 * time.Millisecond)
		writeHost(v)
		s.Reload()
	}
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
	close(finish)

	if failures.Load() > 0 {
		t.Errorf("%d of %d requests failed across %d reloads", failures.Load(), requests.Load(), reloads)
	}
	if body, err := io.ReadAll(download.Body); err != nil || string(body) != "start end" {
		t.Errorf("running download: %q, %v", body, err)
	}
	fresh := newTransport()
	defer fresh.Close()
	if got, err := get(fresh); err != nil || got != fmt.Sprint(reloads) {
		t.Errorf("after the last reload X-Ver = %q (%v), want %d", got, err, reloads)
	}
	t.Logf("%d requests", requests.Load())
}

// Editing any host reloads the server. Tunnels whose own configuration did not
// change must stay connected, including the subdomains they registered.
func TestServer_Reload_KeepsRelayTunnels(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "through the tunnel")
	}))
	defer backend.Close()

	dir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(dir, "hosts"))
	dataDir := expect.NewFolder(filepath.Join(dir, "data"))
	for _, f := range []expect.Folder{hostsDir, dataDir} {
		if err := f.Init(0o755); err != nil {
			t.Fatal(err)
		}
	}
	initKeeperForTest(t, dataDir)

	certs := httptest.NewTLSServer(http.NotFoundHandler())
	defer certs.Close()
	pair := certs.TLS.Certificates[0]
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for name, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: pair.Certificate[0]},
		keyFile:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(name, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	port, relayPort := zulu.PortFree(), zulu.PortFree()
	configPath := filepath.Join(dir, "agbero.hcl")
	files := map[string]string{
		"relay.hcl": fmt.Sprintf(`domains = ["localhost"]
tls {
  mode = "local"
  local {
    enabled   = true
    cert_file = "%s"
    key_file  = "%s"
  }
}
relay "agents" {
  listen {
    address  = "127.0.0.1"
    port     = %d
    protocol = "https"
  }
  auth {
    method = "enrollment"
    token  = "enroll-secret"
  }
  policy {
    allow_http      = true
    allow_subdomain = true
    max_agents      = 10
    max_streams     = 100
  }
}
`, certFile, keyFile, relayPort),
		"app.hcl": fmt.Sprintf(`domains = ["app.test"]
tls { mode = "none" }
agent "laptop" {
  relay    = "https://localhost:%d"
  enroll   = "enroll-secret"
  local    = "%s"
  insecure = true
}
route "/" {
  backend {
    server { address = "%s" }
  }
  expose "show" {
    via       = "laptop"
    subdomain = true
  }
}
`, relayPort, backend.URL, backend.URL),
	}
	writeHosts := func() {
		for name, content := range files {
			if err := hostsDir.Put(name, []byte(content), expect.FilePerm); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeHosts()
	config := fmt.Sprintf(`version = 1
bind {
  http = [":%d"]
}
storage {
  hosts_dir = "%s"
  data_dir  = "%s"
}
security {
  enabled = true
  keeper {
    enabled    = true
    passphrase = "test-passphrase"
  }
}
`, port, hostsDir.Path(), dataDir.Path())
	if err := os.WriteFile(configPath, []byte(config), expect.FilePerm); err != nil {
		t.Fatal(err)
	}

	global, err := parser.LoadGlobal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	woos.DefaultApply(global, configPath)
	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(10 * time.Second))
	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))
	defer hm.Close()
	s := NewServer(WithGlobalConfig(global), WithHostManager(hm), WithLogger(testLogger), WithShutdownManager(shutdown))
	go func() { _ = s.Start(configPath) }()
	defer shutdown.TriggerShutdown()
	waitForPort(t, port)

	get := func() string {
		client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
		req.Host = "show.localhost"
		resp, err := client.Do(req)
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %s", resp.StatusCode, body)
	}
	const want = "200 through the tunnel"
	waitTunnel := func() {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for got := get(); got != want; got = get() {
			if time.Now().After(deadline) {
				t.Fatalf("tunnel never came up: %s", got)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	running := func() (relays, agents []string) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for key, rs := range s.relayServers {
			relays = append(relays, fmt.Sprintf("%s %p", key, rs))
		}
		for key := range s.relayAgents {
			agents = append(agents, key)
		}
		return relays, agents
	}
	waitTunnel()
	relays, agents := running()
	if len(relays) != 1 || len(agents) != 1 {
		t.Fatalf("running: %d relays, %d agents", len(relays), len(agents))
	}

	for v := range 3 {
		files["other.hcl"] = fmt.Sprintf(`domains = ["other.test"]
tls { mode = "none" }
route "/v%d" {
  backend {
    server { address = "%s" }
  }
}
`, v, backend.URL)
		writeHosts()
		s.Reload()
		if got := get(); got != want {
			t.Fatalf("right after reload %d: %s", v, got)
		}
	}
	nowRelays, nowAgents := running()
	if fmt.Sprint(nowRelays, nowAgents) != fmt.Sprint(relays, agents) {
		t.Errorf("unrelated edits restarted the relay: %v %v, was %v %v", nowRelays, nowAgents, relays, agents)
	}

	// Editing the exposing host does restart its agent, and only that.
	files["app.hcl"] = strings.Replace(files["app.hcl"], "subdomain = true", "subdomain = true\n    path      = true", 1)
	writeHosts()
	s.Reload()
	nowRelays, nowAgents = running()
	if fmt.Sprint(nowRelays) != fmt.Sprint(relays) {
		t.Error("the relay listener restarted although only the agent changed")
	}
	if len(nowAgents) != 1 || nowAgents[0] == agents[0] {
		t.Errorf("changed agent was not restarted: %v", nowAgents)
	}
	waitTunnel()

	// Removing the relay removes the runtime subdomain host with it.
	delete(files, "relay.hcl")
	if err := os.Remove(filepath.Join(hostsDir.Path(), "relay.hcl")); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	if nowRelays, _ = running(); len(nowRelays) != 0 {
		t.Errorf("removed relay still runs: %v", nowRelays)
	}
	if h := hm.GetDomain("show.localhost"); h != nil {
		t.Errorf("subdomain of a removed relay is still registered: %v", h.Domains)
	}
}

// Every edit to any host triggers a reload, so a reload must never refuse a new
// connection, and the edited setting must take effect.
func TestServer_Reload_RefusesNoConnections(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	dir := t.TempDir()
	hostsDir := expect.NewFolder(filepath.Join(dir, "hosts"))
	dataDir := expect.NewFolder(filepath.Join(dir, "data"))
	for _, f := range []expect.Folder{hostsDir, dataDir} {
		if err := f.Init(0o755); err != nil {
			t.Fatal(err)
		}
	}
	initKeeperForTest(t, dataDir)

	port := zulu.PortFree()
	configPath := filepath.Join(dir, "agbero.hcl")
	config := fmt.Sprintf(`version = 1
bind {
  http = [":%d"]
}
storage {
  hosts_dir = "%s"
  data_dir  = "%s"
}
security {
  enabled = true
  keeper {
    enabled    = true
    passphrase = "test-passphrase"
  }
}
`, port, hostsDir.Path(), dataDir.Path())
	if err := os.WriteFile(configPath, []byte(config), expect.FilePerm); err != nil {
		t.Fatal(err)
	}
	writeHost := func(version int) {
		host := fmt.Sprintf(`domains = ["localhost"]
tls {
  mode = "none"
}
route "/" {
  headers {
    enabled = true
    response {
      enabled = true
      set = { "X-Ver" = "%d" }
    }
  }
  backend {
    server { address = "%s" }
  }
}
`, version, backend.URL)
		if err := hostsDir.Put("site.hcl", []byte(host), expect.FilePerm); err != nil {
			t.Fatal(err)
		}
	}
	writeHost(0)

	global, err := parser.LoadGlobal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	woos.DefaultApply(global, configPath)
	shutdown := jack.NewShutdown(jack.ShutdownWithTimeout(10 * time.Second))
	hm := discovery.NewHost(hostsDir, discovery.WithLogger(testLogger))
	defer hm.Close()
	s := NewServer(WithGlobalConfig(global), WithHostManager(hm), WithLogger(testLogger), WithShutdownManager(shutdown))
	go func() { _ = s.Start(configPath) }()
	defer shutdown.TriggerShutdown()
	waitForPort(t, port)

	get := func() (string, error) {
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
		req.Host = "localhost"
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			return "", err
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("status %d", resp.StatusCode)
		}
		return resp.Header.Get("X-Ver"), nil
	}

	var (
		wg       sync.WaitGroup
		requests atomic.Int64
		failures atomic.Int64
		firstErr sync.Once
		stop     = make(chan struct{})
	)
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				requests.Add(1)
				if _, err := get(); err != nil {
					failures.Add(1)
					firstErr.Do(func() { t.Logf("first failure: %v", err) })
				}
			}
		})
	}

	const reloads = 5
	for v := 1; v <= reloads; v++ {
		time.Sleep(200 * time.Millisecond)
		writeHost(v)
		s.Reload()
	}
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()

	if failures.Load() > 0 {
		t.Errorf("%d of %d requests failed across %d reloads", failures.Load(), requests.Load(), reloads)
	}
	if got, err := get(); err != nil || got != fmt.Sprint(reloads) {
		t.Errorf("after the last reload X-Ver = %q (%v), want %d", got, err, reloads)
	}
}
