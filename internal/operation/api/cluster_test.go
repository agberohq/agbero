package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/hub/cluster"
)

type mockUpdateHandler struct {
	kv         map[string][]byte
	certs      map[string]bool
	challenges map[string]string
}

func (m *mockUpdateHandler) OnClusterCert(domain string, certPEM, keyPEM []byte) error {
	if m.certs == nil {
		m.certs = make(map[string]bool)
	}
	m.certs[domain] = true
	return nil
}

func (m *mockUpdateHandler) OnClusterChallenge(token, keyAuth string, deleted bool) {
	if m.challenges == nil {
		m.challenges = make(map[string]string)
	}
	if deleted {
		delete(m.challenges, token)
	} else {
		m.challenges[token] = keyAuth
	}
}

func (m *mockUpdateHandler) OnClusterChange(key string, value []byte, deleted bool) {
	if deleted {
		delete(m.kv, key)
	} else {
		m.kv[key] = value
	}
}

func setupTestCluster(t *testing.T) (*cluster.Manager, expect.Folder, func()) {
	t.Helper()
	hostsDir := expect.NewFolder(t.TempDir())
	if err := hostsDir.Init(0755); err != nil {
		t.Fatalf("Failed to create hosts dir: %v", err)
	}

	handler := &mockUpdateHandler{
		kv:         make(map[string][]byte),
		certs:      make(map[string]bool),
		challenges: make(map[string]string),
	}

	cMgr, err := cluster.NewManager(cluster.Config{
		BindAddr: "127.0.0.1",
		BindPort: 0,
		Name:     "test-node",
		Seeds:    []string{},
		HostsDir: hostsDir,
	}, handler, testLogger)
	if err != nil {
		t.Fatalf("cluster init failed: %v", err)
	}

	cleanup := func() {
		cMgr.Shutdown()
	}

	return cMgr, hostsDir, cleanup
}

func TestClusterHandler_AddRoute(t *testing.T) {
	cMgr, _, cleanup := setupTestCluster(t)
	defer cleanup()

	shared := &Shared{
		Cluster: cMgr,
		Logger:  testLogger,
	}

	r := chi.NewRouter()
	ClusterHandler(shared, r)

	reqBody := map[string]string{
		"host": "example.com",
		"path": "/api",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodPost, "/cluster", bytes.NewReader(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}

	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp["status"] != "route added" {
		t.Errorf("Expected status 'route added', got %s", resp["status"])
	}
}

func TestClusterHandler_AddRoute_ClusterDisabled(t *testing.T) {
	shared := &Shared{
		Cluster: nil,
		Logger:  testLogger,
	}

	r := chi.NewRouter()
	ClusterHandler(shared, r)

	reqBody := map[string]string{
		"host": "example.com",
		"path": "/api",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodPost, "/cluster", bytes.NewReader(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("Expected 503, got %d", w.Code)
	}

	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp["error"] != "cluster mode disabled" {
		t.Errorf("Expected error 'cluster mode disabled', got %s", resp["error"])
	}
}

func TestClusterHandler_DeleteRoute(t *testing.T) {
	cMgr, _, cleanup := setupTestCluster(t)
	defer cleanup()

	shared := &Shared{
		Cluster: cMgr,
		Logger:  testLogger,
	}

	r := chi.NewRouter()
	ClusterHandler(shared, r)

	reqBody := map[string]string{
		"host": "example.com",
		"path": "/api",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodDelete, "/cluster", bytes.NewReader(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}

	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp["status"] != "route deleted" {
		t.Errorf("Expected status 'route deleted', got %s", resp["status"])
	}
}

func TestClusterHandler_DeleteRoute_ClusterDisabled(t *testing.T) {
	shared := &Shared{
		Cluster: nil,
		Logger:  testLogger,
	}

	r := chi.NewRouter()
	ClusterHandler(shared, r)

	reqBody := map[string]string{
		"host": "example.com",
		"path": "/api",
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodDelete, "/cluster", bytes.NewReader(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("Expected 503, got %d", w.Code)
	}

	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp["error"] != "cluster mode disabled" {
		t.Errorf("Expected error 'cluster mode disabled', got %s", resp["error"])
	}
}

func TestClusterHandler_InvalidJSON(t *testing.T) {
	cMgr, _, cleanup := setupTestCluster(t)
	defer cleanup()

	shared := &Shared{
		Cluster: cMgr,
		Logger:  testLogger,
	}

	r := chi.NewRouter()
	ClusterHandler(shared, r)

	req := httptest.NewRequest(http.MethodPost, "/cluster", bytes.NewReader([]byte("invalid json")))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400, got %d", w.Code)
	}

	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if resp["error"] != "invalid JSON payload" {
		t.Errorf("Expected error 'invalid JSON payload', got %s", resp["error"])
	}
}
