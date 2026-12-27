package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/agberohq/agbero/internal/core/expect"
)

const secretHost = `{
  "domains": ["secret.example.com"],
  "routes": [{
    "enabled": "on", "path": "/",
    "backends": {"enabled": "on", "servers": [{"address": "http://127.0.0.1:8080"}]},
    "jwt_auth": {"enabled": "on", "secret": "real-jwt-secret-0123456789"},
    "basic_auth": {"enabled": "on", "users": ["ada:hash-of-ada", "bob:hash-of-bob"]},
    "cache": {"enabled": "on", "driver": "redis", "redis": {"host": "r", "port": 6379, "password": "real-redis-password"}}
  }, {
    "enabled": "on", "path": "/fn",
    "serverless": {"enabled": "on",
      "workers": [{"name": "w", "command": ["node"], "env": {"API_KEY": "real-env-value"}}],
      "replay": [{"name": "hook", "enabled": "on", "url": "https://user:real-pass@replay.example.com/x",
        "headers": {"Authorization": "Bearer real-header"}}]}
  }]
}`

func hostBody(t *testing.T, domain string, config []byte) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"domain": domain, "config": json.RawMessage(config)})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func hostRequest(t *testing.T, r chi.Router, method, url, contentType string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func requireSecrets(t *testing.T, text string) {
	t.Helper()
	for _, secret := range []string{
		"real-jwt-secret-0123456789", "real-redis-password", "real-env-value",
		"real-pass", "Bearer real-header", "ada:hash-of-ada", "bob:hash-of-bob",
	} {
		if !strings.Contains(text, secret) {
			t.Errorf("%q was lost", secret)
		}
	}
	if strings.Contains(text, expect.RedactedText) || strings.Contains(text, "***") {
		t.Errorf("a placeholder was written:\n%s", text)
	}
}

func TestHostSave_AcceptsTCPOnlyHost(t *testing.T) {
	_, _, shared, cleanup := setupTestHost(t)
	defer cleanup()
	r := chi.NewRouter()
	HostHandler(shared, r)

	good := `{"domains":["db.example.com"],"proxies":[{"enabled":"on","name":"pg","listen":":15432","backends":[{"address":"127.0.0.1:5432"}]}]}`
	if w := hostRequest(t, r, http.MethodPost, "/discovery", "application/json", hostBody(t, "db.example.com", []byte(good))); w.Code != http.StatusOK {
		t.Fatalf("tcp host refused: %d %s", w.Code, w.Body)
	}
	shown := getHostJSON(t, r, "db.example.com")
	if code, body := previewJSON(t, r, "db.example.com", shown, true); code != http.StatusOK || !bytes.Contains(body, []byte(`"identical":true`)) {
		t.Fatalf("tcp host does not round-trip: %d %s", code, body)
	}
	bad := strings.Replace(good, `":15432"`, `"15432"`, 1)
	if w := hostRequest(t, r, http.MethodPost, "/discovery", "application/json", hostBody(t, "db.example.com", []byte(bad))); w.Code != http.StatusBadRequest {
		t.Fatalf("bad listen address accepted: %d %s", w.Code, w.Body)
	}
}

// A new host under a wildcard must not inherit the wildcard host's credentials.
func TestHostSave_DoesNotBorrowWildcardSecrets(t *testing.T) {
	_, _, shared, cleanup := setupTestHost(t)
	defer cleanup()
	r := chi.NewRouter()
	HostHandler(shared, r)

	wild := strings.Replace(secretHost, "secret.example.com", "*.example.com", 1)
	if w := hostRequest(t, r, http.MethodPost, "/discovery", "application/json", hostBody(t, "*.example.com", []byte(wild))); w.Code != http.StatusOK {
		t.Fatalf("create wildcard: %d %s", w.Code, w.Body)
	}
	fresh := strings.Replace(secretHost, "real-jwt-secret-0123456789", "***", 1)
	w := hostRequest(t, r, http.MethodPost, "/discovery", "application/json", hostBody(t, "secret.example.com", []byte(fresh)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("placeholder was filled from the wildcard host: %d %s", w.Code, w.Body)
	}
}

// Saving a host wrote "[REDACTED]" in place of every literal secret, so a JWT
// route accepted tokens signed with that word.
func TestHostSave_KeepsLiteralSecrets(t *testing.T) {
	_, hostsDir, shared, cleanup := setupTestHost(t)
	defer cleanup()
	r := chi.NewRouter()
	HostHandler(shared, r)
	onDisk := func() string {
		data, err := os.ReadFile(hostsDir.FilePath("secret.example.com.hcl"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	if w := hostRequest(t, r, http.MethodPost, "/discovery", "application/json", hostBody(t, "secret.example.com", []byte(secretHost))); w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	requireSecrets(t, onDisk())

	// What the admin reads hides all of them...
	shown := getHostJSON(t, r, "secret.example.com")
	for _, secret := range []string{"real-", "hash-of"} {
		if bytes.Contains(shown, []byte(secret)) {
			t.Fatalf("GET exposes %q:\n%s", secret, shown)
		}
	}
	// ...and writing that back, directly or through the preview text, keeps them.
	if w := hostRequest(t, r, http.MethodPut, "/discovery/secret.example.com", "application/json", hostBody(t, "secret.example.com", shown)); w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body)
	}
	requireSecrets(t, onDisk())

	code, text := previewJSON(t, r, "secret.example.com", shown, false)
	if code != http.StatusOK {
		t.Fatalf("preview: %d %s", code, text)
	}
	requireSecrets(t, string(text))
}

// A placeholder that matches no stored secret must be refused, never stored.
func TestHostSave_RefusesPlaceholders(t *testing.T) {
	_, _, shared, cleanup := setupTestHost(t)
	defer cleanup()
	r := chi.NewRouter()
	HostHandler(shared, r)

	for _, placeholder := range []string{expect.RedactedText, "***"} {
		config := strings.Replace(secretHost, "real-jwt-secret-0123456789", placeholder, 1)
		w := hostRequest(t, r, http.MethodPost, "/discovery", "application/json", hostBody(t, "secret.example.com", []byte(config)))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "jwt_auth.secret") {
			t.Errorf("JSON with %s: %d %s", placeholder, w.Code, w.Body)
		}
		hcl := `domains = ["secret.example.com"]
route "/" {
  backend {
    server { address = "http://127.0.0.1:8080" }
  }
  jwt_auth {
    enabled = "on"
    secret  = "` + placeholder + `"
  }
}
`
		w = hostRequest(t, r, http.MethodPost, "/discovery", "application/hcl", []byte(hcl))
		if w.Code != http.StatusBadRequest {
			t.Errorf("HCL with %s: %d %s", placeholder, w.Code, w.Body)
		}
	}
}
