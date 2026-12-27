package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// getHostJSON returns the redacted host config exactly as the admin receives it.
func getHostJSON(t *testing.T, r chi.Router, domain string) json.RawMessage {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/discovery/"+domain, nil)
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET host: status %d, body %s", w.Code, w.Body.String())
	}
	return json.RawMessage(append([]byte(nil), w.Body.Bytes()...))
}

// previewJSON posts a decoded host config to /discovery/preview, optionally with
// ?compare=1, and returns the status code and body.
func previewJSON(t *testing.T, r chi.Router, domain string, cfg json.RawMessage, compare bool) (int, []byte) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"domain": domain, "config": cfg})
	if err != nil {
		t.Fatal(err)
	}
	url := "/discovery/preview"
	if compare {
		url += "?compare=1"
	}
	req := httptest.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code, w.Body.Bytes()
}

// A host that really uses forward_auth comes back from GET with its url hidden,
// so preview must restore it from the live config instead of rejecting "***".
func TestPreview_RestoresRedactedForwardAuthURL(t *testing.T) {
	_, hostsDir, shared, cleanup := setupTestHost(t)
	defer cleanup()

	if err := hostsDir.Put("auth.example.com.hcl", []byte(`domains = ["auth.example.com"]
route "/" {
  backend {
    server { address = "http://127.0.0.1:8080" }
  }
  forward_auth {
    enabled       = "on"
    url           = "http://127.0.0.1:9000/verify"
    on_failure    = "deny"
    allow_private = true
  }
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := shared.Discovery.ReloadFull(); err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	HostHandler(shared, r)

	hostJSON := getHostJSON(t, r, "auth.example.com")
	if !bytes.Contains(hostJSON, []byte(`"url":"***"`)) {
		t.Fatalf("expected the forward_auth url to be redacted:\n%s", hostJSON)
	}

	code, body := previewJSON(t, r, "auth.example.com", hostJSON, true)
	if code != http.StatusOK {
		t.Fatalf("preview status %d: %s", code, body)
	}
	var result struct {
		Identical bool     `json:"identical"`
		Diff      []string `json:"diff"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode compare response: %v (%s)", err, body)
	}
	if !result.Identical {
		t.Fatalf("forward_auth host did not round-trip: diff=%v", result.Diff)
	}
}

// A host with only a realm in basic_auth and no forward_auth must survive the
// read → preview round trip.
func TestPreview_RoundTripsHostWithoutForwardAuth(t *testing.T) {
	_, hostsDir, shared, cleanup := setupTestHost(t)
	defer cleanup()

	if err := hostsDir.Put("ojugo.localhost.hcl", []byte(`domains = ["ojugo.localhost"]
route "/" {
  backend {
    server { address = "http://localhost:4030" }
  }
  basic_auth {
    realm = "Restricted"
  }
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := shared.Discovery.ReloadFull(); err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	HostHandler(shared, r)

	hostJSON := getHostJSON(t, r, "ojugo.localhost")
	if bytes.Contains(hostJSON, []byte(`"forward_auth":{"enabled":"unknown","name":"","url":"***"`)) {
		t.Fatalf("redacted host invented a forward_auth url:\n%s", hostJSON)
	}

	code, body := previewJSON(t, r, "ojugo.localhost", hostJSON, true)
	if code != http.StatusOK {
		t.Fatalf("preview status %d: %s", code, body)
	}
	var result struct {
		Identical bool     `json:"identical"`
		Diff      []string `json:"diff"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode compare response: %v (%s)", err, body)
	}
	if !result.Identical {
		t.Fatalf("host did not round-trip: diff=%v", result.Diff)
	}
}

// The forward_auth error must not be reported under the basic_auth prefix.
func TestRouteValidation_ForwardAuthErrorIsLabelledCorrectly(t *testing.T) {
	_, _, shared, cleanup := setupTestHost(t)
	defer cleanup()

	payload := []byte(`{
		"domain": "bad.example.com",
		"config": {
			"domains": ["bad.example.com"],
			"routes": [{
				"path": "/",
				"backends": {"servers": [{"address": "http://127.0.0.1:8080"}]},
				"forward_auth": {"enabled": "on", "url": "auth.internal:9000", "on_failure": "deny", "timeout": "5s"}
			}]
		}
	}`)
	req2 := httptest.NewRequest(http.MethodPost, "/discovery/preview", bytes.NewReader(payload))
	req2.Header.Set("Content-Type", "application/json")
	r := chi.NewRouter()
	HostHandler(shared, r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req2)

	body, _ := io.ReadAll(w.Result().Body)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d: %s", w.Code, body)
	}
	if !strings.Contains(string(body), "forward_auth: url must start with http://") {
		t.Fatalf("missing forward_auth error: %s", body)
	}
	if strings.Contains(string(body), "basic_auth: forward_auth") {
		t.Fatalf("forward_auth error is mislabelled as basic_auth: %s", body)
	}
}
