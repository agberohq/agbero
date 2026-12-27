package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
)

const shopHCL = `# do not remove www
domains = ["shop.test", "www.shop.test"]
route "/" {
  backend {
    server { address = "http://127.0.0.1:8080" }
  }
}
`

// assertShopIntact checks both what is served now and what a restart would load.
func assertShopIntact(t *testing.T, shared *Shared, files []string) {
	t.Helper()
	if !slices.Equal(files, []string{"shop.hcl"}) {
		t.Fatalf("hosts directory = %v, want only shop.hcl", files)
	}
	for _, stage := range []string{"in memory", "from disk"} {
		for _, d := range []string{"shop.test", "www.shop.test"} {
			if shared.Discovery.Get(d) == nil {
				t.Fatalf("%s: %s is no longer served", stage, d)
			}
		}
		if err := shared.Discovery.ReloadFull(); err != nil {
			t.Fatal(err)
		}
	}
}

func send(r chi.Router, method, url, contentType string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func setupShop(t *testing.T) (chi.Router, *Shared, func() []string) {
	t.Helper()
	_, hostsDir, shared, cleanup := setupTestHost(t)
	t.Cleanup(cleanup)
	if err := hostsDir.Put("shop.hcl", []byte(shopHCL), expect.FilePerm); err != nil {
		t.Fatal(err)
	}
	if err := shared.Discovery.ReloadFull(); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	HostHandler(shared, r)
	return r, shared, func() []string {
		entries, err := os.ReadDir(hostsDir.Path())
		if err != nil {
			t.Fatal(err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}
}

// The safety check behind "Edit in form" must notice a lost domain.
func TestHostCompare_ReportsDroppedDomain(t *testing.T) {
	r, _, _ := setupShop(t)
	var cfg alaye.Host
	if err := json.Unmarshal(getHostJSON(t, r, "shop.test"), &cfg); err != nil {
		t.Fatal(err)
	}
	identical := func() bool {
		raw, _ := json.Marshal(cfg)
		code, body := previewJSON(t, r, "shop.test", raw, true)
		var res struct {
			Identical bool `json:"identical"`
		}
		if err := json.Unmarshal(body, &res); err != nil || code != http.StatusOK {
			t.Fatalf("compare %d: %s", code, body)
		}
		return res.Identical
	}
	if !identical() {
		t.Error("an untouched host is reported as different")
	}
	cfg.Domains = []string{"shop.test"}
	if identical() {
		t.Error("dropping www.shop.test is reported as identical")
	}
}

func TestHostCreate_DoesNotDuplicateOrHijackDomain(t *testing.T) {
	r, shared, files := setupShop(t)
	w := send(r, http.MethodPost, "/discovery", "application/json", validBackendPayload("www.shop.test", "http://127.0.0.1:9"))
	if w.Code != http.StatusConflict {
		t.Fatalf("creating a host for another host's domain: got %d %s", w.Code, w.Body)
	}
	assertShopIntact(t, shared, files())

	w = send(r, http.MethodPost, "/discovery", "application/json", validBackendPayload("shop.test", "http://127.0.0.1:9"))
	if w.Code != http.StatusOK {
		t.Fatalf("overwrite: %d %s", w.Code, w.Body)
	}
	if got := files(); !slices.Equal(got, []string{"shop.hcl"}) {
		t.Fatalf("overwrite left a second definition: %v", got)
	}
}

func TestHostEdit_JSONKeepsEveryDomain(t *testing.T) {
	for name, edit := range map[string]func(*alaye.Host){
		"as read":        func(*alaye.Host) {},
		"no domains":     func(h *alaye.Host) { h.Domains = nil },
		"no source file": func(h *alaye.Host) { h.SourceFile = "" },
		"other file":     func(h *alaye.Host) { h.SourceFile = "elsewhere.hcl" },
	} {
		t.Run(name, func(t *testing.T) {
			r, shared, files := setupShop(t)
			var cfg alaye.Host
			if err := json.Unmarshal(getHostJSON(t, r, "shop.test"), &cfg); err != nil {
				t.Fatal(err)
			}
			if len(cfg.Domains) != 2 {
				t.Fatalf("GET hides domains: %v", cfg.Domains)
			}
			edit(&cfg)
			body, _ := json.Marshal(map[string]any{"config": cfg})
			if w := send(r, http.MethodPut, "/discovery/shop.test", "application/json", body); w.Code != http.StatusOK {
				t.Fatalf("PUT %d: %s", w.Code, w.Body)
			}
			assertShopIntact(t, shared, files())
		})
	}
}

// The form saves the HCL that preview rendered.
func TestHostEdit_PreviewedHCLKeepsEveryDomain(t *testing.T) {
	r, shared, files := setupShop(t)
	code, hcl := previewJSON(t, r, "shop.test", getHostJSON(t, r, "shop.test"), false)
	if code != http.StatusOK || !strings.Contains(string(hcl), "www.shop.test") {
		t.Fatalf("preview %d dropped a domain:\n%s", code, hcl)
	}
	if w := send(r, http.MethodPut, "/discovery/shop.test", "text/plain", hcl); w.Code != http.StatusOK {
		t.Fatalf("PUT %d: %s", w.Code, w.Body)
	}
	assertShopIntact(t, shared, files())
}
