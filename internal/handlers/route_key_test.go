package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/hub/resource"
)

// Hosts that differ only in settings must not serve each other's, and an edited
// setting must apply to the manager built by the next reload even though both
// managers share one handler cache.
func TestManager_HandlersFollowTheirOwnHostConfig(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	host := func(domain, header string) *alaye.Host {
		return &alaye.Host{
			Domains: []string{domain},
			Routes: []alaye.Route{{
				Enabled:  expect.Active,
				Path:     "/",
				Backends: alaye.Backend{Enabled: expect.Active, Servers: []alaye.Server{{Address: expect.Address(backend.URL)}}},
				Headers: alaye.Headers{Enabled: expect.Active, Response: alaye.Header{
					Enabled: expect.Active, Set: map[string]string{"X-Ver": header},
				}},
			}},
		}
	}

	shared := resource.New()
	manager := func(shop, blog string) *Manager {
		cfg := testManagerConfig(t)
		cfg.Resource = shared
		cfg.HostManager = testHostManagerWithHosts(t, map[string]*alaye.Host{
			"shop": host("shop.test", shop), "blog": host("blog.test", blog),
		})
		m, err := NewManager(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	expectHeader := func(m *Manager, domain, want string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://"+domain+"/", nil)
		rec := httptest.NewRecorder()
		m.handleRequest(rec, req)
		if got := rec.Header().Get("X-Ver"); got != want {
			t.Errorf("%s: X-Ver = %q, want %q (status %d)", domain, got, want, rec.Code)
		}
	}

	first := manager("one", "blog")
	expectHeader(first, "shop.test", "one")
	expectHeader(first, "blog.test", "blog")

	second := manager("two", "blog")
	expectHeader(second, "shop.test", "two")
	expectHeader(second, "blog.test", "blog")

	shop := func(m *Manager) string {
		h := m.cfg.HostManager.Get("blog.test")
		return m.RouteKey(&h.Routes[0], h)
	}
	if shop(first) != shop(second) {
		t.Error("an unchanged route was given a new key, so reload would reset its state")
	}
}
