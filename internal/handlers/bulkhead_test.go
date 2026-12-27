package handlers

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/hub/resource"
	"github.com/agberohq/agbero/internal/pkg/gate"
)

// The request budget was shared by every host with the same route path: fifty open
// streams on one host stopped all the others.
func TestManager_BusyHostDoesNotBlockOthers(t *testing.T) {
	const budget = 2
	release := make(chan struct{})
	arrived := make(chan struct{}, 8)
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	}))
	defer slow.Close()
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer fast.Close()

	host := func(domain, backend string) *alaye.Host {
		return &alaye.Host{Domains: []string{domain}, Routes: []alaye.Route{{
			Enabled:  expect.Active,
			Path:     "/",
			Backends: alaye.Backend{Enabled: expect.Active, Servers: []alaye.Server{{Address: expect.Address(backend)}}},
		}}}
	}
	cfg := testManagerConfig(t)
	cfg.Resource = resource.New(resource.WithBulkhead(gate.NewGroup(budget, 20*time.Millisecond)))
	cfg.HostManager = testHostManagerWithHosts(t, map[string]*alaye.Host{
		"slow": host("slow.test", slow.URL), "fast": host("fast.test", fast.URL),
	})
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	get := func(domain, accept string) int {
		req := httptest.NewRequest(http.MethodGet, "http://"+domain+"/", nil)
		req.Header.Set("Accept", accept)
		rec := httptest.NewRecorder()
		m.handleRequest(rec, req)
		return rec.Code
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(release)
	open := func(accept string) {
		wg.Go(func() { get("slow.test", accept) })
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Errorf("request with Accept %q did not reach the backend", accept)
		}
	}
	// Event streams do not use the budget; plain requests do.
	for range budget + 1 {
		open("text/event-stream")
	}
	for range budget {
		open("*/*")
	}
	if code := get("slow.test", "*/*"); code != http.StatusServiceUnavailable {
		t.Errorf("request over the budget: status %d, want 503", code)
	}
	if code := get("fast.test", "*/*"); code != http.StatusOK {
		t.Errorf("another host with the same path: status %d, want 200", code)
	}
}
