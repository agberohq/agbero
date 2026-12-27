package discovery

import (
	"fmt"
	"testing"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
)

// A directory scan that started before a host was saved replaced the host map
// afterwards, so the new host stopped being served until the next reload. A
// deleted host came back the same way.
func TestReload_KeepsEditsMadeDuringScan(t *testing.T) {
	hm := NewHost(expect.NewFolder(t.TempDir()))
	defer hm.Close()
	host := func(domain string) *alaye.Host {
		return &alaye.Host{Domains: []string{domain}, Routes: []alaye.Route{{
			Path:     "/",
			Backends: alaye.Backend{Servers: []alaye.Server{{Address: "http://127.0.0.1:8080"}}},
		}}}
	}
	save := func(domain string) {
		cfg := host(domain)
		if err := hm.Create(domain, cfg); err != nil {
			t.Fatal(err)
		}
		hm.Set(domain, cfg)
	}
	// Enough files for a scan to take a while.
	for i := range 40 {
		save(fmt.Sprintf("base%d.example.com", i))
	}

	for i := range 60 {
		domain := fmt.Sprintf("edit%d.example.com", i)
		reload := func() <-chan error {
			done := make(chan error, 1)
			go func() { done <- hm.ReloadFull() }()
			return done
		}

		done := reload()
		save(domain)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if hm.Get(domain) == nil {
			t.Fatalf("round %d: the host saved during a reload is gone", i)
		}

		done = reload()
		if err := hm.DeleteFile(domain); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if hm.Get(domain) != nil {
			t.Fatalf("round %d: the host deleted during a reload is back", i)
		}
	}
}
