package discovery

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/agberohq/agbero/internal/core/expect"
)

// Keep the relay SPA example in docs/hosts.d loadable: it documents the
// local_path rule, so a schema change must not silently invalidate it.
func TestDocsRelaySPAExampleLoads(t *testing.T) {
	src := filepath.Join("..", "..", "..", "docs", "hosts.d", "relay-spa.hcl")
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read example: %v", err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "relay-spa.hcl"), data, 0o600); err != nil {
		t.Fatalf("write example: %v", err)
	}

	hm := NewHost(expect.NewFolder(dir), WithLogger(testLogger))
	if err := hm.loadInternal(); err != nil {
		t.Fatalf("relay-spa.hcl failed to load: %v", err)
	}
	hosts, err := hm.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(hosts) == 0 {
		t.Fatal("relay-spa.hcl produced no hosts")
	}
}
