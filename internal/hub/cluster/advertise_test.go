package cluster

import (
	"testing"

	"github.com/agberohq/agbero/internal/core/zulu"
)

// Peers connect to the address a node advertises, so it must be a real one.
func TestManager_AdvertisesReachableAddress(t *testing.T) {
	m, err := NewManager(Config{Name: "node", BindPort: zulu.PortFree()}, NewMockHandler(), testLoogerCluster)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown()
	if addr := m.list.LocalNode().Addr; addr.IsUnspecified() {
		t.Errorf("node advertises %s", addr)
	}
}
