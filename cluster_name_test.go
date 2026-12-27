package agbero

import (
	"testing"

	"github.com/agberohq/agbero/internal/core/alaye"
)

// The default admin address is a loopback address. Used as the node name it was
// the same on every machine, so nodes refused each other as duplicates.
func TestClusterNodeName_IsNotALocalAddress(t *testing.T) {
	name := func(address string) string {
		return clusterNodeName(&alaye.Global{Admin: alaye.Admin{Address: address}, Gossip: alaye.Gossip{Port: 7946}})
	}
	for _, address := range []string{"", ":9090", "127.0.0.1:9090", "localhost:9090", "0.0.0.0:9090", "[::1]:9090"} {
		if got := name(address); got != "" {
			t.Errorf("admin address %q gives node name %q, want none", address, got)
		}
	}
	if got := name("10.0.0.5:9090"); got != "10.0.0.5:9090" {
		t.Errorf("node name = %q, want the admin address", got)
	}
}
