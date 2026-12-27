package discovery

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/olekukonko/ll"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/hub/cluster"
)

const (
	clusterTestNodes = 3
	// memberlist exchanges its full state every 30 seconds; a change has to arrive
	// well before that.
	clusterTestWait = 8 * time.Second
)

type clusterTestNode struct {
	dir     expect.Folder
	host    *Host
	cluster *cluster.Manager
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(clusterTestWait); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func onAllNodes(nodes []clusterTestNode, ok func(clusterTestNode) bool) func() bool {
	return func() bool {
		for _, n := range nodes {
			if !ok(n) {
				return false
			}
		}
		return true
	}
}

func startTestCluster(t *testing.T) []clusterTestNode {
	t.Helper()
	logger := ll.New("test").Disable()
	seed := zulu.PortFree()
	nodes := make([]clusterTestNode, clusterTestNodes)
	for i := range nodes {
		n := &nodes[i]
		n.dir = expect.NewFolder(t.TempDir())
		n.host = NewHost(n.dir, WithLogger(logger))
		cfg := cluster.Config{Name: fmt.Sprintf("node%d", i), BindAddr: "127.0.0.1", BindPort: seed, HostsDir: n.dir,
			Secret: []byte("0123456789abcdef0123456789abcdef")}
		if i > 0 {
			cfg.BindPort = zulu.PortFree()
			cfg.Seeds = []string{fmt.Sprintf("127.0.0.1:%d", seed)}
		}
		var err error
		if n.cluster, err = cluster.NewManager(cfg, n.host, logger); err != nil {
			t.Fatal(err)
		}
		n.host.SetClusterManager(n.cluster)
		if err := n.host.Watch(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.cluster.Shutdown(); _ = n.host.Close() })
	}
	eventually(t, "nodes find each other", func() bool {
		for _, n := range nodes {
			if len(n.cluster.Members()) != clusterTestNodes {
				return false
			}
		}
		return true
	})
	return nodes
}

// Host files were documented to be copied to all nodes, but nothing sent them.
func TestCluster_HostFilesFollowChanges(t *testing.T) {
	nodes := startTestCluster(t)
	const name = "site.example.com"
	write := func(n clusterTestNode, port int) {
		text := fmt.Sprintf("domains = [%q]\nroute \"/\" {\n  backend {\n    server { address = \"http://127.0.0.1:%d\" }\n  }\n}\n", name, port)
		// Save the way many editors do: move the old file away, then write a new one.
		path := n.dir.FilePath(name + ".hcl")
		_ = os.Rename(path, path+"~")
		if err := os.WriteFile(path, []byte(text), expect.FilePerm); err != nil {
			t.Fatal(err)
		}
	}
	serves := func(port int) func() bool {
		return onAllNodes(nodes, func(n clusterTestNode) bool {
			h := n.host.Get(name)
			return h != nil && strings.HasSuffix(h.Routes[0].Backends.Servers[0].Address.String(), fmt.Sprint(port))
		})
	}

	write(nodes[0], 1001)
	eventually(t, "new host on all nodes", serves(1001))
	write(nodes[1], 1002)
	eventually(t, "edit made on another node", serves(1002))
	// No node may send the old version back or take the rename for a deletion.
	time.Sleep(2 * time.Second)
	if !serves(1002)() {
		t.Fatal("the edit did not last")
	}

	if err := os.Remove(nodes[2].dir.FilePath(name + ".hcl")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "host deleted on all nodes", onAllNodes(nodes, func(n clusterTestNode) bool { return n.host.Get(name) == nil }))
}

// A route is larger than a UDP packet. It stayed in the send queue forever and
// reached the peers only with the next full state exchange.
func TestCluster_LargeRouteArrivesSoon(t *testing.T) {
	nodes := startTestCluster(t)
	headers := map[string]string{}
	for i := range 50 {
		headers[fmt.Sprintf("X-Header-%d", i)] = strings.Repeat("v", 60)
	}
	add := func(domain string, ttl time.Duration) {
		value, err := EncodeClusterRoute(alaye.Route{Path: "/", Enabled: expect.Active,
			Backends: alaye.Backend{Servers: alaye.NewServers("http://127.0.0.1:1")},
			Headers:  alaye.Headers{Enabled: expect.Active, Request: alaye.Header{Enabled: expect.Active, Set: headers}},
		}, ttl)
		if err != nil {
			t.Fatal(err)
		}
		nodes[0].cluster.BroadcastRoute(ClusterRoutePrefix+domain+"|/", value)
	}
	has := func(domain string, want bool) func() bool {
		return onAllNodes(nodes, func(n clusterTestNode) bool { return n.host.RouteExists(domain, "/") == want })
	}

	add("big.example.com", 0)
	eventually(t, "route on all nodes", has("big.example.com", true))
	nodes[2].cluster.Delete(ClusterRoutePrefix + "big.example.com|/")
	eventually(t, "route deleted on all nodes", has("big.example.com", false))

	add("short.example.com", 3*time.Second)
	eventually(t, "short-lived route on all nodes", has("short.example.com", true))
	eventually(t, "short-lived route expired on all nodes", has("short.example.com", false))
}
