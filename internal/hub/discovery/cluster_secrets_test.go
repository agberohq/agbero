package discovery

import (
	"testing"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
)

// The JSON form of a route hides its secrets, so other nodes received a JWT route
// whose signing key was the literal text "[REDACTED]".
func TestClusterRoute_CarriesSecrets(t *testing.T) {
	route := alaye.Route{
		Enabled:  expect.Active,
		Path:     "/",
		Backends: alaye.Backend{Servers: []alaye.Server{{Address: "http://127.0.0.1:8080"}}},
		JWTAuth:  alaye.JWTAuth{Enabled: expect.Active, Secret: "real-secret"},
		Rewrites: []alaye.Rewrite{{Pattern: "^/old/(.*)$", Target: "/new/$1"}},
	}
	value, err := EncodeClusterRoute(route, 0)
	if err != nil {
		t.Fatal(err)
	}

	hm := NewHost(expect.NewFolder(t.TempDir()))
	defer hm.Close()
	hm.handleRouteUpdate(ClusterRoutePrefix+"app.example.com|/", "app.example.com|/", value)

	got, ok := hm.clusterRoutes["app.example.com|/"]
	if !ok {
		t.Fatal("route was not added")
	}
	if got.JWTAuth.Secret != "real-secret" {
		t.Errorf("jwt secret = %q, want the real one", string(got.JWTAuth.Secret))
	}
	if got.Rewrites[0].Regex == nil {
		t.Error("rewrite pattern was not compiled")
	}

	// A node running an older version sends the placeholder.
	route.JWTAuth.Secret = expect.RedactedText
	value, _ = EncodeClusterRoute(route, 0)
	hm.handleRouteUpdate(ClusterRoutePrefix+"old.example.com|/", "old.example.com|/", value)
	if _, ok := hm.clusterRoutes["old.example.com|/"]; ok {
		t.Error("a route with a placeholder as its signing key was accepted")
	}
}
