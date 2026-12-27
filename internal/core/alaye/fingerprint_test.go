package alaye

import (
	"regexp"
	"testing"

	"github.com/agberohq/agbero/internal/core/expect"
)

func baseRoute() Route {
	return Route{
		Path:     "/",
		Backends: Backend{Enabled: expect.Active, Servers: []Server{{Address: "http://127.0.0.1:7001", Weight: 1}}},
		JWTAuth:  JWTAuth{Enabled: expect.Active, Secret: "s3cret", Issuer: "old"},
		OAuth:    OAuth{Enabled: expect.Active, Provider: "google", ClientID: "id", EmailDomains: []string{"a.com"}},
		Headers: Headers{Enabled: expect.Active, Response: Header{
			Enabled: expect.Active, Set: map[string]string{"X-A": "1", "X-B": "2", "X-C": "3"},
		}},
	}
}

func TestHostRouteKey_ChangesWithEverySetting(t *testing.T) {
	for name, change := range map[string]func(*Route){
		"header value":        func(r *Route) { r.Headers.Response.Set["X-A"] = "changed" },
		"jwt issuer":          func(r *Route) { r.JWTAuth.Issuer = "new" },
		"jwt audience":        func(r *Route) { r.JWTAuth.Audience = "new" },
		"jwt secret":          func(r *Route) { r.JWTAuth.Secret = "rotated" },
		"oauth email domains": func(r *Route) { r.OAuth.EmailDomains = []string{"b.com"} },
		"cors credentials":    func(r *Route) { r.CORS.AllowCredentials = true },
		"ssrf enforcement":    func(r *Route) { r.EnforceBackendSSRF = true },
	} {
		t.Run(name, func(t *testing.T) {
			before, after := baseRoute(), baseRoute()
			change(&after)
			if HostRouteKey("a.com", nil, &before) == HostRouteKey("a.com", nil, &after) {
				t.Fatal("key did not change, so a reload would keep serving the old handler")
			}
		})
	}
}

func TestHostRouteKey_FollowsRotatedSecret(t *testing.T) {
	r := baseRoute()
	r.JWTAuth.Secret = "env.AGBERO_TEST_JWT"
	t.Setenv("AGBERO_TEST_JWT", "one")
	before := HostRouteKey("a.com", nil, &r)
	t.Setenv("AGBERO_TEST_JWT", "two")
	if HostRouteKey("a.com", nil, &r) == before {
		t.Fatal("a rotated secret did not change the key")
	}
}

func TestHostRouteKey_NeverSharedBetweenHosts(t *testing.T) {
	a, b := baseRoute(), baseRoute()
	if HostRouteKey("a.com", &Host{}, &a) == HostRouteKey("b.com", &Host{}, &b) {
		t.Fatal("two hosts with the same route config share a handler key")
	}
}

// The key must be stable, or every reload would rebuild every route and reset
// its health state, sessions and workers.
func TestHostRouteKey_StableForSameConfig(t *testing.T) {
	want := baseRoute()
	key := HostRouteKey("a.com", nil, &want)
	for range 50 {
		again := baseRoute()
		again.HandlerKey = "stamped"
		if got := HostRouteKey("a.com", nil, &again); got != key {
			t.Fatalf("key changed for identical config: %s != %s", got, key)
		}
	}

	plain := Route{Path: "/", Rewrites: []Rewrite{{Pattern: "^/a", Target: "/b"}}}
	compiled := Route{Path: "/", Rewrites: []Rewrite{{Pattern: "^/a", Target: "/b", Regex: regexp.MustCompile("^/a")}}}
	if plain.Key() != compiled.Key() {
		t.Fatal("compiling a rewrite pattern changed the key")
	}
}
