package alaye

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
)

func TestRedactGlobalHidesKeeperPassphraseFile(t *testing.T) {
	g := &Global{}
	g.Security.Keeper.PassphraseFile = "/etc/agbero/keeper.passphrase"

	r := RedactGlobal(g)
	if r.Security.Keeper.PassphraseFile != def.RedactedValue {
		t.Fatalf("passphrase_file = %q, want %q", r.Security.Keeper.PassphraseFile, def.RedactedValue)
	}
	if g.Security.Keeper.PassphraseFile != "/etc/agbero/keeper.passphrase" {
		t.Fatal("RedactGlobal mutated the input")
	}
}

func TestRedactHostCoversCacheReplayAndWorkers(t *testing.T) {
	h := &Host{
		Routes: []Route{{
			Path: "/",
			Cache: Cache{
				Redis: &RedisCache{Password: "cache-secret"},
			},
			Serverless: Serverless{
				Replay: []Replay{{
					URL:     "https://replay-user:replay-pass@replay.example.com/hook",
					Headers: map[string]string{"Authorization": "Bearer replay-header-secret"},
				}},
				Workers: []Work{{
					Cache: Cache{Redis: &RedisCache{Password: "worker-cache-secret"}},
				}},
			},
		}},
	}

	body, err := json.Marshal(RedactHost(h))
	if err != nil {
		t.Fatalf("marshal redacted host: %v", err)
	}
	for _, secret := range []string{"cache-secret", "replay-pass", "replay-header-secret", "worker-cache-secret"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("redacted host still contains %q: %s", secret, body)
		}
	}

	if h.Routes[0].Cache.Redis.Password != "cache-secret" {
		t.Fatal("RedactHost mutated the live cache password")
	}
	if h.Routes[0].Serverless.Replay[0].Headers["Authorization"] != "Bearer replay-header-secret" {
		t.Fatal("RedactHost mutated the live replay header")
	}
	if h.Routes[0].Serverless.Workers[0].Cache.Redis.Password != "worker-cache-secret" {
		t.Fatal("RedactHost mutated the live worker cache password")
	}
}

// Mounts must survive redaction or the route manager cannot show them.
func TestRedactHostPreservesMounts(t *testing.T) {
	h := &Host{Routes: []Route{{
		Path: "/",
		Web: Web{
			Root: "/var/www/wo",
			Mounts: []WebMount{{
				Path: "/taott",
				Git: Git{
					Enabled: expect.Active,
					ID:      "taott-ui",
					Secret:  "webhook-secret",
					Auth:    GitAuth{Password: "git-pass"},
				},
			}},
		},
	}}}

	r := RedactHost(h)
	if len(r.Routes) != 1 || len(r.Routes[0].Web.Mounts) != 1 {
		t.Fatalf("mounts were dropped: %#v", r.Routes)
	}
	m := r.Routes[0].Web.Mounts[0]
	if m.Path != "/taott" || m.Git.ID != "taott-ui" {
		t.Fatalf("mount identity changed: %#v", m)
	}
	if m.Git.Secret != def.RedactedValue || m.Git.Auth.Password != def.RedactedValue {
		t.Fatal("mount git secrets were not redacted")
	}
	if h.Routes[0].Web.Mounts[0].Git.Secret != "webhook-secret" {
		t.Fatal("RedactHost mutated the input")
	}
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"mounts"`) {
		t.Fatal("redacted host JSON is missing mounts")
	}
}

// A host with no forward_auth must come back with an empty url, not "***".
func TestRedactRouteDoesNotInventForwardAuthURL(t *testing.T) {
	h := &Host{Routes: []Route{{Path: "/"}}}
	r := RedactHost(h)
	if got := r.Routes[0].ForwardAuth.URL; got != "" {
		t.Fatalf("forward_auth.url = %q for a host without forward auth, want empty", got)
	}
	if !r.Routes[0].ForwardAuth.IsZero() {
		t.Fatal("redaction made the empty forward_auth block non-zero")
	}

	// A real forward_auth block still hides its target.
	live := &Host{Routes: []Route{{
		Path:        "/",
		ForwardAuth: ForwardAuth{Enabled: expect.Active, URL: "http://auth.internal:9000"},
	}}}
	red := RedactHost(live)
	if red.Routes[0].ForwardAuth.URL != def.RedactedValue {
		t.Fatalf("forward_auth.url = %q, want %q", red.Routes[0].ForwardAuth.URL, def.RedactedValue)
	}
	if live.Routes[0].ForwardAuth.URL != "http://auth.internal:9000" {
		t.Fatal("RedactHost mutated the live forward_auth url")
	}
}
