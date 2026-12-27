package firewall

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/olekukonko/ll"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/woos"
	"github.com/agberohq/agbero/internal/core/zulu"
)

func statusFor(t *testing.T, h http.Handler, remote, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestBan_ExpiredExactBanDoesNotHideRange(t *testing.T) {
	e := createTestEngine(t, &alaye.Firewall{Status: expect.Active})
	defer e.Close()
	_ = e.Block("198.51.100.7", "short", time.Nanosecond)
	_ = e.Block("198.51.100.0/24", "range", time.Hour)
	time.Sleep(time.Millisecond)
	if rec := statusFor(t, e.Handler(mockHandler, nil), "198.51.100.7:1", "/"); rec.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403 from the range ban", rec.Code)
	}
}

func TestBan_IsNotExtendedByBlockedRequests(t *testing.T) {
	e := createTestEngine(t, &alaye.Firewall{Status: expect.Active})
	defer e.Close()
	_ = e.Block("203.0.113.8", "abuse", time.Hour)
	before, _ := e.List()
	for range 3 {
		statusFor(t, e.Handler(mockHandler, nil), "203.0.113.8:1", "/")
	}
	after, _ := e.List()
	if len(after) != 1 || !after[0].ExpiresAt.Equal(before[0].ExpiresAt) || after[0].Reason != "abuse" {
		t.Fatalf("blocked requests rewrote the ban: before %+v, after %+v", before, after)
	}
}

func TestBanLifetime(t *testing.T) {
	defaults := alaye.FirewallDefaults{
		Dynamic: alaye.FirewallDefaultAction{Duration: expect.Lifetime(time.Hour)},
		Static:  alaye.FirewallDefaultAction{Duration: expect.Forever()},
	}
	tests := []struct {
		name     string
		defaults alaye.FirewallDefaults
		rule     alaye.Rule
		want     time.Duration // 0 = never expires
	}{
		{"nothing configured", alaye.FirewallDefaults{}, alaye.Rule{Type: "static"}, 24 * time.Hour},
		{"static default", defaults, alaye.Rule{Type: "static"}, 0},
		{"dynamic default", defaults, alaye.Rule{Type: "dynamic"}, time.Hour},
		{"rule wins", defaults, alaye.Rule{Type: "static", Duration: expect.Lifetime(time.Minute)}, time.Minute},
		{"permanent rule", alaye.FirewallDefaults{}, alaye.Rule{Type: "static", Duration: expect.Forever()}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.rule.Name = "scan"
			tt.rule.Match = alaye.Match{Enabled: expect.Active, Path: []string{"/scan"}}
			e := createTestEngine(t, &alaye.Firewall{Status: expect.Active, Defaults: tt.defaults, Rules: []alaye.Rule{tt.rule}})
			defer e.Close()
			h := e.Handler(mockHandler, nil)
			statusFor(t, h, "203.0.113.9:1", "/scan")
			if rec := statusFor(t, h, "203.0.113.9:1", "/"); rec.Code != http.StatusForbidden {
				t.Fatalf("client is not banned: %d", rec.Code)
			}
			bans, _ := e.List()
			if len(bans) != 1 {
				t.Fatalf("bans = %+v", bans)
			}
			if tt.want == 0 {
				if !bans[0].ExpiresAt.IsZero() {
					t.Errorf("ban expires at %v, want never", bans[0].ExpiresAt)
				}
			} else if got := bans[0].ExpiresAt.Sub(bans[0].CreatedAt); got != tt.want {
				t.Errorf("ban lasts %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBlock_PermanentBanHolds(t *testing.T) {
	e := createTestEngine(t, &alaye.Firewall{Status: expect.Active})
	defer e.Close()
	if err := e.Block("203.0.113.7", "abuse", 0); err != nil {
		t.Fatal(err)
	}
	if rec := statusFor(t, e.Handler(mockHandler, nil), "203.0.113.7:1", "/"); rec.Code != http.StatusForbidden {
		t.Fatalf("permanently banned client got %d", rec.Code)
	}
	rules, _ := e.List()
	if len(rules) != 1 || !rules[0].ExpiresAt.IsZero() {
		t.Fatalf("permanent ban is not listed as such: %+v", rules)
	}
}

func TestBlock_RangeIsEnforcedAndRemovable(t *testing.T) {
	dir := t.TempDir()
	cfg := &alaye.Firewall{Status: expect.Active}
	woos.D.Firewall(cfg)
	open := func() *Engine {
		e, err := New(Config{Firewall: cfg, DataDir: expect.NewFolder(dir), Logger: ll.New("test").Disable(), IPMgr: zulu.IP})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	check := func(e *Engine, stage string, want map[string]int) {
		t.Helper()
		h := e.Handler(mockHandler, nil)
		for remote, code := range want {
			if rec := statusFor(t, h, remote, "/"); rec.Code != code {
				t.Errorf("%s: %s got %d, want %d", stage, remote, rec.Code, code)
			}
		}
	}
	blocked := map[string]int{"198.51.100.7:1": 403, "198.51.101.7:1": 200, "[2001:db8::5]:1": 403, "[2001:db9::5]:1": 200}

	e := open()
	// Host bits are set on purpose: the range must still be found and removed.
	for _, cidr := range []string{"198.51.100.9/24", "2001:db8::/32"} {
		if err := e.Block(cidr, "abuse", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	check(e, "after block", blocked)
	if err := e.store.Sync(); err != nil {
		t.Fatal(err)
	}
	e.Close()

	e = open()
	defer e.Close()
	check(e, "after restart", blocked)
	if err := e.Unblock("198.51.100.9/24"); err != nil {
		t.Fatal(err)
	}
	check(e, "after unblock", map[string]int{"198.51.100.7:1": 200, "[2001:db8::5]:1": 403})
	if err := e.ClearStore(); err != nil {
		t.Fatal(err)
	}
	check(e, "after clear", map[string]int{"[2001:db8::5]:1": 200})
}

func TestObserveModesServeTheRequest(t *testing.T) {
	for _, mode := range []string{modeVerbose, modeMonitor} {
		t.Run(mode, func(t *testing.T) {
			e := createTestEngine(t, &alaye.Firewall{
				Status: expect.Active,
				Mode:   mode,
				Rules: []alaye.Rule{
					{Name: "probe", Type: "dynamic", Match: alaye.Match{Enabled: expect.Active, Path: []string{"/probe"}}},
					{Name: "listed", Type: "static", Match: alaye.Match{Enabled: expect.Active, IP: []string{"5.0.0.0/8"}}},
				},
			})
			defer e.Close()
			_ = e.Block("203.0.113.9", "abuse", time.Hour)
			h := e.Handler(mockHandler, &alaye.FirewallRoute{
				Status: expect.Active,
				Rules:  []alaye.Rule{{Name: "route", Type: "dynamic", Match: alaye.Match{Enabled: expect.Active, Path: []string{"/route"}}}},
			})
			for _, c := range [][2]string{{"1.2.3.4:1", "/probe"}, {"5.1.1.1:1", "/"}, {"203.0.113.9:1", "/"}, {"1.2.3.4:1", "/route"}} {
				if rec := statusFor(t, h, c[0], c[1]); rec.Code != http.StatusOK || rec.Body.String() != "OK" {
					t.Errorf("%s %s: got %d %q, want the backend's response", c[0], c[1], rec.Code, rec.Body)
				}
			}
			if rules, _ := e.List(); len(rules) != 1 {
				t.Errorf("observing added bans: %+v", rules)
			}
		})
	}
}

// Addresses listed in the config are blocked by the config alone, so removing
// one from the list must unblock it.
func TestStaticListLeavesNoBan(t *testing.T) {
	e := createTestEngine(t, &alaye.Firewall{Status: expect.Active, Rules: []alaye.Rule{
		{Name: "listed", Type: "static", Match: alaye.Match{Enabled: expect.Active, IP: []string{"203.0.113.0/24"}}},
	}})
	defer e.Close()
	if rec := statusFor(t, e.Handler(mockHandler, nil), "203.0.113.9:1", "/"); rec.Code != http.StatusForbidden {
		t.Fatalf("listed address got %d", rec.Code)
	}
	if bans, _ := e.List(); len(bans) != 0 {
		t.Errorf("a listed address was also banned: %+v", bans)
	}
}
