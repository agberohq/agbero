package doctor

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
)

func findCheck(r Report, area, name string) (Check, bool) {
	for _, c := range r.Checks {
		if c.Area == area && c.Name == name {
			return c, true
		}
	}
	return Check{}, false
}

func TestRunWithoutConfigFails(t *testing.T) {
	r := Run(nil, nil, Paths{ConfigFile: filepath.Join(t.TempDir(), "missing.hcl")}, Options{NoLive: true})
	if !r.Failed() {
		t.Fatal("missing config should fail")
	}
}

func TestPortCheckPassAndFreePortFail(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	g := &alaye.Global{Bind: alaye.Bind{HTTP: []string{addr}}}
	r := Run(g, nil, Paths{}, Options{Timeout: 300 * time.Millisecond})
	check, ok := findCheck(r, "Ports", "http")
	if !ok || check.Status != Pass {
		t.Fatalf("listening port check = %+v (found=%v), want PASS", check, ok)
	}
	_ = ln.Close()
	r = Run(g, nil, Paths{}, Options{Timeout: 300 * time.Millisecond})
	check, ok = findCheck(r, "Ports", "http")
	if !ok || check.Status != Fail {
		t.Fatalf("closed port check = %+v (found=%v), want FAIL", check, ok)
	}
}

func TestLogErrorsAreSurfaced(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "agbero.log")
	if err := os.WriteFile(logPath, []byte("2026-11-24T22:00:00Z ERROR backend refused\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := &alaye.Global{Logging: alaye.Logging{Enabled: expect.Active}}
	r := Run(g, nil, Paths{LogFile: logPath, DataDir: dir}, Options{NoLive: true, LogLines: 20})
	check, ok := findCheck(r, "Logs", "Log errors")
	if !ok || check.Status != Warn {
		t.Fatalf("log check = %+v (found=%v), want WARN", check, ok)
	}
}

func TestBackendReachability(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	host := &alaye.Host{
		Domains: []string{"app.localhost"},
		Routes: []alaye.Route{{
			Enabled: expect.Active,
			Path:    "/",
			Backends: alaye.Backend{
				Enabled: expect.Active,
				Servers: []alaye.Server{alaye.NewServer("http://" + addr)},
			},
		}},
	}
	hosts := map[string]*alaye.Host{"app.localhost": host}
	r := Run(&alaye.Global{}, hosts, Paths{}, Options{Timeout: 300 * time.Millisecond})
	check, ok := findCheck(r, "Connections", "Backends")
	if !ok || check.Status != Pass {
		t.Fatalf("backend check = %+v (found=%v), want PASS", check, ok)
	}
	_ = ln.Close()
	r = Run(&alaye.Global{}, hosts, Paths{}, Options{Timeout: 300 * time.Millisecond})
	check, ok = findCheck(r, "Connections", "Backends")
	if !ok || check.Status != Fail {
		t.Fatalf("closed backend check = %+v (found=%v), want FAIL", check, ok)
	}
}

func TestNoLiveSkipsPorts(t *testing.T) {
	g := &alaye.Global{Bind: alaye.Bind{HTTP: []string{"127.0.0.1:1"}}}
	r := Run(g, nil, Paths{}, Options{NoLive: true})
	if _, ok := findCheck(r, "Ports", "http"); ok {
		t.Fatal("offline doctor should not probe ports")
	}
}

func TestVictoriaSinkUnreachableWarns(t *testing.T) {
	g := &alaye.Global{Logging: alaye.Logging{
		Enabled: expect.Active,
		Victoria: alaye.Victoria{
			Enabled: expect.Active,
			URL:     "http://127.0.0.1:1",
		},
	}}
	r := Run(g, nil, Paths{}, Options{Timeout: 300 * time.Millisecond})
	check, ok := findCheck(r, "Logs", "VictoriaLogs")
	if !ok || check.Status != Warn {
		t.Fatalf("VictoriaLogs check = %+v (found=%v), want WARN", check, ok)
	}
}
