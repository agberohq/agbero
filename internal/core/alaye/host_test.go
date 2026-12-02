package alaye

import (
	"testing"

	"github.com/agberohq/agbero/internal/core/expect"
)

func TestHostValidateRejectsDuplicateExposes(t *testing.T) {
	h := &Host{
		Domains: []string{"dev.localhost"},
		Agents: []Agent{{
			Name:   "alice",
			Relay:  "https://relay.example.com:8443",
			Enroll: expect.NewValue("ss://tunnel/relay.local"),
			Local:  "https://127.0.0.1:443",
		}},
		Routes: []Route{{
			Path: "/",
			Exposes: []Expose{
				{ID: "dev", Via: "alice", Path: true},
				{ID: "dev", Via: "alice", Path: true},
			},
		}},
	}
	if err := h.Validate(); err == nil {
		t.Fatal("expected duplicate expose identity to be rejected")
	}
}

func TestHostValidateAcceptAliases(t *testing.T) {
	h := &Host{
		Domains: []string{"laliga.localhost"},
		Accept:  []AcceptAlias{{Host: "Lali.LocalHost"}, {Host: "liga.example.com"}},
		Routes: []Route{{
			Path:     "/",
			Backends: Backend{Enabled: expect.Active, Servers: []Server{NewServer("http://127.0.0.1:4030")}},
		}},
	}
	if err := h.Validate(); err != nil {
		t.Fatalf("valid accept aliases rejected: %v", err)
	}
	if h.Accept[0].Host != "lali.localhost" {
		t.Fatalf("accept alias was not normalized: %q", h.Accept[0].Host)
	}
}

func TestHostValidateRejectsAcceptAliasOfDomain(t *testing.T) {
	h := &Host{
		Domains: []string{"laliga.localhost"},
		Accept:  []AcceptAlias{{Host: "laliga.localhost"}},
		Routes: []Route{{
			Path:     "/",
			Backends: Backend{Enabled: expect.Active, Servers: []Server{NewServer("http://127.0.0.1:4030")}},
		}},
	}
	if err := h.Validate(); err == nil {
		t.Fatal("accept alias matching a domain was accepted")
	}
}

func TestValidateHostsRejectsAcceptAliasCollisions(t *testing.T) {
	a := &Host{Domains: []string{"a.localhost"}, Accept: []AcceptAlias{{Host: "alias.localhost"}}}
	b := &Host{Domains: []string{"b.localhost"}, Accept: []AcceptAlias{{Host: "alias.localhost"}}}
	if err := ValidateHosts(map[string]*Host{"a": a, "b": b}); err == nil {
		t.Fatal("duplicate accept alias across hosts was accepted")
	}

	c := &Host{Domains: []string{"c.localhost"}, Accept: []AcceptAlias{{Host: "d.localhost"}}}
	d := &Host{Domains: []string{"d.localhost"}}
	if err := ValidateHosts(map[string]*Host{"c": c, "d": d}); err == nil {
		t.Fatal("accept alias colliding with another host's domain was accepted")
	}
}

func TestHostValidateAcceptsPathMount(t *testing.T) {
	h := &Host{
		Domains: []string{"laliga.localhost"},
		Accept:  []AcceptAlias{{Host: "wo.egungun.xyz", Path: "/laliga", Strip: true}},
		Routes: []Route{{
			Path:     "/",
			Backends: Backend{Enabled: expect.Active, Servers: []Server{NewServer("http://127.0.0.1:4030")}},
		}},
	}
	if err := h.Validate(); err != nil {
		t.Fatalf("valid accept path rejected: %v", err)
	}
	if h.Accept[0].Path != "/laliga" || !h.Accept[0].Strip {
		t.Fatalf("accept path normalized = %+v", h.Accept[0])
	}
}

func TestHostValidateRejectsDuplicateAcceptPath(t *testing.T) {
	h := &Host{
		Domains: []string{"laliga.localhost"},
		Accept: []AcceptAlias{
			{Host: "wo.egungun.xyz", Path: "/laliga", Strip: true},
			{Host: "wo.egungun.xyz", Path: "/laliga/", Strip: true},
		},
		Routes: []Route{{
			Path:     "/",
			Backends: Backend{Enabled: expect.Active, Servers: []Server{NewServer("http://127.0.0.1:4030")}},
		}},
	}
	if err := h.Validate(); err == nil {
		t.Fatal("duplicate accept host+path was accepted")
	}
}

func TestValidateHostsRejectsAcceptPathCollisions(t *testing.T) {
	a := &Host{Domains: []string{"a.localhost"}, Accept: []AcceptAlias{{Host: "wo.egungun.xyz", Path: "/laliga"}}}
	b := &Host{Domains: []string{"b.localhost"}, Accept: []AcceptAlias{{Host: "wo.egungun.xyz", Path: "/laliga"}}}
	if err := ValidateHosts(map[string]*Host{"a": a, "b": b}); err == nil {
		t.Fatal("same accept host+path on two hosts was accepted")
	}

	c := &Host{Domains: []string{"c.localhost"}, Accept: []AcceptAlias{{Host: "wo.egungun.xyz", Path: "/"}}}
	d := &Host{Domains: []string{"d.localhost"}, Accept: []AcceptAlias{{Host: "wo.egungun.xyz", Path: "/laliga"}}}
	if err := ValidateHosts(map[string]*Host{"c": c, "d": d}); err == nil {
		t.Fatal("host-only accept plus a path accept across hosts was accepted")
	}

	e := &Host{Domains: []string{"e.localhost"}, Accept: []AcceptAlias{{Host: "wo.egungun.xyz", Path: "/laliga"}}}
	f := &Host{Domains: []string{"f.localhost"}, Accept: []AcceptAlias{{Host: "wo.egungun.xyz", Path: "/papapa"}}}
	if err := ValidateHosts(map[string]*Host{"e": e, "f": f}); err != nil {
		t.Fatalf("distinct accept paths rejected: %v", err)
	}
}
