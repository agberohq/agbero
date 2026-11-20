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
