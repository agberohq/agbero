package zulu

import (
	"testing"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/olekukonko/jack"
)

func TestLoggingSurvivesUnreachableVictoria(t *testing.T) {
	sm := jack.NewShutdown(jack.ShutdownWithTimeout(0))
	cfg := &alaye.Logging{
		Enabled: expect.Active,
		Victoria: alaye.Victoria{
			Enabled: expect.Active,
			URL:     "http://127.0.0.1:1",
		},
	}
	logger, err := Logging(cfg, false, sm)
	if err != nil {
		t.Fatalf("unreachable VictoriaLogs must not fail logger init: %v", err)
	}
	if logger == nil {
		t.Fatal("logger is nil")
	}
}
