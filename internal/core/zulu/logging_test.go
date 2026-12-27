package zulu

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/olekukonko/jack"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
)

// Each threshold must let everything more severe through.
func TestLoggingLevelKeepsMoreSevereEntries(t *testing.T) {
	levels := []string{"debug", "info", "warn", "error"}
	for i, threshold := range levels {
		path := filepath.Join(t.TempDir(), "agbero.log")
		sm := jack.NewShutdown(jack.ShutdownWithTimeout(0))
		logger, err := Logging(&alaye.Logging{
			Enabled: expect.Active,
			Level:   threshold,
			File:    alaye.FileLog{Enabled: expect.Active, Path: path},
		}, false, sm)
		if err != nil {
			t.Fatal(err)
		}
		child := logger.Namespace("child")
		child.Debug("entry-debug")
		child.Info("entry-info")
		child.Warn("entry-warn")
		child.Error("entry-error")
		written, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for j, level := range levels {
			if got, want := strings.Contains(string(written), "entry-"+level), j >= i; got != want {
				t.Errorf("threshold %s: %s entry written = %v, want %v", threshold, level, got, want)
			}
		}
		sm.TriggerShutdown()
	}
}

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
