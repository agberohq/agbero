package orchestrator

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/olekukonko/ll"
	"github.com/olekukonko/ll/lx"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
)

// Process encapsulates a single worker invocation.  AllowedCommands is
// set by the Manager at construction time from Config; it must not be nil.
type Process struct {
	Config          alaye.Work
	Env             []string
	Dir             string
	Logger          *ll.Logger
	AllowedCommands map[string]bool // authoritative per-manager allowlist
	DropPrivileges  bool            // when true, worker runs as uid/gid 65534
}

// Do runs the process with a background context and no explicit I/O wiring.
func (p *Process) Do() error {
	return p.Run(context.Background(), nil, nil)
}

// Run executes the configured command.  It enforces the allowlist, creates
// the working directory, wires up I/O, applies platform sandboxing, and
// waits for the process to exit.
func (p *Process) Run(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	if len(p.Config.Command) == 0 {
		return fmt.Errorf("empty command")
	}

	// Reject any command that contains a path separator. filepath.Base would
	// silently strip it, allowing a tenant to execute ./malicious-binary while
	// the allowlist check passes against the bare name. Bare names only — the
	// OS will resolve them safely via $PATH.
	if strings.ContainsRune(p.Config.Command[0], filepath.Separator) {
		p.Logger.Fields("command", p.Config.Command[0], "worker", p.Config.Name).Error("path separator in command is not allowed")
		return fmt.Errorf("command not allowed: path separators are forbidden in command name")
	}

	cmdName := p.Config.Command[0]
	if !p.isAllowed(cmdName) {
		p.Logger.Fields("command", cmdName, "worker", p.Config.Name).Error("command not in allowlist")
		return fmt.Errorf("command not allowed: %s", cmdName)
	}

	if err := os.MkdirAll(p.Dir, def.WorkDirPerm); err != nil {
		return fmt.Errorf("create workdir: %w", err)
	}

	cmd := exec.CommandContext(ctx, p.Config.Command[0], p.Config.Command[1:]...)
	cmd.Dir = p.Dir
	cmd.Env = p.Env

	var err error
	var limits *jobLimits
	if runtime.GOOS == def.Windows {
		limits, err = setupProcessGroup(nil, false)
		if err != nil {
			return err
		}
	}

	if stdin != nil {
		cmd.Stdin = stdin
	}
	if stdout != nil {
		cmd.Stdout = stdout
	} else {
		cmd.Stdout = p.Logger.Writer(lx.LevelInfo)
	}
	cmd.Stderr = p.Logger.Writer(lx.LevelError)

	if runtime.GOOS != def.Windows {
		setupProcessGroup(cmd, p.DropPrivileges)
	}

	if p.Config.Landlock.Active() {
		if err := applySandbox(p.Dir, p.Logger); err != nil {
			p.Logger.Fields("worker", p.Config.Name, "error", err).Error("sandbox failed")
			return fmt.Errorf("sandbox failed: %w", err)
		}
	}

	var pid atomic.Int32
	// done is closed by the goroutine that calls cmd.Wait(), signalling that
	// the process has been fully reaped and its PID returned to the OS pool.
	// killProcessGroup selects on this channel so the SIGKILL fallback timer
	// is cancelled the moment the process exits, preventing PID-reuse kills.
	done := make(chan struct{})
	cmd.Cancel = func() error {
		if v := int(pid.Load()); v > 0 {
			return killProcessGroup(v, done)
		}
		return nil
	}

	startTime := time.Now()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start process: %w", err)
	}
	pid.Store(int32(cmd.Process.Pid))

	if runtime.GOOS == def.Windows && limits != nil {
		if err := assignToJob(limits, cmd.Process.Pid); err != nil {
			p.Logger.Fields("pid", cmd.Process.Pid, "error", err).Warn("failed to assign to job object")
		}
	}

	if err := applyCgroups(cmd.Process.Pid, sanitizeName(p.Config.Name), p.Logger); err != nil {
		p.Logger.Fields("pid", cmd.Process.Pid, "error", err).Warn("cgroup setup failed")
	}

	p.Logger.Fields("pid", cmd.Process.Pid, "command", cmdName, "worker", p.Config.Name).Info("worker started")

	err = cmd.Wait()
	close(done) // PID is now back in the OS pool; disarm the SIGKILL timer.

	status := "success"
	if err != nil {
		status = "failure"
	}

	p.Logger.Fields(
		"worker", p.Config.Name,
		"pid", cmd.Process.Pid,
		"duration", time.Since(startTime).String(),
		"status", status,
	).Info("worker stopped")

	if runtime.GOOS == def.Windows && limits != nil {
		cleanupJob(limits)
	}

	return err
}

// isAllowed checks cmdName against the per-process allowlist.  Falls back
// to DefaultAllowedCommands when AllowedCommands is nil (defensive only;
// Manager always sets it).
func (p *Process) isAllowed(cmdName string) bool {
	return p.AllowedCommands[cmdName]
}

func isValidEnvName(name string) bool {
	if name == "" {
		return false
	}
	if name[0] >= '0' && name[0] <= '9' {
		return false
	}
	for _, c := range name {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

func sanitizeName(name string) string {
	return strings.NewReplacer(
		"..", "",
		"/", "_",
		"\\", "_",
		":", "_",
		"\x00", "",
	).Replace(name)
}
