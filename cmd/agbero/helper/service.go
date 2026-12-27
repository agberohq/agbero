package helper

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/kardianos/service"
	"github.com/olekukonko/errors"
	"github.com/shirou/gopsutil/v3/process"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/hub/secrets"
	"github.com/agberohq/agbero/internal/pkg/ui"
	"github.com/agberohq/agbero/internal/setup"
)

type Service struct {
	p *Helper
}

func (s *Service) Install(svc service.Service, installHere bool, configPath string) {
	u := ui.New()
	if installHere {
		u.Render(func() {
			u.InfoLine("local mode — service registration skipped")
		})
		return
	}
	if !s.requiresRoot("install") {
		return
	}

	u.Render(func() {
		u.Step("run", "Running pre-flight checks...")
	})
	if err := s.preflightCheck(configPath); err != nil {
		s.p.UI().Abort("Pre-flight check failed:\n\n", err)
		return
	}
	u.Render(func() {
		u.Step("ok", "Pre-flight checks passed")
		u.Step("run", "installing system service")
	})
	if err := svc.Install(); err != nil {
		if errors.Is(err, def.ErrAlreadyExists) {
			u.Render(func() { u.WarnLine("service already exists") })
		} else {
			s.p.UI().Abort(s.mapError(err, "install"))
		}
		return
	}
	u.Render(func() { u.SuccessLine("service installed") })
}

func (s *Service) Restart(svc service.Service, configPath string) {
	if !s.requiresRoot("restart") {
		return
	}
	u := ui.New()
	stale := serviceStale(svc, configPath)
	if stale {
		removeStalePID(configPath)
		u.Render(func() {
			u.WarnLine("service manager reports running but the pid is dead; forcing a restart")
		})
	}
	if stale {
		u.Render(func() { u.Step("run", "restarting system service") })
		if err := svc.Restart(); err != nil {
			_ = svc.Stop()
			if startErr := svc.Start(); startErr != nil {
				s.p.UI().Abort(s.mapError(startErr, "restart"))
			}
		}
	} else {
		u.Render(func() { u.Step("run", "stopping system service") })
		if err := svc.Stop(); err != nil {
			s.p.UI().Abort(s.mapError(err, "stop"))
		}
		time.Sleep(2 * time.Second)
		u.Render(func() { u.Step("run", "starting system service") })
		if err := svc.Start(); err != nil {
			s.p.UI().Abort(s.mapError(err, "start"))
		}
	}
	if !waitRunning(svc, configPath, 8*time.Second) {
		s.p.UI().Abort("service did not stay running — check: journalctl -u " + def.Name + " -n 80 --no-pager")
	}
	u.Render(func() { u.SuccessLine("service restarted") })
	s.unlockWaiting(configPath)
}

func (s *Service) Start(svc service.Service, configPath string) {
	if !s.requiresRoot("start") {
		return
	}
	u := ui.New()
	stale := serviceStale(svc, configPath)
	if stale {
		removeStalePID(configPath)
		u.Render(func() {
			u.WarnLine("service manager reports running but the pid is dead; forcing a restart")
		})
	}
	u.Render(func() { u.Step("run", "starting system service") })
	var err error
	if stale {
		err = svc.Restart()
		if err != nil {
			_ = svc.Stop()
			err = svc.Start()
		}
	} else {
		err = svc.Start()
	}
	if err != nil {
		s.p.UI().Abort(s.mapError(err, "start"))
	}
	if !waitRunning(svc, configPath, 8*time.Second) {
		s.p.UI().Abort("service did not stay running — check: journalctl -u " + def.Name + " -n 80 --no-pager")
	}
	u.Render(func() { u.SuccessLine("service started") })
	s.unlockWaiting(configPath)
}

func (s *Service) Status(svc service.Service, configPath string) {
	status, err := svc.Status()
	if err != nil {
		s.p.UI().Abort(s.mapError(err, "status"))
	}

	pidVal, pidFile, _ := servicePID(configPath)
	pid := ""
	if pidVal > 0 {
		pid = strconv.Itoa(int(pidVal))
	}
	stale := status == service.StatusRunning && pidVal > 0 && !pidAlive(pidVal)

	statusStr := "unknown"
	switch {
	case stale:
		statusStr = "stale"
	case status == service.StatusRunning:
		statusStr = "running"
	case status == service.StatusStopped:
		statusStr = "stopped"
	}

	u := ui.New()
	u.Render(func() {
		u.ServiceStatus(statusStr, pid, configPath)
		if stale {
			u.WarnLine(fmt.Sprintf("the service manager says running, but pid %d is not alive (%s); run: sudo agbero service restart", pidVal, pidFile))
		}
	})
}

func (s *Service) Stop(svc service.Service) {
	if !s.requiresRoot("stop") {
		return
	}
	u := ui.New()
	u.Render(func() { u.Step("run", "stopping system service") })
	if err := svc.Stop(); err != nil {
		s.p.UI().Abort(s.mapError(err, "stop"))
	}
	u.Render(func() { u.SuccessLine("service stopped") })
}

func (s *Service) Uninstall(svc service.Service) {
	if !s.requiresRoot("uninstall") {
		return
	}
	u := ui.New()
	status, statusErr := svc.Status()
	if statusErr != nil || status == service.StatusUnknown {
		u.Render(func() { u.WarnLine("service is not installed; skipping service removal") })
		return
	}
	u.Render(func() {
		u.Step("run", "uninstalling system service")
	})
	if err := svc.Uninstall(); err != nil {
		if st, serr := svc.Status(); serr != nil || st != service.StatusRunning {
			u.Render(func() { u.WarnLine("service unit was already absent or could not be removed; continuing") })
			return
		}
		s.p.UI().Abort(s.mapError(err, "uninstall"))
	}
	u.Render(func() { u.SuccessLine("service uninstalled") })
}

func (s *Service) mapError(err error, cmd string) error {
	ctx := setup.NewContext(s.p.Logger)
	svc := setup.NewService(ctx)
	errMsg := err.Error()
	switch cmd {
	case "status":
		if strings.Contains(errMsg, "not installed") {
			return fmt.Errorf("service not installed — run: sudo agbero service install")
		}
	case "restart":
		if strings.Contains(errMsg, "not running") {
			return fmt.Errorf("service not running — try: sudo agbero service start")
		}
	}
	return svc.MapError(err, cmd)
}

func (s *Service) preflightCheck(configPath string) error {
	global, err := loadGlobal(configPath)
	if err != nil {
		return fmt.Errorf("failed to parse configuration file: %w", err)
	}

	dataDir := global.Storage.DataDir
	if dataDir == "" {
		ctx := setup.NewContext(s.p.Logger)
		dataDir = ctx.Paths.DataDir
	}

	store, err := secrets.Open(secrets.Config{
		DataDir:     dataDir,
		Setting:     &global.Security.Keeper,
		Logger:      s.p.Logger,
		Interactive: false,
	})
	if err != nil {
		// A missing passphrase source is recoverable at start time via the
		// local unlock endpoint. An insecure/invalid file is not.
		if errors.Is(err, os.ErrNotExist) {
			ui.New().WarnLine("keeper passphrase source is missing; service install will continue and the service can be unlocked after start")
			return nil
		}
		return fmt.Errorf("keeper validation failed: %w", err)
	}
	defer store.Close()
	if store.IsLocked() {
		ui.New().WarnLine("keeper is locked; service install will continue and the service can be unlocked after start")
		return nil
	}

	if _, err := store.Get(expect.Vault().Key("internal")); err != nil {
		return fmt.Errorf("missing internal auth key at vault:key/internal. Run 'agbero init' to generate it")
	}

	jwtKeys, err := store.ListPrefixNamespacedFull("vault", "admin", "jwt/")
	if err != nil {
		return fmt.Errorf("failed to inspect admin JWT keys: %w", err)
	}
	if len(jwtKeys) == 0 {
		return fmt.Errorf("missing admin JWT secret at vault:admin/jwt/<user>. Run 'agbero init' to generate it")
	}

	return nil
}

func (s *Service) requiresRoot(cmd string) bool {
	if runtime.GOOS == def.Windows {
		return true
	}
	// macOS installs a per-user LaunchAgent (~/Library/LaunchAgents), which
	// does not require root. The service config uses UserService in main.go.
	if runtime.GOOS == def.Darwin {
		return true
	}
	if os.Geteuid() == 0 {
		return true
	}

	cmdPath := os.Args[0]
	cmdName := filepath.Base(cmdPath)

	ui.New().Render(func() {
		ui.New().ErrorHint(
			"this command requires root privileges",
			"try:  sudo "+cmdName+" service "+cmd,
		)
	})
	return false
}

func (s *Service) unlockWaiting(configPath string) {
	global, err := loadGlobal(configPath)
	if err != nil {
		return
	}
	var cfErr error
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, cfErr = secrets.ReadControlFile(global.Storage.DataDir); cfErr == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if cfErr != nil {
		return
	}
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		ui.New().WarnLine("keeper is locked; run 'agbero keeper unlock' from a terminal")
		return
	}
	u := ui.New()
	result, err := u.PasswordRequired("Keeper passphrase")
	if err != nil {
		s.p.UI().Abort("read passphrase: ", err)
	}
	pass := result.Bytes()
	defer result.Zero()
	if err := secrets.UnlockControl(global.Storage.DataDir, pass); err != nil {
		ui.New().WarnLine("keeper still locked: " + err.Error())
		return
	}
	ui.New().SuccessLine("keeper unlocked")
}

func pidAlive(pid int32) bool {
	if pid <= 0 {
		return false
	}
	exists, err := process.PidExists(pid)
	return err == nil && exists
}

func removeStalePID(configPath string) {
	pid, path, err := servicePID(configPath)
	if err != nil || path == "" || pid <= 0 || pidAlive(pid) {
		return
	}
	_ = os.Remove(path)
}

// servicePID reads the agbero pid file and returns its process id and path.
func servicePID(configPath string) (int32, string, error) {
	global, err := loadGlobal(configPath)
	if err != nil {
		return 0, "", err
	}
	if global.Storage.DataDir == "" {
		return 0, "", nil
	}
	pidFile := global.Storage.DataDir.FilePath(def.DefaultPIDName)
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, pidFile, err
	}
	value, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 32)
	if err != nil {
		return 0, pidFile, err
	}
	return int32(value), pidFile, nil
}

func serviceStale(svc service.Service, configPath string) bool {
	st, err := svc.Status()
	if err != nil || st != service.StatusRunning {
		return false
	}
	pid, _, err := servicePID(configPath)
	if err != nil || pid <= 0 {
		return false
	}
	return !pidAlive(pid)
}

func waitRunning(svc service.Service, configPath string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		status, err := svc.Status()
		if err == nil && status == service.StatusRunning {
			pid, _, pidErr := servicePID(configPath)
			// With no pid file there is nothing to verify; trust the service
			// manager. With one, require the recorded process to be alive.
			if pidErr != nil || pid <= 0 || pidAlive(pid) {
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(250 * time.Millisecond)
	}
}
