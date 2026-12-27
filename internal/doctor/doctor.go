// Package doctor runs read-only diagnostics against an Agbero installation.
// It checks configuration, storage, listeners, live connections, logs, TLS,
// process ownership, and basic host resources, and returns a flat table of
// results for the CLI.
package doctor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/process"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/hub/authority"
)

const (
	Fail Status = "FAIL"
	Info Status = "INFO"
	Pass Status = "PASS"
	Warn Status = "WARN"
)

// Status is the outcome of one diagnostic check.
type Status string

// Check is one row in the doctor table.
type Check struct {
	Status Status `json:"status"`
	Area   string `json:"area"`
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix,omitempty"`
}

// Paths are the resolved filesystem locations the doctor inspects.
type Paths struct {
	ConfigFile           string
	Home                 string
	DataDir              string
	CertsDir             string
	HostsDir             string
	WorkDir              string
	LogFile              string
	KeeperPassphraseFile string
	KeeperDB             string
	PIDFile              string
	LockFile             string
}

// Options controls the scope and verbosity of a doctor run.
type Options struct {
	LogLines  int
	Timeout   time.Duration
	NoLive    bool
	Verbose   bool
	LoadError error
	HostError error
}

// Report is the complete diagnostic result.
type Report struct {
	GeneratedAt time.Time `json:"generated_at"`
	ConfigPath  string    `json:"config_path"`
	Checks      []Check   `json:"checks"`
}

// Counts returns the number of checks by status.
func (r *Report) Counts() (pass, warn, fail, info int) {
	for _, c := range r.Checks {
		switch c.Status {
		case Pass:
			pass++
		case Warn:
			warn++
		case Fail:
			fail++
		default:
			info++
		}
	}
	return
}

// Failed reports whether any check failed.
func (r *Report) Failed() bool {
	for _, c := range r.Checks {
		if c.Status == Fail {
			return true
		}
	}
	return false
}

func (r *Report) add(area, name string, status Status, detail, fix string) {
	r.Checks = append(r.Checks, Check{Status: status, Area: area, Name: name, Detail: detail, Fix: fix})
}

func (r *Report) checkConfig(g *alaye.Global, hosts map[string]*alaye.Host, p Paths, opts Options) {
	if p.ConfigFile == "" {
		r.add("Configuration", "Config file", Fail, "no configuration path was resolved", "pass -c or install a global config")
	} else if fi, err := os.Stat(p.ConfigFile); err != nil {
		r.add("Configuration", "Config file", Fail, p.ConfigFile+": "+err.Error(), "create the config or fix the path")
	} else {
		detail := fmt.Sprintf("%s (%04o)", p.ConfigFile, fi.Mode().Perm())
		status := Pass
		fix := ""
		if fi.Mode().Perm()&0o002 != 0 {
			status = Warn
			fix = "remove world-write permission"
		}
		r.add("Configuration", "Config file", status, detail, fix)
	}

	if opts.LoadError != nil {
		r.add("Configuration", "Global load", Fail, opts.LoadError.Error(), "fix the HCL or remove unsupported blocks")
		return
	}
	if g == nil {
		r.add("Configuration", "Global load", Fail, "no global configuration was loaded", "run `agbero config validate`")
		return
	}
	if err := g.Validate(); err != nil {
		r.add("Configuration", "Global validation", Fail, err.Error(), "fix the reported configuration error")
	} else {
		r.add("Configuration", "Global validation", Pass, "global configuration is valid", "")
	}

	if opts.HostError != nil {
		r.add("Configuration", "Host load", Fail, opts.HostError.Error(), "fix the host file that failed to parse")
	}
	if len(hosts) == 0 {
		if opts.HostError == nil {
			r.add("Configuration", "Hosts", Fail, "no hosts were loaded", "add a host under hosts.d/")
		}
		return
	}

	keys := sortedHostKeys(hosts)
	invalid := make([]string, 0)
	for _, key := range keys {
		h := hosts[key]
		if h == nil {
			continue
		}
		if err := h.Validate(); err != nil {
			invalid = append(invalid, key+": "+err.Error())
		}
	}
	if len(invalid) > 0 {
		r.add("Configuration", "Host validation", Fail, strings.Join(limitStrings(invalid, 3), " | "), "fix the host files reported above")
	} else {
		r.add("Configuration", "Host validation", Pass, fmt.Sprintf("%d host(s) valid", len(hosts)), "")
	}
	if err := alaye.ValidateHosts(hosts); err != nil {
		r.add("Configuration", "Relay-wide identities", Fail, err.Error(), "make exposure IDs/ports unique and define every agent")
	} else {
		r.add("Configuration", "Relay-wide identities", Pass, "agents and exposure identities are consistent", "")
	}

	routes, backends, exposes := 0, 0, 0
	for _, h := range hosts {
		if h == nil {
			continue
		}
		for _, rt := range h.Routes {
			routes++
			backends += len(rt.Backends.Servers)
			exposes += len(rt.Exposes)
		}
	}
	r.add("Configuration", "Summary", Info,
		fmt.Sprintf("%d host(s), %d route(s), %d backend(s), %d expose(s)", len(hosts), routes, backends, exposes), "")
}

func (r *Report) checkDisk(p Paths) {
	path := p.DataDir
	if path == "" {
		path = p.Home
	}
	if path == "" {
		return
	}
	usage, err := disk.Usage(path)
	if err != nil {
		r.add("Storage", "Disk", Warn, "could not read disk usage: "+err.Error(), "")
		return
	}
	detail := fmt.Sprintf("%s free of %s (%.1f%% used)", humanBytes(usage.Free), humanBytes(usage.Total), usage.UsedPercent)
	status := Pass
	fix := ""
	switch {
	case usage.Free < 256<<20 || usage.UsedPercent >= 95:
		status, fix = Fail, "free disk space before it breaks logs, certs, or Keeper writes"
	case usage.Free < 1<<30 || usage.UsedPercent >= 85:
		status, fix = Warn, "plan to free disk space"
	}
	r.add("Storage", "Disk", status, detail, fix)
}

func (r *Report) checkKeeper(g *alaye.Global, p Paths) {
	if !g.Security.Keeper.Enabled.Active() {
		r.add("Storage", "Keeper", Info, "disabled", "")
		return
	}
	detail := "enabled"
	status := Pass
	fix := ""
	if strings.TrimSpace(p.KeeperPassphraseFile) == "" && strings.TrimSpace(string(g.Security.Keeper.Passphrase)) == "" {
		status, fix = Warn, "configure keeper.passphrase_file or AGBERO_KEEPER_PASSPHRASE for the service"
		detail += "; no passphrase source"
	} else if strings.TrimSpace(p.KeeperPassphraseFile) != "" {
		if fi, err := os.Stat(p.KeeperPassphraseFile); err == nil {
			detail += fmt.Sprintf("; passphrase file %04o", fi.Mode().Perm())
			if fi.Mode().Perm()&0o004 != 0 {
				status, fix = Warn, "remove world-read permission from the passphrase file"
			}
		}
	}
	if _, err := os.Stat(p.KeeperDB); err == nil && strings.TrimSpace(p.KeeperPassphraseFile) != "" {
		status, fix = Warn, "move the passphrase out of the data directory (systemd credential, Vault, or manual unlock)"
	}
	r.add("Storage", "Keeper", status, detail, fix)
}

func (r *Report) checkPath(label, path string, dir, required, writable bool) {
	area := "Storage"
	if strings.TrimSpace(path) == "" {
		if required {
			r.add(area, label, Fail, "path is empty", "set the path in the storage block")
		} else {
			r.add(area, label, Info, "not configured", "")
		}
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			if required {
				r.add(area, label, Fail, path+": missing", "create the directory or fix the storage block")
			} else {
				r.add(area, label, Warn, path+": missing", "create it if the feature is enabled")
			}
			return
		}
		r.add(area, label, Fail, path+": "+err.Error(), "check permissions and the path")
		return
	}
	if dir && !fi.IsDir() {
		r.add(area, label, Fail, path+": not a directory", "point the setting at a directory")
		return
	}
	detail := fmt.Sprintf("%s (%04o)", path, fi.Mode().Perm())
	status := Pass
	fix := ""
	if fi.Mode().Perm()&0o002 != 0 {
		status = Warn
		fix = "remove world-write permission"
	}
	if dir && writable {
		if err := writeProbe(path); err != nil {
			status = Warn
			fix = "make the directory writable by the service user"
			detail += "; not writable: " + err.Error()
		} else {
			detail += "; writable"
		}
	}
	r.add(area, label, status, detail, fix)
}

func (r *Report) checkProcess(g *alaye.Global, p Paths) {
	pidRunning := false
	if strings.TrimSpace(p.PIDFile) == "" {
		r.add("Process", "PID file", Warn, "no PID file configured", "run agbero under the service manager or agbero run")
	} else if data, err := os.ReadFile(p.PIDFile); err != nil {
		r.add("Process", "PID file", Warn, p.PIDFile+": "+err.Error(), "start the service or remove a stale PID file")
	} else {
		pid := strings.TrimSpace(string(data))
		var n int32
		if _, err := fmt.Sscanf(pid, "%d", &n); err != nil {
			r.add("Process", "PID file", Fail, p.PIDFile+": invalid pid "+pid, "remove the stale PID file")
		} else {
			if exists, err := process.PidExists(n); err == nil {
				pidRunning = exists
			}
			if pidRunning {
				detail := fmt.Sprintf("pid %d is running", n)
				if proc, err := process.NewProcess(n); err == nil {
					if cmd, err := proc.Cmdline(); err == nil && strings.TrimSpace(cmd) != "" {
						detail += ": " + truncate(cmd, 120)
					}
				}
				r.add("Process", "PID file", Pass, detail, "")
			} else {
				r.add("Process", "PID file", Fail, fmt.Sprintf("pid %d from %s is not running (stale)", n, p.PIDFile), "remove the stale PID file")
			}
		}
	}

	if strings.TrimSpace(p.DataDir) == "" {
		return
	}
	if _, err := os.Stat(p.DataDir); err != nil {
		return
	}
	lock, err := authority.TryAcquire(p.DataDir)
	switch {
	case err == nil:
		_ = lock.Release()
		if pidRunning {
			r.add("Process", "Data dir lock", Warn, "PID is alive but the data directory is not locked", "check that the process uses this data_dir")
		} else {
			r.add("Process", "Data dir lock", Warn, "not owned by a running process", "start agbero")
		}
	case errors.Is(err, authority.ErrLocked):
		r.add("Process", "Data dir lock", Pass, "owned by a running process", "")
	default:
		r.add("Process", "Data dir lock", Warn, "could not check the lock: "+err.Error(), "check data_dir permissions")
	}
}

func (r *Report) checkStorage(g *alaye.Global, p Paths) {
	r.checkPath("Data directory", p.DataDir, true, true, true)
	r.checkPath("Hosts directory", p.HostsDir, true, true, true)
	r.checkPath("Certs directory", p.CertsDir, true, false, true)
	r.checkPath("Work directory", p.WorkDir, true, false, true)
	if g.Security.Keeper.Enabled.Active() {
		r.checkPath("Keeper database", p.KeeperDB, false, false, false)
	}
	r.checkDisk(p)
	r.checkKeeper(g, p)
}

func (r *Report) checkSystem() {
	if vm, err := mem.VirtualMemory(); err == nil {
		status := Pass
		fix := ""
		switch {
		case vm.UsedPercent >= 97:
			status, fix = Fail, "the host is out of memory; reduce concurrency or add RAM"
		case vm.UsedPercent >= 90:
			status, fix = Warn, "memory pressure is high"
		}
		r.add("System", "Memory", status,
			fmt.Sprintf("%.1f%% used (%s of %s)", vm.UsedPercent, humanBytes(vm.Used), humanBytes(vm.Total)), fix)
	}
	if avg, err := load.Avg(); err == nil {
		cpus := float64(runtime.NumCPU())
		status := Pass
		fix := ""
		switch {
		case avg.Load1 > cpus*4:
			status, fix = Fail, "load is far above CPU capacity"
		case avg.Load1 > cpus*2:
			status, fix = Warn, "load is above CPU capacity"
		}
		r.add("System", "Load", status, fmt.Sprintf("%.2f %.2f %.2f over %d CPU(s)", avg.Load1, avg.Load5, avg.Load15, runtime.NumCPU()), fix)
	}
	r.add("System", "Runtime", Info, fmt.Sprintf("%s on %s/%s; %d CPU(s)", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU()), "")
}

// Run executes the doctor checks. Either g or opts.LoadError may be nil; the
// report records whichever parts could not be inspected.
func Run(g *alaye.Global, hosts map[string]*alaye.Host, p Paths, opts Options) Report {
	if opts.LogLines <= 0 {
		opts.LogLines = 200
	}
	if opts.LogLines > 2000 {
		opts.LogLines = 2000
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}

	r := Report{GeneratedAt: time.Now().UTC(), ConfigPath: p.ConfigFile}
	r.checkConfig(g, hosts, p, opts)
	if g == nil {
		return r
	}

	r.checkStorage(g, p)
	r.checkProcess(g, p)

	if opts.NoLive {
		r.add("Live", "Live probes", Info, "skipped (--offline)", "")
	} else {
		r.checkPorts(g, hosts, opts)
		r.checkConnections(g, hosts, opts)
	}

	r.checkLogs(g, p, opts)
	r.checkTLS(g, hosts, p)
	r.checkSystem()
	return r
}

// certModeNeedsFiles reports whether a TLS mode depends on the certs directory.
func certModeNeedsFiles(mode def.TlsMode) bool {
	switch mode {
	case def.ModeLocalNone, "":
		return false
	default:
		return true
	}
}

func hostLabel(key string, h *alaye.Host) string {
	if h != nil && len(h.Domains) > 0 && strings.TrimSpace(h.Domains[0]) != "" {
		return h.Domains[0]
	}
	return key
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func limitStrings(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	out := append([]string{}, in[:n]...)
	out = append(out, fmt.Sprintf("(+%d more)", len(in)-n))
	return out
}

func sortedHostKeys(hosts map[string]*alaye.Host) []string {
	keys := make([]string, 0, len(hosts))
	for key := range hosts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= n || n <= 0 {
		return s
	}
	return s[:n-1] + "…"
}

func writeProbe(dir string) error {
	name := filepath.Join(dir, fmt.Sprintf(".agbero-doctor-%d", os.Getpid()))
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_ = f.Close()
	return os.Remove(name)
}
