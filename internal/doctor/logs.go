package doctor

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/agberohq/agbero/internal/core/alaye"
)

func (r *Report) checkLogs(g *alaye.Global, p Paths, opts Options) {
	r.checkVictoriaLogs(g, opts)
	logPath := p.LogFile
	if strings.TrimSpace(logPath) == "" && strings.TrimSpace(p.DataDir) != "" {
		logPath = filepath.Join(p.DataDir, "logs.d")
	}
	if strings.TrimSpace(logPath) == "" {
		r.add("Logs", "Log file", Warn, "no log destination resolved", "configure logging.file.path or inspect the service manager logs")
		return
	}

	file, size, newest, err := resolveLogFile(logPath)
	if err != nil {
		r.add("Logs", "Log file", Warn, logPath+": "+err.Error(), "configure logging.file.path or inspect the service manager logs")
		return
	}
	detail := fmt.Sprintf("%s (%s)", file, humanBytes(uint64(size)))
	status := Pass
	fix := ""
	if fi, err := os.Stat(file); err == nil && fi.Mode().Perm()&0o002 != 0 {
		status, fix = Warn, "remove world-write permission from the log file"
	}
	r.add("Logs", "Log file", status, detail, fix)
	if newest {
		r.add("Logs", "Log selection", Info, "using the newest file in "+logPath, "")
	}
	if g != nil && g.Logging.Enabled.Inactive() {
		r.add("Logs", "Logging", Warn, "logging is disabled in the configuration", "enable logging.file or inspect stdout/journald")
	}
	if g != nil && g.Logging.File.RotateSize > 0 && size > g.Logging.File.RotateSize {
		r.add("Logs", "Log rotation", Warn,
			fmt.Sprintf("log is %s, above rotate_size %s", humanBytes(uint64(size)), humanBytes(uint64(g.Logging.File.RotateSize))),
			"check the log rotation/truncate settings")
	}

	lines, err := tailLines(file, opts.LogLines)
	if err != nil {
		r.add("Logs", "Log errors", Warn, "could not read the log: "+err.Error(), "")
		return
	}
	errors, warnings, fatal := 0, 0, 0
	lastBad := ""
	for _, line := range lines {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "panic") || strings.Contains(lower, "fatal"):
			fatal++
			lastBad = line
		case strings.Contains(lower, "error"):
			errors++
			lastBad = line
		case strings.Contains(lower, "warn"):
			warnings++
			if lastBad == "" {
				lastBad = line
			}
		}
	}
	checkStatus := Pass
	checkFix := ""
	switch {
	case fatal > 0:
		checkStatus, checkFix = Fail, "fix the fatal/panic entry below"
	case errors > 0:
		checkStatus, checkFix = Warn, "fix the most recent error or suppress the noisy source"
	case warnings > 0:
		checkStatus, checkFix = Warn, "review the warning below"
	}
	checkDetail := fmt.Sprintf("%d line(s) scanned: %d error(s), %d warning(s), %d fatal/panic", len(lines), errors, warnings, fatal)
	if lastBad != "" {
		checkDetail += "; last: " + truncate(lastBad, 180)
	}
	r.add("Logs", "Log errors", checkStatus, checkDetail, checkFix)
}

// resolveLogFile accepts a file or a directory of log files. For a directory
// it selects the most recently modified regular file.
func resolveLogFile(path string) (file string, size int64, newest bool, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", 0, false, err
	}
	if !fi.IsDir() {
		return path, fi.Size(), false, nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return "", 0, false, err
	}
	type candidate struct {
		path string
		mod  int64
		size int64
	}
	var candidates []candidate
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		candidates = append(candidates, candidate{
			path: filepath.Join(path, entry.Name()),
			mod:  info.ModTime().UnixNano(),
			size: info.Size(),
		})
	}
	if len(candidates) == 0 {
		return "", 0, false, fmt.Errorf("no log files in directory")
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].mod > candidates[j].mod })
	best := candidates[0]
	return best.path, best.size, true, nil
}

func tailLines(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const maxRead = 4 << 20
	start := fi.Size() - maxRead
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, 0); err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	lines := make([]string, 0, n)
	for sc.Scan() {
		if start > 0 && len(lines) == 0 {
			// The first line may be partial when the tail started mid-file.
			start = 0
			continue
		}
		lines = append(lines, sc.Text())
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	if err := sc.Err(); err != nil {
		return lines, err
	}
	return lines, nil
}

func (r *Report) checkVictoriaLogs(g *alaye.Global, opts Options) {
	if g == nil || !g.Logging.Victoria.Enabled.Active() {
		return
	}
	raw := strings.TrimSpace(g.Logging.Victoria.URL)
	if raw == "" {
		raw = "http://localhost:9428"
	}
	target := targetAddress(raw, "http")
	if target == "" {
		r.add("Logs", "VictoriaLogs", Warn, "invalid VictoriaLogs URL "+raw, "fix logging.victoria.url")
		return
	}
	if opts.NoLive {
		r.add("Logs", "VictoriaLogs", Info, "configured at "+raw+" (not probed in offline mode)", "")
		return
	}
	conn, err := net.DialTimeout("tcp", target, opts.Timeout)
	if err != nil {
		r.add("Logs", "VictoriaLogs", Warn, "unreachable at "+raw+" ("+err.Error()+"); logs continue on stdout/file", "start VictoriaLogs or disable logging.victoria")
		return
	}
	_ = conn.Close()
	r.add("Logs", "VictoriaLogs", Pass, "reachable at "+raw, "")
}
