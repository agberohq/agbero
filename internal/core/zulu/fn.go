package zulu

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/r3labs/diff/v3"

	"github.com/agberohq/agbero/internal/core/def"
)

func CutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return s, false
}

// Debounce returns a function that calls f only after delay since last call
func Debounce(delay time.Duration, f func()) func() {
	var timer *time.Timer
	return func() {
		if timer != nil {
			timer.Stop()
		}
		timer = time.AfterFunc(delay, f)
	}
}

func Diff(old, new any) []string {
	var changes []string
	changelog, _ := diff.Diff(old, new)
	for _, change := range changelog {
		path := strings.Join(change.Path, ".")
		changes = append(changes, fmt.Sprintf("%s: %v → %v", path, change.From, change.To))
	}
	return changes
}

// IsDisplayServerRunningLinux scans the active process entries in /proc to look for X11 or Wayland.
func IsDisplayServerRunningLinux() bool {
	// DISPLAY and WAYLAND_DISPLAY also cover X11 forwarding over SSH, while
	// scanning /proc only finds a locally running server.
	if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		return true
	}

	files, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}

	for _, file := range files {
		// Only numeric directory names are process IDs.
		if !file.IsDir() || file.Name()[0] < '0' || file.Name()[0] > '9' {
			continue
		}

		comm, err := os.ReadFile("/proc/" + file.Name() + "/comm")
		if err != nil {
			continue
		}

		procName := strings.TrimSpace(string(comm))
		if procName == "Xorg" || strings.Contains(procName, "wayland") {
			return true
		}
	}
	return false
}

func IsServerKeyTLS(key string) bool {
	return strings.HasPrefix(key, def.SchemeHTTPS)
}

func NormalizeHost(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(hostport)
}

func NormalizeSubject(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, def.Dot)
	s = strings.ToLower(s)

	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}

	s = strings.TrimPrefix(s, def.IPv6BracketOpen)
	s = strings.TrimSuffix(s, def.IPv6BracketClose)

	return s
}

func Or[T comparable](a ...T) T {
	var zero T
	for _, v := range a {
		if v != zero {
			return v
		}
	}
	return zero
}

func PortFree() int {
	addr, _ := net.ResolveTCPAddr("tcp", "localhost:0")
	l, _ := net.ListenTCP("tcp", addr)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func PortScan(bindHost string, port, maxPortRetries int) (int, error) {
	bindHost = Or(bindHost, "0.0.0.0")
	startPort := port
	if startPort == 0 {
		startPort = 1024
	}

	for i := range maxPortRetries {
		port := startPort + i
		addr := fmt.Sprintf("%s:%d", bindHost, port)

		listener, err := net.Listen("tcp", addr)
		if err == nil {
			_ = listener.Close()
			return port, nil
		}

		// Only warn on specific bind errors or first attempt
		if i == 0 {
			fmt.Printf("Warning: Port %d is busy, trying next available...\n", port)
		}
	}

	return 0, fmt.Errorf("failed to find a free port on %s after %d attempts", bindHost, maxPortRetries)
}

func ServerKey(addr string, tls bool) string {
	if tls {
		return def.SchemeHTTPS + addr
	}
	return def.SchemeHTTP + addr
}

// Truncate truncates the user agent string to a specified max length and appends "..." if truncation occurs.
func Truncate(ua string, maxLen int) string {
	if len(ua) <= maxLen {
		return ua
	}
	return ua[:maxLen] + "..."
}

// XXHash returns a base64url-encoded 8-byte hash of data using xxhash.
func XXHash(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], xxhash.Sum64(data))
	return base64.RawURLEncoding.EncodeToString(buf[:])
}
