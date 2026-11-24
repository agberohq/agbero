package doctor

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
)

func (r *Report) checkConnections(g *alaye.Global, hosts map[string]*alaye.Host, opts Options) {
	r.checkAdmin(g, opts.Timeout)
	r.checkBackends(hosts, opts)
	r.checkRelayAgents(hosts, opts)
	if g.Gossip.Enabled.Active() && len(g.Gossip.Seeds) > 0 {
		r.add("Connections", "Gossip seeds", Info,
			fmt.Sprintf("%d seed(s) configured; gossip UDP is not probed", len(g.Gossip.Seeds)), "")
	}
}

func (r *Report) checkAdmin(g *alaye.Global, timeout time.Duration) {
	if !g.Admin.Enabled.Active() {
		r.add("Connections", "Admin endpoint", Info, "admin is disabled", "")
		return
	}
	base := dialTarget(g.Admin.Address)
	if base == "" {
		r.add("Connections", "Admin endpoint", Fail, "invalid admin address "+g.Admin.Address, "fix admin.address")
		return
	}
	httpClient := &http.Client{Timeout: timeout}
	httpsClient := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{ //nolint:gosec // local admin may use a self-signed cert
			InsecureSkipVerify: true,
		}},
	}

	type probe struct {
		scheme string
		client *http.Client
	}
	var errs []string
	for _, p := range []probe{{"http", httpClient}, {"https", httpsClient}} {
		healthURL := p.scheme + "://" + base + "/healthz"
		status, body, err := getURL(p.client, healthURL)
		if err != nil {
			errs = append(errs, p.scheme+": "+err.Error())
			continue
		}
		if status != http.StatusOK {
			errs = append(errs, fmt.Sprintf("%s: /healthz returned %d", p.scheme, status))
			continue
		}
		detail := fmt.Sprintf("%s /healthz returned %d %s", p.scheme, status, strings.TrimSpace(string(body)))
		checkStatus := Pass
		fix := ""
		statusURL := p.scheme + "://" + base + "/status"
		if st, stBody, err := getURL(p.client, statusURL); err == nil && st == http.StatusOK {
			var payload struct {
				Status string `json:"status"`
				Locked bool   `json:"locked"`
			}
			if json.Unmarshal(stBody, &payload) == nil {
				if payload.Locked {
					checkStatus = Warn
					fix = "unlock Keeper if admin/CLI actions need secrets"
					detail += "; Keeper is locked"
				} else {
					detail += "; Keeper is unlocked"
				}
			}
		}
		r.add("Connections", "Admin endpoint", checkStatus, detail, fix)
		return
	}
	r.add("Connections", "Admin endpoint", Fail, "admin is not responding: "+strings.Join(errs, "; "), "check the admin listener and firewall")
}

func getURL(client *http.Client, raw string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func (r *Report) checkBackends(hosts map[string]*alaye.Host, opts Options) {
	targets := make(map[string][]string)
	roots := make(map[string][]string)

	for _, key := range sortedHostKeys(hosts) {
		h := hosts[key]
		if h == nil {
			continue
		}
		label := hostLabel(key, h)
		for _, route := range h.Routes {
			if route.Enabled.Inactive() {
				continue
			}
			if !route.Backends.Enabled.Inactive() {
				for _, srv := range route.Backends.Servers {
					if srv.Enabled.Inactive() {
						continue
					}
					raw := srv.Address.String()
					if target := targetAddress(raw, "http"); target != "" {
						targets[target] = append(targets[target], label+" "+route.Path+" -> "+raw)
					}
				}
			}
			if route.Web.Enabled.Active() {
				root := strings.TrimSpace(route.Web.Root.String())
				if root != "" && root != "." {
					roots[root] = append(roots[root], label+" "+route.Path)
				}
			}
		}
	}

	r.checkTargets("Backends", targets, opts)
	r.checkRoots(roots, opts)
}

func (r *Report) checkRelayAgents(hosts map[string]*alaye.Host, opts Options) {
	targets := make(map[string][]string)
	for _, key := range sortedHostKeys(hosts) {
		h := hosts[key]
		if h == nil {
			continue
		}
		label := hostLabel(key, h)
		for _, agent := range h.Agents {
			if target := targetAddress(agent.Relay, "https"); target != "" {
				targets[target] = append(targets[target], label+" agent "+agent.Name+" -> "+agent.Relay)
			}
		}
	}
	r.checkTargets("Relay agents", targets, opts)
}

func (r *Report) checkTargets(name string, targets map[string][]string, opts Options) {
	if len(targets) == 0 {
		r.add("Connections", name, Info, "none configured", "")
		return
	}
	keys := make([]string, 0, len(targets))
	for key := range targets {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	up, total := 0, len(keys)
	down := make([]string, 0)
	for _, target := range keys {
		conn, err := net.DialTimeout("tcp", target, opts.Timeout)
		if err == nil {
			_ = conn.Close()
			up++
			continue
		}
		why := err.Error()
		if strings.Contains(strings.ToLower(why), "connection refused") {
			why = "connection refused"
		}
		down = append(down, fmt.Sprintf("%s (%s)", target, why))
	}

	status, fix := Pass, ""
	switch {
	case up == 0:
		status, fix = Fail, "start the target or fix the address/port"
	case up < total:
		status, fix = Warn, "some targets are unreachable; check the backend processes"
	}
	detail := fmt.Sprintf("%d/%d reachable", up, total)
	if len(down) > 0 {
		show := down
		if !opts.Verbose && len(show) > 3 {
			show = append(append([]string{}, show[:3]...), fmt.Sprintf("(+%d more)", len(down)-3))
		}
		detail += "; down: " + strings.Join(show, "; ")
	}
	r.add("Connections", name, status, detail, fix)
}

func (r *Report) checkRoots(roots map[string][]string, opts Options) {
	if len(roots) == 0 {
		r.add("Connections", "Web roots", Info, "none configured", "")
		return
	}
	keys := make([]string, 0, len(roots))
	for key := range roots {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	ok := 0
	bad := make([]string, 0)
	for _, root := range keys {
		if fi, err := os.Stat(root); err != nil {
			bad = append(bad, root+": "+err.Error())
			continue
		} else if !fi.IsDir() {
			bad = append(bad, root+": not a directory")
			continue
		}
		ok++
	}
	status, fix := Pass, ""
	switch {
	case ok == 0:
		status, fix = Fail, "create the web root or fix web.root"
	case len(bad) > 0:
		status, fix = Warn, "some web roots are missing"
	}
	detail := fmt.Sprintf("%d/%d readable", ok, len(keys))
	if len(bad) > 0 {
		show := bad
		if !opts.Verbose && len(show) > 3 {
			show = append(append([]string{}, show[:3]...), fmt.Sprintf("(+%d more)", len(bad)-3))
		}
		detail += "; missing: " + strings.Join(show, "; ")
	}
	r.add("Connections", "Web roots", status, detail, fix)
}

// targetAddress converts a backend/agent address to a host:port dial target.
// A scheme is stripped and an omitted default port is supplied.
func targetAddress(raw, defaultScheme string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "unix:") {
		return ""
	}
	host := raw
	scheme := ""
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return ""
		}
		host = u.Host
		scheme = u.Scheme
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		port := "80"
		if scheme == "https" || (scheme == "" && defaultScheme == "https") {
			port = "443"
		}
		host = net.JoinHostPort(host, port)
	}
	return host
}
