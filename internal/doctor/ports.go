package doctor

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
)

type endpoint struct {
	addr   string
	labels []string
}

func (r *Report) checkPorts(g *alaye.Global, hosts map[string]*alaye.Host, opts Options) {
	endpoints := make(map[string]*endpoint)

	add := func(label, addr string) {
		addr = strings.TrimSpace(addr)
		if addr == "" || strings.HasSuffix(addr, ":0") {
			return
		}
		ep, ok := endpoints[addr]
		if !ok {
			ep = &endpoint{addr: addr}
			endpoints[addr] = ep
		}
		for _, existing := range ep.labels {
			if existing == label {
				return
			}
		}
		ep.labels = append(ep.labels, label)
	}

	for _, addr := range g.Bind.HTTP {
		add("http", addr)
	}
	for _, addr := range g.Bind.HTTPS {
		add("https", addr)
	}
	if g.Admin.Enabled.Active() {
		add("admin", g.Admin.Address)
	}
	if g.API.Enabled.Active() {
		add("api", g.API.Address)
	}
	if g.Admin.Pprof.Enabled.Active() {
		add("pprof", g.Admin.Pprof.Bind)
	}

	for _, key := range sortedHostKeys(hosts) {
		h := hosts[key]
		if h == nil {
			continue
		}
		label := hostLabel(key, h)
		for _, bind := range h.Bind {
			addr := strings.TrimSpace(bind)
			if addr == "" {
				continue
			}
			if !strings.Contains(addr, ":") {
				addr = ":" + addr
			}
			add("host "+label, addr)
		}
		for _, relay := range h.Relays {
			port := relay.Listen.Port
			if port <= 0 {
				continue
			}
			hostPart := strings.TrimSpace(relay.Listen.Address)
			addr := ":" + strconv.Itoa(port)
			if hostPart != "" {
				addr = net.JoinHostPort(hostPart, strconv.Itoa(port))
			}
			add("relay "+relay.Name, addr)
		}
	}

	if len(endpoints) == 0 {
		r.add("Ports", "Listeners", Info, "no TCP listeners are configured", "")
	} else {
		addrs := make([]string, 0, len(endpoints))
		for addr := range endpoints {
			addrs = append(addrs, addr)
		}
		sort.Strings(addrs)
		for _, addr := range addrs {
			ep := endpoints[addr]
			r.checkPort(ep, opts.Timeout)
		}
	}

	if g.Gossip.Enabled.Active() && g.Gossip.Port > 0 {
		r.add("Ports", "Gossip", Info,
			fmt.Sprintf("UDP :%d configured; UDP gossip is not probed by doctor", g.Gossip.Port), "")
	}
}

func (r *Report) checkPort(ep *endpoint, timeout time.Duration) {
	labels := strings.Join(ep.labels, ", ")
	dialAddr := dialTarget(ep.addr)
	if dialAddr == "" {
		r.add("Ports", labels, Fail, "invalid listener address "+ep.addr, "fix the bind address")
		return
	}

	conn, err := net.DialTimeout("tcp", dialAddr, timeout)
	if err == nil {
		_ = conn.Close()
		r.add("Ports", labels, Pass, "accepting TCP on "+ep.addr, "")
		return
	}

	ln, listenErr := net.Listen("tcp", ep.addr)
	if listenErr == nil {
		_ = ln.Close()
		r.add("Ports", labels, Fail, "not listening on "+ep.addr+" (port is free)", "start agbero and check the bind address")
		return
	}
	if strings.Contains(strings.ToLower(listenErr.Error()), "address already in use") {
		r.add("Ports", labels, Warn, "port "+ep.addr+" is in use but the TCP probe failed", "check the process owner, firewall, and IPv4/IPv6 bind")
		return
	}
	r.add("Ports", labels, Fail, "not listening on "+ep.addr+": "+listenErr.Error(), "check the bind address and privileges")
}

// dialTarget converts a configured bind address into a loopback-friendly
// address for a TCP probe. Wildcard binds are probed on loopback.
func dialTarget(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if !strings.Contains(addr, ":") {
			return net.JoinHostPort("127.0.0.1", addr)
		}
		return ""
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::", "[::]":
		host = "::1"
	}
	return net.JoinHostPort(host, port)
}
