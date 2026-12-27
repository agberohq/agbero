package firewall

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/olekukonko/ll"
	"github.com/yl2chen/cidranger"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/woos"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/pkg/bot"
	"github.com/agberohq/agbero/internal/pkg/ja3"
)

type Inspector struct {
	Req      *http.Request
	Body     []byte
	IP       string
	ParsedIP net.IP
	IsBot    bool
	// Fingerprint is the JA3 MD5 hash for this connection.
	// Empty for plain HTTP connections — JA3 rules silently skip non-TLS.
	Fingerprint string
	Logger      *ll.Logger
}

type readCloserWrapper struct {
	io.Reader
	io.Closer
}

type Config struct {
	Firewall       *alaye.Firewall
	TrustedProxies []string
	DataDir        expect.Folder
	Logger         *ll.Logger
	IPMgr          *zulu.IPManager
	SharedState    woos.SharedState
	BotChecker     *bot.Checker

	// Store, when non-nil, is adopted instead of opening DataDir/firewall.db.
	// Config reload uses it to hand the open bolt database to the replacement
	// engine: bbolt takes an exclusive file lock, so the file cannot be reopened
	// while the draining engine still holds it.
	Store *Store
}

type Engine struct {
	cfg             *alaye.Firewall
	store           *Store
	counters        *Counters
	logger          *ll.Logger
	whitelistRanger cidranger.Ranger
	blacklistRanger cidranger.Ranger
	trustedRanger   cidranger.Ranger
	ipMgr           *zulu.IPManager
	sharedState     woos.SharedState
	botChecker      *bot.Checker
	closed          atomic.Bool
}

// New establishes deep packet inspection rules for perimeter security.
// It orchestrates whitelists, persistent local bans, and distributed dynamic thresholds.
func New(cfg Config) (*Engine, error) {
	if cfg.Firewall == nil || cfg.Firewall.Status.Inactive() {
		return nil, nil
	}
	if err := cfg.Firewall.Validate(); err != nil {
		return nil, err
	}

	store := cfg.Store
	if store == nil {
		if !cfg.DataDir.IsSet() {
			return nil, def.ErrDataDirNotSet
		}
		var err error
		store, err = NewStore(cfg.DataDir, cfg.Logger)
		if err != nil {
			return nil, fmt.Errorf("firewall store init: %w", err)
		}
	} else {
		// Adopted from the engine being replaced: take a reference so this
		// engine's Close() cannot pull the database out from under it.
		store.Retain()
	}
	ipMgr := cfg.IPMgr
	if ipMgr == nil {
		ipMgr = zulu.IP
	}
	botChecker := cfg.BotChecker
	if botChecker == nil {
		var err error
		botChecker, err = bot.NewChecker(def.CacheMaxBot)
		if err != nil {
			_ = store.Close() // release the reference we took/created
			return nil, fmt.Errorf("firewall bot checker init: %w", err)
		}
	}
	e := &Engine{
		cfg:             cfg.Firewall,
		store:           store,
		counters:        NewCounters(),
		logger:          cfg.Logger.Namespace("firewall"),
		whitelistRanger: cidranger.NewPCTrieRanger(),
		blacklistRanger: cidranger.NewPCTrieRanger(),
		trustedRanger:   cidranger.NewPCTrieRanger(),
		ipMgr:           ipMgr,
		sharedState:     cfg.SharedState,
		botChecker:      botChecker,
	}
	if err := e.loadStaticRules(); err != nil {
		store.Close()
		return nil, err
	}
	if err := e.loadTrustedProxies(cfg.TrustedProxies); err != nil {
		store.Close()
		return nil, err
	}
	return e, nil
}

// Block adds an IP or CIDR range to the persistent ban store. A duration of zero
// or less means the ban never expires.
func (e *Engine) Block(ip, reason string, duration time.Duration) error {
	key, kind := normalizeTarget(ip)
	now := time.Now()
	rule := Rule{IP: key, Type: kind, Reason: reason, CreatedAt: now}
	if duration > 0 {
		rule.ExpiresAt = now.Add(duration)
	}
	return e.store.Add(rule)
}

// ClearStore removes all ban rules from the persistent store.
func (e *Engine) ClearStore() error {
	if e == nil || e.store == nil {
		return nil
	}
	return e.store.Clear()
}

func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	// One release per engine, regardless of how many times Close is called.
	if !e.closed.CompareAndSwap(false, true) {
		return nil
	}
	e.counters.Stop()
	if e.store == nil {
		return nil
	}
	return e.store.Close()
}

// Handler actively checks every packet traversing the mesh configuration boundaries.
// Applies immediate dropping or payload capturing dependent on rule expressions.
func (e *Engine) Handler(next http.Handler, contextRoute *alaye.FirewallRoute) http.Handler {
	if e == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := e.ipMgr.ClientIP(r)

		if e.checkRanger(e.trustedRanger, ip) {
			next.ServeHTTP(w, r)
			return
		}
		if ban, err := e.store.GetBan(ip); err == nil {
			if e.observeOnly(r, "banned_ip") {
				next.ServeHTTP(w, r)
				return
			}
			e.rejectBanned(w, ban)
			return
		}
		if e.checkRanger(e.whitelistRanger, ip) {
			next.ServeHTTP(w, r)
			return
		}
		if e.checkRanger(e.blacklistRanger, ip) {
			if e.observeOnly(r, "static_blacklist") {
				next.ServeHTTP(w, r)
				return
			}
			// The config is the record here: storing a ban as well would keep the
			// address blocked after it is taken off the list.
			e.logger.Fields("ip", ip, "rule", "static_blacklist").Debug("listed address rejected")
			e.sendResponse(w, e.resolveAction(alaye.Rule{Type: ruleTypeStatic}).Response, "static_blacklist")
			return
		}
		var bodySample []byte
		if e.shouldInspectBody(r) {
			var err error
			bodySample, err = e.peekBody(r)
			if err != nil {
				e.logger.Debug("failed to peek body", "err", err)
			}
		}
		parsedIP := net.ParseIP(ip)
		fp, _ := ja3.Get(r.RemoteAddr)
		inspector := &Inspector{
			Req:         r,
			Body:        bodySample,
			IP:          ip,
			ParsedIP:    parsedIP,
			IsBot:       e.botChecker.IsBot(r.UserAgent()),
			Fingerprint: fp,
			Logger:      e.logger,
		}
		runGlobal := true
		if contextRoute != nil && contextRoute.IgnoreGlobal {
			runGlobal = false
		}
		if runGlobal && e.cfg.Rules != nil {
			if matched, rule := e.evaluateRules(e.cfg.Rules, inspector); matched {
				if rule.Type == "whitelist" || e.observeOnly(r, rule.Name) {
					next.ServeHTTP(w, r)
					return
				}
				e.handleAction(w, r, rule, rule.Name, "global_rule_match")
				return
			}
		}
		if contextRoute != nil && contextRoute.Status.Active() && contextRoute.Rules != nil {
			if matched, rule := e.evaluateRules(contextRoute.Rules, inspector); matched {
				if rule.Type == "whitelist" || e.observeOnly(r, rule.Name) {
					next.ServeHTTP(w, r)
					return
				}
				e.handleAction(w, r, rule, rule.Name, "route_rule_match")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// List returns all active ban rules from the persistent store.
func (e *Engine) List() ([]Rule, error) {
	if e == nil || e.store == nil {
		return nil, nil
	}
	return e.store.LoadAll()
}

// PruneStore removes expired ban rules from the persistent store.
func (e *Engine) PruneStore() (int, error) {
	if e == nil || e.store == nil {
		return 0, nil
	}
	return e.store.PruneExpired()
}

// Store exposes the underlying ban store so a replacement engine can adopt it
// during a config reload (see Config.Store).
func (e *Engine) Store() *Store {
	if e == nil {
		return nil
	}
	return e.store
}

// Unblock removes an IP or CIDR range from the persistent ban store.
func (e *Engine) Unblock(ip string) error {
	key, _ := normalizeTarget(ip)
	if key != ip {
		// Bans written before keys were normalized keep their original spelling.
		if err := e.store.Remove(ip); err != nil {
			return err
		}
	}
	return e.store.Remove(key)
}

func (e *Engine) checkCondition(c alaye.Condition, in *Inspector) bool {
	if c.Enabled.NotActive() {
		return false
	}
	var val string
	switch c.Location {
	case "ip":
		val = in.IP
	case "path", "uri":
		val = in.Req.URL.Path
	case "method":
		val = in.Req.Method
	case "header", "headers":
		val = in.Req.Header.Get(c.Key)
	case "query":
		val = in.Req.URL.Query().Get(c.Key)
	case "body":
		if len(in.Body) > 0 {
			val = string(in.Body)
		}
	case "bot":
		if in.IsBot {
			val = "true"
		} else {
			val = "false"
		}
	}
	if c.IgnoreCase {
		val = strings.ToLower(val)
	}
	match := false
	if c.Compiled != nil {
		match = c.Compiled.MatchString(val)
	} else if c.Pattern != "" {
		if re, err := regexp.Compile(c.Pattern); err == nil {
			match = re.MatchString(val)
		} else {
			e.logger.Debug("invalid regex pattern in rule", "pattern", c.Pattern)
			return false
		}
	} else {
		target := c.Value
		if c.IgnoreCase {
			target = strings.ToLower(target)
		}
		switch c.Operator {
		case "contains":
			match = strings.Contains(val, target)
		case "prefix":
			match = strings.HasPrefix(val, target)
		case "suffix":
			match = strings.HasSuffix(val, target)
		case "empty":
			match = val == ""
		case "missing":
			match = val == ""
		default:
			match = val == target
		}
	}
	if c.Negate {
		return !match
	}
	return match
}

func (e *Engine) checkMatch(m alaye.Match, in *Inspector) bool {
	if len(m.IP) > 0 {
		found := false
		for _, ipStr := range m.IP {
			if strings.Contains(ipStr, "/") {
				_, netCIDR, _ := net.ParseCIDR(ipStr)
				if netCIDR != nil && in.ParsedIP != nil && netCIDR.Contains(in.ParsedIP) {
					found = true
					break
				}
			} else {
				if ipStr == in.IP {
					found = true
					break
				}
			}
		}
		if !found {
			return false
		}
	}
	if len(m.Methods) > 0 {
		found := false
		for _, method := range m.Methods {
			if strings.EqualFold(method, in.Req.Method) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(m.Path) > 0 {
		found := false
		for _, p := range m.Path {
			if strings.HasPrefix(in.Req.URL.Path, p) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(m.Any) > 0 {
		matchAny := false
		for _, c := range m.Any {
			if e.checkCondition(c, in) {
				matchAny = true
				break
			}
		}
		if !matchAny {
			return false
		}
	}
	if len(m.All) > 0 {
		for _, c := range m.All {
			if !e.checkCondition(c, in) {
				return false
			}
		}
	}
	if len(m.None) > 0 {
		for _, c := range m.None {
			if e.checkCondition(c, in) {
				return false
			}
		}
	}

	// JA3 fingerprint check — only evaluated for TLS connections.
	// If the JA3 list is configured but the connection has no fingerprint
	// (plain HTTP), the rule cannot fire — return false immediately.
	if len(m.JA3) > 0 {
		if in.Fingerprint == "" {
			// Plain HTTP — JA3 rules are TLS-only; this rule does not match.
			return false
		}
		matched := false
		for _, fp := range m.JA3 {
			if fp == in.Fingerprint {
				matched = true
				break
			}
		}
		mode := m.JA3Mode
		if mode == "" {
			mode = "deny"
		}
		switch mode {
		case "deny":
			if matched {
				in.Logger.Fields(
					"fingerprint", in.Fingerprint,
					"mode", "deny",
				).Debug("firewall: JA3 deny match")
				return true
			}
			return false
		case "allow":
			if !matched {
				in.Logger.Fields(
					"fingerprint", in.Fingerprint,
					"mode", "allow",
				).Debug("firewall: JA3 allowlist miss")
				return true
			}
			return false
		}
	}

	return true
}

func (e *Engine) checkRanger(ranger cidranger.Ranger, ip string) bool {
	netIP := net.ParseIP(ip)
	if netIP == nil {
		return false
	}
	contains, _ := ranger.Contains(netIP)
	return contains
}

func (e *Engine) checkThreshold(rule alaye.Rule, in *Inspector) bool {
	t := rule.Match.Threshold
	if t == nil || t.Enabled.NotActive() {
		return true
	}
	key := in.IP
	if after, ok := strings.CutPrefix(t.TrackBy, "header:"); ok {
		key = in.Req.Header.Get(after)
	} else if after, ok := strings.CutPrefix(t.TrackBy, "cookie:"); ok {
		if cookie, err := in.Req.Cookie(after); err == nil {
			key = cookie.Value
		}
	}
	if rule.Match.Extract != nil && rule.Match.Extract.Enabled.Active() && rule.Match.Extract.Regex != nil {
		var src string
		switch rule.Match.Extract.From {
		case "body":
			src = string(in.Body)
		case "query":
			src = in.Req.URL.RawQuery
		}
		matches := rule.Match.Extract.Regex.FindStringSubmatch(src)
		if len(matches) > 1 {
			hash := sha256.Sum256([]byte(matches[1]))
			key = key + ":" + hex.EncodeToString(hash[:8])
		}
	}
	if key == "" {
		return false
	}
	var count int64
	var err error
	if e.sharedState != nil {
		count, err = e.sharedState.Increment(in.Req.Context(), "fw:"+rule.Name+":"+key, t.Window.StdDuration())
		if err != nil {
			e.logger.Debug("redis shared state increment failed, failing open", "err", err)
			return false
		}
	} else {
		count = e.counters.Increment(rule.Name, key, t.Window.StdDuration())
	}
	return count >= int64(t.Count)
}

func (e *Engine) evaluateRules(rules []alaye.Rule, in *Inspector) (bool, alaye.Rule) {
	for _, rule := range rules {
		if !rule.Match.Enabled.Active() {
			continue
		}
		if e.checkMatch(rule.Match, in) {
			if rule.Type == "dynamic" && rule.Match.Threshold != nil && rule.Match.Threshold.Enabled.Active() {
				triggered := e.checkThreshold(rule, in)
				if !triggered {
					continue
				}
			}
			return true, rule
		}
	}
	return false, alaye.Rule{}
}

func (e *Engine) loadStaticRules() error {
	for _, r := range e.cfg.Rules {
		if r.Type != "static" && r.Type != "whitelist" {
			continue
		}
		if len(r.Match.IP) > 0 {
			target := e.blacklistRanger
			if r.Type == "whitelist" {
				target = e.whitelistRanger
			}
			for _, ipCidr := range r.Match.IP {
				if !strings.Contains(ipCidr, "/") {
					ipCidr += "/32"
				}
				_, network, err := net.ParseCIDR(ipCidr)
				if err == nil {
					_ = target.Insert(cidranger.NewBasicRangerEntry(*network))
				}
			}
		}
	}
	return nil
}

// loadTrustedProxies populates the trusted ranger from Security.TrustedProxies.
// Any IP in this set bypasses all WAF checks entirely.
func (e *Engine) loadTrustedProxies(proxies []string) error {
	for _, cidr := range proxies {
		if !strings.Contains(cidr, "/") {
			cidr += "/32"
		}
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("firewall: invalid trusted proxy CIDR %q: %w", cidr, err)
		}
		if err := e.trustedRanger.Insert(cidranger.NewBasicRangerEntry(*network)); err != nil {
			return fmt.Errorf("firewall: failed to insert trusted proxy %q: %w", cidr, err)
		}
	}
	return nil
}

func (e *Engine) peekBody(r *http.Request) ([]byte, error) {
	limit := e.cfg.MaxInspectBytes
	if r.ContentLength > 0 && r.ContentLength < limit {
		limit = r.ContentLength
	}
	sample := make([]byte, limit)
	n, err := io.ReadFull(r.Body, sample)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	sample = sample[:n]
	r.Body = &readCloserWrapper{
		Reader: io.MultiReader(bytes.NewReader(sample), r.Body),
		Closer: r.Body,
	}
	return sample, nil
}

func (e *Engine) shouldInspectBody(r *http.Request) bool {
	if !e.cfg.InspectBody {
		return false
	}
	if r.ContentLength == 0 {
		return false
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" && len(e.cfg.InspectContentTypes) > 0 {
		return false
	}
	for _, allowed := range e.cfg.InspectContentTypes {
		if strings.Contains(ct, allowed) {
			return true
		}
	}
	return false
}
