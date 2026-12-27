package firewall

import (
	"fmt"
	"net/http"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
)

const (
	defaultBanLifetime = expect.Lifetime(24 * time.Hour)
	modeMonitor        = "monitor"

	modeVerbose = "verbose"

	ruleTypeStatic = "static"
)

// banLifetime is the rule's own duration, else the default for its type, else a day.
func (e *Engine) banLifetime(rule alaye.Rule) expect.Lifetime {
	if rule.Duration.IsSet() {
		return rule.Duration
	}
	if d := e.defaults(rule).Duration; d.IsSet() {
		return d
	}
	return defaultBanLifetime
}

// defaults returns the configured defaults for the rule's type.
func (e *Engine) defaults(rule alaye.Rule) alaye.FirewallDefaultAction {
	if rule.Type == ruleTypeStatic {
		return e.cfg.Defaults.Static
	}
	return e.cfg.Defaults.Dynamic
}

func (e *Engine) handleAction(w http.ResponseWriter, r *http.Request, rule alaye.Rule, ruleName, reason string) {
	actionDef := e.resolveAction(rule)

	if actionDef.Mitigation == "add" || actionDef.Mitigation == "ban" {
		now := time.Now()
		ip := e.ipMgr.ClientIP(r)
		banRule := Rule{
			IP:        ip,
			Type:      BlockTypeSingle,
			Reason:    fmt.Sprintf("%s: %s", ruleName, reason),
			CreatedAt: now,
			ExpiresAt: e.banLifetime(rule).ExpiresAt(now),
		}
		_ = e.store.Add(banRule)
		e.logger.Fields("ip", ip, "rule", ruleName).Warn("ban added")
	}

	e.sendResponse(w, actionDef.Response, ruleName)
}

// observeOnly reports whether the engine must let a matching request through,
// logging what it would have done. The caller must then serve the request.
func (e *Engine) observeOnly(r *http.Request, ruleName string) bool {
	if e.cfg.Mode != modeVerbose && e.cfg.Mode != modeMonitor {
		return false
	}
	e.logger.Fields("mode", e.cfg.Mode, "rule", ruleName, "ip", e.ipMgr.ClientIP(r)).Warn("simulated block")
	return true
}

// rejectBanned answers a client that is already banned. It must not touch the
// store: re-adding the ban would replace its reason and extend its expiry on
// every request.
func (e *Engine) rejectBanned(w http.ResponseWriter, ban *Rule) {
	e.logger.Fields("ip", ban.IP, "reason", ban.Reason).Debug("banned client rejected")
	e.sendResponse(w, e.resolveAction(alaye.Rule{}).Response, "banned_ip")
}

// resolveAction finds the configured action for a rule, falling back to the
// default for its type, the default dynamic action and then to a plain 403 ban.
func (e *Engine) resolveAction(rule alaye.Rule) alaye.FirewallAction {
	var actionDef alaye.FirewallAction
	actionName := "ban"
	if rule.Action != "" {
		actionName = rule.Action
	} else if action := e.defaults(rule).Action; action != "" {
		actionName = action
	} else if e.cfg.Defaults.Dynamic.Action != "" {
		actionName = e.cfg.Defaults.Dynamic.Action
	}

	for _, a := range e.cfg.Actions {
		if a.Name == actionName {
			actionDef = a
			break
		}
	}

	if actionDef.Name == "" {
		actionDef = alaye.FirewallAction{
			Mitigation: "add",
			Response:   alaye.Response{StatusCode: 403},
		}
	}
	return actionDef
}

func (e *Engine) sendResponse(w http.ResponseWriter, resp alaye.Response, ruleName string) {
	if resp.Status.Inactive() {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	for k, v := range resp.Headers {
		w.Header().Set(k, v)
	}
	if resp.ContentType != "" {
		w.Header().Set("Content-Type", resp.ContentType)
	}
	w.WriteHeader(resp.StatusCode)

	if resp.Template != nil {
		data := map[string]any{"RuleName": ruleName, "Timestamp": time.Now().Unix()}
		if err := resp.Template.Execute(w, data); err != nil {
			e.logger.Error("template execution failed", "err", err, "rule", ruleName)
		}
	} else if resp.BodyTemplate != "" {
		w.Write([]byte(resp.BodyTemplate))
	}
}
