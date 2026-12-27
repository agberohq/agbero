package alaye

import (
	"reflect"
	"strconv"
	"strings"

	"github.com/olekukonko/errors"

	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/core/expect"
)

// Reads of a config show a placeholder instead of each credential. The two
// functions here keep a placeholder from ever becoming the credential: stored as
// a JWT secret, for example, it would be a signing key that everyone knows.

const userSeparator = ":"

// checkSecrets does the same for secret fields only. It runs on every loaded
// config: a signing key of "[REDACTED]" would accept forged tokens.
func (h *Host) checkSecrets() error {
	return placeholderError(findPlaceholder(reflect.ValueOf(*h), "", true))
}

// CheckSecrets fails if a secret of the route is only a placeholder.
func (r *Route) CheckSecrets() error {
	return placeholderError(findPlaceholder(reflect.ValueOf(*r), "", true))
}

// Secrets returns the secret values of a route by their position in it. The JSON
// form of a route hides them, so a sender that means to share them with another
// node passes them along separately.
func (r *Route) Secrets() map[string]string {
	secrets := make(map[string]string)
	visitSecrets(reflect.ValueOf(r).Elem(), "", func(at string, v expect.Value) expect.Value {
		if v != "" {
			secrets[at] = string(v)
		}
		return v
	})
	return secrets
}

// SetSecrets puts back the values returned by Secrets.
func (r *Route) SetSecrets(secrets map[string]string) {
	visitSecrets(reflect.ValueOf(r).Elem(), "", func(at string, v expect.Value) expect.Value {
		if secret, ok := secrets[at]; ok {
			return expect.Value(secret)
		}
		return v
	})
}

// RejectPlaceholders fails if a config sent by a client still holds a
// placeholder, which would otherwise be stored as the credential itself.
func RejectPlaceholders(h *Host) error {
	return placeholderError(findPlaceholder(reflect.ValueOf(h), "", false))
}

// RestoreSecrets replaces the placeholders in incoming with the credentials of
// the stored host, so that reading a host, editing it and writing it back keeps
// them. It walks every field, so a credential added later is covered as well.
// It reports whether it replaced anything.
func RestoreSecrets(stored, incoming *Host) bool {
	if stored == nil || incoming == nil {
		return false
	}
	for i := range incoming.Routes {
		in := &incoming.Routes[i]
		ex := matchRoute(stored.Routes, in.Path, i)
		// Older clients were never shown the users, so an enabled block without
		// any means "unchanged".
		if ex != nil && in.BasicAuth.Enabled.Active() && len(in.BasicAuth.Users) == 0 {
			in.BasicAuth.Users = append([]string(nil), ex.BasicAuth.Users...)
		}
		if ex != nil && in.Protect.Enabled.Active() && len(in.Protect.Users) == 0 {
			in.Protect.Users = append([]string(nil), ex.Protect.Users...)
		}
	}
	return restore(reflect.ValueOf(incoming).Elem(), reflect.ValueOf(stored).Elem())
}

// findPlaceholder returns the config path of the first placeholder, or "".
func findPlaceholder(v reflect.Value, at string, secretsOnly bool) string {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			return findPlaceholder(v.Elem(), at, secretsOnly)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			field := v.Type().Field(i)
			if !field.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(field.Tag.Get("hcl"), ",")
			if found := findPlaceholder(v.Field(i), strings.TrimPrefix(at+"."+name, "."), secretsOnly); found != "" {
				return found
			}
		}
	case reflect.String:
		if (!secretsOnly || v.Type() == valueType) && isPlaceholder(v.String()) {
			return at
		}
	case reflect.Slice:
		for i := range v.Len() {
			if found := findPlaceholder(v.Index(i), at, secretsOnly); found != "" {
				return found
			}
		}
	case reflect.Map:
		for _, key := range v.MapKeys() {
			if found := findPlaceholder(v.MapIndex(key), at+"."+key.String(), secretsOnly); found != "" {
				return found
			}
		}
	}
	return ""
}

// isPlaceholder reports whether s stands for a hidden credential, including one
// user entry whose password hash is hidden ("ada:***").
func isPlaceholder(s string) bool {
	s = strings.TrimSpace(s)
	return s == def.RedactedValue || s == expect.RedactedText || strings.HasSuffix(s, userSeparator+def.RedactedValue)
}

// matchElem finds the stored counterpart of a list element: blocks by path or
// name, user entries by user name, anything else by position.
func matchElem(elem, stored reflect.Value, idx int) reflect.Value {
	if elem.Kind() == reflect.String {
		name, _, isUser := strings.Cut(elem.String(), userSeparator+def.RedactedValue)
		for i := range stored.Len() {
			if isUser && strings.HasPrefix(stored.Index(i).String(), name+userSeparator) {
				return stored.Index(i)
			}
		}
		return reflect.Value{}
	}
	if elem.Kind() == reflect.Struct {
		for _, id := range []string{"Path", "Name"} {
			field := elem.FieldByName(id)
			if !field.IsValid() || field.Kind() != reflect.String {
				continue
			}
			for i := range stored.Len() {
				if stored.Index(i).FieldByName(id).String() == field.String() {
					return stored.Index(i)
				}
			}
			// Only a route may have been renamed; any other unknown name is new.
			if elem.Type() != reflect.TypeFor[Route]() {
				return reflect.Value{}
			}
			break
		}
	}
	if idx < stored.Len() {
		return stored.Index(idx)
	}
	return reflect.Value{}
}

// matchRoute finds a route by path, then by position in case it was renamed.
func matchRoute(routes []Route, path string, idx int) *Route {
	for i := range routes {
		if routes[i].Path == path {
			return &routes[i]
		}
	}
	if idx < len(routes) {
		return &routes[idx]
	}
	return nil
}

func placeholderError(at string) error {
	if at == "" {
		return nil
	}
	return errors.Newf("%s holds a placeholder instead of the real value; set it again", at)
}

// redactUsers hides the password hash of each "name:hash" entry. A reference to
// the secret store is not a credential and stays readable.
func redactUsers(users []string) []string {
	out := make([]string, 0, len(users))
	for _, u := range users {
		if !expect.Value(u).IsSecretStoreRef() {
			name, _, _ := strings.Cut(u, userSeparator)
			u = name + userSeparator + def.RedactedValue
		}
		out = append(out, u)
	}
	return out
}

func restore(in, ex reflect.Value) (changed bool) {
	switch in.Kind() {
	case reflect.Pointer:
		return !in.IsNil() && !ex.IsNil() && restore(in.Elem(), ex.Elem())
	case reflect.Struct:
		for i := range in.NumField() {
			if in.Type().Field(i).IsExported() && restore(in.Field(i), ex.Field(i)) {
				changed = true
			}
		}
	case reflect.String:
		s, stored := in.String(), ex.String()
		if s == stored {
			return false
		}
		if isPlaceholder(s) || (strings.Contains(stored, def.ProtocolSeparator) && s == redactURLUserinfo(stored)) {
			in.SetString(stored)
			return true
		}
	case reflect.Slice:
		for i := range in.Len() {
			if match := matchElem(in.Index(i), ex, i); match.IsValid() && restore(in.Index(i), match) {
				changed = true
			}
		}
	case reflect.Map:
		return restoreMap(in, ex)
	}
	return changed
}

func restoreMap(in, ex reflect.Value) (changed bool) {
	if in.Type().Elem().Kind() != reflect.String {
		return false
	}
	// A map whose keys are hidden too is shown as a single placeholder pair.
	whole := reflect.ValueOf(def.RedactedValue)
	if hidden := in.MapIndex(whole); in.Len() == 1 && hidden.IsValid() && hidden.String() == def.RedactedValue {
		in.Clear()
		for _, key := range ex.MapKeys() {
			in.SetMapIndex(key, ex.MapIndex(key))
		}
		return true
	}
	for _, key := range in.MapKeys() {
		if stored := ex.MapIndex(key); stored.IsValid() && isPlaceholder(in.MapIndex(key).String()) {
			in.SetMapIndex(key, stored)
			changed = true
		}
	}
	return changed
}

// visitSecrets calls fn for every secret in v and stores what it returns.
func visitSecrets(v reflect.Value, at string, fn func(at string, v expect.Value) expect.Value) {
	if v.Type() == valueType {
		v.SetString(string(fn(at, expect.Value(v.String()))))
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		// Compiled regexes and templates hold no secrets and are not ours to walk.
		if !v.IsNil() && v.Type() != regexpType && v.Type() != templateType {
			visitSecrets(v.Elem(), at, fn)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if field := v.Type().Field(i); field.IsExported() {
				visitSecrets(v.Field(i), at+"."+field.Name, fn)
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			visitSecrets(v.Index(i), at+"."+strconv.Itoa(i), fn)
		}
	case reflect.Map:
		if v.Type().Elem() != valueType {
			return
		}
		for _, key := range v.MapKeys() {
			secret := fn(at+"."+key.String(), expect.Value(v.MapIndex(key).String()))
			v.SetMapIndex(key, reflect.ValueOf(secret))
		}
	}
}
