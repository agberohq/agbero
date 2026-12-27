package alaye

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"html/template"
	"reflect"
	"regexp"
	"sort"

	"github.com/agberohq/agbero/internal/core/expect"
)

const fingerprintTag = "fingerprint"

var (
	regexpType   = reflect.TypeFor[*regexp.Regexp]()
	templateType = reflect.TypeFor[*template.Template]()
	valueType    = reflect.TypeFor[expect.Value]()
)

// Fingerprint identifies the global settings route handlers are built from.
func (g *Global) Fingerprint() string {
	if g == nil {
		return ""
	}
	return fingerprint(*g)
}

// Fingerprint identifies a combination of config values, for deciding whether
// something built from them has to be rebuilt.
func Fingerprint(values ...any) string { return fingerprint(values...) }

// HostRouteKey identifies the handler for one route of one domain. Two hosts
// never share a key, even when their routes are configured identically: the
// handler carries the host's metrics labels, error pages and access rules.
func HostRouteKey(domain string, h *Host, r *Route) string {
	var pages ErrorPages
	if h != nil {
		pages = h.ErrorPages
	}
	return fingerprint(domain, pages, *r)
}

// fingerprint hashes every exported field of the given config values.
//
// It walks the structs instead of listing fields, so a setting added later is
// covered automatically. A hand-written list is what used to let edited headers,
// JWT issuers and OAuth domains keep serving the previous handler after a reload.
//
// Compiled regexes and templates are skipped (their source text is hashed), as
// are fields tagged `fingerprint:"-"`. Every write is length-prefixed so
// adjacent values cannot be confused with each other.
func fingerprint(values ...any) string {
	h := sha256.New()
	for _, v := range values {
		hashValue(h, reflect.ValueOf(v))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func hashLen(h hash.Hash, n int) {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(n))
	h.Write(buf[:])
}

func hashString(h hash.Hash, s string) {
	hashLen(h, len(s))
	h.Write([]byte(s))
}

func hashValue(h hash.Hash, v reflect.Value) {
	if !v.IsValid() {
		hashString(h, "nil")
		return
	}

	switch v.Type() {
	case regexpType, templateType:
		return
	case valueType:
		// Hash the resolved secret too, so a value rotated in the keeper or the
		// environment is picked up on the next reload.
		val := v.Interface().(expect.Value)
		hashString(h, string(val))
		hashString(h, val.String())
		return
	}

	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			hashString(h, "nil")
			return
		}
		hashValue(h, v.Elem())
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() || f.Tag.Get(fingerprintTag) == "-" {
				continue
			}
			hashString(h, f.Name)
			hashValue(h, v.Field(i))
		}
	case reflect.Slice, reflect.Array:
		hashLen(h, v.Len())
		for i := range v.Len() {
			hashValue(h, v.Index(i))
		}
	case reflect.Map:
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool {
			return fmt.Sprint(keys[i].Interface()) < fmt.Sprint(keys[j].Interface())
		})
		hashLen(h, len(keys))
		for _, k := range keys {
			hashValue(h, k)
			hashValue(h, v.MapIndex(k))
		}
	case reflect.String:
		hashString(h, v.String())
	case reflect.Func, reflect.Chan, reflect.UnsafePointer:
		return
	default:
		hashString(h, fmt.Sprint(v.Interface()))
	}
}
