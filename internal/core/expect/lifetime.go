package expect

import (
	"encoding"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	lifetimeForever     Lifetime = -1
	lifetimeForeverText          = "0"
)

var (
	_ encoding.TextUnmarshaler = (*Lifetime)(nil)
	_ encoding.TextMarshaler   = (*Lifetime)(nil)
	_ json.Unmarshaler         = (*Lifetime)(nil)
	_ json.Marshaler           = (*Lifetime)(nil)
)

// Lifetime is a duration that can also be "never expires". The zero value means
// not configured, so that a default can apply.
type Lifetime time.Duration

// ExpiresAt returns when a lifetime starting at from ends; zero means never.
func (l Lifetime) ExpiresAt(from time.Time) time.Time {
	if l < 0 {
		return time.Time{}
	}
	return from.Add(time.Duration(l))
}

func (l Lifetime) IsSet() bool { return l != 0 }

func (l Lifetime) MarshalJSON() ([]byte, error) { return json.Marshal(l.String()) }

func (l Lifetime) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// String returns the text UnmarshalText reads back; it is empty when unset.
func (l Lifetime) String() string {
	switch {
	case l == 0:
		return ""
	case l < 0:
		return lifetimeForeverText
	}
	return time.Duration(l).String()
}

func (l *Lifetime) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch value := v.(type) {
	case nil:
		*l = 0
		return nil
	case string:
		return l.UnmarshalText([]byte(value))
	case float64:
		return l.UnmarshalText(b)
	}
	return fmt.Errorf("invalid duration json type")
}

// UnmarshalText accepts a Duration, or "0", "never" or "permanent" for no expiry.
// "0s" means not configured: earlier versions wrote it for an unset duration when
// they saved a host file, and those rules must not turn permanent.
func (l *Lifetime) UnmarshalText(text []byte) error {
	switch strings.ToLower(strings.TrimSpace(string(text))) {
	case lifetimeForeverText, "never", "permanent":
		*l = lifetimeForever
		return nil
	}
	var d Duration
	if err := d.UnmarshalText(text); err != nil {
		return err
	}
	if d < 0 {
		return fmt.Errorf("duration must not be negative: %s", text)
	}
	*l = Lifetime(d)
	return nil
}

// Forever returns the Lifetime that never expires.
func Forever() Lifetime { return lifetimeForever }
