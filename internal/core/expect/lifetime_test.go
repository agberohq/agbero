package expect

import (
	"encoding/json"
	"testing"
	"time"
)

func TestLifetime_RoundTrip(t *testing.T) {
	for in, want := range map[string]Lifetime{
		"": 0, "0s": 0, "0": Forever(), "never": Forever(), "Permanent": Forever(),
		"24h": Lifetime(24 * time.Hour), "90": Lifetime(90 * time.Second),
	} {
		var got Lifetime
		if err := got.UnmarshalText([]byte(in)); err != nil || got != want {
			t.Errorf("%q = %v (%v), want %v", in, got, err, want)
		}
		text, _ := got.MarshalText()
		var again Lifetime
		if err := again.UnmarshalText(text); err != nil || again != want {
			t.Errorf("%q does not survive text %q", in, text)
		}
		js, _ := json.Marshal(got)
		if err := json.Unmarshal(js, &again); err != nil || again != want {
			t.Errorf("%q does not survive JSON %s", in, js)
		}
	}
	var l Lifetime
	if l.UnmarshalText([]byte("-5m")) == nil || l.UnmarshalText([]byte("soon")) == nil {
		t.Error("an invalid duration was accepted")
	}
}
