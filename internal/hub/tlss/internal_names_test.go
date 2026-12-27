package tlss

import "testing"

func TestLikelyInternal(t *testing.T) {
	m := &Manager{}
	for name, want := range map[string]bool{
		"ca": true, "acme_account": true, "admin": true, "admin.localhost": true,
		"cars": false, "cars.example.com": false, "administration.example.com": false, "acme.example.com": false,
	} {
		if got := m.LikelyInternal(name); got != want {
			t.Errorf("LikelyInternal(%q) = %v, want %v", name, got, want)
		}
	}
}
