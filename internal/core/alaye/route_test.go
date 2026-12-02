package alaye

import "testing"

func TestRouteValidateAllowsExposeOnly(t *testing.T) {
	r := &Route{
		Path: "/",
		Exposes: []Expose{{
			ID:        "dev",
			Via:       "alice",
			Path:      true,
			LocalHost: "papapa.localhost",
		}},
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("expose-only route should validate: %v", err)
	}
}

func TestRouteValidateRequiresEngineOrExpose(t *testing.T) {
	r := &Route{Path: "/"}
	if err := r.Validate(); err == nil {
		t.Fatal("empty route must still be rejected")
	}
}
