package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/zulu"
)

// probeWriter records the Set*Deadline calls that would have reached the
// http.Server connection, standing in for the real *http.response.
type probeWriter struct {
	header http.Header
	calls  []string
}

func (p *probeWriter) Header() http.Header         { return p.header }
func (p *probeWriter) Write(b []byte) (int, error) { return len(b), nil }
func (p *probeWriter) WriteHeader(int)             {}
func (p *probeWriter) SetWriteDeadline(time.Time) error {
	p.calls = append(p.calls, "write")
	return nil
}
func (p *probeWriter) SetReadDeadline(time.Time) error {
	p.calls = append(p.calls, "read")
	return nil
}

func streamRoute() *alaye.Route {
	return &alaye.Route{
		Path: "/",
		Backends: alaye.Backend{
			Servers: []alaye.Server{{
				Address:   expect.Address("http://127.0.0.1:1"),
				Streaming: alaye.Streaming{Enabled: expect.Active},
			}},
		},
	}
}

// The route's outermost wrapper must clear the server deadlines itself: the
// Coraza WAF middleware wraps the ResponseWriter without Unwrap(), so the
// backend cannot reach the connection via http.ResponseController. Without
// this, every media pull longer than the global write timeout (60s) was cut.
func TestWrapHandler_StreamingRouteClearsConnectionDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name      string
		streaming bool
		want      []string
	}{
		{name: "streaming", streaming: true, want: []string{"write", "read"}},
		{name: "non-streaming", streaming: false, want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NewTestConfig(t)
			route := &alaye.Route{Path: "/"}
			if tc.streaming {
				route = streamRoute()
			}

			primary := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
			h := wrapHandler(cfg, route, primary)

			pw := &probeWriter{header: http.Header{}}
			req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
			h.ServeHTTP(&zulu.ResponseWriter{ResponseWriter: pw}, req)

			got := map[string]bool{}
			for _, c := range pw.calls {
				got[c] = true
			}
			for _, want := range []string{"write", "read"} {
				if tc.streaming != got[want] {
					t.Fatalf("deadline %q cleared=%v, want %v (calls=%v)", want, got[want], tc.streaming, pw.calls)
				}
			}
		})
	}
}

// SSE responses must outlive the listener WriteTimeout even when the route has
// not opted into `streaming`. On HTTP/2 the WriteTimeout is a per-stream timer
// armed at stream creation; the stream is reset with INTERNAL_ERROR and Chrome
// reports ERR_HTTP2_PROTOCOL_ERROR 200 (OK) — the notification stream bug.
func TestWrapHandler_SSEClearsDeadlinesWithoutStreamingFlag(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
		wantCleared bool
	}{
		{"event-stream", "text/event-stream", true},
		{"json", "application/json", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NewTestConfig(t)
			route := &alaye.Route{Path: "/"} // no streaming flag

			primary := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: hello\n\n"))
			})
			h := wrapHandler(cfg, route, primary)

			pw := &probeWriter{header: http.Header{}}
			req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
			h.ServeHTTP(&zulu.ResponseWriter{ResponseWriter: pw}, req)

			got := map[string]bool{}
			for _, c := range pw.calls {
				got[c] = true
			}
			for _, want := range []string{"write", "read"} {
				if got[want] != tc.wantCleared {
					t.Fatalf("deadline %q cleared=%v, want %v (calls=%v)", want, got[want], tc.wantCleared, pw.calls)
				}
			}
		})
	}
}
