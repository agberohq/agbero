package waf_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
)

// lateWriter reads the header map when the body starts, as HTTP/3 does.
type lateWriter struct {
	http.ResponseWriter
	header http.Header
}

func (w *lateWriter) Write(b []byte) (int, error) {
	if w.header == nil {
		w.header = w.Header().Clone()
	}
	return len(b), nil
}

func (w *lateWriter) WriteHeader(int) { w.Header().Set("X-Outer", "added") }

func TestMiddleware_KeepsHeadersAddedOutside(t *testing.T) {
	e := newEngine(t, &alaye.WAF{Status: expect.Active})
	w := &lateWriter{ResponseWriter: httptest.NewRecorder()}
	e.Middleware(okBackend()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := w.header.Get("X-Outer"); got != "added" {
		t.Errorf("X-Outer = %q, want added", got)
	}
}

func TestMiddleware_PassesTrailers(t *testing.T) {
	e := newEngine(t, &alaye.WAF{Status: expect.Active})
	srv := httptest.NewServer(e.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "X-Sum")
		_, _ = io.WriteString(w, "ok")
		_ = http.NewResponseController(w).Flush()
		w.Header().Set("X-Sum", "1")
		w.Header().Set(http.TrailerPrefix+"X-Late", "2")
	})))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.Trailer.Get("X-Sum") != "1" || resp.Trailer.Get("X-Late") != "2" {
		t.Errorf("trailers = %v", resp.Trailer)
	}
}
