package xhttp

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/expect"
	"github.com/agberohq/agbero/internal/core/zulu"
	"github.com/agberohq/agbero/internal/hub/resource"
)

// deadlineWriter records SetWriteDeadline/SetReadDeadline calls so the test can
// assert the backend clears them, and verifies that ResponseController reaches
// it through zulu.ResponseWriter's Unwrap chain.
type deadlineWriter struct {
	header http.Header

	mu        sync.Mutex
	writeZero bool
	readZero  bool
	wrote     int
}

func (d *deadlineWriter) Header() http.Header { return d.header }

func (d *deadlineWriter) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		d.mu.Lock()
		d.readZero = true
		d.mu.Unlock()
	}
	return nil
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		d.mu.Lock()
		d.writeZero = true
		d.mu.Unlock()
	}
	return nil
}

func (d *deadlineWriter) Write(p []byte) (int, error) {
	d.mu.Lock()
	d.wrote += len(p)
	d.mu.Unlock()
	return len(p), nil
}

func (d *deadlineWriter) WriteHeader(int) {}

func newStreamingBackend(t *testing.T, upstreamURL string, streaming bool) *Backend {
	t.Helper()
	st := alaye.Streaming{}
	if streaming {
		st.Enabled = expect.Active
	}
	b, err := NewBackend(ConfigBackend{
		Server: alaye.Server{
			Address:   expect.Address(upstreamURL),
			Streaming: st,
		},
		Route:    &alaye.Route{Path: "/"},
		Domains:  []string{"example.com"},
		Resource: resource.New(),
	})
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	t.Cleanup(b.Stop)
	return b
}

// slowStream writes chunks for ~600ms and ends with DONE. It is longer than the
// server WriteTimeout used below, so only a backend that clears the connection
// deadline delivers the final marker.
func slowStream(chunks int, delay time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fl, _ := w.(http.Flusher)
		for i := 0; i < chunks; i++ {
			fmt.Fprintf(w, "chunk%d\n", i)
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(delay)
		}
		fmt.Fprint(w, "DONE")
	}
}

func TestStreaming_ClearsDeadlinesThroughWrapperChain(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer up.Close()

	for _, streaming := range []bool{true, false} {
		t.Run(fmt.Sprintf("streaming=%v", streaming), func(t *testing.T) {
			b := newStreamingBackend(t, up.URL, streaming)
			dw := &deadlineWriter{header: http.Header{}}
			wrapped := &zulu.ResponseWriter{ResponseWriter: dw}

			req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			b.ServeHTTP(wrapped, req)

			dw.mu.Lock()
			defer dw.mu.Unlock()
			if streaming && (!dw.writeZero || !dw.readZero) {
				t.Fatalf("streaming backend did not clear deadlines: writeZero=%v readZero=%v", dw.writeZero, dw.readZero)
			}
			if !streaming && (dw.writeZero || dw.readZero) {
				t.Fatalf("non-streaming backend cleared deadlines unexpectedly: writeZero=%v readZero=%v", dw.writeZero, dw.readZero)
			}
		})
	}
}

// A stream longer than the listener's WriteTimeout must still complete when the
// route opts into streaming; otherwise the proxy cuts the response mid-body and
// the client sees "unexpected EOF".
func TestStreaming_ClearsWriteTimeoutForLongStream(t *testing.T) {
	up := httptest.NewServer(slowStream(6, 100*time.Millisecond))
	defer up.Close()

	b := newStreamingBackend(t, up.URL, true)

	srv := httptest.NewUnstartedServer(b)
	srv.Config.WriteTimeout = 300 * time.Millisecond
	srv.Start()
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading stream: %v", err)
	}
	if !strings.Contains(string(body), "DONE") {
		t.Fatalf("stream was cut before completion: %q", body)
	}
}

// Control: without streaming enabled the listener WriteTimeout still applies,
// proving the test above really exercises the deadline.
func TestStreaming_WriteTimeoutStillAppliesWithoutStreaming(t *testing.T) {
	up := httptest.NewServer(slowStream(6, 100*time.Millisecond))
	defer up.Close()

	b := newStreamingBackend(t, up.URL, false)

	srv := httptest.NewUnstartedServer(b)
	srv.Config.WriteTimeout = 300 * time.Millisecond
	srv.Start()
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), "DONE") {
		t.Fatalf("expected WriteTimeout to cut the non-streaming response, got full body: %q", body)
	}
}
