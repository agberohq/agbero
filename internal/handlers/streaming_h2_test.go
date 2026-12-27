package handlers

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/zulu"
)

// An SSE response on a route WITHOUT `streaming` must survive the listener's
// WriteTimeout over HTTP/2. Go's HTTP/2 server turns WriteTimeout into a
// per-stream timer that resets the stream with INTERNAL_ERROR; Chrome reports
// ERR_HTTP2_PROTOCOL_ERROR 200 (OK). The route-level SSE wrapper must clear it
// when the event-stream Content-Type is seen.
func TestHTTP2_SSEOutlivesWriteTimeoutWithoutStreamingFlag(t *testing.T) {
	cfg := NewTestConfig(t)
	route := &alaye.Route{Path: "/"}

	primary := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		for i := 0; i < 8; i++ {
			fmt.Fprintf(w, "data: %d\n\n", i)
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(150 * time.Millisecond)
		}
		fmt.Fprint(w, "data: DONE\n\n")
	})
	chain := wrapHandler(cfg, route, primary)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chain.ServeHTTP(&zulu.ResponseWriter{ResponseWriter: w}, r)
	}))
	srv.EnableHTTP2 = true
	srv.Config.WriteTimeout = 500 * time.Millisecond
	srv.StartTLS()
	defer srv.Close()

	client := srv.Client()
	client.Timeout = 10 * time.Second
	resp, err := client.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", resp.Proto)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read stream: %v", err)
	}
	if !strings.Contains(string(body), "DONE") {
		t.Fatalf("SSE stream was cut before completion: %q", body)
	}
}
