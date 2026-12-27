package handlers

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/agberohq/agbero/internal/pkg/sockets"
)

// A reload replaces the HTTP/3 listener. New clients must be able to connect
// throughout, and a request already in flight must finish.
func TestH3Listener_ReloadKeepsServing(t *testing.T) {
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.LocalAddr().String()
	probe.Close()

	certs := httptest.NewTLSServer(http.NotFoundHandler())
	defer certs.Close()
	pool := sockets.NewPool()

	slowStarted, slowRelease := make(chan struct{}), make(chan struct{})
	newListener := func(name string) *H3Listener {
		tracker := NewConnTracker()
		return &H3Listener{Sockets: pool, Tracker: tracker, Srv: &http3.Server{
			ConnContext: tracker.QUICConnContext,
			Addr:        addr,
			TLSConfig:   &tls.Config{Certificates: certs.TLS.Certificates},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tracker.MarkRequest(r.Context())
				if r.URL.Path == "/slow" {
					close(slowStarted)
					<-slowRelease
				}
				_, _ = io.WriteString(w, name)
			}),
		}}
	}
	get := func(path string) (string, error) {
		tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		defer tr.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+path, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	serve := func(l *H3Listener) {
		if err := l.Bind(); err != nil {
			t.Fatal(err)
		}
		go func() {
			if err := l.Start(); err != http.ErrServerClosed {
				t.Errorf("listener ended with %v", err)
			}
		}()
	}

	current := newListener("first")
	serve(current)

	slow := make(chan string, 1)
	go func() {
		body, err := get("/slow")
		if err != nil {
			body = "error: " + err.Error()
		}
		slow <- body
	}()
	<-slowStarted

	var wg, stops sync.WaitGroup
	var served atomic.Int64
	stop := make(chan struct{})
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := get("/"); err != nil {
					t.Errorf("request during reload: %v", err)
					return
				}
				served.Add(1)
			}
		})
	}
	for range 5 {
		time.Sleep(100 * time.Millisecond)
		next := newListener("last")
		if err := next.Bind(); err != nil {
			t.Fatalf("bind while the old listener is serving: %v", err)
		}
		old := current
		stops.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = old.Stop(ctx)
		})
		serve(next)
		current = next
	}
	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()

	if body, err := get("/"); err != nil || body != "last" {
		t.Errorf("after reload: %q, %v", body, err)
	}
	close(slowRelease)
	if body := <-slow; body != "first" {
		t.Errorf("request in flight across the reload: %q", body)
	}
	stops.Wait()
	_ = current.Stop(context.Background())
	if ln, err := net.ListenPacket("udp", addr); err != nil {
		t.Errorf("UDP port still held after the last listener stopped: %v", err)
	} else {
		ln.Close()
	}
	t.Logf("served %d new connections", served.Load())
}
