package handlers

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// sseDeadlineWriter clears the connection deadlines once the response turns out
// to be Server-Sent Events. Clearing the listener deadlines up front is gated on
// the route's `streaming { enabled = "on" }` flag; SSE identifies itself in the
// Content-Type, and forgetting the flag used to cut every browser SSE stream at
// the global WriteTimeout (60s). On HTTP/2 that is a per-stream timer armed at
// stream creation, so the server resets the stream with INTERNAL_ERROR and
// Chrome reports ERR_HTTP2_PROTOCOL_ERROR 200 (OK); on HTTP/1.1 the chunked
// response is cut mid-body.
type sseDeadlineWriter struct {
	http.ResponseWriter
	rc        *http.ResponseController
	streaming bool
}

func (w *sseDeadlineWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *sseDeadlineWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *sseDeadlineWriter) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(w.ResponseWriter, r)
}

// Unwrap exposes the wrapped writer to http.ResponseController.
func (w *sseDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *sseDeadlineWriter) Write(p []byte) (int, error) {
	w.maybeClear()
	return w.ResponseWriter.Write(p)
}

func (w *sseDeadlineWriter) WriteHeader(code int) {
	w.maybeClear()
	w.ResponseWriter.WriteHeader(code)
}

func (w *sseDeadlineWriter) maybeClear() {
	if w.streaming {
		return
	}
	if !strings.HasPrefix(strings.ToLower(w.Header().Get("Content-Type")), "text/event-stream") {
		return
	}
	w.streaming = true
	_ = w.rc.SetWriteDeadline(time.Time{})
	_ = w.rc.SetReadDeadline(time.Time{})
}

func newSSEDeadlineWriter(w http.ResponseWriter) *sseDeadlineWriter {
	return &sseDeadlineWriter{ResponseWriter: w, rc: http.NewResponseController(w)}
}
