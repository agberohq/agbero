package waf

import (
	"bufio"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
)

// headerWriter gives Coraza a header map of its own. Coraza resets the map right
// after sending the header, which would undo what the outer middlewares add at that
// moment: HTTP/3 reads the map only when the body starts, so response headers set on
// a route went missing there.
type headerWriter struct {
	http.ResponseWriter
	header http.Header
	sent   bool
}

func newHeaderWriter(w http.ResponseWriter) *headerWriter {
	return &headerWriter{ResponseWriter: w, header: w.Header().Clone()}
}

func (w *headerWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *headerWriter) WriteHeader(status int) {
	if w.sent {
		return
	}
	// An interim response (103) is followed by the real one; 101 is final.
	w.sent = status >= http.StatusOK || status == http.StatusSwitchingProtocols
	outer := w.ResponseWriter.Header()
	clear(outer)
	for k, v := range w.Header() {
		outer[k] = slices.Clone(v)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *headerWriter) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.ResponseWriter.Write(b)
}

// finish passes on the trailers, which are set after the body.
func (w *headerWriter) finish() {
	if !w.sent {
		return
	}
	outer := w.ResponseWriter.Header()
	for _, names := range w.header.Values("Trailer") {
		for name := range strings.SplitSeq(names, ",") {
			key := http.CanonicalHeaderKey(strings.TrimSpace(name))
			if v, ok := w.header[key]; ok {
				outer[key] = v
			}
		}
	}
	maps.Copy(outer, trailersWithPrefix(w.header))
}

func trailersWithPrefix(h http.Header) http.Header {
	out := make(http.Header)
	for k, v := range h {
		if strings.HasPrefix(k, http.TrailerPrefix) {
			out[k] = v
		}
	}
	return out
}

func (w *headerWriter) Flush() {
	w.WriteHeader(http.StatusOK)
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *headerWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("hijack not supported by underlying writer")
}

// Unwrap exposes the wrapped writer to http.ResponseController.
func (w *headerWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
