package hostagent

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"
)

// The console re-reads its pages whenever the host's state changes, and none
// of those responses may be cached: they carry a live view of this machine.
// That makes every poll a full transfer, and the payloads are almost entirely
// JSON keys and Chinese prose — the two things gzip removes best, usually by
// seventy percent or more.
//
// Only responses a handler writes in one go are compressed. A streamed
// response has to reach the browser as each event happens, so it is left
// alone: compressing it would either hold events back until a block fills or
// cost more in per-event flushes than it saves.
//
// The decision is made from the bytes actually written and the content type
// actually set, never from an assumption. A 204, a redirect, an empty error
// and a response the handler already encoded all pass through untouched.

const (
	// compressFloor is the size below which the gzip header and trailer cost
	// more than they save. Health checks and small acknowledgements live here.
	compressFloor = 1024
	// compressPlateau is how much is buffered before the writer stops waiting
	// to judge and starts compressing. Anything above it is compressed
	// without being held.
	compressPlateau = compressFloor * 8
)

// compressibleType reports whether a body of this type is worth compressing.
// Fonts, images and archives are already compressed.
func compressibleType(contentType string) bool {
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	switch {
	case contentType == "":
		return false
	case strings.HasPrefix(contentType, "text/event-stream"):
		return false
	case strings.HasPrefix(contentType, "application/json"):
		return true
	case strings.HasPrefix(contentType, "text/"):
		return true
	case strings.HasPrefix(contentType, "application/javascript"):
		return true
	case strings.HasPrefix(contentType, "application/xml"):
		return true
	case strings.HasPrefix(contentType, "image/svg"):
		return true
	}
	return false
}

// acceptsGzip reports whether the client asked for gzip. The header is a
// comma-separated list with optional q-values; "gzip;q=0" is a refusal.
func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		params = strings.TrimSpace(params)
		if q, ok := strings.CutPrefix(params, "q="); ok && strings.TrimSpace(q) == "0" {
			return false
		}
		return true
	}
	return false
}

var gzipPool = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

// gzipWriter buffers a small body before deciding, so the decision can be made
// on the content type and the real size rather than on a guess.
type gzipWriter struct {
	http.ResponseWriter
	buf        []byte
	status     int
	wroteHeader bool
	decided    bool
	compressed bool
	gz         *gzip.Writer
}

// Unwrap lets http.NewResponseController reach the real writer, which the
// rejection path and any deadline setting rely on.
func (g *gzipWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

func (g *gzipWriter) WriteHeader(status int) {
	if g.wroteHeader || g.decided {
		return
	}
	g.status, g.wroteHeader = status, true
	// A body that cannot carry content is never worth a codec.
	if status == http.StatusNoContent || status == http.StatusNotModified || (status >= 300 && status < 400) {
		g.commitPlain()
	}
}

func (g *gzipWriter) Write(p []byte) (int, error) {
	if !g.decided {
		g.buf = append(g.buf, p...)
		if len(g.buf) < compressPlateau {
			return len(p), nil
		}
		g.decide()
		return len(p), nil
	}
	if g.compressed {
		_, err := g.gz.Write(p)
		return len(p), err
	}
	return g.ResponseWriter.Write(p)
}

// decide commits the buffered body, compressed when it is worth it.
func (g *gzipWriter) decide() {
	if g.decided {
		return
	}
	header := g.ResponseWriter.Header()
	contentType := header.Get("Content-Type")
	if contentType == "" && len(g.buf) > 0 {
		// Go would sniff the body on the first write; now that the body is
		// held here, the sniff has to happen here too, on the real bytes.
		contentType = http.DetectContentType(g.buf)
		header.Set("Content-Type", contentType)
	}
	compress := len(g.buf) >= compressFloor && compressibleType(contentType) && header.Get("Content-Encoding") == ""
	if !compress {
		g.commitPlain()
		return
	}
	g.decided, g.compressed = true, true
	header.Set("Content-Encoding", "gzip")
	// The encoded length is unknown before it is written, and a stale
	// Content-Length would truncate the response.
	header.Del("Content-Length")
	header.Add("Vary", "Accept-Encoding")
	g.writeHeader()
	g.gz = gzipPool.Get().(*gzip.Writer)
	g.gz.Reset(g.ResponseWriter)
	if len(g.buf) > 0 {
		_, _ = g.gz.Write(g.buf)
		g.buf = nil
	}
}

func (g *gzipWriter) commitPlain() {
	if g.decided {
		return
	}
	g.decided = true
	g.writeHeader()
	if len(g.buf) > 0 {
		_, _ = g.ResponseWriter.Write(g.buf)
		g.buf = nil
	}
}

func (g *gzipWriter) writeHeader() {
	if g.status != 0 {
		g.ResponseWriter.WriteHeader(g.status)
	}
}

// Flush ends any buffering: a handler that flushes is streaming, so what it
// has written must go out now rather than wait for a block to fill.
func (g *gzipWriter) Flush() {
	if !g.decided {
		g.decide()
	}
	if g.compressed && g.gz != nil {
		_ = g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// finish is called once the handler returns: it writes a body that never
// reached the plateau and returns the encoder to the pool.
func (g *gzipWriter) finish() {
	if !g.decided {
		g.decide()
	}
	if g.compressed && g.gz != nil {
		_ = g.gz.Close()
		gzipPool.Put(g.gz)
		g.gz = nil
	}
}

// withCompression wraps a handler for responses written in one go. The
// streaming endpoint is excluded because its value is latency, not size.
func withCompression(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A range request addresses exact bytes of the stored file; the
		// stored bytes are not what a compressed response carries.
		if r.Method == http.MethodHead || r.Header.Get("Range") != "" ||
			r.URL.Path == "/api/v1/stream" || !acceptsGzip(r.Header.Get("Accept-Encoding")) {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipWriter{ResponseWriter: w}
		defer gw.finish()
		next.ServeHTTP(gw, r)
	})
}
