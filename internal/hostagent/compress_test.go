package hostagent

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func compressedRequest(method, path, agent string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	if agent != "" {
		r.Header.Set("Accept-Encoding", agent)
	}
	return r
}

func bodyOf(t *testing.T, res *http.Response) string {
	t.Helper()
	var r io.Reader = res.Body
	if res.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(res.Body)
		if err != nil {
			t.Fatalf("gzip reader: %v", err)
		}
		defer gz.Close()
		r = gz
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(b)
}

// The console's pages are large JSON that is never cached. Compressed, the
// same response has to decode back to exactly what the handler wrote.
func TestLargeJSONIsCompressedAndRoundTrips(t *testing.T) {
	payload := map[string]any{}
	for i := 0; i < 400; i++ {
		payload["k"+itoa(i)] = "同一来源在一分钟内多次登录失败，像程序在猜密码"
	}
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(payload)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, compressedRequest("GET", "/api/v1/alerts", "gzip, deflate, br"))
	res := rec.Result()
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("large JSON was not compressed: %q", res.Header.Get("Content-Encoding"))
	}
	if res.Header.Get("Content-Length") != "" {
		t.Fatalf("a compressed response kept a Content-Length: %q", res.Header.Get("Content-Length"))
	}
	if !strings.Contains(res.Header.Get("Vary"), "Accept-Encoding") {
		t.Fatal("a compressed response must vary on Accept-Encoding, or a proxy caches it for clients that cannot read it")
	}
	var back map[string]any
	if err := json.Unmarshal([]byte(bodyOf(t, res)), &back); err != nil {
		t.Fatalf("compressed body does not decode: %v", err)
	}
	if len(back) != len(payload) {
		t.Fatalf("round trip lost keys: %d of %d", len(back), len(payload))
	}
}

// A health check or a small acknowledgement gains nothing from a codec and
// everything from arriving as it is.
func TestSmallResponsesAreLeftAlone(t *testing.T) {
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, compressedRequest("GET", "/api/health", "gzip"))
	if enc := rec.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("a %d-byte body was compressed as %q", rec.Body.Len(), enc)
	}
	if rec.Body.String() != `{"status":"ok"}` {
		t.Fatalf("body changed: %q", rec.Body.String())
	}
}

// An event stream must not be held back until a block fills.
func TestEventStreamIsNotCompressed(t *testing.T) {
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; i < 100; i++ {
			_, _ = w.Write([]byte("data: {\"refresh\":true}\n\n"))
		}
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, compressedRequest("GET", "/api/v1/stream", "gzip"))
	if enc := rec.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("the stream was compressed as %q", enc)
	}
	if !strings.Contains(rec.Body.String(), "data: ") {
		t.Fatal("the stream body was not written through")
	}
}

// A client that refuses gzip must not be sent gzip.
func TestClientThatRefusesGzipGetsPlainBytes(t *testing.T) {
	body := strings.Repeat("x", 4000)
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	for _, agent := range []string{"", "identity", "gzip;q=0", "deflate"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, compressedRequest("GET", "/api/v1/alerts", agent))
		if enc := rec.Header().Get("Content-Encoding"); enc != "" {
			t.Fatalf("Accept-Encoding %q got %q", agent, enc)
		}
		if rec.Body.String() != body {
			t.Fatalf("Accept-Encoding %q body changed", agent)
		}
	}
}

// A response a handler already encoded is passed through: re-encoding it would
// corrupt it.
func TestAlreadyEncodedResponseIsNotTouched(t *testing.T) {
	body := strings.Repeat("y", 4000)
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		_, _ = w.Write([]byte(body))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, compressedRequest("GET", "/api/v1/alerts", "gzip"))
	if enc := rec.Header().Get("Content-Encoding"); enc != "br" {
		t.Fatalf("an existing encoding was replaced with %q", enc)
	}
	if rec.Body.String() != body {
		t.Fatal("the encoded body was rewritten")
	}
}

// Images and fonts are already compressed; a second pass costs CPU and saves
// nothing.
func TestAlreadyCompressedTypesAreSkipped(t *testing.T) {
	body := strings.Repeat("\x00\x01", 4000)
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte(body))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, compressedRequest("GET", "/api/v1/logo", "gzip"))
	if enc := rec.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("an image was compressed as %q", enc)
	}
}

// A 204 or a redirect has no body; compressing it would produce a body where
// the protocol says there is none.
func TestBodylessStatusesAreNotCompressed(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotModified, http.StatusFound} {
		h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, compressedRequest("GET", "/api/v1/alerts", "gzip"))
		if enc := rec.Header().Get("Content-Encoding"); enc != "" {
			t.Fatalf("status %d was compressed as %q", status, enc)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("status %d grew a body: %q", status, rec.Body.String())
		}
	}
}

// The content type is usually set by the handler, after the wrapper is in
// place; the decision has to use that value, not the one present at entry.
func TestContentTypeSetByHandlerDecides(t *testing.T) {
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(strings.Repeat("日志", 3000)))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, compressedRequest("GET", "/api/v1/log", "gzip"))
	if enc := rec.Header().Get("Content-Encoding"); enc != "gzip" {
		t.Fatalf("text set by the handler was not compressed: %q", enc)
	}
}

// Compression must not swallow the status code the handler chose.
func TestStatusSurvivesCompression(t *testing.T) {
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write(bytes.Repeat([]byte("z"), 3000))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, compressedRequest("GET", "/api/v1/alerts", "gzip"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("body of an error response was not compressed")
	}
}

// The console's bundle is the largest transfer on the page and it is served by
// the same handler, so it gets the same treatment.
func TestStaticBundleIsCompressed(t *testing.T) {
	body := strings.Repeat(`{"kind":"web_probe"},`, 2000)
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, compressedRequest("GET", "/assets/index-abc.js", "gzip, br"))
	if enc := rec.Header().Get("Content-Encoding"); enc != "gzip" {
		t.Fatalf("the bundle was sent uncompressed: %q", enc)
	}
	if bodyOf(t, rec.Result()) != body {
		t.Fatal("the compressed bundle does not round-trip")
	}
}

// A range request names exact bytes of the stored file. Compressing it would
// answer with a different byte sequence than the range asked for.
func TestRangeRequestIsNotCompressed(t *testing.T) {
	body := strings.Repeat("m", 4000)
	h := withCompression(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = w.Write([]byte(body))
	}))
	r := compressedRequest("GET", "/assets/index-abc.js", "gzip")
	r.Header.Set("Range", "bytes=0-99")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if enc := rec.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("a range request was compressed as %q", enc)
	}
	if rec.Body.String() != body {
		t.Fatal("the range body was rewritten")
	}
}
