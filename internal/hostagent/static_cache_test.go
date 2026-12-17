package hostagent

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestHashedAssetsAreCacheableAndEverythingElseIsNot(t *testing.T) {
	a := newModelAgent(t, DefaultConfig())
	files := fstest.MapFS{"index.html": {Data: []byte("<html></html>")}, "assets/serif-abc123.woff2": {Data: []byte("font")}}
	h := Handler(a, strings.Repeat("t", 40), "127.0.0.1:18083", files)
	get := func(path string) string {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "127.0.0.1:18083"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(path, w.Code)
		}
		return w.Header().Get("Cache-Control")
	}
	if c := get("/assets/serif-abc123.woff2"); !strings.Contains(c, "immutable") {
		t.Fatal("content-hashed assets must be cacheable", c)
	}
	if c := get("/"); c != "no-store" {
		t.Fatal("the page itself must stay uncached", c)
	}
	r := httptest.NewRequest("GET", "/api/v1/summary", nil)
	r.Host = "127.0.0.1:18083"
	r.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 40))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("API responses must stay uncached")
	}
}
