package hostweb

import (
	"io/fs"
	"mime"
	"strings"
	"testing"
)

func TestBundledFontsAreServedAsFonts(t *testing.T) {
	if got := mime.TypeByExtension(".woff2"); got != "font/woff2" {
		t.Fatal("woff2 must have a font MIME type on hosts without /etc/mime.types", got)
	}
	fonts := 0
	_ = fs.WalkDir(Assets, "assets", func(path string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(path, ".woff2") {
			fonts++
		}
		return nil
	})
	if fonts == 0 {
		t.Fatal("the built console must embed its fonts")
	}
}
