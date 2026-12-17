package hostweb

import (
	"embed"
	"io/fs"
	"mime"
)

//go:embed dist
var bundled embed.FS

// Assets contains the production UI; Linux installations need no Node runtime.
var Assets fs.FS = func() fs.FS {
	sub, err := fs.Sub(bundled, "dist")
	if err != nil {
		panic(err)
	}
	// Minimal servers ship no /etc/mime.types, and Go's built-in table has no
	// entry for web fonts.
	_ = mime.AddExtensionType(".woff2", "font/woff2")
	return sub
}()
