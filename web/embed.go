package web

import "embed"

//go:embed index.html access.js app.js style.css trace.js trace.css playbooks.js playbooks.css shadow.js product.js product.css
var Assets embed.FS
