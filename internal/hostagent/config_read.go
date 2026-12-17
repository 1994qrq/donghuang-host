package hostagent

import (
	"bytes"
	"encoding/json"
	"net/http"
)

// This response is for display only. Authorization and updates continue to use
// live config/revision under their existing locks and If-Match checks.
type configReadSnapshot struct {
	revision uint64
	body     []byte
}

// Caller holds a.mu, or owns an unpublished constructor. Every runtime config
// change advances revision. High-volume status touches never re-encode it.
func (a *Agent) publishConfigReadLocked() {
	if previous := a.configRead.Load(); previous != nil && previous.revision == a.revision {
		return
	}
	view := &configReadSnapshot{revision: a.revision}
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(map[string]any{"config": a.config.Clone(), "revision": a.revision}); err == nil {
		view.body = body.Bytes()
	}
	// An encoding failure replaces the old response with an unavailable marker;
	// an old security configuration must never be served as the current one.
	a.configRead.Store(view)
}

func (a *Agent) serveConfigRead(w http.ResponseWriter, r *http.Request) {
	if r.Context().Err() != nil {
		return
	}
	view := a.configRead.Load()
	if view == nil || len(view.body) == 0 {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusServiceUnavailable)
		writeAPI(w, map[string]any{"code": "config_unavailable", "error": "当前配置只读视图尚不可用，请稍后重试", "applied": false})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(view.body)
}
