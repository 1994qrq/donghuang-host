package defense

import (
	"crypto/subtle"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const adminFailureSources = 4096

// A Connection: close client may send headers and body in separate packets.
// Closing with its small body unread can reset TCP before it receives 401/403.
// Bound both bytes and time; authentication never waits on an unbounded upload.
func rejectAdminRequest(w http.ResponseWriter, r *http.Request, message string, status int) {
	if r.Body != nil && r.ContentLength > 0 && r.ContentLength <= 32768 && r.Header.Get("Expect") == "" {
		controller := http.NewResponseController(w)
		if err := controller.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err == nil {
			_, readErr := io.CopyN(io.Discard, r.Body, r.ContentLength)
			if readErr != nil {
				w.Header().Set("Connection", "close")
			} else {
				_ = controller.SetReadDeadline(time.Time{})
			}
		}
	}
	http.Error(w, message, status)
}

type adminAuthFailure struct {
	Window time.Time
	Count  int
}

type adminAuthLimiter struct {
	mu       sync.Mutex
	failures map[string]adminAuthFailure
}

func adminRole(r *http.Request, adminToken, viewToken string) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	parts := strings.Fields(values[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	if adminToken != "" && subtle.ConstantTimeCompare([]byte(parts[1]), []byte(adminToken)) == 1 {
		return "admin"
	}
	if viewToken != "" && subtle.ConstantTimeCompare([]byte(parts[1]), []byte(viewToken)) == 1 {
		return "viewer"
	}
	return ""
}

// Read access is an explicit allowlist. New endpoints are admin-only until
// reviewed, including GET endpoints with side effects such as evidence export.
func viewerMayRead(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	case "/api/state", "/api/product", "/api/metrics", "/api/shadow", "/api/playbooks", "/api/trace":
		return true
	}
	return false
}

// A correct high-entropy credential is still usable after failures from a
// shared source. Invalid attempts are bounded per source and in total memory.
func (l *adminAuthLimiter) throttled(source string, valid bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if valid {
		delete(l.failures, source)
		return false
	}
	if l.failures == nil {
		l.failures = make(map[string]adminAuthFailure)
	}
	f := l.failures[source]
	if f.Window.IsZero() || now.Sub(f.Window) >= time.Minute {
		if len(l.failures) >= adminFailureSources {
			for key, item := range l.failures {
				if now.Sub(item.Window) >= time.Minute {
					delete(l.failures, key)
				}
			}
		}
		if _, exists := l.failures[source]; !exists && len(l.failures) >= adminFailureSources {
			return true
		}
		f = adminAuthFailure{Window: now}
	}
	if f.Count >= 10 {
		return true
	}
	f.Count++
	l.failures[source] = f
	return false
}
