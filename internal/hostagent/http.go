package hostagent

import (
	"bytes"
	"crypto/subtle"
	"donghuang/internal/buildinfo"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

func Handler(a *Agent, token, address string, assets fs.FS) http.Handler {
	return hostHandler(a, token, address, assets, nil)
}

func hostHandler(a *Agent, token, address string, assets fs.FS, runner CommandRunner) http.Handler {
	files := http.FileServer(http.FS(assets))
	var mu sync.Mutex
	type attempts struct {
		at time.Time
		n  int
	}
	failures := map[string]attempts{}
	handle := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Radix dialogs inject scroll-lock CSS; scripts remain self-only and eval-free.
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		// The name must be this machine's own, which keeps a rebound domain out.
		// The port may differ: an SSH tunnel can start at any free one.
		host, port, err := net.SplitHostPort(r.Host)
		number, portErr := strconv.ParseUint(port, 10, 16)
		ip := net.ParseIP(host)
		if err != nil || portErr != nil || number == 0 || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
			http.Error(w, "Invalid local console host", 403)
			return
		}
		if r.URL.Path == "/api/health" || r.URL.Path == "/api/ready" {
			if r.Method != http.MethodGet {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/api/health" {
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "donghuang-host", "version": buildinfo.Version})
				return
			}
			readiness := a.Readiness()
			ready := readiness["ready"] == true
			if !ready {
				w.WriteHeader(503)
			}
			_ = json.NewEncoder(w).Encode(readiness)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			headers := r.Header.Values("Authorization")
			valid := false
			if len(headers) == 1 {
				parts := strings.Fields(headers[0])
				valid = len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && len(token) >= 32 && subtle.ConstantTimeCompare([]byte(parts[1]), []byte(token)) == 1
			}
			source, _, _ := net.SplitHostPort(r.RemoteAddr)
			now := time.Now()
			mu.Lock()
			limited := false
			if valid {
				delete(failures, source)
			} else {
				for key, v := range failures {
					if now.Sub(v.at) >= time.Minute {
						delete(failures, key)
					}
				}
				v := failures[source]
				if v.at.IsZero() {
					v.at = now
				}
				limited = v.n >= 10 || len(failures) >= 256
				v.n++
				if !limited {
					failures[source] = v
				}
			}
			mu.Unlock()
			if limited {
				w.Header().Set("Retry-After", "60")
				rejectHost(w, r, "尝试过多", http.StatusTooManyRequests)
				return
			}
			if !valid {
				w.Header().Set("WWW-Authenticate", `Bearer realm="donghuang-host"`)
				rejectHost(w, r, "管理令牌无效", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if r.Method != http.MethodGet && r.Method != http.MethodHead && !strings.HasPrefix(r.URL.Path, "/api/v1/updates/") {
				if err := a.beginUpdateWork(); err != nil {
					w.WriteHeader(http.StatusConflict)
					writeAPI(w, map[string]string{"error": err.Error()})
					return
				}
				defer a.endUpdateWork()
			}
			if strings.HasPrefix(r.URL.Path, "/api/v1/") {
				a.serveV1(w, r, runner)
				return
			}
			if (r.URL.Path == "/api/host" && r.Method != http.MethodGet) || (r.URL.Path == "/api/config" && r.Method != http.MethodGet && r.Method != http.MethodPut) {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			switch {
			case r.URL.Path == "/api/host" && r.Method == http.MethodGet:
				_ = json.NewEncoder(w).Encode(a.Snapshot())
			case r.URL.Path == "/api/config" && r.Method == http.MethodGet:
				a.serveConfigRead(w, r)
			case r.URL.Path == "/api/config" && r.Method == http.MethodPut:
				match := strings.Trim(r.Header.Get("If-Match"), `"`)
				expected, parseErr := strconv.ParseUint(match, 10, 64)
				if parseErr != nil || expected == 0 {
					http.Error(w, "保存配置需要有效的 If-Match 版本", http.StatusPreconditionRequired)
					return
				}
				body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 32768))
				if readErr != nil {
					http.Error(w, "配置内容过大或读取失败", http.StatusBadRequest)
					return
				}
				var next Config
				decoder := json.NewDecoder(bytes.NewReader(body))
				decoder.DisallowUnknownFields()
				var extra any
				if err := decoder.Decode(&next); err != nil || decoder.Decode(&extra) != io.EOF {
					http.Error(w, "配置格式无效", http.StatusBadRequest)
					return
				}
				// The console sends this only after telling the operator which
				// port the address will lose; anything else stays refused.
				reviewed := r.Header.Get("X-Donghuang-Confirm") == "allowlist-shrink"
				if err := a.UpdateConfigReviewed(r.Context(), next, expected, runner, reviewed); err != nil {
					apiError(w, err)
					return
				}
				// The transaction succeeded at exactly expected+1; do not queue
				// behind unrelated readers again just to build its success receipt.
				_ = json.NewEncoder(w).Encode(map[string]any{"saved": true, "config": next, "revision": expected + 1})
			default:
				http.NotFound(w, r)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "主机配置通过受控管理接口变更", http.StatusMethodNotAllowed)
			return
		}
		// Built assets carry a content hash in their name, so the browser may
		// keep them; everything else stays uncached.
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
		}
		files.ServeHTTP(w, r)
	})
	// What the console polls is never cacheable, so every change costs a full
	// transfer unless it is compressed (compress.go). Only GET responses are
	// wrapped: a request body's response is small and the floor already
	// covers it, and this keeps the write paths free of a wrapper.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			withCompression(handle).ServeHTTP(w, r)
			return
		}
		handle.ServeHTTP(w, r)
	})
}

func rejectHost(w http.ResponseWriter, r *http.Request, message string, status int) {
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
