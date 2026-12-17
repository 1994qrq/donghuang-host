package defense

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func Admin(e *Engine, token, configPath, address, proxyAddress string, assets fs.FS) http.Handler {
	return AdminWithRoles(e, token, "", configPath, address, proxyAddress, assets, false)
}

func AdminWithAccess(e *Engine, token, configPath, address, proxyAddress string, assets fs.FS, allowPublic bool) http.Handler {
	return AdminWithRoles(e, token, "", configPath, address, proxyAddress, assets, allowPublic)
}

// AdminWithRoles accepts a full administrator token and an optional read-only
// token. The read-only credential can inspect evidence and metrics, but cannot
// mutate configuration, cancel scenarios, export raw evidence, or trigger
// active checks.
func AdminWithRoles(e *Engine, adminToken, viewToken, configPath, address, proxyAddress string, assets fs.FS, allowPublic bool) http.Handler {
	files := http.FileServer(http.FS(assets))
	var authLimiter adminAuthLimiter
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		host, port, err := net.SplitHostPort(r.Host)
		_, expectedPort, _ := net.SplitHostPort(address)
		ip := net.ParseIP(host)
		loopback := host == "localhost" || host == "::1" || (ip != nil && ip.IsLoopback())
		if err != nil || (!allowPublic && !loopback) || port != expectedPort {
			http.Error(w, "Invalid admin host", 403)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method != "GET" && r.Method != "HEAD" {
				http.Error(w, "Method not allowed", 405)
				return
			}
			files.ServeHTTP(w, r)
			return
		}
		if (r.URL.Path == "/api/health" || r.URL.Path == "/api/ready") && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if r.URL.Path == "/api/health" {
				json.NewEncoder(w).Encode(map[string]any{"status": "ok", "service": "donghuang", "time": time.Now().UTC()})
				return
			}
			ready := e.ReadinessSnapshot()
			if ready["ready"] != true {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			json.NewEncoder(w).Encode(ready)
			return
		}
		remote := r.RemoteAddr
		if host, _, splitErr := net.SplitHostPort(r.RemoteAddr); splitErr == nil {
			remote = host
		}
		role := adminRole(r, adminToken, viewToken)
		if authLimiter.throttled(remote, role != "", time.Now()) {
			w.Header().Set("Retry-After", "60")
			rejectAdminRequest(w, r, "管理令牌尝试过多，请稍后重试", http.StatusTooManyRequests)
			return
		}
		if role == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="donghuang"`)
			rejectAdminRequest(w, r, "管理令牌无效", 401)
			return
		}
		w.Header().Set("X-Donghuang-Role", role)
		if role == "viewer" && !viewerMayRead(r) {
			rejectAdminRequest(w, r, "当前令牌只有只读权限", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if r.URL.Path == "/api/product" && r.Method == "GET" {
			snapshot := e.ProductSnapshot()
			snapshot["gateway_address"] = proxyAddress
			gatewayHost, _, _ := net.SplitHostPort(proxyAddress)
			gatewayIP := net.ParseIP(gatewayHost)
			if gatewayIP != nil && !gatewayIP.IsLoopback() {
				snapshot["deployment"] = "public"
			} else {
				snapshot["deployment"] = "loopback"
			}
			snapshot["tls"] = r.TLS != nil
			snapshot["public_access"] = allowPublic
			json.NewEncoder(w).Encode(snapshot)
			return
		}
		if r.URL.Path == "/api/metrics" && r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(e.MetricsSnapshot())
			return
		}
		if r.URL.Path == "/api/deployment/check" && r.Method == http.MethodPost {
			json.NewEncoder(w).Encode(e.DeploymentCheck(r.Context(), r.TLS != nil, allowPublic, strings.TrimSpace(os.Getenv("DONGHUANG_ADMIN_TOKEN")) != "", configPath))
			return
		}
		if r.URL.Path == "/api/upstream/check" && r.Method == "POST" {
			json.NewEncoder(w).Encode(e.CheckUpstream(r.Context()))
			return
		}
		if r.URL.Path == "/api/shadow" && r.Method == "GET" {
			json.NewEncoder(w).Encode(e.ShadowSnapshot())
			return
		}
		if r.URL.Path == "/api/playbooks" && r.Method == "GET" {
			json.NewEncoder(w).Encode(e.PlaybookSnapshot())
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/playbooks/") && strings.HasSuffix(r.URL.Path, "/cancel") && r.Method == "POST" {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/playbooks/"), "/cancel")
			if len(id) != 48 || strings.Contains(id, "/") {
				http.Error(w, "Invalid scenario ID", 400)
				return
			}
			if err := e.CancelScenario(id); err != nil {
				http.Error(w, err.Error(), 409)
				return
			}
			e.Record(Event{Kind: "audit", Action: "revoke", ScenarioID: id, Strategy: 35, Detail: "管理员结束诱捕剧本"})
			json.NewEncoder(w).Encode(map[string]bool{"revoked": true})
			return
		}
		if (r.URL.Path == "/api/trace" || r.URL.Path == "/api/trace/export") && r.Method == "GET" {
			b, err := json.MarshalIndent(e.TraceSnapshot(), "", "  ")
			if err != nil {
				http.Error(w, "Evidence encoding failed", 500)
				return
			}
			if r.URL.Path == "/api/trace/export" {
				sum := sha256.Sum256(b)
				w.Header().Set("X-Content-SHA256", hex.EncodeToString(sum[:]))
				w.Header().Set("Content-Disposition", `attachment; filename="kunlun-evidence.json"`)
				e.Record(Event{Kind: "audit", Action: "export", Detail: "管理员导出了当前昆仑镜证据快照"})
			}
			w.Write(b)
			return
		}
		if r.URL.Path == "/api/state" && r.Method == "GET" {
			snapshot := e.Snapshot()
			// Only an authenticated reader can see the fixed local benchmark artifact.
			f, err := os.Open(filepath.Join(filepath.Dir(configPath), "test-results", "comparison.json"))
			if err == nil {
				var report map[string]any
				if json.NewDecoder(io.LimitReader(f, 262144)).Decode(&report) == nil {
					snapshot["benchmark"] = report
				}
				f.Close()
			}
			json.NewEncoder(w).Encode(snapshot)
			return
		}
		if r.URL.Path == "/api/config" && r.Method == "PUT" {
			if r.Header.Get("If-Match") == "" {
				http.Error(w, "保存配置需要 If-Match 版本，请先读取最新配置", http.StatusPreconditionRequired)
				return
			}
			var expected uint64
			if match := r.Header.Get("If-Match"); match != "" {
				var err error
				expected, err = strconv.ParseUint(strings.Trim(match, `"`), 10, 64)
				if err != nil || expected == 0 {
					http.Error(w, "配置版本无效，请刷新后重试", 400)
					return
				}
			}
			body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 32768))
			if readErr != nil {
				http.Error(w, "配置内容过大或读取失败", 400)
				return
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(body, &fields) != nil || fields == nil {
				http.Error(w, "配置必须是 JSON 对象", 400)
				return
			}
			if err := validateSwitchJSON(fields); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			var c Config
			d := json.NewDecoder(bytes.NewReader(body))
			d.DisallowUnknownFields()
			if err := d.Decode(&c); err != nil {
				http.Error(w, "配置格式无效", 400)
				return
			}
			u, err := url.Parse(c.Upstream)
			if err == nil {
				_, p, _ := net.SplitHostPort(proxyAddress)
				if (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1") && (u.Port() == p || u.Port() == expectedPort) {
					http.Error(w, "源站不能指向防御入口或控制台", 400)
					return
				}
			}
			if err = e.UpdateAt(c, configPath, expected); err != nil {
				for _, storageErr := range []error{ErrConfigStore, ErrConfigApplied} {
					if errors.Is(err, storageErr) {
						http.Error(w, storageErr.Error(), http.StatusServiceUnavailable)
						return
					}
				}
				status := 400
				if errors.Is(err, ErrConfigConflict) {
					status = 409
				}
				http.Error(w, err.Error(), status)
				return
			}
			json.NewEncoder(w).Encode(map[string]bool{"saved": true})
			return
		}
		http.Error(w, "Not found", 404)
	})
}
