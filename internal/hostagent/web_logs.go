package hostagent

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

// The response byte count is the only trace a blind injection leaves: the
// attacker never needs the body, only whether it was one size or another. It
// is captured here and used by recon.go; the body itself is never read.
var commonAccess = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Za-z]{1,20}) ([^"\r\n]+) HTTP/[0-9.]+" ([0-9]{3}) ([0-9]+|-)(?: "[^"\r\n]*" "([^"\r\n]*)")?`)
var errorClient = regexp.MustCompile(`(?:client: |\[client )([0-9a-fA-F:.]+)`)
var errorRequest = regexp.MustCompile(`request: "([A-Z]{1,20}) ([^" ]+) HTTP/[0-9.]+"`)

// uriWithPath keeps the query string while dropping a fragment, so a request
// can be matched on what the walk actually asked for. url.ParseRequestURI
// already rejects anything without a path.
func uriWithPath(uri string) string {
	if i := strings.IndexByte(uri, '#'); i >= 0 {
		return uri[:i]
	}
	return uri
}

func parseWebLine(line []byte, format string, observed time.Time) (Event, bool) {
	errorLog := format == "error"
	if len(line) == 0 || len(line) > 16384 {
		return Event{}, false
	}
	e := Event{Kind: "web_access", Sensor: "web_log", Protocol: "TCP", Time: observed, Summary: "服务访问日志元数据"}
	uri, ua, stamp := "", "", ""
	rawQueryKnown := true
	var separateArgs string
	var responseSize, bytesState string
	text := strings.TrimSpace(string(line))
	if format == "error" && commonAccess.MatchString(text) {
		format = "auto"
	}
	if format != "combined" && !strings.HasPrefix(text, "{") && !commonAccess.MatchString(text) && errorClient.MatchString(text) && errorRequest.MatchString(text) {
		format = "error"
	}
	if strings.HasPrefix(text, "{") {
		var v map[string]json.RawMessage
		if json.Unmarshal(line, &v) != nil {
			return e, false
		}
		get := func(keys ...string) string {
			for _, k := range keys {
				if raw, ok := v[k]; ok {
					var s string
					if json.Unmarshal(raw, &s) == nil {
						return s
					}
					return string(raw)
				}
			}
			return ""
		}
		e.Source = get("remote_addr", "client_ip")
		e.Method = get("request_method", "method")
		uri = get("request_uri", "uri", "path")
		rawQueryKnown = get("request_uri") != "" || strings.Contains(uri, "?")
		if raw, ok := v["args"]; ok && json.Unmarshal(raw, &separateArgs) == nil && string(raw) != "null" {
			rawQueryKnown = true
			if separateArgs == "-" {
				separateArgs = ""
			}
		}
		e.VHost = get("host", "server_name")
		ua = get("http_user_agent", "user_agent")
		stamp = get("time_iso8601", "time_local", "time", "timestamp")
		e.HTTPStatus, _ = strconv.Atoi(get("status"))
		responseSize, bytesState = get("body_bytes_sent"), "body"
		if responseSize == "" {
			responseSize, bytesState = get("bytes_sent"), "total"
		}
		port, _ := strconv.ParseUint(get("server_port"), 10, 16)
		e.Port = uint16(port)
		if id := get("dh_request_id"); uploadRequestID.MatchString(id) {
			started, err := time.Parse(time.RFC3339Nano, get("dh_request_started"))
			pid, _ := strconv.Atoi(get("dh_worker_pid"))
			dest := get("dh_saved_path")
			auditID := get("dh_write_audit_id")
			if err == nil && pid > 1 && len(dest) <= 512 && dest != "" && cleanRoot(dest) == dest && isSiteScript(dest) && uploadAuditID.MatchString(auditID) {
				e.UploadRef, e.UploadPID, e.UploadStart, e.UploadPath = sensorID("request", id), pid, started.UTC(), dest
				e.UploadAuditID = auditID
			}
		}
		if (get("request_uri") == "" || e.Method == "") && get("request") != "" {
			f := strings.Fields(get("request"))
			if len(f) == 3 {
				e.Method, uri = f[0], f[1]
				rawQueryKnown = true
				separateArgs = ""
			}
		}
	} else if format == "error" {
		m, r := errorClient.FindStringSubmatch(text), errorRequest.FindStringSubmatch(text)
		if m == nil || r == nil {
			return e, false
		}
		e.Source = strings.TrimSuffix(m[1], ":")
		if ip, err := netip.ParseAddr(e.Source); err != nil {
			if host, _, ok := strings.Cut(e.Source, ":"); ok {
				e.Source = host
			}
		} else {
			e.Source = ip.Unmap().String()
		}
		e.Method, uri = r[1], r[2]
		e.HTTPStatus = 0
		e.Detail = "错误日志未提供 HTTP 状态码"
		if len(text) >= 19 {
			if at, err := time.ParseInLocation("2006/01/02 15:04:05", text[:19], time.Local); err == nil {
				stamp = at.Format(time.RFC3339)
			}
		}
	} else {
		m := commonAccess.FindStringSubmatch(text)
		if m == nil {
			first, rest, ok := strings.Cut(text, " ")
			if ok {
				if candidate := commonAccess.FindStringSubmatch(rest); candidate != nil {
					m = candidate
					e.VHost = first
					if at := strings.LastIndex(first, ":"); at > 0 {
						p, err := strconv.ParseUint(first[at+1:], 10, 16)
						if err == nil {
							e.Port = uint16(p)
							e.VHost = first[:at]
						}
					}
				}
			}
		}
		if m == nil {
			return e, false
		}
		e.Source, stamp, e.Method, uri = m[1], m[2], m[3], m[4]
		e.HTTPStatus, _ = strconv.Atoi(m[5])
		responseSize, bytesState = m[6], "body"
		ua = m[7]
	}
	ip, err := netip.ParseAddr(e.Source)
	if err != nil || ip.Zone() != "" || (e.HTTPStatus < 100 && format != "error") || e.HTTPStatus > 599 || len(uri) > 4096 {
		return e, false
	}
	e.Source = ip.Unmap().String()
	// Kept in memory for the shared-front-end count and nowhere else: it never
	// reaches the event's JSON, the evidence store or the console.
	if ua != "" && ua != "-" {
		e.UserAgent = clipRunes(ua, 200)
	}
	if stamp != "" {
		parsed := false
		for _, layout := range []string{time.RFC3339Nano, "02/Jan/2006:15:04:05 -0700"} {
			if t, err := time.Parse(layout, stamp); err == nil {
				e.Time = t.UTC()
				parsed = true
				break
			}
		}
		if !parsed {
			return e, false
		}
	} else {
		e.Detail = "日志未提供时间，使用实际读取时间"
	}
	u, err := url.ParseRequestURI(uri)
	if err != nil {
		return e, false
	}
	e.Path = u.EscapedPath()
	q := u.RawQuery
	if q == "" {
		q = separateArgs
	}
	e.Request = queryFacts(q, rawQueryKnown)
	if count, err := strconv.Atoi(responseSize); err == nil && count >= 0 {
		e.ReplyBytes = count
		e.Request.BytesState = bytesState
	}
	if len(e.Path) > 512 {
		e.Path = e.Path[:512]
	}
	decoded := u.Path
	for i := 0; i < 2; i++ {
		v, err := url.PathUnescape(decoded)
		if err != nil || v == decoded {
			break
		}
		decoded = v
	}
	lower := strings.ToLower(decoded)
	switch {
	case selfRequest(ip, uriWithPath(uri), observed):
		// The posture check asking this host's own web server: not a scanner,
		// and its string of 404s is not a burst of errors either. The request
		// does not always arrive from 127.0.0.1: an asset bound to one of this
		// host's own addresses sends it out of that address, and the log then
		// shows the host talking to itself.
		//
		// The raw URI is matched, not u.Path: the walk puts a per-run nonce on
		// its root request, and dropping the query would excuse every "/" from
		// this host for the whole window.
		e.Category = "self_check"
	case strings.Contains(lower, "/../") || strings.HasSuffix(lower, "/..") || strings.Contains(lower, "\\..\\"):
		e.Pattern = "path_traversal"
	case (e.HTTPStatus >= 400 || e.HTTPStatus == 0) && honeypotPath(lower):
		// A path nothing legitimate ever asks for, and the site itself says it
		// is not there. Nothing is served for these paths: there is no file to
		// fetch, no page to fingerprint and no code that could run. The request
		// alone is the signal. A 200 here means a real file happened to carry
		// that name, which is the site's own business, not a decoy hit.
		//
		// This is checked before the broader disclosure shapes below, because a
		// decoy path is the narrower and more certain of the two: /.git/config
		// reaching the site at all says more than "looks like a disclosure
		// attempt" does.
		e.Pattern = "honeypot_probe"
	case strings.Contains(lower, "/vendor/phpunit/") || strings.Contains(lower, "/eval-stdin.php") || strings.HasSuffix(lower, "/.env") || strings.Contains(lower, "/.git/"):
		e.Pattern = "sensitive_probe_path"
	case sensitiveProbePath(lower):
		e.Pattern = "sensitive_probe_path"
	case uploadCandidate(lower, e.Method):
		// Not proof of anything: a site takes uploads on purpose. Keep the
		// pattern so the long window can count it, but do not turn every
		// ordinary upload into a probe alert.
		e.Pattern = "upload_candidate"
	case e.Method == "TRACE" || e.Method == "TRACK" || e.Method == "CONNECT":
		e.Pattern = "unusual_method"
	default:
		for _, tag := range []string{"sqlmap", "nikto", "nuclei", "masscan", "zgrab", "gobuster", "dirbuster", "nmap"} {
			if strings.Contains(strings.ToLower(ua), tag) {
				e.Pattern = "scanner_signature"
				break
			}
		}
	}
	// upload_candidate is counted by the long-window recon memory only. A site
	// that accepts uploads is normal; making each one a probe alert would bury
	// the real thing under the site's own traffic.
	if e.Pattern == "honeypot_probe" {
		// A single request to a path no visitor has a reason to ask for is
		// intent to attack. It is still not proof that anything is vulnerable
		// or that an exploit worked: the response was the site's own, untouched.
		e.Kind = "web_honeypot"
		e.Summary = "有人请求了只有攻击工具才会访问的路径；这是探测意图，不是已得手的证据"
	} else if e.Pattern != "" && e.Pattern != "upload_candidate" {
		e.Kind = "web_probe"
		e.Summary = "访问日志出现 Web 探测特征；尚不是漏洞利用成功的证据"
	}
	e.Hash = sensorID(string(line))
	if errorLog || format == "error" {
		// Error messages include attacker-controlled paths, Host and Referer.
		// Preserve clues without asserting that a parsed client is the actor.
		e.Kind, e.Category = "web_error_hint", "untrusted_error_log"
		e.Summary = "错误日志关联线索；来源字段不能用于自动或自主封禁"
	}
	return e, true
}

func resolveLogAssets(source discoveredLog, e Event, s inventory.Snapshot) []string {
	ids := []string{}
	ports := map[uint16]bool{}
	for _, a := range s.Assets {
		if !stringIn(source.Assets, a.ID) || a.Protocol != "tcp" {
			continue
		}
		if e.Port != 0 && e.Port != a.Port {
			continue
		}
		ids = appendString(ids, a.ID)
		ports[a.Port] = true
	}
	if len(ports) > 1 && e.Port == 0 {
		return nil
	}
	sort.Strings(ids)
	return ids
}

func (a *Agent) MonitorWebLogs(ctx context.Context, root string) {
	// Exactly one bounded worker. A slow local site never holds up a log poll.
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				a.drainExposureChecks(ctx)
			}
		}
	}()
	a.noteEarlierWalk(time.Now())
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		a.readWebLogs(ctx, root)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func (a *Agent) readWebLogs(ctx context.Context, root string) {
	a.readWebLogsAt(ctx, root, time.Now().UTC())
}

// Only durable semantic changes invalidate the console. Pending offsets and
// counts are not published yet, while a successful later checkpoint must wake
// readers even if no more traffic arrives. Root Updated alone is not a change.
func webSemanticChanged(before, after SensorState) bool {
	return before.StaleWeb != after.StaleWeb || before.Oversize != after.Oversize || before.RotationGaps != after.RotationGaps || before.CursorEvictions != after.CursorEvictions || before.AuditLoss != after.AuditLoss || webAuditHealthChanged(before.AuditHealth, after.AuditHealth) || !reflect.DeepEqual(before.Logs, after.Logs) || !reflect.DeepEqual(before.Clients, after.Clients)
}

// A new root health timestamp is still retained in the pending checkpoint.
// Loss, coverage, identity or availability changes must cross it immediately.
func webAuditHealthChanged(before, after AuditHealth) bool {
	before.Updated, after.Updated = time.Time{}, time.Time{}
	return !reflect.DeepEqual(before, after)
}

// LastRead and per-poll line counts are live diagnostics, not a reason to
// invalidate every console page on an otherwise idle five-second poll.
func webSourcesChanged(before, after []SensorSourceStatus) bool {
	if len(before) != len(after) {
		return true
	}
	for i, current := range after {
		old := before[i]
		if old.Path != current.Path || old.State != current.State || old.Service != current.Service || old.Detail != current.Detail || !reflect.DeepEqual(old.AssetIDs, current.AssetIDs) {
			return true
		}
	}
	return false
}
func trimLogCursors(s *SensorState, active map[string]bool) {
	if len(s.Logs) <= 128 {
		return
	}
	keys := []string{}
	for key := range s.Logs {
		if !active[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		if len(s.Logs) <= 128 {
			break
		}
		delete(s.Logs, key)
		s.CursorEvictions++
	}
}

// loginPath is where a site takes a password. An AI-driven attacker guesses
// there as fast as it can; forty refusals in a minute is a program at work.
var loginPath = regexp.MustCompile(`(?i)(login|signin|sign-in|logon|session|passwd|password|auth)`)

const loginFailureBurst = 10

// honeypotPaths are paths no visitor, crawler or search engine asks for, and
// that this product never creates. Requesting one is a statement of intent.
//
// This is the safest form of a decoy: nothing is being served. The site's own
// 404 is the response, so an attacker cannot fingerprint "a fake", cannot read
// anything from it, and cannot turn it into access. The cost per request is one
// map lookup after the substring checks below.
//
// Only paths tied to a specific, named exploit tool or framework default
// belong here. Anything plausible enough to appear in an old bookmark would
// trade a real alert rate for a steady false-positive rate.
var honeypotPaths = []string{
	// Spring Boot actuator abuse and the classic configuration leak.
	"/actuator/env", "/actuator/heapdump", "/actuator/gateway/routes",
	"/jolokia/exec", "/jolokia/list",
	// Laravel's Ignition debug RCE.
	"/_ignition/execute-solution", "/_ignition/health-check",
	// ThinkPHP multi-language RCE and its invoker.
	"/index.php?s=/index/\\think\\app/invokefunction",
	"/index.php?s=index/\\think\\app/invokefunction",
	// phpMyAdmin setup and common webshell names left by scanners.
	"/phpmyadmin/setup/index.php", "/pma/setup/index.php",
	// Log4Shell probes and JNDI callbacks.
	"${jndi:ldap:", "${jndi:rmi:", "${jndi:dns:",
	// Widely-scanned appliance and middleware consoles.
	"/tmui/Control/jsp/linux/getFile.jsp", "/cgi-bin/luci/;stok=/locale",
	"/console/images/logo_24x24.gif", "/solr/admin/cores",
	// Backup and source leftovers that only a directory walker asks for.
	"/.env.local", "/.env.production", "/.env.backup", "/config.php.bak",
	"/www.zip", "/wwwroot.zip", "/htdocs.zip", "/backup.tar.gz", "/db.sql.gz",
	// Webshell names scanners cycle through after a successful upload.
	"/shell.php", "/cmd.php", "/upload/shell.php", "/1.php", "/x.php",
	"/favicon.php", "/test.php", "/info.php",
	// Source and history files that must never be served.
	"/.git/config", "/.git/HEAD", "/.svn/entries", "/.hg/hgrc",
	"/server-status", "/nginx_status", "/phpinfo.php", "/.DS_Store",
}

// honeypotPath is a substring match against the decoded, lower-cased path, so
// an attempt with a trailing slash, a query string or a case change still hits.
func honeypotPath(lower string) bool {
	for _, p := range honeypotPaths {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// sensitiveProbeFragments name files and endpoints that exist to be read, not
// browsed: configuration, backups, diagnostics and source-control leftovers.
// Matching one is not proof of an attack — these also appear in old bookmarks
// and broken links — so this only feeds the long-window recon counters.
var sensitiveProbeFragments = []string{
	"/.svn/", "/.hg/", "/.ds_store", "/.aws/", "/.docker/", "/.kube/",
	"/phpinfo", "/info.php", "/server-status", "/server-info", "/nginx_status",
	"/actuator/", "/debug/vars", "/debug/pprof", "/metrics", "/prometheus",
	"/swagger", "/api-docs", "/v2/api-docs", "/openapi.json",
	"/wp-config.php", "/configuration.php", "/config.php.bak", "/web.config",
	"/dump.sql", "/database.sql", "/backup.sql", "/db.sql", "/.sql.gz",
	"/id_rsa", "/.bash_history", "/.ssh/", "/authorized_keys",
	"/console/login", "/jmx-console", "/web-console", "/invoker/",
	"/solr/admin", "/manager/html", "/host-manager/", "/axis2/services",
	"/.token", "/admin.token", "/secret", "/credentials",
}

// sensitiveProbePath reports a path whose only purpose is disclosure. Suffixes
// are checked separately because a site may legitimately serve one file named
// "backup.zip" at the top level; the walker hits dozens.
func sensitiveProbePath(lower string) bool {
	for _, fragment := range sensitiveProbeFragments {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	for _, suffix := range []string{".sql", ".bak", ".old", ".swp", ".save", ".orig", ".tar.gz", ".tgz", ".zip", ".7z", ".rar", ".dump"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// uploadEndpoints are the shapes a file drop takes. A site that takes uploads
// is normal; three of them from a source that is also walking missing paths is
// the shape this detection exists for. Method is required so a plain page view
// never counts.
func uploadCandidate(lower, method string) bool {
	switch method {
	case "POST", "PUT":
	default:
		return false
	}
	for _, fragment := range []string{"/upload", "/uploads", "/import", "/attach", "/avatar", "/file/", "/files/", "/img/", "/image/", "/media/", "/profile/", "/photo"} {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}
