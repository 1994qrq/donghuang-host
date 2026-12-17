package hostagent

// A local response describes what the local probe received, never the bytes
// served to a visitor. This worker can record an observation, not take action.

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	// exposureVerifyInterval is how long one path stays verified after a
	// check, so a scanner's hundred requests cost one lookup.
	exposureVerifyInterval = 10 * time.Minute
	// exposureVerifyMax bounds the memory of what has been verified recently.
	exposureVerifyMax = 512
	// exposureVerifyTimeout bounds one lookup.
	exposureVerifyTimeout = 6 * time.Second
	// exposureVerifySamples bounds how many pending checks are kept.
	exposureVerifySamples = 64
)

// exposureCheck is one pending question: did this path hand out content.
type exposureCheck struct {
	AssetID string
	Port    uint16
	Host    string
	Path    string
	// Source is who asked for it, so the alert can name them.
	Source string
	// Seen is when the attacker asked.
	Seen    time.Time
	EventID string
}

// exposureVerdict is what the site did.
type exposureVerdict struct {
	Reached bool
	Leaked  bool
	// What names the kind of file that was served, in the owner's words.
	What   string
	Status int
	// Bytes is the locally sampled length, not the visitor's response length.
	Bytes int
	// Severe sets the local alert priority only.
	Severe bool
}

// verifyPredicate returns a content test for a sensitive path, or nil when the
// path is not one this can decide from the body alone. Each test is written to
// reject ordinary HTML: a site that answers everything with its index page
// must never look like a leak.
func verifyPredicate(lower string) (string, func([]byte) bool, bool) {
	plain := func(head []byte, wanted [][]byte) bool {
		if looksHTML(head) {
			return false
		}
		for _, w := range wanted {
			if bytes.Contains(head, w) {
				return true
			}
		}
		return false
	}
	switch {
	case strings.HasSuffix(lower, "/.git/head"):
		return "Git 仓库的 HEAD 文件", func(head []byte) bool { return gitHead.Match(head) }, true
	case strings.HasSuffix(lower, "/.git/config"):
		return "Git 仓库的配置", func(head []byte) bool { return plain(head, [][]byte{[]byte("[core]"), []byte("[remote ")}) }, true
	case strings.Contains(lower, "/.git/") || strings.HasSuffix(lower, "/.git"):
		// A packfile or object is binary; anything else under .git that is
		// not a page is a source-tree leak.
		return "Git 仓库文件", func(head []byte) bool {
			return !looksHTML(head) && len(head) > 0 && (!isPrintable(head) || bytes.Contains(head, []byte("[core]")))
		}, true
	case strings.HasSuffix(lower, "/.env") || strings.Contains(lower, "/.env.") || strings.HasSuffix(lower, "/.env.local") || strings.HasSuffix(lower, "/.env.production"):
		// .env.example and its siblings are published on purpose by many
		// projects. Treating one as a leak would stop a service for a file
		// the owner put there deliberately.
		if strings.HasSuffix(lower, "/.env.example") || strings.HasSuffix(lower, "/.env.sample") || strings.HasSuffix(lower, "/.env.template") || strings.HasSuffix(lower, "/.env.dist") {
			return "", nil, false
		}
		return "含凭据字段的环境配置", credentialAssignment, true
	case strings.HasSuffix(lower, "/wp-config.php") || strings.HasSuffix(lower, "/config.php"):
		return "网站配置文件", func(head []byte) bool {
			return plain(head, [][]byte{[]byte("DB_NAME"), []byte("DB_HOST")})
		}, true
	case strings.HasSuffix(lower, "/.htpasswd"):
		return "访问密码文件", func(head []byte) bool { return plain(head, [][]byte{[]byte(":")}) && passwordLine.Match(head) }, true
	case strings.HasSuffix(lower, "/.ds_store"):
		return "目录列表缓存", func(head []byte) bool { return bytes.HasPrefix(head, []byte("\x00\x00\x00\x01Bud1")) }, false
	case strings.Contains(lower, "/.svn/"):
		return "SVN 版本库文件", func(head []byte) bool { return bytes.HasPrefix(head, []byte("SQLite format 3")) }, true
	case strings.HasSuffix(lower, ".sql"):
		return "数据库导出文件", func(head []byte) bool { return sqlDump(head) }, true
	case strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".rar") || strings.HasSuffix(lower, ".7z"):
		return "打包的备份文件", func(head []byte) bool { return archive(head) }, true
	case strings.HasSuffix(lower, "/phpinfo.php") || strings.HasSuffix(lower, "/info.php"):
		return "服务器信息页", func(head []byte) bool { return phpinfo(head) }, false
	}
	return "", nil, false
}

// Values are inspected only in memory; neither matching lines nor hashes of
// their values are returned. A non-placeholder value is a clue, not a tested key.
func credentialAssignment(head []byte) bool {
	if looksHTML(head) {
		return false
	}
	for _, line := range strings.Split(string(head), "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export ")), "=")
		if !ok {
			continue
		}
		key = strings.ToUpper(strings.TrimSpace(key))
		matched := key == "APP_KEY" || key == "PASSWORD" || key == "SECRET" || key == "TOKEN"
		for _, suffix := range []string{"_PASSWORD", "_PASSWD", "_SECRET", "_TOKEN", "_PRIVATE_KEY", "_API_KEY", "_ACCESS_KEY"} {
			matched = matched || strings.HasSuffix(key, suffix)
		}
		if !matched {
			continue
		}
		val = strings.TrimSpace(strings.SplitN(val, " #", 2)[0])
		val = strings.Trim(strings.TrimSpace(val), "\"'")
		lower := strings.ToLower(val)
		if val == "" || strings.ContainsAny(val, "${}<>") || strings.Trim(val, "*xX.-_") == "" {
			continue
		}
		placeholder := false
		for _, word := range []string{"example", "sample", "fixture", "placeholder", "change-me", "changeme", "replace-me", "your_", "your-", "dummy"} {
			placeholder = placeholder || strings.Contains(lower, word)
		}
		if !placeholder && lower != "null" && lower != "none" && lower != "password" {
			return true
		}
	}
	return false
}

// isPrintable reports that the body is mostly text, so the caller can tell a
// binary object from an HTML page.
func isPrintable(head []byte) bool {
	if len(head) == 0 {
		return true
	}
	bad := 0
	for _, c := range head {
		if c == 0 || c < 9 || (c > 13 && c < 32) {
			bad++
		}
	}
	return bad*100/len(head) < 5
}

// verifyExposure asks one local site for one path and decides whether what
// came back is the file itself. It never writes anything and never leaves the
// host.
func verifyExposure(ctx context.Context, address string, port uint16, host, path string) exposureVerdict {
	name, hit, severe := verifyPredicate(strings.ToLower(path))
	if hit == nil {
		return exposureVerdict{}
	}
	client := probeClient()
	ctx, cancel := context.WithTimeout(ctx, exposureVerifyTimeout)
	defer cancel()
	for _, scheme := range []string{"http", "https"} {
		url := scheme + "://" + net.JoinHostPort(address, itoa(int(port))) + path
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			continue
		}
		// The same string a scanner sends. We are not pretending to be a
		// browser; we are repeating the question and reading the answer.
		request.Header.Set("User-Agent", "Donghuang-Verify/1 (local read-only check)")
		request.Header.Set("Range", "bytes=0-8191")
		if host != "" {
			request.Host = host
		}
		response, err := client.Do(request)
		if err != nil {
			continue
		}
		head, _ := io.ReadAll(io.LimitReader(response.Body, 8192))
		response.Body.Close()
		if response.StatusCode == http.StatusBadRequest && bytes.Contains(head, []byte("HTTPS")) {
			// This port speaks TLS; try it that way.
			continue
		}
		verdict := exposureVerdict{Reached: true, Status: response.StatusCode, Bytes: len(head)}
		if response.StatusCode >= 200 && response.StatusCode < 300 && hit(head) {
			verdict.Leaked, verdict.What, verdict.Severe = true, name, severe
		}
		return verdict
	}
	return exposureVerdict{}
}

// exposureQueue collects the sensitive requests worth verifying. It is
// bounded: a scan of a thousand paths costs the last few dozen.
func (a *Agent) queueExposureCheck(check exposureCheck) {
	a.exposureMu.Lock()
	defer a.exposureMu.Unlock()
	if a.exposureSeen == nil {
		a.exposureSeen = map[string]time.Time{}
	}
	key := check.AssetID + "|" + itoa(int(check.Port)) + "|" + strings.ToLower(check.Host) + "|" + check.Path
	now := time.Now()
	if last, ok := a.exposureSeen[key]; ok && now.Sub(last) < exposureVerifyInterval {
		return
	}
	if len(a.exposurePending) >= exposureVerifySamples {
		a.exposureOverflow++
		return
	}
	// FIFO slots provide a hard bound even when every key is new and fresh.
	if old := a.exposureSlots[a.exposureNext]; old != "" {
		if stamp := a.exposureSeen[old]; stamp.Equal(a.exposureSlotTime[a.exposureNext]) {
			delete(a.exposureSeen, old)
		}
	}
	a.exposureSlots[a.exposureNext], a.exposureSlotTime[a.exposureNext] = key, now
	a.exposureNext = (a.exposureNext + 1) % exposureVerifyMax
	a.exposureSeen[key] = now
	a.exposurePending = append(a.exposurePending, check)
}

// drainExposureChecks verifies everything queued and files an alert for each
// path that actually handed out content. It runs off the log-reading path so a
// slow site cannot hold up detection.
func (a *Agent) drainExposureChecks(ctx context.Context) {
	a.exposureMu.Lock()
	count := min(4, len(a.exposurePending))
	checks := append([]exposureCheck(nil), a.exposurePending[:count]...)
	a.exposurePending = a.exposurePending[count:]
	a.exposureMu.Unlock()
	var results []exposureResult
	defer func() { a.commitExposureResults(results) }()
	for _, check := range checks {
		if ctx.Err() != nil {
			return
		}
		a.mu.Lock()
		enabled := a.localProbes && !a.status.Replay && a.status.StorageOK && a.config.Sensors.WebLogs && !a.config.Sensors.NoLocalProbes
		var target string
		var found bool
		for _, asset := range a.inventory.Assets {
			if asset.ID == check.AssetID && asset.Port == check.Port && asset.Protocol == "tcp" {
				target, found = localAddress(asset.Address), true
				break
			}
		}
		a.mu.Unlock()
		if !enabled {
			continue
		}
		ip, ipErr := netip.ParseAddr(target)
		if found && (ipErr != nil || !ip.IsLoopback() && !ownAddresses(time.Now())[ip.Unmap()]) {
			found = false
		}
		if !found {
			continue
		}
		if now := time.Now(); now.Sub(check.Seen) > 5*time.Minute || check.Seen.After(now.Add(time.Minute)) {
			results = append(results, exposureResult{check: check, gap: "排队期间证据已过时，未发起本机复核"})
			continue
		}
		noteOwnPath(check.Path, time.Now())
		verdict := verifyExposure(ctx, target, check.Port, check.Host, check.Path)
		if !verdict.Reached {
			// Could not ask. That is a gap, not a clean result: record it so
			// the console can show that this path was never checked.
			results = append(results, exposureResult{check: check, gap: "没能连上本机网站，未核验这条路径是否真的泄露"})
			continue
		}
		if !verdict.Leaked {
			continue
		}
		results = append(results, exposureResult{check: check, verdict: verdict})
	}
}

type exposureResult struct {
	check   exposureCheck
	verdict exposureVerdict
	gap     string
}

func (a *Agent) commitExposureResults(results []exposureResult) {
	if len(results) == 0 {
		return
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	if !a.status.StorageOK {
		a.mu.Unlock()
		return
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	now := time.Now().UTC()
	changed := false
	for _, r := range results {
		if r.gap != "" {
			c := r.check
			state.Events = append(state.Events, Event{ID: sensorID("exposure-gap", c.EventID, c.AssetID, c.Path, now.Format(time.RFC3339Nano)), Time: now, Kind: "exposure_unverified", Source: c.Source, Path: c.Path, AssetIDs: []string{c.AssetID}, Port: c.Port, Summary: "本机网站复核未完成", Detail: r.gap, CausalIDs: appendString(nil, c.EventID)})
			changed = true
		} else if a.addExposureReadLocked(&state, r.check, r.verdict, now) {
			changed = true
		}
	}
	a.mu.Unlock()
	if changed {
		trimEvents(&state)
		_ = a.commitEvidenceFor(saveExposureVerify, state, now)
	}
}

func (a *Agent) addExposureReadLocked(state *State, check exposureCheck, verdict exposureVerdict, now time.Time) bool {
	path := check.Path
	retained := false
	for _, ev := range state.Events {
		if ev.ID == check.EventID && ev.Kind == "web_probe" && ev.Path == check.Path && stringIn(ev.AssetIDs, check.AssetID) {
			retained = true
			break
		}
	}
	if !retained {
		return false
	}
	if check.Host != "" {
		path = check.Host + path
	}
	event := Event{ID: sensorID("exposure-local", check.EventID, check.AssetID, check.Host, check.Path), Time: now,
		Kind: "web_exposure_local", Sensor: "local_review", Source: check.Source, Path: path, AssetIDs: []string{check.AssetID}, Port: check.Port, CausalIDs: appendString(nil, check.EventID),
		HTTPStatus: verdict.Status,
		Summary:    "本机复核可读取" + verdict.What + "，外部响应未确认",
		Detail:     "访问日志记录了请求，本机随后读取了该路径；原请求的响应正文未采集，相同状态码或长度不能证明外泄或主机失陷。"}
	severity := "medium"
	if verdict.Severe {
		severity = "high"
	}
	a.addObservationLocked(state, event, severity)
	return true
}
