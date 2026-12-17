package hostagent

import (
	"math/bits"
	"strings"
	"time"
)

// A scanner does not have to be fast. The per-source rules in web_batch.go
// judge one minute at a time, so an attacker that probes a hundred paths over
// half an hour, or spreads the same probing across several sites on this host,
// stays under every one-minute count and never looks like anything.
//
// This window is deliberately long and deliberately cheap: it folds each
// request into fixed-size bitmaps and counts, so the cost per log line is a
// couple of hashes and ORs regardless of how much traffic arrives. Nothing
// here reads the filesystem or starts a scan of its own.
//
// It is evidence, not a verdict. A shared address behind a proxy can accumulate
// distinct 4xx paths from ordinary visitors, which is why the alert keeps the
// share of failures in its detail and why blocking still needs the separate
// per-minute rule in autoblock.go.

const (
	// reconWindow is how long a source's probing memory lasts.
	reconWindow = 30 * time.Minute
	// reconMaxSources bounds host memory regardless of traffic volume.
	reconMaxSources = 2048
	// reconDistinctFloor is the number of different paths answered with an
	// error before a source is worth a second look. A person mistyping a URL
	// does not reach this; a directory walker passes it in seconds.
	reconDistinctFloor = 12
	// reconWideFloor marks sustained walking, not just a bad link.
	reconWideFloor = 30
	// reconSensitiveFloor is how many canonical secret/backup/diagnostic paths
	// count as deliberate even when the total is small.
	reconSensitiveFloor = 3
	// reconSharePercent keeps a busy shared proxy from being reported only
	// because its address also carries background 404s.
	reconSharePercent = 40
)

// reconObservation is one source's bounded memory. All fields are value types
// so a copied state can never mutate the published one through a shared map.
type reconObservation struct {
	CardinalityVersion int       `json:"cardinality_version,omitempty"`
	Source             string    `json:"source"`
	Window             time.Time `json:"window"`
	FirstSeen          time.Time `json:"first_seen"`
	LastSeen           time.Time `json:"last_seen"`
	// Counts are reset with the window.
	Requests      int `json:"requests,omitempty"`
	Errors        int `json:"errors,omitempty"`
	Sensitive     int `json:"sensitive,omitempty"`
	Uploads       int `json:"uploads,omitempty"`
	Honeypots     int `json:"honeypots,omitempty"`
	AuthFailures  int `json:"auth_failures,omitempty"`
	PathBits      [8]uint64
	SensitiveBits [8]uint64 `json:"sensitive_path_bits,omitzero"`
	VHostBits     [8]uint64
	AssetIDs      []string  `json:"asset_ids,omitempty"`
	Level         int       `json:"level,omitempty"`
	LastAlertedAt time.Time `json:"last_alerted_at,omitzero"`
}

func (o reconObservation) distinctPaths() int {
	total := 0
	for _, word := range o.PathBits {
		total += bits.OnesCount64(word)
	}
	return total
}

func (o reconObservation) distinctSensitivePaths() int {
	total := 0
	for _, word := range o.SensitiveBits {
		total += bits.OnesCount64(word)
	}
	return total
}

func (o reconObservation) distinctVHosts() int {
	total := 0
	for _, word := range o.VHostBits {
		total += bits.OnesCount64(word)
	}
	return total
}

// reconBit maps a value into one of 512 bits. Collisions only make the count
// conservative, which is the safe direction: they can hide a probe, never
// invent one.
func reconBit(value string) (int, uint64) {
	sum := sensorID(value)
	var v uint64
	for i := 0; i < 16 && i < len(sum); i++ {
		var digit uint64
		c := sum[i]
		switch {
		case c >= '0' && c <= '9':
			digit = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			digit = uint64(c-'a') + 10
		default:
			digit = 0
		}
		v = v*16 + digit
	}
	return int(v % 512), v
}

func setReconBit(set *[8]uint64, value string) {
	if value == "" {
		return
	}
	bit, _ := reconBit(value)
	set[bit/64] |= 1 << (bit % 64)
}

// reconLevel grades what was seen. It only ever rises within a window so one
// episode is one alert per level, not one per request.
//
// The distinct-path floor exists to keep a single mistyped URL or a shared
// proxy's background 404s out. Deliberate disclosure paths and upload attempts
// are evidence on their own, so they bypass that floor instead of being hidden
// behind it: an attacker who asks for /.env, /.git/config and /backup.sql has
// shown intent with three requests, not thirty.
func (o reconObservation) level() int {
	distinct := o.distinctPaths()
	share := 100
	if o.Requests > 0 {
		share = o.Errors * 100 / o.Requests
	}
	// A decoy path is not a hint to be weighed against a floor. Nothing
	// legitimate asks for one, so a single hit is already the strongest
	// statement the log can make.
	if o.Honeypots > 0 || o.distinctSensitivePaths() >= reconSensitiveFloor*2 || distinct >= reconWideFloor*3 {
		return 3
	}
	if o.distinctSensitivePaths() >= reconSensitiveFloor || distinct >= reconWideFloor {
		return 2
	}
	if distinct < reconDistinctFloor {
		return 0
	}
	if share < reconSharePercent {
		return 0
	}
	return 1
}

func reconSummary(level int, o reconObservation) (string, string, string) {
	distinct, vhosts := o.distinctPaths(), o.distinctVHosts()
	base := "同一来源在 " + itoa(int(reconWindow/time.Minute)) + " 分钟内请求了至少 " + itoa(distinct) + " 个不同且没有正常返回的路径"
	sensitive := "同一来源连续请求了至少 " + itoa(o.distinctSensitivePaths()) + " 个不同的配置、备份或诊断路径（共 " + itoa(o.Sensitive) + " 次），符合敏感信息扫描特征"
	if vhosts > 1 {
		base += "，分布在 " + itoa(vhosts) + " 个站点"
	}
	switch level {
	case 3:
		if o.Honeypots > 0 {
			return "web_honeypot", "honeypot_probe", "同一来源在 " + itoa(int(reconWindow/time.Minute)) + " 分钟内请求了 " + itoa(o.Honeypots) + " 次诱饵路径。是否返回敏感内容需结合请求和应用记录核查。"
		}
		if o.distinctSensitivePaths() < reconSensitiveFloor*2 {
			return "web_recon", "recon_sustained", base + "；未取得独立攻击证据，仅记录"
		}
		return "web_recon", "recon_confirmed_sensitive", sensitive + "；已触发自动拦截条件，是否执行以处置记录为准；HTTP 状态码不能证明信息泄露"
	case 2:
		if o.distinctSensitivePaths() >= reconSensitiveFloor {
			return "web_recon", "recon_sensitive", sensitive + "；已触发自动拦截条件，是否执行以处置记录为准；尚不能认定已进入"
		}
		return "web_recon", "recon_sustained", base + "；可能是失效链接、业务调用或路径探测；没有独立攻击证据，不单凭错误路径数量自动封禁"
	default:
		return "web_recon", "recon_slow", base + "；可能是失效链接、业务调用或路径探测；没有独立攻击证据，不单凭错误路径数量自动封禁"
	}
}

// observe folds one log line into this source's memory and returns the alert
// to raise, if the level changed.
func (a *Agent) observeRecon(ev Event, state *State, now time.Time) (Event, bool) {
	if ev.Source == "" || ev.Source == "local" || ev.Category == "self_check" {
		return Event{}, false
	}
	if ev.Category == "maintenance" || ev.Category == "assistant_check" {
		return Event{}, false
	}
	if state.Sensors.Recon == nil {
		state.Sensors.Recon = map[string]reconObservation{}
	}
	o, exists := state.Sensors.Recon[ev.Source]
	if !exists || o.CardinalityVersion != 1 {
		if !exists && len(state.Sensors.Recon) >= reconMaxSources {
			// Refusing to grow is a coverage gap, not a clean result.
			state.Sensors.ReconOverflow++
			return Event{}, false
		}
		o = reconObservation{CardinalityVersion: 1, Source: ev.Source, Window: ev.Time, FirstSeen: ev.Time}
	}
	if ev.Time.Sub(o.Window) > reconWindow || ev.Time.Before(o.Window) {
		o = reconObservation{CardinalityVersion: 1, Source: ev.Source, Window: ev.Time, FirstSeen: ev.Time}
	}
	o.LastSeen = now
	o.Requests++
	// A 5xx says this server failed, not that the path is missing. Counting it
	// as a missing path turns an outage into "a stranger is walking the site":
	// a real case had 236 of 238 requests answered 502, and every ordinary
	// visitor who loaded a dozen addresses would have been reported as probing.
	// Server errors have their own detector (web_error_burst); recon needs the
	// site to answer before a request can mean anything about the path.
	// 429 is a rate limit the site chose, not a path that is absent.
	if serverError(ev.HTTPStatus) {
		state.Sensors.Recon[ev.Source] = o
		return Event{}, false
	}
	if ev.HTTPStatus >= 400 || ev.HTTPStatus == 0 {
		o.Errors++
		setReconBit(&o.PathBits, strings.ToLower(ev.Path))
	}
	switch ev.Pattern {
	case "sensitive_probe_path":
		// A monitoring scraper reading /metrics and getting 200 is doing its
		// job. Only a miss — or a path that is a secret rather than a status
		// page — counts toward the threshold that can end in a block.
		if ev.HTTPStatus < 200 || ev.HTTPStatus >= 400 && !serverError(ev.HTTPStatus) || !monitoringPath(strings.ToLower(ev.Path)) {
			o.Sensitive++
			if ev.Path != "" {
				bit, _ := reconBit(strings.ToLower(ev.Path))
				o.SensitiveBits[bit/64] |= 1 << uint(bit%64)
			}
		}
	case "upload_candidate":
		// A failed upload is not evidence of a file drop either.
		if !serverError(ev.HTTPStatus) {
			o.Uploads++
		}
	case "honeypot_probe":
		o.Honeypots++
	}
	if (ev.HTTPStatus == 401 || ev.HTTPStatus == 403) && loginPath.MatchString(ev.Path) {
		o.AuthFailures++
	}
	if ev.VHost != "" {
		setReconBit(&o.VHostBits, strings.ToLower(ev.VHost))
	}
	if len(o.AssetIDs) < 8 {
		for _, id := range ev.AssetIDs {
			o.AssetIDs = appendString(o.AssetIDs, id)
		}
	}
	level := o.level()
	if level <= o.Level {
		state.Sensors.Recon[ev.Source] = o
		return Event{}, false
	}
	o.Level, o.LastAlertedAt = level, now
	state.Sensors.Recon[ev.Source] = o
	kind, pattern, summary := reconSummary(level, o)
	out := Event{ID: sensorID("recon", ev.Source, o.Window.UTC().Format(time.RFC3339), itoa(level)), Time: now.UTC(),
		Kind: kind, Pattern: pattern, Sensor: "web_log", Source: ev.Source, Protocol: "TCP",
		AssetIDs: append([]string{}, o.AssetIDs...), Summary: summary,
		Detail: "按来源汇总多个站点与多个一分钟窗口；不是单条日志的判定，也不等同于利用成功"}
	return out, true
}

// pruneRecon drops expired sources so memory returns to baseline after an
// episode ends.
func pruneRecon(s *SensorState, now time.Time) {
	for source, o := range s.Recon {
		if now.Sub(o.LastSeen) > reconWindow {
			delete(s.Recon, source)
		}
	}
}

func cloneRecon(in map[string]reconObservation) map[string]reconObservation {
	if in == nil {
		return nil
	}
	out := make(map[string]reconObservation, len(in))
	for k, v := range in {
		v.AssetIDs = append([]string{}, v.AssetIDs...)
		out[k] = v
	}
	return out
}

// monitoringPath names endpoints that exist to be polled by monitoring:
// metrics scrape targets, API docs, health and status pages. Asking for one
// of these and getting an answer is ordinary operation, not a person looking
// for a way in, so a successful request never counts as sensitive probing.
// A failed one still does — that is a source guessing at endpoints it does
// not know exist.
func monitoringPath(lower string) bool {
	for _, fragment := range []string{
		"/metrics", "/prometheus", "/swagger", "/api-docs", "/openapi.json",
		"/actuator/", "/debug/vars", "/debug/pprof", "/server-status",
		"/server-info", "/nginx_status", "/healthz", "/health", "/readyz",
	} {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}

// serverError reports a status the server itself produced by failing. These
// are never evidence about a path, and must never feed a block decision.
func serverError(status int) bool {
	return status >= 500 && status < 600
}
