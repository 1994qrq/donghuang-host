package hostagent

import (
	"bytes"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
)

// Only a small set of non-secret value domains is retained. Unknown query
// keys may themselves be tokens; never save them as a substitute for values.
var publicParamNames = strings.Fields("page limit offset per_page count size sort order dir lang locale id q search query action file path url redirect next token access_token api_key key code state session uid user name")
var smallNumber = regexp.MustCompile(`^[0-9]{1,4}$`)
var dnsSite = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type HTTPRequestFacts struct {
	historical bool
	QueryState string   `json:"query_state"` // none, redacted, unavailable
	Parameters []string `json:"parameters,omitempty"`
	Omitted    int      `json:"omitted,omitempty"`
	LogPath    string   `json:"log_path,omitempty"`
	Site       string   `json:"site,omitempty"`
	SiteBasis  string   `json:"site_basis,omitempty"`
	BytesState string   `json:"response_bytes_state,omitempty"`
	Recovered  bool     `json:"recovered_from_log,omitempty"`
	SitePorts  []uint16 `json:"site_configured_ports,omitempty"`
}

type cachedRequestFacts struct {
	until time.Time
	facts HTTPRequestFacts
}

func (a *Agent) requestLogsLocked() (string, map[string]bool) {
	if a.sensorRoot == "" || !a.config.Sensors.WebLogs || a.status.Replay {
		return "", nil
	}
	known := map[string]bool{}
	for _, l := range a.sensorSources {
		if l.Service == "" && (l.State == "active" || l.State == "ambiguous" || l.State == "backlog") {
			known[l.Path] = true
		}
	}
	return a.sensorRoot, known
}

// A chat can start from the inbox without anyone opening the drawer. Give it
// the same bounded lookup for a retained legacy request. Native requests need
// no additional I/O. Never scan one log per referenced alert.
func (a *Agent) recoverChatRequests(refs []ChatRef) {
	ids := map[string]bool{}
	a.mu.Lock()
	for _, ref := range refs {
		if ref.Kind != "alert" {
			continue
		}
		if al, ok := a.alertLocked(ref.ID); ok {
			for _, id := range al.Evidence[:min(len(al.Evidence), 8)] {
				ids[id] = true
			}
		}
	}
	if len(ids) == 0 {
		a.mu.Unlock()
		return
	}
	var sites []webSurface
	if s := a.webSurfaces.Load(); s != nil {
		sites = *s
	}
	var events []Event
	for _, e := range a.state.Events {
		if ids[e.ID] && e.Request == nil && e.Method != "" && e.Sensor == "web_log" {
			e.Request = requestForDisplay(e, sites)
			events = append(events, e)
		}
	}
	if len(events) == 0 {
		a.mu.Unlock()
		return
	}
	root, known := a.requestLogsLocked()
	a.mu.Unlock()
	if len(known) > 0 {
		a.recoverRequests(root, known, events)
	}
}

func (a *Agent) cachedRequest(e Event) (HTTPRequestFacts, bool) {
	a.requestFactsMu.Lock()
	defer a.requestFactsMu.Unlock()
	v, ok := a.requestFactsCache[e.ID]
	return v.facts, ok && time.Now().Before(v.until)
}

// Re-read only a known log, outside the agent lock. All raw lines and raw query
// strings die here. The original event digest must match byte-for-byte.
func (a *Agent) recoverRequests(root string, knownLogs map[string]bool, events []Event) {
	const maxBytes = 2 << 20
	wanted := map[string][]int{}
	logName := ""
	for i := len(events) - 1; i >= 0; i-- {
		e := &events[i]
		f := e.Request
		if f == nil || !f.historical || f.QueryState != "unavailable" || e.Hash == "" || !knownLogs[f.LogPath] {
			continue
		}
		if cached, ok := a.cachedRequest(*e); ok {
			if cached.Recovered {
				*f = cached
			}
			continue
		}
		if logName == "" {
			logName = f.LogPath
		}
		if f.LogPath == logName && len(wanted) < 32 {
			wanted[e.Hash] = append(wanted[e.Hash], i)
		}
	}
	if logName == "" || !safeSensorPath(logName) || !a.requestLookupBusy.CompareAndSwap(false, true) {
		return
	}
	defer a.requestLookupBusy.Store(false)
	func() {
		fs, err := os.OpenRoot(root)
		if err != nil {
			return
		}
		defer fs.Close()
		f, err := fs.OpenFile(strings.TrimPrefix(logName, "/"), behaviorReadFlags, 0)
		if err != nil {
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return
		}
		off := max(int64(0), st.Size()-maxBytes)
		body, err := io.ReadAll(io.NewSectionReader(f, off, st.Size()-off))
		if err != nil {
			return
		}
		if off > 0 {
			_, body, _ = bytes.Cut(body, []byte{'\n'})
		}
		for line := range bytes.SplitAfterSeq(body, []byte{'\n'}) {
			if len(line) == 0 || len(line) > 16384 {
				continue
			}
			indices := wanted[sensorID(string(line))]
			for _, i := range indices {
				e := &events[i]
				v, ok := parseWebLine(line, "auto", e.Time)
				if !ok || v.Request == nil || v.Request.QueryState == "unavailable" || e.Source != v.Source || e.Method != v.Method || e.Path != v.Path || !e.Time.Equal(v.Time) || e.HTTPStatus != v.HTTPStatus {
					continue
				}
				r := *v.Request
				r.Recovered = true
				r.Site, r.SiteBasis, r.LogPath, r.SitePorts = e.Request.Site, e.Request.SiteBasis, logName, e.Request.SitePorts
				e.Request = &r
			}
		}
	}()
	a.requestFactsMu.Lock()
	defer a.requestFactsMu.Unlock()
	now := time.Now()
	if a.requestFactsCache == nil || len(a.requestFactsCache)+len(wanted) > 256 {
		a.requestFactsCache = map[string]cachedRequestFacts{}
	}
	for _, indices := range wanted {
		for _, i := range indices {
			e := events[i]
			a.requestFactsCache[e.ID] = cachedRequestFacts{until: now.Add(10 * time.Minute), facts: *e.Request}
		}
	}
}

func queryFacts(raw string, known bool) *HTTPRequestFacts {
	f := &HTTPRequestFacts{QueryState: "unavailable"}
	if !known {
		return f
	}
	f.QueryState = "none"
	if raw == "" {
		return f
	}
	f.QueryState = "redacted"
	for part := range strings.SplitSeq(raw, "&") {
		if part == "" {
			continue
		}
		key, val, has := strings.Cut(part, "=")
		key, err := url.QueryUnescape(key)
		if err != nil || !stringIn(publicParamNames, key) || len(f.Parameters) >= 8 {
			f.Omitted++
			continue
		}
		display := key
		if has {
			safe := false
			switch key {
			case "page", "per_page", "limit", "offset", "count", "size":
				safe = smallNumber.MatchString(val)
			case "order", "dir":
				safe = val == "asc" || val == "desc"
			case "lang", "locale":
				safe = stringIn([]string{"zh", "en", "zh-CN", "en-US"}, val)
			}
			if safe {
				display += "=" + val
			} else {
				display += "=已隐藏"
			}
		}
		f.Parameters = append(f.Parameters, display)
	}
	return f
}

func siteName(s string) string {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if len(s) <= 253 && dnsSite.MatchString(s) {
		return s
	}
	return ""
}

// An opened vhost log and a uniquely configured listener are distinct facts.
// A file-name hint is never used to assign an asset, port, or enforcement target.
func setLogSite(f *HTTPRequestFacts, sites []webSurface, historical bool) {
	if f.Site != "" || f.LogPath == "" {
		return
	}
	var site string
	var ports []uint16
	matches := 0
	for _, s := range sites {
		if !stringIn(s.AccessLogs, f.LogPath) {
			continue
		}
		matches++
		ports = s.ListenPorts
		if len(s.Names) > 0 {
			site = siteName(s.Names[0])
		}
	}
	if matches == 1 && site != "" {
		f.SitePorts = ports
		f.Site = site
		f.SiteBasis = "site_log"
		if historical {
			f.SiteBasis = "current_site_log"
		}
		return
	}
	if matches > 1 {
		f.SiteBasis = "shared_log"
		return
	}
	if strings.HasPrefix(f.LogPath, "/www/wwwlogs/") && strings.HasSuffix(f.LogPath, ".log") {
		f.Site = siteName(strings.TrimSuffix(path.Base(f.LogPath), ".log"))
		if f.Site != "" {
			f.SiteBasis = "log_filename"
		}
	}
}

func requestForDisplay(e Event, sites []webSurface) *HTTPRequestFacts {
	if e.Sensor != "web_log" || e.Method == "" {
		return nil
	}
	if e.Request != nil {
		f := *e.Request
		return &f
	}
	f := &HTTPRequestFacts{QueryState: "unavailable", historical: true}
	if _, s, ok := strings.Cut(e.Detail, "；日志："); ok {
		p, _, _ := strings.Cut(s, "；")
		if safeSensorPath(p) {
			f.LogPath = p
		}
	}
	setLogSite(f, sites, true)
	return f
}
