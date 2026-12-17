package defense

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const sessionCookie = "dh_session"
const decoyPrefix = "/__donghuang/decoy/"

type Source struct {
	Peer        string   `json:"peer_ip"`
	Client      string   `json:"client_ip"`
	Method      string   `json:"method"`
	TrustedHops []string `json:"trusted_hops"`
	Warning     string   `json:"warning,omitempty"`
}
type Trace struct {
	ScenarioID          string    `json:"scenario_id,omitempty"`
	PlayStep            string    `json:"play_step,omitempty"`
	ExecutedStrategies  []int     `json:"executed_strategies,omitempty"`
	ResponseWriteFailed bool      `json:"response_write_failed,omitempty"`
	RequestID           string    `json:"request_id"`
	EventID             uint64    `json:"event_id"`
	Time                time.Time `json:"time"`
	Source              Source    `json:"source"`
	SourceRef           string    `json:"source_ref"`
	SessionRef          string    `json:"session_ref,omitempty"`
	Scope               string    `json:"scope"`
	Action              string    `json:"action"`
	Status              int       `json:"status"`
	Path                string    `json:"path"`
	Signals             []string  `json:"signals"`
	OriginReached       bool      `json:"origin_reached"`
	OriginOutcome       string    `json:"origin_outcome"`
	TokenRef            string    `json:"token_ref,omitempty"`
	IssuedTokenRef      string    `json:"issued_token_ref,omitempty"`
	TokenEvent          string    `json:"token_event,omitempty"`
	IssuedRequestID     string    `json:"issued_request_id,omitempty"`
	Operator            string    `json:"operator"`
}
type tokenRecord struct {
	Ref             string    `json:"ref"`
	IssuedRequestID string    `json:"issued_request_id"`
	Expires         time.Time `json:"expires"`
}
type traceJournal struct {
	Trace *Trace       `json:"trace,omitempty"`
	Token *tokenRecord `json:"token,omitempty"`
}

func randomID() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic("secure random unavailable")
	}
	return hex.EncodeToString(b)
}
func (e *Engine) reference(kind, value string) string {
	m := hmac.New(sha256.New, e.identityKey)
	m.Write([]byte(kind + "\x00" + value))
	return hex.EncodeToString(m.Sum(nil)[:16])
}
func trustedIP(ip string, c Config) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, s := range c.TrustedProxies {
		p, err := netip.ParsePrefix(s)
		if err == nil && p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}
func normalizedIP(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}
func resolveSource(r *http.Request, c Config) Source {
	peer := sourceIP(r)
	if p, ok := normalizedIP(peer); ok {
		peer = p
	}
	s := Source{Peer: peer, Client: peer, Method: "socket", TrustedHops: []string{}}
	v := r.Header.Values("X-Forwarded-For")
	if !trustedIP(peer, c) {
		if len(v) > 0 {
			s.Warning = "untrusted_forwarded_header_ignored"
		}
		return s
	}
	if len(v) == 0 {
		s.Warning = "trusted_proxy_missing_client_chain"
		return s
	}
	if len(v) != 1 || len(v[0]) > 2048 {
		s.Warning = "invalid_forwarded_chain"
		return s
	}
	parts := strings.Split(v[0], ",")
	if len(parts) > 16 {
		s.Warning = "forwarded_chain_too_long"
		return s
	}
	ips := make([]string, len(parts))
	for i, v := range parts {
		p, ok := normalizedIP(v)
		if !ok {
			s.Warning = "invalid_forwarded_chain"
			return s
		}
		ips[i] = p
	}
	cursor := peer
	for i := len(ips) - 1; i >= 0; i-- {
		if !trustedIP(cursor, c) {
			break
		}
		s.TrustedHops = append(s.TrustedHops, cursor)
		cursor = ips[i]
	}
	s.Client = cursor
	s.Method = "trusted_x_forwarded_for"
	return s
}
func (e *Engine) session(r *http.Request, w http.ResponseWriter, c Config) (actor, scope, ref string) {
	if !c.SessionTracking {
		return "request:" + randomID(), "request", ""
	}
	var existing string
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == sessionCookie {
			existing = cookie.Value
			count++
		}
	}
	if count == 1 {
		parts := strings.Split(existing, ".")
		if len(parts) == 3 && len(parts[0]) == 48 && len(parts[2]) == 32 {
			expires, err := strconv.ParseInt(parts[1], 10, 64)
			_, hexerr := hex.DecodeString(parts[0])
			if err == nil && hexerr == nil && expires > time.Now().Unix() && expires <= time.Now().Add(25*time.Hour).Unix() && hmac.Equal([]byte(parts[2]), []byte(e.reference("session-signature", parts[0]+"."+parts[1]))) {
				ref = e.reference("session-reference", parts[0])
				return "session:" + ref, "gateway_session", ref
			}
		}
	}
	id := randomID()
	expires := time.Now().Add(24 * time.Hour)
	payload := id + "." + strconv.FormatInt(expires.Unix(), 10)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: payload + "." + e.reference("session-signature", payload), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil, MaxAge: 86400, Expires: expires})
	// The first request is unbound. Possession is only confirmed on a later request.
	return "request:" + randomID(), "request", ""
}
func stripGatewayCookie(r *http.Request) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, v := range cookies {
		if v.Name != sessionCookie {
			r.AddCookie(v)
		}
	}
}
func (e *Engine) initTrace(dir string) error {
	e.identityKey = make([]byte, 32)
	if dir == "" {
		_, err := rand.Read(e.identityKey)
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	p := filepath.Join(dir, "identity.key")
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		if _, err = rand.Read(e.identityKey); err != nil {
			return err
		}
		if err = os.WriteFile(p, e.identityKey, 0600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else {
		if len(b) != 32 {
			return fmt.Errorf("identity key has invalid length")
		}
		e.identityKey = b
	}
	e.tracePath = filepath.Join(dir, "trace.jsonl")
	// Replay the bounded current and previous journals; only non-expired token hashes survive.
	for _, path := range []string{e.tracePath + ".previous", e.tracePath} {
		f, err := os.Open(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		s := bufio.NewScanner(f)
		s.Buffer(make([]byte, 4096), 65536)
		for s.Scan() {
			var record traceJournal
			if json.Unmarshal(s.Bytes(), &record) != nil {
				continue
			}
			if record.Trace != nil {
				e.appendTraceLocked(*record.Trace)
			}
			if record.Token != nil && record.Token.Expires.After(time.Now()) {
				if len(e.tokens) < 4096 {
					e.tokens[record.Token.Ref] = *record.Token
				}
			}
		}
		err = s.Err()
		f.Close()
		if err != nil {
			return err
		}
	}
	e.traceJournal, err = newJournal(e.tracePath, e.auditError)
	return err
}
func (e *Engine) appendTraceLocked(t Trace) {
	e.traces = append(e.traces, t)
	if len(e.traces) > 500 {
		e.traces = append([]Trace{}, e.traces[len(e.traces)-500:]...)
	}
}
func (e *Engine) writeTraceJournal(record traceJournal, durable bool) error {
	if e.traceJournal == nil {
		return nil
	}
	b, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return e.traceJournal.append(append(b, '\n'), durable)
}
func (e *Engine) recordTrace(ev Event, source Source) {
	t := Trace{RequestID: ev.RequestID, EventID: ev.ID, Time: ev.Time, Source: source, SourceRef: ev.SourceRef, SessionRef: ev.SessionRef, Scope: ev.Scope, Action: ev.Action, Status: ev.Status, Path: ev.Path, Signals: ev.Signals, OriginReached: ev.OriginReached, TokenRef: ev.TokenRef, TokenEvent: ev.TokenEvent, IssuedRequestID: ev.IssuedRequestID, Operator: "unknown"}
	t.OriginOutcome = ev.OriginOutcome
	t.IssuedTokenRef = ev.IssuedTokenRef
	t.ScenarioID = ev.ScenarioID
	t.PlayStep = ev.PlayStep
	t.ExecutedStrategies = append([]int{}, ev.ExecutedStrategies...)
	t.ResponseWriteFailed = ev.ResponseWriteFailed
	e.mu.Lock()
	e.appendTraceLocked(t)
	e.mu.Unlock()
	e.auditEnqueueError(e.writeTraceJournal(traceJournal{Trace: &t}, false))
}
func (e *Engine) TraceSnapshot() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return map[string]any{"records": append([]Trace{}, e.traces...), "generated_at": time.Now().UTC(), "operator": "unknown", "identity_scope": "网关会话只证明持有签发标识，不代表登录账号或真实个人。", "limits": "最多保留最近 500 条展示；来源原始地址仅在鉴权取证接口提供。"}
}
func (e *Engine) issueToken(ev *Event) (string, error) {
	e.tokenMu.Lock()
	defer e.tokenMu.Unlock()
	raw := randomID()
	ref := e.reference("decoy-token", raw)
	t := tokenRecord{Ref: ref, IssuedRequestID: ev.RequestID, Expires: time.Now().Add(30 * time.Minute)}
	e.mu.Lock()
	for k, v := range e.tokens {
		if time.Now().After(v.Expires) {
			delete(e.tokens, k)
		}
	}
	if len(e.tokens) >= 4096 {
		e.mu.Unlock()
		return "", fmt.Errorf("decoy token budget exceeded")
	}
	e.mu.Unlock()
	if err := e.writeTraceJournal(traceJournal{Token: &t}, true); err != nil {
		e.auditEnqueueError(err)
		return "", err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.tokens[ref] = t
	ev.TokenRef = ref
	ev.TokenEvent = "issued"
	ev.IssuedRequestID = ev.RequestID
	return raw, nil
}
func (e *Engine) decoyRequest(w http.ResponseWriter, r *http.Request, c Config, ev *Event) bool {
	if !strings.HasPrefix(r.URL.Path, decoyPrefix) {
		return false
	}
	ev.Action = "block"
	ev.Strategy = 33
	if !c.On(2) || !c.On(33) || r.URL.Path != decoyPrefix+"export" || (r.Method != "GET" && r.Method != "HEAD") {
		http.NotFound(w, r)
		return true
	}
	v := r.URL.Query()["ticket"]
	if len(v) != 1 || len(v[0]) != 48 {
		http.NotFound(w, r)
		return true
	}
	ref := e.reference("decoy-token", v[0])
	e.mu.Lock()
	record, ok := e.tokens[ref]
	e.mu.Unlock()
	if !ok || !record.Expires.After(time.Now()) {
		http.NotFound(w, r)
		return true
	}
	ev.Action = "decoy"
	ev.TokenRef = ref
	ev.TokenEvent = "used"
	ev.IssuedRequestID = record.IssuedRequestID
	ev.Signals = append(ev.Signals, "issued-decoy-token-used")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != "HEAD" {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "records": []map[string]any{{"id": 1042, "email": "archive-user@example.invalid", "role": "viewer"}}, "snapshot": "snapshot-" + ref[:12]})
	}
	return true
}
