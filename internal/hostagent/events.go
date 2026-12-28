package hostagent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Event struct {
	OriginalSummary string            `json:"original_summary,omitempty"`
	Process         *ProcessFacts     `json:"process,omitempty"`
	SourcePort      uint16            `json:"source_port,omitempty"`
	AuditID         string            `json:"audit_id,omitempty"`
	AssetIDs        []string          `json:"asset_ids,omitempty"`
	Sensor          string            `json:"sensor,omitempty"`
	Category        string            `json:"category,omitempty"`
	CausalIDs       []string          `json:"causal_ids,omitempty"`
	ProcessChain    []ProcessEvidence `json:"process_chain,omitempty"`
	Destination     string            `json:"destination,omitempty"`
	Method          string            `json:"method,omitempty"`
	Request         *HTTPRequestFacts `json:"request,omitempty"`
	// Auth is how an SSH login was authenticated (password, publickey).
	Auth       string `json:"auth,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	// ReplyBytes is the response size the access log recorded. It is the only
	// trace of a blind injection, which is decided by the size alone.
	ReplyBytes    int       `json:"reply_bytes,omitempty"`
	VHost         string    `json:"vhost,omitempty"`
	UploadRef     string    `json:"upload_ref,omitempty"`      // hash of server-generated request id
	UploadAuditID string    `json:"upload_audit_id,omitempty"` // request-scoped audit reference supplied by server instrumentation
	UploadStart   time.Time `json:"upload_start,omitzero"`
	UploadPath    string    `json:"upload_path,omitempty"` // backend-resolved destination, not a client filename
	UploadPID     int       `json:"upload_worker_pid,omitempty"`
	// UserAgent is the client string the access log recorded, kept only as a
	// shape: how many different clients one address is carrying is what tells
	// a shared front end from a single scanner. The value is hashed for that
	// count and never shown.
	UserAgent string `json:"-"`
	Pattern   string `json:"pattern,omitempty"`
	// Transport is how many distinct TCP ports a scan covered. It is carried
	// on the event so the response path can tell a sweep from a stray probe.
	Transport int       `json:"transport,omitempty"`
	Sequence  uint64    `json:"sequence,omitempty"`
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`
	Source    string    `json:"source,omitempty"`
	User      string    `json:"user,omitempty"`
	Path      string    `json:"path,omitempty"`
	Hash      string    `json:"hash,omitempty"`
	PID       int       `json:"pid,omitempty"`
	PPID      int       `json:"ppid,omitempty"`
	UID       string    `json:"uid,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Port      uint16    `json:"port,omitempty"`
	Protocol  string    `json:"protocol,omitempty"`
	Summary   string    `json:"summary"`
}

type Alert struct {
	ObservationKey       string            `json:"observation_key,omitempty"`
	OriginalActionDetail string            `json:"original_action_detail,omitempty"`
	OriginalSummary      string            `json:"original_summary,omitempty"`
	OriginalSeverity     string            `json:"original_severity,omitempty"`
	CorrelationState     string            `json:"correlation_state,omitempty"`
	CorrelationBasis     *CorrelationBasis `json:"correlation_basis,omitempty"`
	CorrelationUpdatedAt time.Time         `json:"correlation_updated_at,omitzero"`
	CorrelationDeadline  time.Time         `json:"correlation_deadline,omitzero"`
	CorrelationDetail    string            `json:"correlation_detail,omitempty"`
	AssetContext         []AssetContext    `json:"asset_context,omitempty"`
	RiskEvidence         []RiskEvidence    `json:"risk_evidence,omitempty"`
	AssetIDs             []string          `json:"asset_ids,omitempty"`
	Count                int               `json:"count,omitempty"`
	FirstSeen            time.Time         `json:"first_seen,omitempty"`
	MemberIDs            []string          `json:"member_ids,omitempty"`
	FindingIDs           []string          `json:"finding_ids,omitempty"`
	Recommendation       string            `json:"recommendation,omitempty"`
	Compromise           string            `json:"compromise_state,omitempty"`
	ID                   string            `json:"id"`
	Time                 time.Time         `json:"time"`
	Kind                 string            `json:"kind"`
	Source               string            `json:"source,omitempty"`
	Severity             string            `json:"severity"`
	Summary              string            `json:"summary"`
	Evidence             []string          `json:"evidence"`
	Action               string            `json:"action"`
	ActionReused         bool              `json:"action_reused,omitempty"`
	// PermanentBan marks a repeat offender's ban as one that does not expire.
	// The expiry is meaningless when it is set; the ban lives in the manual
	// set so the console can list it and the owner can lift it.
	PermanentBan bool      `json:"permanent_ban,omitempty"`
	ActionDetail string    `json:"action_detail"`
	Expires      time.Time `json:"expires,omitempty"`
	// Pattern is the detector's own name for the shape it saw (recon level,
	// burst kind). Policy decisions read it; the console shows the summary.
	Pattern string `json:"pattern,omitempty"`
	// Transport counts only the TCP probes behind a port_scan alert. Evidence
	// IDs are opaque hashes, so the transport has to be counted where it is
	// still known: a bare SYN or an ICMP packet carries a source anyone can
	// forge, and only TCP can complete a handshake.
	Transport int `json:"transport,omitempty"`
	// Places says where the script changes counted in this alert were made.
	Places []AlertPlace `json:"places,omitempty"`
	// Visitors are the addresses a site logged when its shell started.
	Visitors *AlertVisitors `json:"visitors,omitempty"`
}

var failedSSH = regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S{1,64}) from (\S+) port [0-9]+(?: ssh2)?$`)
var acceptedSSH = regexp.MustCompile(`^Accepted (?:password|publickey|keyboard-interactive/pam) for (\S{1,64}) from (\S+) port [0-9]+(?: ssh2)?(?:[: ].*)?$`)

// sshAuth names the method of an "Accepted <method> for ..." line.
func sshAuth(message string) string {
	if fields := strings.Fields(message); len(fields) > 1 && fields[1] == "publickey" {
		return "publickey"
	}
	return "password"
}

var auditType = regexp.MustCompile(`(?:^| )type=([A-Z_]{3,32})(?: |$)`)
var auditField = regexp.MustCompile(`(?:^| )([a-zA-Z_]+)="([^"]{0,512})"`)
var auditBareField = regexp.MustCompile(`(?:^| )([a-zA-Z_]+)=([^ ]{1,256})`)

// Journal metadata with a leading underscore is supplied by journald. A MESSAGE
// claiming to be sshd/kernel is not enough; do not accept application log spoofing.
// ParseJournal decodes one journald record. Process uses parseJournal
// directly so the same bytes are decoded once and shared with the audit path.
func ParseJournal(b []byte) (Event, string, error) {
	ev, cursor, _, err := parseJournal(b)
	return ev, cursor, err
}

func parseJournal(b []byte) (Event, string, map[string]json.RawMessage, error) {
	var row map[string]json.RawMessage
	if err := json.Unmarshal(b, &row); err != nil {
		return Event{}, "", nil, err
	}
	value := func(key string) string { var s string; _ = json.Unmarshal(row[key], &s); return s }
	cursor := value("__CURSOR")
	if cursor == "" || len(cursor) > 4096 {
		return Event{}, "", nil, fmt.Errorf("journal cursor missing or oversized")
	}
	us, err := strconv.ParseInt(value("__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil || us <= 0 {
		return Event{}, cursor, nil, fmt.Errorf("invalid journal timestamp")
	}
	sum := sha256.Sum256([]byte(cursor))
	ev := Event{ID: hex.EncodeToString(sum[:16]), Time: time.UnixMicro(us).UTC()}
	message := value("MESSAGE")
	if len(message) > 16384 {
		return Event{}, cursor, row, nil
	}
	comm, unit, uid := value("_COMM"), value("_SYSTEMD_UNIT"), value("_UID")
	if uid == "0" && (comm == "sshd" || comm == "sshd-session") && (unit == "ssh.service" || unit == "sshd.service" || strings.HasPrefix(unit, "ssh@")) {
		matches := failedSSH.FindStringSubmatch(message)
		if matches != nil {
			ev.Kind = "ssh_failure"
			ev.Summary = "SSH 认证失败"
		} else {
			matches = acceptedSSH.FindStringSubmatch(message)
			if matches != nil {
				ev.Kind = "ssh_success"
				ev.Auth = sshAuth(message)
				ev.Summary = "SSH 认证成功；不代表已确认入侵"
			}
		}
		if matches != nil {
			ip, err := netip.ParseAddr(matches[2])
			if err != nil {
				return Event{}, cursor, row, nil
			}
			ev.User = strings.Clone(matches[1])
			ev.Source = ip.Unmap().String()
			return ev, cursor, row, nil
		}
	}
	if value("_TRANSPORT") == "kernel" && strings.HasPrefix(message, "DH-PROBE ") {
		fields := map[string]string{}
		for _, part := range strings.Fields(message) {
			if k, v, ok := strings.Cut(part, "="); ok {
				fields[k] = v
			}
		}
		ip, ipErr := netip.ParseAddr(fields["SRC"])
		port, portErr := strconv.ParseUint(fields["DPT"], 10, 16)
		if ipErr == nil && portErr == nil && port > 0 && (fields["PROTO"] == "TCP" || fields["PROTO"] == "UDP") {
			ev.Kind = "network_probe"
			ev.Source = ip.Unmap().String()
			ev.Port = uint16(port)
			sp, _ := strconv.ParseUint(fields["SPT"], 10, 16)
			ev.SourcePort = uint16(sp)
			if dst, e := netip.ParseAddr(fields["DST"]); e == nil {
				ev.Destination = dst.Unmap().String()
			}
			ev.Protocol = fields["PROTO"]
			ev.Summary = "内核记录的入站新连接探测；采样记录不代表全量流量"
			return ev, cursor, row, nil
		}
		if ipErr == nil && (fields["PROTO"] == "ICMP" || fields["PROTO"] == "ICMPv6") {
			ev.Kind = "network_probe"
			ev.Source = ip.Unmap().String()
			ev.Protocol = fields["PROTO"]
			ev.Summary = "内核记录的入站 ICMP 探测；源地址可能伪造，采样不代表全量流量"
			return ev, cursor, row, nil
		}
	}
	if value("_TRANSPORT") == "kernel" && strings.HasPrefix(message, "DH-OUT ") {
		fields := map[string]string{}
		for _, part := range strings.Fields(message) {
			if k, v, ok := strings.Cut(part, "="); ok {
				fields[k] = v
			}
		}
		ip, ipErr := netip.ParseAddr(fields["DST"])
		port, portErr := strconv.ParseUint(fields["DPT"], 10, 16)
		if ipErr == nil && portErr == nil && port > 0 && fields["PROTO"] == "TCP" && ip.Unmap().IsPrivate() {
			ev.Kind = "outbound_probe"
			ev.Source = "local"
			ev.Destination = ip.Unmap().String()
			ev.Port = uint16(port)
			ev.Protocol = "TCP"
			if uid := fields["UID"]; len(uid) <= 10 {
				ev.UID = uid
			}
			ev.Summary = "本机向内网机器的管理或数据库端口发起了新连接"
			return ev, cursor, row, nil
		}
	}
	if transport := value("_TRANSPORT"); transport == "kernel" || transport == "audit" {
		auditName := ""
		if transport == "audit" {
			auditName = value("_AUDIT_TYPE_NAME")
		}
		if audit, ok := parseAuditMessage(message, auditName, value); ok {
			audit.ID, audit.Time = ev.ID, ev.Time
			return audit, cursor, row, nil
		}
	}
	if uid == "0" && comm == "sudo" && strings.Contains(message, " ; USER=root ; COMMAND=") {
		ev.Kind = "privilege_use"
		ev.Summary = "sudo 执行了 root 命令；需结合运维上下文核对，不自动判定入侵"
		return ev, cursor, row, nil
	}
	return Event{}, cursor, row, nil
}

// Native journald audit records use MESSAGE="USER_LOGIN ..." and trusted
// _AUDIT_TYPE_NAME. Kernel text is supported separately; user-space log lines
// cannot opt into this parser by adding a type= substring.
func parseAuditMessage(message, typeName string, field func(string) string) (Event, bool) {
	if typeName == "" {
		if !strings.HasPrefix(message, "audit(") && !strings.HasPrefix(message, "type=") {
			return Event{}, false
		}
		match := auditType.FindStringSubmatch(message)
		if match == nil {
			return Event{}, false
		}
		typeName = match[1]
	}
	fields := map[string]string{}
	for _, match := range auditField.FindAllStringSubmatch(message, -1) {
		fields[match[1]] = match[2]
	}
	for _, match := range auditBareField.FindAllStringSubmatch(message, -1) {
		if _, exists := fields[match[1]]; !exists {
			fields[match[1]] = strings.Trim(match[2], `"'`)
		}
	}
	for _, key := range []string{"acct", "addr", "res"} {
		if v := field("AUDIT_FIELD_" + strings.ToUpper(key)); v != "" && len(v) <= 512 {
			fields[key] = v
		}
	}
	ev := Event{Summary: "Linux audit 记录；需结合主机上下文核对", User: fields["acct"], UID: fields["uid"], Detail: "audit type=" + typeName}
	if uid := field("_UID"); uid != "" && len(uid) <= 32 {
		ev.UID = uid
	}
	if address := fields["addr"]; address != "" && address != "?" {
		if ip, err := netip.ParseAddr(address); err == nil {
			ev.Source = ip.Unmap().String()
		}
	}
	if executable := fields["exe"]; executable != "" {
		ev.Path = executable
	}
	if exe := field("_EXE"); exe != "" && len(exe) <= 4096 {
		ev.Path = exe
	}
	switch typeName {
	case "USER_LOGIN":
		res := strings.ToLower(fields["res"])
		if res == "1" || res == "yes" || res == "success" || strings.EqualFold(fields["success"], "yes") {
			ev.Kind = "audit_login_success"
			ev.Summary = "Linux audit 记录登录成功；不代表已确认入侵"
		} else if res == "0" || res == "no" || res == "failed" || res == "failure" || fields["success"] == "no" {
			ev.Kind = "audit_login_failure"
			ev.Summary = "Linux audit 记录登录失败"
		} else {
			ev.Kind = "audit_login_unknown"
			ev.Summary = "Linux audit 登录记录缺少明确结果，需核对原始审计"
		}
	case "EXECVE":
		ev.Kind = "audit_exec"
		ev.Summary = "Linux audit 记录进程执行"
	case "USER_CMD":
		ev.Kind = "audit_user_cmd"
		ev.Summary = "Linux audit 记录用户命令事件；命令正文未保存"
	default:
		return Event{}, false
	}
	return ev, true
}

type sourceWindow struct {
	Events    []Event
	LastAlert map[string]time.Time
	LastSeen  time.Time
	// WidestScan is the largest distinct-TCP-port count already reported for
	// this source. It lets a widening scan report again inside the normal
	// per-kind suppression window.
	WidestScan int
}

type Detector struct {
	config  Config
	sources map[string]*sourceWindow
	// Across all sources: recent SSH failures and this host's own first
	// connections to internal machines (burst.go).
	failures    []loginFailure
	lastSpray   time.Time
	outbound    []outboundConn
	lastLateral time.Time
	// Completed connections per (source, port) to non-web services
	// (session_ports.go).
	sessions map[string][]sessionOpen
	// Response-size patterns per (source, path): the shape of a blind
	// injection (reply_shape.go).
	replies         map[string]*replyState
	repliesOverflow int
}

func NewDetector(c Config) *Detector {
	return &Detector{config: c, sources: map[string]*sourceWindow{}}
}

// Observations covered by an existing temporary restriction must not start a
// fresh full cooldown: another threshold breach can act when that rule ends.
func (d *Detector) rearmAfterRestriction(source, kind string, until time.Time) {
	if until.IsZero() {
		return
	}
	if window := d.sources[source]; window != nil {
		window.LastAlert[kind] = until.Add(-time.Duration(d.config.BlockSeconds) * time.Second)
	}
}

func (d *Detector) Observe(ev Event, now time.Time) *Alert {
	if ev.Source == "" || ev.Time.After(now.Add(time.Minute)) || ev.Time.Before(now.Add(-time.Duration(d.config.WindowSeconds)*time.Second)) {
		return nil
	}
	s := d.sources[ev.Source]
	if s == nil {
		if len(d.sources) >= 512 {
			old := ""
			when := now
			for ip, v := range d.sources {
				if old == "" || v.LastSeen.Before(when) {
					old, when = ip, v.LastSeen
				}
			}
			delete(d.sources, old)
		}
		s = &sourceWindow{LastAlert: map[string]time.Time{}}
		d.sources[ev.Source] = s
	}
	s.LastSeen = now
	cutoff := now.Add(-time.Duration(d.config.WindowSeconds) * time.Second)
	kept := s.Events[:0]
	for _, previous := range s.Events {
		if previous.Time.After(cutoff) {
			kept = append(kept, previous)
		}
	}
	s.Events = kept
	for _, previous := range s.Events {
		if previous.ID == ev.ID {
			return nil
		}
	}
	s.Events = append(s.Events, ev)
	if len(s.Events) > 128 {
		s.Events = append([]Event{}, s.Events[len(s.Events)-128:]...)
	}
	failures := []string{}
	ports := map[string]bool{}
	probeIDs := []string{}
	tcpPorts := 0
	for _, v := range s.Events {
		if v.Kind == "ssh_failure" && v.Time.Before(ev.Time.Add(time.Nanosecond)) {
			failures = append(failures, v.ID)
		}
		if v.Kind == "network_probe" {
			key := fmt.Sprintf("%s/%d", v.Protocol, v.Port)
			if !ports[key] {
				ports[key] = true
				probeIDs = append(probeIDs, v.ID)
				if v.Protocol == "TCP" {
					tcpPorts++
				}
			}
		}
	}
	kind, summary, severity := "", "", "high"
	evidence := []string{}
	if ev.Kind == "ssh_failure" && len(failures) >= d.config.FailureThreshold {
		kind = "ssh_bruteforce"
		summary = "同一网络来源在观察窗口内多次 SSH 认证失败；可能为口令猜测，也可能是运维配置错误"
		evidence = failures
	}
	if ev.Kind == "ssh_success" && len(failures) >= d.config.FailureThreshold {
		kind = "ssh_success_after_failures"
		summary = "连续认证失败后出现成功登录，需要核对账号和后续主机行为；尚不能认定失陷"
		evidence = append(failures, ev.ID)
		severity = "critical"
	}
	transport := 0
	if ev.Kind == "network_probe" && len(ports) >= d.config.ScanPorts {
		kind = "port_scan"
		summary = "同一来源短期探测多个主机端口；需排除授权扫描"
		evidence = probeIDs
		transport = tcpPorts
	}
	// A scan that keeps widening must be able to report again, otherwise the
	// first alert freezes at the alerting floor and a source that goes on to
	// sweep the whole host never produces evidence wide enough to act on.
	// Doubling, not "one more port": otherwise every port of a fast scan
	// inside the cooldown would raise its own alert and checkpoint the whole
	// state, which is a flood at exactly the moment the host is under load.
	wideningScan := kind == "port_scan" && s.WidestScan > 0 && transport >= 2*s.WidestScan
	suppressed := now.Sub(s.LastAlert[kind]) < time.Duration(d.config.BlockSeconds)*time.Second
	if kind == "" || suppressed && !wideningScan {
		return nil
	}
	s.LastAlert[kind] = now
	if kind == "port_scan" {
		s.WidestScan = transport
	}
	if len(evidence) > 32 {
		evidence = evidence[len(evidence)-32:]
	}
	return &Alert{ID: ev.ID + "-" + kind, Time: now.UTC(), Kind: kind, Source: ev.Source, Severity: severity, Summary: summary, Evidence: evidence, Transport: transport, Action: "observe", ActionDetail: "观察模式，仅告警"}
}
