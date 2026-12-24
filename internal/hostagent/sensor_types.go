package hostagent

import (
	"errors"
	"net/netip"
	"path"
	"strings"
	"time"
)

type LogSource struct {
	Path    string `json:"path"`
	AssetID string `json:"asset_id,omitempty"`
	Format  string `json:"format,omitempty"`
}
type SensorOptions struct {
	WebLogs bool `json:"web_logs"`
	// ServiceLogs reads the authentication lines that database, FTP and mail
	// servers write to their own files. journald never sees them: these
	// programs write the file themselves. It is off only if the owner says so,
	// and then the console says so too.
	ServiceLogs     bool              `json:"service_logs"`
	LearningSeconds int               `json:"learning_seconds"`
	ManualLogs      []LogSource       `json:"manual_logs"`
	WebRoots        []string          `json:"web_roots"`
	ExpectedEgress  []EgressAllowance `json:"expected_egress,omitempty"`
	// NoLocalProbes turns off the posture checks that connect to this host's
	// own database ports and web servers.
	NoLocalProbes bool `json:"no_local_probes,omitempty"`
}
type EgressAllowance struct {
	AssetID     string `json:"asset_id"`
	Destination string `json:"destination"`
	Port        uint16 `json:"port"`
}

func defaultSensorOptions() SensorOptions {
	return SensorOptions{WebLogs: true, ServiceLogs: true, LearningSeconds: 60, ManualLogs: []LogSource{}, WebRoots: []string{"/var/www"}}
}
func safeSensorPath(p string) bool {
	return len(p) <= 1024 && strings.HasPrefix(p, "/") && p == path.Clean(p) && !strings.ContainsAny(p, "\x00\r\n") && (strings.HasPrefix(p, "/var/log/") || strings.HasPrefix(p, "/var/www/") || p == "/var/www" || strings.HasPrefix(p, "/www/wwwlogs/") || strings.HasPrefix(p, "/www/wwwroot/") || p == "/www/wwwroot" || strings.HasPrefix(p, "/opt/") || strings.HasPrefix(p, "/srv/") || strings.HasPrefix(p, "/home/"))
}
func (o SensorOptions) validate() error {
	if o.LearningSeconds < 0 || o.LearningSeconds > 3600 || len(o.ManualLogs) > 32 || len(o.WebRoots) > 16 || len(o.ExpectedEgress) > 128 {
		return errors.New("传感器学习期或路径数量超出范围")
	}
	for _, s := range o.ManualLogs {
		if !safeSensorPath(s.Path) || len(s.AssetID) > 128 || s.Format != "" && s.Format != "auto" && s.Format != "combined" && s.Format != "json" && s.Format != "error" {
			return errors.New("日志路径、资产标识或格式无效")
		}
	}
	for _, p := range o.WebRoots {
		if !safeSensorPath(p) {
			return errors.New("Web 目录必须是规范、限定范围内的绝对路径")
		}
	}
	for _, v := range o.ExpectedEgress {
		if ip, e := netip.ParseAddr(v.Destination); e != nil || ip.Zone() != "" || v.Port == 0 || v.AssetID == "" || len(v.AssetID) > 128 {
			return errors.New("预期外连必须限定资产、目标 IP 与端口")
		}
	}
	return nil
}

type ProcessEvidence struct {
	ToolEvidence string `json:"tool_evidence,omitempty"`
	Tool         string `json:"tool,omitempty"`
	PID          int    `json:"pid"`
	PPID         int    `json:"ppid"`
	UID          string `json:"uid"`
	Executable   string `json:"executable"`
	StartTicks   string `json:"start_ticks,omitempty"`
	Unit         string `json:"unit,omitempty"`
}
type ToolEvidence struct {
	Process ProcessEvidence `json:"process"`
	BootID  string          `json:"boot_id"`
	Updated time.Time       `json:"updated"`
}
type AuditRecord struct {
	Complete  bool              `json:"complete,omitempty"`
	BootID    string            `json:"boot_id,omitempty"`
	Updated   time.Time         `json:"updated"`
	Time      time.Time         `json:"time"`
	Key       string            `json:"key,omitempty"`
	Type      string            `json:"type,omitempty"`
	PID       int               `json:"pid,omitempty"`
	PPID      int               `json:"ppid,omitempty"`
	UID       string            `json:"uid,omitempty"`
	LoginUID  string            `json:"login_uid,omitempty"`
	Exe       string            `json:"exe,omitempty"`
	Script    string            `json:"script,omitempty"`
	Mail      bool              `json:"mail,omitempty"` // the command only hands a letter to the mail program
	CWD       string            `json:"cwd,omitempty"`
	Paths     []string          `json:"paths,omitempty"`
	Address   string            `json:"address,omitempty"`
	Port      uint16            `json:"port,omitempty"`
	Success   bool              `json:"success"`
	Emitted   []string          `json:"emitted,omitempty"`
	Operation string            `json:"operation,omitempty"`
	Chain     []ProcessEvidence `json:"chain,omitempty"`
}
type PathActor struct {
	Time       time.Time `json:"time"`
	Operation  string    `json:"operation,omitempty"`
	EvidenceID string    `json:"evidence_id"`
	PID        int       `json:"pid"`
	Exe        string    `json:"exe"`
	// Chain lets a later file-scan event name the login that wrote the file.
	Chain []ProcessEvidence `json:"chain,omitempty"`
}
type LogCursor struct {
	Prefix       string `json:"prefix,omitempty"`
	PrefixLength int    `json:"prefix_length,omitempty"`
	Dropping     bool   `json:"dropping,omitempty"`
	Identity     string `json:"identity"`
	Offset       int64  `json:"offset"`
	Generation   int    `json:"generation"`
}
type SensorSourceStatus struct {
	Unparsed int      `json:"unparsed"`
	Path     string   `json:"path"`
	State    string   `json:"state"`
	Detail   string   `json:"detail,omitempty"`
	AssetIDs []string `json:"asset_ids"`
	// Service names the non-HTTP service parser this source is read with.
	// Empty means an ordinary web access log.
	Service  string    `json:"service,omitempty"`
	Lines    int       `json:"lines"`
	LastRead time.Time `json:"last_read"`
}
type SensorState struct {
	Tools             map[string]ToolEvidence      `json:"process_tools,omitempty"`
	StaleAudit        uint64                       `json:"stale_audit_records"`
	StaleWeb          uint64                       `json:"stale_web_records,omitempty"`
	WebClientOverflow uint64                       `json:"web_client_overflow,omitempty"`
	CursorEvictions   uint64                       `json:"cursor_evictions"`
	Clients           map[string]ClientObservation `json:"clients,omitempty"`
	WebErrors         map[string]webErrorWindow    `json:"web_error_windows,omitempty"`
	// Recon folds each source's requests over a long window so slow, spread-out
	// probing is visible even though no one minute looks bad.
	Recon         map[string]reconObservation `json:"recon,omitempty"`
	ReconOverflow uint64                      `json:"recon_overflow,omitempty"`
	// PortSweeps remembers distinct TCP ports per source over hours, so a
	// scan paced too slowly for the short window is still visible.
	PortSweeps    map[string]sweepObservation   `json:"port_sweeps,omitempty"`
	SweepOverflow uint64                        `json:"sweep_overflow,omitempty"`
	Deployments   map[string]DeploymentApproval `json:"deployments,omitempty"`
	Maintenance   *MaintenanceWindow            `json:"maintenance,omitempty"`
	// Stopped lists services this product stopped and has not restored;
	// Overrides are units the owner restored after an AI stop.
	Stopped   map[string]StoppedService `json:"stopped,omitempty"`
	Overrides map[string]time.Time      `json:"stop_overrides,omitempty"`
	// Quarantine and Disabled are the files and autostart units this product
	// took out of service and can put back.
	Quarantine map[string]QuarantinedFile `json:"quarantine,omitempty"`
	Disabled   map[string]DisabledUnit    `json:"disabled_units,omitempty"`
	// Logins remembers where the owner has logged in from.
	Logins map[string]LoginRecord `json:"logins,omitempty"`
	// Posture remembers configuration findings and the owner's decisions.
	Posture         map[string]PostureRecord `json:"posture,omitempty"`
	Initialized     bool                     `json:"initialized"`
	LearningUntil   time.Time                `json:"learning_until"`
	Audit           map[string]AuditRecord   `json:"audit,omitempty"`
	PathActors      map[string]PathActor     `json:"path_actors,omitempty"`
	Logs            map[string]LogCursor     `json:"logs,omitempty"`
	PendingBehavior []Event                  `json:"pending_behavior,omitempty"`
	AuditLoss       uint64                   `json:"audit_loss"`
	AuditHealth     AuditHealth              `json:"audit_health"`
	Incomplete      uint64                   `json:"incomplete"`
	Oversize        uint64                   `json:"oversize"`
	RotationGaps    uint64                   `json:"rotation_gaps"`
}
type AuditHealth struct {
	State    string    `json:"state"`
	Detail   string    `json:"detail"`
	Updated  time.Time `json:"updated"`
	BootID   string    `json:"boot_id"`
	Lost     *uint64   `json:"lost"`
	Rules    int       `json:"rules"`
	UIDs     []int     `json:"uids"`
	WebRoots []string  `json:"web_roots"`
	// WebRoots is positive read-back only in the new report format.
	WebReadback         bool              `json:"web_readback,omitempty"`
	ConnectFilter       string            `json:"connect_filter,omitempty"`
	ConnectFilterDetail string            `json:"connect_filter_detail,omitempty"`
	WebCoverage         []AuditRootStatus `json:"web_coverage,omitempty"`
	WebMounts           []string          `json:"web_mount_boundaries,omitempty"`
	DiscoveryState      string            `json:"discovery_state,omitempty"`
	// RecordingSince is set when auditing was first switched on after boot. The
	// kernel never records a process older than that, whatever the rules say.
	RecordingSince  *time.Time        `json:"recording_since,omitempty"`
	Unrecorded      []AuditUnrecorded `json:"unrecorded,omitempty"`
	UnrecordedState string            `json:"unrecorded_state,omitempty"`
}

// AuditUnrecorded is a running program the kernel does not record: its file
// writes and outgoing connections stay unseen until it is started again.
type AuditUnrecorded struct {
	Program   string `json:"program"`
	Processes int    `json:"processes"`
	PIDs      []int  `json:"pids,omitempty"`
	// Site marks a program that runs the sites' own code.
	Site bool `json:"site,omitempty"`
}

type AuditRootStatus struct {
	Path   string `json:"path"`
	Origin string `json:"origin"`
	State  string `json:"state"`
}

func cloneSensorState(s SensorState) SensorState {
	out := s
	out.Tools = map[string]ToolEvidence{}
	for k, v := range s.Tools {
		out.Tools[k] = v
	}
	out.Clients = map[string]ClientObservation{}
	out.WebErrors = map[string]webErrorWindow{}
	for k, v := range s.WebErrors {
		out.WebErrors[k] = v
	}
	for k, v := range s.Clients {
		v.AssetIDs = append([]string{}, v.AssetIDs...)
		out.Clients[k] = v
	}
	out.Recon = cloneRecon(s.Recon)
	out.PortSweeps = clonePortSweeps(s.PortSweeps)
	out.Deployments = map[string]DeploymentApproval{}
	for k, v := range s.Deployments {
		v.Paths = append([]string{}, v.Paths...)
		out.Deployments[k] = v
	}
	out.Audit = map[string]AuditRecord{}
	out.PathActors = map[string]PathActor{}
	out.Logs = map[string]LogCursor{}
	for k, v := range s.Audit {
		v.Paths = append([]string{}, v.Paths...)
		v.Emitted = append([]string{}, v.Emitted...)
		v.Chain = append([]ProcessEvidence{}, v.Chain...)
		out.Audit[k] = v
	}
	for k, v := range s.PathActors {
		out.PathActors[k] = v
	}
	for k, v := range s.Logs {
		out.Logs[k] = v
	}
	out.PendingBehavior = append([]Event{}, s.PendingBehavior...)
	if s.Logins != nil {
		out.Logins = cloneLogins(s.Logins)
	}
	if s.Posture != nil {
		out.Posture = clonePosture(s.Posture)
	}
	return out
}

type ClientObservation struct {
	Connections int       `json:"connections,omitempty"`
	Protected   bool      `json:"protected"`
	Allowed     bool      `json:"allowed"`
	Source      string    `json:"source"`
	Port        uint16    `json:"port"`
	AssetIDs    []string  `json:"asset_ids"`
	LastSeen    time.Time `json:"last_seen"`
	Window      time.Time `json:"window"`
	Requests    int       `json:"requests"`
	Errors      int       `json:"errors"`
	LastStatus  int       `json:"last_status"`
	// Probes counts attack-shaped requests in the same one-minute window.
	Probes int `json:"probes,omitempty"`
	// LoginFailures counts refused sign-ins in the same window.
	LoginFailures int `json:"login_failures,omitempty"`
	// LoginAlerted is set once the window's burst has been reported, so a
	// hundred refusals are one alert, not ninety.
	LoginAlerted bool `json:"login_alerted,omitempty"`
	// LoginSame counts sign-ins in the window that were all answered alike, and
	// LoginReply* is that answer. LoginOthers counts the other pages this source
	// was served (login_guess.go).
	LoginSame        int    `json:"login_same,omitempty"`
	LoginOthers      int    `json:"login_others,omitempty"`
	LoginReplyAt     string `json:"login_reply_at,omitempty"`
	LoginReplyStatus int    `json:"login_reply_status,omitempty"`
	LoginReply       int    `json:"login_reply,omitempty"`
	// LoginGuessed* outlive the window: they are the last burst that was
	// reported, which the answer to a right guess is compared with.
	LoginGuessed       time.Time `json:"login_guessed,omitzero"`
	LoginGuessedAt     string    `json:"login_guessed_at,omitempty"`
	LoginGuessedStatus int       `json:"login_guessed_status,omitempty"`
	// ErrorAlerted is the same one-alert-per-window guard for the 4xx burst.
	// Without it a source that sends 200 errors raises 180 identical alerts.
	ErrorAlerted bool `json:"error_alerted,omitempty"`
}
