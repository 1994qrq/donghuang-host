package hostagent

import (
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"donghuang/internal/storage"
	"donghuang/internal/vuln"
	"donghuang/internal/workload"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type State struct {
	CorrelationLoss  CorrelationLossSummary     `json:"correlation_loss,omitempty"`
	PortRestrictions map[string]PortRestriction `json:"port_restrictions,omitempty"`
	Sensors          SensorState                `json:"sensors"`
	Version          int                        `json:"version"`
	Cursor           string                     `json:"cursor"`
	Events           []Event                    `json:"events"`
	Alerts           []Alert                    `json:"alerts"`
	BehaviorFiles    map[string]string          `json:"behavior_files,omitempty"`
	BehaviorBaseline bool                       `json:"behavior_baseline,omitempty"`
	ConfigRevision   uint64                     `json:"config_revision,omitempty"`
	ConfigDigest     string                     `json:"config_digest,omitempty"`
	Blocks           map[string]time.Time       `json:"blocks,omitempty"`
	ManualBlocks     map[string]time.Time       `json:"manual_blocks,omitempty"`
	Actions          []ActionReceipt            `json:"actions,omitempty"`
	Reviews          map[string]AlertReview     `json:"reviews,omitempty"`
	EventSequence    uint64                     `json:"event_sequence,omitempty"`
	Suppressions     []SuppressionRule          `json:"suppressions,omitempty"`
	BlockEffects     map[string]BlockEffect     `json:"block_effects,omitempty"`
	// BlockHistory survives alert trimming. The ladder must count bans that
	// already scrolled out of the alert list, otherwise a repeat offender's
	// escalation resets whenever the record rotates.
	BlockHistory map[string]BlockHistory `json:"block_history,omitempty"`
}

// BlockHistory is one source's place on the block ladder.
type BlockHistory struct {
	Strikes int       `json:"strikes"`
	Last    time.Time `json:"last,omitzero"`
}

type Status struct {
	Platform          string    `json:"platform"`
	Mode              string    `json:"mode"`
	Collector         string    `json:"collector"`
	CollectorDetail   string    `json:"collector_detail"`
	Network           string    `json:"network"`
	NetworkDetail     string    `json:"network_detail"`
	StorageOK         bool      `json:"storage_ok"`
	Replay            bool      `json:"replay"`
	LastRecord        time.Time `json:"last_record"`
	Records           uint64    `json:"records"`
	ParseErrors       uint64    `json:"parse_errors"`
	Ignored           uint64    `json:"ignored"`
	Started           time.Time `json:"started"`
	Behavior          string    `json:"behavior"`
	BehaviorDetail    string    `json:"behavior_detail"`
	BehaviorLastScan  time.Time `json:"behavior_last_scan"`
	BehaviorDataAsOf  time.Time `json:"behavior_data_as_of"`
	BehaviorFiles     int       `json:"behavior_files"`
	BehaviorProcesses int       `json:"behavior_processes"`
	BehaviorErrors    uint64    `json:"behavior_errors"`
}

type Agent struct {
	probeSampling               atomic.Pointer[probeSamplingStatus]
	modelBudgetMu               sync.Mutex
	stateDeltaMu                sync.Mutex
	stateDelta                  *hostStateDelta
	sampledBlockEffects         map[string]BlockEffect // immutable counter readout until the next durable checkpoint
	sensorInitProof             *sensorInitializationProof
	attention                   atomic.Pointer[attentionProjection]
	readGeneration              atomic.Uint64
	readEpoch                   atomic.Pointer[string]
	readStateGeneration         uint64
	inventoryEvidenceGeneration uint64
	vulnEvidenceGeneration      uint64
	vulnEvidenceVersion         string
	groupReads                  groupReadCoordinator
	groupInputs                 *groupInput
	readDetachedGroups          *groupReadView
	readCapturedAt              time.Time
	readHintProbe               atomic.Pointer[summaryHintProbe]
	readReleaseGroups           func()
	correlationReads            correlationCoordinator
	emergencyWake               chan struct{}
	persistence                 persistenceMetrics
	summaryReads                summaryReadGate
	configRead                  atomic.Pointer[configReadSnapshot]
	budget                      *workload.Budget
	inventoryCollector          inventory.Collector
	upgradeMu                   sync.Mutex
	updateWake                  atomic.Bool // wakeup hint only; durable native receipts control admission
	lastUpdateWake              atomic.Int64
	reservedVulnerabilityScans  atomic.Int32
	autonomyMu                  sync.Mutex
	autonomyGate                sync.RWMutex // control mutations exclude finite autonomous execution; never held by status reads
	autonomyActionsRunning      sync.Map
	autonomy                    autonomyStore
	autonomyTaskInputs          *autonomyTaskInputs // memory only; protected by autonomyMu
	autonomyError               string
	autonomyLoadFailed          bool
	autonomySavedHash           [32]byte // autonomyMu; only updated after successful durable write
	autonomySaved               bool
	autonomySavedSemantic       [32]byte
	autonomyBaseSHA             string
	autonomyBaseInfo            os.FileInfo
	autonomyDelta               *autonomyDeltaLog
	repairWriteMu               sync.Mutex
	repairControlRoot           string // isolated native acceptance harness; never exposed by configuration
	upgradeWork                 int
	portPreviews                map[string]portPreviewTicket
	sensorRoot                  string
	sensorBootID                string
	sensorBootTime              time.Time
	sensorSources               []SensorSourceStatus
	vulnEngine                  *vuln.Engine
	vulnEvidencePath            string // opt-in lab shadow; never used by live readers
	coldVulnerability           *coldVulnerabilityReader
	vulnState                   vuln.Snapshot
	legacyVulnerabilitySummary  bool
	vulnRunning                 bool
	vulnAttempt                 vulnerabilityAttempt
	vulnQueues                  scanQueues
	vulnInventoryPending        bool
	autonomyProbeRunning        bool // protected by autonomyMu
	vulnScanToken               uint64
	vulnCancel                  context.CancelFunc
	vulnJobs                    chan bool
	vulnMu                      sync.Mutex
	workReviewMu                sync.Mutex
	workReviews                 vulnerabilityWorkStore
	workReviewLatest            map[string]vulnerabilityWorkReceipt
	workReviewError             string
	workReviewFileHash          string
	inventoryMu                 sync.Mutex
	inventoryPersistMu          sync.Mutex
	inventorySavedHash          [32]byte
	inventorySavedAt            time.Time
	inventorySavedPath          string
	inventorySavedInfo          os.FileInfo
	inventory                   inventory.Snapshot
	inventoryState              string
	inventoryDetail             string
	assetRevision               uint64
	aiStatus                    AIStatus
	aiProfileConfig             string
	providerBudget              intelligence.Budget
	meter                       *intelligence.Meter
	modelKeys                   map[string]string
	chats                       []Conversation
	inboxChatRead               atomic.Pointer[inboxChatProjection]
	retests                     []Retest
	notify                      *notifier
	services                    ServiceController
	emergencySeen               map[string]bool
	emergencyRetry              map[string]emergencyRetry
	posture                     postureFacts
	postureMu                   sync.Mutex
	// exposurePending holds the sensitive requests waiting to be verified
	// against the local site; exposureSeen remembers what was verified
	// recently so a scan costs one lookup per path, not one per request.
	exposureMu        sync.Mutex
	exposurePending   []exposureCheck
	exposureSeen      map[string]time.Time
	exposureSlots     [exposureVerifyMax]string
	exposureSlotTime  [exposureVerifyMax]time.Time
	exposureNext      int
	exposureOverflow  uint64
	localProbes       bool
	assessMu          sync.Mutex
	assessView        atomic.Pointer[assessmentView]
	assess            assessStore
	assessRun         *Assessment
	assessCancel      context.CancelFunc
	paces             map[string]*pace
	chatMu            sync.Mutex
	chatRunning       int
	chatBase          context.Context
	chatJobs          map[string]chatRun
	webSensor         string
	webDropped        uint64
	mu                agentMutex
	processMu         sync.Mutex
	webReadMu         sync.Mutex // one optimistic log reader; never held by control/API paths
	siteVisits        siteVisits // the reader's own, under webReadMu
	shellMoments      []shellMoment
	requestFactsMu    sync.Mutex
	requestFactsCache map[string]cachedRequestFacts
	requestLookupBusy atomic.Bool
	englishConsole    atomic.Bool // the owner last read the console in English
	webReadNext       uint64
	webReadProbe      func() // optional in-process I/O fault injector; not configurable or exported
	// webRoots is what configs the running services opened named as document
	// roots. It is computed off the state lock and read lock-free from the
	// audit path, which runs while holding it.
	webRoots    atomic.Pointer[[]string]
	webRootGaps atomic.Pointer[[]string]
	// webSurfaces is the site map rebuilt from the same configs: name, root,
	// backend, and whether that server's log is being read at all.
	webSurfaces    atomic.Pointer[[]webSurface]
	webSurfaceGaps atomic.Pointer[[]string]
	// webSessionPorts is <port, service label> for listeners the open internet
	// can reach, rebuilt on the same beat (session_ports.go). The event path
	// reads it lock-free; unknown means "not in this map", which is reported
	// rather than assumed harmless.
	webSessionPorts             atomic.Pointer[map[uint16]serviceInfo]
	webRootsChecked             time.Time
	webRootsInventoryGeneration uint64 // guarded by webReadMu
	// serviceSources is the non-HTTP service logs found under the log
	// directory. Content classification reads each candidate's tail, so it is
	// re-run on a slow beat rather than every five-second poll; the sources it
	// returns are read on every poll like any other log. Guarded by webReadMu,
	// which the single log reader holds.
	// exposure is the listener set from the last inventory snapshot, on disk
	// and reloaded at start so a restart does not adopt today's exposure as
	// normal (exposure.go).
	exposure               *exposureState
	serviceSources         []discoveredLog
	previousServiceSources []discoveredLog
	serviceSourcesChecked  time.Time
	serviceScan            serviceScanStats
	config                 Config
	state                  State
	status                 Status
	path                   string
	detector               *Detector
	firewall               *Firewall
	lastCursorPersist      time.Time
	auditPrunedAt          time.Time
	// fim is the file-integrity watcher account of what it covers.
	fim fimStatus
	// kernel is the perf tracepoint plane status.
	kernel            kernelStatus
	execSeen          map[string]time.Time
	kernelEvents      chan Event
	lastBehaviorWrite time.Time
	pendingCursor     string
	pendingState      *State
	urgentEvidence    bool
	repeats           *repeatObservations
	journalLagSeconds int64
	// Evidence that audit records reach this process; see AuditDelivery.
	auditReceivedAt   time.Time
	journalFollowedAt time.Time
	journalLostAt     time.Time
	seenProcesses     map[string]time.Time
	streams           int
	configPath        string
	revision          uint64
}

const cursorFlushInterval = 10 * time.Second
const pressuredCursorFlushInterval = 30 * time.Second
const maxHostEvents = 10000
const maxHostAlerts = 1000
const maxHostStateBytes = 32 << 20

var ErrStorageUnavailable = errors.New("证据存储已发生故障；修复存储并重启后再继续采集或处置")

func New(c Config, dir string, replay bool) (*Agent, error) {
	return NewWithConfig(c, dir, replay, "")
}

func NewWithConfig(c Config, dir string, replay bool, configPath string) (*Agent, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if replay && c.Mode != "observe" {
		return nil, errors.New("离线回放仅允许观察模式")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	a := &Agent{config: c, configPath: configPath, revision: 1, path: filepath.Join(dir, "host-state.json"), detector: NewDetector(c), state: State{Version: 1, Events: []Event{}, Alerts: []Alert{}, BehaviorFiles: map[string]string{}}, seenProcesses: map[string]time.Time{}, status: Status{Platform: runtime.GOOS, Mode: c.Mode, Collector: "starting", Network: "disabled", NetworkDetail: "网络采集尚未启用", Behavior: "disabled", BehaviorDetail: "进程与持久化监测尚未启动", Replay: replay, Started: time.Now().UTC()}}
	a.persistence.procBaseline, _ = processWriteBytes()
	a.meter = intelligence.NewMeter()
	a.budget = workload.New()
	a.loadConsoleLanguage()
	a.loadChats()
	a.loadAutonomy()
	a.bindInvestigationHistoryLocked()
	a.loadAssessment()
	a.loadRetests()
	a.loadWorkReviews()
	a.loadNotify()
	if err := a.loadModelKeys(); err != nil {
		// A damaged key file must not stop host monitoring; models then report
		// a missing key until it is set again.
		log.Printf("model keys: %v", err)
	}
	b, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		if len(b) > maxHostStateBytes {
			return nil, errors.New("主机状态文件超过容量限制")
		}
		if err = json.Unmarshal(b, &a.state); err != nil {
			return nil, err
		}
		a.state, a.stateDelta, err = loadHostStateDelta(a.path, b, a.state)
		if err != nil {
			return nil, err
		}
		normalizeLegacyResponseObservations(&a.state)
		normalizeWebObservationQuality(&a.state)
		if a.state.Version != 1 || len(a.state.Events) > maxHostEvents || len(a.state.Alerts) > maxHostAlerts || len(a.state.Cursor) > 4096 || len(a.state.BehaviorFiles) > behaviorMaxFiles || len(a.state.Blocks) > 1024 || len(a.state.ManualBlocks) > 1024 || len(a.state.Actions) > 500 || len(a.state.Reviews) > maxHostAlerts || len(a.state.Suppressions) > maxSuppressions || len(a.state.BlockEffects) > 4*maxBlockEffects || len(a.state.BlockHistory) > blockHistoryLimit {
			return nil, errors.New("主机状态格式无效")
		}
		if a.state.BehaviorFiles == nil {
			a.state.BehaviorFiles = map[string]string{}
		}
		for i := range a.state.Events {
			if a.state.Events[i].Kind == "suspicious_process" {
				a.state.Events[i].Detail = "仅保存进程身份与执行路径，不采集命令行参数"
			}
		}
		if a.state.ConfigRevision > 0 {
			a.revision = a.state.ConfigRevision
		}
		if a.state.ConfigDigest != hostConfigDigest(c) {
			if a.revision == ^uint64(0) {
				return nil, errors.New("配置版本超限")
			}
			a.revision++
			a.touchReadModelLocked()
		}
	}
	if a.stateDelta == nil {
		a.state, a.stateDelta, err = loadHostStateDelta(a.path, nil, a.state)
		if err != nil {
			return nil, err
		}
	}
	a.persistence.deltaTailIgnored.Add(uint64(a.stateDelta.tail))
	a.persistence.deltaReplayed.Add(a.stateDelta.replayed)
	a.state.ConfigRevision = a.revision
	a.state.Sensors = cloneSensorState(a.state.Sensors)
	if len(a.state.Sensors.Audit) > 1024 || len(a.state.Sensors.PathActors) > 4096 || len(a.state.Sensors.Logs) > 128 || len(a.state.Sensors.PendingBehavior) > 512 || len(a.state.Sensors.Deployments) > 16 || len(a.state.Sensors.Clients) > 1024 || len(a.state.Sensors.Tools) > 256 || len(a.state.Sensors.Logins) > 4*maxLoginRecords || len(a.state.Sensors.Posture) > 4*maxPostureRecords || len(a.state.Sensors.Quarantine) > 2*maxQuarantined || len(a.state.Sensors.Disabled) > 2*maxDisabledUnits || len(a.state.Sensors.PortSweeps) > sweepMaxSources {
		return nil, errors.New("传感器状态超过持久化预算")
	}
	a.state.ConfigDigest = hostConfigDigest(c)
	if a.state.Blocks == nil {
		a.state.Blocks = map[string]time.Time{}
		for _, alert := range a.state.Alerts {
			if alert.Action == "blocked" && alert.Expires.After(a.state.Blocks[alert.Source]) {
				a.state.Blocks[alert.Source] = alert.Expires
			}
		}
		a.state.Blocks = capBlocks(a.state.Blocks)
	}
	if a.state.BlockHistory == nil {
		a.state.BlockHistory = map[string]BlockHistory{}
	}
	pruneBlockHistory(&a.state, time.Now())
	prunePortSweeps(&a.state, time.Now())
	a.state.Blocks = permittedBlocks(c, a.state.Blocks, time.Now())
	a.state.ManualBlocks = permittedManualBlocks(c, a.state.ManualBlocks, time.Now())
	if len(a.state.PortRestrictions) > 16 {
		return nil, errors.New("端口策略数量超过上限")
	}
	a.state.PortRestrictions = permittedPortRestrictions(c, a.state.PortRestrictions, time.Now())
	if a.state.Reviews == nil {
		a.state.Reviews = map[string]AlertReview{}
	}
	numberEvents(&a.state)
	for i := range a.state.Actions {
		if a.state.Actions[i].Status == "pending" {
			a.state.Actions[i].Status = "uncertain"
			a.state.Actions[i].Detail = "上次操作未留下最终回执即被重启打断；请核对内核状态"
		}
	}
	a.config = c.Clone()
	// Bind the startup proof to this exact persisted root, not to whatever
	// generation might be current after additional startup work.
	initialState := a.state
	if err = a.persistFor(saveStartup, initialState); err != nil {
		return nil, err
	}
	initialPersistedAt := time.Now().UTC()
	a.status.StorageOK = true
	a.inventoryState = "starting"
	a.inventory = inventory.Snapshot{Status: "starting", Assets: []inventory.Asset{}, Packages: []inventory.Package{}, Warnings: []string{}, OS: map[string]string{}}
	if cached, readErr := storage.ReadStateJSON(filepath.Join(dir, "inventory.json"), 16<<20); readErr == nil {
		var snapshot inventory.Snapshot
		if json.Unmarshal(cached, &snapshot) == nil && len(snapshot.Assets) <= 512 && len(snapshot.Packages) <= 8192 {
			snapshot.Status = "stale"
			validProfiles := snapshot.ProfileConfigHash == aiDigest(c.AI)
			if validProfiles {
				a.aiProfileConfig = snapshot.ProfileConfigHash
			}
			for i := range snapshot.Assets {
				if !validProfiles || time.Since(snapshot.Assets[i].Profile.Time) >= 24*time.Hour {
					snapshot.Assets[i].Profile.Status = "stale"
				}
			}
			a.inventory = snapshot
			// The baseline for listener comparison is the snapshot on disk,
			// which predates this start. Adopting it here is what keeps a
			// restart from silently treating today's exposure as normal.
			if views := listenerViews(snapshot); len(views) > 0 {
				a.exposure = &exposureState{views: views, baselineAt: snapshot.CollectedAt}
			}
		} else {
			a.inventoryState, a.inventoryDetail = "error", "上次资产快照格式无效；资产与监听基线暂不可用，需要本轮重新采集"
			a.inventory.Status, a.inventory.Warnings = "error", []string{a.inventoryDetail}
		}
	} else if !os.IsNotExist(readErr) {
		a.inventoryState, a.inventoryDetail = "error", "上次资产快照读取失败；资产与监听基线暂不可用，需要本轮重新采集"
		a.inventory.Status, a.inventory.Warnings = "error", []string{a.inventoryDetail}
	}
	a.vulnEngine = vuln.New(filepath.Join(dir, "vulnerabilities"))
	a.legacyVulnerabilitySummary = os.Getenv("DONGHUANG_LEGACY_VULNERABILITY_SUMMARY") == "1"
	if !replay && os.Getenv("DONGHUANG_EVIDENCE_SHADOW") == "1" {
		a.vulnEvidencePath = filepath.Join(dir, "vulnerabilities", "evidence-shadow.sqlite")
		if os.Getenv("DONGHUANG_EVIDENCE_READ") == "1" {
			a.coldVulnerability = &coldVulnerabilityReader{}
		}
	}
	a.vulnJobs = make(chan bool, 1)
	if a.coldVulnerability != nil {
		a.vulnState, a.coldVulnerability.startupDigest, err = a.vulnEngine.LoadWithDigest()
	} else {
		a.vulnState, err = a.vulnEngine.Load()
	}
	if err != nil {
		a.vulnState = vuln.Empty()
		a.vulnState.State = "error"
		a.vulnState.Detail = err.Error()
	}
	if err := a.initializeReadInputs(context.Background()); err != nil {
		return nil, err
	}
	initialAttention := buildAttentionProjection(initialState, time.Now().UTC())
	a.mu.Lock()
	a.publishStateLocked(initialState, initialAttention)
	a.sensorInitProof = newSensorInitializationProof(initialState, a.readStateGeneration, initialPersistedAt)
	a.mu.Unlock()
	a.publishConfigReadLocked()
	return a, nil
}

func (a *Agent) ConfigSnapshot() (Config, uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.config.Clone(), a.revision
}

func (a *Agent) configSnapshotContext(ctx context.Context) (Config, uint64, error) {
	if err := a.mu.LockContext(ctx, time.Second); err != nil {
		return Config{}, 0, err
	}
	defer a.mu.Unlock()
	return a.config.Clone(), a.revision, nil
}

func (a *Agent) persistFor(reason saveReason, s State) error {
	started := time.Now()
	defer func() { a.persistence.millis.Store(time.Since(started).Milliseconds()) }()
	a.stateDeltaMu.Lock()
	defer a.stateDeltaMu.Unlock()
	if a.stateDelta == nil || a.stateDelta.path != a.path {
		a.stateDelta = &hostStateDelta{path: a.path}
	}
	d := a.stateDelta
	active := d.sequence > 0
	ops := defaultStatePersistOps()
	ops.prepareReplace = func(hash string) error {
		err := d.prepareReplace(hash, &a.persistence.deltaFiles)
		if err != nil {
			a.persistence.deltaFiles.Failures.Add(1)
		}
		return err
	}
	ops.finishReplace = d.finishReplace
	err := persistHostStateFor(reason, a.path, s, &a.persistence, ops)
	if err != nil {
		a.persistence.hostFailures.Add(1)
	}
	if err == nil {
		a.persistence.deltaRecords.Store(0)
		if active {
			a.persistence.deltaCompactions.Add(1)
		}
		a.persistence.lastSuccessfulSave.Store(&hostSaveProof{Path: a.path, At: time.Now()})
	}
	return err
}

func (a *Agent) CollectorState(state, detail string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if now := time.Now(); state == "connected" && a.status.Collector != state {
		// The next follower goes on where the last one stopped, so a brief break
		// does not start the wait for audit records again. Only a long one does.
		if a.journalFollowedAt.IsZero() || now.Sub(a.journalLostAt) > auditDeliveryBreak {
			a.journalFollowedAt = now
		}
	} else if a.status.Collector == "connected" && state != "connected" {
		a.journalLostAt = now
	}
	a.status.Collector = state
	a.status.CollectorDetail = detail
	a.touchReadModelLocked()
}
func (a *Agent) Cursor() string { a.mu.Lock(); defer a.mu.Unlock(); return a.state.Cursor }

func (a *Agent) effectiveCursorLocked() string {
	if a.pendingCursor != "" {
		return a.pendingCursor
	}
	return a.state.Cursor
}

func (a *Agent) stateCopyLocked(cursor string) State {
	base := a.state
	if a.pendingState != nil {
		base = *a.pendingState
	}
	blocks := map[string]time.Time{}
	for ip, expires := range base.Blocks {
		blocks[ip] = expires
	}
	return State{CorrelationLoss: cloneCorrelationLoss(base.CorrelationLoss), PortRestrictions: clonePortRestrictions(base.PortRestrictions), Sensors: cloneSensorState(base.Sensors), Version: base.Version, Cursor: cursor, Events: append([]Event{}, base.Events...), Alerts: append([]Alert{}, base.Alerts...), BehaviorFiles: cloneStringMap(base.BehaviorFiles), BehaviorBaseline: base.BehaviorBaseline, ConfigRevision: a.revision, ConfigDigest: hostConfigDigest(a.config), Blocks: blocks, ManualBlocks: cloneBlocks(base.ManualBlocks), Actions: append([]ActionReceipt{}, base.Actions...), Reviews: cloneReviews(base.Reviews), EventSequence: base.EventSequence, Suppressions: append([]SuppressionRule{}, base.Suppressions...), BlockEffects: cloneBlockEffects(base.BlockEffects), BlockHistory: cloneBlockHistory(base.BlockHistory)}
}

// Cursor always returns the last durable position. A retry must never skip an
// event merely because an unsuccessful write saw it in memory.
func (a *Agent) FlushCursor(now time.Time, force bool) error {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	if !a.status.StorageOK {
		a.mu.Unlock()
		return ErrStorageUnavailable
	}
	interval := a.bulkCheckpointInterval()
	counted := a.repeats != nil && len(a.repeats.counted) > 0
	if (a.pendingCursor == "" && a.pendingState == nil && a.persistence.deltaRecords.Load() == 0 && !counted) || (!force && !evidenceCheckpointDue(now, a.lastCursorPersist, interval)) {
		a.mu.Unlock()
		return nil
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	return a.commitEvidenceFor(saveJournalCheckpoint, state, now)
}

// Called with processMu held; the public snapshot is never changed before the
// corresponding write completes. On failure all later writes stop, so another
// sensor cannot persist a cursor past evidence that was lost.
func (a *Agent) commitEvidenceFor(reason saveReason, state State, now time.Time) error {
	a.settleRepeats(&state, now)
	numberEvents(&state)
	if err := a.persistFor(reason, state); err != nil {
		a.mu.Lock()
		a.status.StorageOK = false
		a.touchReadModelLocked()
		a.pendingCursor = ""
		a.pendingState = nil
		a.mu.Unlock()
		return fmt.Errorf("证据保存失败，停止推进游标和处置: %w", err)
	}
	attention := buildAttentionProjection(state, now)
	a.mu.Lock()
	if webSemanticChanged(a.state.Sensors, state.Sensors) {
		a.assetRevision++
		a.touchReadModelLocked()
	}
	a.publishStateLocked(state, attention)
	a.pendingCursor = ""
	a.pendingState = nil
	a.lastCursorPersist = now.UTC()
	a.urgentEvidence = false
	a.repeatsSettled()
	a.mu.Unlock()
	return nil
}

func (a *Agent) BehaviorState(state, detail string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status.Behavior = state
	a.status.BehaviorDetail = detail
	a.touchReadModelLocked()
}

// ScanBehavior establishes a durable persistence baseline, then reports only
// changes from that baseline. Process observations stay in memory because PIDs
// are host-local and must not be trusted across restarts.
func (a *Agent) ScanBehavior(root string, now time.Time) error {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	storageOK := a.status.StorageOK
	sensorsEnabled := a.state.Sensors.Initialized
	a.mu.Unlock()
	if !storageOK {
		return ErrStorageUnavailable
	}
	a.BehaviorState("scanning", "读取 /proc、systemd、cron 和 SSH 授权文件")
	scan, err := ScanBehavior(root)
	if err != nil {
		a.mu.Lock()
		a.status.Behavior = "error"
		a.status.BehaviorDetail = "主机行为扫描失败；未宣称进程或持久化监测完整"
		a.status.BehaviorErrors++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return err
	}
	changes := map[string]packageOperation{}
	if sensorsEnabled {
		changes = packageChanges(root, now)
	}
	a.mu.Lock()
	oldFiles := a.state.BehaviorFiles
	durable, durableGeneration := a.state, a.readStateGeneration
	diskProof := a.persistence.lastSuccessfulSave.Load()
	recentDiskWrite := diskProof != nil && diskProof.Path == a.path && !evidenceCheckpointDue(time.Now(), diskProof.At, 30*time.Minute)
	noPending := a.pendingState == nil && a.pendingCursor == "" && !a.urgentEvidence
	baseline := !a.state.BehaviorBaseline
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	// Replayable log batches are owned by their checkpoint, not by an unrelated
	// periodic behavior scan. Preserve the batch unless this scan changes evidence.
	behaviorUnchanged := !baseline && len(changes) == 0 && len(state.Sensors.PendingBehavior) == 0
	state.BehaviorFiles = cloneStringMap(scan.Files)
	state.BehaviorBaseline = true
	oldSeen, inventorySnapshot := a.seenProcesses, a.inventory
	if sensorsEnabled {
		seen := map[string]bool{}
		for _, op := range changes {
			id := behaviorEventID("dpkg", op.Package, op.Line, op.Time)
			if !seen[id] {
				seen[id] = true
				a.addObservationLocked(&state, Event{ID: id, Time: op.Time, Kind: "package_transaction", Sensor: "dpkg", Category: "maintenance", Path: "/var/log/dpkg.log", Summary: "dpkg 事务与当前安装版本、包文件清单一致", Detail: op.Package + " → " + op.Version}, "")
			}
		}
	}
	a.mu.Unlock()
	// File/process provenance may perform filesystem reads. Keep processMu for
	// transactional state ownership, but never hold the public API mutex over it.
	newEvents := make([]Event, 0)
	behaviorAlerts := make([]Alert, 0)
	if !baseline {
		for path, hash := range scan.Files {
			old, exists := oldFiles[path]
			if exists && old == hash || !exists && inertUnitFile(path) {
				continue
			}
			kind, summary := "persistence_new", "系统持久化文件新增；需核对是否为授权变更"
			if exists {
				kind, summary = "persistence_changed", "系统持久化文件内容改变；需核对发布或运维变更"
			}
			newEvents = append(newEvents, Event{ID: behaviorEventID(kind, path, hash, now), Time: now.UTC(), Kind: kind, Path: path, Hash: hash, Summary: summary, Detail: "文件内容摘要、链接目标和权限位用于本机变化关联，不是防篡改证明"})
		}
		for path, oldHash := range oldFiles {
			if _, exists := scan.Files[path]; exists || inertUnitFile(path) {
				continue
			}
			newEvents = append(newEvents, Event{ID: behaviorEventID("persistence_removed", path, oldHash, now), Time: now.UTC(), Kind: "persistence_removed", Path: path, Hash: oldHash, Summary: "系统持久化文件被移除；需核对是否为授权清理", Detail: "删除事件来自相邻扫描，可能遗漏短暂文件"})
		}
	}
	seenProcesses := map[string]time.Time{}
	view := &Agent{inventory: inventorySnapshot, seenProcesses: oldSeen}
	newEvents = append(newEvents, view.tunnelEventsLocked(scan.Processes, seenProcesses, now)...)
	for _, process := range scan.Processes {
		if suspiciousProcess(process) {
			if oldSeen[process.Fingerprint].IsZero() && !processPreviouslyRecorded(state.Events, process) {
				event := Event{ID: behaviorEventID("suspicious_process", process.Exe, process.Fingerprint, now), Time: now.UTC(), Kind: "suspicious_process", Source: "local", Path: process.Exe, PID: process.PID, PPID: process.PPID, UID: process.UID, Summary: describeProcessEvent(process.Exe), Detail: "仅保存进程身份与执行路径，不采集命令行参数"}
				event.Process = process.Facts
				newEvents = append(newEvents, event)
			}
			seenProcesses[process.Fingerprint] = now
		}
	}
	behaviorUnchanged = behaviorUnchanged && len(newEvents) == 0
	if state.Sensors.Initialized {
		ready := []Event{}
		pending := state.Sensors.PendingBehavior
		state.Sensors.PendingBehavior = nil
		for _, event := range append(pending, newEvents...) {
			if event.Time.Before(state.Sensors.LearningUntil) {
				event.Category = "baseline"
				a.addObservationLocked(&state, event, "")
				continue
			}
			if strings.HasPrefix(event.Kind, "persistence_") && now.Sub(event.Time) < 3*time.Second {
				if len(state.Sensors.PendingBehavior) < 512 {
					state.Sensors.PendingBehavior = append(state.Sensors.PendingBehavior, event)
				} else {
					state.Sensors.Incomplete++
				}
				continue
			}
			if actor, ok := state.Sensors.PathActors[event.Path]; ok && len(actor.Chain) > 0 && !actor.Time.After(event.Time.Add(time.Second)) && event.Time.Sub(actor.Time) < 2*time.Minute {
				event.ProcessChain = actor.Chain
			}
			if op, evidence := behaviorMaintenance(root, event, state.Sensors, changes); op != "" {
				event.Category = "maintenance"
				if evidence != "" {
					event.CausalIDs = []string{evidence}
				}
				event.Detail += "；维护依据：" + op
				event.Summary = "维护操作引起的主机变更"
			}
			ready = append(ready, event)
		}
		newEvents = ready
	}
	a.mu.Lock()
	for _, event := range newEvents {
		if state.Sensors.Initialized {
			level := "high"
			if event.Kind == "persistence_removed" || event.Kind == "tunnel_tool" || event.Kind == "ssh_forward" {
				level = "medium"
			}
			if event.Category == "maintenance" {
				level = "info"
			}
			a.addObservationLocked(&state, event, level)
			continue
		}
		state.Events = append(state.Events, event)
		if strings.HasPrefix(event.Kind, "persistence_") || event.Kind == "suspicious_process" {
			severity := "high"
			if event.Kind == "persistence_removed" {
				severity = "medium"
			}
			alert := Alert{ID: event.ID + "-alert", Time: now.UTC(), Kind: event.Kind, Source: "local", Severity: severity, Summary: event.Summary, Evidence: []string{event.ID}, Action: "observe", ActionDetail: "主机行为仅告警；需结合授权变更和后续进程活动核对"}
			state.Alerts = append(state.Alerts, alert)
			behaviorAlerts = append(behaviorAlerts, alert)
			trimAlerts(&state)
		}
		trimEvents(&state)
	}
	a.status.Behavior = "persisting"
	a.status.BehaviorDetail = "正在保存主机行为基线和变化证据"
	a.status.BehaviorFiles = len(scan.Files)
	a.status.BehaviorProcesses = len(scan.Processes)
	a.touchReadModelLocked()
	a.mu.Unlock()
	numberEvents(&state)
	if behaviorUnchanged && !noPending && recentDiskWrite {
		a.mu.Lock()
		if a.canDeferBehaviorBatchLocked(durableGeneration, now) {
			// Do not publish this snapshot, clear the batch, or advance the durable
			// cursor. FlushCursor/new security evidence still owns those operations.
			a.seenProcesses = seenProcesses
			a.status.BehaviorLastScan, a.status.BehaviorDataAsOf = time.Now(), now.UTC()
			a.status.Behavior, a.status.BehaviorDetail = "active", "主机行为扫描正常，未发现新增变化；普通日志按检查点合并保存"
			a.persistence.behaviorDeferred.Add(1)
			a.touchReadModelLocked()
			a.mu.Unlock()
			return nil
		}
		a.mu.Unlock()
	}
	// Identical state needs no new durable evidence. Compare the complete state,
	// including pending cursors/sensors/actions, and recheck its publication
	// generation under the same lock used to publish. A real write at least every
	// thirty minutes retains a bounded disk-liveness check on quiet hosts. Any
	// successful host-state save validates the same destination, not just behavior.
	if noPending && recentDiskWrite && reflect.DeepEqual(state, durable) {
		attention := buildAttentionProjection(state, now)
		a.mu.Lock()
		if a.canSkipBehaviorWriteLocked(durableGeneration) {
			a.publishStateLocked(state, attention)
			a.seenProcesses = seenProcesses
			a.status.BehaviorLastScan, a.status.BehaviorDataAsOf = time.Now(), now.UTC()
			a.status.Behavior, a.status.BehaviorDetail = "active", "主机行为扫描正常，证据与已持久状态一致"
			a.persistence.skipped.Add(1)
			a.mu.Unlock()
			return nil
		}
		a.mu.Unlock()
	}
	a.settleRepeats(&state, now)
	if err := a.persistFor(saveBehavior, state); err != nil {
		a.mu.Lock()
		a.status.StorageOK = false
		a.status.Behavior = "error"
		a.status.BehaviorDetail = "主机行为证据保存失败"
		a.status.BehaviorErrors++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return fmt.Errorf("主机行为证据保存失败: %w", err)
	}
	for _, alert := range behaviorAlerts {
		logAlert(alert)
	}
	attention := buildAttentionProjection(state, now)
	a.mu.Lock()
	if webSemanticChanged(a.state.Sensors, state.Sensors) {
		a.assetRevision++
		a.touchReadModelLocked()
	}
	a.publishStateLocked(state, attention)
	a.seenProcesses = seenProcesses
	// The event timestamps describe the observed scan; readiness measures when
	// its evidence actually became durable. Preserve the monotonic clock here.
	a.status.BehaviorLastScan = time.Now()
	a.status.BehaviorDataAsOf = now.UTC()
	a.lastBehaviorWrite = time.Now()
	a.repeatsSettled()
	a.pendingCursor = ""
	a.pendingState = nil
	a.lastCursorPersist = now.UTC()
	a.urgentEvidence = false
	a.status.Behavior = "active"
	if baseline {
		a.status.BehaviorDetail = "已建立首个基线；后续新增、变化和删除会生成告警"
	} else if len(newEvents) == 0 {
		a.status.BehaviorDetail = "进程与持久化路径扫描正常；当前扫描未发现变化"
	} else {
		a.status.BehaviorDetail = fmt.Sprintf("发现 %d 条主机行为变化，已保存告警", len(newEvents))
	}
	a.mu.Unlock()
	return nil
}

func cloneStringMap(source map[string]string) map[string]string {
	clone := make(map[string]string, len(source))
	for key, value := range source {
		clone[key] = value
	}
	return clone
}

func (a *Agent) InitNetwork(ctx context.Context, runner CommandRunner) error {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	storageOK := a.status.StorageOK
	a.mu.Unlock()
	if !storageOK {
		return ErrStorageUnavailable
	}
	if a.status.Replay {
		return nil
	}
	// Cold startup may need library and kernel module initialization on slow
	// hosts. Keep the more restrictive live-operation timeout after startup.
	startup, cancel := context.WithTimeout(context.WithValue(ctx, nftStarting{}, true), 60*time.Second)
	defer cancel()
	return a.initializeNetwork(startup, runner)
}

func (a *Agent) Process(ctx context.Context, line []byte, now time.Time) error {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	ev, cursor, row, err := parseJournal(line)
	a.mu.Lock()
	if !a.status.StorageOK {
		a.mu.Unlock()
		return ErrStorageUnavailable
	}
	a.status.Records++
	a.touchReadModelLocked()
	if cursor == "" || cursor == a.state.Cursor || cursor == a.pendingCursor {
		if err != nil {
			a.status.ParseErrors++
		}
		a.mu.Unlock()
		return nil
	}
	a.status.LastRecord = now.UTC()
	if err != nil {
		a.status.ParseErrors++
	}
	if isAuditRecord(row) {
		a.auditReceivedAt = now
	}
	native, recordAt := auditRecordMetadataRow(row)
	if !recordAt.IsZero() {
		a.journalLagSeconds = max(0, int64(now.Sub(recordAt)/time.Second))
	}
	if err != nil || ev.Kind == "" && !native {
		a.pendingCursor = cursor
		if err == nil {
			a.status.Ignored++
		}
		interval := a.bulkCheckpointInterval()
		if !evidenceCheckpointDue(now, a.lastCursorPersist, interval) {
			a.mu.Unlock()
			return nil
		}
		state := a.stateCopyLocked(cursor)
		a.mu.Unlock()
		return a.commitEvidenceFor(saveJournalCheckpoint, state, now)
	}
	var state State
	if a.pendingState != nil {
		state = *a.pendingState
		a.pendingState = nil
		state.Cursor = cursor
	} else {
		state = a.stateCopyLocked(cursor)
	}
	a.urgentEvidence = false
	if err == nil {
		a.observeAuditRowLocked(row, line, &state, now)
	}
	duplicate := false
	for _, previous := range state.Events {
		if previous.ID == ev.ID {
			duplicate = true
			break
		}
	}
	var alert *Alert
	reuseRestriction, reuseDetail := "", ""
	if err == nil && ev.Kind != "" && !duplicate {
		state.Events = append(state.Events, ev)
		// Whether this address has logged in here before has to be asked
		// before the login is put on record.
		established := false
		if ip, err := netip.ParseAddr(ev.Source); err == nil {
			_, known := state.Sensors.Logins[ev.Source]
			established = known || a.config.Protected(ip)
		}
		if ev.Kind == "ssh_success" {
			recordLogin(&state.Sensors, ev)
		}
		if ev.Kind == "outbound_probe" {
			names := a.accountNamesLocked()
			alert = a.detector.Outbound(ev, now, func(uid string) string {
				if name := names[uid]; name != "" {
					return name
				}
				return "UID " + uid
			})
		} else if alert = a.detector.Observe(ev, now); alert == nil && (ev.Kind == "ssh_failure" || ev.Kind == "ssh_success") {
			alert = a.detector.Spray(ev, now, established)
		} else if alert == nil && ev.Kind == "network_probe" && ev.Protocol == "TCP" {
			// A service that is not a website can be guessed at without any of
			// its own logging (session_ports.go); the port map is a lock-free
			// read so this costs one lookup on the event path.
			if ports := a.webSessionPorts.Load(); ports != nil {
				if info, ok := (*ports)[ev.Port]; ok {
					if endpoint, matched := sessionEndpointInfo(info, ev.Destination); matched {
						alert = a.detector.SessionGuess(ev, now, endpoint)
					}
				}
			}
			// A scan paced slower than the short window leaves it empty. The
			// long-window sweep remembers ports for hours, so one source
			// walking the host for two hours is still one story.
			if alert == nil {
				// A scan paced slower than the short window leaves it empty.
				// The long-window sweep remembers ports for hours, so a source
				// walking the host for two hours is still one story — and it
				// is decided by the same enforcement branch as a fast scan.
				if sweep, raised := a.observePortSweep(ev, &state, now); raised {
					alert = sweep
					a.urgentEvidence = true
				}
			}
		}
		if alert != nil && ev.Time.Before(state.Sensors.LearningUntil) && learningSuppressesAlert(alert.Kind) {
			alert = nil
		}
		if alert != nil {
			if a.status.Replay {
				alert.ActionDetail = "离线回放，仅验证检测规则；不执行系统操作"
			} else if alert.Source == "local" || alert.Source == "multiple" {
				// Not one address that could be blocked; the detector's own
				// account of what was done stands.
			} else if ip, err := netip.ParseAddr(alert.Source); err != nil || a.config.Protected(ip) {
				alert.Action = "protected"
				alert.ActionDetail = "管理白名单或本地保留地址，仅告警"
			} else if a.config.Mode == "enforce" && alert.Kind == "service_connect" && (privateSource(ip) || ownerCalledItFalsePositive(&state, alert.Source, now)) {
				alert.ActionDetail = "内网/共享中转来源或管理员已确认误报，保留证据，不自动封禁"
			} else if a.config.Mode == "enforce" && credentialGuess(alert) {
				until := state.Blocks[alert.Source]
				manual := manualBlocked(state.ManualBlocks, alert.Source, now)
				reuseManual := manual && (state.ManualBlocks[alert.Source].IsZero() || state.ManualBlocks[alert.Source].After(until))
				if reuseManual {
					until = state.ManualBlocks[alert.Source]
				}
				if a.status.Network == "active" && a.firewall != nil && (until.After(now) || manual) {
					alert.Action, alert.Expires = "pending", until
					alert.ActionDetail = "证据保存后核验现有来源限制，不把历史规则记录当作当前生效证明"
					reuseRestriction = "blocked"
					reuseDetail = "已核验内核现有来源限制，保留本次证据；未重复提交或延长封禁"
					if reuseManual {
						reuseRestriction = "manual"
						reuseDetail = "沿用既有处置创建的来源封禁（已核验内核），保留本次证据；未重复提交或延长封禁"
						if until.IsZero() {
							reuseDetail = "沿用既有永久来源封禁（已核验内核），保留本次证据；没有新建自动临时封禁"
						}
					}
				} else {
					alert.Action = "pending"
					outcome := planBlock(a.config, &state, alert.Source, now)
					alert.Expires, alert.PermanentBan = outcome.Until, outcome.Permanent
					if outcome.Permanent {
						alert.ActionDetail = "该来源在最近一轮里已被多次封禁仍然回来，证据保存后升级为不受期限的封禁；解除后重新计次"
					} else {
						alert.ActionDetail = "证据保存后才尝试执行临时封禁"
					}
					if alert.PermanentBan && len(permittedManualBlocks(a.config, state.ManualBlocks, now)) >= 1024 {
						alert.PermanentBan = false
						alert.Expires = now.Add(maxBlockSeconds * time.Second)
						alert.ActionDetail = "永久封禁数量已达上限，本次按最高一档临时封禁执行；请到防护页清理不再需要的封禁"
					}
				}
			} else if a.config.Mode == "enforce" && alert.Kind == "service_connect" {
				if alert.Pattern != "relay_connections" {
					alert.ActionDetail = "已记录连接频率异常；本次没有触发自动封禁"
				}
			} else if a.config.Mode == "enforce" && alert.Kind == "port_scan" {
				// A private source is the LAN, a container bridge or a reverse
				// proxy on another machine. Blocking it would cut off real
				// visitors along with the scanner, and Protected() does not
				// cover RFC1918 — it only excludes loopback and link-local.
				sourceIP, sourceErr := netip.ParseAddr(alert.Source)
				if sourceErr == nil && privateSource(sourceIP) {
					alert.ActionDetail = "内网地址，多半是反向代理、容器网络或运维探针，仅记录不封禁"
				} else if ownerCalledItFalsePositive(&state, alert.Source, now) {
					alert.ActionDetail = "管理员已把该来源的同类记录标为误报，本次仅记录；如要恢复自动封禁，请重新打开这条规则"
				} else if a.config.AutoBlockWeb && widePortScan(alert) {
					until := state.Blocks[alert.Source]
					manual := manualBlocked(state.ManualBlocks, alert.Source, now)
					if a.status.Network == "active" && a.firewall != nil && (until.After(now) || manual) {
						alert.Action, alert.Expires = "observe", until
						alert.ActionDetail = "该来源已有限制，本次扫描证据已保留；未重复提交封禁"
					} else {
						alert.Action = "pending"
						alert.Expires = now.Add(time.Duration(blockSeconds(a.config, &state, alert.Source)) * time.Second)
						alert.ActionDetail = "短时间探测了大量端口，已自动临时封禁；管理来源与内网地址不受影响"
						if alert.Pattern == "sweep_slow" {
							alert.ActionDetail = "在较长的时间里逐个试了大量端口，已自动临时封禁；内部管理来源与内网地址不受影响"
						}
					}
				} else {
					alert.ActionDetail = "探测包不能排除源地址伪造，且样本未达到自动封禁门槛，仅告警"
				}
				if alert.Pattern == "sweep_slow" && alert.Action == "observe" && alert.ActionDetail == "" {
					alert.ActionDetail = "扫描样本未达到自动封禁门槛，仅告警"
				}
			} else if a.config.Mode == "enforce" {
				alert.ActionDetail = "需要核对成功登录与后续主机行为，不据此自动封禁"
			}
			state.Alerts = append(state.Alerts, *alert)
			trimAlerts(&state)
		}
		trimEvents(&state)
	} else {
		if err == nil {
			a.status.Ignored++
		}
	}
	// Audit metadata and maintenance observations are checkpointed together.
	// Security alerts and all enforcement still cross the durable boundary first.
	replayableBulk := bulkEvent(ev) || ev.Kind == "outbound_probe"
	shouldPersist := a.urgentEvidence || alert != nil || ev.Kind != "" && !replayableBulk && !duplicate || evidenceCheckpointDue(now, a.lastCursorPersist, a.bulkCheckpointInterval())
	storageOK, network := a.status.StorageOK, a.status.Network
	if !shouldPersist {
		a.pendingCursor = cursor
		a.pendingState = &state
		a.mu.Unlock()
		return nil
	}
	reason := saveJournalCheckpoint
	switch {
	case alert != nil:
		reason = saveJournalAlert
	case a.urgentEvidence:
		reason = saveJournalSecurity
	case ev.Kind != "" && !replayableBulk && !duplicate:
		reason = saveJournalNonbulkEvent
	}
	useDelta := reason == saveJournalNonbulkEvent && !evidenceCheckpointDue(now, a.lastCursorPersist, a.bulkCheckpointInterval())
	a.mu.Unlock()
	if useDelta {
		used, deltaErr := a.commitJournalDelta(state, now)
		if used {
			return deltaErr
		}
	} else if reason == saveJournalNonbulkEvent {
		a.persistence.deltaFallback[deltaCheckpointDue].Add(1)
	}
	if err = a.commitEvidenceFor(reason, state, now); err != nil {
		return err
	}
	if alert != nil && alert.Action == "pending" {
		if !storageOK || network != "active" || a.firewall == nil {
			alert.Action = "failed"
			alert.ActionDetail = "存储或网络执行器不可用，未执行封禁"
		} else {
			var err error // The execution/proof result is independent of journal parsing.
			found := false
			expiredOriginal := func() bool {
				return reuseRestriction != "" && !alert.Expires.IsZero() && time.Until(alert.Expires) < time.Second
			}
			expired := expiredOriginal()
			if reuseRestriction != "" && !expired {
				found, err = a.firewall.hasSourceRestriction(ctx, alert.Source, reuseRestriction)
				expired = err == nil && expiredOriginal()
				if err == nil && !expired && !found && reuseRestriction == "manual" {
					err = errors.New("已有人工或永久来源限制在内核中缺失，不自动重建")
				}
			}
			if err == nil && !expired && !found {
				if alert.PermanentBan {
					err = a.makeBanPermanent(ctx, alert, &state, now)
				} else {
					err = a.firewall.Block(ctx, alert.Source, alert.Expires)
					if errors.Is(err, errInvalidBlockExpiry) && expiredOriginal() {
						err, expired = nil, true
					}
				}
			}
			if expired {
				alert.Action = "observe"
				alert.ActionDetail = "原临时限制已到期或剩余不足一秒；本次未新建封禁，新的达阈值事件可再次触发处置"
			} else if err != nil {
				alert.Action = "failed"
				alert.ActionDetail = "内核未确认来源封禁生效，请检查执行器；历史规则记录不代表当前保护"
				a.mu.Lock()
				a.status.Network = "error"
				a.status.NetworkDetail = "来源封禁执行或内核核验失败，自动处置暂停，需核对规则后重新保存配置"
				a.mu.Unlock()
			} else {
				alert.Action = "blocked"
				alert.ActionDetail = "nftables 已接受该来源的临时丢弃规则；到期由内核移除"
				if found {
					alert.ActionReused, alert.ActionDetail = true, reuseDetail
				} else if reuseRestriction == "blocked" {
					alert.ActionDetail = "内核原自动封禁规则缺失，已恢复原规则；期限未延长"
				}
			}
			if reuseRestriction != "" && err == nil {
				a.mu.Lock()
				a.detector.rearmAfterRestriction(alert.Source, alert.Kind, alert.Expires)
				a.mu.Unlock()
			}
		}
		// The pending state is visible to concurrent readers; clone before
		// replacing its receipt to avoid mutating the snapshot's backing array.
		a.mu.Lock()
		state = a.stateCopyLocked(a.state.Cursor)
		a.mu.Unlock()
		state.Alerts[len(state.Alerts)-1] = *alert
		if alert.Action == "blocked" && !alert.ActionReused {
			if alert.PermanentBan {
				// A permanent ban is carried by the manual set, which the
				// console lists and the owner lifts; the timed set would drop
				// it as "expired" on the next save.
				state.ManualBlocks = permittedManualBlocks(a.config, state.ManualBlocks, now)
				state.ManualBlocks[alert.Source] = time.Time{}
				delete(state.Blocks, alert.Source)
			} else {
				state.Blocks = permittedBlocks(a.config, state.Blocks, now)
				state.Blocks[alert.Source] = alert.Expires
				state.Blocks = capBlocks(state.Blocks)
			}
			recordBlockStrike(&state, alert.Source, now)
		}
		if !alert.ActionReused {
			recordAutomaticBlock(&state, *alert, now)
		}
		if err = a.commitEvidenceFor(saveJournalActionReceipt, state, now); err != nil {
			a.mu.Lock()
			a.status.StorageOK = false
			a.mu.Unlock()
			return fmt.Errorf("处置回执保存失败，内核规则可能仍在到期前生效: %w", err)
		}
		logAlert(*alert)
	} else if alert != nil {
		logAlert(*alert)
	}
	return nil
}

// makeBanPermanent moves one repeat offender from the timed block set to the
// permanent one. It rebuilds the rule batch through the same path a manual
// ban uses, so the table keeps every other block and restriction intact.
func (a *Agent) makeBanPermanent(ctx context.Context, alert *Alert, state *State, now time.Time) error {
	a.mu.Lock()
	config := a.config.Clone()
	firewall := a.firewall
	a.mu.Unlock()
	if firewall == nil {
		return errors.New("网络执行器不可用")
	}
	manual := permittedManualBlocks(config, state.ManualBlocks, now)
	manual[alert.Source] = time.Time{}
	fw := *firewall
	fw.ManualBlocks = manual
	rules, err := fw.Prepare(ctx, permittedBlocks(config, state.Blocks, now))
	if err != nil {
		return err
	}
	if err := fw.Apply(ctx, rules); err != nil {
		return err
	}
	a.mu.Lock()
	if a.firewall != nil {
		a.firewall = &fw
	}
	a.mu.Unlock()
	return nil
}

func logAlert(alert Alert) {
	// Full evidence already has bounded durable storage; do not duplicate every
	// path, event or conversation into journald on every observation.
	log.Printf("donghuang-alert id=%q kind=%q severity=%q action=%q evidence=%d", alert.ID, alert.Kind, alert.Severity, alert.Action, len(alert.Evidence))
}

func (a *Agent) Snapshot() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	checks := a.readinessChecksLocked(time.Now())
	ready := true
	for _, ok := range checks {
		ready = ready && ok
	}
	events := append([]Event{}, a.state.Events...)
	alerts := append([]Alert{}, a.state.Alerts...)
	return map[string]any{"product": "东皇钟 · 主机安全代理", "scope": "linux_host", "status": a.status, "ready": ready, "events": events, "alerts": alerts, "config": a.config.Clone(), "revision": a.revision, "coverage": []string{"Web 访问日志探测与服务、版本风险关联", "Web 进程派生 shell、脚本写入及非预期连接审计", "真实维护归类、PID 绑定部署登记与同类观察合并", "管理员确认的 TCP / UDP 端口来源限制、到期恢复与回滚", "SSH 认证失败与成功关联", "可信内核来源的 Linux audit 登录与执行摘要（需主机启用 auditd 规则）", "sudo 提权使用记录（不自动定罪）", "systemd / cron / SSH 授权文件持久化基线", "临时目录或已删除可执行文件进程线索", "主机 INPUT 链 TCP / UDP / ICMP 新连接采样", "主机 FORWARD 链 TCP / UDP / ICMP 新连接采样（需目标机实测）", "按网络来源临时封禁可作用于本机所有协议"}, "gaps": []string{"尚未接入 auditd / eBPF 的全量进程与文件事件流", "容器 FORWARD / 独立网络命名空间需启用并实测", "不解密 SSH / TLS 内容，不识别所有协议漏洞", "日志和内核可能在主机失陷后被篡改；远端证据与防篡改尚未完成", "探测日志受全局限速和系统日志丢弃影响，不等于全部流量审查"}}
}

func (a *Agent) readinessChecksLocked(now time.Time) map[string]bool {
	return a.readinessWithBehaviorLocked(a.behaviorReadinessLocked(now))
}

func (a *Agent) readinessWithBehaviorLocked(behavior behaviorReadiness) map[string]bool {
	return map[string]bool{"live": !a.status.Replay, "collector": a.status.Collector == "connected", "network": a.status.Network == "active" || (!a.config.NetworkMonitor && a.status.Network == "disabled"), "behavior": behavior.Ready, "storage": a.status.StorageOK}
}

func (a *Agent) Readiness() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	behavior := a.behaviorReadinessLocked(time.Now())
	checks := a.readinessWithBehaviorLocked(behavior)
	ready := true
	for _, ok := range checks {
		ready = ready && ok
	}
	return map[string]any{"ready": ready, "checks": checks, "details": map[string]string{"collector": a.status.CollectorDetail, "network": a.status.NetworkDetail, "behavior": behavior.Detail}, "behavior": behavior}
}
