package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestExposureLocalEvidenceDoesNotAuthorizeResponse(t *testing.T) {
	a, runner := enforcingAgent(t)
	runner.calls = nil // Ignore the firewall initialization done by the harness.
	now := time.Now().UTC()
	sensitive := "APP_KEY=" + strings.Repeat("a7", 16)
	ordinary := "COLOR=" + strings.Repeat("b", len(sensitive)-6)
	if len(ordinary) != len(sensitive) || credentialAssignment([]byte(ordinary)) || !credentialAssignment([]byte(sensitive)) {
		t.Fatal("equal length is not content identity")
	}
	req := Event{ID: "orig", Kind: "web_probe", Source: "203.0.113.45", Path: "/.env", HTTPStatus: 200, ReplyBytes: len(ordinary), AssetIDs: []string{"web"}, Time: now}
	a.state.Events = append(a.state.Events, req)
	a.config.EmergencyStop = true
	a.commitExposureResults([]exposureResult{{check: exposureCheck{EventID: req.ID, Source: req.Source, AssetID: "web", Path: req.Path}, verdict: exposureVerdict{Reached: true, Leaked: true, Severe: true, Bytes: len(sensitive), Status: 200, What: "环境配置"}}})
	if len(a.state.Alerts) != 1 {
		t.Fatal("expected exactly one local observation")
	}
	v := a.state.Alerts[0]
	encoded, _ := json.Marshal(a.state)
	if v.Kind != "web_exposure_local" || v.Compromise != "unconfirmed" || v.Action != "observe" || !stringIn(v.Evidence, req.ID) || strings.Contains(string(encoded), sensitive) || len(runner.calls) != 0 || len(a.state.Actions) != 0 || len(a.emergencyCasesLocked(now)) != 0 {
		t.Fatal("local evidence changed service state, lost attribution, or disclosed content")
	}
	for _, v := range []Alert{v, {ID: "legacy", Kind: "web_exposure_read"}, {ID: "upload-count", Kind: "web_recon", Pattern: "recon_upload"}} {
		a.state.Alerts = []Alert{v}
		if !a.observationOnlyCaseLocked("alert:" + v.ID) {
			t.Fatal("autonomy accepted observation-only evidence", v.Kind)
		}
	}
}

func TestOrdinaryUploadsCannotBecomeActionableByVolume(t *testing.T) {
	a, runner := enforcingAgent(t)
	runner.calls = nil
	now := time.Now().UTC()
	s := a.stateCopyLocked("")
	candidates := map[string]bool{}
	for i := 0; i < 500; i++ {
		ev, ok := parseWebLine([]byte(`203.0.113.45 - - [`+now.Format("02/Jan/2006:15:04:05 -0700")+`] "POST /api/profile/avatar HTTP/1.1" 201 24 "-" "browser"`), "auto", now)
		if !ok {
			t.Fatal("invalid fixture")
		}
		ev.ID = fmt.Sprint(i)
		a.applyWebObservation(ev, &s, now, candidates, func() {})
		if i == 2 && len(s.Alerts) != 0 {
			t.Fatal("third upload raised alert")
		}
	}
	if len(candidates) != 0 || len(s.Alerts) != 0 || s.Sensors.Recon["203.0.113.45"].Uploads != 500 || len(runner.calls) != 0 {
		t.Fatal("ordinary uploads did not remain counters")
	}
}

func TestWebReconCandidateSurvivesPriorObservation(t *testing.T) {
	for _, protected := range []bool{false, true} {
		a, _ := enforcingAgent(t)
		now := time.Now().UTC()
		src := "203.0.113.45"
		if protected {
			a.config.ManagementAllowlist = []string{src + "/32"}
			if err := a.config.Validate(); err != nil {
				t.Fatal(err)
			}
		}
		state := a.stateCopyLocked("")
		state.Alerts = append(state.Alerts, Alert{ID: "old", Kind: "web_recon", Pattern: "recon_slow", Time: now, Action: "observe", Source: src, AssetIDs: []string{"web"}})
		c := map[string]bool{}
		for i := 0; i < 3; i++ {
			at := now.Add(time.Duration(i-2) * time.Minute)
			a.applyWebObservation(Event{ID: fmt.Sprint(i), Kind: "web_probe", Pattern: "sensitive_probe_path", Path: []string{"/.env", "/backup.sql", "/site.bak"}[i], Time: at, Source: src, HTTPStatus: 404, AssetIDs: []string{"web"}}, &state, now, c, func() {})
		}
		if !c[src] {
			t.Fatal("aggregate was not handed off")
		}
		if err := a.commitEvidence(state, now); err != nil {
			t.Fatal(err)
		}
		a.autoBlockWebSources(context.Background(), c, now)
		if blocked := a.state.Blocks[src].After(now); blocked == protected {
			t.Fatalf("protected=%v blocked=%v", protected, blocked)
		}
	}
}

func TestExposureQueueBoundAndFailedCommit(t *testing.T) {
	a, root, logfile, now := checkpointWebAgent(t)
	a.path = filepath.Join(t.TempDir(), "absent", "state.json")
	row := map[string]any{"remote_addr": "203.0.113.17", "request_method": "GET", "request_uri": "/.env", "server_port": 8080, "status": 200, "body_bytes_sent": 1378, "time_iso8601": now.Format(time.RFC3339)}
	b, _ := json.Marshal(row)
	appendCheckpointLog(t, logfile, string(b)+"\n")
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	if a.status.StorageOK || len(a.exposurePending) != 0 {
		t.Fatal("uncommitted request was queued")
	}
	for i := 0; i < 640; i++ {
		a.queueExposureCheck(exposureCheck{AssetID: "web", Path: fmt.Sprint(i)})
		a.exposurePending = nil
	}
	if len(a.exposureSeen) != exposureVerifyMax {
		t.Fatalf("dedup entries=%d", len(a.exposureSeen))
	}
	for i := 0; i < 100; i++ {
		a.queueExposureCheck(exposureCheck{Path: fmt.Sprint("new", i)})
	}
	if len(a.exposurePending) != exposureVerifySamples || a.exposureOverflow != 100-exposureVerifySamples {
		t.Fatal("queue overflow not bounded or visible")
	}
}

func TestUploadNeedsIndependentRequestScopedWrite(t *testing.T) {
	now := time.Now().UTC()
	ref := strings.Repeat("a", 32) + ":17"
	u := Event{ID: "req", Kind: "upload_request_evidence", Time: now, AssetIDs: []string{"web"}, VHost: "a.example", UploadRef: "request-one", UploadStart: now.Add(-time.Second), UploadPID: 111, UploadPath: "/srv/site/a.py", UploadAuditID: ref}
	w := Event{ID: "write", Kind: "web_script_write", Sensor: "auditd", Time: now, AssetIDs: []string{"web"}, PID: 111, Path: u.UploadPath, AuditID: ref}
	for _, firstWrite := range []bool{false, true} {
		for _, scenario := range []string{"match", "time-only", "other-request", "other-site", "other-worker", "outside-window", "maintenance"} {
			a := new(Agent)
			surfaces := []webSurface{{AssetID: "web", Root: "/srv/site", Names: []string{"a.example"}}}
			a.webSurfaces.Store(&surfaces)
			req, wr := u, w
			switch scenario {
			case "time-only":
				req.UploadAuditID = ""
			case "other-request":
				req.UploadAuditID = ref + "1"
			case "other-site":
				req.VHost = "b.example"
			case "other-worker":
				wr.PID++
			case "outside-window":
				wr.Time = now.Add(time.Second)
			case "maintenance":
				wr.Category = "maintenance"
			}
			seq := []Event{req, wr}
			if firstWrite {
				seq = []Event{wr, req}
			}
			s := State{}
			for _, ev := range seq {
				s.Events = append(s.Events, ev)
				a.correlateUploadLocked(&s, ev, now)
			}
			if (len(s.Alerts) == 1) != (scenario == "match") {
				t.Fatalf("write-first=%v scenario=%s alerts=%d", firstWrite, scenario, len(s.Alerts))
			}
		}
	}
}

func TestKernelCoverageCannotBeInheritedAcrossMountOrSymlink(t *testing.T) {
	h := AuditHealth{State: "active", WebReadback: true, WebRoots: []string{"/var/www/a"}, WebMounts: []string{"/var/www/a/mounted"}, WebCoverage: []AuditRootStatus{{Path: "/var/www/a/link", State: "symlink"}}}
	for _, p := range []string{"/var/www/ab", "/var/www/b", "/var/www/a/link", "/var/www/a/link/nested", "/var/www/a/mounted/site"} {
		if auditCoversRoot(h, p) {
			t.Fatal("overstated coverage", p)
		}
	}
	if !auditCoversRoot(h, "/var/www/a/public") {
		t.Fatal("lost covered directory")
	}
	h.WebRoots = append(h.WebRoots, "/var/www/a/mounted/site")
	if !auditCoversRoot(h, "/var/www/a/mounted/site") {
		t.Fatal("lost separate kernel watch")
	}
	h.State = "stale"
	if auditCoversRoot(h, "/var/www/a") {
		t.Fatal("stale receipt was accepted")
	}
}

func TestSlowLocalReviewDoesNotHoldWebReader(t *testing.T) {
	a, root, logPath, now := checkpointWebAgent(t)
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-release; w.WriteHeader(404) }))
	defer server.Close()
	port := httpPort(t, server)
	a.localProbes = true
	a.inventory.Assets[0].Port = port
	a.inventory.Assets[0].Address = "127.0.0.1"
	a.queueExposureCheck(exposureCheck{AssetID: "web", Port: port, Path: "/.env", Seen: now, EventID: "isolated"})
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	defer func() {
		close(release)
		cancel()
		// A cancelled review can still commit its gap receipt. The temporary
		// evidence store must outlive both workers, including on test failure.
		workers.Wait()
	}()
	workers.Go(func() { a.drainExposureChecks(ctx) })
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("local review did not reach test server")
	}
	appendCheckpointLog(t, logPath, checkpointAccess(now, "/health", 200))
	done := make(chan struct{})
	workers.Go(func() { a.readWebLogsAt(ctx, root, now.Add(time.Second)); close(done) })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("slow site blocked log ingestion")
	}
	if a.pendingState == nil || checkpointRequests(*a.pendingState) != 1 {
		t.Fatal("log reader did not consume independent traffic")
	}
}
