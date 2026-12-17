package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func TestWebParserMetadataAndHostileLines(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	stamp := now.Format("02/Jan/2006:15:04:05 -0700")
	cases := []struct {
		line, format, pattern string
		valid                 bool
	}{
		{fmt.Sprintf(`198.51.100.2 - - [%s] "GET /public/%%2e%%2e/missing?token=PRIVATE HTTP/1.1" 404 0 "-" "lab"`, stamp), "auto", "path_traversal", true},
		{fmt.Sprintf(`198.51.100.2 - - [%s] "GET /.env HTTP/1.1" 404 0 "-" "lab"`, stamp), "auto", "sensitive_probe_path", true},
		{fmt.Sprintf(`2001:db8::2 - - [%s] "GET /absent HTTP/1.1" 404 0 "-" "nuclei harmless fixture"`, stamp), "auto", "scanner_signature", true},
		{`{"remote_addr":"198.51.100.2","request_method":"GET","request_uri":"/missing?secret=PRIVATE","status":404,"server_port":8080}`, "json", "", true},
		{`2026/10/29 12:34:56 [error] 1#1: client: 198.51.100.2, request: "GET /missing HTTP/1.1"`, "error", "", true},
		{`203.0.113.2 invalid injected line`, "auto", "", false},
		{strings.Repeat("x", 16385), "auto", "", false},
		{`{"remote_addr":"fake","method":"GET","path":"/","status":200}`, "json", "", false},
	}
	for i, c := range cases {
		ev, ok := parseWebLine([]byte(c.line), c.format, now)
		if ok != c.valid || ok && ev.Pattern != c.pattern {
			t.Fatalf("case %d: %+v %v", i, ev, ok)
		}
		b, _ := json.Marshal(ev)
		if strings.Contains(string(b), "PRIVATE") {
			t.Fatal("query retained")
		}
		if c.format == "error" && ok && ev.HTTPStatus != 0 {
			t.Fatal("invented status")
		}
	}
}

func TestWebCursorRotationTruncatePartialAndDedup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("production log cursor uses Linux inode identity; covered by native VM test")
	}
	root := t.TempDir()
	name := filepath.Join(root, "var/log/lab.log")
	os.MkdirAll(filepath.Dir(name), 0700)
	os.WriteFile(name, []byte("previous content\n"), 0600)
	c := DefaultConfig()
	c.Sensors.LearningSeconds = 0
	c.Sensors.ManualLogs = []LogSource{{Path: "/var/log/lab.log", AssetID: "web", Format: "auto"}}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, ObservedType: "unknown", BindScope: "all_interfaces"}}}
	poll := func() { a.readWebLogs(context.Background(), root) }
	line := func(n int) string {
		return fmt.Sprintf("198.51.100.2 - - [%s] \"GET /.env?n=%d HTTP/1.1\" 404 0 \"-\" \"lab\"\n", time.Now().Format("02/Jan/2006:15:04:05 -0700"), n)
	}
	appendLog := func(s string) {
		f, e := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		f.WriteString(s)
		f.Close()
	}
	poll()
	appendLog(line(1))
	poll()
	if len(a.state.Alerts) != 1 || a.state.Alerts[0].Count != 1 || a.state.Alerts[0].AssetIDs[0] != "web" {
		t.Fatal(a.state.Alerts)
	}
	poll()
	if a.state.Alerts[0].Count != 1 {
		t.Fatal("duplicate replay")
	}
	appendLog(line(2))
	if err = os.Rename(name, name+".1"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(name, []byte(line(3)), 0600)
	poll()
	if a.state.Alerts[0].Count != 3 {
		t.Fatal("rotation lost tail", a.state.Alerts)
	}
	os.WriteFile(name, []byte(line(4)), 0600)
	poll()
	if a.state.Alerts[0].Count != 4 {
		t.Fatal("copy truncate/rewrite lost", a.state.Alerts)
	}
	partial := line(5)
	appendLog(partial[:len(partial)-1])
	poll()
	if a.state.Alerts[0].Count != 4 {
		t.Fatal("partial processed")
	}
	appendLog("\n")
	poll()
	if a.state.Alerts[0].Count != 5 {
		t.Fatal("partial not resumed")
	}
	appendLog(strings.Repeat("x", 20000) + "\n" + line(6))
	poll()
	if a.state.Sensors.Oversize != 1 || a.state.Alerts[0].Count != 6 {
		t.Fatal("oversize disrupted tail")
	}
	b, err := New(c, filepath.Dir(a.path), false)
	if err != nil {
		t.Fatal(err)
	}
	b.inventory = a.inventory
	b.InitSensors(root)
	b.readWebLogs(context.Background(), root)
	if b.state.Alerts[0].Count != 6 {
		t.Fatal("restart replayed cursor")
	}
}

func TestWebAmbiguousPortsNeverPickArbitraryAsset(t *testing.T) {
	s := inventory.Snapshot{Assets: []inventory.Asset{{ID: "a", Protocol: "tcp", Port: 80}, {ID: "b", Protocol: "tcp", Port: 8080}}}
	source := discoveredLog{Assets: []string{"a", "b"}}
	if len(resolveLogAssets(source, Event{}, s)) != 0 {
		t.Fatal("ambiguous mapping")
	}
	ids := resolveLogAssets(source, Event{Port: 8080}, s)
	if len(ids) != 1 || ids[0] != "b" {
		t.Fatal(ids)
	}
}
func TestLogCursorChurnRemainsRestartable(t *testing.T) {
	s := cloneSensorState(SensorState{})
	for i := 0; i < 180; i++ {
		s.Logs[fmt.Sprint(i)] = LogCursor{Offset: int64(i)}
	}
	trimLogCursors(&s, map[string]bool{"1": true, "179": true})
	if len(s.Logs) != 128 || s.CursorEvictions != 52 || s.Logs["1"].Offset != 1 || s.Logs["179"].Offset != 179 {
		t.Fatal("unbounded or active cursor lost", len(s.Logs), s.CursorEvictions)
	}
}

func TestNativeAuditQuotedFieldsAndRestartedAssembly(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	a.InitSensors(t.TempDir())
	a.state.Sensors.LearningUntil = time.Time{}
	boot := strings.Repeat("b", 32)
	now := time.Now()
	a.sensorBootID = boot
	line := func(kind string, fields map[string]string) []byte {
		v := map[string]string{"_TRANSPORT": "audit", "_AUDIT_TYPE_NAME": kind, "_AUDIT_ID": "42", "_BOOT_ID": boot, "__REALTIME_TIMESTAMP": fmt.Sprint(now.UnixMicro())}
		for k, s := range fields {
			v[k] = s
		}
		b, _ := json.Marshal(v)
		return b
	}
	state := a.stateCopyLocked("")
	a.observeAuditLocked(line("EXECVE", map[string]string{"_AUDIT_FIELD_A1": "\"/tmp/harmless.sh\""}), &state, now)
	state.Sensors = cloneSensorState(state.Sensors)
	a.observeAuditLocked(line("SYSCALL", map[string]string{"_AUDIT_FIELD_KEY": "\"donghuang_user_exec\"", "_AUDIT_FIELD_ARCH": "c000003e", "_AUDIT_FIELD_SYSCALL": "59", "_AUDIT_FIELD_SUCCESS": "yes", "_PID": "900001", "_PPID": "900002", "_UID": "1000", "_EXE": "/usr/bin/dash"}), &state, now)
	if len(state.Alerts) != 1 || state.Alerts[0].Kind != "temporary_script" {
		t.Fatal(state.Alerts)
	}
	count := len(state.Events)
	a.observeAuditLocked(line("EXECVE", map[string]string{"_AUDIT_FIELD_A1": "\"/tmp/harmless.sh\""}), &state, now)
	if len(state.Events) != count {
		t.Fatal("audit fragment duplicated")
	}
	spoof := line("SYSCALL", nil)
	var v map[string]string
	json.Unmarshal(spoof, &v)
	v["_TRANSPORT"] = "stdout"
	spoof, _ = json.Marshal(v)
	if a.observeAuditLocked(spoof, &state, now) {
		t.Fatal("spoofed transport accepted")
	}
	v["_TRANSPORT"] = "audit"
	v["_BOOT_ID"] = strings.Repeat("c", 32)
	spoof, _ = json.Marshal(v)
	if a.observeAuditLocked(spoof, &state, now) {
		t.Fatal("old boot accepted")
	}
}
func TestAuditBurstBatchesDurablyAndSecurityFlushesImmediately(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	a.InitSensors(t.TempDir())
	a.state.Sensors.LearningUntil = time.Time{}
	now := time.Now()
	a.lastCursorPersist = now
	boot := strings.Repeat("d", 32)
	a.sensorBootID = boot
	record := func(i int, exe string) []byte {
		return journalLine(i, now, "", map[string]string{"_TRANSPORT": "audit", "_AUDIT_TYPE_NAME": "SYSCALL", "_AUDIT_ID": fmt.Sprint(i), "_BOOT_ID": boot, "_AUDIT_FIELD_KEY": "\"donghuang_user_exec\"", "_AUDIT_FIELD_ARCH": "c000003e", "_AUDIT_FIELD_SYSCALL": "59", "_AUDIT_FIELD_SUCCESS": "yes", "_PID": "900001", "_PPID": "900002", "_UID": "1000", "_EXE": exe})
	}
	for i := 1; i <= 500; i++ {
		if err = a.Process(context.Background(), record(i, "/usr/bin/true"), now); err != nil {
			t.Fatal(err)
		}
	}
	if a.pendingState == nil || len(a.state.Events) != 0 || a.Cursor() != "" {
		t.Fatal("audit burst was written one record at a time")
	}
	if err = a.FlushCursor(now.Add(2*time.Second), false); err != nil {
		t.Fatal(err)
	}
	if a.Cursor() != "" {
		t.Fatal("bulk checkpoint ignored batching interval")
	}
	if err = a.FlushCursor(now.Add(cursorFlushInterval), false); err != nil {
		t.Fatal(err)
	}
	if a.Cursor() != "cursor-500" || len(a.state.Events) != 500 {
		t.Fatal("checkpoint lost buffered evidence")
	}
	b, err := New(a.config, filepath.Dir(a.path), false)
	if err != nil || len(b.state.Events) != 500 {
		t.Fatal("checkpoint not durable", err)
	}
	if err = a.Process(context.Background(), record(501, "/tmp/fixture-only"), now.Add(cursorFlushInterval+time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if a.Cursor() != "cursor-501" || len(a.state.Alerts) != 1 {
		t.Fatal("security signal did not cross durable boundary immediately")
	}
}
func TestCompletedAuditGroupsEvictWithoutDroppingNewRecords(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	a.InitSensors(t.TempDir())
	state := a.stateCopyLocked("")
	now := time.Now()
	boot := strings.Repeat("e", 32)
	for i := 0; i < 1300; i++ {
		fields := map[string]string{"_TRANSPORT": "audit", "_AUDIT_TYPE_NAME": "SYSCALL", "_AUDIT_ID": fmt.Sprint(i), "_BOOT_ID": boot, "_AUDIT_FIELD_KEY": "\"donghuang_user_exec\"", "_AUDIT_FIELD_ARCH": "c000003e", "_AUDIT_FIELD_SYSCALL": "59", "_AUDIT_FIELD_SUCCESS": "yes", "_PID": "900001", "_PPID": "900002", "_UID": "1000", "_EXE": "/usr/bin/true"}
		a.observeAuditLocked(journalLine(i, now, "", fields), &state, now)
		fields["_AUDIT_TYPE_NAME"] = "PROCTITLE"
		a.observeAuditLocked(journalLine(i+10000, now, "command bytes must not persist", fields), &state, now)
	}
	if len(state.Sensors.Audit) > 1024 || state.Sensors.Incomplete != 0 || len(state.Events) != 1300 {
		t.Fatal("completed cache discarded unread evidence", len(state.Sensors.Audit), state.Sensors.Incomplete, len(state.Events))
	}
	b, _ := json.Marshal(state)
	if strings.Contains(string(b), "command bytes must not persist") {
		t.Fatal("PROCTITLE payload retained")
	}
}

func TestMaintenanceIdentityAndProtectedKeys(t *testing.T) {
	now := time.Now()
	s := cloneSensorState(SensorState{})
	s.Deployments["d"] = DeploymentApproval{ID: "d", PID: 123, StartTicks: "456", UID: "1000", Paths: []string{"/tmp"}, Expires: now.Add(time.Minute)}
	chain := []ProcessEvidence{{PID: 123, StartTicks: "456", UID: "1000"}}
	if deploymentOperation(s, chain, "/tmp/example", now) == "" {
		t.Fatal("approved process not recognized")
	}
	chain[0].StartTicks = "457"
	if deploymentOperation(s, chain, "/tmp/example", now) != "" {
		t.Fatal("PID reuse authorized")
	}
	chain[0].StartTicks = "456"
	if deploymentOperation(s, chain, "/tmp/.ssh/authorized_keys", now) != "" {
		t.Fatal("key suppression")
	}
	if allowedMaintenancePath("/var/www-escape") || allowedMaintenancePath("/tmp/../etc") {
		t.Fatal("scope traversal")
	}
	a, _ := New(DefaultConfig(), t.TempDir(), false)
	state := a.stateCopyLocked("")
	state.Sensors.LearningUntil = now.Add(time.Minute)
	a.addObservationLocked(&state, Event{ID: "learn", Time: now, Kind: "persistence_new"}, "high")
	if len(state.Events) != 1 || len(state.Alerts) != 0 {
		t.Fatal("learning discarded evidence or alerted")
	}
	state.Sensors.LearningUntil = now.Add(-time.Second)
	a.addObservationLocked(&state, Event{ID: "normal", Time: now, Kind: "web_probe", Source: "x"}, "medium")
	a.addObservationLocked(&state, Event{ID: "again", Time: now.Add(time.Second), Kind: "web_probe", Source: "x"}, "high")
	if len(state.Alerts) != 1 || state.Alerts[0].Count != 2 || state.Alerts[0].Severity != "high" {
		t.Fatal(state.Alerts)
	}
}
func TestAuditedToolProofRequiresExactBootAndProcessIdentity(t *testing.T) {
	s := cloneSensorState(SensorState{})
	pr := ProcessEvidence{PID: 123, StartTicks: "456", UID: "0", Executable: "/usr/bin/node", Tool: "npm", ToolEvidence: "audit-proof"}
	s.Tools["123:456"] = ToolEvidence{Process: pr, BootID: "boot", Updated: time.Now()}
	for _, tc := range []struct {
		ticks, uid, exe, boot string
		want                  bool
	}{{"456", "0", "/usr/bin/node", "boot", true}, {"457", "0", "/usr/bin/node", "boot", false}, {"456", "1000", "/usr/bin/node", "boot", false}, {"456", "0", "/tmp/node", "boot", false}, {"456", "0", "/usr/bin/node", "other", false}} {
		chain := []ProcessEvidence{{PID: 123, StartTicks: tc.ticks, UID: tc.uid, Executable: tc.exe}}
		enrichProcessTools(s, chain, tc.boot)
		if (chain[0].Tool == "npm") != tc.want {
			t.Fatal("unverified process inherited npm maintenance", tc, chain)
		}
	}
}

func portAgent(t *testing.T) (*Agent, *transactionRunner, ActionRequest) {
	a, r := actionAgent(t)
	a.sensorRoot = t.TempDir()
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, BindScope: "all_interfaces", ObservedType: "nginx"}}}
	return a, r, ActionRequest{Kind: "restrict_port", AssetID: "web", TTL: 60, AllowedSources: []string{"198.51.100.8"}}
}
func TestPortPreviewTamperingAndDurability(t *testing.T) {
	a, r, req := portAgent(t)
	p := a.PreviewAction(req)
	if !p.Allowed || p.PreviewToken == "" {
		t.Fatal(p)
	}
	req.Confirmed = true
	req.PreviewToken = p.PreviewToken
	bad := req
	bad.TTL = 600
	if _, err := a.PerformAction(context.Background(), bad, p.Revision, r); err == nil {
		t.Fatal("changed impact accepted")
	}
	receipt, err := a.PerformAction(context.Background(), req, p.Revision, r)
	if err != nil {
		t.Fatal(err)
	}
	if a.config.Mode != "observe" || receipt.Status != "applied" || len(a.state.PortRestrictions) != 1 {
		t.Fatal(receipt)
	}
	saved, err := NewWithConfig(a.config, filepath.Dir(a.path), false, a.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !saved.state.PortRestrictions[receipt.RestrictionID].Expires.Equal(receipt.Expires) {
		t.Fatal("restart extended policy")
	}
	rules := strings.Join(r.calls, "\n")
	if !strings.Contains(rules, "dport @pr_") || !strings.Contains(rules, "timeout") || !strings.Contains(rules, "198.51.100.8/32") {
		t.Fatal("no kernel timeout / allow rule")
	}
	release := ActionRequest{Kind: "release_port", RestrictionID: receipt.RestrictionID}
	p = a.PreviewAction(release)
	release.Confirmed = true
	release.PreviewToken = p.PreviewToken
	if _, err = a.PerformAction(context.Background(), release, p.Revision, r); err != nil || len(a.state.PortRestrictions) != 0 {
		t.Fatal(err)
	}
}
func TestPortFailureAndScopeGuards(t *testing.T) {
	a, r, req := portAgent(t)
	p := a.PreviewAction(req)
	req.Confirmed = true
	req.PreviewToken = p.PreviewToken
	r.failAt = map[int]bool{r.applies + 1: true}
	receipt, err := a.PerformAction(context.Background(), req, p.Revision, r)
	if err == nil || receipt.Status != "failed" || len(a.state.PortRestrictions) != 0 {
		t.Fatal(receipt, err)
	}
	for _, bad := range [][]string{{"0.0.0.0/0"}, {"::/0"}, {"192.0.2.1/24"}, {"x;reboot"}} {
		if _, err := canonicalSources(bad); err == nil {
			t.Fatal("invalid sources", bad)
		}
	}
	a.inventory.Assets[0].BindScope = "loopback"
	if a.PreviewAction(req).Allowed {
		t.Fatal("loopback limit")
	}
	a.inventory.Assets[0].BindScope = "all_interfaces"
	a.inventory.CollectedAt = time.Now().Add(-6 * time.Minute)
	if a.PreviewAction(req).Allowed {
		t.Fatal("stale asset")
	}
	if managementRetained([]string{"192.0.2.0/24"}, []string{"192.0.2.1/32"}) {
		t.Fatal("management reduced")
	}
}
func TestPortImpactDoesNotInventReservedRangeExemption(t *testing.T) {
	a, _, req := portAgent(t)
	a.state.Sensors = cloneSensorState(a.state.Sensors)
	a.state.Sensors.Clients["linklocal"] = ClientObservation{Source: "fe80::2", Port: 8080, LastSeen: time.Now()}
	p := a.PreviewAction(req)
	if !p.Allowed || len(p.RecentClients) != 1 || p.RecentClients[0].Protected || p.RecentClients[0].Allowed {
		t.Fatal("preview contradicted INPUT policy", p)
	}
}
func TestCorrelationCapturesRiskWithoutClaimingExploit(t *testing.T) {
	a, _, _ := portAgent(t)
	asset := a.inventory.Assets[0]
	a.vulnState = vuln.Snapshot{Completed: time.Now(), AssetEvidence: map[string]string{"web": inventory.EvidenceHash(asset)}, Findings: []vuln.Finding{{ID: "finding", Vulnerability: "CVE-2099-1000", Component: "nginx", Path: "recent_ai", Status: "suspected", AssetIDs: []string{"web"}}}}
	alert := Alert{Severity: "medium"}
	publishTestReadModels(t, a)
	a.correlateObservationLocked(&alert, Event{Kind: "web_probe", AssetIDs: []string{"web"}})
	if alert.Severity != "high" || alert.Compromise != "unconfirmed" || len(alert.RiskEvidence) != 1 {
		t.Fatal(alert)
	}
	a.inventory.Assets[0].Port = 8081
	publishTestReadModels(t, a)
	other := Alert{Severity: "medium"}
	a.correlateObservationLocked(&other, Event{Kind: "web_probe", AssetIDs: []string{"web"}})
	if len(other.RiskEvidence) != 0 {
		t.Fatal("stale risk linked")
	}
}

func TestRateLimitPolicyRulesPreviewAndRollback(t *testing.T) {
	a, r, req := portAgent(t)
	req.Kind, req.RatePerSecond = "limit_rate", 10
	req.AllowedSources = []string{"198.51.100.8"}
	p := a.PreviewAction(req)
	if !p.Allowed || p.PreviewToken == "" || p.RatePerSecond != 10 {
		t.Fatalf("preview refused: %+v", p)
	}
	warn := strings.Join(p.Warnings, "；")
	for _, want := range []string{"10 次/秒", "不限制已建立连接", "分布式", "共享出口"} {
		if !strings.Contains(warn, want) {
			t.Fatalf("preview must state limitation %q: %s", want, warn)
		}
	}
	req.Confirmed, req.PreviewToken = true, p.PreviewToken
	tampered := req
	tampered.RatePerSecond = 1
	if _, err := a.PerformAction(context.Background(), tampered, p.Revision, r); err == nil {
		t.Fatal("a changed rate must invalidate the preview")
	}
	receipt, err := a.PerformAction(context.Background(), req, p.Revision, r)
	if err != nil || receipt.Status != "applied" || receipt.RatePerSecond != 10 || receipt.Kind != "limit_rate" {
		t.Fatalf("limit not applied: %v %+v", err, receipt)
	}
	saved := a.state.PortRestrictions[receipt.RestrictionID]
	if saved.Mode != portModeRate || saved.RatePerSecond != 10 || !saved.Expires.Equal(receipt.Expires) {
		t.Fatalf("policy not stored as a rate limit: %+v", saved)
	}
	rules := strings.Join(r.calls, "\n")
	for _, want := range []string{"ct state new meter pr_" + saved.ID + "_v4", "ip saddr timeout 60s limit rate over 10/second burst 20 packets", "ip6 saddr timeout 60s limit rate over 10/second", "198.51.100.8/32"} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q in generated rules", want)
		}
	}
	// The exemption and management returns must precede the limiting rule, and
	// a rate limit must not turn into an unconditional drop of the port.
	exempt, meter := strings.Index(rules, "ip saddr { 198.51.100.8/32 } return"), strings.Index(rules, "meter pr_"+saved.ID+"_v4")
	if exempt < 0 || meter < 0 || exempt > meter {
		t.Fatal("exempt sources must be matched before the limiter")
	}
	if strings.Contains(rules, "dport @pr_"+saved.ID+" counter drop") {
		t.Fatal("rate-limit policy must not hard-drop the port")
	}
	again, _, _ := portAgent(t)
	if got := again.PreviewAction(ActionRequest{Kind: "release_port", RestrictionID: receipt.RestrictionID}); got.Allowed {
		t.Fatal("unknown restriction must not be releasable")
	}
	release := ActionRequest{Kind: "release_port", RestrictionID: receipt.RestrictionID}
	rp := a.PreviewAction(release)
	if !rp.Allowed || rp.RatePerSecond != 10 {
		t.Fatalf("rollback preview must describe the limit being removed: %+v", rp)
	}
	release.Confirmed, release.PreviewToken = true, rp.PreviewToken
	if _, err = a.PerformAction(context.Background(), release, rp.Revision, r); err != nil || len(a.state.PortRestrictions) != 0 {
		t.Fatalf("rollback failed: %v", err)
	}
	restarted, err := NewWithConfig(a.config, filepath.Dir(a.path), false, a.configPath)
	if err != nil || len(restarted.state.PortRestrictions) != 0 {
		t.Fatalf("rolled-back limit must not return after restart: %v", err)
	}
}

func TestRateLimitInputValidation(t *testing.T) {
	a, _, req := portAgent(t)
	req.Kind = "limit_rate"
	for _, rate := range []int{0, -3, 1001} {
		req.RatePerSecond = rate
		if a.PreviewAction(req).Allowed {
			t.Fatalf("rate %d must be refused", rate)
		}
	}
	req.RatePerSecond = 10
	a.inventory.Assets[0].BindScope = "loopback"
	if a.PreviewAction(req).Allowed {
		t.Fatal("loopback listeners must never be rate limited")
	}
	a.inventory.Assets[0].BindScope = "all_interfaces"
	allow := req
	allow.Kind, allow.RatePerSecond = "restrict_port", 10
	if a.PreviewAction(allow).Allowed {
		t.Fatal("a source allow-list must not accept a rate")
	}
	now := time.Now()
	valid := PortRestriction{ID: fmt.Sprintf("%032x", 7), AssetID: "web", Protocol: "tcp", Port: 8080, Created: now, Expires: now.Add(time.Minute)}
	for name, mutate := range map[string]func(*PortRestriction){
		"unknown mode":      func(p *PortRestriction) { p.Mode = "drop_all" },
		"rate without mode": func(p *PortRestriction) { p.RatePerSecond = 5 },
		"mode without rate": func(p *PortRestriction) { p.Mode = portModeRate },
		"rate too high":     func(p *PortRestriction) { p.Mode, p.RatePerSecond = portModeRate, 5000 },
	} {
		p := valid
		mutate(&p)
		if got := permittedPortRestrictions(a.config, map[string]PortRestriction{p.ID: p}, now); len(got) != 0 {
			t.Fatalf("%s: corrupted stored policy must be ignored", name)
		}
	}
	ok := valid
	ok.Mode, ok.RatePerSecond = portModeRate, 20
	if got := permittedPortRestrictions(a.config, map[string]PortRestriction{ok.ID: ok}, now); len(got) != 1 {
		t.Fatal("a well-formed rate-limit policy must be kept")
	}
}
