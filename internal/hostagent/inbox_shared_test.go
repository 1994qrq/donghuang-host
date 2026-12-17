package hostagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Synthetic metadata only: no connections, host inspection, or model calls.
func sharedInboxFixture() (*Agent, time.Time) {
	a := inboxCostAgent(10000)
	now := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	refs := []string{"missing-evidence"}
	for i := range a.state.Events {
		a.state.Events[i].Time = now
		a.state.Events[i].Path = fmt.Sprintf("/synthetic/path/%d", i)
		if i < 200 {
			refs = append(refs, a.state.Events[i].ID)
		}
	}
	last := a.state.Events[0]
	last.Path = "/synthetic/last-duplicate"
	last.ProcessChain = []ProcessEvidence{{Executable: "/usr/bin/example", UID: "1000"}, {Executable: "/usr/sbin/sshd", UID: "0"}}
	a.state.Events = append(a.state.Events, last)
	a.state.Alerts = nil
	for i := 0; i < 300; i++ {
		a.state.Alerts = append(a.state.Alerts, Alert{ID: fmt.Sprintf("shared-%d", i), Kind: "port_scan", Source: "198.51.100.20", Severity: "medium", Time: now.Add(time.Duration(i) * time.Second), Evidence: append([]string{}, refs...)})
	}
	return a, now.Add(time.Hour)
}

func TestInboxSharedEvidenceGoldenAndDetachedOutput(t *testing.T) {
	a, now := sharedInboxFixture()
	groups := a.inboxLocked(now)
	before, err := json.MarshalIndent(groups, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", "inbox_shared.golden.json")
	if os.Getenv("DONGHUANG_UPDATE_INBOX_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(before, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(bytes.TrimSpace(before), bytes.TrimSpace(expected)) {
		t.Fatal("shared evidence classification differs from original implementation", err)
	}
	for i := range a.state.Events {
		a.state.Events[i].Path = "/mutated"
		if len(a.state.Events[i].ProcessChain) > 0 {
			a.state.Events[i].ProcessChain[0].Executable = "/mutated"
		}
	}
	after, _ := json.MarshalIndent(groups, "", "  ")
	if !bytes.Equal(before, after) {
		t.Fatal("returned inbox groups retain mutable event fields")
	}
}

func BenchmarkInboxSharedEvidence(b *testing.B) {
	a, now := sharedInboxFixture()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.mu.Lock()
		groups := a.inboxLocked(now)
		a.mu.Unlock()
		if len(groups) != 1 || groups[0].Count != 300 {
			b.Fatal("invalid fixture result")
		}
	}
}
