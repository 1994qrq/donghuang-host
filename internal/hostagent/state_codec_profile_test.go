package hostagent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Explicit synthetic full-schema samples; neither copied production data nor
// model output. Random-looking unique fields test more than repeated filler.
func TestStateCodecExportSyntheticProfiles(t *testing.T) {
	dir := os.Getenv("DH_CODEC_PROFILE_DIR")
	if dir == "" {
		t.Skip("optional local sample export")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	id := func(i int) string { h := sha256.Sum256([]byte(fmt.Sprint(i))); return hex.EncodeToString(h[:]) }
	s := State{Version: 1, Cursor: "synthetic-cursor", EventSequence: 10000, Events: make([]Event, 10000), Alerts: make([]Alert, 1000)}
	for i := range s.Events {
		s.Events[i] = Event{ID: id(i)[:32], Sequence: uint64(i + 1), Time: now.Add(time.Duration(i) * time.Second), Kind: "fixture", Summary: strings.Repeat("x", 640)}
	}
	write := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i := range s.Alerts {
		s.Alerts[i] = Alert{ID: id(i + 10000)[:32], Time: now, Kind: "fixture", Severity: "medium", Summary: "synthetic retained alert", Evidence: []string{s.Events[i].ID}}
	}
	write("host-repeated.json", s)
	for i := range s.Events {
		e := &s.Events[i]
		e.Kind = []string{"ssh_failure", "network_probe", "web_probe", "audit_exec"}[i%4]
		e.Source = fmt.Sprintf("198.51.%d.%d", (i/254)%254, i%254+1)
		e.SourcePort, e.Port, e.Protocol = uint16(10000+i%50000), []uint16{22, 3389, 80, 443}[i%4], "tcp"
		e.Sensor, e.Hash, e.Path = "synthetic-journal", id(i+20000), fmt.Sprintf("/fixture/site-%d/config-%d.php", i%12, i%63)
		e.Summary = "隔离结构样本：收到来源探测或认证失败，保留日志证据，不能据此宣称已修复。"
		e.Detail = strings.Repeat("synthetic structured evidence /fixture/www/service access denied; ", 5) + " reference=" + id(i+30000)
	}
	write("host-varied.json", s)
	a := autonomyStore{LastRun: map[string]time.Time{}, Cases: make([]autonomyCase, 500), Status: "synthetic retained investigation history"}
	for i := range a.Cases {
		a.Cases[i] = autonomyCase{ID: id(i + 40000)[:32], Created: now.Add(time.Duration(i) * time.Minute), Updated: now.Add(time.Duration(i) * time.Minute), State: "no_action", Detail: strings.Repeat("synthetic retained evidence; ", 138) + " reference=" + id(i+50000), ConversationID: id(i + 60000)[:32], PolicySHA: id(99), ControlRevision: id(100)[:32]}
	}
	write("autonomy-varied.json", a)
}
