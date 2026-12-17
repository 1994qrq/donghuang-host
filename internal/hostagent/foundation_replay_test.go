package hostagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This same source compiles on the frozen pre-B1 baseline. It deliberately
// reports the baseline's contention/starvation rather than asserting it away.
func TestFoundationReadReplay(t *testing.T) {
	if os.Getenv("DONGHUANG_FOUNDATION_REPLAY") != "1" {
		t.Skip("opt-in isolated component comparison")
	}
	output := os.Getenv("DONGHUANG_FOUNDATION_OUTPUT")
	if output == "" {
		t.Fatal("output required")
	}
	a, root, name, now := checkpointWebAgent(t)
	for i := 0; i < 4000; i++ {
		a.state.Events = append(a.state.Events, Event{ID: itoa(i), Kind: "audit_exec", Time: now, Detail: strings.Repeat("harmless evidence ", 24)})
	}
	for i := 0; i < 8; i++ {
		path := "/var/log/compare-" + itoa(i) + ".log"
		if err := os.WriteFile(filepath.Join(root, "var", "log", "compare-"+itoa(i)+".log"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		a.config.Sensors.ManualLogs = append(a.config.Sensors.ManualLogs, LogSource{Path: path, AssetID: "web", Format: "auto"})
	}
	a.readWebLogsAt(context.Background(), root, now)
	a.chats = []Conversation{{ID: "durable", Title: "Saved summary", Subject: ChatRef{Kind: "alert"}, Refs: []ChatRef{{Kind: "alert", ID: "alert"}}, Updated: now, Messages: []ChatMessage{{Role: "assistant", Text: "Stored harmless reply"}}}}
	a.chatMu.Lock()
	if err := a.persistChatsLocked(); err != nil {
		a.chatMu.Unlock()
		t.Fatal(err)
	}
	go func() { time.Sleep(250 * time.Millisecond); a.chatMu.Unlock() }()
	groups := []InboxGroup{{AlertIDs: []string{"alert"}}}
	started := time.Now()
	a.inboxChats(groups)
	chatMillis := float64(time.Since(started).Microseconds()) / 1000
	// Ensure the writer is done before subsequent fixture mutation.
	a.chatMu.Lock()
	a.chatMu.Unlock()
	line := checkpointAccess(now, "/health/"+strings.Repeat("a", 1024), 200)
	for i := 0; i < 8; i++ {
		appendCheckpointLog(t, filepath.Join(root, "var", "log", "compare-"+itoa(i)+".log"), strings.Repeat(line, 1280))
	}
	appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
	bytes := a.persistence.bytes.Load()
	started = time.Now()
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	elapsed := time.Since(started)
	if err := a.FlushCursor(now.Add(time.Second), true); err != nil {
		t.Fatal(err)
	}
	serviced := 0
	offsets := map[string]int64{}
	for i := 0; i < 8; i++ {
		k := "/var/log/compare-" + itoa(i) + ".log"
		offsets[k] = a.state.Sensors.Logs[k].Offset
		if offsets[k] > 0 {
			serviced++
		}
	}
	result := map[string]any{"scope": "synthetic component comparison; not full product throughput or production acceptance", "chat_read_ms_with_250ms_writer": chatMillis, "log_batch_ms": float64(elapsed.Microseconds()) / 1000, "busy_sources": 8, "busy_sources_serviced_first_round": serviced, "offsets": offsets, "records_after_batch": checkpointRequests(a.state), "written_bytes": a.persistence.bytes.Load() - bytes}
	b, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(output, append(b, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	t.Log(string(b))
}
