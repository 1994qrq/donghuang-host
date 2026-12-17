package hostagent

import (
	"context"
	"donghuang/internal/storage"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestInboxSummaryDoesNotWaitForChatWriter(t *testing.T) {
	a, _, _, now := checkpointWebAgent(t)
	a.chatMu.Lock()
	a.chats = []Conversation{{ID: "chat-one", Subject: ChatRef{Kind: "alert"}, Refs: []ChatRef{{Kind: "alert", ID: "one"}}, Updated: now,
		Aliases: map[string]string{"origin": "203.0.113.1"}, Messages: []ChatMessage{{Role: "assistant", Text: strings.Repeat("原始证据", 200)}}}}
	if err := a.persistChatsLocked(); err != nil {
		t.Fatal(err)
	}
	// Simulate a slow writer with uncommitted modifications. Readers must see
	// the previous durable summary without acquiring this lock or the history.
	a.chats[0].Messages[0].Text = "not durable"
	groups := []InboxGroup{{AlertIDs: []string{"one"}}}
	done := make(chan struct{})
	go func() { a.inboxChats(groups); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		a.chatMu.Unlock()
		<-done
		t.Fatal("inbox blocked behind the unrelated chat writer")
	}
	a.chatMu.Unlock()
	if groups[0].Chat == nil || groups[0].Chat.Answer == "not durable" || !utf8.ValidString(groups[0].Chat.Answer) || utf8.RuneCountInString(groups[0].Chat.Answer) != 401 {
		t.Fatal("summary was not a detached, bounded durable copy")
	}
	groups[0].Chat.Answer = "reader mutation"
	a.inboxChats(groups)
	if groups[0].Chat.Answer == "reader mutation" {
		t.Fatal("reader mutated the published projection")
	}
}

func TestInboxSummaryFailedSaveAndRestart(t *testing.T) {
	a, _, _, now := checkpointWebAgent(t)
	a.chats = []Conversation{{ID: "c", Subject: ChatRef{Kind: "inbox"}, Refs: []ChatRef{{Kind: "alert", ID: "a"}}, Updated: now, Title: "durable"}}
	if err := a.persistChatsLocked(); err != nil {
		t.Fatal(err)
	}
	name := a.chatFile()
	saved, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(name, 0700); err != nil {
		t.Fatal(err)
	}
	a.chats = nil
	if a.persistChatsLocked() == nil {
		t.Fatal("expected storage failure")
	}
	groups := []InboxGroup{{AlertIDs: []string{"a"}}}
	a.inboxChats(groups)
	if groups[0].Chat == nil || groups[0].Chat.Title != "durable" {
		t.Fatal("failed write invalidated unrelated durable summary")
	}
	if err = os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(name, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	a.loadChats()
	if a.inboxChatState() != "unavailable" {
		t.Fatal("bad chat source reported as an empty valid history")
	}
	if err = os.WriteFile(name, saved, 0600); err != nil {
		t.Fatal(err)
	}
	a.loadChats()
	a.inboxChats(groups)
	if a.inboxChatState() != "available" || groups[0].Chat == nil || groups[0].Chat.Title != "durable" {
		t.Fatal("startup did not rebuild the small projection")
	}
}

func TestWebSlowReadDoesNotHoldTransactionAndMergesJournalCursor(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	a.webReadProbe = func() { close(entered); <-release }
	go func() { a.readWebLogsAt(context.Background(), root, now.Add(time.Second)); close(done) }()
	<-entered
	journalDone := make(chan error, 1)
	go func() {
		err := a.Process(context.Background(), []byte(`{"__CURSOR":"journal-during-web","_COMM":"ordinary","MESSAGE":"normal"}`), now.Add(time.Second))
		if err == nil {
			err = a.FlushCursor(now.Add(time.Second), true)
		}
		journalDone <- err
	}()
	select {
	case err := <-journalDone:
		if err != nil {
			close(release)
			<-done
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		close(release)
		<-done
		t.Fatal("slow log I/O held the shared transaction")
	}
	close(release)
	<-done
	if err := a.FlushCursor(now.Add(2*time.Second), true); err != nil {
		t.Fatal(err)
	}
	if a.Cursor() != "journal-during-web" || checkpointRequests(a.state) != 1 {
		t.Fatal("Web batch overwrote concurrent journal progress")
	}
}

func TestWebChangedConfigDiscardsBatchAndReplays(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	before := a.state.Sensors.Logs["/var/log/checkpoint.log"]
	appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
	a.webReadProbe = func() { a.mu.Lock(); a.revision++; a.mu.Unlock() }
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	if a.state.Sensors.Logs["/var/log/checkpoint.log"] != before || a.pendingState != nil {
		t.Fatal("obsolete input advanced evidence")
	}
	if len(a.sensorSources) == 0 || a.sensorSources[0].State != "backlog" {
		t.Fatal("discarded coverage was invisible")
	}
	a.webReadProbe = nil
	a.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
	if err := a.FlushCursor(now.Add(2*time.Second), true); err != nil {
		t.Fatal(err)
	}
	if checkpointRequests(a.state) != 1 {
		t.Fatal("replay lost or double-counted the abandoned batch")
	}
}

func TestWebFairBudgetServicesEverySource(t *testing.T) {
	a, root, _, now := checkpointWebAgent(t)
	for i := 0; i < 8; i++ {
		path := "/var/log/fair-" + itoa(i) + ".log"
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(path)), nil, 0600); err != nil {
			t.Fatal(err)
		}
		a.config.Sensors.ManualLogs = append(a.config.Sensors.ManualLogs, LogSource{Path: path, AssetID: "web", Format: "auto"})
	}
	a.readWebLogsAt(context.Background(), root, now)
	line := checkpointAccess(now, "/health/"+strings.Repeat("a", 1024), 200)
	for i := 0; i < 8; i++ {
		appendCheckpointLog(t, filepath.Join(root, "var", "log", "fair-"+itoa(i)+".log"), strings.Repeat(line, 1280))
	}
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	if err := a.FlushCursor(now.Add(time.Second), true); err != nil {
		t.Fatal(err)
	}
	var total int64
	for i := 0; i < 8; i++ {
		cursor := a.state.Sensors.Logs["/var/log/fair-"+itoa(i)+".log"]
		if cursor.Offset == 0 {
			t.Fatalf("source %d was starved by preceding busy sources", i)
		}
		total += cursor.Offset
	}
	if total > webReadBytes || checkpointRequests(a.state) > webReadLines {
		t.Fatal("fairness exceeded global byte/line limits")
	}
}

func TestWebFailedCommitPreservesDurableWatermark(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	before := a.state.Sensors.Logs["/var/log/checkpoint.log"]
	appendCheckpointLog(t, name, checkpointAccess(now, "/.git/config", 404))
	durable := a.path
	a.path = filepath.Join(a.path, "impossible-child")
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	if a.status.StorageOK || a.state.Sensors.Logs["/var/log/checkpoint.log"] != before || len(a.state.Alerts) > 0 {
		t.Fatal("failed write published part of a batch")
	}
	a.path = durable
	b, err := New(a.config, filepath.Dir(durable), false)
	if err != nil {
		t.Fatal(err)
	}
	b.inventory = a.inventory
	b.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
	if len(b.state.Alerts) != 1 || checkpointRequests(b.state) != 1 {
		t.Fatal("restart did not replay failed evidence exactly once")
	}
}

func TestWebStaleCoverageIsDurableAndVisible(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	appendCheckpointLog(t, name, checkpointAccess(now.Add(-10*time.Minute), "/.git/config", 404))
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	if a.state.Sensors.StaleWeb != 1 || len(a.state.Alerts) != 1 || a.state.Alerts[0].Severity != "info" || len(a.state.Sensors.Clients) != 0 {
		t.Fatal("stale detection coverage was silent or treated as current evidence")
	}
	b, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	var disk State
	if json.Unmarshal(b, &disk) != nil || disk.Sensors.StaleWeb != 1 {
		t.Fatal("coverage loss disappeared across restart")
	}
}

func TestWebEvidenceCommitKeepsUnflushedJournal(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	if err := a.Process(context.Background(), []byte(`{"__CURSOR":"not-yet-flushed","_COMM":"ordinary","MESSAGE":"normal"}`), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if a.pendingCursor != "not-yet-flushed" || a.Cursor() == "not-yet-flushed" {
		t.Fatal("fixture did not create pending journal progress")
	}
	appendCheckpointLog(t, name, checkpointAccess(now, "/.git/config", 404))
	a.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
	if a.Cursor() != "not-yet-flushed" || len(a.state.Alerts) != 1 || a.pendingState != nil {
		t.Fatal("Web evidence publication lost pending journal progress")
	}
}

func TestNativeWebRetiredPartialLineDoesNotBlindLiveFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux inode identities")
	}
	a, root, name, now := checkpointWebAgent(t)
	appendCheckpointLog(t, name, "unterminated old tail")
	if err := os.Rename(name, name+"-20261118"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(checkpointAccess(now, "/.git/config", 404)), 0600); err != nil {
		t.Fatal(err)
	}
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	if len(a.state.Alerts) != 1 || a.state.Sensors.RotationGaps != 1 {
		t.Fatal("retired partial tail blocked live evidence or hid its gap")
	}
}

func TestWebOldBacklogCannotInflateFreshDetectionWindow(t *testing.T) {
	a, _, _, now := checkpointWebAgent(t)
	state := a.stateCopyLocked(a.Cursor())
	prepare := func() {}
	candidates := map[string]bool{}
	old := Event{ID: "old", Source: "203.0.113.25", Port: 8080, Kind: "web_probe", Time: now.Add(-10 * time.Minute)}
	a.applyWebObservation(old, &state, now, candidates, prepare)
	if len(state.Sensors.Clients) != 0 || len(candidates) != 0 || state.Sensors.StaleWeb != 1 {
		t.Fatal("expired evidence inflated a blocking window")
	}
	for i := 0; i < 24; i++ {
		ev := Event{ID: itoa(i), Source: "203.0.113.25", Port: 8080, Kind: "web_access", HTTPStatus: 401, Path: "/login", Time: now.Add(-4*time.Minute + time.Duration(i)*10*time.Second)}
		a.applyWebObservation(ev, &state, now, candidates, prepare)
	}
	if len(state.Alerts) != 1 || state.Alerts[0].Severity != "info" {
		t.Fatal("several historical minutes collapsed into one login-failure burst")
	}
}

func TestWebQuotaPartialLineReplaysWithoutDropping(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	line := checkpointAccess(now, "/"+strings.Repeat("a", 1000), 200)
	appendCheckpointLog(t, name, line)
	cursor := a.state.Sensors.Logs["/var/log/checkpoint.log"]
	source := discoveredLog{Path: "/var/log/checkpoint.log", Assets: []string{"web"}, Format: "auto"}
	short := a.readWebBatch(context.Background(), root, source, cursor, true, a.inventory, now, 500, 10)
	if short.cursor != cursor || short.oversize != 0 || short.cursor.Dropping {
		t.Fatal("quota boundary was mistaken for oversized data")
	}
	full := a.readWebBatch(context.Background(), root, source, short.cursor, true, a.inventory, now, 20000, 10)
	if len(full.events) != 1 || full.cursor.Offset != cursor.Offset+int64(len(line)) {
		t.Fatal("complete next batch failed to replay quota-truncated line")
	}
}
