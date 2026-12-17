package vuln

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func TestScheduledPublicationRetainsLinksAndFailureEvidence(t *testing.T) {
	dir := t.TempDir()
	e := New(dir)
	defer e.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	makeState := func(at time.Time) Snapshot {
		id := at.Format(time.RFC3339Nano)
		return Snapshot{Version: 1, State: "partial", Started: at, Completed: at.Add(time.Minute), InventoryTime: at, Fingerprint: id,
			Findings: []Finding{{ID: "f", LastSeen: at, Status: "unknown", CoverageIDs: []string{id}}}, Sources: []Source{{ID: "upstream", State: "stale", Detail: "test failure", Checked: at, SHA256: "abc"}}, Coverage: []Coverage{{ID: id, Component: "p", State: "unchecked", Detail: "source failed", CollectedAt: at}}}
	}
	first := makeState(now)
	if _, sk, err := e.PublishScan(ctx, first, true, true); err != nil || sk {
		t.Fatal(sk, err)
	}
	path := filepath.Join(dir, "snapshot.json")
	before, _ := os.ReadFile(path)
	info, _ := os.Stat(path)
	second := makeState(now.Add(time.Hour))
	if err := e.BeginScan(ctx, first, second.Started); err != nil {
		t.Fatal(err)
	}
	if _, sk, err := e.PublishScan(ctx, second, true, true); err != nil || !sk {
		t.Fatal("timestamp-only write", sk, err)
	}
	after, _ := os.ReadFile(path)
	unchanged, _ := os.Stat(path)
	if !bytes.Equal(before, after) || !os.SameFile(info, unchanged) {
		t.Fatal("replaced snapshot")
	}
	if _, err := os.Stat(filepath.Join(dir, scanReceiptFile)); !os.IsNotExist(err) {
		t.Fatal("stale scan receipt")
	}
	if err := e.BeginScan(ctx, second, second.Completed.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	reload, err := New(dir).Load()
	if err != nil || reload.State != "interrupted" || len(reload.Findings) != 1 {
		t.Fatal("interruption lost", reload.State, err)
	}
	second.Sources[0].Detail = "different failure"
	if _, sk, err := e.PublishScan(ctx, second, true, false); sk || err != nil {
		t.Fatal("failure change lost", err)
	}
	second.Findings[0].CoverageIDs = []string{"different-receipt"}
	if _, sk, err := e.PublishScan(ctx, second, true, false); sk || err != nil {
		t.Fatal("link change lost", err)
	}
	if _, sk, err := e.PublishScan(ctx, second, false, false); sk || err != nil {
		t.Fatal("manual scan skipped", err)
	}
}

func TestIdenticalFeedDoesNotStageAndFailedFeedBacksOff(t *testing.T) {
	now := time.Now().UTC()
	count := 0
	code := 200
	body := strings.Repeat("x", 100000)
	raw := "https://api.osv.dev/v1/vulns/fixture"
	ctx := context.Background()
	f := Fetcher{Dir: t.TempDir(), clock: func() time.Time { return now }, Client: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		count++
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	get := func() (string, Source, error) { return f.Get(ctx, "fixture", raw, 1<<20, time.Minute) }
	p, _, err := get()
	if err != nil {
		t.Fatal(err)
	}
	first, _ := os.Stat(p)
	meta, _ := os.Stat(p + ".json")
	now = now.Add(time.Hour)
	_, _, err = get()
	second, _ := os.Stat(p)
	secondMeta, _ := os.Stat(p + ".json")
	if err != nil || !os.SameFile(first, second) || !os.SameFile(meta, secondMeta) || f.persistence.Writes.Load() != 1 || f.persistence.Skipped.Load() != 1 {
		t.Fatal("identical response rewrote a file", err)
	}
	body = body[:65000]
	now = now.Add(time.Hour)
	_, _, err = get()
	b, _ := os.ReadFile(p)
	if err != nil || string(b) != body {
		t.Fatal("shortened response", err)
	}
	body = strings.Repeat("x", 32768) + "y"
	now = now.Add(time.Hour)
	_, _, err = get()
	b, _ = os.ReadFile(p)
	if err != nil || string(b) != body {
		t.Fatal("changed tail corrupted prefix", err)
	}
	code = 503
	now = now.Add(time.Hour)
	for _, delay := range []time.Duration{15, 30, 60, 120, 240, 360, 360} {
		before := count
		_, src, err := get()
		if err != nil || src.State != "stale" || count != before+1 {
			t.Fatal(count, src, err)
		}
		now = now.Add(delay*time.Minute - time.Second)
		_, src, err = get()
		if err != nil || src.State != "stale" || count != before+1 {
			t.Fatal("did not back off")
		}
		now = now.Add(time.Second)
	}
}

func TestUbuntuQueueFillsAndRevalidatesChangedInput(t *testing.T) {
	now := time.Now().UTC()
	var calls int
	f := Fetcher{Dir: t.TempDir(), clock: func() time.Time { return now }, Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		id := strings.TrimSuffix(filepath.Base(r.URL.Path), ".json")
		return jsonResponse(fmt.Sprintf(`{"id":%q,"packages":[{"name":"pkg","statuses":[{"release_codename":"noble","status":"needed"}]}]}`, id)), nil
	})}}
	s := inventory.Snapshot{OS: map[string]string{"ID": "ubuntu", "VERSION_ID": "24.04"}, Packages: []inventory.Package{{Name: "pkg", Version: "1"}}}
	ctx := context.Background()
	base := make([]Finding, 145)
	for i := range base {
		base[i] = Finding{Component: "pkg", Installed: "1", Path: "ubuntu", Status: "unknown", ReasonCode: "distro_triage", Vulnerability: fmt.Sprintf("CVE-2099-%04d", 1000+i)}
	}
	for step, want := range []int{97, 49, 1, 0} {
		prior := calls
		_, left := f.ubuntuStatuses(ctx, s, append([]Finding(nil), base...), 360)
		if left != want || calls-prior > 48 {
			t.Fatal(step, left, calls-prior)
		}
		now = now.Add(6 * time.Hour)
	}
	before := calls
	base[0].Reason = "changed OVAL evidence"
	_, remaining := f.ubuntuStatuses(ctx, s, append([]Finding(nil), base...), 360)
	if remaining != 0 || calls-before > 48 || calls == before {
		t.Fatal("quota or input invalidation", remaining, calls-before)
	}
	if queueCacheAge(5126, 48, 360) <= 107*6*time.Hour || queueCacheAge(1282, 6, 360) <= 214*6*time.Hour {
		t.Fatal("retention shorter than queue")
	}
}

func TestUbuntuAppliesValidCacheBeforeNetworkCancellation(t *testing.T) {
	now := time.Now().UTC()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fail := false
	calls := 0
	f := Fetcher{Dir: t.TempDir(), clock: func() time.Time { return now }, Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if fail {
			cancel()
			return nil, context.DeadlineExceeded
		}
		id := strings.TrimSuffix(filepath.Base(r.URL.Path), ".json")
		return jsonResponse(fmt.Sprintf(`{"id":%q,"packages":[{"name":"pkg","statuses":[{"release_codename":"noble","status":"needed"}]}]}`, id)), nil
	})}}
	s := inventory.Snapshot{OS: map[string]string{"ID": "ubuntu", "VERSION_ID": "24.04"}, Packages: []inventory.Package{{Name: "pkg", Version: "1"}}}
	base := make([]Finding, 20)
	for i := range base {
		base[i] = Finding{Component: "pkg", Installed: "1", Path: "ubuntu", Status: "unknown", ReasonCode: "distro_triage", Vulnerability: fmt.Sprintf("CVE-2099-%04d", 1000+i)}
	}
	if _, pending := f.ubuntuStatuses(context.Background(), s, append([]Finding(nil), base...), 360); pending != 0 {
		t.Fatal(pending)
	}
	now = now.Add(6*time.Hour + time.Second)
	refreshed := append([]Finding(nil), base...)
	if _, pending := f.ubuntuStatuses(context.Background(), s, refreshed, 360); pending != 0 {
		t.Fatal(pending)
	}
	for _, v := range refreshed {
		if len(v.References) != 1 {
			t.Fatalf("cache refresh duplicated evidence references: %d", len(v.References))
		}
	}
	missing := base[0]
	missing.Vulnerability = "CVE-2099-9999"
	missing.Severity = "critical"
	rows := append([]Finding{missing}, base...)
	fail = true
	before := calls
	_, pending := f.ubuntuStatuses(ctx, s, rows, 360)
	if pending != 1 || calls-before != 1 {
		t.Fatalf("pending=%d calls=%d", pending, calls-before)
	}
	for _, v := range rows[1:] {
		if v.ReasonCode == "distro_triage" {
			t.Fatalf("valid cache tail was not applied: %s", v.Vulnerability)
		}
	}
}
