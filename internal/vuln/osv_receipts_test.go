package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// osvStub answers like the public service: the batch query names each hit with
// its last change in microseconds, the advisory itself carries nanoseconds.
type osvStub struct {
	hits     []string
	version  string // of the only installed package
	edition  map[string]int
	broken   bool // advisories cannot be read
	offline  bool // neither can the query
	requests []string
	now      time.Time
}

func (o *osvStub) changed(id string) time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5+o.edition[id], 123456789, time.UTC)
}

func (o *osvStub) fetcher(dir string) *Fetcher {
	return &Fetcher{Dir: dir, clock: func() time.Time { return o.now }, Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/querybatch" {
			if o.offline {
				return nil, fmt.Errorf("offline")
			}
			hits := []map[string]string{}
			for _, id := range o.hits {
				hits = append(hits, map[string]string{"id": id, "modified": o.changed(id).Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")})
			}
			// The service adds nothing that makes two answers identical bytes.
			b, _ := json.Marshal(map[string]any{"results": []any{map[string]any{"vulns": hits}}, "at": o.now})
			return jsonResponse(string(b)), nil
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		o.requests = append(o.requests, id)
		if o.broken {
			return nil, fmt.Errorf("handshake closed")
		}
		return jsonResponse(fmt.Sprintf(`{"id":%q,"modified":%q,"summary":"edition %d","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"minimist","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.6"}]}]}]}`, id, o.changed(id).Format(time.RFC3339Nano), o.edition[id])), nil
	})}}
}

func (o *osvStub) round(t *testing.T, f *Fetcher, previous []Finding) []Finding {
	t.Helper()
	o.now, o.requests = o.now.Add(6*time.Hour), nil
	s := applicationFixture()
	s.AppEnvironments = s.AppEnvironments[:1]
	if o.version != "" {
		s.AppEnvironments[0].Dependencies[0].Version = o.version
	}
	rows, _, _, _, _ := f.OSVApplications(context.Background(), s, previous)
	return rows
}

func osvReceipts(f Finding) (n int, last time.Time) {
	for _, ref := range f.References {
		if ref.URL == osvQueryURL {
			n, last = n+1, ref.Retrieved
		}
	}
	return n, last
}

func unreadAdvisories(rows []Finding) (n int) {
	for _, row := range rows {
		if row.ReasonCode == "app_advisory_unverified" {
			n++
		}
	}
	return n
}

func osvIDs(prefix string, n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s-%04d", prefix, i)
	}
	return ids
}

func TestUnreadableAdvisoryKeepsOneQueryReceipt(t *testing.T) {
	o := &osvStub{hits: osvIDs("GHSA-test", 3), broken: true, now: time.Now().UTC()}
	f := o.fetcher(t.TempDir())
	rows := []Finding{}
	for i := 0; i < 20; i++ {
		rows = o.round(t, f, rows)
	}
	for _, row := range rows {
		if n, last := osvReceipts(row); n != 1 || !last.Equal(o.now) {
			t.Fatalf("%d receipts after 20 rounds, last %v at %v", n, last, o.now)
		}
	}
	if len(rows) != 3 || unreadAdvisories(rows) != 3 {
		t.Fatalf("%d rows, %d unread", len(rows), unreadAdvisories(rows))
	}
}

func TestAccumulatedQueryReceiptsAreDroppedEvenWhenTheQueryFails(t *testing.T) {
	for _, kind := range []string{"answered", "query fails", "package gone"} {
		t.Run(kind, func(t *testing.T) {
			o := &osvStub{hits: []string{"GHSA-test-0000"}, broken: true, now: time.Now().UTC()}
			f := o.fetcher(t.TempDir())
			rows := o.round(t, f, nil)
			quote := Reference{URL: "https://api.osv.dev/v1/vulns/GHSA-test-0000", SHA256: "kept", Excerpt: "advisory text", Retrieved: o.now}
			refs := []Reference{quote}
			for i := 0; i < 387; i++ {
				refs = append(refs, Reference{URL: osvQueryURL, SHA256: fmt.Sprint(i), Retrieved: o.now.Add(time.Duration(i-387) * time.Hour)})
			}
			rows[0].References = refs
			o.offline = kind == "query fails"
			if kind == "package gone" {
				rows[0].AppInstallationID = "removed"
			}
			next := o.round(t, f, rows)
			found := false
			for _, row := range next {
				if row.AppInstallationID != rows[0].AppInstallationID {
					continue
				}
				found = true
				n, last := osvReceipts(row)
				if n != 1 || row.References[0] != quote {
					t.Fatalf("%d receipts, %d references", n, len(row.References))
				}
				if want := o.now.Add(-7 * time.Hour); kind != "answered" && !last.Equal(want) {
					t.Fatal("kept a receipt other than the latest", last, want)
				}
			}
			if !found || len(rows[0].References) != 388 {
				t.Fatal("row lost, or the caller's rows were edited")
			}
		})
	}
}

func TestEveryAdvisoryIsReadWithinAFewRounds(t *testing.T) {
	o := &osvStub{hits: osvIDs("GHSA-test", 500), edition: map[string]int{}, now: time.Now().UTC()}
	dir := t.TempDir()
	f := o.fetcher(dir)
	e := &Engine{Dir: t.TempDir(), Fetcher: f}
	rows := []Finding{}
	for i, want := range []struct{ requests, unread int }{{256, 244}, {244, 0}, {0, 0}} {
		rows = o.round(t, f, rows)
		if len(o.requests) != want.requests || unreadAdvisories(rows) != want.unread {
			t.Fatalf("round %d: %d requests, %d unread", i+1, len(o.requests), unreadAdvisories(rows))
		}
		e.prune()
	}

	// A new process knows nothing but the files.
	f = o.fetcher(dir)
	if rows = o.round(t, f, rows); len(o.requests) != 0 || unreadAdvisories(rows) != 0 {
		t.Fatalf("restart: %d requests, %d unread", len(o.requests), unreadAdvisories(rows))
	}

	o.edition["GHSA-test-0499"]++
	rows = o.round(t, f, rows)
	if len(o.requests) != 1 || o.requests[0] != "GHSA-test-0499" {
		t.Fatalf("changed advisory: asked for %v", o.requests)
	}
	for _, row := range rows {
		want := "edition 0"
		if row.Vulnerability == "GHSA-test-0499" {
			want = "edition 1"
		}
		if row.Summary != want || row.Status != "affected" || row.Severity != "high" {
			t.Fatalf("%s: %q %s %s", row.Vulnerability, row.Summary, row.Status, row.Severity)
		}
	}

	// The stored copy is evidence only while its bytes are what was recorded.
	name := filepath.Join(dir, osvAdvisoryDir, identity("https://api.osv.dev/v1/vulns/GHSA-test-0001")+".feed")
	if err := os.WriteFile(name, []byte(`{"id":"GHSA-test-0001"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if rows = o.round(t, f, rows); len(o.requests) != 1 || unreadAdvisories(rows) != 0 {
		t.Fatalf("damaged copy: %d requests, %d unread", len(o.requests), unreadAdvisories(rows))
	}
}

// After an upgrade every advisory of the old version is history: no query names
// it any more, and each has to be read again before it can be closed.
func TestHistoricalAdvisoriesAllGetTheirTurn(t *testing.T) {
	o := &osvStub{version: "1.2.8", now: time.Now().UTC()}
	f := o.fetcher(t.TempDir())
	rows := []Finding{}
	for _, id := range osvIDs("GHSA-old", 600) {
		rows = append(rows, Finding{ID: identity("osv-app-v1", id, "install-a"), Vulnerability: id, Path: "osv", AppInstallationID: "install-a", Status: "affected"})
	}
	for i, want := range []int{344, 88, 0} {
		if rows = o.round(t, f, rows); unreadAdvisories(rows) != want || len(o.requests) > osvAdvisoryRequests {
			t.Fatalf("round %d: %d unread, %d requests", i+1, unreadAdvisories(rows), len(o.requests))
		}
	}
}

func TestUnchangedQuoteIsNotKeptForEveryFeedEdition(t *testing.T) {
	a := Reference{URL: nodeOfficialURL, RecordKey: "NODE-CORE-1", Excerpt: "record", SHA256: "monday"}
	b := a
	b.SHA256, b.Retrieved = "tuesday", time.Now()
	if !sameQuote(a, b) {
		t.Fatal("another edition of the feed made the same record look new")
	}
	b.Excerpt = "changed record"
	if sameQuote(a, b) {
		t.Fatal("a changed record was dropped")
	}
}

// An installation that no longer matches is satisfied with a copy up to a day
// old. When the query names a newer revision for another installation later in
// the same round, that copy may not decide about it.
func TestOldCopyReadForHistoryDoesNotAnswerForAMatch(t *testing.T) {
	const id = "GHSA-test-shared"
	edition, served := 0, 0
	hit := false
	now := time.Now().UTC()
	changed := func(edition int) time.Time { return time.Date(2026, 1, 2, 3, 4, 5+edition, 123456789, time.UTC) }
	f := &Fetcher{Dir: t.TempDir(), clock: func() time.Time { return now }, Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/querybatch" {
			var asked struct {
				Queries []osvQuery `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
				return nil, err
			}
			results := make([]map[string]any, len(asked.Queries))
			for i, q := range asked.Queries {
				results[i] = map[string]any{}
				if hit && q.Package.Name == "minimist" {
					results[i]["vulns"] = []map[string]string{{"id": id, "modified": changed(edition).Truncate(time.Microsecond).Format(time.RFC3339Nano)}}
				}
			}
			b, _ := json.Marshal(map[string]any{"results": results, "at": now})
			return jsonResponse(string(b)), nil
		}
		return jsonResponse(fmt.Sprintf(`{"id":%q,"modified":%q,"summary":"edition %d","affected":[{"package":{"name":"minimist","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.6"}]}]}]}`, id, changed(served).Format(time.RFC3339Nano), served)), nil
	})}}
	s := applicationFixture()
	environment := s.AppEnvironments[0]
	s.AppEnvironments = nil
	for i := range 60 {
		next := environment
		next.ID, next.Path = fmt.Sprint("env-", i), fmt.Sprintf("/apps/%d/node_modules", i)
		next.Dependencies = slices.Clone(environment.Dependencies)
		d := &next.Dependencies[0]
		d.ID, d.Path = fmt.Sprint("install-", i), fmt.Sprintf("/apps/%d/node_modules/x", i)
		if d.Name = fmt.Sprintf("a-%02d", i); i == 59 {
			d.Name = "minimist"
		}
		d.NormalizedName = d.Name
		s.AppEnvironments = append(s.AppEnvironments, next)
	}
	rows := []Finding{{ID: identity("osv-app-v1", id, "install-0"), Vulnerability: id, Path: "osv", AppInstallationID: "install-0", Status: "affected"}}
	round := func() (Finding, Coverage) {
		now = now.Add(time.Hour)
		found, _, coverage, _, _ := f.OSVApplications(context.Background(), s, rows)
		rows = found
		var row Finding
		for _, r := range found {
			if r.AppInstallationID == "install-59" {
				row = r
			}
		}
		for _, c := range coverage {
			if c.ScopeKey == "install-59" {
				return row, c
			}
		}
		t.Fatal("no coverage")
		return row, Coverage{}
	}
	round()
	hit, edition, served = true, 1, 1
	if row, c := round(); row.Summary != "edition 1" || c.State != "checked" {
		t.Fatalf("%q %s", row.Summary, c.State)
	}
	// The query knows a revision that the advisory address does not serve yet.
	edition = 2
	if row, c := round(); row.Summary != "edition 1" || c.State != "checked_with_gaps" {
		t.Fatalf("an older revision counted as checked: %q %s", row.Summary, c.State)
	}
}
