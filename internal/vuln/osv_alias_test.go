package vuln

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func aliasRow(id, severity, fixed string, aliases ...string) Finding {
	return Finding{ID: identity("osv-app-v1", id, "install-a"), Vulnerability: id, Aliases: aliases, Severity: severity, Fixed: fixed, Component: "brotli", Ecosystem: "PyPI", Installed: "1.2.0", Path: "osv", AppInstallationID: "install-a", Status: "suspected", DiskAssessment: "affected", ReasonCode: "app_metadata_match", RuntimeTargetKeys: []string{"install-a"}, References: []Reference{{URL: "https://api.osv.dev/v1/vulns/" + id}, {URL: osvQueryURL}}}
}

func TestOneVulnerabilityFromTwoDatabasesIsReportedOnce(t *testing.T) {
	ghsa := aliasRow("GHSA-aaaa-bbbb-cccc", "critical", "1.2.1", "CVE-2026-0001", "PYSEC-2026-1")
	pysec := aliasRow("PYSEC-2026-1", "unknown", "1.2.2", "CVE-2026-0001", "GHSA-aaaa-bbbb-cccc")
	rows := foldAdvisories([]Finding{pysec, ghsa}, nil)
	if len(rows) != 1 {
		t.Fatalf("%d rows", len(rows))
	}
	got := rows[0]
	if got.ID != ghsa.ID || got.Severity != "critical" || got.Fixed != "1.2.2" {
		t.Fatalf("%+v", got)
	}
	if strings.Join(got.Aliases, " ") != "CVE-2026-0001 PYSEC-2026-1" {
		t.Fatal(got.Aliases)
	}
	if len(got.References) != 3 {
		t.Fatalf("both advisories and one query receipt expected: %+v", got.References)
	}
	if len(ghsa.Aliases) != 2 || len(ghsa.References) != 2 {
		t.Fatal("the input was changed")
	}
}

func TestDifferentVulnerabilitiesAreNotFolded(t *testing.T) {
	one := aliasRow("GHSA-aaaa-bbbb-cccc", "high", "1.2.1", "CVE-2026-0001", "PYSEC-2026-1")
	for name, other := range map[string]Finding{
		"wider advisory": aliasRow("PYSEC-2026-1", "unknown", "1.2.1", "CVE-2026-0001", "CVE-2026-0002", "GHSA-aaaa-bbbb-cccc"),
		"unrelated":      aliasRow("PYSEC-2026-2", "unknown", "1.2.1", "CVE-2026-0003"),
	} {
		if rows := foldAdvisories([]Finding{one, other}, nil); len(rows) != 2 {
			t.Fatalf("%s: %d rows", name, len(rows))
		}
	}
	elsewhere := aliasRow("PYSEC-2026-1", "unknown", "1.2.1", "CVE-2026-0001")
	elsewhere.AppInstallationID = "install-b"
	disagrees := aliasRow("PYSEC-2026-1", "unknown", "", "CVE-2026-0001")
	disagrees.Status, disagrees.DiskAssessment, disagrees.ReasonCode = "unknown", "not_affected", "app_disk_excluded"
	for name, other := range map[string]Finding{"another installation": elsewhere, "another verdict": disagrees} {
		if rows := foldAdvisories([]Finding{one, other}, nil); len(rows) != 2 {
			t.Fatalf("%s: %d rows", name, len(rows))
		}
	}
}

func TestUnreadAdvisoryTakesTheVerdictOfItsAlias(t *testing.T) {
	unread := aliasRow("GHSA-aaaa-bbbb-cccc", "high", "")
	unread.Status, unread.DiskAssessment, unread.ReasonCode = "unknown", "unknown", "app_advisory_unverified"
	rows := foldAdvisories([]Finding{unread, aliasRow("PYSEC-2026-1", "unknown", "1.2.1", "CVE-2026-0001", "GHSA-aaaa-bbbb-cccc")}, nil)
	if len(rows) != 1 || rows[0].ID != unread.ID || rows[0].Status != "suspected" || rows[0].Fixed != "1.2.1" || rows[0].Severity != "high" {
		t.Fatalf("%+v", rows)
	}
}

// A host upgraded from a version that listed both records must not get the
// folded one back as an earlier risk nobody looked at.
func TestFoldedAdvisoryDoesNotReturnFromHistory(t *testing.T) {
	s := applicationFixture()
	s.AppEnvironments = s.AppEnvironments[:1]
	published := []string{"PYSEC-2026-1"}
	advisory := func(id string) string {
		names := []string{"CVE-2026-0001"}
		for _, other := range published {
			if other != id {
				names = append(names, other)
			}
		}
		b, _ := json.Marshal(map[string]any{"id": id, "aliases": names, "affected": []any{map[string]any{"package": map[string]string{"name": "minimist", "ecosystem": "npm"}, "ranges": []any{map[string]any{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "2.0.0"}}}}}}})
		return string(b)
	}
	scan := func(previous Snapshot) Snapshot {
		t.Helper()
		f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/v1/querybatch" {
				return jsonResponse(advisory(strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))), nil
			}
			hits := []map[string]string{}
			for _, id := range published {
				hits = append(hits, map[string]string{"id": id})
			}
			b, _ := json.Marshal(map[string]any{"results": []any{map[string]any{"vulns": hits}}})
			return jsonResponse(string(b)), nil
		})}}
		out := Empty()
		out.Findings, out.Sources, out.Coverage, _, _ = f.OSVApplications(context.Background(), s, previous.Findings)
		finish(&out, previous, s)
		return out
	}
	alone := scan(Empty())
	if len(alone.Findings) != 1 || alone.Findings[0].Vulnerability != "PYSEC-2026-1" {
		t.Fatalf("%+v", alone.Findings)
	}
	seen := time.Now().UTC().Add(-240 * time.Hour)
	alone.Findings[0].FirstSeen = seen
	published = append(published, "GHSA-aaaa-bbbb-cccc")
	first := scan(alone)
	if len(first.Findings) != 1 || first.Findings[0].Vulnerability != "GHSA-aaaa-bbbb-cccc" || !first.Findings[0].FirstSeen.Equal(seen) {
		t.Fatalf("%+v", first.Findings)
	}
	// Both rows, as an earlier version stored them.
	legacy := first
	other := first.Findings[0]
	other.ID, other.Vulnerability, other.Aliases = alone.Findings[0].ID, "PYSEC-2026-1", []string{"CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"}
	other.FirstSeen = seen.Add(-time.Hour)
	legacy.Findings = append([]Finding{other}, first.Findings...)
	second := scan(legacy)
	if len(second.Findings) != 1 || second.Findings[0].Status != "affected" || !second.Findings[0].FirstSeen.Equal(other.FirstSeen) {
		t.Fatalf("%+v", second.Findings)
	}
}

func TestOwnersSeeTheCVENumber(t *testing.T) {
	for want, f := range map[string]Finding{
		"CVE-2026-1111":       {Vulnerability: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"PYSEC-2026-1", "CVE-2026-1111"}},
		"CVE-2026-2222":       {Vulnerability: "CVE-2026-2222", Aliases: []string{"CVE-2026-1111"}},
		"GHSA-dddd-eeee-ffff": {Vulnerability: "GHSA-dddd-eeee-ffff", Aliases: []string{"PYSEC-2026-2"}},
	} {
		if got := PublicID(f); got != want {
			t.Errorf("%s shown as %s", want, got)
		}
	}
}

// The database named this version under one number, whose record could not be
// read. The other record's range must not rule the version out alone.
func TestAnUnreadHitIsNotExcludedByItsAlias(t *testing.T) {
	unread := aliasRow("GHSA-aaaa-bbbb-cccc", "high", "")
	unread.Status, unread.DiskAssessment, unread.ReasonCode, unread.Reason = "unknown", "unknown", "app_advisory_unverified", "unread"
	excluded := aliasRow("PYSEC-2026-1", "unknown", "", "CVE-2026-0001", "GHSA-aaaa-bbbb-cccc")
	excluded.Status, excluded.DiskAssessment, excluded.ReasonCode, excluded.Reason = "unknown", "not_affected", "app_disk_excluded", "excluded"
	for name, c := range map[string]struct {
		named map[string]bool
		code  string
		disk  string
	}{
		"named by the query":        {map[string]bool{unread.ID: true}, "app_source_conflict", "unknown"},
		"only known from last time": {nil, "app_disk_excluded", "not_affected"},
	} {
		rows := foldAdvisories([]Finding{unread, excluded}, c.named)
		if len(rows) != 1 || rows[0].ReasonCode != c.code || rows[0].DiskAssessment != c.disk || rows[0].Reason == "" {
			t.Fatalf("%s: %+v", name, rows)
		}
	}
	// The same when the read record is the one that keeps its number.
	unread, excluded = excluded, unread
	unread.Status, unread.DiskAssessment, unread.ReasonCode, unread.Reason = "unknown", "unknown", "app_advisory_unverified", "unread"
	excluded.Status, excluded.DiskAssessment, excluded.ReasonCode, excluded.Reason = "unknown", "not_affected", "app_disk_excluded", "excluded"
	rows := foldAdvisories([]Finding{unread, excluded}, map[string]bool{unread.ID: true})
	if len(rows) != 1 || rows[0].Vulnerability != excluded.Vulnerability || rows[0].ReasonCode != "app_source_conflict" || rows[0].Reason != "unread" {
		t.Fatalf("%+v", rows)
	}
}
