package vuln

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"donghuang/internal/inventory"
)

func scanAliasFixture(t *testing.T, body string, s inventory.Snapshot, prior Snapshot) Snapshot {
	t.Helper()
	f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	ff, ss, cc := f.RuntimeNodeOfficial(context.Background(), s, prior.Findings)
	out := Snapshot{Findings: ff, Sources: ss, Coverage: cc}
	finish(&out, prior, s)
	return out
}

func TestRuntimeAliasKeyReuseCannotRepairAnUnrelatedOldIssue(t *testing.T) {
	oldBody := `{"7":{"cve":[],"description":"Original issue A","overview":"Original constraints","vulnerable":"22.x","patched":"^22.18.0","affectedEnvironments":["all"]}}`
	newBody := `{"7":{"cve":["CVE-2099-7412"],"description":"Different issue Z","overview":"Different constraints","vulnerable":"22.x","patched":"^22.16.0","affectedEnvironments":["all"]}}`
	before := scanAliasFixture(t, oldBody, languageRuntimeFixture("nodejs", "22.16.0", 101), Empty())
	after := scanAliasFixture(t, newBody, languageRuntimeFixture("nodejs", "22.17.1", 202), before)
	found := false
	for _, f := range after.Findings {
		if f.Vulnerability == "NODE-CORE-7" {
			found = true
			if f.Status != "unknown" {
				t.Fatal("key reuse repaired unrelated old issue", f)
			}
		}
	}
	if !found {
		t.Fatal("key reuse erased old issue", after.Findings)
	}
}

func TestManyRuntimeAliasPredecessorsKeepEveryOldProcessObligation(t *testing.T) {
	oldBody := `{"1":{"cve":[],"description":"First facet","vulnerable":"22.x","patched":"^22.17.1","affectedEnvironments":["all"]},"2":{"cve":[],"description":"Second facet","vulnerable":"22.x","patched":"^22.17.1","affectedEnvironments":["all"]}}`
	before := scanAliasFixture(t, oldBody, languageRuntimeFixture("nodejs", "22.16.0", 101), Empty())
	if len(before.Findings) != 2 {
		t.Fatal(before.Findings)
	}
	var extra RuntimeObservation
	for i := range before.Findings {
		if before.Findings[i].Vulnerability == "NODE-CORE-2" {
			extra = before.Findings[i].RuntimeObservations[0]
			extra.Process += "-extra"
			extra.LivenessKey += "-extra"
			before.Findings[i].PendingRuntimeProcesses = []RuntimeObservation{extra}
		}
	}
	newBody := strings.ReplaceAll(oldBody, `"cve":[]`, `"cve":["CVE-2099-7411"]`)
	next := languageRuntimeFixture("nodejs", "22.17.1", 202)
	next.ProcessLiveness = append(next.ProcessLiveness, extra.LivenessKey)
	pending := scanAliasFixture(t, newBody, next, before)
	if len(pending.Findings) != 1 || pending.Findings[0].Vulnerability != "CVE-2099-7411" || pending.Findings[0].Status != "unknown" || len(pending.Findings[0].PendingRuntimeProcesses) != 1 || pending.Findings[0].PendingRuntimeProcesses[0].LivenessKey != extra.LivenessKey {
		t.Fatal("second predecessor obligation lost", pending.Findings)
	}
	resolved := scanAliasFixture(t, newBody, languageRuntimeFixture("nodejs", "22.17.1", 202), pending)
	if len(resolved.Findings) != 1 || resolved.Findings[0].Status != "not_affected" {
		t.Fatal(resolved.Findings)
	}
}
