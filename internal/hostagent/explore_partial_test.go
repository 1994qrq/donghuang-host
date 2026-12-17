package hostagent

import (
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func TestPartialAssessmentRetainsUnreviewedAndRealiases(t *testing.T) {
	previous := &Assessment{State: "done", Aliases: map[string]string{"外部地址A": "203.0.113.42"}, Findings: []AssessFinding{{ID: "old", Title: "外部地址A 上的旧发现", Checks: []ChatCheck{{Target: "外部地址A", Result: "已观察"}}}}}
	run := &Assessment{State: "partial", Findings: []AssessFinding{{ID: "new", Title: "新发现"}}}
	z := newAliaser(nil, nil)
	retainUnreviewed(run, previous, z)
	run.Aliases = z.export()
	got := revealedAssessment(run, 0)
	if len(got.Findings) != 2 || !got.Findings[1].NotReviewed || got.Findings[1].Title != "203.0.113.42 上的旧发现" {
		t.Fatalf("%+v", got.Findings)
	}
	if previous.Findings[0].NotReviewed {
		t.Fatal("modified prior evidence")
	}
	a := &Agent{assess: assessStore{Last: run}}
	if a.aiAssessmentLocked().State == "pass" {
		t.Fatal("partial is not pass")
	}
	a.assess.Last = &Assessment{State: "partial", Error: "timeout", Finished: time.Now()}
	if a.aiAssessmentLocked().State == "pass" {
		t.Fatal("empty partial is not pass")
	}
}

func TestAssessmentContextIncludesUnixPHPVersion(t *testing.T) {
	a := &Agent{inventory: inventory.Snapshot{OS: map[string]string{"ID": "alinux"}, Assets: []inventory.Asset{{ID: "unix", Protocol: "unix", ObservedType: "php_fpm", Processes: []inventory.Process{{Executable: "/private/php/sbin/php-fpm", SourceRuntime: &inventory.SourceRuntime{Component: "php", Version: "8.2.28", State: "verified", EvidenceID: "version"}}}}}}}
	host, _ := a.assessContextLocked(newAliaser(nil, nil), nil, time.Now())
	items := host["listeners"].([]map[string]any)
	if len(items) != 1 || len(items[0]["runtime_versions"].([]map[string]any)) != 1 {
		t.Fatalf("Unix runtime lost: %+v", host)
	}
	if len(a.unverifiedRuntimes(host)) != 1 {
		t.Fatal("missing coverage notice")
	}
}

func TestInterruptedModelRunAddsButNeverResolvesPrevious(t *testing.T) {
	c, model, _ := exploreSetup(t, `{"investigate":[{"tool":"listeners"}]}`, `{"done":true,"findings":[{"id":"old","title":"旧发现","severity":"high","seen":"观察到","why":"需处理","based_on":[1]}]}`)
	c.call("POST", "/api/v1/assessment", "")
	c.assessed()
	model.mu.Lock()
	model.script = []string{`{"investigate":[{"tool":"listeners"}]}`, `{"done":false,"findings":[{"id":"new","title":"新发现","severity":"medium","seen":"观察到","why":"需处理","based_on":[1]}]}`}
	model.mu.Unlock()
	c.call("POST", "/api/v1/assessment", "")
	view := c.assessed()
	last := view["last"].(map[string]any)
	if last["state"] != "partial" || len(last["findings"].([]any)) != 2 {
		t.Fatalf("%+v", last)
	}
	oldRetained := false
	for _, entry := range last["findings"].([]any) {
		f := entry.(map[string]any)
		oldRetained = oldRetained || f["id"] == "old" && f["not_reviewed"] == true
	}
	if !oldRetained {
		t.Fatal("prior risk disappeared on partial run", last)
	}
}
