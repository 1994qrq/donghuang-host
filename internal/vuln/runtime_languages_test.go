package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"donghuang/internal/inventory"
)

func languageRuntimeFixture(component, version string, pid int) inventory.Snapshot {
	s := independentRuntimeFixture("host-a", component, version, pid)
	c := &s.RuntimeComponents[0]
	c.Component = component
	c.Executable = "/opt/" + component + "/bin/" + component
	b := &c.Builds[0]
	b.Method = inventory.RuntimeVersionMethod(component)
	b.CodeObjects = []inventory.RuntimeCodeObject{{Role: "launcher_core", Path: c.Executable, FileIdentity: b.FileIdentity, SHA256: b.SHA256, HostBound: true}}
	c.Instances[0].GenerationEvidence = []inventory.RuntimeGenerationEvidence{{FileIdentity: b.FileIdentity, SHA256: b.SHA256, BootID: c.Instances[0].BootID, TickHz: 100, ObservedUpperTick: 50, ProcessStartTicks: c.Instances[0].StartTicks, EvidenceID: "synthetic-order-proof"}}
	return s
}

func TestNodePythonRuntimeHistoryAndRepairAreInstallationScoped(t *testing.T) {
	for _, tc := range []struct{ component, old, fixed, lower string }{
		{"python", "3.12.10", "3.12.11", "3.12.0"},
		{"nodejs", "22.16.0", "22.17.0", "22.0.0"},
	} {
		t.Run(tc.component, func(t *testing.T) {
			scan := func(s inventory.Snapshot, previous Snapshot, operator, edition string) Snapshot {
				body := fmt.Sprintf(`{"format":"NVD_CVE","startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-7411","configurations":[{"operator":%q,"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:%s:*:*:*:*:%s:*:*:*","vulnerable":true,"versionStartIncluding":%q,"versionEndExcluding":%q}]}]}]}}]}`, operator, runtimeProducts[tc.component], edition, tc.lower, tc.fixed)
				fetcher := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.String() == nodeOfficialURL {
						return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("fixture source unavailable")), Header: make(http.Header)}, nil
					}
					if r.URL.Query().Get("virtualMatchString") != "cpe:2.3:a:"+runtimeProducts[tc.component]+":*:*:*:*:*:*:*:*" {
						t.Fatal("wrong product query", r.URL)
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
				})}}
				ff, ss, cc := fetcher.runtimeProduct(context.Background(), s, tc.component, previous.Findings)
				out := Snapshot{Findings: ff, Sources: ss, Coverage: cc}
				finish(&out, previous, s)
				return out
			}
			before := scan(languageRuntimeFixture(tc.component, tc.old, 101), Empty(), "OR", "*")
			if len(before.Findings) != 1 || before.Findings[0].Status != "suspected" || before.Findings[0].Component != tc.component || before.Findings[0].RuntimeSubjectKey == "" {
				t.Fatal(before.Findings)
			}
			for _, mode := range []string{"new_process", "old_alive", "clock_history_partial", "core_replaced", "unknown_origin", "conditional", "lts_unknown"} {
				t.Run(mode, func(t *testing.T) {
					s := languageRuntimeFixture(tc.component, tc.fixed, 202)
					operator, edition := "OR", "*"
					switch mode {
					case "old_alive":
						s.ProcessLiveness = append(s.ProcessLiveness, before.Findings[0].RuntimeObservations[0].LivenessKey)
					case "clock_history_partial":
						s.RuntimeComponents[0].Gaps = []string{"clock_history_partial"}
						s.RuntimeComponents[0].State = "unknown"
					case "core_replaced":
						s.RuntimeComponents[0].Instances[0].CodeState = "lib_replaced"
					case "unknown_origin":
						s.RuntimeComponents[0].Ownership = "unknown"
					case "conditional":
						operator = "AND"
					case "lts_unknown":
						edition = "lts"
					}
					out := scan(s, before, operator, edition)
					if len(out.Findings) != 1 {
						t.Fatal("historical member lost", out.Findings)
					}
					if (out.Findings[0].Status == "not_affected") != (mode == "new_process" && tc.component == "nodejs") {
						t.Fatal(mode, out.Findings[0])
					}
				})
			}
		})
	}
}

func TestRuntimeConditionalCPECannotCertifyNodeOrPython(t *testing.T) {
	for _, component := range []string{"nodejs", "python"} {
		var nodes []nvdNode
		data := fmt.Sprintf(`[{"operator":"AND","nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:%s:*:*:*:*:*:*:*:*","vulnerable":true,"versionEndExcluding":"99.0.0"}]}]}]`, runtimeProducts[component])
		if err := json.Unmarshal([]byte(data), &nodes); err != nil {
			t.Fatal(err)
		}
		ranges, _ := nvdRanges(nodes, component, "", Source{})
		_, safe := runtimeExclusionNodes(nodes, "100.0.0", component)
		hit, _ := runtimeCandidate(nodes, "3.12.10", component)
		if len(ranges) != 0 || safe || !hit {
			t.Fatal(component, ranges, safe, hit)
		}
	}
}
