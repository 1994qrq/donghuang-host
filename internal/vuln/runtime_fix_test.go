package vuln

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"donghuang/internal/inventory"
)

// phpGroup matches a running PHP against one advisory with the given version
// ranges and returns the row the owner sees.
func phpGroup(t *testing.T, executable, version string, bounds ...[2]string) Finding {
	t.Helper()
	matches := []string{}
	for _, b := range bounds {
		matches = append(matches, `{"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartIncluding":"`+b[0]+`","versionEndExcluding":"`+b[1]+`"}`)
	}
	body := `{"format":"NVD_CVE","startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-7421","configurations":[{"operator":"OR","nodes":[{"operator":"OR","cpeMatch":[` + strings.Join(matches, ",") + `]}]}]}}]}`
	s := independentRuntimeFixture("host-a", "cli", version, 101)
	s.RuntimeComponents[0].Executable = executable
	f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	findings, _, coverage := f.RuntimePHP(context.Background(), s)
	groups := GroupFindings(findings, s, coverage)
	if len(groups) != 1 {
		t.Fatalf("%d rows for one advisory", len(groups))
	}
	return groups[0]
}

// PHP 7.4 gets no fixes any more. An advisory that covers it in one long range
// still has fixed releases, and each of them means changing the branch.
func TestOldPHPIsToldWhichBranchesHaveTheFix(t *testing.T) {
	ranges := [][2]string{{"5.4.0", "8.2.35"}, {"8.3.0", "8.3.36"}, {"8.4.0", "8.4.27"}}
	for _, tc := range []struct{ name, executable, version, fixed, action string }{
		{"own build", "/opt/php/bin/php", "7.4.34", "8.2.35 / 8.3.36 / 8.4.27", "这个版本分支没有修复"},
		{"panel build", "/www/server/php/74/sbin/php-fpm", "7.4.34", "8.2.35 / 8.3.36 / 8.4.27", "宝塔软件商店"},
		{"fixed in its branch", "/www/server/php/83/sbin/php-fpm", "8.3.10", "8.3.36", "核对每个安装的上游安全版本"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := phpGroup(t, tc.executable, tc.version, ranges...)
			if g.Fixed != tc.fixed || !strings.Contains(g.NextAction, tc.action) {
				t.Fatalf("fixed %q, action %q", g.Fixed, g.NextAction)
			}
		})
	}
}

// A range without an upper bound names no fixed release, and none may be made up.
func TestNoFixIsInventedForAnOldBranch(t *testing.T) {
	if got := otherBranchFixes([]UpstreamRange{{Lower: "7.0.0"}, {Lower: "5.0.0", Upper: "5.6.40"}}, "php", "7.4.34"); got != "" {
		t.Fatal(got)
	}
}

func TestPanelPythonIsLeftToThePanel(t *testing.T) {
	members := []Finding{{Path: "upstream_runtime", Component: "python", Installed: "3.13.14", Fixed: "3.13.15", Status: "suspected", RuntimeComponentIDs: []string{"own"}}}
	component := inventory.RuntimeComponent{ID: "own", Executable: "/www/server/panel/pyenv/bin/python3.13"}
	g := members[0]
	runtimeAdvice(&g, members, []inventory.RuntimeComponent{component})
	if !strings.Contains(g.NextAction, "宝塔面板自己的运行环境") {
		t.Fatal(g.NextAction)
	}
	// The same version also runs the owner's own program: the panel's update
	// does not cover that one.
	second := members[0]
	second.RuntimeComponentIDs = []string{"other"}
	g = members[0]
	runtimeAdvice(&g, append(members, second), []inventory.RuntimeComponent{component, {ID: "other", Executable: "/srv/app/bin/python3.13"}})
	if g.NextAction != "" {
		t.Fatal(g.NextAction)
	}
}

func TestPanelPackagesAreLeftToThePanel(t *testing.T) {
	for path, panel := range map[string]bool{
		"/www/server/panel/pyenv/lib/python3.13/site-packages/pillow": true,
		"/srv/app/lib/python3.13/site-packages/pillow":                false,
	} {
		g := Finding{Path: "osv", AppInstallationID: "app", AppInstallationPath: path, Status: "suspected", Fixed: "12.0.0"}
		finishDisplayGroup(&g, nil, nil, nil)
		if strings.Contains(g.NextAction, "随面板升级") != panel {
			t.Fatal(path, g.NextAction)
		}
	}
}
