//go:build linux

package vuln

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestNativeOSVPythonNameNormalization(t *testing.T) {
	if os.Getenv("DONGHUANG_TEST_OSV_NAMES") != "1" {
		t.Skip("explicit isolated real-source check only")
	}
	host, _ := os.Hostname()
	if host != "donghuang-alinux3-lab" {
		t.Fatal("wrong host")
	}
	output := os.Getenv("DONGHUANG_OSV_NAMES_OUTPUT")
	if !strings.HasPrefix(output, "/home/devuser/dh-m2d/") || filepath.Clean(output) != output {
		t.Fatal("dedicated proof path required")
	}
	groups := []struct {
		names   []string
		version string
	}{{[]string{"PyYAML", "pyyaml"}, "5.1"}, {[]string{"Django", "django"}, "2.2.0"}, {[]string{"python-multipart", "python_multipart", "python.multipart"}, "0.0.5"}}
	queries := []osvQuery{}
	for _, g := range groups {
		for _, name := range g.names {
			q := osvQuery{Version: g.version}
			q.Package.Name, q.Package.Ecosystem = name, "PyPI"
			queries = append(queries, q)
		}
	}
	f := &Fetcher{Dir: t.TempDir(), Client: NewFeedClient(true)}
	defer f.Client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var result struct {
		Results []osvResult `json:"results"`
	}
	source, err := f.PostJSON(ctx, "https://api.osv.dev/v1/querybatch", map[string]any{"queries": queries}, &result)
	proof := map[string]any{"scope": "actual OSV public metadata API; no target probes or injected findings", "source": source, "queries": queries, "results": result.Results, "passed": false}
	defer func() {
		data, _ := json.MarshalIndent(proof, "", "  ")
		if e := os.WriteFile(output, data, 0600); e != nil {
			t.Error(e)
		}
	}()
	if err != nil || len(result.Results) != len(queries) {
		t.Fatal("live query failed", err, source.State)
	}
	offset := 0
	for _, g := range groups {
		var first []string
		for i, name := range g.names {
			r := result.Results[offset]
			offset++
			ids := []string{}
			for _, v := range r.Vulns {
				ids = append(ids, v.ID)
			}
			sort.Strings(ids)
			if len(ids) == 0 || r.Next != "" {
				t.Fatal("fixture has no confirmed complete positive", name, ids, r.Next)
			}
			if i == 0 {
				first = ids
			} else if !reflect.DeepEqual(first, ids) {
				t.Fatal("name normalization differs", g.names, first, ids)
			}
			t.Logf("real OSV name=%s version=%s records=%d", name, g.version, len(ids))
		}
	}
	proof["passed"] = true
}
