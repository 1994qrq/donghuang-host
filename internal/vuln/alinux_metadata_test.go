package vuln

import (
	"context"
	"os"
	"strings"
	"testing"
)

func alinuxTestUpdate(id, kind, release, refs, packages string) string {
	return `<update type="` + kind + `"><id>` + id + `</id><release>` + release + `</release><severity>Important</severity><summary>local fixture</summary><references>` + refs + `</references><pkglist><collection>` + packages + `</collection></pkglist></update>`
}

const alinuxTestPackage = `<package name="NetworkManager" arch="x86_64" epoch="0" version="1.0" release="2.al8"/>`
const alinuxTestRef = `<reference type="cve" id="CVE-2099-1234"/>`

func TestAlinuxMetadataKeepsModuleAndMissingEpoch(t *testing.T) {
	packages := `<module name="php" stream="7.4"/>` + strings.Replace(alinuxTestPackage, ` epoch="0"`, "", 1)
	rows, _, err := ParseAlinuxUpdateInfo(context.Background(), strings.NewReader(`<updates>`+alinuxTestUpdate("A", "security", "Alibaba Cloud Linux 3", alinuxTestRef, packages)+`</updates>`), nil)
	if err != nil || len(rows) != 1 || !rows[0].Packages[0].Modular {
		t.Fatal(rows, err)
	}
	if _, err := ParseRPMEVR(rows[0].Packages[0].EVR()); err == nil {
		t.Fatal("missing advisory epoch silently became zero")
	}
}

func TestAlinuxMetadataSeparatesCVEAdvisoryAndUnsupportedCoverage(t *testing.T) {
	body := `<updates>` +
		alinuxTestUpdate("A", "security", "Alibaba Cloud Linux 3", alinuxTestRef, alinuxTestPackage) +
		alinuxTestUpdate("B", "bugfix", "Alibaba Cloud Linux 3", alinuxTestRef, alinuxTestPackage) +
		alinuxTestUpdate("C", "security", "Alibaba Cloud Linux 3", "", alinuxTestPackage) +
		alinuxTestUpdate("D", "bugfix", "Alibaba Cloud Linux 3", "", alinuxTestPackage) +
		alinuxTestUpdate("E", "security", "Alibaba Cloud Linux 3 Hotfix", alinuxTestRef, alinuxTestPackage) +
		alinuxTestUpdate("F", "security", "other release", alinuxTestRef, alinuxTestPackage) + `</updates>`
	rows, stats, err := ParseAlinuxUpdateInfo(context.Background(), strings.NewReader(body), map[string]bool{"NetworkManager": true})
	if err != nil || len(rows) != 3 || stats.Updates != 6 || stats.Hotfix != 1 || stats.UnsupportedRelease != 1 || stats.NonSecurity != 1 || stats.AdvisoryOnly != 1 {
		t.Fatal(rows, stats, err)
	}
	if rows[0].Packages[0].EVR() != "0:1.0-2.al8" || len(rows[1].CVEs) != 1 || len(rows[2].CVEs) != 0 {
		t.Fatal(rows)
	}
	rows, stats, err = ParseAlinuxUpdateInfo(context.Background(), strings.NewReader(body), map[string]bool{"absent": true})
	if err != nil || len(rows) != 0 || stats.Updates != 6 {
		t.Fatal(rows, stats, err)
	}
}

func TestAlinuxMetadataRejectsBrokenOrOversizedStreams(t *testing.T) {
	valid := `<updates>` + alinuxTestUpdate("A", "security", "Alibaba Cloud Linux 3", alinuxTestRef, alinuxTestPackage) + `</updates>`
	cases := map[string]string{
		"truncated":           strings.TrimSuffix(valid, `</updates>`),
		"second_root":         valid + `<updates/>`,
		"unexpected_root":     `<anything/>`,
		"unknown_top_level":   `<updates><anything/></updates>`,
		"empty":               `<updates/>`,
		"entity":              `<!DOCTYPE updates [<!ENTITY x "payload">]>` + valid,
		"duplicate_attribute": strings.Replace(valid, `type="security"`, `type="security" type="bugfix"`, 1),
		"namespace":           strings.Replace(valid, `<updates>`, `<updates xmlns="urn:unhandled">`, 1),
		"depth":               strings.Replace(valid, `<summary>local fixture</summary>`, strings.Repeat(`<x>`, 20)+strings.Repeat(`</x>`, 20), 1),
		"summary_size":        strings.Replace(valid, "local fixture", strings.Repeat("x", 4097), 1),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			rows, _, err := ParseAlinuxUpdateInfo(context.Background(), strings.NewReader(body), nil)
			if err == nil || rows != nil {
				t.Fatal("incomplete metadata accepted", rows, err)
			}
		})
	}
}

func TestAlinuxMetadataKeepsUnparseableRelevantVersion(t *testing.T) {
	pkg := strings.Replace(alinuxTestPackage, `version="1.0"`, `version="unhandled/value"`, 1)
	body := `<updates>` + alinuxTestUpdate("A", "security", "Alibaba Cloud Linux 3", alinuxTestRef, pkg) + `</updates>`
	rows, _, err := ParseAlinuxUpdateInfo(context.Background(), strings.NewReader(body), nil)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if _, err = ParseRPMEVR(rows[0].Packages[0].EVR()); err == nil {
		t.Fatal("bad version was laundered")
	}
}

func TestAlinuxMetadataAllowsBoundedLargeDescription(t *testing.T) {
	description := strings.Repeat("vendor explanation ", 32<<10)
	body := `<updates><update type="security"><id>A</id><release>Alibaba Cloud Linux 3</release><description>` + description + `</description><references>` + alinuxTestRef + `</references><pkglist><collection>` + alinuxTestPackage + `</collection></pkglist></update></updates>`
	rows, _, err := ParseAlinuxUpdateInfo(context.Background(), strings.NewReader(body), nil)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
}

func TestAlinuxMetadataAllowsManyNonCVEReferencesWithinRecordBudget(t *testing.T) {
	refs := strings.Repeat(`<reference type="bugzilla" id="BUG-1"/>`, 700) + alinuxTestRef
	body := `<updates>` + alinuxTestUpdate("A", "security", "Alibaba Cloud Linux 3", refs, alinuxTestPackage) + `</updates>`
	rows, _, err := ParseAlinuxUpdateInfo(context.Background(), strings.NewReader(body), nil)
	if err != nil || len(rows) != 1 || len(rows[0].CVEs) != 1 {
		t.Fatal(rows, err)
	}
}

func TestOfficialAlinuxMetadata(t *testing.T) {
	path := os.Getenv("DONGHUANG_TEST_ALINUX_UPDATEINFO")
	if path == "" {
		t.Skip("official updateinfo corpus not supplied")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	rows, stats, err := ParseAlinuxUpdateInfo(context.Background(), file, nil)
	if err != nil || len(rows) < 100 || stats.Updates < len(rows) {
		t.Fatal(stats, err)
	}
	t.Logf("official metadata updates=%d retained=%d hotfix=%d unsupported_release=%d", stats.Updates, len(rows), stats.Hotfix, stats.UnsupportedRelease)
}
