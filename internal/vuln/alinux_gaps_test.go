package vuln

import (
	"context"
	"testing"
	"time"
)

func TestAlinuxGapsDoNotErasePreviouslyAffectedAcrossTwoFailures(t *testing.T) {
	s, rows, src, origins := alinuxFixture()
	s.Status = "ready"
	s.CollectedAt = time.Now().UTC()
	findings, coverage, err := Alinux(context.Background(), rows, src, s, origins)
	if err != nil {
		t.Fatal(err)
	}
	before := Snapshot{Findings: findings, Coverage: coverage, Sources: []Source{src}}
	finish(&before, Empty(), s)
	if len(before.Findings) != 1 || before.Findings[0].Status != "affected" {
		t.Fatal(before.Findings)
	}
	original := before.Findings[0]
	for n := 0; n < 2; n++ {
		s.CollectedAt = time.Now().UTC()
		f, c, err := Alinux(context.Background(), rows, src, s, nil, AlinuxMatchOptions{OriginComplete: false})
		if err != nil {
			t.Fatal(err)
		}
		out := Snapshot{Findings: f, Coverage: c, Sources: []Source{src}}
		finish(&out, before, s)
		if len(out.Findings) != 1 {
			t.Fatal("historical risk absorbed", n, out.Findings)
		}
		got := out.Findings[0]
		if got.ID != original.ID || got.Status != "unknown" || !got.NeedsRevalidation || !NeedsAction(got) || got.LastConfirmedStatus != "affected" || !got.LastConfirmedAt.Equal(original.LastConfirmedAt) {
			t.Fatal("historical risk silently downgraded", n, got)
		}
		for _, gap := range out.Coverage {
			if containsString(gap.AbsorbedIDs, got.ID) {
				t.Fatal("historical risk folded into component gap")
			}
		}
		before = out
	}
}

func TestAlinuxAbsorptionRequiresSameEvidenceAndNeverConfirmedRisk(t *testing.T) {
	for _, mode := range []string{"same", "evidence_changed", "historically_affected", "different_advisory", "advisory_side_module"} {
		t.Run(mode, func(t *testing.T) {
			s, rows, src, _ := alinuxFixture()
			s.Status = "ready"
			s.CollectedAt = time.Now().UTC()
			p := s.Packages[0]
			legacy := alinuxFinding(linkPackages(s, "alinux"), p, rows[0].CVEs[0], []alinuxThreshold{{Advisory: rows[0], Package: rows[0].Packages[0]}}, src, nil)
			switch mode {
			case "evidence_changed":
				legacy.EvidenceIDs = []string{"other"}
			case "historically_affected":
				legacy.NeedsRevalidation = true
				legacy.LastConfirmedStatus = "affected"
				legacy.LastConfirmedAt = time.Now().Add(-time.Hour)
			case "different_advisory":
				legacy.Vulnerability = "CVE-2099-9999"
			case "advisory_side_module":
				legacy.ReasonCode = "module_unverified"
			}
			f, c, err := Alinux(context.Background(), rows, src, s, nil)
			if err != nil {
				t.Fatal(err)
			}
			out := Snapshot{Findings: f, Coverage: c, Sources: []Source{src}}
			finish(&out, Snapshot{Findings: []Finding{legacy}}, s)
			if mode == "same" {
				if len(out.Findings) != 0 {
					t.Fatal("same never-confirmed candidates re-expanded", out.Findings)
				}
				found := false
				for _, gap := range out.Coverage {
					if containsString(gap.AbsorbedIDs, legacy.ID) && gap.AbsorbedDigest != "" && gap.CVECount == 1 && gap.SeverityCounts["high"] == 1 {
						found = true
					}
				}
				if !found {
					t.Fatal("absorption lost audit identity", out.Coverage)
				}
			} else if len(out.Findings) != 1 {
				t.Fatal("unrelated or historical evidence absorbed", mode, out.Findings)
			}
		})
	}
}

func TestAlinuxIndexOutageIsDifferentFromUnlistedBuild(t *testing.T) {
	s, rows, src, _ := alinuxFixture()
	for _, complete := range []bool{false, true} {
		f, c, err := Alinux(context.Background(), rows, src, s, nil, AlinuxMatchOptions{OriginComplete: complete})
		if err != nil || len(f) != 0 {
			t.Fatal(f, err)
		}
		reason := "origin_index_unavailable"
		if complete {
			reason = "repository_membership_unknown"
		}
		found := false
		for _, gap := range c {
			if gap.Kind == "component_gap" && gap.ReasonCode == reason && gap.Version == s.Packages[0].Version && gap.Architecture == s.Packages[0].Architecture {
				found = true
			}
		}
		if !found {
			t.Fatal("source outage misclassified", c)
		}
	}
}
