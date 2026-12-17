package hostagent

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPermanentPortPolicySurvivesRestartAndRelease(t *testing.T) {
	a, runner, request := portAgent(t)
	request.Permanent, request.TTL = true, 0
	request.AllowedSources = []string{"10.0.0.0/8", "fc00::/7"}
	preview := a.PreviewAction(request)
	if !preview.Allowed || !preview.Permanent || !strings.Contains(preview.Scope, "INPUT") || !strings.Contains(strings.Join(preview.Warnings, " "), "不会自动到期") {
		t.Fatal(preview)
	}
	request.Confirmed, request.PreviewToken = true, preview.PreviewToken
	tampered := request
	tampered.Permanent, tampered.TTL = false, 60
	if _, err := a.PerformAction(context.Background(), tampered, preview.Revision, runner); err == nil {
		t.Fatal("permanent preview accepted a changed lifetime")
	}
	receipt, err := a.PerformAction(context.Background(), request, preview.Revision, runner)
	if err != nil || receipt.Status != "applied" || !receipt.Permanent || !receipt.Expires.IsZero() {
		t.Fatal(receipt, err)
	}
	policy := a.state.PortRestrictions[receipt.RestrictionID]
	if !policy.Permanent || !portRestrictionActive(policy, time.Now().AddDate(10, 0, 0)) || strings.Contains(portSetLine(policy, time.Now()), "timeout") {
		t.Fatal("permanent policy lost its explicit lifetime", policy)
	}
	rules := strings.Join(runner.calls, "\n")
	for _, required := range []string{"ip saddr { 10.0.0.0/8 }", "ip6 saddr { fc00::/7 }", "tcp dport @pr_" + policy.ID + " counter drop", "iifname \"lo\" return"} {
		if !strings.Contains(rules, required) {
			t.Fatal("missing IPv4/IPv6 source policy or existing protection", required)
		}
	}
	restarted, err := NewWithConfig(a.config, filepath.Dir(a.path), false, a.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.InitNetwork(context.Background(), runner); err != nil {
		t.Fatal(err)
	}
	if active := restarted.activePortRestrictionsLocked(time.Now()); len(active) != 1 || !active[0].Permanent || active[0].ID != policy.ID {
		t.Fatal("restart discarded permanent policy", active)
	}
	c, rev := restarted.ConfigSnapshot()
	if err := restarted.UpdateConfig(context.Background(), c, rev, runner); err != nil || len(restarted.state.PortRestrictions) != 1 {
		t.Fatal("configuration rebuild discarded permanent policy", err)
	}
	release := ActionRequest{Kind: "release_port", RestrictionID: policy.ID}
	if p := restarted.PreviewAction(release); !p.Allowed || !p.Permanent {
		t.Fatal("release preview lost the original permanent target", p)
	}
	released := lifecycleConfirm(t, restarted, release, runner)
	if released.Status != "applied" || len(restarted.state.PortRestrictions) != 0 {
		t.Fatal("permanent policy did not release", released)
	}
	if p := restarted.PreviewAction(release); p.Allowed {
		t.Fatal("old release still actionable after removal")
	}
}

func TestPermanentPortLifetimeValidation(t *testing.T) {
	a, _, request := portAgent(t)
	for _, invalid := range []ActionRequest{
		{Kind: "restrict_port", AssetID: "web", TTL: 0},
		{Kind: "restrict_port", AssetID: "web", Permanent: true, TTL: 60},
		{Kind: "limit_rate", AssetID: "web", Permanent: true, RatePerSecond: 10},
		{Kind: "restrict_port", AssetID: "web", Permanent: true, RatePerSecond: 10},
	} {
		if p := a.PreviewAction(invalid); p.Allowed {
			t.Fatal("invalid lifetime accepted", invalid)
		}
	}
	now := time.Now()
	base := PortRestriction{ID: fmt.Sprintf("%032x", 1), AssetID: "web", Protocol: "tcp", Port: 8080, Mode: portModeAllow}
	for _, malformed := range []PortRestriction{
		base, // Legacy zero without an explicit flag must never become permanent.
		func() PortRestriction { p := base; p.Expires = now.Add(-time.Second); return p }(),
		func() PortRestriction { p := base; p.Permanent = true; p.Expires = now.Add(time.Minute); return p }(),
		func() PortRestriction {
			p := base
			p.Permanent = true
			p.Mode, p.RatePerSecond = portModeRate, 10
			return p
		}(),
	} {
		if len(permittedPortRestrictions(a.config, map[string]PortRestriction{malformed.ID: malformed}, now)) != 0 {
			t.Fatal("malformed persisted lifetime survived restore", malformed)
		}
	}
	policies := map[string]PortRestriction{}
	for i := 0; i < 17; i++ {
		p := base
		p.ID, p.Port, p.Permanent = fmt.Sprintf("%032x", i+1), uint16(9000+i), true
		policies[p.ID] = p
	}
	if len(permittedPortRestrictions(a.config, policies, now)) != 16 {
		t.Fatal("permanent policies bypassed the existing 16-policy limit")
	}
	a.state.PortRestrictions = permittedPortRestrictions(a.config, policies, now)
	request.Permanent, request.TTL = true, 0
	if a.PreviewAction(request).Allowed {
		t.Fatal("permanent request bypassed active-policy limit")
	}
}

func TestManagementExemptionIndependentOfLogSampling(t *testing.T) {
	c := DefaultConfig()
	c.ManagementAllowlist = []string{"192.0.2.99/32", "2001:db8::99/128"}
	c.ForwardMonitor = true
	f := Firewall{Config: c}
	rules := f.Rules(false)
	for _, source := range []string{"ip saddr 192.0.2.99/32", "ip6 saddr 2001:db8::99/128"} {
		// INPUT and FORWARD each retain an unconditional exemption. Only the
		// separate monitoring line may contain state or sampling constraints.
		if strings.Count(rules, "  "+source+" return\n") != 2 || strings.Contains(rules, source+" ct state new return") {
			t.Fatal("management protection is conditional on logging or connection state", rules)
		}
	}
}

func TestPermanentPortRollbackPreservesPolicyAndHonestFailure(t *testing.T) {
	for _, rollbackFails := range []bool{false, true} {
		t.Run(fmt.Sprint("rollback_fails=", rollbackFails), func(t *testing.T) {
			a, runner, request := portAgent(t)
			request.Permanent, request.TTL = true, 0
			created := lifecycleConfirm(t, a, request, runner)
			release := ActionRequest{Kind: "release_port", RestrictionID: created.RestrictionID}
			preview := a.PreviewAction(release)
			release.Confirmed, release.PreviewToken = true, preview.PreviewToken
			runner.failAt = map[int]bool{runner.applies + 1: true, runner.applies + 2: rollbackFails}
			receipt, err := a.PerformAction(context.Background(), release, preview.Revision, runner)
			if err == nil || len(a.state.PortRestrictions) != 1 || !a.state.PortRestrictions[created.RestrictionID].Permanent {
				t.Fatal("failed release discarded the durable original policy", receipt, err)
			}
			if rollbackFails {
				if receipt.Status != "uncertain" || !strings.Contains(receipt.Detail, "不会自动到期") || strings.Contains(receipt.Detail, "最迟到期") {
					t.Fatal("uncertain permanent restriction falsely promised expiry", receipt)
				}
			} else if receipt.Status != "failed" || !strings.Contains(receipt.Detail, "原规则已恢复") {
				t.Fatal("restored original policy lacks failure receipt", receipt)
			}
		})
	}
}
